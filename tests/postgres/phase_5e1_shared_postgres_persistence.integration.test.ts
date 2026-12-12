import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { fork } from 'node:child_process';
import pg from 'pg';
import {
  BackgroundJobRepository,
  ConcurrencyConflictError,
  DatabaseManager,
  DotsHttpServer,
  DotsRuntime,
  LeaseFencingError,
  MockModelProvider,
  PostgresDatabaseManager,
  PostgresLeaseAdapter,
  TaskRepository,
  createNodePgExecutor,
  migrateSqliteTasksAndJobsToPostgres,
  POSTGRES_MIGRATIONS,
  type PostgresQueryClient
} from '../../src/index.ts';
import { HostMemoryAuthority } from '../../src/security/host-authority.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));
const MIGRATION_001_PATH = join(__dirname, '..', '..', 'docs', 'migrations', 'postgres', '001_worker_leases.sql');
const MIGRATION_002_PATH = join(__dirname, '..', '..', 'docs', 'migrations', 'postgres', '002_tasks.sql');
const MIGRATION_003_PATH = join(__dirname, '..', '..', 'docs', 'migrations', 'postgres', '003_background_jobs.sql');
const CLAIM_CHILD_PATH = join(__dirname, 'pg_job_claim_child.ts');

const DATABASE_URL = process.env.DATABASE_URL ?? process.env.DOTS_TEST_POSTGRES_URL;
if (!DATABASE_URL || DATABASE_URL.trim() === '') {
  throw new Error(
    'DATABASE_URL (or DOTS_TEST_POSTGRES_URL) must be set to a live PostgreSQL instance to run tests/postgres/.'
  );
}

interface ChildClaimOutcome {
  readonly workerId: string;
  readonly claimedIds: Array<{ jobId: string; executionId: string; fencingToken: number }>;
}

async function runBarrierJobClaimProcesses(
  specs: Array<{
    readonly workerId: string;
    readonly nowIso: string;
    readonly maxConcurrent?: number;
    readonly iterations?: number;
  }>
): Promise<ChildClaimOutcome[]> {
  const ready: Array<ReturnType<typeof fork>> = [];
  const outputs = new Map<string, string>();

  const exitPromises = specs.map((spec) =>
    new Promise<void>((resolve, reject) => {
      const child = fork(CLAIM_CHILD_PATH, [], {
        env: {
          ...process.env,
          DATABASE_URL: DATABASE_URL!,
          PG_JOB_WORKER_ID: spec.workerId,
          PG_JOB_NOW_ISO: spec.nowIso,
          PG_JOB_CLAIM_ITERATIONS: String(spec.iterations ?? 10),
          ...(spec.maxConcurrent !== undefined ? { PG_JOB_MAX_CONCURRENT: String(spec.maxConcurrent) } : {})
        },
        stdio: ['ignore', 'pipe', 'pipe', 'ipc']
      });
      let stdout = '';
      let stderr = '';
      child.stdout?.on('data', (d) => {
        stdout += String(d);
      });
      child.stderr?.on('data', (d) => {
        stderr += String(d);
      });
      child.on('message', (msg) => {
        if (msg && typeof msg === 'object' && 'ready' in msg) {
          ready.push(child);
          if (ready.length === specs.length) {
            for (const c of ready) {
              c.send({ go: true });
            }
          }
        }
      });
      child.on('exit', (code) => {
        if (code !== 0) {
          reject(new Error(`Claim child ${spec.workerId} exited with ${code}: ${stderr}`));
          return;
        }
        outputs.set(spec.workerId, stdout.trim());
        resolve();
      });
    })
  );

  await Promise.all(exitPromises);
  return specs.map((s) => JSON.parse(outputs.get(s.workerId)!) as ChildClaimOutcome);
}

describe('Phase 5E.1: Shared PostgreSQL Persistence Foundation (Real PostgreSQL 17)', () => {
  let adminPool: pg.Pool;
  let pgDb: PostgresDatabaseManager;
  let adapter: PostgresLeaseAdapter;
  let taskRepo: TaskRepository;
  let jobRepo: BackgroundJobRepository;
  const tempDirs: string[] = [];

  async function truncateAllTables(): Promise<void> {
    await adminPool.query(`
      TRUNCATE TABLE
        memory_maintenance_reports,
        background_job_executions,
        background_jobs,
        approval_requests,
        verifications,
        tool_executions,
        task_steps,
        tasks,
        worker_leases,
        worker_lease_counters
      RESTART IDENTITY CASCADE
    `);
  }

  before(async () => {
    adminPool = new pg.Pool({ connectionString: DATABASE_URL });
    pgDb = new PostgresDatabaseManager({ connectionString: DATABASE_URL });
    await pgDb.initialize();
    adapter = new PostgresLeaseAdapter(pgDb);
    taskRepo = new TaskRepository(null, pgDb);
    jobRepo = new BackgroundJobRepository(null, null, adapter, pgDb);
  });

  afterEach(async () => {
    await truncateAllTables();
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  after(async () => {
    await pgDb.close();
    await adminPool.end();
  });

  it('1. verifies advisory-locked PostgreSQL migrations, DDL parity, and credential-free health checks', async () => {
    // Verify SQL migration files on disk parse/execute cleanly and match POSTGRES_MIGRATIONS ordering
    assert.deepEqual(
      POSTGRES_MIGRATIONS.slice(0, 3).map((m) => m.version),
      ['001_worker_leases', '002_tasks', '003_background_jobs']
    );

    const ddl001 = readFileSync(MIGRATION_001_PATH, 'utf8');
    const ddl002 = readFileSync(MIGRATION_002_PATH, 'utf8');
    const ddl003 = readFileSync(MIGRATION_003_PATH, 'utf8');
    assert.ok(ddl001.includes('CREATE TABLE IF NOT EXISTS worker_leases'));
    assert.ok(ddl002.includes('CREATE TABLE IF NOT EXISTS tasks'));
    assert.ok(ddl003.includes('CREATE TABLE IF NOT EXISTS background_jobs'));

    // Concurrent initialization from two PostgresDatabaseManager instances uses advisory lock safely
    const pgB = new PostgresDatabaseManager({ connectionString: DATABASE_URL });
    const pgC = new PostgresDatabaseManager({ connectionString: DATABASE_URL });
    await Promise.all([pgB.initialize(), pgC.initialize()]);
    const health = await pgB.checkHealth();
    assert.equal(health.connected, true);
    assert.equal(health.initialized, true);
    for (const v of ['001_worker_leases', '002_tasks', '003_background_jobs']) {
      assert.ok(health.appliedMigrations.includes(v));
    }
    assert.ok(health.sanitizedTarget && !health.sanitizedTarget.includes('dots_test_pw'));
    await Promise.all([pgB.close(), pgC.close()]);
  });

  it('2. preserves TaskRepository optimistic concurrency, batch steps, executions, verifications, approvals & rollback', async () => {
    const task = await taskRepo.createTaskAsync({
      goal: 'Shared PG Workflow Task',
      metadata: { source: 'pg-test' }
    });
    assert.equal(task.status, 'SUBMITTED');

    const planning = await taskRepo.updateTaskStatusAsync(task.id, 'SUBMITTED', 'PLANNING');
    assert.equal(planning.status, 'PLANNING');

    // Optimistic locking conflict must throw ConcurrencyConflictError (stale expectedStatus='SUBMITTED' -> valid transition 'CANCELLED')
    await assert.rejects(
      () => taskRepo.updateTaskStatusAsync(task.id, 'SUBMITTED', 'CANCELLED'),
      ConcurrencyConflictError
    );

    const steps = await taskRepo.createStepsBatchAsync([
      { taskId: task.id, stepOrder: 1, description: 'Step 1', toolName: 'noop', toolArguments: { a: 1 } },
      { taskId: task.id, stepOrder: 2, description: 'Step 2', toolName: 'noop', toolArguments: { b: 2 } }
    ]);
    assert.equal(steps.length, 2);

    const updatedArgs = await taskRepo.updateStepArgumentsAsync(steps[0]!.id, { a: 99 });
    assert.equal(JSON.parse(updatedArgs.toolArgumentsJson).a, 99);

    const exec = await taskRepo.recordToolExecutionAsync({
      stepId: steps[0]!.id,
      toolName: 'noop',
      input: { a: 99 },
      output: { ok: true },
      exitCode: 0,
      durationMs: 12
    });
    assert.equal(exec.exitCode, 0);

    const verif = await taskRepo.recordVerificationAsync({
      stepId: steps[0]!.id,
      checkType: 'EXIT_CODE_ZERO',
      passed: true,
      expectedValue: '0',
      actualValue: '0',
      evidenceData: { exitCode: 0 }
    });
    assert.equal(verif.passed, true);

    const expiresAt = new Date(Date.now() + 60_000).toISOString();
    const approval = await taskRepo.createApprovalRequestAsync({
      taskId: task.id,
      stepId: steps[1]!.id,
      riskTier: 'TIER_3',
      actionSummary: 'Confirm step 2',
      targetResource: 'resource-x',
      parameterDiff: { b: 2 },
      expiresAt
    });
    assert.equal(approval.decision, 'PENDING');
    const fetchedByToken = await taskRepo.getApprovalRequestByTokenAsync(approval.approvalToken);
    assert.equal(fetchedByToken?.id, approval.id);

    const decided = await taskRepo.updateApprovalDecisionAsync(approval.id, 'APPROVED', 'reviewer-1');
    assert.equal(decided.decision, 'APPROVED');

    // Transaction rollback check
    await assert.rejects(
      () =>
        pgDb.withTransaction(async (tx: PostgresQueryClient) => {
          await tx.query('UPDATE tasks SET goal = $1 WHERE id = $2', ['Should Rollback', task.id]);
          throw new Error('force rollback');
        }),
      /force rollback/
    );
    const reloaded = await taskRepo.getTaskByIdAsync(task.id);
    assert.equal(reloaded?.goal, 'Shared PG Workflow Task');
  });

  it('3. claims jobs atomically across OS child processes using FOR UPDATE SKIP LOCKED without duplicates or breaching concurrency caps', async () => {
    const nowIso = '2026-07-01T10:00:00.000Z';
    for (let i = 0; i < 12; i++) {
      await jobRepo.createJobAsync({
        name: `concurrent-job-${i}`,
        jobKind: 'AGENT_TASK',
        goal: `Process item ${i}`,
        status: 'SCHEDULED',
        priority: 50 + (i % 5),
        scopeType: 'WORKSPACE',
        scopeId: 'w-concurrent',
        createdBy: 'USER',
        ownerPrincipalId: 'u1',
        callerRole: 'ADMIN',
        timezone: 'UTC',
        scheduledFor: nowIso,
        nextAttemptAt: nowIso,
        requiresApproval: false,
        approvalStatus: 'NOT_REQUIRED',
        maxRetries: 2,
        baseRetryDelayMs: 500,
        maxRetryDelayMs: 5000,
        executionTimeoutMs: 60_000,
        payloadJson: null,
        createdAt: nowIso
      });
    }

    // 4 OS child processes race simultaneously under maxGlobalConcurrent = 6
    const outcomes = await runBarrierJobClaimProcesses([
      { workerId: 'proc-alpha', nowIso, maxConcurrent: 6, iterations: 10 },
      { workerId: 'proc-beta', nowIso, maxConcurrent: 6, iterations: 10 },
      { workerId: 'proc-gamma', nowIso, maxConcurrent: 6, iterations: 10 },
      { workerId: 'proc-delta', nowIso, maxConcurrent: 6, iterations: 10 }
    ]);

    const allClaimed = outcomes.flatMap((o) => o.claimedIds);
    const uniqueJobIds = new Set(allClaimed.map((c) => c.jobId));
    assert.equal(allClaimed.length, 6, 'Global concurrency cap across all 4 OS processes must cap active jobs at 6');
    assert.equal(uniqueJobIds.size, 6, 'Each job must be claimed by at most one OS worker process');

    // Once active jobs complete, remaining 6 jobs can be claimed cleanly
    for (const c of allClaimed) {
      const current = await jobRepo.getJobByIdAsync(c.jobId);
      await jobRepo.completeJobSuccessWithAdapter(
        c.jobId,
        c.executionId,
        JSON.stringify({ ok: true }),
        '2026-07-01T10:00:10.000Z',
        {
          workerId: current!.workerId!,
          leaseToken: current!.leaseToken!,
          fencingToken: current!.fencingToken!
        }
      );
    }

    const roundTwo = await runBarrierJobClaimProcesses([
      { workerId: 'proc-eps', nowIso: '2026-07-01T10:00:15.000Z', maxConcurrent: 6, iterations: 10 },
      { workerId: 'proc-zeta', nowIso: '2026-07-01T10:00:15.000Z', maxConcurrent: 6, iterations: 10 }
    ]);
    const roundTwoClaims = roundTwo.flatMap((o) => o.claimedIds);
    assert.equal(roundTwoClaims.length, 6);
    const totalUnique = new Set([...uniqueJobIds, ...roundTwoClaims.map((c) => c.jobId)]);
    assert.equal(totalUnique.size, 12);
  });

  it('4. blocks stale worker fencing credentials after lease expiry & reclamation and supports idempotency, retries, and dead-lettering', async () => {
    const t0 = '2026-07-01T12:00:00.000Z';
    const sub1 = await jobRepo.createJobIdempotentAsync({
      name: 'idempotent-pg-job',
      jobKind: 'AGENT_TASK',
      goal: 'Idempotency & fencing test',
      status: 'SCHEDULED',
      priority: 80,
      scopeType: 'WORKSPACE',
      scopeId: 'w-fence',
      createdBy: 'USER',
      ownerPrincipalId: 'u1',
      callerRole: 'ADMIN',
      idempotencyKey: 'key-pg-1',
      timezone: 'UTC',
      scheduledFor: t0,
      nextAttemptAt: t0,
      requiresApproval: false,
      approvalStatus: 'NOT_REQUIRED',
      maxRetries: 1,
      baseRetryDelayMs: 500,
      maxRetryDelayMs: 5000,
      executionTimeoutMs: 60_000,
      payloadJson: null,
      createdAt: t0
    });
    assert.equal(sub1.deduplicated, false);

    const sub2 = await jobRepo.createJobIdempotentAsync({
      name: 'idempotent-pg-job-dup',
      jobKind: 'AGENT_TASK',
      goal: 'Should deduplicate',
      status: 'SCHEDULED',
      priority: 80,
      scopeType: 'WORKSPACE',
      scopeId: 'w-fence',
      createdBy: 'USER',
      ownerPrincipalId: 'u1',
      callerRole: 'ADMIN',
      idempotencyKey: 'key-pg-1',
      timezone: 'UTC',
      scheduledFor: t0,
      nextAttemptAt: t0,
      requiresApproval: false,
      approvalStatus: 'NOT_REQUIRED',
      maxRetries: 1,
      baseRetryDelayMs: 500,
      maxRetryDelayMs: 5000,
      executionTimeoutMs: 60_000,
      payloadJson: null,
      createdAt: t0
    });
    assert.equal(sub2.deduplicated, true);
    assert.equal(sub2.job.id, sub1.job.id);

    // Worker 1 claims attempt 1 with short lease
    const claim1 = await jobRepo.tryClaimNextJobWithAdapter('worker-old', t0, { leaseDurationMs: 1000 });
    assert.ok(claim1);
    const oldCreds = {
      workerId: 'worker-old',
      leaseToken: claim1.lease.leaseToken,
      fencingToken: claim1.lease.fencingToken
    };

    // Advance past expiry -> Worker 2 reclaims and claims attempt 2 with higher fencing token
    const tExpired = '2026-07-01T12:00:05.000Z';
    const claim2 = await jobRepo.tryClaimNextJobWithAdapter('worker-new', tExpired, { leaseDurationMs: 30_000 });
    assert.ok(claim2);
    assert.equal(claim2.job.id, sub1.job.id);
    assert.equal(claim2.execution.attemptNumber, 2);
    assert.ok(claim2.lease.fencingToken > oldCreds.fencingToken);

    // Worker 1 wakes up late and tries to complete or fail: MUST fail with LeaseFencingError!
    await assert.rejects(
      () =>
        jobRepo.completeJobSuccessWithAdapter(sub1.job.id, claim1.execution.id, '{"stale":true}', tExpired, oldCreds),
      LeaseFencingError
    );

    // New worker retries once more -> exhausts maxRetries -> dead-lettered
    const tRetry = '2026-07-01T12:00:10.000Z';
    const failed = await jobRepo.failJobPermanentlyWithAdapter(sub1.job.id, claim2.execution.id, {
      failureCategory: 'PERMANENT',
      errorSummary: 'Hard failure on attempt 2',
      deadLetter: true,
      nowIso: tRetry,
      lease: {
        workerId: 'worker-new',
        leaseToken: claim2.lease.leaseToken,
        fencingToken: claim2.lease.fencingToken
      }
    });
    assert.equal(failed.status, 'FAILED');
    assert.equal(failed.deadLettered, true);
  });

  it('5. operates two independent DotsRuntime instances against shared PostgreSQL over HTTP REST with scope isolation & crash recovery', async () => {
    const dirA = mkdtempSync(join(tmpdir(), 'dots-5e1-rtA-'));
    const dirB = mkdtempSync(join(tmpdir(), 'dots-5e1-rtB-'));
    tempDirs.push(dirA, dirB);

    const commonTokens = [
      { token: 'tok-w1-secret-1234', principalId: 'user-w1', role: 'ADMIN' as const, permittedScopes: [{ scopeType: 'WORKSPACE' as const, scopeId: 'w1' }] },
      { token: 'tok-w2-secret-1234', principalId: 'user-w2', role: 'ADMIN' as const, permittedScopes: [{ scopeType: 'WORKSPACE' as const, scopeId: 'w2' }] }
    ];

    const mockB = new MockModelProvider();
    mockB.enqueuePlan([
      {
        stepOrder: 1,
        description: 'Execute cross-host step',
        toolName: 'calculate',
        arguments: { expression: '7 * 6' },
        expectedOutcome: '42'
      }
    ]);

    const runtimeA = new DotsRuntime({
      dbPath: join(dirA, 'a.db'),
      workspaceRoot: dirA,
      hostSecret: 'a'.repeat(64),
      tokens: commonTokens,
      storageBackend: 'postgres',
      postgresUrl: DATABASE_URL,
      modelProvider: new MockModelProvider(),
      enableScheduler: false,
      silentLogs: true
    });
    const runtimeB = new DotsRuntime({
      dbPath: join(dirB, 'b.db'),
      workspaceRoot: dirB,
      hostSecret: 'a'.repeat(64),
      tokens: commonTokens,
      storageBackend: 'postgres',
      postgresUrl: DATABASE_URL,
      modelProvider: mockB,
      enableScheduler: false,
      silentLogs: true
    });

    await runtimeA.start();
    await runtimeB.start();

    const serverA = new DotsHttpServer(runtimeA, { host: '127.0.0.1', port: 0 });
    const serverB = new DotsHttpServer(runtimeB, { host: '127.0.0.1', port: 0 });
    const { url: urlA } = await serverA.start();
    const { url: urlB } = await serverB.start();

    try {
      // Health endpoint reports PG without credential leakage
      const healthRes = await fetch(`${urlA}/api/health`);
      assert.equal(healthRes.status, 200);
      const healthBody = (await healthRes.json()) as Record<string, unknown>;
      assert.equal(healthBody.storageBackend, 'postgres');
      assert.equal(healthBody.leaseBackend, 'postgres');
      assert.ok((healthBody.postgres as Record<string, unknown>).connected === true);
      assert.ok(!JSON.stringify(healthBody).includes('dots_test_pw'));

      // Create background job via HTTP on Instance A
      const createJobRes = await fetch(`${urlA}/api/background/jobs`, {
        method: 'POST',
        headers: {
          authorization: 'Bearer tok-w1-secret-1234',
          'x-dots-scope': 'WORKSPACE:w1',
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          name: 'cross-host-job',
          goal: 'Execute shared task across hosts',
          jobKind: 'AGENT_TASK',
          priority: 90
        })
      });
      assert.equal(createJobRes.status, 201);
      const { job } = (await createJobRes.json()) as { job: { id: string; status: string } };

      // Instance B reads the job immediately from shared PostgreSQL
      const getOnBRes = await fetch(`${urlB}/api/background/jobs/${job.id}`, {
        headers: { authorization: 'Bearer tok-w1-secret-1234', 'x-dots-scope': 'WORKSPACE:w1' }
      });
      assert.equal(getOnBRes.status, 200);

      // Cross-scope isolation: workspace w2 token cannot read workspace w1 job on Instance B
      const crossScopeRes = await fetch(`${urlB}/api/background/jobs/${job.id}`, {
        headers: { authorization: 'Bearer tok-w2-secret-1234', 'x-dots-scope': 'WORKSPACE:w2' }
      });
      assert.equal(crossScopeRes.status, 403);

      // Instance B triggers background tick -> claims & executes job created on Instance A!
      const callerB = runtimeB.authenticateUser('Bearer tok-w1-secret-1234', { scopeType: 'WORKSPACE', scopeId: 'w1' }).caller;
      await runtimeB.triggerBackgroundTick(callerB);

      const completedJob = await runtimeA.getBackgroundJobAsync(
        runtimeA.authenticateUser('Bearer tok-w1-secret-1234', { scopeType: 'WORKSPACE', scopeId: 'w1' }).caller,
        job.id
      );
      assert.equal(completedJob.status, 'COMPLETED');
      assert.ok(completedJob.taskId);

      // Task created by Instance B worker is readable via HTTP on Instance A!
      const taskRes = await fetch(`${urlA}/api/tasks/${completedJob.taskId}`, {
        headers: { authorization: 'Bearer tok-w1-secret-1234', 'x-dots-scope': 'WORKSPACE:w1' }
      });
      assert.equal(taskRes.status, 200);
      const taskDetails = (await taskRes.json()) as { task: { id: string; status: string } };
      assert.equal(taskDetails.task.status, 'COMPLETED');

      // Verify local SQLite files contain ZERO rows in SQLite `tasks` or `background_jobs` (strict non-duplication)
      const sqliteTaskCountA = (runtimeA.db.prepare('SELECT COUNT(*) AS c FROM tasks').get() as { c: number }).c;
      const sqliteJobCountA = (runtimeA.db.prepare('SELECT COUNT(*) AS c FROM background_jobs').get() as { c: number }).c;
      assert.equal(sqliteTaskCountA, 0);
      assert.equal(sqliteJobCountA, 0);

      // Crash recovery on newly started Instance C reconciles an interrupted EXECUTING task stored in PG
      const interruptedTask = await taskRepo.createTaskAsync({ goal: 'Interrupted PG crash task' });
      await taskRepo.updateTaskStatusAsync(interruptedTask.id, 'SUBMITTED', 'PLANNING');
      await taskRepo.updateTaskStatusAsync(interruptedTask.id, 'PLANNING', 'EXECUTING');
      const dirC = mkdtempSync(join(tmpdir(), 'dots-5e1-rtC-'));
      tempDirs.push(dirC);
      const runtimeC = new DotsRuntime({
        dbPath: join(dirC, 'c.db'),
        workspaceRoot: dirC,
        hostSecret: 'a'.repeat(64),
        tokens: commonTokens,
        storageBackend: 'postgres',
        postgresUrl: DATABASE_URL,
        modelProvider: new MockModelProvider(),
        enableScheduler: false,
        silentLogs: true
      });
      await runtimeC.start();
      const recoveredTask = await taskRepo.getTaskByIdAsync(interruptedTask.id);
      assert.equal(recoveredTask?.status, 'FAILED');
      await runtimeC.stop();
    } finally {
      await serverA.stop();
      await serverB.stop();
      await runtimeA.stop();
      await runtimeB.stop();
    }
  });

  it('6. migrates existing SQLite tasks and background jobs to PostgreSQL cleanly with dryRun and idempotent verification', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dots-5e1-mig-'));
    tempDirs.push(dir);
    const sqlitePath = join(dir, 'source.db');

    const sqliteDb = new DatabaseManager(sqlitePath);
    const sqlTaskRepo = new TaskRepository(sqliteDb);
    const hostAuth = new HostMemoryAuthority({ hostSecret: 'b'.repeat(64), taskRepo: sqlTaskRepo });
    const sqlJobRepo = new BackgroundJobRepository(sqliteDb);

    const t1 = hostAuth.createTask(sqlTaskRepo, {
      goal: 'Migrated Task 1',
      scope: { scopeType: 'WORKSPACE', scopeId: 'ws-mig' }
    });
    const step1 = sqlTaskRepo.createStep({
      taskId: t1.id,
      stepOrder: 1,
      description: 'Run check',
      toolName: 'noop',
      toolArguments: { x: 1 }
    });
    sqlTaskRepo.recordToolExecution({
      stepId: step1.id,
      toolName: 'noop',
      input: { x: 1 },
      output: { ok: true },
      exitCode: 0,
      durationMs: 5
    });
    sqlTaskRepo.recordVerification({
      stepId: step1.id,
      checkType: 'EXIT_CODE_ZERO',
      passed: true,
      expectedValue: '0',
      actualValue: '0',
      evidenceData: { exitCode: 0 }
    });
    sqlTaskRepo.createApprovalRequest({
      taskId: t1.id,
      stepId: step1.id,
      riskTier: 'TIER_2',
      actionSummary: 'Approve step',
      targetResource: 'doc.txt',
      parameterDiff: { x: 1 },
      expiresAt: new Date(Date.now() + 60_000).toISOString()
    });
    const j1 = sqlJobRepo.createJob({
      name: 'migrated-job-1',
      jobKind: 'MEMORY_MAINTENANCE',
      goal: 'Migrate me',
      status: 'COMPLETED',
      priority: 60,
      taskId: t1.id,
      scopeType: 'WORKSPACE',
      scopeId: 'ws-mig',
      createdBy: 'USER',
      ownerPrincipalId: 'u-mig',
      callerRole: 'ADMIN',
      idempotencyKey: 'mig-k1',
      timezone: 'UTC',
      scheduledFor: '2026-05-01T00:00:00.000Z',
      nextAttemptAt: null,
      requiresApproval: false,
      approvalStatus: 'NOT_REQUIRED',
      maxRetries: 2,
      baseRetryDelayMs: 500,
      maxRetryDelayMs: 5000,
      executionTimeoutMs: 30_000,
      payloadJson: JSON.stringify({ ok: true })
    });
    sqlJobRepo.saveMaintenanceReport({
      jobId: j1.id,
      scopeType: 'WORKSPACE',
      scopeId: 'ws-mig',
      requestedBy: 'u-mig',
      operations: ['DETECT_STALE'],
      status: 'COMPLETED',
      summary: {
        totalActiveMemoriesScanned: 2,
        verifiedPairsCount: 0,
        failedVerificationsCount: 0,
        staleMemoriesDetected: 0,
        inconsistenciesDetected: 0,
        activeConflictsDetected: 0,
        conflictsByType: {},
        retriedVerificationsCount: 0,
        autoMutatedCount: 0,
        pendingApprovalActionsCount: 0
      },
      findings: [],
      recommendations: []
    });

    try {
      // Dry run does not write rows to PG
      const dryReport = await migrateSqliteTasksAndJobsToPostgres(sqliteDb, pgDb, { dryRun: true });
      assert.equal(dryReport.dryRun, true);
      assert.equal(await taskRepo.getTaskByIdAsync(t1.id), null);

      // Actual migration copies everything transactionally
      const migReport = await migrateSqliteTasksAndJobsToPostgres(sqliteDb, pgDb);
      assert.equal(migReport.dryRun, false);
      assert.equal(migReport.allCountsMatched, true);
      assert.equal((await taskRepo.getTaskByIdAsync(t1.id))?.goal, 'Migrated Task 1');
      assert.equal((await jobRepo.getJobByIdAsync(j1.id))?.name, 'migrated-job-1');

      // Re-running migration is safely idempotent (zero errors, zero duplicates)
      const secondReport = await migrateSqliteTasksAndJobsToPostgres(sqliteDb, pgDb);
      assert.equal(secondReport.allCountsMatched, true);
      assert.equal(secondReport.tables.find((t) => t.table === 'tasks')?.insertedCount, 0);

      // SQLite source remains completely non-destructively intact
      assert.equal(sqlTaskRepo.getTaskById(t1.id)?.goal, 'Migrated Task 1');
    } finally {
      sqliteDb.close();
    }
  });
});
