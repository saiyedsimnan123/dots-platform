import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import pg from 'pg';
import {
  AgentRegistry,
  ApprovalBroker,
  AuditRepository,
  BackgroundJobRepository,
  BudgetExceededError,
  ConversationRepository,
  ConversationScopeViolationError,
  ConversationService,
  DatabaseManager,
  DotsHttpServer,
  DotsRuntime,
  EmbeddingJobRepository,
  EventJournalRepository,
  MemoryEmbeddingRepository,
  MemoryRemediationService,
  MemoryRepository,
  MemoryService,
  MockModelProvider,
  POSTGRES_MIGRATIONS,
  PolicyEngine,
  PostgresDatabaseManager,
  PostgresLeaseAdapter,
  RemediationConflictError,
  RemediationRepository,
  ScheduleRepository,
  SecurityViolationError,
  TaskCoordinator,
  TaskRepository,
  TaskScheduler,
  TokenBudgetTracker,
  ToolRegistry,
  VerificationEngine,
  createNodePgExecutor,
  migrateSqliteToPostgres,
  runCli,
  type CallerContext
} from '../../src/index.ts';
import { HostMemoryAuthority } from '../../src/security/host-authority.ts';

const DATABASE_URL = process.env.DATABASE_URL ?? process.env.DOTS_TEST_POSTGRES_URL;
if (!DATABASE_URL || DATABASE_URL.trim() === '') {
  throw new Error(
    'DATABASE_URL (or DOTS_TEST_POSTGRES_URL) must be set to a live PostgreSQL instance to run tests/postgres/.'
  );
}

const WS_ALPHA_TOKEN = 'ws-alpha-admin-pg-5e4-token';

function createCallers(taskRepo: TaskRepository) {
  const scopeAlpha = { scopeType: 'WORKSPACE' as const, scopeId: 'ws-alpha' };
  const scopeBeta = { scopeType: 'WORKSPACE' as const, scopeId: 'ws-beta' };
  const identityProvider = {
    authenticate(credentials: unknown) {
      if (credentials === 'token-alice') {
        return {
          principalId: 'alice-admin',
          role: 'ADMIN' as const,
          permittedScopes: [scopeAlpha]
        };
      }
      if (credentials === 'token-bob') {
        return {
          principalId: 'bob-admin',
          role: 'ADMIN' as const,
          permittedScopes: [scopeBeta]
        };
      }
      return null;
    }
  };
  const hostAuthority = new HostMemoryAuthority({
    hostSecret: 'phase-5e4-pg-host-secret',
    taskRepo,
    identityProvider
  });
  const alphaCaller: CallerContext = hostAuthority.authorizer.authorizeUser({
    credentials: 'token-alice',
    requestedScope: scopeAlpha
  });
  const betaCaller: CallerContext = hostAuthority.authorizer.authorizeUser({
    credentials: 'token-bob',
    requestedScope: scopeBeta
  });
  return { hostAuthority, authorizer: hostAuthority.authorizer, alphaCaller, betaCaller };
}

describe('Phase 5E.4: Remaining Shared PostgreSQL Persistence (Real PostgreSQL 17)', () => {
  let adminPool: pg.Pool;
  let pgDb: PostgresDatabaseManager;
  const tempDirs: string[] = [];

  async function truncateAllTables(): Promise<void> {
    await adminPool.query(`
      TRUNCATE TABLE
        remediation_maintenance_runs,
        remediation_policy_events,
        remediation_approval_policies,
        memory_remediation_events,
        remediation_approvals,
        memory_remediation_proposals,
        proactive_scan_runs,
        schedule_occurrences,
        schedules,
        conversation_messages,
        conversations,
        token_usages,
        audit_events,
        claim_evidence_verifications,
        claim_evidence_associations,
        memory_claim_links,
        memory_claims,
        memory_evidence,
        embedding_jobs,
        memory_embeddings,
        memory_task_injections,
        memories,
        runtime_event_journal_meta,
        runtime_event_journal,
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
    await truncateAllTables();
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

  it('1. AuditRepository preserves append-only SHA-256 digests and deterministic equal-ms seq order across instances', async () => {
    const taskRepo = new TaskRepository(null, pgDb);
    const auditRepoA = new AuditRepository(null, pgDb);
    const auditRepoB = new AuditRepository(null, pgDb);

    const task = await taskRepo.createTaskAsync({ goal: 'Audit immutability check' });
    for (let i = 0; i < 6; i++) {
      const target = i % 2 === 0 ? auditRepoA : auditRepoB;
      await target.appendEventAsync({
        taskId: task.id,
        eventType: 'MEMORY_CREATED',
        actor: 'AGENT',
        details: {
          ordinal: i,
          memoryId: `mem-${i}`,
          scopeType: 'WORKSPACE',
          scopeId: 'ws-alpha',
          content: 'raw-secret-memory-content-must-strip'
        }
      });
    }

    const fromA = await auditRepoA.getEventsByTaskIdAsync(task.id);
    const fromB = await auditRepoB.getEventsByTaskIdAsync(task.id);
    assert.equal(fromA.length, 6);
    assert.deepEqual(fromA, fromB);
    assert.deepEqual(
      fromA.map((e) => (JSON.parse(e.detailsJson) as { memoryId: string }).memoryId),
      ['mem-0', 'mem-1', 'mem-2', 'mem-3', 'mem-4', 'mem-5']
    );
    assert.ok(fromA.every((e) => /^[0-9a-f]{64}$/.test(e.payloadHash)));
    assert.ok(!fromA[0]!.detailsJson.includes('raw-secret-memory-content-must-strip'));
  });

  it('2. TokenBudgetTracker enforces advisory-locked concurrent ceiling without budget overshoot', async () => {
    const taskRepo = new TaskRepository(null, pgDb);
    const task = await taskRepo.createTaskAsync({ goal: 'Concurrent budget ceiling' });

    const trackers = Array.from({ length: 6 }, () => new TokenBudgetTracker({
      postgresDb: pgDb,
      maxCostPerTaskUsd: 0.10,
      maxTokensPerTask: 1000
    }));

    const results = await Promise.allSettled(
      trackers.map((t, i) =>
        t.recordUsageAsync(task.id, 'mock', `model-${i}`, {
          promptTokens: 100,
          completionTokens: 50,
          totalTokens: 150,
          estimatedCostUsd: 0.04
        })
      )
    );

    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    // Max cost = 0.10 and each charge = 0.04 -> strictly at most 2 can succeed (0.08 <= 0.10; 3rd would be 0.12)
    assert.equal(fulfilled.length, 2);
    assert.equal(rejected.length, 4);
    assert.ok(rejected.every((r) => r.reason instanceof BudgetExceededError));

    const freshReader = new TokenBudgetTracker({ postgresDb: pgDb });
    const summary = await freshReader.getUsageForTaskAsync(task.id);
    assert.ok(Math.abs(summary.totalCostUsd - 0.08) < 1e-9);
    assert.equal(summary.totalTokens, 300);
  });

  it('3. ConversationRepository & ConversationService share turns across instances, idempotency, and scope isolation', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dots-5e4-conv-'));
    tempDirs.push(dir);

    const makeStack = () => {
      const taskRepo = new TaskRepository(null, pgDb);
      const auditRepo = new AuditRepository(null, pgDb);
      const convRepo = new ConversationRepository(null, pgDb);
      const { hostAuthority, authorizer, alphaCaller, betaCaller } = createCallers(taskRepo);
      const modelProvider = new MockModelProvider();
      const budgetTracker = new TokenBudgetTracker({ postgresDb: pgDb });
      const coordinator = new TaskCoordinator({
        taskRepo,
        auditRepo,
        modelProvider,
        toolRegistry: new ToolRegistry(),
        policyEngine: new PolicyEngine({ workspaceRoot: dir }),
        approvalBroker: new ApprovalBroker(taskRepo, auditRepo),
        verifier: new VerificationEngine(),
        budgetTracker,
        workspaceRoot: dir,
        hostAuthority,
        authorizer,
        agentRegistry: new AgentRegistry()
      });
      const convService = new ConversationService({
        conversationRepo: convRepo,
        modelProvider,
        agentRegistry: new AgentRegistry(),
        coordinator,
        authorizer,
        hostAuthority
      });
      return { convRepo, convService, alphaCaller, betaCaller };
    };

    const nodeA = makeStack();
    const nodeB = makeStack();

    const created = await nodeA.convService.createConversationAsync(nodeA.alphaCaller, {
      title: 'Shared PG Conversation'
    });
    const loadedFromB = await nodeB.convService.getConversationAsync(nodeB.alphaCaller, created.id);
    assert.equal(loadedFromB.title, 'Shared PG Conversation');

    await assert.rejects(
      () => nodeB.convService.getConversationAsync(nodeB.betaCaller, created.id),
      ConversationScopeViolationError
    );

    const turn1 = await nodeA.convService.sendMessage(nodeA.alphaCaller, created.id, {
      content: 'First question from host A',
      clientMessageId: 'idem-turn-1'
    });
    // Retry same clientMessageId via host B
    const retryTurn1 = await nodeB.convService.sendMessage(nodeB.alphaCaller, created.id, {
      content: 'First question from host A',
      clientMessageId: 'idem-turn-1'
    });
    assert.equal(retryTurn1.userMessage.id, turn1.userMessage.id);

    const turn2 = await nodeB.convService.sendMessage(nodeB.alphaCaller, created.id, {
      content: 'Second question from host B'
    });
    assert.ok(turn2.assistantMessage);

    const ascMsgs = await nodeA.convService.getMessagesAsync(nodeA.alphaCaller, created.id, { order: 'ASC' });
    const descMsgs = await nodeB.convService.getMessagesAsync(nodeB.alphaCaller, created.id, { order: 'DESC' });
    assert.equal(ascMsgs.total, 4);
    assert.deepEqual(
      ascMsgs.messages.map((m) => m.id).reverse(),
      descMsgs.messages.map((m) => m.id)
    );

    const deleted = await nodeB.convService.deleteConversationAsync(nodeB.alphaCaller, created.id);
    assert.equal(deleted, true);
    const remainingMsgs = await nodeA.convRepo.listMessagesAsync(created.id);
    assert.equal(remainingMsgs.total, 0);
  });

  it('4. ScheduleRepository & TaskScheduler prevent duplicate claims under multi-instance contention and support full lifecycle', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dots-5e4-sched-'));
    tempDirs.push(dir);

    const makeScheduler = () => {
      const taskRepo = new TaskRepository(null, pgDb);
      const auditRepo = new AuditRepository(null, pgDb);
      const scheduleRepo = new ScheduleRepository(null, pgDb);
      const leaseAdapter = new PostgresLeaseAdapter(pgDb);
      const { hostAuthority, authorizer, alphaCaller, betaCaller } = createCallers(taskRepo);
      const coordinator = new TaskCoordinator({
        taskRepo,
        auditRepo,
        modelProvider: new MockModelProvider(),
        toolRegistry: new ToolRegistry(),
        policyEngine: new PolicyEngine({ workspaceRoot: dir }),
        approvalBroker: new ApprovalBroker(taskRepo, auditRepo),
        verifier: new VerificationEngine(),
        budgetTracker: new TokenBudgetTracker({ postgresDb: pgDb }),
        workspaceRoot: dir,
        hostAuthority,
        authorizer,
        agentRegistry: new AgentRegistry()
      });
      const scheduler = new TaskScheduler({
        scheduleRepo,
        taskRepo,
        auditRepo,
        coordinator,
        authorizer,
        hostAuthority,
        leaseAdapter
      });
      return { scheduler, scheduleRepo, alphaCaller, betaCaller };
    };

    const node1 = makeScheduler();
    const node2 = makeScheduler();

    const startIso = new Date('2026-06-01T12:00:00.000Z').toISOString();
    const sched = await node1.scheduler.createScheduleAsync(node1.alphaCaller, {
      name: 'PG Interval Job',
      goal: 'Run periodic verification',
      scheduleType: 'INTERVAL',
      intervalMs: 60_000,
      startAt: startIso
    });

    // Competing tryClaimOccurrenceAsync for identical slot
    const [c1, c2] = await Promise.all([
      node1.scheduleRepo.tryClaimOccurrenceAsync({
        scheduleId: sched.id,
        occurrenceKey: `slot:${startIso}`,
        scheduledFor: startIso,
        claimedAt: startIso
      }),
      node2.scheduleRepo.tryClaimOccurrenceAsync({
        scheduleId: sched.id,
        occurrenceKey: `slot:${startIso}`,
        scheduledFor: startIso,
        claimedAt: startIso
      })
    ]);
    assert.equal(Number(c1.claimed) + Number(c2.claimed), 1);

    const paused = await node2.scheduler.pauseScheduleAsync(node2.alphaCaller, sched.id, 'Maintenance pause');
    assert.equal(paused.status, 'PAUSED');
    const resumed = await node1.scheduler.resumeScheduleAsync(node1.alphaCaller, sched.id, new Date(startIso));
    assert.equal(resumed.status, 'ACTIVE');

    await assert.rejects(
      () => node2.scheduler.getScheduleAsync(node2.betaCaller, sched.id),
      SecurityViolationError
    );

    const cancelled = await node2.scheduler.cancelScheduleAsync(node2.alphaCaller, sched.id);
    assert.equal(cancelled.status, 'CANCELLED');
    const occs = await node1.scheduler.listOccurrencesAsync(node1.alphaCaller, sched.id);
    assert.equal(occs.length, 1);
    assert.equal(occs[0]!.status, 'CANCELLED');
  });

  it('5. RemediationRepository & MemoryRemediationService enforce HMAC approval, FOR UPDATE execution, expiry, policy & metrics', async () => {
    const taskRepo = new TaskRepository(null, pgDb);
    const auditRepo = new AuditRepository(null, pgDb);
    const memRepo = new MemoryRepository(null, pgDb);
    const remRepo = new RemediationRepository(null, 'phase-5e4-rem-secret', pgDb);
    const leaseAdapter = new PostgresLeaseAdapter(pgDb);
    const bgJobRepo = new BackgroundJobRepository(null, null, leaseAdapter, pgDb);
    const { hostAuthority, authorizer, alphaCaller, betaCaller } = createCallers(taskRepo);

    const memService = new MemoryService({
      memoryRepo: memRepo,
      auditRepo,
      taskRepo,
      authorizer,
      hostAuthority
    });
    const remService = new MemoryRemediationService({
      memoryService: memService,
      memoryRepo: memRepo,
      remediationRepo: remRepo,
      backgroundJobRepo: bgJobRepo,
      auditRepo,
      taskRepo,
      authorizer,
      hostAuthority,
      leaseAdapter
    });

    const mem = await memService.createMemoryAsync(alphaCaller, {
      category: 'PROJECT_FACT',
      scopeType: 'WORKSPACE',
      scopeId: 'ws-alpha',
      key: 'remed-pg-target',
      content: 'Outdated deployment setting requiring stale flag'
    });

    const updatedPolicy = await remService.updateApprovalPolicyAsync(alphaCaller, 'alice-admin', {
      maxPendingProposals: 50,
      requireReasonOnApprove: true,
      reason: 'Strict approval auditing'
    });
    assert.equal(updatedPolicy.policy.maxPendingProposals, 50);
    const hist = await remService.listApprovalPolicyHistoryAsync(alphaCaller);
    assert.equal(hist.length, 1);

    const created = await remService.createProposalAsync(alphaCaller, {
      targetMemoryId: mem.id,
      findingType: 'STALE_MEMORY',
      actionType: 'MARK_POTENTIALLY_STALE',
      reason: 'Memory age exceeds threshold',
      severity: 'MEDIUM',
      dedupKey: `stale:${mem.id}:v1`
    });
    assert.equal(created.deduplicated, false);

    // Cross-scope approval blocked
    await assert.rejects(
      () => remService.getProposalAsync(betaCaller, created.proposal.id),
      SecurityViolationError
    );

    const approved = await remService.approveProposalAsync(alphaCaller, 'alice-admin', created.proposal.id, 'APPROVED', {
      reason: 'Approved for stale flag',
      enqueueExecution: false
    });
    assert.equal(approved.proposal.status, 'APPROVED');

    // Race two workers trying to execute the single approved proposal -> FOR UPDATE yields strictly 1 winner
    const [execA, execB] = await Promise.allSettled([
      remService.executeApprovedRemediation(created.proposal.id, { workerId: 'worker-a' }),
      remService.executeApprovedRemediation(created.proposal.id, { workerId: 'worker-b' })
    ]);
    const won = [execA, execB].filter((r) => r.status === 'fulfilled');
    const lost = [execA, execB].filter((r) => r.status === 'rejected');
    assert.equal(won.length, 1);
    assert.equal(lost.length, 1);
    assert.ok(lost[0]!.reason instanceof RemediationConflictError);
    assert.equal(won[0]!.value.status, 'COMPLETED');

    // Record a WORKER_LEASE_FENCING_REJECTED audit event to verify jsonb query in getMetricsAsync
    const schedTask = await taskRepo.createTaskAsync({ goal: 'Lease loss anchor for metrics' });
    await auditRepo.appendEventAsync({
      taskId: schedTask.id,
      eventType: 'WORKER_LEASE_FENCING_REJECTED',
      actor: 'SYSTEM',
      details: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha', scheduleId: 'sched-metrics' }
    });

    const metrics = await remService.getMetricsAsync(alphaCaller);
    assert.equal(metrics.completedRemediations, 1);
    assert.equal(metrics.leaseLosses, 1);
  });

  it('6. boots DotsRuntime in postgres mode with HTTP + CLI writing zero rows to SQLite across all tables', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dots-5e4-e2e-'));
    tempDirs.push(dir);
    const pool = new pg.Pool({ connectionString: DATABASE_URL });
    const runtime = new DotsRuntime({
      dbPath: join(dir, 'runtime-pg-only.db'),
      workspaceRoot: dir,
      storageBackend: 'postgres',
      leaseBackend: 'postgres',
      postgresUrl: DATABASE_URL,
      postgresExecutor: createNodePgExecutor(pool),
      host: '127.0.0.1',
      port: 0,
      silentLogs: true,
      enableScheduler: false,
      modelProvider: new MockModelProvider(),
      tokens: [
        { token: WS_ALPHA_TOKEN, principalId: 'alice-admin', role: 'ADMIN', permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-alpha' }] }
      ]
    });
    const server = new DotsHttpServer(runtime, { host: '127.0.0.1', port: 0 });

    try {
      await runtime.start();
      const health = await runtime.checkHealthAsync();
      const pgHealth = health.postgres as { connected: boolean; appliedMigrations: string[] };
      assert.equal(pgHealth.connected, true);
      assert.ok(pgHealth.appliedMigrations.length >= 7);
      assert.ok(pgHealth.appliedMigrations.includes('006_audit_budget_conversations'));
      assert.ok(pgHealth.appliedMigrations.includes('007_schedules_and_remediation'));

      const started = await server.start();
      const baseUrl = `http://127.0.0.1:${started.port}`;
      const headers = {
        Authorization: `Bearer ${WS_ALPHA_TOKEN}`,
        'Content-Type': 'application/json'
      };

      // HTTP conversation + send message (writes conversations, conversation_messages, tasks, audit_events, token_usages)
      const convRes = await fetch(`${baseUrl}/api/conversations`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ title: 'PG HTTP Conversation' })
      });
      assert.equal(convRes.status, 201);
      const { conversation } = (await convRes.json()) as { conversation: { id: string } };

      const msgRes = await fetch(`${baseUrl}/api/conversations/${conversation.id}/messages`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ content: 'Hello PG runtime' })
      });
      assert.equal(msgRes.status, 200);

      // HTTP schedule create + pause
      const schedRes = await fetch(`${baseUrl}/api/schedules`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: 'PG HTTP Schedule',
          goal: 'Check PG schedule persistence',
          scheduleType: 'INTERVAL',
          intervalMs: 60_000
        })
      });
      assert.equal(schedRes.status, 201);
      const { schedule } = (await schedRes.json()) as { schedule: { id: string } };
      const pauseRes = await fetch(`${baseUrl}/api/schedules/${schedule.id}/pause`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ reason: 'HTTP pause test' })
      });
      assert.equal(pauseRes.status, 200);

      // HTTP remediation scan + metrics + policy
      const scanRes = await fetch(`${baseUrl}/api/memory/remediations/scan`, {
        method: 'POST',
        headers,
        body: JSON.stringify({})
      });
      assert.equal(scanRes.status, 200);
      const metricsRes = await fetch(`${baseUrl}/api/memory/remediations/metrics`, { headers });
      assert.equal(metricsRes.status, 200);

      // Remote CLI execution against live HTTP server in PG mode
      const remoteOut: string[] = [];
      const remoteErr: string[] = [];
      const remoteExit = await runCli(
        ['--server', baseUrl, '--token', WS_ALPHA_TOKEN, '--json', 'schedule', 'list'],
        {
          stdout: (msg) => { remoteOut.push(msg); },
          stderr: (msg) => { remoteErr.push(msg); }
        }
      );
      assert.equal(remoteExit, 0, remoteErr.join('\n'));
      assert.ok(remoteOut.join('').includes(schedule.id));

      // Local CLI execution against shared PostgreSQL via runtimeOverrides (zero SQLite fallback)
      const localOut: string[] = [];
      const localErr: string[] = [];
      const localExit = await runCli(
        ['--token', WS_ALPHA_TOKEN, '--scope', 'WORKSPACE:ws-alpha', '--json', 'schedule', 'list'],
        {
          stdout: (msg) => { localOut.push(msg); },
          stderr: (msg) => { localErr.push(msg); }
        },
        {
          dbPath: join(dir, 'cli-pg-only.db'),
          workspaceRoot: dir,
          storageBackend: 'postgres',
          leaseBackend: 'postgres',
          postgresUrl: DATABASE_URL,
          silentLogs: true,
          enableScheduler: false,
          tokens: [
            { token: WS_ALPHA_TOKEN, principalId: 'alice-admin', role: 'ADMIN', permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-alpha' }] }
          ]
        }
      );
      assert.equal(localExit, 0, localErr.join('\n'));
      assert.ok(localOut.join('').includes(schedule.id));

      // Verify ZERO rows written into SQLite across all migrated operational tables
      const sqliteTables = [
        'tasks',
        'audit_events',
        'token_usages',
        'conversations',
        'conversation_messages',
        'schedules',
        'schedule_occurrences',
        'proactive_scan_runs',
        'memory_remediation_proposals',
        'remediation_approvals',
        'memory_remediation_events',
        'remediation_approval_policies',
        'remediation_policy_events',
        'remediation_maintenance_runs',
        'runtime_event_journal',
        'memories'
      ];
      for (const tbl of sqliteTables) {
        const row = runtime.db.prepare(`SELECT COUNT(*) AS count FROM ${tbl}`).get() as { count: number };
        assert.equal(row.count, 0, `Expected 0 SQLite rows in '${tbl}' in PG mode, got ${row.count}`);
      }
    } finally {
      await server.stop();
      await runtime.stop();
    }
  });

  it('7. migrates all 32 SQLite tables via migrateSqliteToPostgres with seq parity, idempotency & conflict checks', async () => {
    const sqliteDb = new DatabaseManager(':memory:');
    try {
      const taskRepo = new TaskRepository(sqliteDb);
      const auditRepo = new AuditRepository(sqliteDb);
      const budget = new TokenBudgetTracker({ db: sqliteDb });
      const convRepo = new ConversationRepository(sqliteDb);
      const scheduleRepo = new ScheduleRepository(sqliteDb);
      const memRepo = new MemoryRepository(sqliteDb);
      const remRepo = new RemediationRepository(sqliteDb, 'mig-secret');
      const journalRepo = new EventJournalRepository(sqliteDb);

      const scope = { scopeType: 'WORKSPACE' as const, scopeId: 'ws-mig' };
      const task = taskRepo.createTask({ goal: 'Full 32-table migration task', metadata: { scope } });
      auditRepo.appendEvent({
        taskId: task.id,
        eventType: 'TASK_CREATED',
        actor: 'USER',
        details: { step: 1 }
      });
      auditRepo.appendEvent({
        taskId: task.id,
        eventType: 'TASK_COMPLETED',
        actor: 'SYSTEM',
        details: { step: 2 }
      });
      budget.recordUsage(task.id, 'mock', 'mock-v1', {
        promptTokens: 50,
        completionTokens: 25,
        totalTokens: 75,
        estimatedCostUsd: 0.015
      });

      const conv = convRepo.createConversation({
        title: 'Migrated Conversation',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-mig',
        createdBy: 'alice'
      });
      convRepo.addMessage({ conversationId: conv.id, role: 'user', content: 'msg 1', clientMessageId: 'c-1' });
      convRepo.addMessage({ conversationId: conv.id, role: 'assistant', content: 'msg 2' });

      const sched = scheduleRepo.createSchedule({
        name: 'Migrated Schedule',
        goal: 'Migrate occurrences',
        scheduleType: 'ONE_TIME',
        status: 'ACTIVE',
        runAt: new Date().toISOString(),
        intervalMs: null,
        missedRunPolicy: 'RUN_ONCE',
        overlapPolicy: 'SKIP',
        maxConsecutiveFailures: 3,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-mig',
        createdBy: 'alice',
        metadataJson: null,
        nextRunAt: new Date().toISOString()
      });
      const occ = scheduleRepo.tryClaimOccurrence({
        scheduleId: sched.id,
        occurrenceKey: 'once:mig',
        scheduledFor: new Date().toISOString()
      });
      assert.equal(occ.claimed, true);

      const mem = memRepo.createMemory({
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-mig',
        key: 'mig-fact',
        content: 'Fact to remediate before migration'
      });
      const scanRun = remRepo.createScanRun({
        scheduleId: sched.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-mig',
        trigger: 'MANUAL',
        requestedBy: 'alice',
        startedAt: new Date().toISOString()
      });
      remRepo.upsertApprovalPolicy({
        scopeType: 'WORKSPACE',
        scopeId: 'ws-mig',
        updates: { maxPendingProposals: 42, reason: 'Migrated policy' },
        changedBy: 'alice',
        nowIso: new Date().toISOString()
      });
      const propRes = remRepo.createProposal({
        scopeType: 'WORKSPACE',
        scopeId: 'ws-mig',
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mem.id,
        targetKey: mem.key,
        targetStatusAtProposal: mem.status,
        targetVersion: mem.version,
        targetContentHash: 'abc',
        scanRunId: scanRun.id,
        dedupKey: 'mig-dedup',
        reason: 'Migrated reason',
        severity: 'LOW',
        actionPayload: {},
        evidenceSnapshotJson: '{}',
        evidenceSnapshotHash: 'snap-hash',
        requiresApproval: true,
        createdBy: 'alice',
        ownerPrincipalId: 'alice',
        maxRetries: 2,
        expiresAt: new Date(Date.now() + 86_400_000).toISOString()
      });
      remRepo.recordApprovalDecision({
        proposalId: propRes.proposal.id,
        decision: 'APPROVED',
        decidedBy: 'alice',
        reason: 'Migrated approval',
        nowIso: new Date().toISOString()
      });
      remRepo.createMaintenanceRun({
        scheduleId: sched.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-mig',
        status: 'COMPLETED',
        expiredProposalsCount: 0,
        expiredApprovalsCount: 0,
        abandonedExecutionsRecoveredCount: 0,
        retriedJobsCount: 0,
        permanentlyFailedJobsCount: 0,
        cleanedLeasesCount: 0,
        errors: [],
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 5
      });
      journalRepo.append({
        type: 'task.created',
        scope,
        taskId: task.id,
        sanitizedData: {},
        timestamp: new Date().toISOString()
      });

      const dry = await migrateSqliteToPostgres(sqliteDb, pgDb, { dryRun: true });
      assert.equal(dry.dryRun, true);
      assert.equal(dry.tables.length, POSTGRES_MIGRATIONS.length >= 7 ? 32 : 19);
      assert.equal((dry.conflicts ?? []).length, 0);

      const mig = await migrateSqliteToPostgres(sqliteDb, pgDb);
      assert.equal(mig.tables.length, 32);
      assert.equal(mig.allCountsMatched, true);
      assert.equal(mig.integrityVerified, true);
      assert.equal((mig.conflicts ?? []).length, 0);

      // Post-migration identity sequences & reads work seamlessly in PG
      const pgAuditRepo = new AuditRepository(null, pgDb);
      const nextEv = await pgAuditRepo.appendEventAsync({
        taskId: task.id,
        eventType: 'STATE_TRANSITION',
        actor: 'SYSTEM',
        details: { afterMigration: true }
      });
      const events = await pgAuditRepo.getEventsByTaskIdAsync(task.id);
      assert.equal(events.length, 3);
      assert.equal(events[2]!.id, nextEv.id);

      const pgConvRepo = new ConversationRepository(null, pgDb);
      const nextMsg = await pgConvRepo.addMessageAsync({
        conversationId: conv.id,
        role: 'user',
        content: 'msg 3 post migration'
      });
      const msgs = await pgConvRepo.listMessagesAsync(conv.id);
      assert.equal(msgs.total, 3);
      assert.equal(msgs.messages[2]!.id, nextMsg.id);

      // Re-run idempotency
      const rerun = await migrateSqliteToPostgres(sqliteDb, pgDb);
      assert.equal((rerun.conflicts ?? []).length, 0);
      assert.equal(rerun.tables.find((t) => t.table === 'conversations')?.insertedCount, 0);

      // Mutate PG row -> conflict detection preserves PG without overwriting
      await adminPool.query("UPDATE conversations SET scope_id = 'ws-other' WHERE id = $1", [conv.id]);
      const conflictRun = await migrateSqliteToPostgres(sqliteDb, pgDb);
      assert.ok(
        (conflictRun.conflicts ?? []).some(
          (c) => c.table === 'conversations' && c.keyOrId === conv.id && c.reason === 'PK_CONTENT_MISMATCH'
        )
      );
      const preserved = await pgConvRepo.getConversationByIdAsync(conv.id);
      assert.equal(preserved?.scopeId, 'ws-other');
    } finally {
      sqliteDb.close();
    }
  });
});
