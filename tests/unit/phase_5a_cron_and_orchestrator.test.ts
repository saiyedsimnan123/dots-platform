import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  DatabaseManager,
  TaskRepository,
  AuditRepository,
  MemoryRepository,
  BackgroundJobRepository,
  TokenIdentityProvider,
  TaskCoordinator,
  ToolRegistry,
  standardTools,
  PolicyEngine,
  ApprovalBroker,
  VerificationEngine,
  TokenBudgetTracker,
  MockModelProvider,
  MemoryService,
  EvidenceVerificationEngine,
  MemoryMaintenanceService,
  BackgroundAgentOrchestrator,
  computeNextCronRun,
  evaluateCronWindow,
  parseCronExpression,
  validateTimezone,
  type BackgroundJobCustomRunner,
  type IEvidenceVerifier
} from '../../src/index.ts';
import { HostMemoryAuthority } from '../../src/security/host-authority.ts';

function createHarness(options: {
  dbPath?: string;
  workspaceRoot: string;
  maxConcurrentWorkers?: number;
  customRunners?: Map<string, any>;
  evidenceVerifier?: EvidenceVerificationEngine;
}) {
  const db = new DatabaseManager(options.dbPath ?? ':memory:');
  const taskRepo = new TaskRepository(db);
  const auditRepo = new AuditRepository(db);
  const memoryRepo = new MemoryRepository(db);
  const backgroundJobRepo = new BackgroundJobRepository(db);

  const identityProvider = new TokenIdentityProvider([
    {
      token: 'ws1-admin-token-1234',
      principalId: 'alice-admin',
      role: 'ADMIN',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'ws1-member-a-token-1',
      principalId: 'bob-member',
      role: 'MEMBER',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'ws1-member-b-token-2',
      principalId: 'carol-member',
      role: 'MEMBER',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'ws1-viewer-token-123',
      principalId: 'dave-viewer',
      role: 'VIEWER',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'ws2-admin-token-1234',
      principalId: 'eve-ws2-admin',
      role: 'ADMIN',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-2' }]
    }
  ]);

  const hostAuthority = new HostMemoryAuthority({
    hostSecret: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    taskRepo,
    identityProvider
  });

  const memoryService = new MemoryService({
    memoryRepo,
    auditRepo,
    authorizer: hostAuthority.authorizer
  });

  const toolRegistry = new ToolRegistry();
  for (const tool of standardTools) {
    toolRegistry.register(tool);
  }

  const mockProvider = new MockModelProvider();
  const coordinator = new TaskCoordinator({
    taskRepo,
    auditRepo,
    modelProvider: mockProvider,
    toolRegistry,
    policyEngine: new PolicyEngine({ workspaceRoot: options.workspaceRoot, autoApproveTier2: true }),
    approvalBroker: new ApprovalBroker(taskRepo, auditRepo),
    verifier: new VerificationEngine(),
    budgetTracker: new TokenBudgetTracker({ db }),
    workspaceRoot: options.workspaceRoot,
    hostAuthority,
    authorizer: hostAuthority.authorizer
  });

  const maintenanceService = new MemoryMaintenanceService({
    memoryService,
    evidenceVerifier: options.evidenceVerifier,
    backgroundJobRepo,
    auditRepo,
    taskRepo,
    authorizer: hostAuthority.authorizer,
    hostAuthority
  });

  const orchestrator = new BackgroundAgentOrchestrator({
    backgroundJobRepo,
    taskRepo,
    auditRepo,
    coordinator,
    authorizer: hostAuthority.authorizer,
    hostAuthority,
    maintenanceService,
    customRunners: options.customRunners,
    maxConcurrentWorkers: options.maxConcurrentWorkers ?? 2,
    pollIntervalMs: 100
  });

  const ws1Admin = hostAuthority.authorizer.authorizeUser({ credentials: 'ws1-admin-token-1234' });
  const ws1MemberA = hostAuthority.authorizer.authorizeUser({ credentials: 'ws1-member-a-token-1' });
  const ws1MemberB = hostAuthority.authorizer.authorizeUser({ credentials: 'ws1-member-b-token-2' });
  const ws1Viewer = hostAuthority.authorizer.authorizeUser({ credentials: 'ws1-viewer-token-123' });
  const ws2Admin = hostAuthority.authorizer.authorizeUser({ credentials: 'ws2-admin-token-1234' });

  return {
    db,
    taskRepo,
    auditRepo,
    memoryRepo,
    backgroundJobRepo,
    memoryService,
    maintenanceService,
    orchestrator,
    mockProvider,
    hostAuthority,
    ws1Admin,
    ws1MemberA,
    ws1MemberB,
    ws1Viewer,
    ws2Admin
  };
}

describe('Phase 5A Unit: Cron Timezones & BackgroundAgentOrchestrator', () => {
  const dirs: string[] = [];

  afterEach(() => {
    while (dirs.length > 0) {
      rmSync(dirs.pop()!, { recursive: true, force: true });
    }
  });

  function mkWorkDir(): string {
    const d = mkdtempSync(join(tmpdir(), 'dots-p5a-u-'));
    dirs.push(d);
    return d;
  }

  it('computes timezone-aware cron schedules including DST transitions and rejects invalid inputs', () => {
    assert.equal(validateTimezone('America/New_York'), 'America/New_York');
    assert.throws(() => validateTimezone('Invalid/Zone_XYZ'));
    assert.throws(() => parseCronExpression('not a cron'));
    assert.throws(() => parseCronExpression('61 * * * *'));

    // Standard EST (UTC-5): 09:30 America/New_York on 2026-01-15 -> 14:30 UTC
    const winterRun = computeNextCronRun('30 9 * * *', new Date('2026-01-15T14:00:00.000Z'), 'America/New_York');
    assert.equal(winterRun.toISOString(), '2026-01-15T14:30:00.000Z');

    // Summer EDT (UTC-4): 09:30 America/New_York on 2026-07-15 -> 13:30 UTC
    const summerRun = computeNextCronRun('30 9 * * *', new Date('2026-07-15T13:00:00.000Z'), 'America/New_York');
    assert.equal(summerRun.toISOString(), '2026-07-15T13:30:00.000Z');

    // Spring-forward gap in America/New_York on 2026-03-08 (02:00 jumps to 03:00):
    // 02:30 local does NOT exist -> engine skips safely to next valid day (2026-03-09 02:30 EDT = 06:30 UTC)
    const dstSpring = computeNextCronRun('30 2 * * *', new Date('2026-03-08T06:00:00.000Z'), 'America/New_York');
    assert.equal(dstSpring.toISOString(), '2026-03-09T06:30:00.000Z');

    // Evaluate missed cron slots
    const window = evaluateCronWindow(
      '0 * * * *',
      new Date('2026-10-01T10:00:00.000Z'),
      new Date('2026-10-01T12:15:00.000Z'),
      'UTC'
    );
    assert.equal(window.missedCount, 2); // 11:00 and 12:00
    assert.equal(window.latestDueSlot.toISOString(), '2026-10-01T12:00:00.000Z');
    assert.equal(window.nextFutureSlot.toISOString(), '2026-10-01T13:00:00.000Z');
  });

  it('executes PENDING -> SCHEDULED -> RUNNING -> COMPLETED lifecycle with idempotency and priority order', async () => {
    const dir = mkWorkDir();
    const executionOrder: string[] = [];
    const customRunners = new Map([
      ['record-order', async ({ job }: any) => {
        executionOrder.push(job.name);
        return { recorded: job.name };
      }]
    ]);

    const h = createHarness({ workspaceRoot: dir, customRunners, maxConcurrentWorkers: 1 });
    try {
      const t0 = new Date('2026-11-01T10:00:00.000Z');

      // Future PENDING job
      const futureJob = h.orchestrator.submitJob(h.ws1Admin, {
        name: 'future-low',
        goal: 'Run later',
        priority: 20,
        scheduledFor: '2026-11-01T10:05:00.000Z',
        idempotencyKey: 'key-future',
        payload: { runner: 'record-order' }
      }, { now: t0 });
      assert.equal(futureJob.status, 'PENDING');

      // Duplicate idempotencyKey returns exact same job without creating a second record
      const dupJob = h.orchestrator.submitJob(h.ws1Admin, {
        name: 'future-low',
        goal: 'Run later',
        idempotencyKey: 'key-future',
        scheduledFor: '2026-11-01T10:05:00.000Z',
        payload: { runner: 'record-order' }
      }, { now: t0 });
      assert.equal(dupJob.id, futureJob.id);

      // Two due jobs with different priorities
      const lowDue = h.orchestrator.submitJob(h.ws1Admin, {
        name: 'low-priority',
        goal: 'Low priority job',
        priority: 10,
        scheduledFor: '2026-11-01T10:00:00.000Z',
        payload: { runner: 'record-order' }
      }, { now: t0 });
      const highDue = h.orchestrator.submitJob(h.ws1Admin, {
        name: 'high-priority',
        goal: 'High priority job',
        priority: 95,
        scheduledFor: '2026-11-01T10:00:00.000Z',
        payload: { runner: 'record-order' }
      }, { now: t0 });

      assert.equal(lowDue.status, 'SCHEDULED');
      assert.equal(highDue.status, 'SCHEDULED');

      // First tick claims highest priority first (maxConcurrentWorkers=1)
      await h.orchestrator.tick(t0);
      assert.deepEqual(executionOrder, ['high-priority']);
      assert.equal(h.orchestrator.getJob(h.ws1Admin, highDue.id).status, 'COMPLETED');
      assert.equal(h.orchestrator.getJob(h.ws1Admin, futureJob.id).status, 'PENDING');

      // Second tick completes lowDue
      await h.orchestrator.tick(t0);
      assert.deepEqual(executionOrder, ['high-priority', 'low-priority']);

      // Advance clock past futureJob scheduledFor -> transitions PENDING -> SCHEDULED -> RUNNING -> COMPLETED
      await h.orchestrator.tick(new Date('2026-11-01T10:05:01.000Z'));
      assert.deepEqual(executionOrder, ['high-priority', 'low-priority', 'future-low']);
      const completedFuture = h.orchestrator.getJob(h.ws1Admin, futureJob.id);
      assert.equal(completedFuture.status, 'COMPLETED');
      assert.equal(h.orchestrator.listExecutions(h.ws1Admin, futureJob.id).length, 1);
    } finally {
      await h.orchestrator.stop();
      h.db.close();
    }
  });

  it('supports controlled concurrent workers without duplicate execution', async () => {
    const dir = mkWorkDir();
    let inFlight = 0;
    let peakInFlight = 0;
    const seen = new Map<string, number>();

    const customRunners = new Map([
      ['concurrent-probe', async ({ job }: any) => {
        inFlight += 1;
        peakInFlight = Math.max(peakInFlight, inFlight);
        seen.set(job.id, (seen.get(job.id) ?? 0) + 1);
        await new Promise((r) => setTimeout(r, 40));
        inFlight -= 1;
        return { ok: true };
      }]
    ]);

    const h = createHarness({ workspaceRoot: dir, customRunners, maxConcurrentWorkers: 3 });
    try {
      const now = new Date('2026-11-01T11:00:00.000Z');
      const jobs = [1, 2, 3, 4].map((i) =>
        h.orchestrator.submitJob(h.ws1Admin, {
          name: `job-${i}`,
          goal: `Work ${i}`,
          priority: 100 - i,
          scheduledFor: now.toISOString(),
          payload: { runner: 'concurrent-probe' }
        }, { now })
      );

      // Tick 1: at most 3 concurrent workers run simultaneously
      await h.orchestrator.tick(now);
      assert.equal(peakInFlight, 3);
      // Tick 2: remaining 4th job runs
      await h.orchestrator.tick(now);

      for (const j of jobs) {
        assert.equal(seen.get(j.id), 1, `Job ${j.id} must execute exactly once`);
        assert.equal(h.orchestrator.getJob(h.ws1Admin, j.id).status, 'COMPLETED');
      }
    } finally {
      await h.orchestrator.stop();
      h.db.close();
    }
  });

  it('handles retries with exponential backoff, failure categorization, timeout protection, and dead-letter queue', async () => {
    const dir = mkWorkDir();
    let transientAttempt = 0;

    const customRunners = new Map<string, BackgroundJobCustomRunner>([
      ['flaky-then-ok', async () => {
        transientAttempt += 1;
        if (transientAttempt < 3) {
          throw new Error('Temporary 429 rate limit exceeded');
        }
        return { recoveredAtAttempt: transientAttempt };
      }],
      ['slow-hang', async () => {
        await new Promise((r) => setTimeout(r, 250));
        return { shouldTimeout: true };
      }],
      ['always-fail', async () => {
        throw new Error('Downstream connection refused');
      }]
    ]);

    const h = createHarness({ workspaceRoot: dir, customRunners });
    try {
      const t0 = new Date('2026-11-01T12:00:00.000Z');

      // 1. Exponential backoff retry recovery
      const retryJob = h.orchestrator.submitJob(h.ws1Admin, {
        name: 'retryable-job',
        goal: 'Recover from 429',
        scheduledFor: t0.toISOString(),
        maxRetries: 3,
        baseRetryDelayMs: 1000,
        maxRetryDelayMs: 10_000,
        payload: { runner: 'flaky-then-ok' }
      }, { now: t0 });

      // Attempt 1 fails -> backoff = 1000ms -> t0 + 1000ms
      await h.orchestrator.tick(t0);
      let state1 = h.orchestrator.getJob(h.ws1Admin, retryJob.id);
      assert.equal(state1.status, 'RETRYING');
      assert.equal(state1.failureCategory, 'RATE_LIMIT');
      assert.equal(state1.nextAttemptAt, '2026-11-01T12:00:01.000Z');

      // Before backoff expires -> does not rerun yet
      await h.orchestrator.tick(new Date('2026-11-01T12:00:00.500Z'));
      assert.equal(transientAttempt, 1);

      // Attempt 2 at t0 + 1000ms fails -> backoff = 2000ms -> +3000ms total
      await h.orchestrator.tick(new Date('2026-11-01T12:00:01.000Z'));
      const state2 = h.orchestrator.getJob(h.ws1Admin, retryJob.id);
      assert.equal(state2.status, 'RETRYING');
      assert.equal(state2.attemptCount, 2);
      assert.equal(state2.nextAttemptAt, '2026-11-01T12:00:03.000Z');

      // Attempt 3 at t0 + 3000ms succeeds!
      await h.orchestrator.tick(new Date('2026-11-01T12:00:03.000Z'));
      const state3 = h.orchestrator.getJob(h.ws1Admin, retryJob.id);
      assert.equal(state3.status, 'COMPLETED');
      assert.equal(state3.deadLettered, false);

      const execHistory = h.orchestrator.listExecutions(h.ws1Admin, retryJob.id);
      assert.equal(execHistory.length, 3);
      assert.equal(execHistory[0]!.failureCategory, 'RATE_LIMIT');
      assert.equal(execHistory[2]!.status, 'SUCCEEDED');

      // 2. Execution timeout protection + dead-lettering
      const timeoutJob = h.orchestrator.submitJob(h.ws1Admin, {
        name: 'timeout-job',
        goal: 'Exceed execution budget',
        scheduledFor: t0.toISOString(),
        maxRetries: 0,
        executionTimeoutMs: 100,
        payload: { runner: 'slow-hang' }
      }, { now: t0 });

      await h.orchestrator.tick(t0);
      const deadTimeout = h.orchestrator.getJob(h.ws1Admin, timeoutJob.id);
      assert.equal(deadTimeout.status, 'FAILED');
      assert.equal(deadTimeout.failureCategory, 'TIMEOUT');
      assert.equal(deadTimeout.deadLettered, true);

      // 3. Bounded retry exhaustion -> dead letter
      const permFailJob = h.orchestrator.submitJob(h.ws1Admin, {
        name: 'exhausted-job',
        goal: 'Exhaust 1 retry',
        scheduledFor: t0.toISOString(),
        maxRetries: 1,
        baseRetryDelayMs: 100,
        payload: { runner: 'always-fail' }
      }, { now: t0 });

      await h.orchestrator.tick(t0);
      assert.equal(h.orchestrator.getJob(h.ws1Admin, permFailJob.id).status, 'RETRYING');
      await h.orchestrator.tick(new Date(t0.getTime() + 200));
      const deadFail = h.orchestrator.getJob(h.ws1Admin, permFailJob.id);
      assert.equal(deadFail.status, 'FAILED');
      assert.equal(deadFail.deadLettered, true);
      assert.equal(h.orchestrator.listJobs(h.ws1Admin, { deadLettered: true }).length, 2);
    } finally {
      await h.orchestrator.stop();
      h.db.close();
    }
  });

  it('recovers crashed RUNNING background jobs across process restarts', async () => {
    const dir = mkWorkDir();
    const dbPath = join(dir, 'crash.db');
    const customRunners = new Map([
      ['healthy', async () => ({ recovered: true })]
    ]);

    const h1 = createHarness({ dbPath, workspaceRoot: dir, customRunners });
    let jobId: string;
    try {
      const t0 = new Date('2026-11-01T13:00:00.000Z');
      const created = h1.orchestrator.submitJob(h1.ws1Admin, {
        name: 'crash-mid-flight',
        goal: 'Interrupted task',
        scheduledFor: t0.toISOString(),
        maxRetries: 2,
        baseRetryDelayMs: 500,
        payload: { runner: 'healthy' }
      }, { now: t0 });
      jobId = created.id;

      // Simulate worker claimed job and crashed mid-execution while DB recorded RUNNING
      const claimed = h1.backgroundJobRepo.tryClaimNextJob('crashed-worker', t0.toISOString());
      assert.ok(claimed);
      assert.equal(h1.orchestrator.getJob(h1.ws1Admin, jobId).status, 'RUNNING');
    } finally {
      await h1.orchestrator.stop();
      h1.db.close();
    }

    // Reopen fresh instance against the same persisted DB
    const h2 = createHarness({ dbPath, workspaceRoot: dir, customRunners });
    try {
      const bootTime = new Date('2026-11-01T13:01:00.000Z');
      await h2.orchestrator.recoverInterruptedJobs(bootTime);

      const recoveredState = h2.orchestrator.getJob(h2.ws1Admin, jobId);
      assert.equal(recoveredState.status, 'RETRYING');
      assert.equal(recoveredState.failureCategory, 'CRASH_INTERRUPTED');

      await h2.orchestrator.tick(new Date(bootTime.getTime() + 1000));
      const completedState = h2.orchestrator.getJob(h2.ws1Admin, jobId);
      assert.equal(completedState.status, 'COMPLETED');
      assert.equal(h2.orchestrator.listExecutions(h2.ws1Admin, jobId).length, 2);
    } finally {
      await h2.orchestrator.stop();
      h2.db.close();
    }
  });

  it('enforces authorization, ownership, scope isolation, approval gates, and zero privilege escalation', async () => {
    const dir = mkWorkDir();
    let seenActor = '';
    let seenCanDelete = false;
    let seenCanApprove = false;

    const customRunners = new Map([
      ['inspect-caller', async ({ agentCaller }: any) => {
        seenActor = agentCaller.actor;
        const perms = agentCaller.permissions instanceof Set
          ? agentCaller.permissions
          : new Set(agentCaller.permissions);
        seenCanDelete = perms.has('DELETE');
        seenCanApprove = perms.has('APPROVE');
        return { actor: seenActor };
      }]
    ]);

    const h = createHarness({ workspaceRoot: dir, customRunners });
    try {
      // VIEWER cannot create background job
      assert.throws(
        () => h.orchestrator.submitJob(h.ws1Viewer, { name: 'v', goal: 'forbidden' }),
        /PERMISSION_DENIED|lacks/
      );

      // Member A creates approval-gated job (created even though caller is ADMIN/MEMBER, worker never escalates)
      const gatedJob = h.orchestrator.submitJob(h.ws1MemberA, {
        name: 'sensitive-bg-job',
        goal: 'Requires human signoff',
        requiresApproval: true,
        payload: { runner: 'inspect-caller' }
      });
      assert.equal(gatedJob.status, 'PAUSED');
      assert.equal(gatedJob.approvalStatus, 'PENDING');

      // Cannot bypass approval via resumeJob or tick
      assert.throws(() => h.orchestrator.resumeJob(h.ws1MemberA, gatedJob.id), /approval/i);
      await h.orchestrator.tick();
      assert.equal(h.orchestrator.getJob(h.ws1MemberA, gatedJob.id).status, 'PAUSED');

      // Cross-scope ws2 ADMIN cannot read, cancel, or approve ws1 job
      assert.throws(() => h.orchestrator.getJob(h.ws2Admin, gatedJob.id), /SCOPE_MISMATCH|scope/i);
      assert.throws(
        () => h.orchestrator.approveJob(h.ws2Admin, 'eve-ws2-admin', gatedJob.id, 'APPROVED'),
        /SCOPE_MISMATCH|scope/i
      );

      // Same-scope different MEMBER (Member B) cannot hijack/cancel Member A's job
      assert.throws(
        () => h.orchestrator.cancelJob(h.ws1MemberB, gatedJob.id),
        /owner|OWNERSHIP/i
      );

      // Member A (lacks APPROVE permission) cannot self-approve
      assert.throws(
        () => h.orchestrator.approveJob(h.ws1MemberA, 'bob-member', gatedJob.id, 'APPROVED'),
        /PERMISSION_DENIED|APPROVE/
      );

      // Same-scope ADMIN approves -> moves to SCHEDULED and executes with locked AGENT permissions (no DELETE/APPROVE)
      const approved = h.orchestrator.approveJob(h.ws1Admin, 'alice-admin', gatedJob.id, 'APPROVED');
      assert.equal(approved.approvalStatus, 'APPROVED');
      assert.equal(approved.status, 'SCHEDULED');

      await h.orchestrator.tick();
      assert.equal(h.orchestrator.getJob(h.ws1MemberA, gatedJob.id).status, 'COMPLETED');
      assert.equal(seenActor, 'AGENT');
      assert.equal(seenCanDelete, false);
      assert.equal(seenCanApprove, false);

      // Rejected approval moves job cleanly to FAILED with APPROVAL_REJECTED
      const rejectedJob = h.orchestrator.submitJob(h.ws1MemberA, {
        name: 'reject-me',
        goal: 'Will be rejected',
        requiresApproval: true
      });
      const afterReject = h.orchestrator.approveJob(h.ws1Admin, 'alice-admin', rejectedJob.id, 'REJECTED');
      assert.equal(afterReject.status, 'FAILED');
      assert.equal(afterReject.approvalStatus, 'REJECTED');
      assert.equal(afterReject.failureCategory, 'APPROVAL_REJECTED');

      // Cancellation works on PENDING/SCHEDULED and frees idempotencyKey for re-submission
      const cancelTarget = h.orchestrator.submitJob(h.ws1MemberA, {
        name: 'cancel-me',
        goal: 'Cancel test',
        idempotencyKey: 'reusable-after-cancel',
        scheduledFor: '2099-01-01T00:00:00.000Z'
      });
      const cancelled = h.orchestrator.cancelJob(h.ws1MemberA, cancelTarget.id, 'No longer needed');
      assert.equal(cancelled.status, 'CANCELLED');

      const reSubmitted = h.orchestrator.submitJob(h.ws1MemberA, {
        name: 'cancel-me-retry',
        goal: 'Re-submitted',
        idempotencyKey: 'reusable-after-cancel'
      });
      assert.notEqual(reSubmitted.id, cancelTarget.id);
    } finally {
      await h.orchestrator.stop();
      h.db.close();
    }
  });

  it('runs intelligent memory maintenance (verification, stale detection, consistency, conflicts, retry) without auto-mutating active memories', async () => {
    const dir = mkWorkDir();
    let verifyCalls = 0;

    // Mock IEvidenceVerifier that fails once transiently, then succeeds cleanly
    const mockEvidenceVerifierEngine = (() => {
      const fakeProvider: IEvidenceVerifier = {
        verifierId: 'test-verifier',
        verifierVersion: 'v1',
        promptPolicyVersion: 'v1',
        promptPolicyHash: 'hash-v1',
        isConfigured: () => true,
        isAvailable: async () => true,
        evaluate: async ({ claim, evidence }) => {
          verifyCalls += 1;
          if (verifyCalls === 1) {
            throw new Error('429 rate limit from model');
          }
          return {
            claimId: claim.id,
            evidenceId: evidence.id,
            proposedRelationship: evidence.sourceType === 'CODE_VERIFICATION' ? 'CONTRADICTS' : 'SUPPORTS',
            outcome: 'PROPOSED',
            confidence: 0.92,
            explanation: 'Verified cleanly on retry.',
            verifierId: 'test-verifier',
            verifierVersion: 'v1'
          };
        }
      };
      // Build full harness components first, then attach engine sharing same repos
      return fakeProvider;
    })();

    const db = new DatabaseManager(':memory:');
    const taskRepo = new TaskRepository(db);
    const auditRepo = new AuditRepository(db);
    const memoryRepo = new MemoryRepository(db);
    const backgroundJobRepo = new BackgroundJobRepository(db);
    const identityProvider = new TokenIdentityProvider([
      {
        token: 'ws1-admin-tok-9999',
        principalId: 'alice-admin',
        role: 'ADMIN',
        permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
      },
      {
        token: 'ws2-admin-tok-9999',
        principalId: 'eve-admin',
        role: 'ADMIN',
        permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-2' }]
      }
    ]);
    const hostAuthority = new HostMemoryAuthority({
      hostSecret: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      taskRepo,
      identityProvider
    });
    const memoryService = new MemoryService({
      memoryRepo,
      auditRepo,
      taskRepo,
      authorizer: hostAuthority.authorizer,
      hostAuthority
    });
    const evidenceVerifier = new EvidenceVerificationEngine({
      memoryRepo,
      auditRepo,
      taskRepo,
      authorizer: hostAuthority.authorizer,
      verifier: mockEvidenceVerifierEngine
    });
    const toolRegistry = new ToolRegistry();
    for (const t of standardTools) toolRegistry.register(t);
    const coordinator = new TaskCoordinator({
      taskRepo,
      auditRepo,
      modelProvider: new MockModelProvider(),
      toolRegistry,
      policyEngine: new PolicyEngine({ workspaceRoot: dir }),
      approvalBroker: new ApprovalBroker(taskRepo, auditRepo),
      verifier: new VerificationEngine(),
      budgetTracker: new TokenBudgetTracker({ db }),
      workspaceRoot: dir,
      hostAuthority,
      authorizer: hostAuthority.authorizer
    });
    const maintenanceService = new MemoryMaintenanceService({
      memoryService,
      evidenceVerifier,
      backgroundJobRepo,
      auditRepo,
      taskRepo,
      authorizer: hostAuthority.authorizer,
      hostAuthority
    });
    const orchestrator = new BackgroundAgentOrchestrator({
      backgroundJobRepo,
      taskRepo,
      auditRepo,
      coordinator,
      authorizer: hostAuthority.authorizer,
      hostAuthority,
      maintenanceService
    });

    try {
      const ws1Admin = hostAuthority.authorizer.authorizeUser({ credentials: 'ws1-admin-tok-9999' });
      const ws2Admin = hostAuthority.authorizer.authorizeUser({ credentials: 'ws2-admin-tok-9999' });

      // Seed active memory + claim + evidence + explicit contradiction so conflict monitor detects it
      const mem = memoryService.createMemory(ws1Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'service.timeout',
        content: 'Default HTTP timeout is 30 seconds.',
        priority: 90
      });
      // Backdate updatedAt so DETECT_STALE flags it (> 30 days old)
      db.prepare(`UPDATE memories SET updated_at = '2025-01-01T00:00:00.000Z' WHERE id = ?`).run(mem.id);

      const sysTask = hostAuthority.createTask(taskRepo, {
        goal: 'Seed claim/evidence',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-1' }
      });
      const claim = memoryRepo.addClaim({
        memoryId: mem.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        originalText: 'Default HTTP timeout is 30 seconds',
        taskId: sysTask.id
      });
      const ev1 = memoryRepo.addEvidence({
        memoryId: mem.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'Docs state default timeout is 30s.',
        relationship: 'SUPPORTS',
        taskId: sysTask.id,
        agentId: 'seed'
      });
      const ev2 = memoryRepo.addEvidence({
        memoryId: mem.id,
        sourceType: 'CODE_VERIFICATION',
        snippet: 'Code sets default timeout to 5s.',
        relationship: 'CONTRADICTS',
        taskId: sysTask.id,
        agentId: 'seed'
      });
      memoryRepo.addClaimEvidenceAssociation({
        claimId: claim.id,
        evidenceId: ev1.id,
        memoryId: mem.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        relationship: 'SUPPORTS'
      });
      memoryRepo.addClaimEvidenceAssociation({
        claimId: claim.id,
        evidenceId: ev2.id,
        memoryId: mem.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        relationship: 'CONTRADICTS'
      });

      const t0 = new Date('2026-11-01T14:00:00.000Z');
      const job = orchestrator.submitJob(ws1Admin, {
        name: 'nightly-memory-maintenance',
        goal: 'Verify claims, detect stale memories, check consistency, and monitor conflicts',
        jobKind: 'MEMORY_MAINTENANCE',
        maxRetries: 1,
        baseRetryDelayMs: 500,
        scheduledFor: t0.toISOString(),
        maintenanceConfig: {
          operations: ['VERIFY_MEMORIES', 'DETECT_STALE', 'CONSISTENCY_CHECK', 'MONITOR_CONFLICTS'],
          staleAfterDays: 30
        }
      }, { now: t0 });

      // First run hits transient 429 on first verify call -> schedules RETRYING
      await orchestrator.tick(t0);
      assert.equal(orchestrator.getJob(ws1Admin, job.id).status, 'RETRYING');

      // Retry succeeds!
      await orchestrator.tick(new Date(t0.getTime() + 600));
      const completed = orchestrator.getJob(ws1Admin, job.id);
      assert.equal(completed.status, 'COMPLETED');

      const reports = maintenanceService.listReports(ws1Admin, { jobId: job.id });
      assert.equal(reports.length, 1);
      const report = reports[0]!;
      assert.equal(report.summary.staleMemoriesDetected, 1);
      assert.equal(report.summary.activeConflictsDetected, 1);
      assert.equal(report.summary.autoMutatedCount, 0);
      assert.ok(
        report.summary.verifiedPairsCount >= 1,
        `Expected verifiedPairsCount >= 1, got report: ${JSON.stringify(report)}`
      );

      // Crucial safety assertion: important memory was NEVER automatically archived, overwritten, or deleted!
      const intactMem = memoryService.getMemoryById(ws1Admin, mem.id);
      assert.ok(intactMem);
      assert.equal(intactMem.status, 'ACTIVE');
      assert.equal(intactMem.content, 'Default HTTP timeout is 30 seconds.');

      // Cross-scope report isolation: ws2 cannot see ws1 report
      assert.equal(maintenanceService.listReports(ws2Admin).length, 0);
      assert.throws(() => maintenanceService.getReport(ws2Admin, report.id), /belongs to scope/);
    } finally {
      await orchestrator.stop();
      db.close();
    }
  });
});
