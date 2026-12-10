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
  ScheduleRepository,
  WorkerLeaseRepository,
  BackgroundJobRepository,
  RemediationRepository,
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
  MemoryRemediationService,
  TaskScheduler,
  LeaseFencingError,
  RemediationConflictError,
  SecurityViolationError,
  ValidationError,
  type AuthenticatedPrincipal
} from '../../src/index.ts';
import { HostMemoryAuthority } from '../../src/security/host-authority.ts';

const HOST_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

function createPhase5CUnitHarness(options: {
  dbPath?: string;
  workspaceRoot: string;
}) {
  const db = new DatabaseManager(options.dbPath ?? ':memory:');
  const taskRepo = new TaskRepository(db);
  const auditRepo = new AuditRepository(db);
  const memoryRepo = new MemoryRepository(db);
  const scheduleRepo = new ScheduleRepository(db);
  const leaseRepo = new WorkerLeaseRepository(db);
  const backgroundJobRepo = new BackgroundJobRepository(db, leaseRepo);
  const remediationRepo = new RemediationRepository(db, HOST_SECRET);

  const identityProvider = new TokenIdentityProvider([
    {
      token: 'p5c-ws1-admin-tok1',
      principalId: 'alice-admin',
      role: 'ADMIN',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'p5c-ws1-member-tok',
      principalId: 'bob-member',
      role: 'MEMBER',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'p5c-ws1-viewer-tok',
      principalId: 'carol-viewer',
      role: 'VIEWER',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'p5c-ws2-admin-tok2',
      principalId: 'eve-ws2-admin',
      role: 'ADMIN',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-2' }]
    }
  ]);

  const hostAuthority = new HostMemoryAuthority({
    hostSecret: HOST_SECRET,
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

  const remediationService = new MemoryRemediationService({
    memoryService,
    memoryRepo,
    remediationRepo,
    backgroundJobRepo,
    auditRepo,
    taskRepo,
    authorizer: hostAuthority.authorizer,
    hostAuthority
  });

  const toolRegistry = new ToolRegistry();
  for (const t of standardTools) {
    toolRegistry.register(t);
  }
  const coordinator = new TaskCoordinator({
    taskRepo,
    auditRepo,
    modelProvider: new MockModelProvider(),
    toolRegistry,
    policyEngine: new PolicyEngine({ workspaceRoot: options.workspaceRoot, autoApproveTier2: true }),
    approvalBroker: new ApprovalBroker(taskRepo, auditRepo),
    verifier: new VerificationEngine(),
    budgetTracker: new TokenBudgetTracker({ db }),
    workspaceRoot: options.workspaceRoot,
    hostAuthority,
    authorizer: hostAuthority.authorizer
  });

  const scheduler = new TaskScheduler({
    scheduleRepo,
    taskRepo,
    auditRepo,
    coordinator,
    authorizer: hostAuthority.authorizer,
    hostAuthority,
    remediationService,
    workerLeaseRepo: leaseRepo
  });

  return {
    db,
    taskRepo,
    auditRepo,
    memoryRepo,
    scheduleRepo,
    leaseRepo,
    backgroundJobRepo,
    remediationRepo,
    hostAuthority,
    memoryService,
    remediationService,
    scheduler
  };
}

describe('Phase 5C Unit: Scheduled Proactive Scans, Approval Policies & Maintenance', () => {
  const tempDirs: string[] = [];

  function mkDir(): string {
    const dir = mkdtempSync(join(tmpdir(), 'dots-p5c-u-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it('supports CRUD, timezone CRON next-run recalculation, concurrent scheduler protection, restart recovery & deduplication', async () => {
    const dir = mkDir();
    const dbPath = join(dir, 'sched.db');
    const h1 = createPhase5CUnitHarness({ dbPath, workspaceRoot: dir });
    const h2 = createPhase5CUnitHarness({ dbPath, workspaceRoot: dir });

    try {
      const ws1Admin = h1.hostAuthority.authorizer.authorizeUser({ credentials: 'p5c-ws1-admin-tok1' });
      const ws2Admin = h1.hostAuthority.authorizer.authorizeUser({ credentials: 'p5c-ws2-admin-tok2' });

      // Seed old stale memory in ws-1 and isolated stale memory in ws-2
      const mOld = h1.memoryService.createMemory(ws1Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'sched.stale',
        content: 'Old staging endpoint v1.'
      });
      h1.db.prepare(`UPDATE memories SET updated_at = '2025-01-01T00:00:00.000Z' WHERE id = ?`).run(mOld.id);

      const mWs2 = h1.memoryService.createMemory(ws2Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-2',
        key: 'ws2.isolated',
        content: 'Secret ws2 fact'
      });
      h1.db.prepare(`UPDATE memories SET updated_at = '2025-01-01T00:00:00.000Z' WHERE id = ?`).run(mWs2.id);

      const tCreate = new Date('2026-12-01T14:00:00.000Z');
      const sched = h1.scheduler.createSchedule(ws1Admin, {
        name: 'nightly-proactive-scan',
        goal: 'Scan ws-1 memories for staleness and conflicts',
        scheduleType: 'CRON',
        cronExpression: '0 10 * * *',
        timezone: 'America/New_York',
        startAt: '2026-12-01T14:55:00.000Z',
        priority: 80,
        jobKind: 'PROACTIVE_REMEDIATION_SCAN',
        proactiveScanConfig: {
          staleAfterDays: 30,
          maxFindingsPerScan: 10,
          maxProposalsPerScan: 5,
          proposeRemediations: true
        }
      });

      // 10:00 EST = 15:00 UTC
      assert.equal(sched.nextRunAt, '2026-12-01T15:00:00.000Z');
      assert.equal(sched.timezone, 'America/New_York');

      // Update schedule timezone, priority, and cron expression -> recalculates nextRunAt cleanly
      const updated = h1.scheduler.updateSchedule(
        ws1Admin,
        sched.id,
        {
          cronExpression: '30 10 * * *',
          timezone: 'America/New_York',
          priority: 95,
          startAt: '2026-12-01T15:00:00.000Z'
        },
        new Date('2026-12-01T14:30:00.000Z')
      );
      assert.equal(updated.nextRunAt, '2026-12-01T15:30:00.000Z');
      assert.equal(updated.priority, 95);

      // Pause & resume preserves configuration
      const paused = h1.scheduler.pauseSchedule(ws1Admin, sched.id, 'Maintenance window');
      assert.equal(paused.status, 'PAUSED');
      const resumed = h1.scheduler.resumeSchedule(ws1Admin, sched.id, new Date('2026-12-01T15:20:00.000Z'));
      assert.equal(resumed.status, 'ACTIVE');

      // Two concurrent schedulers race on the exact same due slot -> DB occurrence uniqueness + lease prevent duplicate scan!
      const tDue = new Date('2026-12-01T15:30:05.000Z');
      await Promise.all([h1.scheduler.tick(tDue), h2.scheduler.tick(tDue)]);

      const scans = h1.remediationService.listScanRuns(ws1Admin, { scheduleId: sched.id });
      assert.equal(scans.length, 1);
      assert.equal(scans[0]!.trigger, 'SCHEDULED');
      assert.equal(scans[0]!.status, 'COMPLETED');
      assert.equal(scans[0]!.proposalsCreatedCount, 1);

      // Scheduled scan never accessed ws-2 memories and never modified mOld directly
      const proposals = h1.remediationService.listProposals(ws1Admin);
      assert.equal(proposals.length, 1);
      assert.equal(proposals[0]!.scanRunId, scans[0]!.id);
      assert.equal(proposals[0]!.targetMemoryId, mOld.id);
      assert.equal(proposals[0]!.status, 'AWAITING_APPROVAL');
      assert.equal(h1.memoryRepo.getMemoryById(mOld.id, { scopeType: 'WORKSPACE', scopeId: 'ws-1' })?.status, 'ACTIVE');
      assert.equal(h1.remediationService.listProposals(ws2Admin).length, 0);

      // Restart recovery + second run on next day (2026-12-02T15:30:05Z) deduplicates against active proposal!
      const hRestart = createPhase5CUnitHarness({ dbPath, workspaceRoot: dir });
      try {
        const adminRestart = hRestart.hostAuthority.authorizer.authorizeUser({ credentials: 'p5c-ws1-admin-tok1' });
        await hRestart.scheduler.recoverInterruptedOccurrences(new Date('2026-12-02T15:00:00.000Z'));
        await hRestart.scheduler.tick(new Date('2026-12-02T15:30:05.000Z'));

        const scansAfter = hRestart.remediationService.listScanRuns(adminRestart, { scheduleId: sched.id });
        assert.equal(scansAfter.length, 2);
        assert.equal(scansAfter[0]!.proposalsCreatedCount, 0);
        assert.equal(scansAfter[0]!.proposalsDeduplicatedCount, 1);
        assert.equal(hRestart.remediationService.listProposals(adminRestart).length, 1);

        // Missed run handling (SKIP advances cleanly without backlog storm when multiple days elapsed)
        await hRestart.scheduler.tick(new Date('2026-12-05T16:00:00.000Z'));
        const afterSkip = hRestart.scheduler.getSchedule(adminRestart, sched.id);
        assert.ok(afterSkip.nextRunAt && afterSkip.nextRunAt > '2026-12-05T16:00:00.000Z');

        // Cancel schedule -> prevents further updates
        const cancelled = hRestart.scheduler.cancelSchedule(adminRestart, sched.id);
        assert.equal(cancelled.status, 'CANCELLED');
        assert.throws(
          () => hRestart.scheduler.updateSchedule(adminRestart, sched.id, { priority: 10 }),
          /terminal status/i
        );
      } finally {
        hRestart.db.close();
      }
      assert.ok(tCreate);
    } finally {
      h1.db.close();
      h2.db.close();
    }
  });

  it('handles fencing loss during scans, partial scan failures, findings/proposals caps & age non-falsity', () => {
    const dir = mkDir();
    const h = createPhase5CUnitHarness({ workspaceRoot: dir });

    try {
      const ws1Admin = h.hostAuthority.authorizer.authorizeUser({ credentials: 'p5c-ws1-admin-tok1' });

      // Seed 3 stale memories
      const mems = [1, 2, 3].map((i) => {
        const m = h.memoryService.createMemory(ws1Admin, {
          category: 'PROJECT_FACT',
          scopeType: 'WORKSPACE',
          scopeId: 'ws-1',
          key: `cap.mem.${i}`,
          content: `Fact #${i}`
        });
        h.db.prepare(`UPDATE memories SET updated_at = '2025-01-01T00:00:00.000Z' WHERE id = ?`).run(m.id);
        return m;
      });

      // Configure strict maxPendingProposals = 2 so the 3rd memory hits policy ceiling (PARTIAL scan preserving first 2!)
      const { policy } = h.remediationService.updateApprovalPolicy(
        ws1Admin,
        'alice-admin',
        { maxPendingProposals: 2, reason: 'Limit pending review queue' }
      );
      assert.equal(policy.maxPendingProposals, 2);

      const partialRes = h.remediationService.runProactiveMonitor(ws1Admin, {
        staleAfterDays: 30,
        maxFindingsPerScan: 10,
        maxProposalsPerScan: 5,
        proposeRemediations: true
      });
      assert.equal(partialRes.scanRun.status, 'PARTIAL');
      assert.equal(partialRes.createdProposals.length, 2);
      assert.equal(partialRes.scanRun.partialFailureCount, 1);
      assert.ok(partialRes.scanRun.errors[0]!.includes('maxPendingProposals'));

      // Memories remain ACTIVE; old age never marks them false
      for (const m of mems) {
        assert.equal(h.memoryRepo.getMemoryById(m.id, { scopeType: 'WORKSPACE', scopeId: 'ws-1' })?.status, 'ACTIVE');
      }

      // Lease fencing during scan: if worker holds expired/revoked leaseToken, scan aborts with LeaseFencingError and emits lease loss
      const acq = h.leaseRepo.acquireLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: 'schedule:scan-fence',
        workerId: 'w-stale',
        leaseDurationMs: 1000,
        nowIso: '2026-12-01T10:00:00.000Z'
      });
      assert.equal(acq.acquired, true);
      if (!acq.acquired) throw new Error('expected lease');
      // Force expiry in past
      h.db.prepare(`UPDATE worker_leases SET expires_at = '2026-12-01T09:59:00.000Z' WHERE id = ?`).run(acq.lease.id);

      assert.throws(
        () =>
          h.remediationService.runProactiveMonitor(ws1Admin, {
            workerId: 'w-stale',
            leaseToken: acq.lease.leaseToken,
            fencingToken: acq.lease.fencingToken,
            leaseResourceId: 'schedule:scan-fence',
            now: new Date('2026-12-01T10:05:00.000Z')
          }),
        (err: unknown) => err instanceof LeaseFencingError
      );

      const metrics = h.remediationService.getMetrics(ws1Admin);
      assert.equal(metrics.totalScansExecuted, 2);
      assert.equal(metrics.partialScans, 1);
      assert.ok(metrics.leaseLosses >= 1);
    } finally {
      h.db.close();
    }
  });

  it('enforces approval policy controls, independent batch approval validation, idempotent maintenance & live-lease protection', async () => {
    const dir = mkDir();
    const h = createPhase5CUnitHarness({ workspaceRoot: dir });

    try {
      const ws1AdminSession = h.hostAuthority.authorizer.authorizeUser({ credentials: 'p5c-ws1-admin-tok1' });
      const ws1MemberCaller = h.hostAuthority.authorizer.authorizeUser({ credentials: 'p5c-ws1-member-tok' });
      const ws1ViewerCaller = h.hostAuthority.authorizer.authorizeUser({ credentials: 'p5c-ws1-viewer-tok' });
      const ws2AdminCaller = h.hostAuthority.authorizer.authorizeUser({ credentials: 'p5c-ws2-admin-tok2' });
      const adminPrincipal: AuthenticatedPrincipal = {
        principalId: 'alice-admin',
        role: 'ADMIN',
        permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
      };

      // Unauthorized policy changes fail closed
      assert.throws(
        () => h.remediationService.updateApprovalPolicy(ws1MemberCaller, 'bob-member', { maxBatchApproveSize: 10 }),
        (err: unknown) => err instanceof SecurityViolationError
      );
      assert.throws(
        () => h.remediationService.updateApprovalPolicy(ws1ViewerCaller, 'carol-viewer', { maxBatchApproveSize: 10 }),
        (err: unknown) => err instanceof SecurityViolationError
      );

      // Update policy cleanly with audit history
      h.remediationService.updateApprovalPolicy(ws1AdminSession, adminPrincipal, {
        approvalExpirationMs: 5_000,
        requireReasonOnApprove: true,
        requireReasonOnReject: true,
        maxBatchApproveSize: 5,
        leaseCleanupRetentionMs: 60_000,
        reason: 'Tighten review window'
      });
      const polHist = h.remediationService.listApprovalPolicyHistory(ws1AdminSession);
      assert.equal(polHist.length, 1);
      assert.equal(polHist[0]!.changedBy, 'alice-admin');

      const t0 = new Date('2026-12-01T12:00:00.000Z');
      const m1 = h.memoryService.createMemory(ws1AdminSession, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'batch.1',
        content: 'Mem 1'
      });
      const m2 = h.memoryService.createMemory(ws1AdminSession, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'batch.2',
        content: 'Mem 2'
      });
      const mCompleted = h.memoryService.createMemory(ws1AdminSession, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'done.mem',
        content: 'Already completed'
      });
      const mRejected = h.memoryService.createMemory(ws1AdminSession, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'rej.mem',
        content: 'Already rejected'
      });
      const mWs2 = h.memoryService.createMemory(ws2AdminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-2',
        key: 'ws2.mem',
        content: 'Cross-scope target'
      });

      const { proposal: pValid } = h.remediationService.createProposal(ws1AdminSession, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: m1.id,
        reason: 'Valid proposal'
      }, t0);
      const { proposal: pToExpire } = h.remediationService.createProposal(ws1AdminSession, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: m2.id,
        reason: 'Will expire'
      }, t0);
      const { proposal: pWs2 } = h.remediationService.createProposal(ws2AdminCaller, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mWs2.id,
        reason: 'Cross scope'
      }, t0);

      // Completed & Rejected proposals that already elapsed their expires_at must NEVER be marked EXPIRED!
      const { proposal: pDone } = h.remediationService.createProposal(ws1AdminSession, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mCompleted.id,
        reason: 'Done before expiry'
      }, t0);
      h.remediationService.approveProposal(ws1AdminSession, adminPrincipal, pDone.id, 'APPROVED', {
        reason: 'Approve done',
        enqueueExecution: false,
        now: t0
      });
      await h.remediationService.executeApprovedRemediation(pDone.id, { workerId: 'w-done', now: t0 });

      const { proposal: pRej } = h.remediationService.createProposal(ws1AdminSession, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mRejected.id,
        reason: 'Reject before expiry'
      }, t0);
      h.remediationService.approveProposal(ws1AdminSession, adminPrincipal, pRej.id, 'REJECTED', {
        reason: 'Reject cleanly',
        now: t0
      });

      // Missing reason rejected when requireReasonOnApprove=true
      assert.throws(
        () => h.remediationService.approveProposal(ws1AdminSession, adminPrincipal, pValid.id, 'APPROVED', { now: t0 }),
        (err: unknown) => err instanceof ValidationError
      );

      // Batch approve with 1 valid + 1 cross-scope + 1 tampered proposal: each checked independently!
      h.db.prepare(`UPDATE memory_remediation_proposals SET action_type = 'PROPOSE_ARCHIVE' WHERE id = ?`).run(pToExpire.id);

      const batch = h.remediationService.approveProposalsBatch(
        ws1AdminSession,
        adminPrincipal,
        {
          proposalIds: [pValid.id, pToExpire.id, pWs2.id],
          decision: 'APPROVED',
          reason: 'Batch review',
          enqueueExecution: false
        },
        t0
      );
      assert.equal(batch.succeededCount, 1);
      assert.equal(batch.failedCount, 2);
      assert.equal(batch.results[0]!.ok, true);
      assert.equal(batch.results[1]!.ok, false);
      assert.equal(batch.results[2]!.ok, false);

      // Seed one live unexpired lease for another worker AND one old expired lease for cleanup check
      const liveLease = h.leaseRepo.acquireLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: 'live-peer-job',
        workerId: 'healthy-peer',
        leaseDurationMs: 120_000,
        nowIso: '2026-12-01T12:00:50.000Z'
      });
      const oldExpiredLease = h.leaseRepo.acquireLease({
        resourceType: 'REMEDIATION',
        resourceId: 'old-expired-remed',
        workerId: 'dead-worker',
        leaseDurationMs: 1000,
        nowIso: '2026-12-01T10:00:00.000Z'
      });
      h.leaseRepo.reclaimExpiredLeases('2026-12-01T10:05:00.000Z');

      // Seed abandoned EXECUTING remediation whose updated_at is stale
      const mAbandon = h.memoryService.createMemory(ws1AdminSession, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'abandon.mem',
        content: 'Abandoned execution content'
      });
      const { proposal: pAbandon } = h.remediationService.createProposal(ws1AdminSession, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mAbandon.id,
        reason: 'Abandoned test',
        expiresInMs: 3_600_000
      }, t0);
      h.remediationService.approveProposal(ws1AdminSession, adminPrincipal, pAbandon.id, 'APPROVED', {
        reason: 'Approve abandon test',
        enqueueExecution: false,
        now: t0
      });
      h.db.prepare(`
        UPDATE memory_remediation_proposals
        SET status = 'EXECUTING', attempt_count = 1, updated_at = '2026-12-01T11:50:00.000Z'
        WHERE id = ?
      `).run(pAbandon.id);

      // Run maintenance at t0 + 10s (> 5s policy expirationMs!):
      // - pValid (unconsumed APPROVED) & pToExpire expire, plus pValid unused approval grant marked expired_at!
      // - pWs2 is untouched (scope isolated)!
      // - pDone stays COMPLETED and pRej stays REJECTED!
      // - pAbandon recovers to RETRYING!
      // - oldExpiredLease is cleaned up while liveLease stays ACTIVE!
      const tMaint = new Date('2026-12-01T12:01:00.000Z');
      const maint1 = h.remediationService.runRemediationMaintenance(ws1AdminSession, { now: tMaint });
      assert.equal(maint1.status, 'COMPLETED');
      assert.equal(maint1.expiredProposalsCount, 2);
      assert.equal(maint1.expiredApprovalsCount, 1);
      assert.equal(maint1.abandonedExecutionsRecoveredCount, 1);
      assert.equal(maint1.cleanedLeasesCount, 1);

      assert.equal(h.remediationRepo.getProposalById(pDone.id)?.status, 'COMPLETED');
      assert.equal(h.remediationRepo.getProposalById(pRej.id)?.status, 'REJECTED');
      assert.equal(h.remediationRepo.getProposalById(pWs2.id)?.status, 'AWAITING_APPROVAL');
      assert.equal(h.remediationRepo.getProposalById(pAbandon.id)?.status, 'RETRYING');
      assert.ok(h.remediationRepo.getApprovalByProposalId(pValid.id)?.expiredAt);
      // Expired approval can never be replayed
      await assert.rejects(
        () => h.remediationService.executeApprovedRemediation(pValid.id, { workerId: 'late-worker', now: tMaint }),
        (err: unknown) => err instanceof RemediationConflictError
      );
      // Live peer lease preserved; old lease deleted; m1/m2 content completely unmodified
      assert.equal(liveLease.acquired, true);
      assert.equal(oldExpiredLease.acquired, true);
      if (!liveLease.acquired || !oldExpiredLease.acquired) throw new Error('expected leases');
      assert.equal(h.leaseRepo.getLeaseById(liveLease.lease.id)?.status, 'ACTIVE');
      assert.equal(h.leaseRepo.getLeaseById(oldExpiredLease.lease.id), null);
      assert.equal(h.memoryRepo.getMemoryById(m1.id, { scopeType: 'WORKSPACE', scopeId: 'ws-1' })?.content, 'Mem 1');

      // Idempotency: second immediate run expires/cleans 0 more rows cleanly without modifying audit history
      const maint2 = h.remediationService.runRemediationMaintenance(ws1AdminSession, { now: tMaint });
      assert.equal(maint2.expiredProposalsCount, 0);
      assert.equal(maint2.expiredApprovalsCount, 0);
      assert.equal(maint2.abandonedExecutionsRecoveredCount, 0);
      assert.equal(maint2.cleanedLeasesCount, 0);
      assert.equal(h.remediationService.getProposal(ws1AdminSession, pValid.id).history.length >= 4, true);
    } finally {
      h.db.close();
    }
  });
});
