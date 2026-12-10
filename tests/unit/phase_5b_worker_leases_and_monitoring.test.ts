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
  BackgroundAgentOrchestrator,
  LeaseFencingError,
  type BackgroundJobCustomRunner
} from '../../src/index.ts';
import { HostMemoryAuthority } from '../../src/security/host-authority.ts';

const HOST_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

function buildUnitHarness(options: {
  dbPath?: string;
  workspaceRoot: string;
  maxConcurrentWorkers?: number;
  leaseDurationMs?: number;
  leaseRenewIntervalMs?: number;
  workerIdPrefix?: string;
  customRunners?: Map<string, BackgroundJobCustomRunner>;
}) {
  const db = new DatabaseManager(options.dbPath ?? ':memory:');
  const taskRepo = new TaskRepository(db);
  const auditRepo = new AuditRepository(db);
  const memoryRepo = new MemoryRepository(db);
  const leaseRepo = new WorkerLeaseRepository(db);
  const backgroundJobRepo = new BackgroundJobRepository(db, leaseRepo);
  const remediationRepo = new RemediationRepository(db, HOST_SECRET);

  const identityProvider = new TokenIdentityProvider([
    {
      token: 'p5b-ws1-admin-tok1',
      principalId: 'alice-admin',
      role: 'ADMIN',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'p5b-ws1-member-tok',
      principalId: 'bob-member',
      role: 'MEMBER',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'p5b-ws1-viewer-tok',
      principalId: 'carol-viewer',
      role: 'VIEWER',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-1' }]
    },
    {
      token: 'p5b-ws2-admin-tok2',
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
  for (const tool of standardTools) {
    toolRegistry.register(tool);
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

  const orchestrator = new BackgroundAgentOrchestrator({
    backgroundJobRepo,
    taskRepo,
    auditRepo,
    coordinator,
    authorizer: hostAuthority.authorizer,
    hostAuthority,
    remediationService,
    maxConcurrentWorkers: options.maxConcurrentWorkers ?? 2,
    leaseDurationMs: options.leaseDurationMs ?? 30_000,
    leaseRenewIntervalMs: options.leaseRenewIntervalMs ?? 10_000,
    workerIdPrefix: options.workerIdPrefix ?? 'worker-a',
    customRunners: options.customRunners
  });

  return {
    db,
    taskRepo,
    auditRepo,
    memoryRepo,
    leaseRepo,
    backgroundJobRepo,
    remediationRepo,
    hostAuthority,
    memoryService,
    remediationService,
    orchestrator
  };
}

describe('Phase 5B Unit: Distributed Worker Leases & Proactive Memory Monitoring', () => {
  const tempDirs: string[] = [];

  function mkWorkDir(): string {
    const dir = mkdtempSync(join(tmpdir(), 'dots-p5b-u-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('enforces mutual exclusion across two competing processes, cross-process concurrency limits, expiration, renewal, and fencing', () => {
    const dir = mkWorkDir();
    const dbPath = join(dir, 'leases.db');
    const h1 = buildUnitHarness({ dbPath, workspaceRoot: dir, workerIdPrefix: 'proc-1' });
    const h2 = buildUnitHarness({ dbPath, workspaceRoot: dir, workerIdPrefix: 'proc-2' });

    try {
      const t0 = new Date('2026-12-01T10:00:00.000Z');
      const ws1Admin = h1.hostAuthority.authorizer.authorizeUser({ credentials: 'p5b-ws1-admin-tok1' });

      // 1. Two independent processes race to acquire the exact same lease resource
      const first = h1.leaseRepo.acquireLease({
        resourceType: 'REMEDIATION',
        resourceId: 'rem-1',
        workerId: 'proc-1-w1',
        leaseDurationMs: 5000,
        nowIso: t0.toISOString()
      });
      const second = h2.leaseRepo.acquireLease({
        resourceType: 'REMEDIATION',
        resourceId: 'rem-1',
        workerId: 'proc-2-w1',
        leaseDurationMs: 5000,
        nowIso: new Date(t0.getTime() + 1000).toISOString()
      });

      assert.equal(first.acquired, true);
      assert.ok(first.lease);
      assert.equal(first.lease.fencingToken, 1);
      assert.equal(second.acquired, false);
      assert.equal(second.reason, 'ALREADY_LEASED');

      // 2. Renewal by holder extends expiration; renewal by non-holder fails
      const renewed = h1.leaseRepo.renewLease({
        resourceType: 'REMEDIATION',
        resourceId: 'rem-1',
        workerId: 'proc-1-w1',
        leaseToken: first.lease.leaseToken,
        fencingToken: first.lease.fencingToken,
        leaseDurationMs: 5000,
        nowIso: new Date(t0.getTime() + 2000).toISOString()
      });
      assert.equal(renewed.renewed, true);
      assert.equal(renewed.lease?.expiresAt, new Date(t0.getTime() + 7000).toISOString());

      const rogueRenew = h2.leaseRepo.renewLease({
        resourceType: 'REMEDIATION',
        resourceId: 'rem-1',
        workerId: 'proc-2-w1',
        leaseToken: 'forged-token-12345',
        fencingToken: 99,
        leaseDurationMs: 5000,
        nowIso: new Date(t0.getTime() + 2500).toISOString()
      });
      assert.equal(rogueRenew.renewed, false);

      // 3. After TTL expires (crashed holder), proc-2 atomically reclaims with monotonically higher fencingToken = 2
      const tExpired = new Date(t0.getTime() + 8000);
      const takeover = h2.leaseRepo.acquireLease({
        resourceType: 'REMEDIATION',
        resourceId: 'rem-1',
        workerId: 'proc-2-w1',
        leaseDurationMs: 5000,
        nowIso: tExpired.toISOString()
      });
      assert.equal(takeover.acquired, true);
      assert.ok(takeover.lease);
      assert.equal(takeover.lease.fencingToken, 2);

      // 4. Stale worker (fencingToken=1) attempting to assert or release fails with LeaseFencingError
      assert.throws(
        () =>
          h1.leaseRepo.assertValidLease({
            resourceType: 'REMEDIATION',
            resourceId: 'rem-1',
            workerId: 'proc-1-w1',
            leaseToken: first.lease!.leaseToken,
            fencingToken: first.lease!.fencingToken,
            nowIso: tExpired.toISOString()
          }),
        (err: unknown) => err instanceof LeaseFencingError
      );

      // Clean release by current holder (fencingToken=2), followed by third acquisition (fencingToken=3)
      const rel = h2.leaseRepo.releaseLease({
        resourceType: 'REMEDIATION',
        resourceId: 'rem-1',
        workerId: 'proc-2-w1',
        leaseToken: takeover.lease.leaseToken,
        fencingToken: takeover.lease.fencingToken,
        nowIso: new Date(tExpired.getTime() + 1000).toISOString()
      });
      assert.equal(rel.released, true);

      const third = h1.leaseRepo.acquireLease({
        resourceType: 'REMEDIATION',
        resourceId: 'rem-1',
        workerId: 'proc-1-w2',
        leaseDurationMs: 5000,
        nowIso: new Date(tExpired.getTime() + 1500).toISOString()
      });
      assert.equal(third.acquired, true);
      assert.equal(third.lease?.fencingToken, 3);

      // 5. Cross-process global concurrency ceiling on tryClaimNextJob
      const j1 = h1.orchestrator.submitJob(ws1Admin, {
        name: 'job-a',
        goal: 'First job',
        priority: 90,
        scheduledFor: t0.toISOString()
      }, { now: t0 });
      const j2 = h1.orchestrator.submitJob(ws1Admin, {
        name: 'job-b',
        goal: 'Second job',
        scheduledFor: t0.toISOString()
      }, { now: t0 });

      const c1 = h1.backgroundJobRepo.tryClaimNextJob('proc1-worker', t0.toISOString(), {
        leaseDurationMs: 10_000,
        maxGlobalConcurrent: 1
      });
      assert.ok(c1);
      assert.equal(c1.job.id, j1.id);

      // Second process cannot exceed maxGlobalConcurrent=1 while j1 holds an active lease
      const c2 = h2.backgroundJobRepo.tryClaimNextJob('proc2-worker', t0.toISOString(), {
        leaseDurationMs: 10_000,
        maxGlobalConcurrent: 1
      });
      assert.equal(c2, null);

      // Stale worker cannot commit completion if its lease token / fencing token was superseded
      assert.throws(
        () =>
          h1.backgroundJobRepo.completeJobSuccess(
            j1.id,
            c1.execution.id,
            '{}',
            new Date(t0.getTime() + 20_000).toISOString(),
            {
              workerId: c1.lease.workerId,
              leaseToken: c1.lease.leaseToken,
              fencingToken: c1.lease.fencingToken
            }
          ),
        (err: unknown) => err instanceof LeaseFencingError
      );
      assert.ok(j2.id);
    } finally {
      h1.db.close();
      h2.db.close();
    }
  });

  it('aborts in-flight worker on lease loss, fences stale commit, and recovers crashed leases without stealing live sibling leases', async () => {
    const dir = mkWorkDir();
    const dbPath = join(dir, 'fencing-recovery.db');

    let workerEntered = false;
    let workerSignalAborted = false;
    let workerCompletedNormally = false;
    let h1Ref: ReturnType<typeof buildUnitHarness> | null = null;
    let h2Ref: ReturnType<typeof buildUnitHarness> | null = null;

    const slowRunner: BackgroundJobCustomRunner = async ({ job, signal }) => {
      workerEntered = true;
      signal.addEventListener('abort', () => {
        workerSignalAborted = true;
      });

      // Wait until h2 steals/expires the lease at a simulated timestamp before t0
      const h2 = h2Ref!;
      // Force expiration of worker-1 lease in DB (strictly before simNowIso around 10:00:00Z)
      const expiresPast = '2026-12-01T09:59:59.000Z';
      h2.db.prepare(`UPDATE worker_leases SET expires_at = ? WHERE resource_id = ?`).run(expiresPast, job.id);
      h2.db.prepare(`UPDATE background_jobs SET lease_expires_at = ? WHERE id = ?`).run(expiresPast, job.id);

      // Wait until periodic lease renewal interval fires and detects lease loss
      await new Promise((resolve) => setTimeout(resolve, 90));
      workerCompletedNormally = !signal.aborted;
      return { ok: true };
    };

    const h1 = buildUnitHarness({
      dbPath,
      workspaceRoot: dir,
      workerIdPrefix: 'w1',
      leaseDurationMs: 60,
      leaseRenewIntervalMs: 25,
      customRunners: new Map([['slow-lose-lease', slowRunner]])
    });
    const h2 = buildUnitHarness({
      dbPath,
      workspaceRoot: dir,
      workerIdPrefix: 'w2',
      leaseDurationMs: 60_000,
      leaseRenewIntervalMs: 10_000,
      customRunners: new Map([['slow-lose-lease', async () => ({ winner: 'w2' })]])
    });
    h1Ref = h1;
    h2Ref = h2;

    try {
      const ws1Admin = h1.hostAuthority.authorizer.authorizeUser({ credentials: 'p5b-ws1-admin-tok1' });
      const t0 = new Date('2026-12-01T10:00:00.000Z');

      const job = h1.orchestrator.submitJob(ws1Admin, {
        name: 'fenced-job',
        goal: 'Test fencing',
        scheduledFor: t0.toISOString(),
        payload: { runner: 'slow-lose-lease' }
      }, { now: t0 });

      await h1.orchestrator.tick(t0);

      assert.equal(workerEntered, true);
      assert.equal(workerSignalAborted, true);
      assert.equal(workerCompletedNormally, false);

      // Stale worker did NOT mark job COMPLETED (because lease was expired & lost during renewal)
      const afterLoss = h1.backgroundJobRepo.getJobById(job.id)!;
      assert.equal(afterLoss.status, 'RUNNING');

      // Audit recorded WORKER_LEASE_FENCING_REJECTED
      const fencingAudits = (
        h1.db
          .prepare(`SELECT details_json FROM audit_events WHERE event_type = 'WORKER_LEASE_FENCING_REJECTED'`)
          .all() as Array<{ details_json: string }>
      ).filter((row) => (JSON.parse(row.details_json) as { jobId?: string }).jobId === job.id);
      assert.ok(fencingAudits.length >= 1);

      // Seed a second RUNNING job whose lease is still LIVE and owned by healthy worker
      const ws1AdminH2 = h2.hostAuthority.authorizer.authorizeUser({ credentials: 'p5b-ws1-admin-tok1' });
      const liveJob = h2.orchestrator.submitJob(ws1AdminH2, {
        name: 'healthy-sibling-job',
        goal: 'Should not be stolen during restart recovery',
        scheduledFor: t0.toISOString()
      }, { now: t0 });
      const claimedLive = h2.backgroundJobRepo.tryClaimNextJob('healthy-sibling', '2026-12-01T10:01:00.000Z', {
        leaseDurationMs: 120_000,
        maxGlobalConcurrent: 10
      });
      assert.ok(claimedLive);
      assert.equal(claimedLive.job.id, liveJob.id);

      // Process restart recovery at 10:01:30 reclaims expired fenced-job (attempt -> RETRYING),
      // while leaving healthy-sibling-job untouched (RUNNING, unexpired until 10:03:00)!
      await h2.orchestrator.recoverInterruptedJobs(new Date('2026-12-01T10:01:30.000Z'));

      const recovered = h2.backgroundJobRepo.getJobById(job.id)!;
      assert.equal(recovered.status, 'RETRYING');

      const stillHealthy = h2.backgroundJobRepo.getJobById(liveJob.id)!;
      assert.equal(stillHealthy.status, 'RUNNING');
      assert.equal(stillHealthy.workerId, 'healthy-sibling');
    } finally {
      await h1.orchestrator.stop();
      await h2.orchestrator.stop();
      h1.db.close();
      h2.db.close();
    }
  });

  it('proactively detects all 7 memory health conditions with evidence/reasons without assuming old age makes a memory false', () => {
    const dir = mkWorkDir();
    const h = buildUnitHarness({ workspaceRoot: dir });

    try {
      const ws1Admin = h.hostAuthority.authorizer.authorizeUser({ credentials: 'p5b-ws1-admin-tok1' });
      const ws2Admin = h.hostAuthority.authorizer.authorizeUser({ credentials: 'p5b-ws2-admin-tok2' });
      const sysTask = h.hostAuthority.createTask(h.taskRepo, {
        goal: 'Seed monitoring scenarios',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-1' }
      });
      const ws2Task = h.hostAuthority.createTask(h.taskRepo, {
        goal: 'Seed ws-2 isolation memory',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-2' }
      });

      const oldIso = '2025-01-01T00:00:00.000Z';
      const freshIso = '2026-12-01T09:00:00.000Z';

      // 1. Old memory -> STALE_MEMORY -> MARK_POTENTIALLY_STALE (never marks memory false or invalidates!)
      const mStale = h.memoryService.createMemory(ws1Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'stale.fact',
        content: 'Legacy API base path is /v1.',
        priority: 80
      });
      h.db.prepare(`UPDATE memories SET updated_at = ? WHERE id = ?`).run(oldIso, mStale.id);

      // 2. Conflicting claims -> CONFLICTING_CLAIMS -> REQUEST_HUMAN_REVIEW
      const mConflict = h.memoryService.createMemory(ws1Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'conflict.fact',
        content: 'Cache TTL is 60 seconds.',
        priority: 90
      });
      const cConflict = h.memoryRepo.addClaim({
        memoryId: mConflict.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        originalText: 'Cache TTL is 60 seconds.',
        taskId: sysTask.id
      });
      const eConSup = h.memoryRepo.addEvidence({
        memoryId: mConflict.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'Docs say 60s',
        relationship: 'SUPPORTS',
        taskId: sysTask.id,
        agentId: 'seed'
      });
      const eConCtr = h.memoryRepo.addEvidence({
        memoryId: mConflict.id,
        sourceType: 'CODE_VERIFICATION',
        snippet: 'Code says 120s',
        relationship: 'CONTRADICTS',
        taskId: sysTask.id,
        agentId: 'seed'
      });
      h.memoryRepo.addClaimEvidenceAssociation({
        claimId: cConflict.id,
        evidenceId: eConSup.id,
        memoryId: mConflict.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        relationship: 'SUPPORTS'
      });
      h.memoryRepo.addClaimEvidenceAssociation({
        claimId: cConflict.id,
        evidenceId: eConCtr.id,
        memoryId: mConflict.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        relationship: 'CONTRADICTS'
      });

      // 3. Unsupported evidence (SUPPORTS claim where CURRENT verification finds CONTRADICTS without conflict record) -> EVIDENCE_UNSUPPORTED
      const mUnsupported = h.memoryService.createMemory(ws1Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'unsupported.fact',
        content: 'Service supports HTTP/3 everywhere.',
        priority: 75
      });
      const cUnsup = h.memoryRepo.addClaim({
        memoryId: mUnsupported.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        originalText: 'Service supports HTTP/3 everywhere.',
        taskId: sysTask.id
      });
      const eUnsup = h.memoryRepo.addEvidence({
        memoryId: mUnsupported.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'HTTP/3 disabled in production config.',
        relationship: 'SUPPORTS',
        taskId: sysTask.id,
        agentId: 'seed'
      });
      h.memoryRepo.addClaimEvidenceAssociation({
        claimId: cUnsup.id,
        evidenceId: eUnsup.id,
        memoryId: mUnsupported.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        relationship: 'SUPPORTS'
      });
      h.db.prepare(`
        INSERT INTO claim_evidence_verifications (
          id, claim_id, evidence_id, scope_type, scope_id, status,
          verifier_id, verifier_version, prompt_policy_version, prompt_policy_hash,
          assumptions_hash, proposed_relationship, verification_outcome, confidence,
          explanation, created_at
        ) VALUES ('ver-unsup-1', ?, ?, 'WORKSPACE', 'ws-1', 'CURRENT', 'v1', '1', 'p1', 'h1', 'ah1', 'CONTRADICTS', 'PROPOSED', 0.9, 'Contradicted by docs', ?)
      `).run(cUnsup.id, eUnsup.id, freshIso);

      // 4. Invalidated (STALE) verification -> INVALIDATED_VERIFICATION -> REVERIFY_MEMORY
      const mInvalidVerif = h.memoryService.createMemory(ws1Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'invalid.verif',
        content: 'Pool max size is 20.',
        priority: 70
      });
      const cInv = h.memoryRepo.addClaim({
        memoryId: mInvalidVerif.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        originalText: 'Pool max size is 20.',
        taskId: sysTask.id
      });
      const eInv = h.memoryRepo.addEvidence({
        memoryId: mInvalidVerif.id,
        sourceType: 'CODE_VERIFICATION',
        snippet: 'max: 20',
        relationship: 'SUPPORTS',
        taskId: sysTask.id,
        agentId: 'seed'
      });
      h.memoryRepo.addClaimEvidenceAssociation({
        claimId: cInv.id,
        evidenceId: eInv.id,
        memoryId: mInvalidVerif.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        relationship: 'SUPPORTS'
      });
      h.db.prepare(`
        INSERT INTO claim_evidence_verifications (
          id, claim_id, evidence_id, scope_type, scope_id, status,
          verifier_id, verifier_version, prompt_policy_version, prompt_policy_hash,
          assumptions_hash, proposed_relationship, verification_outcome, confidence,
          explanation, created_at, stale_at, stale_reason
        ) VALUES ('ver-inv-1', ?, ?, 'WORKSPACE', 'ws-1', 'STALE', 'v1', '1', 'p1', 'h1', 'ah1', 'SUPPORTS', 'PROPOSED', 0.9, 'ok', ?, ?, 'EVIDENCE_EDITED')
      `).run(cInv.id, eInv.id, freshIso, freshIso);

      // 5. Repeated verification failures -> REPEATED_VERIFICATION_FAILURES (multiple AMBIGUOUS verifications)
      const mFailVerif = h.memoryService.createMemory(ws1Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'failing.verif',
        content: 'Webhook signature uses HMAC-SHA256.',
        priority: 70
      });
      const cFail = h.memoryRepo.addClaim({
        memoryId: mFailVerif.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        originalText: 'Webhook signature uses HMAC-SHA256.',
        taskId: sysTask.id
      });
      const eFail = h.memoryRepo.addEvidence({
        memoryId: mFailVerif.id,
        sourceType: 'CODE_VERIFICATION',
        snippet: 'hmac-sha256',
        relationship: 'SUPPORTS',
        taskId: sysTask.id,
        agentId: 'seed'
      });
      h.memoryRepo.addClaimEvidenceAssociation({
        claimId: cFail.id,
        evidenceId: eFail.id,
        memoryId: mFailVerif.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        relationship: 'SUPPORTS'
      });
      h.db.prepare(`
        INSERT INTO claim_evidence_verifications (
          id, claim_id, evidence_id, scope_type, scope_id, status,
          verifier_id, verifier_version, prompt_policy_version, prompt_policy_hash,
          assumptions_hash, proposed_relationship, verification_outcome, confidence,
          explanation, created_at
        ) VALUES
        ('ver-fail-1', ?, ?, 'WORKSPACE', 'ws-1', 'CURRENT', 'v1', '1', 'p1', 'h1', 'ah1', 'AMBIGUOUS', 'AMBIGUOUS', 0.4, 'Ambiguous 1', ?),
        ('ver-fail-2', ?, ?, 'WORKSPACE', 'ws-1', 'CURRENT', 'v2', '1', 'p1', 'h1', 'ah1', 'AMBIGUOUS', 'AMBIGUOUS', 0.45, 'Ambiguous 2', ?)
      `).run(cFail.id, eFail.id, freshIso, cFail.id, eFail.id, freshIso);

      // 6. Low confidence verification -> LOW_CONFIDENCE
      const mLowConf = h.memoryService.createMemory(ws1Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'low.confidence',
        content: 'Default shard count is 8.',
        priority: 60
      });
      const cLow = h.memoryRepo.addClaim({
        memoryId: mLowConf.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        originalText: 'Default shard count is 8.',
        taskId: sysTask.id
      });
      const eLow = h.memoryRepo.addEvidence({
        memoryId: mLowConf.id,
        sourceType: 'WEB_RESEARCH',
        snippet: 'Might be 8 in some builds',
        relationship: 'SUPPORTS',
        taskId: sysTask.id,
        agentId: 'seed'
      });
      h.memoryRepo.addClaimEvidenceAssociation({
        claimId: cLow.id,
        evidenceId: eLow.id,
        memoryId: mLowConf.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        relationship: 'SUPPORTS'
      });
      h.db.prepare(`
        INSERT INTO claim_evidence_verifications (
          id, claim_id, evidence_id, scope_type, scope_id, status,
          verifier_id, verifier_version, prompt_policy_version, prompt_policy_hash,
          assumptions_hash, proposed_relationship, verification_outcome, confidence,
          explanation, created_at
        ) VALUES ('ver-low-1', ?, ?, 'WORKSPACE', 'ws-1', 'CURRENT', 'v1', '1', 'p1', 'h1', 'ah1', 'SUPPORTS', 'PROPOSED', 0.25, 'weak confidence', ?)
      `).run(cLow.id, eLow.id, freshIso);

      // 7. Reverification required -> REVERIFICATION_REQUIRED
      const mReverify = h.memoryService.createMemory(ws1Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        key: 'needs.reverify',
        content: 'Session cookie SameSite is Lax.',
        priority: 65
      });
      const cRev = h.memoryRepo.addClaim({
        memoryId: mReverify.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        originalText: 'Session cookie SameSite is Lax.',
        taskId: sysTask.id
      });
      const eRev = h.memoryRepo.addEvidence({
        memoryId: mReverify.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'SameSite=Lax documented.',
        relationship: 'SUPPORTS',
        taskId: sysTask.id,
        agentId: 'seed'
      });
      h.memoryRepo.addClaimEvidenceAssociation({
        claimId: cRev.id,
        evidenceId: eRev.id,
        memoryId: mReverify.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-1',
        relationship: 'SUPPORTS'
      });

      // Seed an unrelated ws-2 stale memory to verify strict tenant isolation
      const ws2Mem = h.memoryService.createMemory(ws2Admin, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-2',
        key: 'ws2.stale',
        content: 'Workspace 2 secret config.',
        priority: 50
      });
      h.db.prepare(`UPDATE memories SET updated_at = ? WHERE id = ?`).run(oldIso, ws2Mem.id);
      assert.ok(ws2Task.id);

      const scan = h.remediationService.runProactiveMonitor(ws1Admin, {
        staleAfterDays: 30,
        minConfidence: 0.5,
        minRepeatedFailures: 2,
        proposeRemediations: true,
        now: new Date('2026-12-01T12:00:00.000Z')
      });

      const foundTypes = new Set(scan.createdProposals.map((p) => p.findingType));
      assert.equal(foundTypes.has('STALE_MEMORY'), true);
      assert.equal(foundTypes.has('CONFLICTING_CLAIMS'), true);
      assert.equal(foundTypes.has('EVIDENCE_UNSUPPORTED'), true);
      assert.equal(foundTypes.has('INVALIDATED_VERIFICATION'), true);
      assert.equal(foundTypes.has('REPEATED_VERIFICATION_FAILURES'), true);
      assert.equal(foundTypes.has('LOW_CONFIDENCE'), true);
      assert.equal(foundTypes.has('REVERIFICATION_REQUIRED'), true);

      // Every created proposal & finding preserves scope, reason, evidenceSnapshotJson, and detectedAt
      assert.ok(scan.report.findings.length >= 7);
      for (const p of scan.createdProposals) {
        assert.equal(p.scopeType, 'WORKSPACE');
        assert.equal(p.scopeId, 'ws-1');
        assert.ok(p.reason.length > 0);
        assert.ok(p.detectedAt.length > 0);
        assert.ok(p.evidenceSnapshotJson.length > 0);
        assert.notEqual(p.targetMemoryId, ws2Mem.id);
      }

      // Old memory stays ACTIVE without automatic falsification/archival/supersession
      assert.equal(h.memoryRepo.getMemoryById(mStale.id, { scopeType: 'WORKSPACE', scopeId: 'ws-1' })?.status, 'ACTIVE');
      assert.ok(scan.createdProposals.length >= 7);
      assert.ok(scan.createdProposals.every((p) => p.status === 'AWAITING_APPROVAL' && p.scopeId === 'ws-1'));

      // Re-scanning deduplicates active proposals without creating duplicates
      const rescan = h.remediationService.runProactiveMonitor(ws1Admin, {
        staleAfterDays: 30,
        minConfidence: 0.5,
        minRepeatedFailures: 2,
        proposeRemediations: true,
        now: new Date('2026-12-01T12:05:00.000Z')
      });
      assert.equal(rescan.createdProposals.length, 0);
      assert.equal(rescan.deduplicatedCount, scan.createdProposals.length);
    } finally {
      h.db.close();
    }
  });
});
