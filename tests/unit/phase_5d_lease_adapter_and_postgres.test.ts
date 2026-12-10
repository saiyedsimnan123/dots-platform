import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  DatabaseManager,
  DotsRuntime,
  TaskRepository,
  AuditRepository,
  MemoryRepository,
  ScheduleRepository,
  WorkerLeaseRepository,
  SqliteLeaseAdapter,
  PostgresLeaseAdapter,
  createNodePgExecutor,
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
  TaskScheduler,
  LeaseFencingError,
  ValidationError,
  type DistributedLeaseAdapter,
  type PostgresPoolLike,
  type PostgresQueryClient,
  type PostgresQueryExecutor,
  type PostgresQueryResult,
  type WorkerLease,
  type WorkerLeaseResourceType,
  type WorkerLeaseStatus,
  type ListWorkerLeasesFilter,
  type BackgroundJobCustomRunner
} from '../../src/index.ts';
import { HostMemoryAuthority } from '../../src/security/host-authority.ts';

const HOST_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const ADMIN_TOKEN = 'admin-secret-token-5d';

/**
 * Wraps a WorkerLeaseRepository as an external asynchronous DistributedLeaseAdapter
 * (`isLocalSqlite: false`) to exercise the full async adapter integration across
 * BackgroundJobRepository, BackgroundAgentOrchestrator, TaskScheduler, and MemoryRemediationService.
 */
class AsyncSimulatedExternalLeaseAdapter implements DistributedLeaseAdapter {
  public readonly backend = 'postgres' as const;
  public readonly isLocalSqlite = false;
  public initCalls = 0;
  public closeCalls = 0;
  private readonly inner: WorkerLeaseRepository;

  constructor(inner: WorkerLeaseRepository) {
    this.inner = inner;
  }

  public async initialize(): Promise<void> {
    this.initCalls += 1;
  }

  public async close(): Promise<void> {
    this.closeCalls += 1;
  }

  public async acquireLease(input: Parameters<WorkerLeaseRepository['acquireLease']>[0]) {
    await new Promise((r) => setTimeout(r, 2));
    return this.inner.acquireLease(input);
  }

  public async renewLease(input: Parameters<WorkerLeaseRepository['renewLease']>[0]) {
    await new Promise((r) => setTimeout(r, 2));
    return this.inner.renewLease(input);
  }

  public async assertValidLease(input: Parameters<WorkerLeaseRepository['assertValidLease']>[0]) {
    await new Promise((r) => setTimeout(r, 2));
    return this.inner.assertValidLease(input);
  }

  public async releaseLease(input: Parameters<WorkerLeaseRepository['releaseLease']>[0]) {
    await new Promise((r) => setTimeout(r, 2));
    return this.inner.releaseLease(input);
  }

  public async reclaimExpiredLeases(nowIso?: string, resourceType?: WorkerLeaseResourceType) {
    return this.inner.reclaimExpiredLeases(nowIso, resourceType);
  }

  public async cleanupExpiredOrReleasedLeases(
    params: Parameters<WorkerLeaseRepository['cleanupExpiredOrReleasedLeases']>[0]
  ) {
    return this.inner.cleanupExpiredOrReleasedLeases(params);
  }

  public async countActiveLeases(nowIso?: string, resourceType?: WorkerLeaseResourceType) {
    return this.inner.countActiveLeases(nowIso, resourceType);
  }

  public async getActiveLeaseForResource(resourceType: WorkerLeaseResourceType, resourceId: string) {
    return this.inner.getActiveLeaseForResource(resourceType, resourceId);
  }

  public async getLeaseById(id: string) {
    return this.inner.getLeaseById(id);
  }

  public async listLeases(filter?: ListWorkerLeasesFilter) {
    return this.inner.listLeases(filter);
  }
}

/**
 * In-memory PostgreSQL SQL test double implementing only the parameterized queries
 * issued by PostgresLeaseAdapter. Verifies SQL parameter ordering, transaction lifecycle,
 * fencing counter bumps, unique index 23505 handling, UTC timestamp comparison, and cleanup.
 * Does NOT constitute live multi-node PostgreSQL server verification.
 */
class InMemoryPostgresPoolMock implements PostgresPoolLike {
  public readonly executedSql: string[] = [];
  public schemaInitialized = false;
  public closed = false;
  public injectNextInsertUniqueViolation = false;
  public beginCount = 0;
  public commitCount = 0;
  public rollbackCount = 0;

  private readonly counters = new Map<string, number>();
  private readonly leases = new Map<string, {
    id: string;
    resource_type: WorkerLeaseResourceType;
    resource_id: string;
    worker_id: string;
    lease_token: string;
    fencing_token: number;
    status: WorkerLeaseStatus;
    lease_duration_ms: number;
    acquired_at: Date;
    renewed_at: Date;
    expires_at: Date;
    released_at: Date | null;
    metadata_json: string | null;
  }>();

  public async connect(): Promise<PostgresQueryClient & { release(err?: unknown): void }> {
    return {
      query: <R = Record<string, unknown>>(sql: string, params?: readonly unknown[]) =>
        this.query<R>(sql, params),
      release: () => {
        // no-op in mock
      }
    };
  }

  public async end(): Promise<void> {
    this.closed = true;
  }

  public async query<R = Record<string, unknown>>(
    sql: string,
    params: readonly unknown[] = []
  ): Promise<PostgresQueryResult<R>> {
    const normalized = sql.replace(/\s+/g, ' ').trim();
    this.executedSql.push(normalized);

    if (normalized === 'BEGIN') {
      this.beginCount += 1;
      return { rows: [] };
    }
    if (normalized === 'COMMIT') {
      this.commitCount += 1;
      return { rows: [] };
    }
    if (normalized === 'ROLLBACK') {
      this.rollbackCount += 1;
      return { rows: [] };
    }
    if (normalized.includes('CREATE TABLE IF NOT EXISTS worker_lease_counters')) {
      this.schemaInitialized = true;
      return { rows: [] };
    }
    if (normalized.startsWith('SELECT pg_advisory_xact_lock')) {
      return { rows: [] };
    }

    if (normalized.startsWith('SELECT * FROM worker_leases WHERE resource_type = $1 AND resource_id = $2 AND status = \'ACTIVE\' LIMIT 1')) {
      const [rtype, rid] = params as [WorkerLeaseResourceType, string];
      const match = Array.from(this.leases.values()).find(
        (l) => l.resource_type === rtype && l.resource_id === rid && l.status === 'ACTIVE'
      );
      return { rows: match ? [match as unknown as R] : [] };
    }

    if (normalized.startsWith('SELECT * FROM worker_leases WHERE resource_type = $1 AND resource_id = $2 AND lease_token = $3 LIMIT 1')) {
      const [rtype, rid, token] = params as [WorkerLeaseResourceType, string, string];
      const match = Array.from(this.leases.values()).find(
        (l) => l.resource_type === rtype && l.resource_id === rid && l.lease_token === token
      );
      return { rows: match ? [match as unknown as R] : [] };
    }

    if (normalized.startsWith('SELECT * FROM worker_leases WHERE lease_token = $1 LIMIT 1')) {
      const [token] = params as [string];
      const match = Array.from(this.leases.values()).find((l) => l.lease_token === token);
      return { rows: match ? [match as unknown as R] : [] };
    }

    if (normalized.startsWith('SELECT * FROM worker_leases WHERE id = $1 LIMIT 1')) {
      const [id] = params as [string];
      const match = this.leases.get(id);
      return { rows: match ? [match as unknown as R] : [] };
    }

    if (normalized.startsWith('INSERT INTO worker_lease_counters')) {
      const [rtype, rid] = params as [string, string];
      const key = `${rtype}:${rid}`;
      const next = (this.counters.get(key) ?? 0) + 1;
      this.counters.set(key, next);
      return { rows: [{ last_fencing_token: next } as unknown as R] };
    }

    if (normalized.startsWith('INSERT INTO worker_leases')) {
      if (this.injectNextInsertUniqueViolation) {
        this.injectNextInsertUniqueViolation = false;
        const err = new Error('duplicate key value violates unique constraint "idx_pg_worker_leases_active_resource"') as Error & { code: string };
        err.code = '23505';
        throw err;
      }
      const [
        id, rtype, rid, wid, token, fencing, durationMs, acqAt, renAt, expAt, meta
      ] = params as [string, WorkerLeaseResourceType, string, string, string, number, number, string, string, string, string | null];

      const existingActive = Array.from(this.leases.values()).find(
        (l) => l.resource_type === rtype && l.resource_id === rid && l.status === 'ACTIVE'
      );
      if (existingActive) {
        const err = new Error('duplicate key value violates unique constraint "idx_pg_worker_leases_active_resource"') as Error & { code: string };
        err.code = '23505';
        throw err;
      }

      const row = {
        id,
        resource_type: rtype,
        resource_id: rid,
        worker_id: wid,
        lease_token: token,
        fencing_token: fencing,
        status: 'ACTIVE' as WorkerLeaseStatus,
        lease_duration_ms: durationMs,
        acquired_at: new Date(acqAt),
        renewed_at: new Date(renAt),
        expires_at: new Date(expAt),
        released_at: null,
        metadata_json: meta
      };
      this.leases.set(id, row);
      return { rows: [row as unknown as R] };
    }

    if (normalized.startsWith('UPDATE worker_leases SET status = \'EXPIRED\' WHERE id = $1')) {
      const [id] = params as [string];
      const row = this.leases.get(id);
      if (row && row.status === 'ACTIVE') {
        row.status = 'EXPIRED';
      }
      return { rows: [] };
    }

    if (normalized.startsWith('UPDATE worker_leases SET renewed_at = $1::timestamptz, expires_at = $2::timestamptz')) {
      const [renAt, expAt, id, token, fencing] = params as [string, string, string, string, number];
      const row = this.leases.get(id);
      if (row && row.status === 'ACTIVE' && row.lease_token === token && row.fencing_token === fencing) {
        row.renewed_at = new Date(renAt);
        row.expires_at = new Date(expAt);
        return { rows: [row as unknown as R] };
      }
      return { rows: [] };
    }

    if (normalized.startsWith('UPDATE worker_leases SET status = \'RELEASED\'')) {
      const [relAt, rtype, rid, wid, token, fencing] = params as [string, string, string, string, string, number];
      const match = Array.from(this.leases.values()).find(
        (l) =>
          l.resource_type === rtype &&
          l.resource_id === rid &&
          l.worker_id === wid &&
          l.lease_token === token &&
          l.fencing_token === fencing &&
          l.status === 'ACTIVE'
      );
      if (!match) {
        return { rows: [] };
      }
      match.status = 'RELEASED';
      match.released_at = new Date(relAt);
      return { rows: [match as unknown as R] };
    }

    if (normalized.startsWith('UPDATE worker_leases SET status = \'EXPIRED\' WHERE status = \'ACTIVE\' AND expires_at <= $1::timestamptz')) {
      const [nowIso, rtype] = params as [string, WorkerLeaseResourceType?];
      const nowMs = new Date(nowIso).getTime();
      const updated: Array<Record<string, unknown>> = [];
      for (const row of this.leases.values()) {
        if (row.status === 'ACTIVE' && row.expires_at.getTime() <= nowMs && (!rtype || row.resource_type === rtype)) {
          row.status = 'EXPIRED';
          updated.push(row as unknown as Record<string, unknown>);
        }
      }
      return { rows: updated as unknown as R[] };
    }

    if (normalized.startsWith('DELETE FROM worker_leases WHERE status IN (\'EXPIRED\', \'RELEASED\')')) {
      const [olderThanIso, rtype] = params as [string, WorkerLeaseResourceType?];
      const cutoffMs = new Date(olderThanIso).getTime();
      const deleted: Array<{ id: string }> = [];
      for (const [id, row] of Array.from(this.leases.entries())) {
        if (row.status === 'EXPIRED' || row.status === 'RELEASED') {
          const ts = (row.released_at ?? row.expires_at).getTime();
          if (ts <= cutoffMs && (!rtype || row.resource_type === rtype)) {
            this.leases.delete(id);
            deleted.push({ id });
          }
        }
      }
      return { rows: deleted as unknown as R[] };
    }

    if (normalized.startsWith('SELECT COUNT(*)::int AS cnt FROM worker_leases')) {
      const [nowIso, rtype] = params as [string, WorkerLeaseResourceType?];
      const nowMs = new Date(nowIso).getTime();
      const cnt = Array.from(this.leases.values()).filter(
        (l) => l.status === 'ACTIVE' && l.expires_at.getTime() > nowMs && (!rtype || l.resource_type === rtype)
      ).length;
      return { rows: [{ cnt } as unknown as R] };
    }

    if (normalized.startsWith('SELECT * FROM worker_leases') && normalized.includes('ORDER BY acquired_at DESC')) {
      const limit = Number(params[params.length - 2] ?? 50);
      const offset = Number(params[params.length - 1] ?? 0);
      let rows = Array.from(this.leases.values());
      const filterPairs: Array<[string, unknown]> = [];
      const clauseMatches = Array.from(normalized.matchAll(/(\w+)\s*=\s*\$\d+/g));
      clauseMatches.forEach((m, idx) => {
        filterPairs.push([m[1]!, params[idx]]);
      });
      for (const [col, val] of filterPairs) {
        rows = rows.filter((r) => String((r as Record<string, unknown>)[col]) === String(val));
      }
      rows.sort((a, b) => b.acquired_at.getTime() - a.acquired_at.getTime());
      return { rows: rows.slice(offset, offset + limit) as unknown as R[] };
    }

    throw new Error(`Unsupported mock PostgreSQL query: ${normalized}`);
  }
}

function buildAdapterOrchestratorHarness(options: {
  dbPath?: string;
  leaseDbPath?: string;
  workspaceRoot: string;
  maxConcurrentWorkers?: number;
  leaseDurationMs?: number;
  leaseRenewIntervalMs?: number;
  workerIdPrefix?: string;
  customRunners?: Map<string, BackgroundJobCustomRunner>;
}) {
  const db = new DatabaseManager(options.dbPath ?? ':memory:');
  const leaseDb = options.leaseDbPath ? new DatabaseManager(options.leaseDbPath) : db;
  const externalLeaseRepo = new WorkerLeaseRepository(leaseDb);
  const leaseAdapter = new AsyncSimulatedExternalLeaseAdapter(externalLeaseRepo);

  const taskRepo = new TaskRepository(db);
  const auditRepo = new AuditRepository(db);
  const memoryRepo = new MemoryRepository(db);
  const scheduleRepo = new ScheduleRepository(db);
  const workerLeaseRepo = new WorkerLeaseRepository(db);
  const backgroundJobRepo = new BackgroundJobRepository(db, workerLeaseRepo, leaseAdapter);
  const remediationRepo = new RemediationRepository(db, HOST_SECRET);

  const identityProvider = new TokenIdentityProvider([
    {
      token: ADMIN_TOKEN,
      principalId: 'alice-admin',
      role: 'ADMIN',
      permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-5d' }]
    }
  ]);
  const hostAuthority = new HostMemoryAuthority({ hostSecret: HOST_SECRET, taskRepo, identityProvider });
  const authorizer = hostAuthority.authorizer;
  const coordinator = new TaskCoordinator({
    taskRepo,
    auditRepo,
    toolRegistry: new ToolRegistry(standardTools),
    policyEngine: new PolicyEngine({ workspaceRoot: options.workspaceRoot, autoApproveTier2: true, autoApproveTier3: false }),
    approvalBroker: new ApprovalBroker(taskRepo, auditRepo),
    verifier: new VerificationEngine(),
    budgetTracker: new TokenBudgetTracker({ db, maxCostPerTaskUsd: 5.0 }),
    modelProvider: new MockModelProvider(),
    memoryService: new MemoryService({ memoryRepo, auditRepo, taskRepo, authorizer, hostAuthority }),
    authorizer,
    hostAuthority,
    workspaceRoot: options.workspaceRoot
  });

  const memoryService = new MemoryService({ memoryRepo, auditRepo, taskRepo, authorizer, hostAuthority });
  const remediationService = new MemoryRemediationService({
    memoryService,
    memoryRepo,
    remediationRepo,
    backgroundJobRepo,
    auditRepo,
    taskRepo,
    authorizer,
    hostAuthority,
    leaseAdapter
  });

  const orchestrator = new BackgroundAgentOrchestrator({
    backgroundJobRepo,
    taskRepo,
    auditRepo,
    coordinator,
    authorizer,
    hostAuthority,
    remediationService,
    leaseAdapter,
    customRunners: options.customRunners,
    maxConcurrentWorkers: options.maxConcurrentWorkers ?? 2,
    pollIntervalMs: 100,
    leaseDurationMs: options.leaseDurationMs ?? 300,
    leaseRenewIntervalMs: options.leaseRenewIntervalMs ?? 60,
    workerIdPrefix: options.workerIdPrefix ?? 'node'
  });

  const scheduler = new TaskScheduler({
    scheduleRepo,
    taskRepo,
    auditRepo,
    coordinator,
    authorizer,
    hostAuthority,
    remediationService,
    workerLeaseRepo,
    leaseAdapter,
    pollIntervalMs: 100,
    maxConcurrentSchedules: 2
  });

  return {
    db,
    leaseDb,
    leaseAdapter,
    externalLeaseRepo,
    taskRepo,
    memoryRepo,
    memoryService,
    backgroundJobRepo,
    remediationRepo,
    remediationService,
    orchestrator,
    scheduler,
    authorizer,
    hostAuthority,
    adminCaller: authorizer.authorizeUser({ credentials: ADMIN_TOKEN }),
    close: () => {
      if (leaseDb !== db) {
        leaseDb.close();
      }
      db.close();
    }
  };
}

describe('Phase 5D Unit: DistributedLeaseAdapter, Async Orchestrator Integration & Postgres Contract Mock', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it('verifies SqliteLeaseAdapter async contract parity with fencing monotonicity and safe cleanup', async () => {
    const db = new DatabaseManager(':memory:');
    try {
      const adapter: DistributedLeaseAdapter = new SqliteLeaseAdapter(new WorkerLeaseRepository(db));
      assert.equal(adapter.backend, 'sqlite');
      assert.equal(adapter.isLocalSqlite, true);

      const t0 = '2026-06-01T12:00:00.000Z';
      const first = await adapter.acquireLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: 'job-sqlite-1',
        workerId: 'w1',
        leaseDurationMs: 5000,
        nowIso: t0
      });
      assert.equal(first.acquired, true);
      if (!first.acquired) throw new Error('expected first acquisition');
      assert.equal(first.lease.fencingToken, 1);

      const blocked = await adapter.acquireLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: 'job-sqlite-1',
        workerId: 'w2',
        leaseDurationMs: 5000,
        nowIso: '2026-06-01T12:00:02.000Z'
      });
      assert.equal(blocked.acquired, false);
      assert.equal(await adapter.countActiveLeases('2026-06-01T12:00:02.000Z', 'BACKGROUND_JOB'), 1);

      // Renew & assert valid
      const renewed = await adapter.renewLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: 'job-sqlite-1',
        workerId: 'w1',
        leaseToken: first.lease.leaseToken,
        fencingToken: first.lease.fencingToken,
        leaseDurationMs: 8000,
        nowIso: '2026-06-01T12:00:03.000Z'
      });
      assert.equal(renewed.renewed, true);

      // Expiry triggers reclaim + monotonic fencing token bump to 2
      const tExpired = '2026-06-01T12:00:12.000Z';
      const takeover = await adapter.acquireLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: 'job-sqlite-1',
        workerId: 'w2',
        leaseDurationMs: 5000,
        nowIso: tExpired
      });
      assert.equal(takeover.acquired, true);
      if (!takeover.acquired) throw new Error('expected takeover');
      assert.equal(takeover.reclaimedExpired, true);
      assert.equal(takeover.lease.fencingToken, 2);

      // Old worker fails closed on fencing assertion
      await assert.rejects(
        () =>
          adapter.assertValidLease({
            resourceType: 'BACKGROUND_JOB',
            resourceId: 'job-sqlite-1',
            workerId: 'w1',
            leaseToken: first.lease.leaseToken,
            fencingToken: first.lease.fencingToken,
            nowIso: tExpired
          }),
        LeaseFencingError
      );

      // Safe release + cleanup preserves counter monotonicity (next is 3)
      const rel = await adapter.releaseLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: 'job-sqlite-1',
        workerId: 'w2',
        leaseToken: takeover.lease.leaseToken,
        fencingToken: 2,
        nowIso: '2026-06-01T12:00:13.000Z'
      });
      assert.equal(rel.released, true);

      const cleaned = await adapter.cleanupExpiredOrReleasedLeases({
        olderThanIso: '2026-06-01T12:00:14.000Z',
        nowIso: '2026-06-01T12:00:14.000Z'
      });
      assert.equal(cleaned.deletedCount, 2);

      const third = await adapter.acquireLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: 'job-sqlite-1',
        workerId: 'w3',
        leaseDurationMs: 5000,
        nowIso: '2026-06-01T12:00:15.000Z'
      });
      assert.equal(third.acquired, true);
      if (third.acquired) {
        assert.equal(third.lease.fencingToken, 3);
      }
    } finally {
      db.close();
    }
  });

  it('prevents duplicate job execution, enforces concurrency limits, and fences stale workers across two orchestrators using an async external DistributedLeaseAdapter', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dots-p5d-orch-'));
    tempDirs.push(dir);
    const dbPath = join(dir, 'app.db');
    const leaseDbPath = join(dir, 'ext-leases.db');

    let executedCount = 0;
    const h1 = buildAdapterOrchestratorHarness({
      dbPath,
      leaseDbPath,
      workspaceRoot: dir,
      maxConcurrentWorkers: 1,
      leaseDurationMs: 250,
      leaseRenewIntervalMs: 50,
      workerIdPrefix: 'nodeA',
      customRunners: new Map<string, BackgroundJobCustomRunner>([
        ['count', async () => {
          executedCount += 1;
          await new Promise((r) => setTimeout(r, 40));
          return { executedCount };
        }],
        ['stallAndLoseLease', async ({ lease, signal }) => {
          // Force-expire or release lease externally in the external store to simulate split-brain/lease loss
          await h1.leaseAdapter.releaseLease({
            resourceType: 'BACKGROUND_JOB',
            resourceId: leaseJobId,
            workerId: lease.workerId,
            leaseToken: lease.leaseToken,
            fencingToken: lease.fencingToken,
            nowIso: new Date().toISOString()
          });
          await new Promise<void>((resolve) => {
            const t = setTimeout(resolve, 1000);
            t.unref?.();
            signal.addEventListener('abort', () => {
              clearTimeout(t);
              resolve();
            }, { once: true });
          });
          return { unexpected: true };
        }]
      ])
    });

    const h2 = buildAdapterOrchestratorHarness({
      dbPath,
      leaseDbPath,
      workspaceRoot: dir,
      maxConcurrentWorkers: 1,
      leaseDurationMs: 250,
      leaseRenewIntervalMs: 50,
      workerIdPrefix: 'nodeB',
      customRunners: new Map<string, BackgroundJobCustomRunner>([
        ['count', async () => {
          executedCount += 1;
          await new Promise((r) => setTimeout(r, 40));
          return { executedCount };
        }]
      ])
    });

    let leaseJobId = '';

    try {
      const now = new Date('2026-06-02T10:00:00.000Z');
      const job1 = h1.orchestrator.submitJob(h1.adminCaller, {
        name: 'shared-job-1',
        goal: 'Run once across competing nodes',
        payload: { runner: 'count' }
      }, { now });
      const job2 = h1.orchestrator.submitJob(h1.adminCaller, {
        name: 'shared-job-2',
        goal: 'Respect global concurrency = 1 across nodes',
        payload: { runner: 'count' }
      }, { now });

      // Both nodes race simultaneously with maxConcurrentWorkers=1 -> at most 1 job claims per tick globally!
      await Promise.all([h1.orchestrator.tick(now), h2.orchestrator.tick(now)]);
      assert.equal(executedCount, 1);

      // Second tick finishes remaining due job
      await Promise.all([h1.orchestrator.tick(new Date(now.getTime() + 100)), h2.orchestrator.tick(new Date(now.getTime() + 100))]);
      assert.equal(executedCount, 2);

      const final1 = h1.orchestrator.getJob(h1.adminCaller, job1.id);
      const final2 = h1.orchestrator.getJob(h1.adminCaller, job2.id);
      assert.equal(final1.status, 'COMPLETED');
      assert.equal(final2.status, 'COMPLETED');

      // Lease-loss abort & stale fencing protection through external async adapter:
      const lossJob = h1.orchestrator.submitJob(h1.adminCaller, {
        name: 'lease-loss-job',
        goal: 'Abort when external lease is lost mid-flight',
        payload: { runner: 'stallAndLoseLease' },
        maxRetries: 1
      }, { now });
      leaseJobId = lossJob.id;

      await h1.orchestrator.tick(now);
      const audits = h1.db.prepare(
        `SELECT event_type FROM audit_events WHERE event_type = 'WORKER_LEASE_FENCING_REJECTED'`
      ).all() as Array<{ event_type: string }>;
      assert.ok(audits.length >= 1, 'Expected WORKER_LEASE_FENCING_REJECTED audit on external lease loss');

      // Scheduler + Remediation maintenance via external async adapter
      const maintRun = await h1.remediationService.runRemediationMaintenanceAsync(h1.adminCaller, {
        config: { cleanupExpiredLeases: true, leaseRetentionMs: 100 },
        now: new Date(now.getTime() + 60_000)
      });
      assert.equal(maintRun.status, 'COMPLETED');

      // TaskScheduler mutual exclusion via external async DistributedLeaseAdapter:
      const scanSched = h1.scheduler.createSchedule(h1.adminCaller, {
        name: 'ext-lease-scan',
        goal: 'Scheduled proactive scan via external lease adapter',
        jobKind: 'PROACTIVE_REMEDIATION_SCAN',
        scheduleType: 'INTERVAL',
        intervalMs: 60_000,
        startAt: now.toISOString(),
        timezone: 'UTC'
      });
      const held = await h1.leaseAdapter.acquireLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: `schedule:${scanSched.id}`,
        workerId: 'competing-external-scheduler',
        leaseDurationMs: 60_000,
        nowIso: now.toISOString()
      });
      assert.equal(held.acquired, true);
      await h1.scheduler.tick(now);
      const schedRuns = h1.scheduler.listOccurrences(h1.adminCaller, scanSched.id);
      assert.ok(
        schedRuns.some((o) => o.status === 'FAILED' && (o.errorSummary ?? '').includes('active lease')),
        'TaskScheduler must respect active lease held by external DistributedLeaseAdapter'
      );
    } finally {
      h1.close();
      h2.close();
    }
  });

  it('verifies PostgresLeaseAdapter SQL contract, transaction handling, 23505 race guard, UTC expiry, and monotonic fencing via mock executor (NOT live PostgreSQL server)', async () => {
    const pool = new InMemoryPostgresPoolMock();
    const executor: PostgresQueryExecutor = createNodePgExecutor(pool);
    const pgAdapter = new PostgresLeaseAdapter(executor);

    assert.equal(pgAdapter.backend, 'postgres');
    assert.equal(pgAdapter.isLocalSqlite, false);

    await pgAdapter.initialize();
    assert.equal(pool.schemaInitialized, true);

    const t0 = '2026-06-03T08:00:00.000Z';
    const acq1 = await pgAdapter.acquireLease({
      resourceType: 'REMEDIATION',
      resourceId: 'rem-pg-1',
      workerId: 'pg-node-1',
      leaseDurationMs: 5000,
      nowIso: t0,
      metadata: { scopeType: 'WORKSPACE', scopeId: 'ws-5d' }
    });
    assert.equal(acq1.acquired, true);
    if (!acq1.acquired) throw new Error('expected pg acquire 1');
    assert.equal(acq1.lease.fencingToken, 1);
    assert.equal(acq1.lease.status, 'ACTIVE');
    assert.equal(acq1.lease.expiresAt, '2026-06-03T08:00:05.000Z');

    // Mutual exclusion while active
    const acqBlocked = await pgAdapter.acquireLease({
      resourceType: 'REMEDIATION',
      resourceId: 'rem-pg-1',
      workerId: 'pg-node-2',
      leaseDurationMs: 5000,
      nowIso: '2026-06-03T08:00:01.000Z'
    });
    assert.equal(acqBlocked.acquired, false);
    if (!acqBlocked.acquired) {
      assert.equal(acqBlocked.reason, 'ALREADY_LEASED');
      assert.equal(acqBlocked.currentLease?.workerId, 'pg-node-1');
    }

    // Concurrency ceiling enforced inside transaction
    const acqCap = await pgAdapter.acquireLease({
      resourceType: 'REMEDIATION',
      resourceId: 'rem-pg-second',
      workerId: 'pg-node-2',
      leaseDurationMs: 5000,
      nowIso: '2026-06-03T08:00:01.000Z',
      maxConcurrentForType: 1
    });
    assert.equal(acqCap.acquired, false);
    if (!acqCap.acquired) {
      assert.equal(acqCap.reason, 'MAX_CONCURRENCY_REACHED');
    }

    // Concurrent 23505 unique constraint violation on fresh resource falls back cleanly to ALREADY_LEASED
    pool.injectNextInsertUniqueViolation = true;
    const raceLoss = await pgAdapter.acquireLease({
      resourceType: 'REMEDIATION',
      resourceId: 'rem-pg-race',
      workerId: 'pg-node-2',
      leaseDurationMs: 5000,
      nowIso: '2026-06-03T08:00:01.000Z'
    });
    assert.equal(raceLoss.acquired, false);
    if (!raceLoss.acquired) {
      assert.equal(raceLoss.reason, 'ALREADY_LEASED');
    }

    // Renewal updates expiresAt strictly
    const ren = await pgAdapter.renewLease({
      resourceType: 'REMEDIATION',
      resourceId: 'rem-pg-1',
      workerId: 'pg-node-1',
      leaseToken: acq1.lease.leaseToken,
      fencingToken: 1,
      leaseDurationMs: 10_000,
      nowIso: '2026-06-03T08:00:04.000Z'
    });
    assert.equal(ren.renewed, true);
    if (ren.renewed) {
      assert.equal(ren.lease.expiresAt, '2026-06-03T08:00:14.000Z');
    }

    // Expired lease reclaims atomically and increments fencing token to 2
    const acq2 = await pgAdapter.acquireLease({
      resourceType: 'REMEDIATION',
      resourceId: 'rem-pg-1',
      workerId: 'pg-node-2',
      leaseDurationMs: 5000,
      nowIso: '2026-06-03T08:00:15.000Z'
    });
    assert.equal(acq2.acquired, true);
    if (!acq2.acquired) throw new Error('expected pg acquire 2');
    assert.equal(acq2.reclaimedExpired, true);
    assert.equal(acq2.lease.fencingToken, 2);

    // Stale worker assertion fails closed with LeaseFencingError
    await assert.rejects(
      () =>
        pgAdapter.assertValidLease({
          resourceType: 'REMEDIATION',
          resourceId: 'rem-pg-1',
          workerId: 'pg-node-1',
          leaseToken: acq1.lease.leaseToken,
          fencingToken: 1,
          nowIso: '2026-06-03T08:00:16.000Z'
        }),
      LeaseFencingError
    );

    // Count, list, release & cleanup
    assert.equal(await pgAdapter.countActiveLeases('2026-06-03T08:00:16.000Z', 'REMEDIATION'), 1);
    const listed = await pgAdapter.listLeases({ resourceType: 'REMEDIATION', workerId: 'pg-node-2' });
    assert.equal(listed.length, 1);

    const released = await pgAdapter.releaseLease({
      resourceType: 'REMEDIATION',
      resourceId: 'rem-pg-1',
      workerId: 'pg-node-2',
      leaseToken: acq2.lease.leaseToken,
      fencingToken: 2,
      nowIso: '2026-06-03T08:00:17.000Z'
    });
    assert.equal(released.released, true);

    const cleanup = await pgAdapter.cleanupExpiredOrReleasedLeases({
      olderThanIso: '2026-06-03T08:00:18.000Z',
      nowIso: '2026-06-03T08:00:18.000Z',
      resourceType: 'REMEDIATION'
    });
    assert.equal(cleanup.deletedCount, 2);

    // Fencing counter still survived cleanup (next is 3)
    const acq3 = await pgAdapter.acquireLease({
      resourceType: 'REMEDIATION',
      resourceId: 'rem-pg-1',
      workerId: 'pg-node-3',
      leaseDurationMs: 5000,
      nowIso: '2026-06-03T08:00:19.000Z'
    });
    assert.equal(acq3.acquired, true);
    if (acq3.acquired) {
      assert.equal(acq3.lease.fencingToken, 3);
    }

    assert.ok(pool.beginCount > 0 && pool.commitCount > 0 && pool.rollbackCount >= 1);
    await pgAdapter.close();
    assert.equal(pool.closed, true);
  });

  it('wires configured postgres leaseBackend into DotsRuntime fail-closed when executor missing and cleanly when provided', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dots-p5d-rt-'));
    tempDirs.push(dir);

    assert.throws(
      () =>
        new DotsRuntime({
          dbPath: join(dir, 'fail.db'),
          workspaceRoot: dir,
          silentLogs: true,
          enableScheduler: false,
          leaseBackend: 'postgres'
        }),
      ValidationError
    );

    const pool = new InMemoryPostgresPoolMock();
    const executor = createNodePgExecutor(pool);
    const runtime = new DotsRuntime({
      dbPath: join(dir, 'ok.db'),
      workspaceRoot: dir,
      silentLogs: true,
      enableScheduler: false,
      leaseBackend: 'postgres',
      postgresExecutor: executor,
      tokens: [
        {
          token: ADMIN_TOKEN,
          principalId: 'alice',
          role: 'ADMIN',
          permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-pg' }]
        }
      ]
    });

    await runtime.start();
    assert.equal(pool.schemaInitialized, true);
    assert.equal(runtime.leaseAdapter.backend, 'postgres');

    const health = runtime.getHealth();
    assert.equal(health.leaseBackend, 'postgres');

    const caller = runtime.authenticateUser(`Bearer ${ADMIN_TOKEN}`).caller;
    await runtime.leaseAdapter.acquireLease({
      resourceType: 'BACKGROUND_JOB',
      resourceId: 'job-pg-health',
      workerId: 'w-pg',
      leaseDurationMs: 5000,
      metadata: { scopeType: 'WORKSPACE', scopeId: 'ws-pg' }
    });
    const leases = await runtime.listWorkerLeasesAsync(caller);
    assert.equal(leases.length, 1);

    await runtime.stop();
    assert.equal(pool.closed, true);
  });
});
