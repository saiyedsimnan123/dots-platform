import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fork } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import pg from 'pg';
import {
  DotsRuntime,
  MockModelProvider,
  PostgresLeaseAdapter,
  createNodePgExecutor,
  LeaseFencingError,
  ValidationError,
  type PostgresQueryClient
} from '../../src/index.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));
const MIGRATION_PATH = join(__dirname, '..', '..', 'docs', 'migrations', 'postgres', '001_worker_leases.sql');
const CHILD_WORKER_PATH = join(__dirname, 'pg_contention_child.ts');

const DATABASE_URL = process.env.DATABASE_URL ?? process.env.DOTS_TEST_POSTGRES_URL;
if (!DATABASE_URL || DATABASE_URL.trim() === '') {
  throw new Error(
    'DATABASE_URL (or DOTS_TEST_POSTGRES_URL) must be set to a live PostgreSQL instance to run tests/postgres/. ' +
    'Example: DATABASE_URL=postgres://dots:dots_test_pw@127.0.0.1:5433/dots_test npm run test:postgres'
  );
}

interface ChildOutcome {
  readonly workerId: string;
  readonly resourceId: string;
  readonly acquired: boolean;
  readonly reason: string | null;
  readonly fencingToken: number | null;
  readonly leaseToken: string | null;
}

async function runBarrierChildProcesses(specs: Array<{
  readonly workerId: string;
  readonly resourceId: string;
  readonly maxConcurrent?: number;
  readonly nowIso: string;
}>): Promise<ChildOutcome[]> {
  const readyChildren: Array<{ child: ReturnType<typeof fork>; workerId: string }> = [];
  const outputs = new Map<string, string>();
  const errors: string[] = [];

  const exitPromises = specs.map((spec) =>
    new Promise<void>((resolve, reject) => {
      const child = fork(CHILD_WORKER_PATH, [], {
        env: {
          ...process.env,
          DATABASE_URL: DATABASE_URL!,
          PG_TEST_RESOURCE_TYPE: 'BACKGROUND_JOB',
          PG_TEST_RESOURCE_ID: spec.resourceId,
          PG_TEST_WORKER_ID: spec.workerId,
          PG_TEST_DURATION_MS: '30000',
          PG_TEST_NOW_ISO: spec.nowIso,
          ...(spec.maxConcurrent !== undefined ? { PG_TEST_MAX_CONCURRENT: String(spec.maxConcurrent) } : {})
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
          readyChildren.push({ child, workerId: spec.workerId });
          if (readyChildren.length === specs.length) {
            // Release all child processes simultaneously across OS processes
            for (const entry of readyChildren) {
              entry.child.send({ go: true });
            }
          }
        }
      });
      child.on('exit', (code) => {
        if (code !== 0) {
          errors.push(`Worker ${spec.workerId} exited with ${code}: ${stderr}`);
          reject(new Error(`Worker ${spec.workerId} exited with ${code}: ${stderr}`));
          return;
        }
        outputs.set(spec.workerId, stdout);
        resolve();
      });
      child.on('error', reject);
    })
  );

  await Promise.all(exitPromises);
  assert.equal(errors.length, 0);
  return specs.map((s) => JSON.parse(outputs.get(s.workerId)!) as ChildOutcome);
}

describe('Phase 5D.1 Integration: PostgresLeaseAdapter against Real PostgreSQL Server', () => {
  let poolA: pg.Pool;
  let poolB: pg.Pool;
  let adapterA: PostgresLeaseAdapter;
  let adapterB: PostgresLeaseAdapter;
  let serverVersion = '';
  const tempDirs: string[] = [];

  before(async () => {
    poolA = new pg.Pool({ connectionString: DATABASE_URL!, max: 16 });
    poolB = new pg.Pool({ connectionString: DATABASE_URL!, max: 16 });
    adapterA = new PostgresLeaseAdapter(createNodePgExecutor(poolA));
    adapterB = new PostgresLeaseAdapter(createNodePgExecutor(poolB));

    const verRes = await poolA.query<{ version: string }>('SELECT version()');
    serverVersion = verRes.rows[0]?.version ?? 'unknown';
    assert.ok(serverVersion.toLowerCase().includes('postgresql'), `Expected PostgreSQL server, got: ${serverVersion}`);

    // Drop & re-apply migration from SQL file + verify idempotent adapter.initialize()
    await poolA.query('DROP TABLE IF EXISTS worker_leases CASCADE; DROP TABLE IF EXISTS worker_lease_counters CASCADE;');
    const ddl = readFileSync(MIGRATION_PATH, 'utf8');
    await poolA.query(ddl);

    // Concurrent cold-boot initialize() must be safe and idempotent
    await Promise.all([adapterA.initialize(), adapterB.initialize()]);
  });

  afterEach(async () => {
    await poolA.query('TRUNCATE TABLE worker_leases, worker_lease_counters');
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  after(async () => {
    await adapterA.close();
    await adapterB.close();
  });

  it('1. verifies schema constraints, partial unique index, and migration idempotency on PostgreSQL', async () => {
    const idxRes = await poolA.query<{ indexname: string; indexdef: string }>(
      `SELECT indexname, indexdef FROM pg_indexes WHERE tablename IN ('worker_leases', 'worker_lease_counters') ORDER BY indexname`
    );
    const names = idxRes.rows.map((r) => r.indexname);
    assert.ok(names.includes('idx_pg_worker_leases_active_resource'));
    assert.ok(names.includes('idx_pg_worker_leases_status_expires'));
    assert.ok(names.includes('idx_pg_worker_leases_fencing'));

    // Partial unique index directly rejects duplicate ACTIVE row at PostgreSQL storage level
    const tNow = '2026-12-11T10:00:00.000Z';
    const tExp = '2026-12-11T10:01:00.000Z';
    await poolA.query(
      `INSERT INTO worker_leases (
         id, resource_type, resource_id, worker_id, lease_token, fencing_token,
         status, lease_duration_ms, acquired_at, renewed_at, expires_at
       ) VALUES ('id-1', 'BACKGROUND_JOB', 'raw-dup', 'w1', 'tok-1', 1, 'ACTIVE', 5000, $1::timestamptz, $1::timestamptz, $2::timestamptz)`,
      [tNow, tExp]
    );
    await assert.rejects(
      () =>
        poolB.query(
          `INSERT INTO worker_leases (
             id, resource_type, resource_id, worker_id, lease_token, fencing_token,
             status, lease_duration_ms, acquired_at, renewed_at, expires_at
           ) VALUES ('id-2', 'BACKGROUND_JOB', 'raw-dup', 'w2', 'tok-2', 2, 'ACTIVE', 5000, $1::timestamptz, $1::timestamptz, $2::timestamptz)`,
          [tNow, tExp]
        ),
      (err: unknown) => (err as { code?: string }).code === '23505'
    );
  });

  it('2. enforces atomic concurrent lease acquisition and two independent clients competing on PostgreSQL', async () => {
    const nowIso = '2026-12-11T10:05:00.000Z';

    // 12 concurrent acquisitions across two independent pools using a synchronized barrier
    let releaseBarrier!: () => void;
    const barrier = new Promise<void>((resolve) => {
      releaseBarrier = resolve;
    });

    const racers = Array.from({ length: 12 }, async (_, idx) => {
      const adapter = idx % 2 === 0 ? adapterA : adapterB;
      await barrier;
      return adapter.acquireLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: 'contended-job-1',
        workerId: `worker-${idx}`,
        leaseDurationMs: 15_000,
        nowIso
      });
    });

    setImmediate(() => releaseBarrier());
    const results = await Promise.all(racers);

    const winners = results.filter((r) => r.acquired);
    const losers = results.filter((r) => !r.acquired);
    assert.equal(winners.length, 1, 'Exactly one concurrent racer may acquire ACTIVE lease');
    assert.equal(losers.length, 11);
    assert.equal(winners[0]!.acquired && winners[0]!.lease.fencingToken, 1);

    for (const loser of losers) {
      assert.equal(loser.acquired, false);
      if (!loser.acquired) {
        assert.equal(loser.reason, 'ALREADY_LEASED');
        assert.equal(loser.currentLease?.workerId, winners[0]!.acquired ? winners[0]!.lease.workerId : '');
      }
    }

    // Two distinct pools check active row count
    const dbCount = await poolB.query<{ cnt: number }>(
      `SELECT COUNT(*)::int AS cnt FROM worker_leases WHERE resource_id = 'contended-job-1' AND status = 'ACTIVE'`
    );
    assert.equal(dbCount.rows[0]?.cnt, 1);
  });

  it('3. enforces maxConcurrentForType under real concurrent contention across pools and ignores expired leases', async () => {
    const t0 = '2026-12-11T10:10:00.000Z';

    // 8 distinct resources raced concurrently with cap = 3 across poolA & poolB
    const results = await Promise.all(
      Array.from({ length: 8 }, (_, idx) => {
        const adapter = idx % 2 === 0 ? adapterA : adapterB;
        return adapter.acquireLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: `cap-job-${idx}`,
          workerId: `pool-worker-${idx}`,
          leaseDurationMs: 5000,
          nowIso: t0,
          maxConcurrentForType: 3
        });
      })
    );

    const acquired = results.filter((r) => r.acquired);
    const rejected = results.filter((r) => !r.acquired);
    assert.equal(acquired.length, 3);
    assert.equal(rejected.length, 5);
    for (const r of rejected) {
      if (!r.acquired) {
        assert.equal(r.reason, 'MAX_CONCURRENCY_REACHED');
      }
    }

    // Separate resourceType is completely isolated from BACKGROUND_JOB cap
    const otherType = await adapterB.acquireLease({
      resourceType: 'REMEDIATION',
      resourceId: 'rem-isolated-1',
      workerId: 'remed-worker',
      leaseDurationMs: 5000,
      nowIso: t0,
      maxConcurrentForType: 1
    });
    assert.equal(otherType.acquired, true);

    // After the 5000ms TTL expires, capacity frees cleanly even before cleanup runs
    const tAfter = '2026-12-11T10:10:06.000Z';
    const afterExpiry = await adapterA.acquireLease({
      resourceType: 'BACKGROUND_JOB',
      resourceId: 'cap-job-fresh',
      workerId: 'pool-worker-fresh',
      leaseDurationMs: 5000,
      nowIso: tAfter,
      maxConcurrentForType: 3
    });
    assert.equal(afterExpiry.acquired, true);
  });

  it('4. maintains monotonic fencing tokens, rejects stale fencing/workers, handles renewal/expiry/recovery/release idempotently', async () => {
    const t0 = '2026-12-11T10:20:00.000Z';
    const l1 = await adapterA.acquireLease({
      resourceType: 'MAINTENANCE_SWEEP',
      resourceId: 'sweep-1',
      workerId: 'node-1',
      leaseDurationMs: 5000,
      nowIso: t0
    });
    assert.equal(l1.acquired, true);
    if (!l1.acquired) throw new Error('expected l1');
    assert.equal(l1.lease.fencingToken, 1);

    // Renewal extends expiresAt by new duration
    const tRenew = '2026-12-11T10:20:03.000Z';
    const ren = await adapterB.renewLease({
      resourceType: 'MAINTENANCE_SWEEP',
      resourceId: 'sweep-1',
      workerId: 'node-1',
      leaseToken: l1.lease.leaseToken,
      fencingToken: 1,
      leaseDurationMs: 10_000,
      nowIso: tRenew
    });
    assert.equal(ren.renewed, true);
    if (ren.renewed) {
      assert.equal(ren.lease.expiresAt, '2026-12-11T10:20:13.000Z');
    }

    // Wrong workerId rejected on renew & assertValidLease
    const wrongWorkerRenew = await adapterA.renewLease({
      resourceType: 'MAINTENANCE_SWEEP',
      resourceId: 'sweep-1',
      workerId: 'impostor-node',
      leaseToken: l1.lease.leaseToken,
      fencingToken: 1,
      nowIso: tRenew
    });
    assert.equal(wrongWorkerRenew.renewed, false);
    if (!wrongWorkerRenew.renewed) {
      assert.equal(wrongWorkerRenew.reason, 'STALE_TOKEN');
    }

    await assert.rejects(
      () =>
        adapterB.assertValidLease({
          resourceType: 'MAINTENANCE_SWEEP',
          resourceId: 'sweep-1',
          workerId: 'node-1',
          leaseToken: l1.lease.leaseToken,
          fencingToken: 999,
          nowIso: tRenew
        }),
      LeaseFencingError
    );

    // After expiration (10:20:14), reclaiming allocates fencingToken=2 and rejects stale token 1
    const tExp = '2026-12-11T10:20:14.000Z';
    const l2 = await adapterB.acquireLease({
      resourceType: 'MAINTENANCE_SWEEP',
      resourceId: 'sweep-1',
      workerId: 'node-2',
      leaseDurationMs: 5000,
      nowIso: tExp
    });
    assert.equal(l2.acquired, true);
    if (!l2.acquired) throw new Error('expected l2');
    assert.equal(l2.reclaimedExpired, true);
    assert.equal(l2.lease.fencingToken, 2);

    await assert.rejects(
      () =>
        adapterA.assertValidLease({
          resourceType: 'MAINTENANCE_SWEEP',
          resourceId: 'sweep-1',
          workerId: 'node-1',
          leaseToken: l1.lease.leaseToken,
          fencingToken: 1,
          nowIso: tExp
        }),
      LeaseFencingError
    );

    // Safe release & idempotency
    const relWrong = await adapterA.releaseLease({
      resourceType: 'MAINTENANCE_SWEEP',
      resourceId: 'sweep-1',
      workerId: 'node-1',
      leaseToken: l1.lease.leaseToken,
      fencingToken: 1,
      nowIso: tExp
    });
    assert.equal(relWrong.released, false);

    const relOk = await adapterB.releaseLease({
      resourceType: 'MAINTENANCE_SWEEP',
      resourceId: 'sweep-1',
      workerId: 'node-2',
      leaseToken: l2.lease.leaseToken,
      fencingToken: 2,
      nowIso: '2026-12-11T10:20:15.000Z'
    });
    assert.equal(relOk.released, true);
    assert.equal(relOk.lease?.status, 'RELEASED');

    // Second release is idempotently released=false
    const relTwice = await adapterB.releaseLease({
      resourceType: 'MAINTENANCE_SWEEP',
      resourceId: 'sweep-1',
      workerId: 'node-2',
      leaseToken: l2.lease.leaseToken,
      fencingToken: 2,
      nowIso: '2026-12-11T10:20:15.500Z'
    });
    assert.equal(relTwice.released, false);

    // Acquire #3 -> let expire -> reclaimExpiredLeases(now, resourceType)
    const l3 = await adapterA.acquireLease({
      resourceType: 'MAINTENANCE_SWEEP',
      resourceId: 'sweep-1',
      workerId: 'node-3',
      leaseDurationMs: 2000,
      nowIso: '2026-12-11T10:20:16.000Z'
    });
    assert.equal(l3.acquired && l3.lease.fencingToken, 3);

    const reclaimed = await adapterB.reclaimExpiredLeases('2026-12-11T10:20:19.000Z', 'MAINTENANCE_SWEEP');
    assert.equal(reclaimed.length, 1);
    assert.equal(reclaimed[0]!.status, 'EXPIRED');

    // Cleanup removes historical EXPIRED/RELEASED rows, counter remains at 3 so next acquire gets 4
    const cleaned = await adapterA.cleanupExpiredOrReleasedLeases({
      olderThanIso: '2026-12-11T10:20:20.000Z',
      nowIso: '2026-12-11T10:20:20.000Z',
      resourceType: 'MAINTENANCE_SWEEP'
    });
    assert.equal(cleaned.deletedCount, 3);

    const l4 = await adapterA.acquireLease({
      resourceType: 'MAINTENANCE_SWEEP',
      resourceId: 'sweep-1',
      workerId: 'node-4',
      leaseDurationMs: 5000,
      nowIso: '2026-12-11T10:20:21.000Z'
    });
    assert.equal(l4.acquired && l4.lease.fencingToken, 4);
  });

  it('5. rolls back partial PostgreSQL work on failure, releases pool connections cleanly, and resists SQL injection', async () => {
    const executor = createNodePgExecutor(poolA);
    const totalBefore = poolA.totalCount;

    // 1. Injected mid-transaction exception must roll back counter update completely and release client
    await assert.rejects(
      () =>
        executor.withTransaction(async (tx: PostgresQueryClient) => {
          await tx.query(
            `INSERT INTO worker_lease_counters (resource_type, resource_id, last_fencing_token)
             VALUES ('CUSTOM', 'rollback-test', 1)`
          );
          throw new Error('INJECTED_PG_TX_FAILURE');
        }),
      /INJECTED_PG_TX_FAILURE/
    );

    const counterCheck = await poolB.query(
      `SELECT * FROM worker_lease_counters WHERE resource_id = 'rollback-test'`
    );
    assert.equal(counterCheck.rows.length, 0, 'Rolled-back transaction must NOT persist counter increment');
    assert.equal(poolA.waitingCount, 0);
    assert.ok(poolA.idleCount >= Math.min(1, totalBefore), 'Checked-out client must be released after error');

    // 2. SQL injection resistance across resourceId, workerId, and listLeases filter
    const hostileId = `job'; DROP TABLE worker_leases; --`;
    const hostileWorker = `worker' OR '1'='1`;
    const safeAcq = await adapterA.acquireLease({
      resourceType: 'BACKGROUND_JOB',
      resourceId: hostileId,
      workerId: hostileWorker,
      leaseDurationMs: 5000,
      nowIso: '2026-12-11T10:30:00.000Z'
    });
    assert.equal(safeAcq.acquired, true);

    const listed = await adapterB.listLeases({
      resourceId: hostileId,
      workerId: hostileWorker
    });
    assert.equal(listed.length, 1);
    assert.equal(listed[0]!.resourceId, hostileId);
  });

  it('6. handles non-UTC session timezones and timezone-offset ISO strings accurately in UTC TIMESTAMPTZ', async () => {
    // Configure distinct non-UTC session timezones on separate PostgreSQL connections
    const nyClient = await poolA.connect();
    const tokyoClient = await poolB.connect();
    try {
      await nyClient.query(`SET TIME ZONE 'America/New_York'`);
      await tokyoClient.query(`SET TIME ZONE 'Asia/Tokyo'`);
      await nyClient.query(
        `INSERT INTO worker_lease_counters (resource_type, resource_id, last_fencing_token) VALUES ('BACKGROUND_JOB', 'tz-job', 1)`
      );
    } finally {
      nyClient.release();
      tokyoClient.release();
    }

    // 10:00:00-05:00 == 15:00:00.000Z; duration 5000ms -> expires 15:00:05.000Z
    const acq = await adapterA.acquireLease({
      resourceType: 'BACKGROUND_JOB',
      resourceId: 'tz-job',
      workerId: 'tz-worker-ny',
      leaseDurationMs: 5000,
      nowIso: '2026-12-11T10:00:00.000-05:00'
    });
    assert.equal(acq.acquired, true);
    if (!acq.acquired) throw new Error('expected tz acquire');
    assert.equal(acq.lease.acquiredAt, '2026-12-11T15:00:00.000Z');
    assert.equal(acq.lease.expiresAt, '2026-12-11T15:00:05.000Z');

    // Query at 15:00:04.000Z expressed as JST (+09:00 = Dec 12 00:00:04+09:00) -> STILL VALID
    const verified = await adapterB.assertValidLease({
      resourceType: 'BACKGROUND_JOB',
      resourceId: 'tz-job',
      workerId: 'tz-worker-ny',
      leaseToken: acq.lease.leaseToken,
      fencingToken: acq.lease.fencingToken,
      nowIso: '2026-12-12T00:00:04.000+09:00'
    });
    assert.equal(verified.workerId, 'tz-worker-ny');

    // Query at 15:00:05.000Z expressed as JST (+09:00 = Dec 12 00:00:05+09:00) -> EXPIRED
    await assert.rejects(
      () =>
        adapterB.assertValidLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: 'tz-job',
          workerId: 'tz-worker-ny',
          leaseToken: acq.lease.leaseToken,
          fencingToken: acq.lease.fencingToken,
          nowIso: '2026-12-12T00:00:05.000+09:00'
        }),
      LeaseFencingError
    );
  });

  it('7. enforces mutual exclusion and maxConcurrentForType across 6 independent OS processes against PostgreSQL', async () => {
    const nowIso = '2026-12-11T11:00:00.000Z';

    // Part A: 6 OS child processes racing for the exact same shared resource
    const singleOutcomes = await runBarrierChildProcesses(
      Array.from({ length: 6 }, (_, i) => ({
        workerId: `proc-single-${i}`,
        resourceId: 'os-shared-job',
        nowIso
      }))
    );
    const singleWinners = singleOutcomes.filter((o) => o.acquired);
    assert.equal(singleWinners.length, 1, 'Only 1 OS process may win contested PostgreSQL resource');
    assert.equal(singleWinners[0]!.fencingToken, 1);

    // Clear Part A's held lease so Part B starts with 0 active BACKGROUND_JOB leases
    await poolA.query('TRUNCATE TABLE worker_leases, worker_lease_counters');

    // Part B: 6 OS child processes racing for 6 different resources with maxConcurrentForType = 2
    const capOutcomes = await runBarrierChildProcesses(
      Array.from({ length: 6 }, (_, i) => ({
        workerId: `proc-cap-${i}`,
        resourceId: `os-cap-job-${i}`,
        maxConcurrent: 2,
        nowIso
      }))
    );
    const capWinners = capOutcomes.filter((o) => o.acquired);
    const capBlocked = capOutcomes.filter((o) => !o.acquired);
    assert.equal(capWinners.length, 2, 'Exactly 2 OS processes may hold BACKGROUND_JOB leases with cap=2');
    assert.equal(capBlocked.length, 4);
    assert.ok(capBlocked.every((b) => b.reason === 'MAX_CONCURRENCY_REACHED'));
  });

  it('8. runs DotsRuntime end-to-end with leaseBackend=postgres against PostgreSQL 17', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dots-p5d1-rt-'));
    tempDirs.push(dir);
    const adminToken = 'pg-runtime-admin-token-123';

    const runtimePool = new pg.Pool({ connectionString: DATABASE_URL!, max: 8 });
    const mockProvider = new MockModelProvider();
    mockProvider.enqueuePlan([
      {
        stepOrder: 1,
        description: 'Run PG runtime job 1',
        toolName: 'calculate',
        arguments: { expression: '6 * 7' },
        expectedOutcome: '42'
      }
    ]);
    mockProvider.enqueuePlan([
      {
        stepOrder: 1,
        description: 'Run PG runtime job 2',
        toolName: 'calculate',
        arguments: { expression: '10 + 5' },
        expectedOutcome: '15'
      }
    ]);
    const runtime = new DotsRuntime({
      dbPath: join(dir, 'dots-pg.db'),
      workspaceRoot: dir,
      silentLogs: true,
      enableScheduler: false,
      modelProvider: mockProvider,
      leaseBackend: 'postgres',
      postgresExecutor: createNodePgExecutor(runtimePool),
      tokens: [
        {
          token: adminToken,
          principalId: 'alice-pg',
          role: 'ADMIN',
          permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-pg-e2e' }]
        }
      ]
    });

    try {
      await runtime.start();
      const caller = runtime.authenticateUser(`Bearer ${adminToken}`).caller;

      const executed: string[] = [];
      // Enqueue 2 background jobs and run tick() using real PostgresLeaseAdapter
      const job1 = runtime.submitBackgroundJob(caller, {
        name: 'pg-rt-job-1',
        goal: 'Test PG backed orchestrator job 1',
        jobKind: 'AGENT_TASK'
      });
      const job2 = runtime.submitBackgroundJob(caller, {
        name: 'pg-rt-job-2',
        goal: 'Test PG backed orchestrator job 2',
        jobKind: 'AGENT_TASK'
      });
      await runtime.backgroundOrchestrator.tick();

      const updated1 = runtime.getBackgroundJob(caller, job1.id);
      const updated2 = runtime.getBackgroundJob(caller, job2.id);
      executed.push(updated1.status, updated2.status);
      assert.deepEqual(executed, ['COMPLETED', 'COMPLETED']);

      const pgRows = await poolA.query<{ count: number }>(
        `SELECT COUNT(*)::int AS count FROM worker_leases WHERE status = 'RELEASED'`
      );
      assert.ok((pgRows.rows[0]?.count ?? 0) >= 2, 'Completed runtime jobs must create and release real PostgreSQL leases');

      const health = runtime.getHealth();
      assert.equal(health.leaseBackend, 'postgres');
    } finally {
      await runtime.stop();
    }
  });
});

// Keep ValidationError import used so negative cap guard stays verified against PostgreSQL adapter directly too
describe('Phase 5D.1 Input Guard Verification', () => {
  it('rejects invalid maxConcurrentForType cleanly before touching PostgreSQL', async () => {
    const pool = new pg.Pool({ connectionString: DATABASE_URL!, max: 2 });
    const adapter = new PostgresLeaseAdapter(createNodePgExecutor(pool));
    try {
      await assert.rejects(
        () =>
          adapter.acquireLease({
            resourceType: 'BACKGROUND_JOB',
            resourceId: 'invalid-cap',
            workerId: 'w1',
            leaseDurationMs: 5000,
            maxConcurrentForType: -1
          }),
        ValidationError
      );
    } finally {
      await adapter.close();
    }
  });
});
