import pg from 'pg';
import {
  PostgresLeaseAdapter,
  createNodePgExecutor,
  type WorkerLeaseResourceType
} from '../../src/index.ts';

async function main(): Promise<void> {
  const databaseUrl = process.env.DATABASE_URL;
  const resourceType = (process.env.PG_TEST_RESOURCE_TYPE ?? 'BACKGROUND_JOB') as WorkerLeaseResourceType;
  const resourceId = process.env.PG_TEST_RESOURCE_ID!;
  const workerId = process.env.PG_TEST_WORKER_ID!;
  const leaseDurationMs = Number(process.env.PG_TEST_DURATION_MS ?? '30000');
  const maxConcurrentRaw = process.env.PG_TEST_MAX_CONCURRENT;
  const maxConcurrentForType = maxConcurrentRaw ? Number(maxConcurrentRaw) : undefined;
  const nowIso = process.env.PG_TEST_NOW_ISO!;

  if (!databaseUrl || !resourceId || !workerId || !nowIso) {
    throw new Error('Missing required PG_TEST_* environment variables.');
  }

  const pool = new pg.Pool({ connectionString: databaseUrl, max: 4 });
  const adapter = new PostgresLeaseAdapter(createNodePgExecutor(pool));

  try {
    // Warm up TCP + PG connection before signaling ready for barrier release
    await pool.query('SELECT 1');

    if (process.send) {
      await new Promise<void>((resolve) => {
        process.once('message', () => resolve());
        process.send!({ ready: workerId });
      });
    }

    const res = await adapter.acquireLease({
      resourceType,
      resourceId,
      workerId,
      leaseDurationMs,
      nowIso,
      ...(maxConcurrentForType !== undefined ? { maxConcurrentForType } : {})
    });

    process.stdout.write(JSON.stringify({
      workerId,
      resourceId,
      acquired: res.acquired,
      reason: res.acquired ? null : res.reason,
      fencingToken: res.acquired ? res.lease.fencingToken : null,
      leaseToken: res.acquired ? res.lease.leaseToken : null
    }));
  } finally {
    await adapter.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
