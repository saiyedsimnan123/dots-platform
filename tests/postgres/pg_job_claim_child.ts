import { BackgroundJobRepository, PostgresDatabaseManager, PostgresLeaseAdapter } from '../../src/index.ts';

async function main(): Promise<void> {
  const connectionString = process.env.DATABASE_URL;
  const workerId = process.env.PG_JOB_WORKER_ID ?? `worker-${process.pid}`;
  const nowIso = process.env.PG_JOB_NOW_ISO ?? new Date().toISOString();
  const maxGlobalConcurrent = process.env.PG_JOB_MAX_CONCURRENT
    ? Number(process.env.PG_JOB_MAX_CONCURRENT)
    : undefined;
  const iterations = Number(process.env.PG_JOB_CLAIM_ITERATIONS ?? '10');

  if (!connectionString) {
    throw new Error('DATABASE_URL is required for pg_job_claim_child.');
  }

  const pgDb = new PostgresDatabaseManager({ connectionString });
  await pgDb.initialize();
  const adapter = new PostgresLeaseAdapter(pgDb);
  const jobRepo = new BackgroundJobRepository(null, null, adapter, pgDb);

  await new Promise<void>((resolve) => {
    if (!process.send) {
      resolve();
      return;
    }
    process.once('message', () => resolve());
    process.send({ ready: workerId });
  });

  const claimedIds: Array<{ jobId: string; executionId: string; fencingToken: number }> = [];
  for (let i = 0; i < iterations; i++) {
    const claimed = await jobRepo.tryClaimNextJobWithAdapter(`${workerId}-${i}`, nowIso, {
      leaseDurationMs: 30_000,
      ...(maxGlobalConcurrent !== undefined ? { maxGlobalConcurrent } : {})
    });
    if (!claimed) {
      break;
    }
    claimedIds.push({
      jobId: claimed.job.id,
      executionId: claimed.execution.id,
      fencingToken: claimed.lease.fencingToken
    });
  }

  await pgDb.close();
  process.stdout.write(JSON.stringify({ workerId, claimedIds }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
