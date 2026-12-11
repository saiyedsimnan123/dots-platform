import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  BackgroundJobRepository,
  DotsRuntime,
  PersistenceInitializationError,
  PersistenceQueryError,
  PostgresDatabaseManager,
  TaskRepository,
  ValidationError,
  loadRuntimeConfig,
  sanitizePostgresUrl,
  toUtcIso,
  validateQueryLimit,
  validateQueryOffset,
  type LoadRuntimeConfigOverrides,
  type PostgresQueryClient,
  type PostgresQueryExecutor
} from '../../src/index.ts';

function createFailingMockExecutor(rawErrorMsg: string): PostgresQueryExecutor {
  return {
    async query() {
      throw new Error(rawErrorMsg);
    },
    async withTransaction<T>(fn: (tx: PostgresQueryClient) => Promise<T>): Promise<T> {
      const tx: PostgresQueryClient = {
        async query() {
          throw new Error(rawErrorMsg);
        }
      };
      return await fn(tx);
    }
  };
}

describe('Phase 5E.1: Shared Persistence Architecture & Fail-Closed Unit Guarantees', () => {
  it('validates storageBackend/leaseBackend coherence and defaults leaseBackend=postgres when storageBackend=postgres', () => {
    const testTokens = [
      {
        token: 'tok-test-5e1-1234',
        principalId: 'u1',
        role: 'ADMIN' as const,
        permittedScopes: [{ scopeType: 'WORKSPACE' as const, scopeId: 'w1' }]
      }
    ];
    const defaultCfg = loadRuntimeConfig({ tokens: testTokens, env: {} });
    assert.equal(defaultCfg.storageBackend, 'sqlite');
    assert.equal(defaultCfg.leaseBackend, 'sqlite');

    const pgCfg = loadRuntimeConfig({
      tokens: testTokens,
      storageBackend: 'postgres',
      postgresUrl: 'postgres://alice:super_secret_pw@db.example.internal:5432/dots_prod',
      env: {}
    });
    assert.equal(pgCfg.storageBackend, 'postgres');
    assert.equal(pgCfg.leaseBackend, 'postgres');

    assert.throws(
      () =>
        loadRuntimeConfig({
          tokens: testTokens,
          storageBackend: 'postgres',
          leaseBackend: 'sqlite',
          postgresUrl: 'postgres://alice:pw@127.0.0.1:5432/dots',
          env: {}
        }),
      (err: unknown) => err instanceof ValidationError && /Incompatible backend configuration/.test(err.message)
    );

    assert.throws(
      () =>
        loadRuntimeConfig({
          tokens: testTokens,
          storageBackend: 'mysql' as NonNullable<LoadRuntimeConfigOverrides['storageBackend']>,
          env: {}
        }),
      (err: unknown) => err instanceof ValidationError
    );
  });

  it('sanitizes PostgreSQL URLs and never exposes credentials in errors or health diagnostics', async () => {
    const rawUrl = 'postgres://dots_admin:VerySecretPassword123!@10.0.1.5:5432/dots?sslpassword=secret2&sslmode=require';
    const sanitized = sanitizePostgresUrl(rawUrl);
    assert.ok(sanitized);
    assert.ok(!sanitized.includes('VerySecretPassword123'));
    assert.ok(!sanitized.includes('dots_admin'));
    assert.ok(!sanitized.includes('secret2'));
    assert.ok(sanitized.includes('10.0.1.5:5432/dots'));

    const dbMgr = new PostgresDatabaseManager({
      connectionString: rawUrl,
      executor: createFailingMockExecutor(`ECONNREFUSED ${rawUrl} password=VerySecretPassword123!`)
    });

    await assert.rejects(
      () => dbMgr.initialize(),
      (err: unknown) => {
        assert.ok(err instanceof PersistenceInitializationError);
        assert.ok(!err.message.includes('VerySecretPassword123'));
        assert.ok(!err.message.includes('dots_admin'));
        return true;
      }
    );

    const health = await dbMgr.checkHealth();
    assert.equal(health.configuredBackend, 'postgres');
    assert.equal(health.connected, false);
    assert.ok(health.sanitizedTarget && !health.sanitizedTarget.includes('VerySecretPassword123'));
    assert.ok(health.error && !health.error.includes('VerySecretPassword123'));
  });

  it('fails closed in DotsRuntime when storageBackend=postgres lacks connection credentials and prevents SQLite fallback', async () => {
    const testTokens = [
      {
        token: 'tok-test-5e1-1234',
        principalId: 'u1',
        role: 'ADMIN' as const,
        permittedScopes: [{ scopeType: 'WORKSPACE' as const, scopeId: 'w1' }]
      }
    ];
    assert.throws(
      () =>
        new DotsRuntime({
          tokens: testTokens,
          storageBackend: 'postgres',
          silentLogs: true,
          env: {}
        }),
      (err: unknown) => err instanceof PersistenceInitializationError
    );

    const failingRuntime = new DotsRuntime({
      tokens: testTokens,
      storageBackend: 'postgres',
      postgresUrl: 'postgres://dots:pw_never_leak@127.0.0.1:5999/nonexistent_db',
      postgresConnectionTimeoutMs: 500,
      silentLogs: true,
      enableScheduler: false,
      env: {}
    });
    assert.equal(failingRuntime.taskRepo.isPostgres, true);
    assert.equal(failingRuntime.backgroundJobRepo.isPostgres, true);

    await assert.rejects(
      () => failingRuntime.start(),
      (err: unknown) => {
        assert.ok(err instanceof PersistenceInitializationError);
        assert.ok(!err.message.includes('pw_never_leak'));
        return true;
      }
    );
    await failingRuntime.stop();
  });

  it('fails closed on synchronous TaskRepository and BackgroundJobRepository SQLite calls when backend=postgres', () => {
    const pgMgr = new PostgresDatabaseManager({
      executor: createFailingMockExecutor('not expected to execute synchronously')
    });
    const taskRepo = new TaskRepository(null, pgMgr);
    const jobRepo = new BackgroundJobRepository(null, null, undefined, pgMgr);

    assert.equal(taskRepo.backend, 'postgres');
    assert.equal(taskRepo.isPostgres, true);
    assert.equal(jobRepo.backend, 'postgres');
    assert.equal(jobRepo.isPostgres, true);

    assert.throws(() => taskRepo.db, (e: unknown) => e instanceof ValidationError);
    assert.throws(() => taskRepo.getTaskById('t1'), (e: unknown) => e instanceof ValidationError);
    assert.throws(
      () => taskRepo.createTask({ goal: 'x' }),
      (e: unknown) => e instanceof ValidationError && /createTaskAsync/.test(e.message)
    );

    assert.throws(() => jobRepo.db, (e: unknown) => e instanceof ValidationError);
    assert.throws(() => jobRepo.leaseRepo, (e: unknown) => e instanceof ValidationError);
    assert.throws(
      () => jobRepo.getJobById('j1'),
      (e: unknown) => e instanceof ValidationError && /getJobByIdAsync/.test(e.message)
    );
    assert.throws(
      () => jobRepo.listMaintenanceReports(),
      (e: unknown) => e instanceof ValidationError && /listMaintenanceReportsAsync/.test(e.message)
    );
  });

  it('validates query limits, offsets, UTC timestamps, and transaction rollback errors', async () => {
    assert.equal(validateQueryLimit(undefined, 25, 100), 25);
    assert.equal(validateQueryOffset(undefined, 0), 0);
    assert.throws(() => validateQueryLimit(0, 25, 100), ValidationError);
    assert.throws(() => validateQueryLimit(101, 25, 100), ValidationError);
    assert.throws(() => validateQueryOffset(-1), ValidationError);
    assert.throws(() => toUtcIso('not-a-timestamp'), ValidationError);
    assert.equal(toUtcIso('2026-06-01T12:00:00Z'), '2026-06-01T12:00:00.000Z');

    const txExecutor: PostgresQueryExecutor = {
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async withTransaction<T>(fn: (tx: PostgresQueryClient) => Promise<T>): Promise<T> {
        const tx: PostgresQueryClient = {
          async query() {
            throw new Error('simulated constraint error');
          }
        };
        return await fn(tx);
      }
    };

    const pgMgr = new PostgresDatabaseManager({ executor: txExecutor });
    await assert.rejects(
      () =>
        pgMgr.withTransaction(async (tx) => {
          await tx.query('SELECT 1');
        }),
      (err: unknown) => err instanceof PersistenceQueryError && /simulated constraint error/.test(err.message)
    );
  });
});
