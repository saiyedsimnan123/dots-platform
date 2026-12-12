/**
 * Next-Generation Dots AI Platform - Shared PostgreSQL Database Manager
 * Phase 5E.1: Pooled, Fail-Closed Multi-Host Persistence Foundation
 *
 * Guarantees:
 * - Parameterized queries ($1..$N) with connection pool lifecycle management.
 * - Advisory-locked versioned migrations tracked in `pg_schema_migrations`.
 * - UTC TIMESTAMPTZ normalization and bounded query limit/offset validation.
 * - Credential-free diagnostics, health checks, and typed persistence errors.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import {
  DomainError,
  PersistenceInitializationError,
  PersistenceQueryError,
  ValidationError
} from '../domain/errors.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';
import {
  createNodePgExecutor,
  type PostgresPoolLike,
  type PostgresQueryClient,
  type PostgresQueryExecutor,
  type PostgresQueryResult
} from './postgres-lease-adapter.ts';
import { POSTGRES_MIGRATIONS } from './postgres-migrations.ts';

export type StorageBackendMode = 'sqlite' | 'postgres';

export interface PostgresDatabaseOptions {
  readonly connectionString?: string;
  readonly executor?: PostgresQueryExecutor;
  readonly poolMax?: number;
  readonly idleTimeoutMs?: number;
  readonly connectionTimeoutMs?: number;
  readonly ssl?: boolean | Record<string, unknown>;
}

export interface PostgresHealthStatus {
  readonly configuredBackend: 'postgres';
  readonly connected: boolean;
  readonly initialized: boolean;
  readonly closed: boolean;
  readonly appliedMigrations: readonly string[];
  readonly sanitizedTarget: string | null;
  readonly error?: string;
}

/**
 * Redacts user credentials and query secrets from any PostgreSQL URL or message.
 */
export function sanitizePostgresUrl(rawUrl: string | undefined): string | null {
  if (!rawUrl || rawUrl.trim() === '') {
    return null;
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.password) {
      parsed.password = '***';
    }
    if (parsed.username) {
      parsed.username = '***';
    }
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (/(password|passphrase|secret|token|key|sslpassword)/i.test(key)) {
        parsed.searchParams.set(key, '***');
      }
    }
    return parsed.toString();
  } catch {
    return rawUrl.replace(/\/\/([^:@/\s]+):([^@/\s]+)@/g, '//***:***@');
  }
}

export function sanitizeDatabaseErrorMessage(err: unknown, rawUrl?: string): string {
  const msg = err instanceof Error ? err.message : String(err);
  let cleaned = msg.replace(/\/\/([^:@/\s]+):([^@/\s]+)@/g, '//***:***@');
  if (rawUrl && rawUrl.trim() !== '') {
    const escaped = rawUrl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    cleaned = cleaned.replace(new RegExp(escaped, 'g'), sanitizePostgresUrl(rawUrl) ?? '[REDACTED_DB_URL]');
  }
  cleaned = cleaned.replace(/\b(password|passphrase|secret|token|sslpassword)\s*=\s*(['"]?)[^\s'";&]+(\2)/gi, '$1=***');
  return defaultSecretScrubber.scrub(cleaned);
}

export function validateQueryLimit(limit: number | undefined, defaultVal: number = 50, maxLimit: number = 1000): number {
  const effective = limit ?? defaultVal;
  if (!Number.isInteger(effective) || effective < 1 || effective > maxLimit) {
    throw new ValidationError(`Query limit must be an integer between 1 and ${maxLimit}.`);
  }
  return effective;
}

export function validateQueryOffset(offset: number | undefined, defaultVal: number = 0): number {
  const effective = offset ?? defaultVal;
  if (!Number.isInteger(effective) || effective < 0 || effective > 1_000_000) {
    throw new ValidationError('Query offset must be an integer between 0 and 1000000.');
  }
  return effective;
}

export function toUtcIso(val: string | Date): string {
  const d = val instanceof Date ? val : new Date(val);
  if (Number.isNaN(d.getTime())) {
    throw new ValidationError(`Invalid timestamp '${String(val)}'.`);
  }
  return d.toISOString();
}

export function toUtcIsoOrNull(val: string | Date | null | undefined): string | null {
  return val === null || val === undefined ? null : toUtcIso(val);
}

export class PostgresDatabaseManager implements PostgresQueryExecutor {
  public readonly backend = 'postgres' as const;
  private readonly options: PostgresDatabaseOptions;
  private readonly sanitizedTarget: string | null;
  private executor: PostgresQueryExecutor | null;
  private initialized: boolean = false;
  private closed: boolean = false;
  private appliedMigrations: string[] = [];
  private readonly txStorage = new AsyncLocalStorage<PostgresQueryClient>();
  private savepointCounter = 0;

  constructor(options: PostgresDatabaseOptions) {
    if (!options || (!options.executor && (!options.connectionString || options.connectionString.trim() === ''))) {
      throw new PersistenceInitializationError(
        'postgres',
        'PostgreSQL backend requires a connectionString (DOTS_POSTGRES_URL / DATABASE_URL) or an injected PostgresQueryExecutor.'
      );
    }
    const poolMax = options.poolMax ?? 10;
    if (!Number.isInteger(poolMax) || poolMax < 1 || poolMax > 100) {
      throw new ValidationError('postgresPoolMax must be an integer between 1 and 100.');
    }
    const idleTimeoutMs = options.idleTimeoutMs ?? 30_000;
    if (!Number.isInteger(idleTimeoutMs) || idleTimeoutMs < 100) {
      throw new ValidationError('postgresIdleTimeoutMs must be an integer >= 100.');
    }
    const connectionTimeoutMs = options.connectionTimeoutMs ?? 10_000;
    if (!Number.isInteger(connectionTimeoutMs) || connectionTimeoutMs < 100) {
      throw new ValidationError('postgresConnectionTimeoutMs must be an integer >= 100.');
    }

    this.options = {
      ...options,
      poolMax,
      idleTimeoutMs,
      connectionTimeoutMs
    };
    this.sanitizedTarget = sanitizePostgresUrl(options.connectionString);
    this.executor = options.executor ?? null;
  }

  public get isInitialized(): boolean {
    return this.initialized;
  }

  public get isClosed(): boolean {
    return this.closed;
  }

  public getConnectionString(): string | undefined {
    return this.options.connectionString;
  }

  public getSslOption(): boolean | Record<string, unknown> | undefined {
    return this.options.ssl;
  }

  public isInTransaction(): boolean {
    return this.txStorage.getStore() !== undefined;
  }

  public getExecutor(): PostgresQueryExecutor {
    if (this.closed) {
      throw new PersistenceInitializationError('postgres', 'PostgreSQL database manager is already closed.');
    }
    if (!this.executor) {
      throw new PersistenceInitializationError(
        'postgres',
        'PostgreSQL database manager has not been initialized yet; call initialize() first.'
      );
    }
    return this.executor;
  }

  /**
   * Initializes the PostgreSQL connection pool (if needed), validates connectivity,
   * and applies pending versioned migrations under a distributed advisory lock.
   */
  public async initialize(): Promise<void> {
    if (this.closed) {
      throw new PersistenceInitializationError('postgres', 'Cannot initialize closed PostgresDatabaseManager.');
    }
    if (this.initialized) {
      return;
    }

    if (!this.executor) {
      try {
        const pgMod = (await import('pg')) as unknown as {
          default?: { Pool: new (cfg: Record<string, unknown>) => PostgresPoolLike };
          Pool?: new (cfg: Record<string, unknown>) => PostgresPoolLike;
        };
        const PoolCtor = pgMod.Pool ?? pgMod.default?.Pool;
        if (!PoolCtor) {
          throw new Error('pg.Pool export was not found.');
        }
        const pool = new PoolCtor({
          connectionString: this.options.connectionString,
          max: this.options.poolMax,
          idleTimeoutMillis: this.options.idleTimeoutMs,
          connectionTimeoutMillis: this.options.connectionTimeoutMs,
          ...(this.options.ssl !== undefined ? { ssl: this.options.ssl } : {})
        });
        this.executor = createNodePgExecutor(pool);
      } catch (err) {
        throw new PersistenceInitializationError(
          'postgres',
          `Failed to load or configure PostgreSQL client pool: ${sanitizeDatabaseErrorMessage(err, this.options.connectionString)}`,
          { target: this.sanitizedTarget }
        );
      }
    }

    try {
      await this.executor.query('SELECT 1');
      await this.applyMigrations();
      this.initialized = true;
    } catch (err) {
      if (err instanceof DomainError) {
        throw err;
      }
      throw new PersistenceInitializationError(
        'postgres',
        `Failed to connect or migrate PostgreSQL backend: ${sanitizeDatabaseErrorMessage(err, this.options.connectionString)}`,
        { target: this.sanitizedTarget }
      );
    }
  }

  private async applyMigrations(): Promise<void> {
    const exec = this.getExecutor();
    await exec.withTransaction(async (tx) => {
      await tx.query(
        `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`,
        ['dots_pg_migration', 'core_schema']
      );

      await tx.query(`
        CREATE TABLE IF NOT EXISTS pg_schema_migrations (
          version TEXT PRIMARY KEY,
          description TEXT NOT NULL,
          applied_at TIMESTAMPTZ NOT NULL
        );
      `);

      const existing = await tx.query<{ version: string }>(
        `SELECT version FROM pg_schema_migrations ORDER BY version ASC`
      );
      const applied = new Set(existing.rows.map((r) => r.version));

      for (const migration of POSTGRES_MIGRATIONS) {
        if (applied.has(migration.version)) {
          continue;
        }
        await tx.query(migration.sql);
        await tx.query(
          `INSERT INTO pg_schema_migrations (version, description, applied_at)
           VALUES ($1, $2, $3::timestamptz)
           ON CONFLICT (version) DO NOTHING`,
          [migration.version, migration.description, new Date().toISOString()]
        );
        applied.add(migration.version);
      }

      const finalRows = await tx.query<{ version: string }>(
        `SELECT version FROM pg_schema_migrations ORDER BY version ASC`
      );
      this.appliedMigrations = finalRows.rows.map((r) => r.version);
    });
  }

  public async query<R = Record<string, unknown>>(
    sql: string,
    params: readonly unknown[] = []
  ): Promise<PostgresQueryResult<R>> {
    const activeTx = this.txStorage.getStore();
    if (activeTx) {
      try {
        return await activeTx.query<R>(sql, params);
      } catch (err) {
        if (err instanceof DomainError) {
          throw err;
        }
        throw new PersistenceQueryError(
          'postgres',
          sanitizeDatabaseErrorMessage(err, this.options.connectionString)
        );
      }
    }

    const exec = this.getExecutor();
    try {
      return await exec.query<R>(sql, params);
    } catch (err) {
      if (err instanceof DomainError) {
        throw err;
      }
      throw new PersistenceQueryError(
        'postgres',
        sanitizeDatabaseErrorMessage(err, this.options.connectionString)
      );
    }
  }

  public async withTransaction<T>(fn: (tx: PostgresQueryClient) => Promise<T>): Promise<T> {
    const activeTx = this.txStorage.getStore();
    if (activeTx) {
      this.savepointCounter += 1;
      const spName = `dots_sp_${this.savepointCounter}`;
      try {
        await activeTx.query(`SAVEPOINT ${spName}`);
        const result = await fn(activeTx);
        await activeTx.query(`RELEASE SAVEPOINT ${spName}`);
        return result;
      } catch (err) {
        try {
          await activeTx.query(`ROLLBACK TO SAVEPOINT ${spName}`);
        } catch {
          // Outer transaction rollback will clean up if savepoint rollback fails.
        }
        if (err instanceof DomainError) {
          throw err;
        }
        throw new PersistenceQueryError(
          'postgres',
          sanitizeDatabaseErrorMessage(err, this.options.connectionString)
        );
      }
    }

    const exec = this.getExecutor();
    try {
      return await exec.withTransaction(async (tx) => this.txStorage.run(tx, () => fn(tx)));
    } catch (err) {
      if (err instanceof DomainError) {
        throw err;
      }
      throw new PersistenceQueryError(
        'postgres',
        sanitizeDatabaseErrorMessage(err, this.options.connectionString)
      );
    }
  }

  public async checkHealth(): Promise<PostgresHealthStatus> {
    if (this.closed || !this.executor) {
      return {
        configuredBackend: 'postgres',
        connected: false,
        initialized: this.initialized,
        closed: this.closed,
        appliedMigrations: this.appliedMigrations,
        sanitizedTarget: this.sanitizedTarget,
        error: this.closed ? 'Connection pool is closed.' : 'Database manager has not been initialized.'
      };
    }

    try {
      await this.executor.query('SELECT 1');
      return {
        configuredBackend: 'postgres',
        connected: true,
        initialized: this.initialized,
        closed: false,
        appliedMigrations: this.appliedMigrations,
        sanitizedTarget: this.sanitizedTarget
      };
    } catch (err) {
      return {
        configuredBackend: 'postgres',
        connected: false,
        initialized: this.initialized,
        closed: this.closed,
        appliedMigrations: this.appliedMigrations,
        sanitizedTarget: this.sanitizedTarget,
        error: sanitizeDatabaseErrorMessage(err, this.options.connectionString)
      };
    }
  }

  public async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    const exec = this.executor;
    this.executor = null;
    if (exec?.close) {
      await exec.close();
    }
  }
}
