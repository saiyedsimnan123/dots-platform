/**
 * Next-Generation Dots AI Platform - PostgreSQL Distributed Lease Adapter
 * Phase 5D: Multi-Node Lease Acquisition, Renewal, Expiration & Monotonic Fencing
 *
 * Designed for genuine PostgreSQL servers (`pg` Pool / any parameterized SQL executor):
 * - Uses explicit transactions with `SELECT ... FOR UPDATE` row locking + partial unique index
 *   (`WHERE status = 'ACTIVE'`) for race-free mutual exclusion across multiple nodes.
 * - Uses UTC `TIMESTAMPTZ` everywhere (`expires_at <= $now::timestamptz`).
 * - Allocates strictly increasing `BIGINT` fencing tokens via atomic `INSERT ... ON CONFLICT DO UPDATE RETURNING`.
 * - Note: Live multi-node concurrency MUST be verified against an actual PostgreSQL server instance
 *   prior to multi-node production deployment.
 */

import { randomUUID } from 'node:crypto';
import type {
  ListWorkerLeasesFilter,
  WorkerLease,
  WorkerLeaseResourceType,
  WorkerLeaseStatus
} from '../domain/types.ts';
import { LeaseFencingError, ValidationError } from '../domain/errors.ts';
import type {
  AcquireLeaseInput,
  AcquireLeaseResult,
  CleanupLeasesInput,
  CleanupLeasesResult,
  DistributedLeaseAdapter,
  LeaseAssertionInput,
  ReleaseLeaseInput,
  ReleaseLeaseResult,
  RenewLeaseInput,
  RenewLeaseResult
} from './lease-adapter.ts';

export interface PostgresQueryResult<R = Record<string, unknown>> {
  readonly rows: readonly R[];
  readonly rowCount?: number | null;
}

export interface PostgresQueryClient {
  query<R = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<PostgresQueryResult<R>>;
}

export interface PostgresPoolLike extends PostgresQueryClient {
  connect(): Promise<PostgresQueryClient & { release(err?: unknown): void }>;
  end?(): Promise<void>;
}

export interface PostgresQueryExecutor {
  query<R = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<PostgresQueryResult<R>>;
  withTransaction<T>(fn: (tx: PostgresQueryClient) => Promise<T>): Promise<T>;
  close?(): Promise<void>;
}

interface PgLeaseRow {
  id: string;
  resource_type: string;
  resource_id: string;
  worker_id: string;
  lease_token: string;
  fencing_token: string | number;
  status: string;
  lease_duration_ms: number;
  acquired_at: string | Date;
  renewed_at: string | Date;
  expires_at: string | Date;
  released_at: string | Date | null;
  metadata_json: string | null;
}

export const POSTGRES_LEASE_MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS worker_lease_counters (
  resource_type TEXT NOT NULL CHECK (resource_type IN ('BACKGROUND_JOB', 'REMEDIATION', 'MAINTENANCE_SWEEP', 'CUSTOM')),
  resource_id TEXT NOT NULL,
  last_fencing_token BIGINT NOT NULL DEFAULT 0 CHECK (last_fencing_token >= 0),
  PRIMARY KEY (resource_type, resource_id)
);

CREATE TABLE IF NOT EXISTS worker_leases (
  id TEXT PRIMARY KEY,
  resource_type TEXT NOT NULL CHECK (resource_type IN ('BACKGROUND_JOB', 'REMEDIATION', 'MAINTENANCE_SWEEP', 'CUSTOM')),
  resource_id TEXT NOT NULL,
  worker_id TEXT NOT NULL,
  lease_token TEXT NOT NULL UNIQUE,
  fencing_token BIGINT NOT NULL CHECK (fencing_token >= 1),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'EXPIRED', 'RELEASED')),
  lease_duration_ms INTEGER NOT NULL CHECK (lease_duration_ms >= 50),
  acquired_at TIMESTAMPTZ NOT NULL,
  renewed_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  released_at TIMESTAMPTZ,
  metadata_json TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_worker_leases_active_resource
  ON worker_leases (resource_type, resource_id)
  WHERE status = 'ACTIVE';

CREATE INDEX IF NOT EXISTS idx_pg_worker_leases_status_expires
  ON worker_leases (status, expires_at);

CREATE INDEX IF NOT EXISTS idx_pg_worker_leases_fencing
  ON worker_leases (resource_type, resource_id, fencing_token DESC);
`;

export function createNodePgExecutor(pool: PostgresPoolLike): PostgresQueryExecutor {
  return {
    query: <R = Record<string, unknown>>(sql: string, params: readonly unknown[] = []) =>
      pool.query<R>(sql, params),
    withTransaction: async <T>(fn: (tx: PostgresQueryClient) => Promise<T>): Promise<T> => {
      const client = await pool.connect();
      let dirty = false;
      try {
        await client.query('BEGIN');
        const result = await fn(client);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // If ROLLBACK fails, destroy client so broken transaction socket is not reused by pg.Pool
          dirty = true;
        }
        throw err;
      } finally {
        client.release(dirty ? true : undefined);
      }
    },
    close: async () => {
      await pool.end?.();
    }
  };
}

function normalizeUtcIso(raw: string | undefined, fieldName: string): string {
  if (raw === undefined) {
    return new Date().toISOString();
  }
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) {
    throw new ValidationError(`${fieldName} must be a valid timestamp.`);
  }
  return parsed.toISOString();
}

function toIsoUtc(val: string | Date): string {
  return val instanceof Date ? val.toISOString() : new Date(val).toISOString();
}

function mapPgLeaseRow(row: PgLeaseRow): WorkerLease {
  return {
    id: row.id,
    resourceType: row.resource_type as WorkerLeaseResourceType,
    resourceId: row.resource_id,
    workerId: row.worker_id,
    leaseToken: row.lease_token,
    fencingToken: Number(row.fencing_token),
    status: row.status as WorkerLeaseStatus,
    leaseDurationMs: Number(row.lease_duration_ms),
    acquiredAt: toIsoUtc(row.acquired_at),
    renewedAt: toIsoUtc(row.renewed_at),
    expiresAt: toIsoUtc(row.expires_at),
    releasedAt: row.released_at ? toIsoUtc(row.released_at) : null,
    metadataJson: row.metadata_json ?? null
  };
}

export class PostgresLeaseAdapter implements DistributedLeaseAdapter {
  public readonly backend = 'postgres' as const;
  public readonly isLocalSqlite = false;
  private readonly executor: PostgresQueryExecutor;

  constructor(executor: PostgresQueryExecutor) {
    this.executor = executor;
  }

  public async initialize(): Promise<void> {
    await this.executor.withTransaction(async (tx) => {
      await tx.query(
        `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`,
        ['dots_pg_migration', '001_worker_leases']
      );
      await tx.query(POSTGRES_LEASE_MIGRATION_SQL);
    });
  }

  public async close(): Promise<void> {
    await this.executor.close?.();
  }

  public async acquireLease(input: AcquireLeaseInput): Promise<AcquireLeaseResult> {
    if (!input.resourceId || input.resourceId.trim() === '') {
      throw new ValidationError('Lease resourceId must be non-empty.');
    }
    if (!input.workerId || input.workerId.trim() === '') {
      throw new ValidationError('Lease workerId must be non-empty.');
    }
    if (!Number.isInteger(input.leaseDurationMs) || input.leaseDurationMs < 50) {
      throw new ValidationError('leaseDurationMs must be an integer >= 50.');
    }
    if (
      input.maxConcurrentForType !== undefined &&
      (!Number.isInteger(input.maxConcurrentForType) || input.maxConcurrentForType < 0)
    ) {
      throw new ValidationError('maxConcurrentForType must be a non-negative integer.');
    }

    const nowIso = normalizeUtcIso(input.nowIso, 'nowIso');
    const nowMs = new Date(nowIso).getTime();
    const expiresAt = new Date(nowMs + input.leaseDurationMs).toISOString();

    try {
      return await this.executor.withTransaction(async (tx) => {
        // Strict lock hierarchy prevents deadlocks:
        // 1) type-level cap lock (if bounded), then 2) 64-bit resource advisory lock, then 3) row locks.
        if (input.maxConcurrentForType !== undefined) {
          await tx.query(
            `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`,
            ['dots_lease_cap', input.resourceType]
          );
        }
        await tx.query(
          `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`,
          [`dots_lease_res:${input.resourceType}`, input.resourceId]
        );

        const existingRes = await tx.query<PgLeaseRow>(
          `SELECT * FROM worker_leases
           WHERE resource_type = $1 AND resource_id = $2 AND status = 'ACTIVE'
           LIMIT 1
           FOR UPDATE`,
          [input.resourceType, input.resourceId]
        );
        const existingActive = existingRes.rows[0];

        let reclaimedExpired = false;
        if (existingActive) {
          const existingExpiresMs = new Date(toIsoUtc(existingActive.expires_at)).getTime();
          if (existingExpiresMs > nowMs) {
            return {
              acquired: false,
              reason: 'ALREADY_LEASED',
              currentLease: mapPgLeaseRow(existingActive)
            };
          }
          await tx.query(
            `UPDATE worker_leases SET status = 'EXPIRED' WHERE id = $1 AND status = 'ACTIVE'`,
            [existingActive.id]
          );
          reclaimedExpired = true;
        }

        if (input.maxConcurrentForType !== undefined) {
          const cntRes = await tx.query<{ cnt: string | number }>(
            `SELECT COUNT(*)::int AS cnt FROM worker_leases
             WHERE status = 'ACTIVE' AND expires_at > $1::timestamptz AND resource_type = $2`,
            [nowIso, input.resourceType]
          );
          if (Number(cntRes.rows[0]?.cnt ?? 0) >= input.maxConcurrentForType) {
            return {
              acquired: false,
              reason: 'MAX_CONCURRENCY_REACHED'
            };
          }
        }

        const counterRes = await tx.query<{ last_fencing_token: string | number }>(
          `INSERT INTO worker_lease_counters (resource_type, resource_id, last_fencing_token)
           VALUES ($1, $2, 1)
           ON CONFLICT (resource_type, resource_id) DO UPDATE SET
             last_fencing_token = worker_lease_counters.last_fencing_token + 1
           RETURNING last_fencing_token`,
          [input.resourceType, input.resourceId]
        );
        const fencingToken = Number(counterRes.rows[0]!.last_fencing_token);
        const id = randomUUID();
        const leaseToken = randomUUID();
        const metadataJson = input.metadata ? JSON.stringify(input.metadata) : null;

        const inserted = await tx.query<PgLeaseRow>(
          `INSERT INTO worker_leases (
             id, resource_type, resource_id, worker_id, lease_token, fencing_token,
             status, lease_duration_ms, acquired_at, renewed_at, expires_at, released_at, metadata_json
           ) VALUES ($1, $2, $3, $4, $5, $6, 'ACTIVE', $7, $8::timestamptz, $9::timestamptz, $10::timestamptz, NULL, $11)
           RETURNING *`,
          [
            id,
            input.resourceType,
            input.resourceId,
            input.workerId,
            leaseToken,
            fencingToken,
            input.leaseDurationMs,
            nowIso,
            nowIso,
            expiresAt,
            metadataJson
          ]
        );

        return {
          acquired: true,
          lease: mapPgLeaseRow(inserted.rows[0]!),
          reclaimedExpired
        };
      });
    } catch (err) {
      const pgErr = err as { code?: string };
      if (pgErr && pgErr.code === '23505') {
        const currentLease = await this.getActiveLeaseForResource(input.resourceType, input.resourceId);
        return {
          acquired: false,
          reason: 'ALREADY_LEASED',
          ...(currentLease ? { currentLease } : {})
        };
      }
      throw err;
    }
  }

  public async renewLease(input: RenewLeaseInput): Promise<RenewLeaseResult> {
    const nowIso = normalizeUtcIso(input.nowIso, 'nowIso');
    const nowMs = new Date(nowIso).getTime();
    return this.executor.withTransaction(async (tx) => {
      const res = await tx.query<PgLeaseRow>(
        `SELECT * FROM worker_leases
         WHERE resource_type = $1 AND resource_id = $2 AND lease_token = $3
         LIMIT 1
         FOR UPDATE`,
        [input.resourceType, input.resourceId, input.leaseToken]
      );
      const row = res.rows[0];
      if (!row) {
        return { renewed: false, reason: 'NOT_FOUND' };
      }
      if (row.status === 'RELEASED') {
        return { renewed: false, reason: 'RELEASED' };
      }
      if (row.status === 'EXPIRED' || new Date(toIsoUtc(row.expires_at)).getTime() <= nowMs) {
        if (row.status === 'ACTIVE') {
          await tx.query(`UPDATE worker_leases SET status = 'EXPIRED' WHERE id = $1`, [row.id]);
        }
        return { renewed: false, reason: 'LEASE_EXPIRED' };
      }
      if (row.worker_id !== input.workerId || Number(row.fencing_token) !== input.fencingToken) {
        return { renewed: false, reason: 'STALE_TOKEN' };
      }

      const durationMs = input.leaseDurationMs ?? Number(row.lease_duration_ms);
      const newExpiresAt = new Date(nowMs + durationMs).toISOString();
      const updated = await tx.query<PgLeaseRow>(
        `UPDATE worker_leases
         SET renewed_at = $1::timestamptz, expires_at = $2::timestamptz
         WHERE id = $3 AND status = 'ACTIVE' AND lease_token = $4 AND fencing_token = $5
         RETURNING *`,
        [nowIso, newExpiresAt, row.id, input.leaseToken, input.fencingToken]
      );
      return {
        renewed: true,
        lease: mapPgLeaseRow(updated.rows[0]!)
      };
    });
  }

  public async assertValidLease(input: LeaseAssertionInput): Promise<WorkerLease> {
    const nowIso = normalizeUtcIso(input.nowIso, 'nowIso');
    const nowMs = new Date(nowIso).getTime();
    return this.executor.withTransaction(async (tx) => {
      const res = await tx.query<PgLeaseRow>(
        `SELECT * FROM worker_leases
         WHERE resource_type = $1 AND resource_id = $2 AND lease_token = $3
         LIMIT 1
         FOR UPDATE`,
        [input.resourceType, input.resourceId, input.leaseToken]
      );
      const row = res.rows[0];
      if (!row) {
        throw new LeaseFencingError(
          `Worker '${input.workerId}' holds no lease record for ${input.resourceType}:${input.resourceId}.`,
          input.resourceId
        );
      }
      if (row.status !== 'ACTIVE') {
        throw new LeaseFencingError(
          `Worker '${input.workerId}' lease on ${input.resourceType}:${input.resourceId} is '${row.status}'.`,
          input.resourceId,
          { status: row.status, fencingToken: input.fencingToken }
        );
      }
      const expiresAtIso = toIsoUtc(row.expires_at);
      if (new Date(expiresAtIso).getTime() <= nowMs) {
        await tx.query(
          `UPDATE worker_leases SET status = 'EXPIRED' WHERE id = $1 AND status = 'ACTIVE'`,
          [row.id]
        );
        throw new LeaseFencingError(
          `Worker '${input.workerId}' lease on ${input.resourceType}:${input.resourceId} has expired (expiresAt=${expiresAtIso}).`,
          input.resourceId,
          { expiresAt: expiresAtIso, fencingToken: input.fencingToken }
        );
      }
      if (row.worker_id !== input.workerId || Number(row.fencing_token) !== input.fencingToken) {
        throw new LeaseFencingError(
          `Stale fencing/worker credentials for ${input.resourceType}:${input.resourceId}.`,
          input.resourceId,
          { expectedWorker: row.worker_id, gotWorker: input.workerId, fencingToken: input.fencingToken }
        );
      }
      return mapPgLeaseRow(row);
    });
  }

  public async releaseLease(input: ReleaseLeaseInput): Promise<ReleaseLeaseResult> {
    const nowIso = input.nowIso ?? new Date().toISOString();
    return this.executor.withTransaction(async (tx) => {
      const upd = await tx.query<PgLeaseRow>(
        `UPDATE worker_leases
         SET status = 'RELEASED', released_at = $1::timestamptz
         WHERE resource_type = $2
           AND resource_id = $3
           AND worker_id = $4
           AND lease_token = $5
           AND fencing_token = $6
           AND status = 'ACTIVE'
         RETURNING *`,
        [
          nowIso,
          input.resourceType,
          input.resourceId,
          input.workerId,
          input.leaseToken,
          input.fencingToken
        ]
      );
      if (upd.rows[0]) {
        return { released: true, lease: mapPgLeaseRow(upd.rows[0]) };
      }
      const existing = await tx.query<PgLeaseRow>(
        `SELECT * FROM worker_leases WHERE lease_token = $1 LIMIT 1`,
        [input.leaseToken]
      );
      return {
        released: false,
        lease: existing.rows[0] ? mapPgLeaseRow(existing.rows[0]) : null
      };
    });
  }

  public async reclaimExpiredLeases(
    nowIso: string = new Date().toISOString(),
    resourceType?: WorkerLeaseResourceType
  ): Promise<WorkerLease[]> {
    return this.executor.withTransaction(async (tx) => {
      const params: unknown[] = [nowIso];
      const typeClause = resourceType ? ' AND resource_type = $2' : '';
      if (resourceType) params.push(resourceType);
      const res = await tx.query<PgLeaseRow>(
        `UPDATE worker_leases
         SET status = 'EXPIRED'
         WHERE status = 'ACTIVE' AND expires_at <= $1::timestamptz${typeClause}
         RETURNING *`,
        params
      );
      return res.rows.map(mapPgLeaseRow);
    });
  }

  public async cleanupExpiredOrReleasedLeases(params: CleanupLeasesInput): Promise<CleanupLeasesResult> {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.executor.withTransaction(async (tx) => {
      const recParams: unknown[] = [nowIso];
      const recTypeClause = params.resourceType ? ' AND resource_type = $2' : '';
      if (params.resourceType) recParams.push(params.resourceType);
      const rec = await tx.query<PgLeaseRow>(
        `UPDATE worker_leases
         SET status = 'EXPIRED'
         WHERE status = 'ACTIVE' AND expires_at <= $1::timestamptz${recTypeClause}
         RETURNING *`,
        recParams
      );

      const delParams: unknown[] = [params.olderThanIso];
      const delTypeClause = params.resourceType ? ' AND resource_type = $2' : '';
      if (params.resourceType) delParams.push(params.resourceType);
      const del = await tx.query<{ id: string }>(
        `DELETE FROM worker_leases
         WHERE status IN ('EXPIRED', 'RELEASED')
           AND COALESCE(released_at, expires_at) <= $1::timestamptz${delTypeClause}
         RETURNING id`,
        delParams
      );

      return {
        reclaimedExpiredCount: rec.rows.length,
        deletedCount: del.rows.length
      };
    });
  }

  public async countActiveLeases(
    nowIso: string = new Date().toISOString(),
    resourceType?: WorkerLeaseResourceType
  ): Promise<number> {
    const params: unknown[] = [nowIso];
    const typeClause = resourceType ? ' AND resource_type = $2' : '';
    if (resourceType) params.push(resourceType);
    const res = await this.executor.query<{ cnt: string | number }>(
      `SELECT COUNT(*)::int AS cnt FROM worker_leases
       WHERE status = 'ACTIVE' AND expires_at > $1::timestamptz${typeClause}`,
      params
    );
    return Number(res.rows[0]?.cnt ?? 0);
  }

  public async getActiveLeaseForResource(
    resourceType: WorkerLeaseResourceType,
    resourceId: string
  ): Promise<WorkerLease | null> {
    const res = await this.executor.query<PgLeaseRow>(
      `SELECT * FROM worker_leases
       WHERE resource_type = $1 AND resource_id = $2 AND status = 'ACTIVE'
       LIMIT 1`,
      [resourceType, resourceId]
    );
    return res.rows[0] ? mapPgLeaseRow(res.rows[0]) : null;
  }

  public async getLeaseById(id: string): Promise<WorkerLease | null> {
    const res = await this.executor.query<PgLeaseRow>(
      `SELECT * FROM worker_leases WHERE id = $1 LIMIT 1`,
      [id]
    );
    return res.rows[0] ? mapPgLeaseRow(res.rows[0]) : null;
  }

  public async listLeases(filter: ListWorkerLeasesFilter = {}): Promise<WorkerLease[]> {
    const limit = filter.limit ?? 50;
    const offset = filter.offset ?? 0;
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (filter.resourceType) {
      params.push(filter.resourceType);
      clauses.push(`resource_type = $${params.length}`);
    }
    if (filter.resourceId) {
      params.push(filter.resourceId);
      clauses.push(`resource_id = $${params.length}`);
    }
    if (filter.status) {
      params.push(filter.status);
      clauses.push(`status = $${params.length}`);
    }
    if (filter.workerId) {
      params.push(filter.workerId);
      clauses.push(`worker_id = $${params.length}`);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(limit, offset);
    const limitParam = `$${params.length - 1}`;
    const offsetParam = `$${params.length}`;

    const res = await this.executor.query<PgLeaseRow>(
      `SELECT * FROM worker_leases ${where} ORDER BY acquired_at DESC LIMIT ${limitParam} OFFSET ${offsetParam}`,
      params
    );
    return res.rows.map(mapPgLeaseRow);
  }
}
