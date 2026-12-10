/**
 * Next-Generation Dots AI Platform - Distributed Worker Lease Repository
 * Phase 5B: Persistent Leases, Expiration, Renewal, & Monotonic Fencing Tokens
 *
 * Architectural Mandate:
 * Provides cross-process mutual exclusion and stale-worker fencing backed by
 * SQLite WAL + BEGIN IMMEDIATE transactions.
 *
 * Guarantees:
 * - At most one ACTIVE lease per (resourceType, resourceId) enforced via partial unique index.
 * - Monotonically increasing fencingToken per resource survives lease release/expiration/pruning.
 * - Expired leases (expiresAt <= nowIso) are automatically reclaimable so crashed processes
 *   never leave permanent locks.
 * - Stale workers holding superseded leaseToken or fencingToken fail closed with LeaseFencingError.
 */

import { randomUUID } from 'node:crypto';
import type { DatabaseManager } from './db.ts';
import type {
  ListWorkerLeasesFilter,
  WorkerLease,
  WorkerLeaseResourceType,
  WorkerLeaseStatus
} from '../domain/types.ts';
import { LeaseFencingError, ValidationError } from '../domain/errors.ts';
import type {
  CleanupLeasesInput,
  CleanupLeasesResult,
  DistributedLeaseAdapter,
  ReleaseLeaseInput,
  ReleaseLeaseResult
} from './lease-adapter.ts';

interface WorkerLeaseDbRow {
  id: string;
  resource_type: string;
  resource_id: string;
  worker_id: string;
  lease_token: string;
  fencing_token: number;
  status: string;
  lease_duration_ms: number;
  acquired_at: string;
  renewed_at: string;
  expires_at: string;
  released_at: string | null;
  metadata_json: string | null;
}

export interface AcquireLeaseInput {
  readonly resourceType: WorkerLeaseResourceType;
  readonly resourceId: string;
  readonly workerId: string;
  readonly leaseDurationMs: number;
  readonly nowIso?: string;
  readonly maxConcurrentForType?: number;
  readonly metadata?: Record<string, unknown>;
}

export type AcquireLeaseResult =
  | { readonly acquired: true; readonly lease: WorkerLease; readonly reclaimedExpired: boolean }
  | { readonly acquired: false; readonly reason: 'ALREADY_LEASED'; readonly currentLease?: WorkerLease }
  | { readonly acquired: false; readonly reason: 'MAX_CONCURRENCY_REACHED'; readonly currentLease?: undefined };

export interface RenewLeaseInput {
  readonly resourceType: WorkerLeaseResourceType;
  readonly resourceId: string;
  readonly workerId: string;
  readonly leaseToken: string;
  readonly fencingToken: number;
  readonly leaseDurationMs?: number;
  readonly nowIso?: string;
}

export type RenewLeaseResult =
  | { readonly renewed: true; readonly lease: WorkerLease }
  | { readonly renewed: false; readonly reason: 'NOT_FOUND' | 'LEASE_EXPIRED' | 'STALE_TOKEN' | 'RELEASED' };

export interface LeaseAssertionInput {
  readonly resourceType: WorkerLeaseResourceType;
  readonly resourceId: string;
  readonly workerId: string;
  readonly leaseToken: string;
  readonly fencingToken: number;
  readonly nowIso?: string;
}

export class WorkerLeaseRepository {
  public readonly db: DatabaseManager;

  constructor(db: DatabaseManager) {
    this.db = db;
  }

  public acquireLease(input: AcquireLeaseInput): AcquireLeaseResult {
    if (!input.resourceId || input.resourceId.trim() === '') {
      throw new ValidationError('Lease resourceId must be non-empty.');
    }
    if (!input.workerId || input.workerId.trim() === '') {
      throw new ValidationError('Lease workerId must be non-empty.');
    }
    if (!Number.isInteger(input.leaseDurationMs) || input.leaseDurationMs < 50) {
      throw new ValidationError('leaseDurationMs must be an integer >= 50.');
    }

    const nowIso = input.nowIso ?? new Date().toISOString();
    const expiresAt = new Date(new Date(nowIso).getTime() + input.leaseDurationMs).toISOString();

    return this.db.transaction(() => {
      // 1. Automatically expire any stale ACTIVE lease whose TTL has elapsed
      const existingActive = this.db.prepare(`
        SELECT * FROM worker_leases
        WHERE resource_type = ? AND resource_id = ? AND status = 'ACTIVE'
        LIMIT 1
      `).get(input.resourceType, input.resourceId) as unknown as WorkerLeaseDbRow | undefined;

      let reclaimedExpired = false;
      if (existingActive) {
        if (existingActive.expires_at > nowIso) {
          return {
            acquired: false,
            reason: 'ALREADY_LEASED',
            currentLease: this.mapLeaseRow(existingActive)
          };
        }
        this.db.prepare(`
          UPDATE worker_leases
          SET status = 'EXPIRED'
          WHERE id = ? AND status = 'ACTIVE'
        `).run(existingActive.id);
        reclaimedExpired = true;
      }

      if (input.maxConcurrentForType !== undefined) {
        const activeRow = this.db.prepare(`
          SELECT COUNT(*) AS cnt FROM worker_leases
          WHERE resource_type = ? AND status = 'ACTIVE' AND expires_at > ?
        `).get(input.resourceType, nowIso) as { cnt: number };
        if (activeRow.cnt >= input.maxConcurrentForType) {
          return {
            acquired: false,
            reason: 'MAX_CONCURRENCY_REACHED'
          };
        }
      }

      // 2. Allocate strictly monotonically increasing fencing token for this resource
      this.db.prepare(`
        INSERT INTO worker_lease_counters (resource_type, resource_id, last_fencing_token)
        VALUES (?, ?, 1)
        ON CONFLICT (resource_type, resource_id) DO UPDATE SET
          last_fencing_token = last_fencing_token + 1
      `).run(input.resourceType, input.resourceId);

      const counterRow = this.db.prepare(`
        SELECT last_fencing_token FROM worker_lease_counters
        WHERE resource_type = ? AND resource_id = ?
      `).get(input.resourceType, input.resourceId) as { last_fencing_token: number };

      const id = randomUUID();
      const leaseToken = randomUUID();
      const metadataJson = input.metadata ? JSON.stringify(input.metadata) : null;

      this.db.prepare(`
        INSERT INTO worker_leases (
          id, resource_type, resource_id, worker_id, lease_token, fencing_token,
          status, lease_duration_ms, acquired_at, renewed_at, expires_at, released_at, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?, NULL, ?)
      `).run(
        id,
        input.resourceType,
        input.resourceId,
        input.workerId,
        leaseToken,
        counterRow.last_fencing_token,
        input.leaseDurationMs,
        nowIso,
        nowIso,
        expiresAt,
        metadataJson
      );

      return {
        acquired: true,
        lease: this.getLeaseById(id)!,
        reclaimedExpired
      };
    });
  }

  public renewLease(input: RenewLeaseInput): RenewLeaseResult {
    const nowIso = input.nowIso ?? new Date().toISOString();

    return this.db.transaction(() => {
      const row = this.db.prepare(`
        SELECT * FROM worker_leases
        WHERE resource_type = ? AND resource_id = ? AND lease_token = ?
        LIMIT 1
      `).get(input.resourceType, input.resourceId, input.leaseToken) as unknown as WorkerLeaseDbRow | undefined;

      if (!row) {
        return { renewed: false, reason: 'NOT_FOUND' };
      }
      if (row.status === 'RELEASED') {
        return { renewed: false, reason: 'RELEASED' };
      }
      if (row.status === 'EXPIRED' || row.expires_at <= nowIso) {
        if (row.status === 'ACTIVE') {
          this.db.prepare("UPDATE worker_leases SET status = 'EXPIRED' WHERE id = ?").run(row.id);
        }
        return { renewed: false, reason: 'LEASE_EXPIRED' };
      }
      if (row.worker_id !== input.workerId || row.fencing_token !== input.fencingToken) {
        return { renewed: false, reason: 'STALE_TOKEN' };
      }

      const durationMs = input.leaseDurationMs ?? row.lease_duration_ms;
      const newExpiresAt = new Date(new Date(nowIso).getTime() + durationMs).toISOString();

      this.db.prepare(`
        UPDATE worker_leases
        SET renewed_at = ?, expires_at = ?
        WHERE id = ? AND status = 'ACTIVE' AND lease_token = ? AND fencing_token = ?
      `).run(nowIso, newExpiresAt, row.id, input.leaseToken, input.fencingToken);

      return {
        renewed: true,
        lease: this.getLeaseById(row.id)!
      };
    });
  }

  /**
   * Verifies inside transaction/check that the caller holds a valid, unexpired ACTIVE lease
   * matching exact workerId, leaseToken, and fencingToken. Throws LeaseFencingError otherwise.
   */
  public assertValidLease(input: LeaseAssertionInput): WorkerLease {
    const nowIso = input.nowIso ?? new Date().toISOString();
    const row = this.db.prepare(`
      SELECT * FROM worker_leases
      WHERE resource_type = ? AND resource_id = ? AND lease_token = ?
      LIMIT 1
    `).get(input.resourceType, input.resourceId, input.leaseToken) as unknown as WorkerLeaseDbRow | undefined;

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
    if (row.expires_at <= nowIso) {
      this.db.prepare("UPDATE worker_leases SET status = 'EXPIRED' WHERE id = ? AND status = 'ACTIVE'").run(row.id);
      throw new LeaseFencingError(
        `Worker '${input.workerId}' lease on ${input.resourceType}:${input.resourceId} has expired (expiresAt=${row.expires_at}).`,
        input.resourceId,
        { expiresAt: row.expires_at, fencingToken: input.fencingToken }
      );
    }
    if (row.worker_id !== input.workerId || row.fencing_token !== input.fencingToken) {
      throw new LeaseFencingError(
        `Stale fencing/worker credentials for ${input.resourceType}:${input.resourceId}.`,
        input.resourceId,
        { expectedWorker: row.worker_id, gotWorker: input.workerId, fencingToken: input.fencingToken }
      );
    }

    return this.mapLeaseRow(row);
  }

  public releaseLease(input: {
    readonly resourceType: WorkerLeaseResourceType;
    readonly resourceId: string;
    readonly workerId: string;
    readonly leaseToken: string;
    readonly fencingToken: number;
    readonly nowIso?: string;
  }): { readonly released: boolean; readonly lease: WorkerLease | null } {
    const nowIso = input.nowIso ?? new Date().toISOString();
    return this.db.transaction(() => {
      const res = this.db.prepare(`
        UPDATE worker_leases
        SET status = 'RELEASED', released_at = ?
        WHERE resource_type = ?
          AND resource_id = ?
          AND worker_id = ?
          AND lease_token = ?
          AND fencing_token = ?
          AND status = 'ACTIVE'
      `).run(
        nowIso,
        input.resourceType,
        input.resourceId,
        input.workerId,
        input.leaseToken,
        input.fencingToken
      );

      const row = this.db.prepare(`
        SELECT * FROM worker_leases WHERE lease_token = ? LIMIT 1
      `).get(input.leaseToken) as unknown as WorkerLeaseDbRow | undefined;

      return {
        released: Number(res.changes) > 0,
        lease: row ? this.mapLeaseRow(row) : null
      };
    });
  }

  public reclaimExpiredLeases(
    nowIso: string = new Date().toISOString(),
    resourceType?: WorkerLeaseResourceType
  ): WorkerLease[] {
    return this.db.transaction(() => {
      const clauses = ["status = 'ACTIVE'", 'expires_at <= ?'];
      const args: Array<string> = [nowIso];
      if (resourceType) {
        clauses.push('resource_type = ?');
        args.push(resourceType);
      }

      const rows = this.db.prepare(`
        SELECT * FROM worker_leases WHERE ${clauses.join(' AND ')}
      `).all(...args) as unknown as WorkerLeaseDbRow[];

      if (rows.length === 0) {
        return [];
      }

      this.db.prepare(`
        UPDATE worker_leases
        SET status = 'EXPIRED'
        WHERE ${clauses.join(' AND ')}
      `).run(...args);

      return rows.map((r) => this.mapLeaseRow({ ...r, status: 'EXPIRED' }));
    });
  }

  /**
   * Idempotently reclaims elapsed ACTIVE leases and deletes historical EXPIRED/RELEASED rows
   * older than `olderThanIso`. Never deletes unexpired ACTIVE leases or monotonic counters.
   */
  public cleanupExpiredOrReleasedLeases(params: {
    readonly olderThanIso: string;
    readonly nowIso?: string;
    readonly resourceType?: WorkerLeaseResourceType;
  }): { readonly reclaimedExpiredCount: number; readonly deletedCount: number } {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.db.transaction(() => {
      const reclaimed = this.reclaimExpiredLeases(nowIso, params.resourceType);

      const clauses = ["status IN ('EXPIRED', 'RELEASED')", 'COALESCE(released_at, expires_at) <= ?'];
      const args: Array<string> = [params.olderThanIso];
      if (params.resourceType) {
        clauses.push('resource_type = ?');
        args.push(params.resourceType);
      }

      const delRes = this.db.prepare(`
        DELETE FROM worker_leases
        WHERE ${clauses.join(' AND ')}
      `).run(...args);

      return {
        reclaimedExpiredCount: reclaimed.length,
        deletedCount: Number(delRes.changes)
      };
    });
  }

  public countActiveLeases(
    nowIso: string = new Date().toISOString(),
    resourceType?: WorkerLeaseResourceType
  ): number {
    const clauses = ["status = 'ACTIVE'", 'expires_at > ?'];
    const args: Array<string> = [nowIso];
    if (resourceType) {
      clauses.push('resource_type = ?');
      args.push(resourceType);
    }
    const row = this.db.prepare(`
      SELECT COUNT(*) AS cnt FROM worker_leases WHERE ${clauses.join(' AND ')}
    `).get(...args) as { cnt: number };
    return row.cnt;
  }

  public getActiveLeaseForResource(
    resourceType: WorkerLeaseResourceType,
    resourceId: string
  ): WorkerLease | null {
    const row = this.db.prepare(`
      SELECT * FROM worker_leases
      WHERE resource_type = ? AND resource_id = ? AND status = 'ACTIVE'
      LIMIT 1
    `).get(resourceType, resourceId) as unknown as WorkerLeaseDbRow | undefined;
    return row ? this.mapLeaseRow(row) : null;
  }

  public getLeaseById(id: string): WorkerLease | null {
    const row = this.db.prepare('SELECT * FROM worker_leases WHERE id = ?').get(id) as unknown as WorkerLeaseDbRow | undefined;
    return row ? this.mapLeaseRow(row) : null;
  }

  public listLeases(filter: ListWorkerLeasesFilter = {}): WorkerLease[] {
    const limit = filter.limit ?? 50;
    const offset = filter.offset ?? 0;
    const clauses: string[] = [];
    const args: Array<string | number> = [];

    if (filter.resourceType) {
      clauses.push('resource_type = ?');
      args.push(filter.resourceType);
    }
    if (filter.resourceId) {
      clauses.push('resource_id = ?');
      args.push(filter.resourceId);
    }
    if (filter.status) {
      clauses.push('status = ?');
      args.push(filter.status);
    }
    if (filter.workerId) {
      clauses.push('worker_id = ?');
      args.push(filter.workerId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db.prepare(
      `SELECT * FROM worker_leases ${where} ORDER BY acquired_at DESC, rowid DESC LIMIT ? OFFSET ?`
    ).all(...args, limit, offset) as unknown as WorkerLeaseDbRow[];
    return rows.map((r) => this.mapLeaseRow(r));
  }

  private mapLeaseRow(row: WorkerLeaseDbRow): WorkerLease {
    return {
      id: row.id,
      resourceType: row.resource_type as WorkerLeaseResourceType,
      resourceId: row.resource_id,
      workerId: row.worker_id,
      leaseToken: row.lease_token,
      fencingToken: row.fencing_token,
      status: row.status as WorkerLeaseStatus,
      leaseDurationMs: row.lease_duration_ms,
      acquiredAt: row.acquired_at,
      renewedAt: row.renewed_at,
      expiresAt: row.expires_at,
      releasedAt: row.released_at,
      metadataJson: row.metadata_json
    };
  }
}

export class SqliteLeaseAdapter implements DistributedLeaseAdapter {
  public readonly backend = 'sqlite' as const;
  public readonly isLocalSqlite = true;
  public readonly repository: WorkerLeaseRepository;

  constructor(repository: WorkerLeaseRepository) {
    this.repository = repository;
  }

  public async acquireLease(input: AcquireLeaseInput): Promise<AcquireLeaseResult> {
    return this.repository.acquireLease(input);
  }

  public async renewLease(input: RenewLeaseInput): Promise<RenewLeaseResult> {
    return this.repository.renewLease(input);
  }

  public async assertValidLease(input: LeaseAssertionInput): Promise<WorkerLease> {
    return this.repository.assertValidLease(input);
  }

  public async releaseLease(input: ReleaseLeaseInput): Promise<ReleaseLeaseResult> {
    return this.repository.releaseLease(input);
  }

  public async reclaimExpiredLeases(
    nowIso?: string,
    resourceType?: WorkerLeaseResourceType
  ): Promise<WorkerLease[]> {
    return this.repository.reclaimExpiredLeases(nowIso, resourceType);
  }

  public async cleanupExpiredOrReleasedLeases(
    params: CleanupLeasesInput
  ): Promise<CleanupLeasesResult> {
    return this.repository.cleanupExpiredOrReleasedLeases(params);
  }

  public async countActiveLeases(
    nowIso?: string,
    resourceType?: WorkerLeaseResourceType
  ): Promise<number> {
    return this.repository.countActiveLeases(nowIso, resourceType);
  }

  public async getActiveLeaseForResource(
    resourceType: WorkerLeaseResourceType,
    resourceId: string
  ): Promise<WorkerLease | null> {
    return this.repository.getActiveLeaseForResource(resourceType, resourceId);
  }

  public async getLeaseById(id: string): Promise<WorkerLease | null> {
    return this.repository.getLeaseById(id);
  }

  public async listLeases(filter?: ListWorkerLeasesFilter): Promise<WorkerLease[]> {
    return this.repository.listLeases(filter);
  }
}
