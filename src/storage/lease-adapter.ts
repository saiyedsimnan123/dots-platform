/**
 * Next-Generation Dots AI Platform - Pluggable Distributed Lease Adapter Contract
 * Phase 5D: Decoupled Worker Lease Storage for Single-Host SQLite & Multi-Node PostgreSQL
 *
 * Contract Guarantees Required of Every Adapter Implementation:
 * 1. Mutual Exclusion: At most one ACTIVE unexpired lease may exist per (resourceType, resourceId).
 * 2. Monotonic Fencing: Every successful acquisition MUST yield a strictly higher positive integer
 *    fencingToken for that (resourceType, resourceId), surviving expiry, release, and pruning.
 * 3. UTC Expiration & Reclamation: An ACTIVE lease whose expiresAt <= nowIso (UTC ISO-8601) is
 *    eligible for atomic reclamation so crashed workers never leave permanent locks.
 * 4. Fencing Assertion: assertValidLease MUST fail closed with LeaseFencingError whenever the lease
 *    is missing, expired, released, or mismatched on workerId, leaseToken, or fencingToken.
 * 5. Safe Release & Pruning: releaseLease succeeds only for matching active credentials; cleanup removes
 *    only EXPIRED/RELEASED rows older than cutoff and NEVER deletes fencing counters or live leases.
 */

import type {
  ListWorkerLeasesFilter,
  WorkerLease,
  WorkerLeaseResourceType
} from '../domain/types.ts';
import type {
  AcquireLeaseInput,
  AcquireLeaseResult,
  LeaseAssertionInput,
  RenewLeaseInput,
  RenewLeaseResult
} from './worker-lease-repository.ts';

export type {
  AcquireLeaseInput,
  AcquireLeaseResult,
  LeaseAssertionInput,
  RenewLeaseInput,
  RenewLeaseResult
};

export interface ReleaseLeaseInput {
  readonly resourceType: WorkerLeaseResourceType;
  readonly resourceId: string;
  readonly workerId: string;
  readonly leaseToken: string;
  readonly fencingToken: number;
  readonly nowIso?: string;
}

export interface ReleaseLeaseResult {
  readonly released: boolean;
  readonly lease: WorkerLease | null;
}

export interface CleanupLeasesInput {
  readonly olderThanIso: string;
  readonly nowIso?: string;
  readonly resourceType?: WorkerLeaseResourceType;
}

export interface CleanupLeasesResult {
  readonly reclaimedExpiredCount: number;
  readonly deletedCount: number;
}

export interface DistributedLeaseAdapter {
  /** Storage backend identifier (e.g., 'sqlite', 'postgres'). */
  readonly backend: string;

  /** Whether this adapter is natively synchronous within the local SQLite database. */
  readonly isLocalSqlite?: boolean;

  /** Initializes schema/connections if needed (idempotent). */
  initialize?(): Promise<void>;

  /** Releases adapter connections cleanly on shutdown. */
  close?(): Promise<void>;

  /** Atomically acquires a lease (reclaiming an elapsed ACTIVE lease if expired) and bumps fencingToken. */
  acquireLease(input: AcquireLeaseInput): Promise<AcquireLeaseResult>;

  /** Extends expiresAt strictly for matching active workerId + leaseToken + fencingToken. */
  renewLease(input: RenewLeaseInput): Promise<RenewLeaseResult>;

  /** Verifies active unexpired lease matching workerId, leaseToken, and fencingToken; throws LeaseFencingError otherwise. */
  assertValidLease(input: LeaseAssertionInput): Promise<WorkerLease>;

  /** Safely transitions ACTIVE -> RELEASED strictly for matching credentials. */
  releaseLease(input: ReleaseLeaseInput): Promise<ReleaseLeaseResult>;

  /** Atomically marks all ACTIVE leases with expiresAt <= nowIso as EXPIRED without touching unexpired ones. */
  reclaimExpiredLeases(
    nowIso?: string,
    resourceType?: WorkerLeaseResourceType
  ): Promise<WorkerLease[]>;

  /** Reclaims expired leases and deletes historical EXPIRED/RELEASED rows older than olderThanIso. */
  cleanupExpiredOrReleasedLeases(params: CleanupLeasesInput): Promise<CleanupLeasesResult>;

  /** Counts currently ACTIVE and unexpired leases (for cross-process / cross-node concurrency caps). */
  countActiveLeases(
    nowIso?: string,
    resourceType?: WorkerLeaseResourceType
  ): Promise<number>;

  /** Returns the current ACTIVE lease row for a resource if present. */
  getActiveLeaseForResource(
    resourceType: WorkerLeaseResourceType,
    resourceId: string
  ): Promise<WorkerLease | null>;

  /** Returns a lease by primary ID. */
  getLeaseById(id: string): Promise<WorkerLease | null>;

  /** Lists leases matching filter criteria ordered newest first. */
  listLeases(filter?: ListWorkerLeasesFilter): Promise<WorkerLease[]>;
}
