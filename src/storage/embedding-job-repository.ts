/**
 * Next-Generation Dots AI Platform - Embedding Job Repository
 * Phase 4C.6B: Durable Asynchronous Embedding Lifecycle Manager
 * 
 * Architectural Mandate:
 * Implements persistent SQLite storage and lifecycle management for asynchronous
 * embedding jobs using Node.js 24's built-in `node:sqlite` API.
 * 
 * Guarantees:
 * 1. 100% parameterized SQL to prevent SQL injection.
 * 2. SQLite foreign keys enforce ON DELETE CASCADE from memories table.
 * 3. Idempotent enqueueing: coalesces duplicate pending requests for the same (memoryId, modelId, modelRevision).
 * 4. Atomic claiming: transitions jobs to RUNNING inside immediate transactions while enforcing concurrency = 1.
 * 5. Bounded retry backoff and recovery of interrupted RUNNING jobs on startup.
 * 6. Automatic pruning of completed jobs prevents unbounded table growth.
 * 7. Zero memory content, secrets, or embeddings stored in job records.
 */

import { randomUUID } from 'node:crypto';
import type { DatabaseManager } from './db.ts';
import type { PostgresDatabaseManager, StorageBackendMode } from './postgres-database.ts';
import { PostgresEmbeddingJobStore } from './postgres-embedding-job-store.ts';
import type {
  EmbeddingJob,
  EmbeddingJobStatus,
  EnqueueEmbeddingJobInput,
  ListEmbeddingJobsFilter,
  PruneTerminalJobsOptions,
  PruneTerminalJobsResult
} from '../memory/embedding-types.ts';
import type { MemoryScopeType } from '../domain/types.ts';
import { ValidationError, DatabaseError } from '../domain/errors.ts';

interface EmbeddingJobDbRow {
  id: string;
  memory_id: string;
  scope_type: string;
  scope_id: string;
  model_id: string;
  model_revision: string;
  status: string;
  attempt_count: number;
  max_attempts: number;
  scheduled_at: string;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

type SqlParam = null | number | bigint | string | Uint8Array;

const VALID_STATUSES: ReadonlySet<EmbeddingJobStatus> = new Set([
  'PENDING',
  'RUNNING',
  'COMPLETED',
  'FAILED',
  'CANCELLED'
]);

export class EmbeddingJobRepository {
  public readonly backend: StorageBackendMode;
  public readonly isPostgres: boolean;
  public readonly pgDb: PostgresDatabaseManager | null;
  private readonly sqliteDb: DatabaseManager | null;
  private readonly pgStore: PostgresEmbeddingJobStore | null;

  constructor(db: DatabaseManager | null, postgresDb?: PostgresDatabaseManager) {
    if (postgresDb && db) {
      throw new ValidationError(
        'EmbeddingJobRepository must be initialized with either SQLite DatabaseManager OR PostgresDatabaseManager, not both.'
      );
    }
    if (!postgresDb && !db) {
      throw new ValidationError(
        'EmbeddingJobRepository requires either SQLite DatabaseManager or PostgresDatabaseManager.'
      );
    }
    if (postgresDb) {
      this.backend = 'postgres';
      this.isPostgres = true;
      this.pgDb = postgresDb;
      this.sqliteDb = null;
      this.pgStore = new PostgresEmbeddingJobStore(postgresDb);
    } else {
      this.backend = 'sqlite';
      this.isPostgres = false;
      this.pgDb = null;
      this.sqliteDb = db;
      this.pgStore = null;
    }
  }

  public get db(): DatabaseManager {
    if (!this.sqliteDb) {
      throw new ValidationError("EmbeddingJobRepository.db is unavailable when backend='postgres'.");
    }
    return this.sqliteDb;
  }

  private requireSqlite(methodName: string): DatabaseManager {
    if (!this.sqliteDb) {
      throw new ValidationError(
        `Synchronous EmbeddingJobRepository.${methodName}() is unavailable when backend='postgres'; use ${methodName}Async().`
      );
    }
    return this.sqliteDb;
  }

  /**
   * Executes a callback within an immediate database transaction.
   */
  public transaction<T>(callback: () => T): T {
    return this.requireSqlite('transaction').transaction(callback);
  }

  public async transactionAsync<T>(callback: () => Promise<T>): Promise<T> {
    if (this.pgDb) {
      return this.pgDb.withTransaction(async () => callback());
    }
    return this.requireSqlite('transactionAsync').transactionAsync(callback);
  }

  /**
   * Enqueues an embedding job idempotently.
   * If a job is already PENDING for the same (memoryId, modelId, modelRevision),
   * its scheduled execution time is updated to now and the existing job is returned.
   */
  public enqueueJob(input: EnqueueEmbeddingJobInput): EmbeddingJob {
    this.validateEnqueueInput(input);

    const modelRevision = input.modelRevision ?? 'main';
    const maxAttempts = input.maxAttempts ?? 5;
    const now = new Date().toISOString();
    const scheduledAt = input.scheduledAt ?? now;

    const execute = () => {
      // Check for existing PENDING job
      const checkSql = `
        SELECT id FROM embedding_jobs
        WHERE memory_id = ? AND model_id = ? AND model_revision = ? AND status = 'PENDING'
        LIMIT 1
      `;
      const existing = this.db.prepare(checkSql).get(
        input.memoryId,
        input.modelId,
        modelRevision
      ) as { id: string } | undefined;

      if (existing) {
        // Update existing pending job's scheduled time and reset failure counter
        const updateSql = `
          UPDATE embedding_jobs
          SET scheduled_at = ?, attempt_count = 0, last_error = NULL, updated_at = ?
          WHERE id = ?
        `;
        this.db.prepare(updateSql).run(scheduledAt, now, existing.id);
        const updated = this.getJobById(existing.id);
        if (!updated) {
          throw new DatabaseError(`Failed to retrieve updated pending embedding job '${existing.id}'.`);
        }
        return updated;
      }

      // Insert new PENDING job
      const id = input.id ?? randomUUID();
      const insertSql = `
        INSERT INTO embedding_jobs (
          id, memory_id, scope_type, scope_id, model_id, model_revision,
          status, attempt_count, max_attempts, scheduled_at, last_error, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, NULL, ?, ?)
      `;

      try {
        this.db.prepare(insertSql).run(
          id,
          input.memoryId,
          input.scopeType,
          input.scopeId,
          input.modelId,
          modelRevision,
          maxAttempts,
          scheduledAt,
          now,
          now
        );
      } catch (err) {
        // If unique constraint collided concurrently, fetch the existing pending job
        if (err instanceof Error && /UNIQUE constraint failed/i.test(err.message)) {
          const raceExisting = this.db.prepare(checkSql).get(
            input.memoryId,
            input.modelId,
            modelRevision
          ) as { id: string } | undefined;
          if (raceExisting) {
            const job = this.getJobById(raceExisting.id);
            if (job) return job;
          }
        }
        throw err;
      }

      const created = this.getJobById(id);
      if (!created) {
        throw new DatabaseError(`Failed to retrieve newly enqueued embedding job '${id}'.`);
      }
      return created;
    };

    if (this.db.currentTransactionDepth > 0) {
      return execute();
    }
    return this.transaction(execute);
  }

  /**
   * Atomically claims the next eligible PENDING job.
   * Enforces strict concurrency = 1 (returns null if any job is already RUNNING).
   */
  public claimNextJob(now = new Date().toISOString(), modelId?: string): EmbeddingJob | null {
    const execute = () => {
      // Concurrency Gate: Concurrency is fixed at 1. If any job is currently RUNNING, do not claim.
      const runningRow = this.db.prepare(
        "SELECT id FROM embedding_jobs WHERE status = 'RUNNING' LIMIT 1"
      ).get() as { id: string } | undefined;

      if (runningRow) {
        return null;
      }

      let selectSql = `
        SELECT id FROM embedding_jobs
        WHERE status = 'PENDING' AND scheduled_at <= ?
      `;
      const selectParams: SqlParam[] = [now];

      if (modelId) {
        selectSql += ' AND model_id = ?';
        selectParams.push(modelId);
      }

      selectSql += ' ORDER BY scheduled_at ASC, created_at ASC, id ASC LIMIT 1';

      const candidate = this.db.prepare(selectSql).get(...selectParams) as { id: string } | undefined;
      if (!candidate) {
        return null;
      }

      const claimSql = `
        UPDATE embedding_jobs
        SET status = 'RUNNING', updated_at = ?
        WHERE id = ? AND status = 'PENDING'
      `;
      const result = this.db.prepare(claimSql).run(now, candidate.id);
      if (Number(result.changes) === 0) {
        return null;
      }

      return this.getJobById(candidate.id);
    };

    if (this.db.currentTransactionDepth > 0) {
      return execute();
    }
    return this.transaction(execute);
  }

  /**
   * Marks a job as COMPLETED and automatically prunes older completed jobs
   * for the same memory to prevent unbounded table growth.
   */
  public markJobCompleted(id: string, now = new Date().toISOString()): void {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Job ID must be a non-empty string.');
    }

    const execute = () => {
      const updateSql = `
        UPDATE embedding_jobs
        SET status = 'COMPLETED', updated_at = ?
        WHERE id = ?
      `;
      this.db.prepare(updateSql).run(now, id);

      // Prune older completed jobs for the same memory
      const pruneSql = `
        DELETE FROM embedding_jobs
        WHERE memory_id = (SELECT memory_id FROM embedding_jobs WHERE id = ?)
          AND status = 'COMPLETED'
          AND id != ?
      `;
      this.db.prepare(pruneSql).run(id, id);
    };

    if (this.db.currentTransactionDepth > 0) {
      execute();
    } else {
      this.transaction(execute);
    }
  }

  /**
   * Marks a job as CANCELLED. Completed or terminal FAILED jobs cannot be cancelled.
   */
  public markJobCancelled(id: string, now = new Date().toISOString()): void {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Job ID must be a non-empty string.');
    }

    const execute = () => {
      const sql = `
        UPDATE embedding_jobs
        SET status = 'CANCELLED', updated_at = ?
        WHERE id = ? AND status NOT IN ('COMPLETED', 'FAILED')
      `;
      this.db.prepare(sql).run(now, id);
    };

    if (this.db.currentTransactionDepth > 0) {
      execute();
    } else {
      this.transaction(execute);
    }
  }

  /**
   * Cancels all pending embedding jobs for a given memory ID.
   * Returns the count of cancelled jobs.
   */
  public cancelPendingJobsByMemoryId(memoryId: string, now = new Date().toISOString()): number {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('memoryId must be a non-empty string.');
    }

    const execute = () => {
      const sql = `
        UPDATE embedding_jobs
        SET status = 'CANCELLED', updated_at = ?
        WHERE memory_id = ? AND status = 'PENDING'
      `;
      const result = this.db.prepare(sql).run(now, memoryId);
      return Number(result.changes);
    };

    if (this.db.currentTransactionDepth > 0) {
      return execute();
    }
    return this.transaction(execute);
  }

  /**
   * Reschedules a job for a future retry attempt.
   * Cannot revive terminal (FAILED), CANCELLED, or COMPLETED jobs.
   */
  public rescheduleJob(
    id: string,
    attemptCount: number,
    nextScheduledAt: string,
    error?: string,
    now = new Date().toISOString()
  ): void {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Job ID must be a non-empty string.');
    }

    const sql = `
      UPDATE embedding_jobs
      SET status = 'PENDING', attempt_count = ?, scheduled_at = ?, last_error = ?, updated_at = ?
      WHERE id = ? AND status NOT IN ('FAILED', 'CANCELLED', 'COMPLETED')
    `;
    this.db.prepare(sql).run(attemptCount, nextScheduledAt, error ?? null, now, id);
  }

  /**
   * Marks a job as terminally FAILED after retry exhaustion or unrecoverable error.
   * CANCELLED or COMPLETED jobs cannot be marked FAILED.
   */
  public markJobFailed(
    id: string,
    attemptCount: number,
    error: string,
    now = new Date().toISOString()
  ): void {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Job ID must be a non-empty string.');
    }

    const sql = `
      UPDATE embedding_jobs
      SET status = 'FAILED', attempt_count = ?, last_error = ?, updated_at = ?
      WHERE id = ? AND status NOT IN ('CANCELLED', 'COMPLETED')
    `;
    this.db.prepare(sql).run(attemptCount, error, now, id);
  }

  /**
   * Recovers jobs left in 'RUNNING' status following process crash or restart.
   * If a job has reached or exceeded maxAttempts, it is marked terminally FAILED.
   * Otherwise it is reset to 'PENDING' with incremented attempt count and scheduled immediately.
   * Never reactivates CANCELLED, COMPLETED, or FAILED jobs.
   */
  public recoverInterruptedJobs(now = new Date().toISOString()): EmbeddingJob[] {
    const execute = () => {
      const selectSql = `
        SELECT * FROM embedding_jobs
        WHERE status = 'RUNNING'
        ORDER BY created_at ASC, id ASC
      `;
      const rows = this.db.prepare(selectSql).all() as unknown as EmbeddingJobDbRow[];
      const recovered: EmbeddingJob[] = [];

      for (const row of rows) {
        const nextAttempt = row.attempt_count + 1;
        if (nextAttempt >= row.max_attempts) {
          const failSql = `
            UPDATE embedding_jobs
            SET status = 'FAILED', attempt_count = ?, last_error = ?, updated_at = ?
            WHERE id = ? AND status = 'RUNNING'
          `;
          this.db.prepare(failSql).run(
            nextAttempt,
            'Job interrupted by crash exceeded max attempts',
            now,
            row.id
          );
        } else {
          const retrySql = `
            UPDATE embedding_jobs
            SET status = 'PENDING', attempt_count = ?, scheduled_at = ?, last_error = ?, updated_at = ?
            WHERE id = ? AND status = 'RUNNING'
          `;
          this.db.prepare(retrySql).run(
            nextAttempt,
            now,
            'Interrupted by process restart',
            now,
            row.id
          );
        }

        const updated = this.getJobById(row.id);
        if (updated) {
          recovered.push(updated);
        }
      }

      return recovered;
    };

    if (this.db.currentTransactionDepth > 0) {
      return execute();
    }
    return this.transaction(execute);
  }

  /**
   * Retrieves an embedding job by unique ID.
   */
  public getJobById(id: string): EmbeddingJob | null {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      return null;
    }

    const sql = 'SELECT * FROM embedding_jobs WHERE id = ?';
    const row = this.db.prepare(sql).get(id) as EmbeddingJobDbRow | undefined;
    return row ? this.mapRow(row) : null;
  }

  /**
   * Lists embedding jobs matching optional filters.
   */
  public listJobs(filter?: ListEmbeddingJobsFilter): EmbeddingJob[] {
    let sql = 'SELECT * FROM embedding_jobs';
    const clauses: string[] = [];
    const params: SqlParam[] = [];

    if (filter) {
      if (filter.memoryId !== undefined) {
        clauses.push('memory_id = ?');
        params.push(filter.memoryId);
      }
      if (filter.scopeType !== undefined) {
        clauses.push('scope_type = ?');
        params.push(filter.scopeType);
      }
      if (filter.scopeId !== undefined) {
        clauses.push('scope_id = ?');
        params.push(filter.scopeId);
      }
      if (filter.modelId !== undefined) {
        clauses.push('model_id = ?');
        params.push(filter.modelId);
      }
      if (filter.modelRevision !== undefined) {
        clauses.push('model_revision = ?');
        params.push(filter.modelRevision);
      }
      if (filter.status !== undefined) {
        clauses.push('status = ?');
        params.push(filter.status);
      }
    }

    if (clauses.length > 0) {
      sql += ` WHERE ${clauses.join(' AND ')}`;
    }

    sql += ' ORDER BY created_at ASC, id ASC';

    if (filter) {
      if (filter.limit !== undefined) {
        if (typeof filter.limit !== 'number' || filter.limit <= 0) {
          throw new ValidationError('Limit must be a positive integer.');
        }
        sql += ' LIMIT ?';
        params.push(filter.limit);
      }
      if (filter.offset !== undefined) {
        if (typeof filter.offset !== 'number' || filter.offset < 0) {
          throw new ValidationError('Offset must be a non-negative integer.');
        }
        sql += ' OFFSET ?';
        params.push(filter.offset);
      }
    }

    const rows = this.db.prepare(sql).all(...params) as unknown as EmbeddingJobDbRow[];
    return rows.map((r) => this.mapRow(r));
  }

  /**
   * Counts embedding jobs matching optional filters.
   */
  public countJobs(filter?: { status?: EmbeddingJobStatus; memoryId?: string }): number {
    let sql = 'SELECT COUNT(*) as count FROM embedding_jobs';
    const clauses: string[] = [];
    const params: SqlParam[] = [];

    if (filter?.status) {
      clauses.push('status = ?');
      params.push(filter.status);
    }
    if (filter?.memoryId) {
      clauses.push('memory_id = ?');
      params.push(filter.memoryId);
    }

    if (clauses.length > 0) {
      sql += ` WHERE ${clauses.join(' AND ')}`;
    }

    const row = this.db.prepare(sql).get(...params) as { count: number } | undefined;
    return Number(row?.count ?? 0);
  }

  /**
   * Prunes completed jobs older than a given retention threshold.
   */
  public pruneCompletedJobs(olderThanMs?: number, now = Date.now()): number {
    let sql = "DELETE FROM embedding_jobs WHERE status = 'COMPLETED'";
    const params: SqlParam[] = [];

    if (olderThanMs !== undefined && olderThanMs >= 0) {
      const cutoff = new Date(now - olderThanMs).toISOString();
      sql += ' AND updated_at <= ?';
      params.push(cutoff);
    }

    const result = this.db.prepare(sql).run(...params);
    return Number(result.changes);
  }

  /**
   * Prunes terminal embedding jobs (COMPLETED, FAILED, CANCELLED) older than the cutoff threshold,
   * bounded by a maximum deletion limit per pass.
   * Never deletes PENDING or RUNNING jobs, or jobs without valid terminal timestamps.
   * Returns deleted counts by terminal status.
   */
  public pruneTerminalJobs(options?: PruneTerminalJobsOptions): PruneTerminalJobsResult {
    const limit = options?.limit ?? 500;
    const olderThanMs = options?.olderThanMs ?? (14 * 24 * 60 * 60 * 1000);
    const now = options?.now ?? Date.now();

    this.validatePruneOptions(limit, olderThanMs, now);

    const cutoffDate = new Date(now - olderThanMs);
    const cutoffIso = cutoffDate.toISOString();

    const execute = (): PruneTerminalJobsResult => {
      // 1. Select candidate terminal jobs up to the specified limit using the partial retention index
      const selectSql = `
        SELECT id, status, updated_at
        FROM embedding_jobs INDEXED BY idx_embedding_jobs_retention
        WHERE status IN ('COMPLETED', 'FAILED', 'CANCELLED')
          AND updated_at <= ?
          AND datetime(updated_at) IS NOT NULL
        ORDER BY updated_at ASC, id ASC
        LIMIT ?
      `;

      const candidateRows = this.db.prepare(selectSql).all(cutoffIso, limit) as unknown as Array<{
        id: string;
        status: string;
        updated_at: string;
      }>;

      if (!candidateRows || candidateRows.length === 0) {
        return { completed: 0, failed: 0, cancelled: 0, total: 0 };
      }

      // 2. Defensive verification:
      // Filter out any row that:
      // - Is not in terminal status ('COMPLETED', 'FAILED', 'CANCELLED')
      // - Has missing or unparseable updated_at
      // - Has parsed timestamp greater than cutoff
      const validRowsToDelete: Array<{ id: string; status: string }> = [];
      let completedCount = 0;
      let failedCount = 0;
      let cancelledCount = 0;

      for (const row of candidateRows) {
        if (row.status !== 'COMPLETED' && row.status !== 'FAILED' && row.status !== 'CANCELLED') {
          continue;
        }

        if (!row.updated_at || typeof row.updated_at !== 'string' || row.updated_at.trim() === '') {
          continue;
        }

        const parsedTime = Date.parse(row.updated_at);
        if (!Number.isFinite(parsedTime) || parsedTime > cutoffDate.getTime()) {
          continue;
        }

        validRowsToDelete.push(row);
        if (row.status === 'COMPLETED') completedCount++;
        else if (row.status === 'FAILED') failedCount++;
        else if (row.status === 'CANCELLED') cancelledCount++;
      }

      if (validRowsToDelete.length === 0) {
        return { completed: 0, failed: 0, cancelled: 0, total: 0 };
      }

      // 3. Perform bounded batch deletion by primary key
      const deleteStmt = this.db.prepare('DELETE FROM embedding_jobs WHERE id = ?');
      for (const item of validRowsToDelete) {
        deleteStmt.run(item.id);
      }

      return {
        completed: completedCount,
        failed: failedCount,
        cancelled: cancelledCount,
        total: validRowsToDelete.length
      };
    };

    if (this.db.currentTransactionDepth > 0) {
      return execute();
    }
    return this.transaction(execute);
  }

  private validatePruneOptions(limit: number, olderThanMs: number, now: number): void {
    if (typeof limit !== 'number' || !Number.isInteger(limit) || limit <= 0) {
      throw new ValidationError(`Prune limit must be a positive integer, received '${String(limit)}'.`);
    }
    if (typeof olderThanMs !== 'number' || !Number.isFinite(olderThanMs) || olderThanMs < 0) {
      throw new ValidationError(`olderThanMs must be a non-negative number, received '${String(olderThanMs)}'.`);
    }
    if (typeof now !== 'number' || !Number.isFinite(now) || now <= 0) {
      throw new ValidationError(`now must be a valid positive timestamp, received '${String(now)}'.`);
    }
  }

  private mapRow(row: EmbeddingJobDbRow): EmbeddingJob {
    return {
      id: row.id,
      memoryId: row.memory_id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      modelId: row.model_id,
      modelRevision: row.model_revision,
      status: row.status as EmbeddingJobStatus,
      attemptCount: row.attempt_count,
      maxAttempts: row.max_attempts,
      scheduledAt: row.scheduled_at,
      lastError: row.last_error,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    };
  }

  private validateEnqueueInput(input: EnqueueEmbeddingJobInput): void {
    if (!input || typeof input !== 'object') {
      throw new ValidationError('EnqueueEmbeddingJobInput must be provided.');
    }
    if (!input.memoryId || typeof input.memoryId !== 'string' || input.memoryId.trim() === '') {
      throw new ValidationError('memoryId must be a non-empty string.');
    }
    if (input.scopeType !== 'GLOBAL' && input.scopeType !== 'WORKSPACE') {
      throw new ValidationError(`Invalid scopeType '${String(input.scopeType)}'. Must be 'GLOBAL' or 'WORKSPACE'.`);
    }
    if (!input.scopeId || typeof input.scopeId !== 'string' || input.scopeId.trim() === '') {
      throw new ValidationError('scopeId must be a non-empty string.');
    }
    if (!input.modelId || typeof input.modelId !== 'string' || input.modelId.trim() === '') {
      throw new ValidationError('modelId must be a non-empty string.');
    }
    if (input.maxAttempts !== undefined) {
      if (typeof input.maxAttempts !== 'number' || !Number.isInteger(input.maxAttempts) || input.maxAttempts <= 0) {
        throw new ValidationError('maxAttempts must be a positive integer.');
      }
    }
  }

  public async enqueueJobAsync(input: EnqueueEmbeddingJobInput): Promise<EmbeddingJob> {
    if (this.pgStore) {
      return this.pgStore.enqueueJob(input);
    }
    return this.enqueueJob(input);
  }

  public async claimNextJobAsync(now = new Date().toISOString(), modelId?: string): Promise<EmbeddingJob | null> {
    if (this.pgStore) {
      return this.pgStore.claimNextJob(now, modelId);
    }
    return this.claimNextJob(now, modelId);
  }

  public async markJobCompletedAsync(id: string, now = new Date().toISOString()): Promise<void> {
    if (this.pgStore) {
      return this.pgStore.markJobCompleted(id, now);
    }
    this.markJobCompleted(id, now);
  }

  public async markJobCancelledAsync(id: string, now = new Date().toISOString()): Promise<void> {
    if (this.pgStore) {
      return this.pgStore.markJobCancelled(id, now);
    }
    this.markJobCancelled(id, now);
  }

  public async cancelPendingJobsByMemoryIdAsync(memoryId: string, now = new Date().toISOString()): Promise<number> {
    if (this.pgStore) {
      return this.pgStore.cancelPendingJobsByMemoryId(memoryId, now);
    }
    return this.cancelPendingJobsByMemoryId(memoryId, now);
  }

  public async rescheduleJobAsync(
    id: string,
    attemptCount: number,
    nextScheduledAt: string,
    error?: string,
    now = new Date().toISOString()
  ): Promise<void> {
    if (this.pgStore) {
      return this.pgStore.rescheduleJob(id, attemptCount, nextScheduledAt, error, now);
    }
    this.rescheduleJob(id, attemptCount, nextScheduledAt, error, now);
  }

  public async markJobFailedAsync(
    id: string,
    attemptCount: number,
    error: string,
    now = new Date().toISOString()
  ): Promise<void> {
    if (this.pgStore) {
      return this.pgStore.markJobFailed(id, attemptCount, error, now);
    }
    this.markJobFailed(id, attemptCount, error, now);
  }

  public async recoverInterruptedJobsAsync(now = new Date().toISOString()): Promise<EmbeddingJob[]> {
    if (this.pgStore) {
      return this.pgStore.recoverInterruptedJobs(now);
    }
    return this.recoverInterruptedJobs(now);
  }

  public async getJobByIdAsync(id: string): Promise<EmbeddingJob | null> {
    if (this.pgStore) {
      return this.pgStore.getJobById(id);
    }
    return this.getJobById(id);
  }

  public async listJobsAsync(filter?: ListEmbeddingJobsFilter): Promise<EmbeddingJob[]> {
    if (this.pgStore) {
      return this.pgStore.listJobs(filter);
    }
    return this.listJobs(filter);
  }

  public async countJobsAsync(filter?: { status?: EmbeddingJobStatus; memoryId?: string }): Promise<number> {
    if (this.pgStore) {
      return this.pgStore.countJobs(filter);
    }
    return this.countJobs(filter);
  }

  public async pruneCompletedJobsAsync(olderThanMs?: number, now = Date.now()): Promise<number> {
    if (this.pgStore) {
      return this.pgStore.pruneCompletedJobs(olderThanMs, now);
    }
    return this.pruneCompletedJobs(olderThanMs, now);
  }

  public async pruneTerminalJobsAsync(options?: PruneTerminalJobsOptions): Promise<PruneTerminalJobsResult> {
    if (this.pgStore) {
      return this.pgStore.pruneTerminalJobs(options);
    }
    return this.pruneTerminalJobs(options);
  }
}
