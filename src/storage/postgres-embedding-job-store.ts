/**
 * Next-Generation Dots AI Platform - PostgreSQL Embedding Job Queue Store
 * Phase 5E.3: Shared Multi-Host Embedding Job Queue with Advisory Claim Serialization
 */

import { randomUUID } from 'node:crypto';
import type { MemoryScopeType } from '../domain/types.ts';
import type {
  EmbeddingJob,
  EmbeddingJobStatus,
  EnqueueEmbeddingJobInput,
  ListEmbeddingJobsFilter,
  PruneTerminalJobsOptions,
  PruneTerminalJobsResult
} from '../memory/embedding-types.ts';
import { DatabaseError, ValidationError } from '../domain/errors.ts';
import {
  toUtcIso,
  validateQueryLimit,
  validateQueryOffset,
  type PostgresDatabaseManager
} from './postgres-database.ts';

interface PgEmbeddingJobRow {
  id: string;
  memory_id: string;
  scope_type: string;
  scope_id: string;
  model_id: string;
  model_revision: string;
  status: string;
  attempt_count: number;
  max_attempts: number;
  scheduled_at: string | Date;
  last_error: string | null;
  created_at: string | Date;
  updated_at: string | Date;
}

export class PostgresEmbeddingJobStore {
  private readonly pg: PostgresDatabaseManager;

  constructor(pg: PostgresDatabaseManager) {
    this.pg = pg;
  }

  public async enqueueJob(input: EnqueueEmbeddingJobInput): Promise<EmbeddingJob> {
    this.validateEnqueueInput(input);

    const modelRevision = input.modelRevision ?? 'main';
    const maxAttempts = input.maxAttempts ?? 5;
    const now = new Date().toISOString();
    const scheduledAt = toUtcIso(input.scheduledAt ?? now);

    return this.pg.withTransaction(async () => {
      const existing = await this.pg.query<{ id: string }>(
        `SELECT id
         FROM embedding_jobs
         WHERE memory_id = $1 AND model_id = $2 AND model_revision = $3 AND status = 'PENDING'
         FOR UPDATE
         LIMIT 1`,
        [input.memoryId, input.modelId, modelRevision]
      );

      if (existing.rows[0]) {
        const upd = await this.pg.query<PgEmbeddingJobRow>(
          `UPDATE embedding_jobs
           SET scheduled_at = $1::timestamptz, attempt_count = 0, last_error = NULL, updated_at = $2::timestamptz
           WHERE id = $3
           RETURNING *`,
          [scheduledAt, now, existing.rows[0].id]
        );
        const updatedRow = upd.rows[0];
        if (!updatedRow) {
          throw new DatabaseError(`Failed to retrieve updated pending embedding job '${existing.rows[0].id}'.`);
        }
        return this.mapRow(updatedRow);
      }

      const id = input.id ?? randomUUID();
      const inserted = await this.pg.query<PgEmbeddingJobRow>(
        `INSERT INTO embedding_jobs (
          id, memory_id, scope_type, scope_id, model_id, model_revision,
          status, attempt_count, max_attempts, scheduled_at, last_error, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, 'PENDING', 0, $7, $8::timestamptz, NULL, $9::timestamptz, $10::timestamptz)
        ON CONFLICT (memory_id, model_id, model_revision) WHERE status = 'PENDING' DO NOTHING
        RETURNING *`,
        [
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
        ]
      );

      if (inserted.rows[0]) {
        return this.mapRow(inserted.rows[0]);
      }

      const raceExisting = await this.pg.query<PgEmbeddingJobRow>(
        `SELECT *
         FROM embedding_jobs
         WHERE memory_id = $1 AND model_id = $2 AND model_revision = $3 AND status = 'PENDING'
         LIMIT 1`,
        [input.memoryId, input.modelId, modelRevision]
      );
      if (raceExisting.rows[0]) {
        return this.mapRow(raceExisting.rows[0]);
      }
      throw new DatabaseError(`Failed to retrieve newly enqueued embedding job '${id}'.`);
    });
  }

  public async claimNextJob(now = new Date().toISOString(), modelId?: string): Promise<EmbeddingJob | null> {
    const nowIso = toUtcIso(now);
    return this.pg.withTransaction(async () => {
      // Global concurrency = 1 gate across independent worker hosts
      await this.pg.query(`SELECT pg_advisory_xact_lock(hashtext('dots_pg_embedding_job_claim'))`);

      const running = await this.pg.query<{ id: string }>(
        `SELECT id FROM embedding_jobs WHERE status = 'RUNNING' LIMIT 1`
      );
      if (running.rows.length > 0) {
        return null;
      }

      const params: unknown[] = [nowIso];
      let selectSql = `
        SELECT id
        FROM embedding_jobs
        WHERE status = 'PENDING' AND scheduled_at <= $1::timestamptz
      `;
      if (modelId) {
        params.push(modelId);
        selectSql += ` AND model_id = $${params.length}`;
      }
      selectSql += ` ORDER BY scheduled_at ASC, created_at ASC, id ASC LIMIT 1 FOR UPDATE SKIP LOCKED`;

      const candidate = await this.pg.query<{ id: string }>(selectSql, params);
      const candidateId = candidate.rows[0]?.id;
      if (!candidateId) {
        return null;
      }

      const updated = await this.pg.query<PgEmbeddingJobRow>(
        `UPDATE embedding_jobs
         SET status = 'RUNNING', updated_at = $1::timestamptz
         WHERE id = $2 AND status = 'PENDING'
         RETURNING *`,
        [nowIso, candidateId]
      );
      return updated.rows[0] ? this.mapRow(updated.rows[0]) : null;
    });
  }

  public async markJobCompleted(id: string, now = new Date().toISOString()): Promise<void> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Job ID must be a non-empty string.');
    }
    const nowIso = toUtcIso(now);

    await this.pg.withTransaction(async () => {
      await this.pg.query(
        `UPDATE embedding_jobs
         SET status = 'COMPLETED', updated_at = $1::timestamptz
         WHERE id = $2`,
        [nowIso, id]
      );

      await this.pg.query(
        `DELETE FROM embedding_jobs
         WHERE memory_id = (SELECT memory_id FROM embedding_jobs WHERE id = $1)
           AND status = 'COMPLETED'
           AND id != $1`,
        [id]
      );
    });
  }

  public async markJobCancelled(id: string, now = new Date().toISOString()): Promise<void> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Job ID must be a non-empty string.');
    }
    const nowIso = toUtcIso(now);
    await this.pg.query(
      `UPDATE embedding_jobs
       SET status = 'CANCELLED', updated_at = $1::timestamptz
       WHERE id = $2 AND status NOT IN ('COMPLETED', 'FAILED')`,
      [nowIso, id]
    );
  }

  public async cancelPendingJobsByMemoryId(memoryId: string, now = new Date().toISOString()): Promise<number> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('memoryId must be a non-empty string.');
    }
    const nowIso = toUtcIso(now);
    const res = await this.pg.query<{ id: string }>(
      `UPDATE embedding_jobs
       SET status = 'CANCELLED', updated_at = $1::timestamptz
       WHERE memory_id = $2 AND status = 'PENDING'
       RETURNING id`,
      [nowIso, memoryId]
    );
    return res.rows.length;
  }

  public async rescheduleJob(
    id: string,
    attemptCount: number,
    nextScheduledAt: string,
    error?: string,
    now = new Date().toISOString()
  ): Promise<void> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Job ID must be a non-empty string.');
    }
    await this.pg.query(
      `UPDATE embedding_jobs
       SET status = 'PENDING',
           attempt_count = $1,
           scheduled_at = $2::timestamptz,
           last_error = $3,
           updated_at = $4::timestamptz
       WHERE id = $5 AND status NOT IN ('FAILED', 'CANCELLED', 'COMPLETED')`,
      [attemptCount, toUtcIso(nextScheduledAt), error ?? null, toUtcIso(now), id]
    );
  }

  public async markJobFailed(
    id: string,
    attemptCount: number,
    error: string,
    now = new Date().toISOString()
  ): Promise<void> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Job ID must be a non-empty string.');
    }
    await this.pg.query(
      `UPDATE embedding_jobs
       SET status = 'FAILED',
           attempt_count = $1,
           last_error = $2,
           updated_at = $3::timestamptz
       WHERE id = $4 AND status NOT IN ('CANCELLED', 'COMPLETED')`,
      [attemptCount, error, toUtcIso(now), id]
    );
  }

  public async recoverInterruptedJobs(now = new Date().toISOString()): Promise<EmbeddingJob[]> {
    const nowIso = toUtcIso(now);
    return this.pg.withTransaction(async () => {
      const res = await this.pg.query<PgEmbeddingJobRow>(
        `SELECT *
         FROM embedding_jobs
         WHERE status = 'RUNNING'
         ORDER BY created_at ASC, id ASC
         FOR UPDATE`
      );
      const recovered: EmbeddingJob[] = [];
      for (const row of res.rows) {
        const nextAttempt = row.attempt_count + 1;
        if (nextAttempt >= row.max_attempts) {
          const upd = await this.pg.query<PgEmbeddingJobRow>(
            `UPDATE embedding_jobs
             SET status = 'FAILED',
                 attempt_count = $1,
                 last_error = $2,
                 updated_at = $3::timestamptz
             WHERE id = $4 AND status = 'RUNNING'
             RETURNING *`,
            [nextAttempt, 'Job interrupted by crash exceeded max attempts', nowIso, row.id]
          );
          if (upd.rows[0]) {
            recovered.push(this.mapRow(upd.rows[0]));
          }
        } else {
          const upd = await this.pg.query<PgEmbeddingJobRow>(
            `UPDATE embedding_jobs
             SET status = 'PENDING',
                 attempt_count = $1,
                 scheduled_at = $2::timestamptz,
                 last_error = $3,
                 updated_at = $4::timestamptz
             WHERE id = $5 AND status = 'RUNNING'
             RETURNING *`,
            [nextAttempt, nowIso, 'Interrupted by process restart', nowIso, row.id]
          );
          if (upd.rows[0]) {
            recovered.push(this.mapRow(upd.rows[0]));
          }
        }
      }
      return recovered;
    });
  }

  public async getJobById(id: string): Promise<EmbeddingJob | null> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      return null;
    }
    const res = await this.pg.query<PgEmbeddingJobRow>(
      `SELECT * FROM embedding_jobs WHERE id = $1`,
      [id]
    );
    return res.rows[0] ? this.mapRow(res.rows[0]) : null;
  }

  public async listJobs(filter?: ListEmbeddingJobsFilter): Promise<EmbeddingJob[]> {
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (filter) {
      if (filter.memoryId !== undefined) {
        params.push(filter.memoryId);
        clauses.push(`memory_id = $${params.length}`);
      }
      if (filter.scopeType !== undefined) {
        params.push(filter.scopeType);
        clauses.push(`scope_type = $${params.length}`);
      }
      if (filter.scopeId !== undefined) {
        params.push(filter.scopeId);
        clauses.push(`scope_id = $${params.length}`);
      }
      if (filter.modelId !== undefined) {
        params.push(filter.modelId);
        clauses.push(`model_id = $${params.length}`);
      }
      if (filter.modelRevision !== undefined) {
        params.push(filter.modelRevision);
        clauses.push(`model_revision = $${params.length}`);
      }
      if (filter.status !== undefined) {
        params.push(filter.status);
        clauses.push(`status = $${params.length}`);
      }
    }

    let sql = 'SELECT * FROM embedding_jobs';
    if (clauses.length > 0) {
      sql += ` WHERE ${clauses.join(' AND ')}`;
    }
    sql += ' ORDER BY created_at ASC, id ASC';

    if (filter?.limit !== undefined) {
      if (typeof filter.limit !== 'number' || filter.limit <= 0) {
        throw new ValidationError('Limit must be a positive integer.');
      }
      params.push(validateQueryLimit(filter.limit, 100, 10000));
      sql += ` LIMIT $${params.length}`;
    }
    if (filter?.offset !== undefined) {
      if (typeof filter.offset !== 'number' || filter.offset < 0) {
        throw new ValidationError('Offset must be a non-negative integer.');
      }
      params.push(validateQueryOffset(filter.offset));
      sql += ` OFFSET $${params.length}`;
    }

    const res = await this.pg.query<PgEmbeddingJobRow>(sql, params);
    return res.rows.map((r) => this.mapRow(r));
  }

  public async countJobs(filter?: { status?: EmbeddingJobStatus; memoryId?: string }): Promise<number> {
    const clauses: string[] = [];
    const params: unknown[] = [];
    if (filter?.status) {
      params.push(filter.status);
      clauses.push(`status = $${params.length}`);
    }
    if (filter?.memoryId) {
      params.push(filter.memoryId);
      clauses.push(`memory_id = $${params.length}`);
    }
    let sql = 'SELECT COUNT(*)::bigint AS count FROM embedding_jobs';
    if (clauses.length > 0) {
      sql += ` WHERE ${clauses.join(' AND ')}`;
    }
    const res = await this.pg.query<{ count: string | number }>(sql, params);
    return Number(res.rows[0]?.count ?? 0);
  }

  public async pruneCompletedJobs(olderThanMs?: number, now = Date.now()): Promise<number> {
    let sql = "DELETE FROM embedding_jobs WHERE status = 'COMPLETED'";
    const params: unknown[] = [];
    if (olderThanMs !== undefined && olderThanMs >= 0) {
      params.push(new Date(now - olderThanMs).toISOString());
      sql += ' AND updated_at <= $1::timestamptz';
    }
    sql += ' RETURNING id';
    const res = await this.pg.query<{ id: string }>(sql, params);
    return res.rows.length;
  }

  public async pruneTerminalJobs(options?: PruneTerminalJobsOptions): Promise<PruneTerminalJobsResult> {
    const limit = options?.limit ?? 500;
    const olderThanMs = options?.olderThanMs ?? (14 * 24 * 60 * 60 * 1000);
    const now = options?.now ?? Date.now();
    this.validatePruneOptions(limit, olderThanMs, now);

    const cutoffIso = new Date(now - olderThanMs).toISOString();
    return this.pg.withTransaction(async () => {
      const candidates = await this.pg.query<{ id: string; status: string }>(
        `SELECT id, status
         FROM embedding_jobs
         WHERE status IN ('COMPLETED', 'FAILED', 'CANCELLED')
           AND updated_at <= $1::timestamptz
         ORDER BY updated_at ASC, id ASC
         LIMIT $2
         FOR UPDATE SKIP LOCKED`,
        [cutoffIso, limit]
      );
      if (candidates.rows.length === 0) {
        return { completed: 0, failed: 0, cancelled: 0, total: 0 };
      }

      const ids = candidates.rows.map((r) => r.id);
      const deleted = await this.pg.query<{ id: string; status: string }>(
        `DELETE FROM embedding_jobs WHERE id = ANY($1::text[]) RETURNING id, status`,
        [ids]
      );

      let completed = 0;
      let failed = 0;
      let cancelled = 0;
      for (const row of deleted.rows) {
        if (row.status === 'COMPLETED') completed += 1;
        else if (row.status === 'FAILED') failed += 1;
        else if (row.status === 'CANCELLED') cancelled += 1;
      }
      return {
        completed,
        failed,
        cancelled,
        total: deleted.rows.length
      };
    });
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

  private mapRow(row: PgEmbeddingJobRow): EmbeddingJob {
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
      scheduledAt: toUtcIso(row.scheduled_at),
      lastError: row.last_error,
      createdAt: toUtcIso(row.created_at),
      updatedAt: toUtcIso(row.updated_at)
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
}
