/**
 * Next-Generation Dots AI Platform - PostgreSQL Persistent Schedule Store
 * Phase 5E.4: Shared Multi-Host Scheduling & Atomic Occurrence Claiming
 */

import { randomUUID } from 'node:crypto';
import type {
  BackgroundJobKind,
  ListSchedulesFilter,
  MemoryScopeType,
  MissedRunPolicy,
  OccurrenceStatus,
  OverlapPolicy,
  Schedule,
  ScheduleOccurrence,
  ScheduleStatus,
  ScheduleType
} from '../domain/types.ts';
import {
  ScheduleConflictError,
  ScheduleNotFoundError,
  ValidationError
} from '../domain/errors.ts';
import {
  toUtcIso,
  toUtcIsoOrNull,
  validateQueryLimit,
  validateQueryOffset,
  type PostgresDatabaseManager
} from './postgres-database.ts';
import type { PostgresQueryClient } from './postgres-lease-adapter.ts';
import type { ClaimOccurrenceResult, PersistScheduleParams } from './schedule-repository.ts';

interface PgScheduleRow {
  id: string;
  name: string;
  goal: string;
  schedule_type: string;
  status: string;
  run_at: string | Date | null;
  interval_ms: number | null;
  cron_expression: string | null;
  timezone: string;
  priority: number;
  job_kind: string;
  maintenance_config_json: string | null;
  max_retries: number;
  retry_backoff_ms: number;
  execution_timeout_ms: number;
  require_approval: boolean;
  owner_principal_id: string | null;
  missed_run_policy: string;
  overlap_policy: string;
  max_consecutive_failures: number;
  consecutive_failures: number;
  scope_type: string;
  scope_id: string;
  created_by: string;
  metadata_json: string | null;
  next_run_at: string | Date | null;
  last_run_at: string | Date | null;
  last_task_id: string | null;
  paused_reason: string | null;
  created_at: string | Date;
  updated_at: string | Date;
}

interface PgOccurrenceRow {
  id: string;
  schedule_id: string;
  occurrence_key: string;
  scheduled_for: string | Date;
  status: string;
  task_id: string | null;
  claimed_at: string | Date;
  started_at: string | Date | null;
  completed_at: string | Date | null;
  error_summary: string | null;
  created_at: string | Date;
  updated_at: string | Date;
}

function mapPgScheduleRow(row: PgScheduleRow): Schedule {
  return {
    id: row.id,
    name: row.name,
    goal: row.goal,
    scheduleType: row.schedule_type as ScheduleType,
    status: row.status as ScheduleStatus,
    runAt: toUtcIsoOrNull(row.run_at),
    intervalMs: row.interval_ms,
    cronExpression: row.cron_expression,
    timezone: row.timezone ?? 'UTC',
    priority: typeof row.priority === 'number' ? row.priority : 50,
    jobKind: (row.job_kind as BackgroundJobKind) ?? 'AGENT_TASK',
    maintenanceConfigJson: row.maintenance_config_json ?? null,
    maxRetries: typeof row.max_retries === 'number' ? row.max_retries : 0,
    retryBackoffMs: typeof row.retry_backoff_ms === 'number' ? row.retry_backoff_ms : 5000,
    executionTimeoutMs: typeof row.execution_timeout_ms === 'number' ? row.execution_timeout_ms : 300_000,
    requireApproval: Boolean(row.require_approval),
    ownerPrincipalId: row.owner_principal_id ?? null,
    missedRunPolicy: row.missed_run_policy as MissedRunPolicy,
    overlapPolicy: row.overlap_policy as OverlapPolicy,
    maxConsecutiveFailures: row.max_consecutive_failures,
    consecutiveFailures: row.consecutive_failures,
    scopeType: row.scope_type as MemoryScopeType,
    scopeId: row.scope_id,
    createdBy: row.created_by,
    metadataJson: row.metadata_json,
    nextRunAt: toUtcIsoOrNull(row.next_run_at),
    lastRunAt: toUtcIsoOrNull(row.last_run_at),
    lastTaskId: row.last_task_id,
    pausedReason: row.paused_reason,
    createdAt: toUtcIso(row.created_at),
    updatedAt: toUtcIso(row.updated_at)
  };
}

function mapPgOccurrenceRow(row: PgOccurrenceRow): ScheduleOccurrence {
  return {
    id: row.id,
    scheduleId: row.schedule_id,
    occurrenceKey: row.occurrence_key,
    scheduledFor: toUtcIso(row.scheduled_for),
    status: row.status as OccurrenceStatus,
    taskId: row.task_id,
    claimedAt: toUtcIso(row.claimed_at),
    startedAt: toUtcIsoOrNull(row.started_at),
    completedAt: toUtcIsoOrNull(row.completed_at),
    errorSummary: row.error_summary,
    createdAt: toUtcIso(row.created_at),
    updatedAt: toUtcIso(row.updated_at)
  };
}

export class PostgresScheduleStore {
  private readonly pg: PostgresDatabaseManager;

  constructor(pg: PostgresDatabaseManager) {
    this.pg = pg;
  }

  public async transaction<T>(callback: () => Promise<T>): Promise<T> {
    return this.pg.withTransaction(() => callback());
  }

  public async createSchedule(params: PersistScheduleParams): Promise<Schedule> {
    const id = params.id ?? randomUUID();
    const now = params.createdAt ?? new Date().toISOString();

    const res = await this.pg.query<PgScheduleRow>(
      `INSERT INTO schedules (
        id, name, goal, schedule_type, status, run_at, interval_ms,
        cron_expression, timezone, priority, job_kind, maintenance_config_json,
        max_retries, retry_backoff_ms, execution_timeout_ms, require_approval, owner_principal_id,
        missed_run_policy, overlap_policy, max_consecutive_failures, consecutive_failures,
        scope_type, scope_id, created_by, metadata_json, next_run_at,
        last_run_at, last_task_id, paused_reason, created_at, updated_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6::timestamptz, $7,
        $8, $9, $10, $11, $12,
        $13, $14, $15, $16, $17,
        $18, $19, $20, 0,
        $21, $22, $23, $24, $25::timestamptz,
        NULL, NULL, $26, $27::timestamptz, $28::timestamptz
      )
      RETURNING *`,
      [
        id,
        params.name,
        params.goal,
        params.scheduleType,
        params.status,
        params.runAt,
        params.intervalMs,
        params.cronExpression ?? null,
        params.timezone ?? 'UTC',
        params.priority ?? 50,
        params.jobKind ?? 'AGENT_TASK',
        params.maintenanceConfigJson ?? null,
        params.maxRetries ?? 0,
        params.retryBackoffMs ?? 5000,
        params.executionTimeoutMs ?? 300_000,
        Boolean(params.requireApproval),
        params.ownerPrincipalId ?? null,
        params.missedRunPolicy,
        params.overlapPolicy,
        params.maxConsecutiveFailures,
        params.scopeType,
        params.scopeId,
        params.createdBy,
        params.metadataJson,
        params.nextRunAt,
        params.pausedReason ?? null,
        now,
        now
      ]
    );
    return mapPgScheduleRow(res.rows[0]!);
  }

  public async getScheduleById(id: string, client: PostgresQueryClient = this.pg): Promise<Schedule | null> {
    const res = await client.query<PgScheduleRow>('SELECT * FROM schedules WHERE id = $1', [id]);
    return res.rows[0] ? mapPgScheduleRow(res.rows[0]) : null;
  }

  public async listSchedules(filter: ListSchedulesFilter = {}): Promise<Schedule[]> {
    const limit = validateQueryLimit(filter.limit, 50, 500);
    const offset = validateQueryOffset(filter.offset ?? 0);
    const clauses: string[] = [];
    const args: unknown[] = [];

    if (filter.scopeType) {
      args.push(filter.scopeType);
      clauses.push(`scope_type = $${args.length}`);
    }
    if (filter.scopeId) {
      args.push(filter.scopeId);
      clauses.push(`scope_id = $${args.length}`);
    }
    if (filter.status) {
      args.push(filter.status);
      clauses.push(`status = $${args.length}`);
    }
    if (filter.jobKind) {
      args.push(filter.jobKind);
      clauses.push(`job_kind = $${args.length}`);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await this.pg.query<PgScheduleRow>(
      `SELECT * FROM schedules ${where}
       ORDER BY priority DESC, created_at DESC, id ASC
       LIMIT $${args.length + 1} OFFSET $${args.length + 2}`,
      [...args, limit, offset]
    );
    return res.rows.map(mapPgScheduleRow);
  }

  public async listDueSchedules(nowIso: string, limit: number = 20): Promise<Schedule[]> {
    const safeLimit = validateQueryLimit(limit, 20, 500);
    const res = await this.pg.query<PgScheduleRow>(
      `SELECT * FROM schedules
       WHERE status = 'ACTIVE'
         AND next_run_at IS NOT NULL
         AND next_run_at <= $1::timestamptz
       ORDER BY priority DESC, next_run_at ASC, id ASC
       LIMIT $2`,
      [nowIso, safeLimit]
    );
    return res.rows.map(mapPgScheduleRow);
  }

  public async updateScheduleStatus(
    id: string,
    expectedStatus: ScheduleStatus | readonly ScheduleStatus[],
    newStatus: ScheduleStatus,
    updates: {
      nextRunAt?: string | null;
      pausedReason?: string | null;
      resetFailures?: boolean;
      updatedAt?: string;
    } = {}
  ): Promise<Schedule> {
    const allowed = Array.isArray(expectedStatus) ? [...expectedStatus] : [expectedStatus];
    const now = updates.updatedAt ?? new Date().toISOString();

    return this.pg.withTransaction(async (tx) => {
      const setClauses = ['status = $1', 'updated_at = $2::timestamptz'];
      const params: unknown[] = [newStatus, now];

      if ('nextRunAt' in updates) {
        params.push(updates.nextRunAt ?? null);
        setClauses.push(`next_run_at = $${params.length}::timestamptz`);
      }
      if ('pausedReason' in updates) {
        params.push(updates.pausedReason ?? null);
        setClauses.push(`paused_reason = $${params.length}`);
      }
      if (updates.resetFailures) {
        setClauses.push('consecutive_failures = 0');
      }

      params.push(id, allowed);
      const idIdx = params.length - 1;
      const allowedIdx = params.length;

      const res = await tx.query<PgScheduleRow>(
        `UPDATE schedules
         SET ${setClauses.join(', ')}
         WHERE id = $${idIdx} AND status = ANY($${allowedIdx}::text[])
         RETURNING *`,
        params
      );

      if (!res.rows[0]) {
        const existing = await this.getScheduleById(id, tx);
        if (!existing) {
          throw new ScheduleNotFoundError(id);
        }
        throw new ScheduleConflictError(
          `Cannot transition schedule '${id}' from '${existing.status}' to '${newStatus}'.`,
          id,
          { currentStatus: existing.status, targetStatus: newStatus }
        );
      }

      return mapPgScheduleRow(res.rows[0]);
    });
  }

  public async updateScheduleConfig(
    id: string,
    updates: {
      readonly name?: string;
      readonly goal?: string;
      readonly scheduleType?: ScheduleType;
      readonly runAt?: string | null;
      readonly intervalMs?: number | null;
      readonly cronExpression?: string | null;
      readonly timezone?: string;
      readonly priority?: number;
      readonly maintenanceConfigJson?: string | null;
      readonly maxRetries?: number;
      readonly retryBackoffMs?: number;
      readonly executionTimeoutMs?: number;
      readonly missedRunPolicy?: MissedRunPolicy;
      readonly maxConsecutiveFailures?: number;
      readonly metadataJson?: string | null;
      readonly nextRunAt?: string | null;
      readonly updatedAt?: string;
    }
  ): Promise<Schedule> {
    const now = updates.updatedAt ?? new Date().toISOString();

    return this.pg.withTransaction(async (tx) => {
      const setClauses: string[] = ['updated_at = $1::timestamptz'];
      const params: unknown[] = [now];

      const addCol = (col: string, val: unknown, cast = ''): void => {
        params.push(val);
        setClauses.push(`${col} = $${params.length}${cast}`);
      };

      if (updates.name !== undefined) addCol('name', updates.name);
      if (updates.goal !== undefined) addCol('goal', updates.goal);
      if (updates.scheduleType !== undefined) addCol('schedule_type', updates.scheduleType);
      if ('runAt' in updates) addCol('run_at', updates.runAt ?? null, '::timestamptz');
      if ('intervalMs' in updates) addCol('interval_ms', updates.intervalMs ?? null);
      if ('cronExpression' in updates) addCol('cron_expression', updates.cronExpression ?? null);
      if (updates.timezone !== undefined) addCol('timezone', updates.timezone);
      if (updates.priority !== undefined) addCol('priority', updates.priority);
      if ('maintenanceConfigJson' in updates) addCol('maintenance_config_json', updates.maintenanceConfigJson ?? null);
      if (updates.maxRetries !== undefined) addCol('max_retries', updates.maxRetries);
      if (updates.retryBackoffMs !== undefined) addCol('retry_backoff_ms', updates.retryBackoffMs);
      if (updates.executionTimeoutMs !== undefined) addCol('execution_timeout_ms', updates.executionTimeoutMs);
      if (updates.missedRunPolicy !== undefined) addCol('missed_run_policy', updates.missedRunPolicy);
      if (updates.maxConsecutiveFailures !== undefined) addCol('max_consecutive_failures', updates.maxConsecutiveFailures);
      if ('metadataJson' in updates) addCol('metadata_json', updates.metadataJson ?? null);
      if ('nextRunAt' in updates) addCol('next_run_at', updates.nextRunAt ?? null, '::timestamptz');

      params.push(id);
      const res = await tx.query<PgScheduleRow>(
        `UPDATE schedules
         SET ${setClauses.join(', ')}
         WHERE id = $${params.length} AND status IN ('ACTIVE', 'PAUSED')
         RETURNING *`,
        params
      );

      if (!res.rows[0]) {
        const existing = await this.getScheduleById(id, tx);
        if (!existing) {
          throw new ScheduleNotFoundError(id);
        }
        throw new ScheduleConflictError(
          `Cannot update schedule '${id}' in terminal status '${existing.status}'.`,
          id,
          { currentStatus: existing.status }
        );
      }

      return mapPgScheduleRow(res.rows[0]);
    });
  }

  public async advanceNextRunAt(id: string, nextRunAt: string | null, updatedAt?: string): Promise<Schedule> {
    const now = updatedAt ?? new Date().toISOString();
    const res = await this.pg.query<PgScheduleRow>(
      `UPDATE schedules
       SET next_run_at = $1::timestamptz, updated_at = $2::timestamptz
       WHERE id = $3
       RETURNING *`,
      [nextRunAt, now, id]
    );
    if (!res.rows[0]) {
      throw new ScheduleNotFoundError(id);
    }
    return mapPgScheduleRow(res.rows[0]);
  }

  public async recordOccurrenceOutcomeOnSchedule(params: {
    scheduleId: string;
    taskId: string | null;
    succeeded: boolean;
    cancelled?: boolean;
    ranAt: string;
    nextRunAt?: string | null;
    markCompleted?: boolean;
    errorSummary?: string | null;
  }): Promise<Schedule> {
    return this.pg.withTransaction(async (tx) => {
      const lockRes = await tx.query<PgScheduleRow>(
        'SELECT * FROM schedules WHERE id = $1 FOR UPDATE',
        [params.scheduleId]
      );
      if (!lockRes.rows[0]) {
        throw new ScheduleNotFoundError(params.scheduleId);
      }
      const existing = mapPgScheduleRow(lockRes.rows[0]);

      const now = params.ranAt;
      let nextFailures = existing.consecutiveFailures;
      let nextStatus: ScheduleStatus = existing.status;
      let pausedReason: string | null = existing.pausedReason;
      let nextRunAt = params.nextRunAt !== undefined ? params.nextRunAt : existing.nextRunAt;

      if (params.cancelled) {
        if (params.markCompleted && existing.status === 'ACTIVE') {
          nextStatus = 'COMPLETED';
          nextRunAt = null;
        }
      } else if (params.succeeded) {
        nextFailures = 0;
        pausedReason = null;
        if (params.markCompleted && existing.status === 'ACTIVE') {
          nextStatus = 'COMPLETED';
          nextRunAt = null;
        }
      } else {
        nextFailures = existing.consecutiveFailures + 1;
        if (params.markCompleted && existing.status === 'ACTIVE') {
          nextStatus = 'COMPLETED';
          nextRunAt = null;
        } else if (existing.status === 'ACTIVE' && nextFailures >= existing.maxConsecutiveFailures) {
          nextStatus = 'PAUSED';
          pausedReason = `Automatically paused after ${nextFailures} consecutive failures${params.errorSummary ? `: ${params.errorSummary}` : '.'}`;
        }
      }

      const updRes = await tx.query<PgScheduleRow>(
        `UPDATE schedules
         SET status = $1,
             consecutive_failures = $2,
             paused_reason = $3,
             last_run_at = $4::timestamptz,
             last_task_id = COALESCE($5, last_task_id),
             next_run_at = $6::timestamptz,
             updated_at = $7::timestamptz
         WHERE id = $8
         RETURNING *`,
        [nextStatus, nextFailures, pausedReason, now, params.taskId, nextRunAt, now, params.scheduleId]
      );
      return mapPgScheduleRow(updRes.rows[0]!);
    });
  }

  public async tryClaimOccurrence(input: {
    id?: string;
    scheduleId: string;
    occurrenceKey: string;
    scheduledFor: string;
    claimedAt?: string;
  }): Promise<ClaimOccurrenceResult> {
    const id = input.id ?? randomUUID();
    const now = input.claimedAt ?? new Date().toISOString();

    return this.pg.withTransaction(async () => {
      try {
        const occ = await this.pg.withTransaction(async (sp) => {
          const res = await sp.query<PgOccurrenceRow>(
            `INSERT INTO schedule_occurrences (
              id, schedule_id, occurrence_key, scheduled_for, status, task_id,
              claimed_at, started_at, completed_at, error_summary, created_at, updated_at
            ) VALUES (
              $1, $2, $3, $4::timestamptz, 'CLAIMED', NULL,
              $5::timestamptz, NULL, NULL, NULL, $6::timestamptz, $7::timestamptz
            )
            RETURNING *`,
            [id, input.scheduleId, input.occurrenceKey, input.scheduledFor, now, now, now]
          );
          return mapPgOccurrenceRow(res.rows[0]!);
        });
        return { claimed: true, occurrence: occ };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/duplicate key|unique constraint|23505/i.test(msg)) {
          const existingByKey = await this.getOccurrenceByScheduleAndKey(input.scheduleId, input.occurrenceKey);
          if (existingByKey) {
            return { claimed: false, reason: 'DUPLICATE_KEY' };
          }
          return { claimed: false, reason: 'ACTIVE_OVERLAP' };
        }
        throw err;
      }
    });
  }

  public async recordSkippedOccurrence(input: {
    id?: string;
    scheduleId: string;
    occurrenceKey: string;
    scheduledFor: string;
    status: 'SKIPPED_OVERLAP' | 'SKIPPED_MISSED';
    reason: string;
    nowIso?: string;
  }): Promise<ScheduleOccurrence | null> {
    const id = input.id ?? randomUUID();
    const now = input.nowIso ?? new Date().toISOString();

    const res = await this.pg.query<PgOccurrenceRow>(
      `INSERT INTO schedule_occurrences (
        id, schedule_id, occurrence_key, scheduled_for, status, task_id,
        claimed_at, started_at, completed_at, error_summary, created_at, updated_at
      ) VALUES (
        $1, $2, $3, $4::timestamptz, $5, NULL,
        $6::timestamptz, NULL, $7::timestamptz, $8, $9::timestamptz, $10::timestamptz
      )
      ON CONFLICT (schedule_id, occurrence_key) DO NOTHING
      RETURNING *`,
      [id, input.scheduleId, input.occurrenceKey, input.scheduledFor, input.status, now, now, input.reason, now, now]
    );
    if (res.rows[0]) {
      return mapPgOccurrenceRow(res.rows[0]);
    }
    return this.getOccurrenceByScheduleAndKey(input.scheduleId, input.occurrenceKey);
  }

  public async linkTaskToOccurrence(
    occurrenceId: string,
    taskId: string,
    status: OccurrenceStatus = 'TASK_CREATED',
    nowIso?: string
  ): Promise<ScheduleOccurrence> {
    const now = nowIso ?? new Date().toISOString();
    const startedAt = status === 'RUNNING' || status === 'AWAITING_APPROVAL' ? now : null;

    const res = await this.pg.query<PgOccurrenceRow>(
      `UPDATE schedule_occurrences
       SET task_id = $1,
           status = $2,
           started_at = COALESCE($3::timestamptz, started_at),
           updated_at = $4::timestamptz
       WHERE id = $5
       RETURNING *`,
      [taskId, status, startedAt, now, occurrenceId]
    );
    if (!res.rows[0]) {
      throw new ValidationError(`Schedule occurrence '${occurrenceId}' not found.`);
    }
    return mapPgOccurrenceRow(res.rows[0]);
  }

  public async updateOccurrenceStatus(
    occurrenceId: string,
    status: OccurrenceStatus,
    updates: {
      startedAt?: string | null;
      completedAt?: string | null;
      errorSummary?: string | null;
      updatedAt?: string;
    } = {}
  ): Promise<ScheduleOccurrence> {
    const now = updates.updatedAt ?? new Date().toISOString();
    const isTerminal =
      status === 'SUCCEEDED' ||
      status === 'FAILED' ||
      status === 'CANCELLED' ||
      status === 'SKIPPED_OVERLAP' ||
      status === 'SKIPPED_MISSED';

    const startedAt = updates.startedAt !== undefined
      ? updates.startedAt
      : (status === 'RUNNING' ? now : null);
    const completedAt = updates.completedAt !== undefined
      ? updates.completedAt
      : (isTerminal ? now : null);

    const res = await this.pg.query<PgOccurrenceRow>(
      `UPDATE schedule_occurrences
       SET status = $1,
           started_at = COALESCE($2::timestamptz, started_at),
           completed_at = COALESCE($3::timestamptz, completed_at),
           error_summary = COALESCE($4, error_summary),
           updated_at = $5::timestamptz
       WHERE id = $6
       RETURNING *`,
      [status, startedAt, completedAt, updates.errorSummary ?? null, now, occurrenceId]
    );
    if (!res.rows[0]) {
      throw new ValidationError(`Schedule occurrence '${occurrenceId}' not found.`);
    }
    return mapPgOccurrenceRow(res.rows[0]);
  }

  public async getOccurrenceById(id: string): Promise<ScheduleOccurrence | null> {
    const res = await this.pg.query<PgOccurrenceRow>(
      'SELECT * FROM schedule_occurrences WHERE id = $1',
      [id]
    );
    return res.rows[0] ? mapPgOccurrenceRow(res.rows[0]) : null;
  }

  public async getOccurrenceByTaskId(taskId: string): Promise<ScheduleOccurrence | null> {
    const res = await this.pg.query<PgOccurrenceRow>(
      'SELECT * FROM schedule_occurrences WHERE task_id = $1',
      [taskId]
    );
    return res.rows[0] ? mapPgOccurrenceRow(res.rows[0]) : null;
  }

  public async getOccurrenceByScheduleAndKey(
    scheduleId: string,
    occurrenceKey: string
  ): Promise<ScheduleOccurrence | null> {
    const res = await this.pg.query<PgOccurrenceRow>(
      'SELECT * FROM schedule_occurrences WHERE schedule_id = $1 AND occurrence_key = $2',
      [scheduleId, occurrenceKey]
    );
    return res.rows[0] ? mapPgOccurrenceRow(res.rows[0]) : null;
  }

  public async listOccurrencesByScheduleId(
    scheduleId: string,
    limit: number = 50,
    offset: number = 0
  ): Promise<ScheduleOccurrence[]> {
    const safeLimit = validateQueryLimit(limit, 50, 500);
    const safeOffset = validateQueryOffset(offset);
    const res = await this.pg.query<PgOccurrenceRow>(
      `SELECT * FROM schedule_occurrences
       WHERE schedule_id = $1
       ORDER BY scheduled_for DESC, created_at DESC, id ASC
       LIMIT $2 OFFSET $3`,
      [scheduleId, safeLimit, safeOffset]
    );
    return res.rows.map(mapPgOccurrenceRow);
  }

  public async listIncompleteOccurrences(): Promise<ScheduleOccurrence[]> {
    const res = await this.pg.query<PgOccurrenceRow>(
      `SELECT * FROM schedule_occurrences
       WHERE status IN ('CLAIMED', 'TASK_CREATED', 'RUNNING', 'AWAITING_APPROVAL')
       ORDER BY claimed_at ASC, created_at ASC, id ASC`
    );
    return res.rows.map(mapPgOccurrenceRow);
  }

  public async getActiveOccurrenceForSchedule(scheduleId: string): Promise<ScheduleOccurrence | null> {
    const res = await this.pg.query<PgOccurrenceRow>(
      `SELECT * FROM schedule_occurrences
       WHERE schedule_id = $1
         AND status IN ('CLAIMED', 'TASK_CREATED', 'RUNNING', 'AWAITING_APPROVAL')
       LIMIT 1`,
      [scheduleId]
    );
    return res.rows[0] ? mapPgOccurrenceRow(res.rows[0]) : null;
  }
}
