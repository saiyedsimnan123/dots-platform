/**
 * Next-Generation Dots AI Platform - Persistent Schedule Repository
 *
 * Architectural Mandate:
 * Implements ACID-compliant persistence for schedules and durable occurrences across SQLite and PostgreSQL.
 * Enforces database-level uniqueness for occurrence keys, 1-to-1 task mapping,
 * and single active occurrence per schedule (overlap prevention).
 */

import { randomUUID } from 'node:crypto';
import type { DatabaseManager } from './db.ts';
import type { PostgresDatabaseManager, StorageBackendMode } from './postgres-database.ts';
import { PostgresScheduleStore } from './postgres-schedule-store.ts';
import type {
  Schedule,
  ScheduleOccurrence,
  ScheduleType,
  ScheduleStatus,
  MissedRunPolicy,
  OverlapPolicy,
  OccurrenceStatus,
  MemoryScopeType,
  ListSchedulesFilter,
  BackgroundJobKind
} from '../domain/types.ts';
import {
  ScheduleNotFoundError,
  ScheduleConflictError,
  ValidationError
} from '../domain/errors.ts';

interface ScheduleDbRow {
  id: string;
  name: string;
  goal: string;
  schedule_type: string;
  status: string;
  run_at: string | null;
  interval_ms: number | null;
  cron_expression: string | null;
  timezone: string;
  priority: number;
  job_kind: string;
  maintenance_config_json: string | null;
  max_retries: number;
  retry_backoff_ms: number;
  execution_timeout_ms: number;
  require_approval: number;
  owner_principal_id: string | null;
  missed_run_policy: string;
  overlap_policy: string;
  max_consecutive_failures: number;
  consecutive_failures: number;
  scope_type: string;
  scope_id: string;
  created_by: string;
  metadata_json: string | null;
  next_run_at: string | null;
  last_run_at: string | null;
  last_task_id: string | null;
  paused_reason: string | null;
  created_at: string;
  updated_at: string;
}

interface OccurrenceDbRow {
  id: string;
  schedule_id: string;
  occurrence_key: string;
  scheduled_for: string;
  status: string;
  task_id: string | null;
  claimed_at: string;
  started_at: string | null;
  completed_at: string | null;
  error_summary: string | null;
  created_at: string;
  updated_at: string;
}

export interface PersistScheduleParams {
  readonly id?: string;
  readonly name: string;
  readonly goal: string;
  readonly scheduleType: ScheduleType;
  readonly status: ScheduleStatus;
  readonly runAt: string | null;
  readonly intervalMs: number | null;
  readonly cronExpression?: string | null;
  readonly timezone?: string;
  readonly priority?: number;
  readonly jobKind?: BackgroundJobKind;
  readonly maintenanceConfigJson?: string | null;
  readonly maxRetries?: number;
  readonly retryBackoffMs?: number;
  readonly executionTimeoutMs?: number;
  readonly requireApproval?: boolean;
  readonly ownerPrincipalId?: string | null;
  readonly missedRunPolicy: MissedRunPolicy;
  readonly overlapPolicy: OverlapPolicy;
  readonly maxConsecutiveFailures: number;
  readonly scopeType: MemoryScopeType;
  readonly scopeId: string;
  readonly createdBy: string;
  readonly metadataJson: string | null;
  readonly nextRunAt: string | null;
  readonly pausedReason?: string | null;
  readonly createdAt?: string;
}

export type ClaimOccurrenceResult =
  | { readonly claimed: true; readonly occurrence: ScheduleOccurrence }
  | { readonly claimed: false; readonly reason: 'DUPLICATE_KEY' | 'ACTIVE_OVERLAP' };

export class ScheduleRepository {
  public readonly backend: StorageBackendMode;
  public readonly isPostgres: boolean;
  public readonly pgDb: PostgresDatabaseManager | null;
  private readonly sqliteDb: DatabaseManager | null;
  private readonly pgStore: PostgresScheduleStore | null;

  constructor(db: DatabaseManager | null, postgresDb?: PostgresDatabaseManager) {
    if (postgresDb && db) {
      throw new ValidationError(
        'ScheduleRepository must be initialized with either SQLite DatabaseManager OR PostgresDatabaseManager, not both.'
      );
    }
    if (!postgresDb && !db) {
      throw new ValidationError('ScheduleRepository requires either SQLite DatabaseManager or PostgresDatabaseManager.');
    }

    if (postgresDb) {
      this.backend = 'postgres';
      this.isPostgres = true;
      this.pgDb = postgresDb;
      this.sqliteDb = null;
      this.pgStore = new PostgresScheduleStore(postgresDb);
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
      throw new ValidationError("ScheduleRepository.db is unavailable when backend='postgres'.");
    }
    return this.sqliteDb;
  }

  private requireSqlite(methodName: string): DatabaseManager {
    if (!this.sqliteDb) {
      throw new ValidationError(
        `Synchronous ScheduleRepository.${methodName}() is unavailable when backend='postgres'; use ${methodName}Async().`
      );
    }
    return this.sqliteDb;
  }

  public transaction<T>(callback: () => T): T {
    return this.requireSqlite('transaction').transaction(callback);
  }

  public async transactionAsync<T>(callback: () => Promise<T>): Promise<T> {
    if (this.pgStore) {
      return this.pgStore.transaction(callback);
    }
    return this.requireSqlite('transactionAsync').transactionAsync(callback);
  }

  public createSchedule(params: PersistScheduleParams): Schedule {
    const db = this.requireSqlite('createSchedule');
    const id = params.id ?? randomUUID();
    const now = params.createdAt ?? new Date().toISOString();

    const stmt = db.prepare(`
      INSERT INTO schedules (
        id, name, goal, schedule_type, status, run_at, interval_ms,
        cron_expression, timezone, priority, job_kind, maintenance_config_json,
        max_retries, retry_backoff_ms, execution_timeout_ms, require_approval, owner_principal_id,
        missed_run_policy, overlap_policy, max_consecutive_failures, consecutive_failures,
        scope_type, scope_id, created_by, metadata_json, next_run_at,
        last_run_at, last_task_id, paused_reason, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)
    `);

    stmt.run(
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
      params.requireApproval ? 1 : 0,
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
    );

    return this.getScheduleById(id)!;
  }

  public async createScheduleAsync(params: PersistScheduleParams): Promise<Schedule> {
    if (this.pgStore) {
      return this.pgStore.createSchedule(params);
    }
    return this.createSchedule(params);
  }

  public getScheduleById(id: string): Schedule | null {
    const db = this.requireSqlite('getScheduleById');
    const stmt = db.prepare('SELECT * FROM schedules WHERE id = ?');
    const row = stmt.get(id) as unknown as ScheduleDbRow | undefined;
    return row ? this.mapScheduleRow(row) : null;
  }

  public async getScheduleByIdAsync(id: string): Promise<Schedule | null> {
    if (this.pgStore) {
      return this.pgStore.getScheduleById(id);
    }
    return this.getScheduleById(id);
  }

  public listSchedules(filter: ListSchedulesFilter = {}): Schedule[] {
    const db = this.requireSqlite('listSchedules');
    const limit = filter.limit ?? 50;
    const offset = filter.offset ?? 0;
    const clauses: string[] = [];
    const args: Array<string | number> = [];

    if (filter.scopeType) {
      clauses.push('scope_type = ?');
      args.push(filter.scopeType);
    }
    if (filter.scopeId) {
      clauses.push('scope_id = ?');
      args.push(filter.scopeId);
    }
    if (filter.status) {
      clauses.push('status = ?');
      args.push(filter.status);
    }
    if (filter.jobKind) {
      clauses.push('job_kind = ?');
      args.push(filter.jobKind);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const sql = `SELECT * FROM schedules ${where} ORDER BY priority DESC, created_at DESC LIMIT ? OFFSET ?`;
    args.push(limit, offset);

    const rows = db.prepare(sql).all(...args) as unknown as ScheduleDbRow[];
    return rows.map((r) => this.mapScheduleRow(r));
  }

  public async listSchedulesAsync(filter: ListSchedulesFilter = {}): Promise<Schedule[]> {
    if (this.pgStore) {
      return this.pgStore.listSchedules(filter);
    }
    return this.listSchedules(filter);
  }

  public listDueSchedules(nowIso: string, limit: number = 20): Schedule[] {
    const db = this.requireSqlite('listDueSchedules');
    const stmt = db.prepare(`
      SELECT * FROM schedules
      WHERE status = 'ACTIVE'
        AND next_run_at IS NOT NULL
        AND next_run_at <= ?
      ORDER BY priority DESC, next_run_at ASC, id ASC
      LIMIT ?
    `);
    const rows = stmt.all(nowIso, limit) as unknown as ScheduleDbRow[];
    return rows.map((r) => this.mapScheduleRow(r));
  }

  public async listDueSchedulesAsync(nowIso: string, limit: number = 20): Promise<Schedule[]> {
    if (this.pgStore) {
      return this.pgStore.listDueSchedules(nowIso, limit);
    }
    return this.listDueSchedules(nowIso, limit);
  }

  public updateScheduleStatus(
    id: string,
    expectedStatus: ScheduleStatus | readonly ScheduleStatus[],
    newStatus: ScheduleStatus,
    updates: {
      nextRunAt?: string | null;
      pausedReason?: string | null;
      resetFailures?: boolean;
      updatedAt?: string;
    } = {}
  ): Schedule {
    const db = this.requireSqlite('updateScheduleStatus');
    const allowed = Array.isArray(expectedStatus) ? expectedStatus : [expectedStatus];
    const placeholders = allowed.map(() => '?').join(', ');
    const now = updates.updatedAt ?? new Date().toISOString();

    const setClauses = ['status = ?', 'updated_at = ?'];
    const params: Array<string | number | null> = [newStatus, now];

    if ('nextRunAt' in updates) {
      setClauses.push('next_run_at = ?');
      params.push(updates.nextRunAt ?? null);
    }
    if ('pausedReason' in updates) {
      setClauses.push('paused_reason = ?');
      params.push(updates.pausedReason ?? null);
    }
    if (updates.resetFailures) {
      setClauses.push('consecutive_failures = 0');
    }

    const sql = `UPDATE schedules SET ${setClauses.join(', ')} WHERE id = ? AND status IN (${placeholders})`;
    const result = db.prepare(sql).run(...params, id, ...allowed);

    if (result.changes === 0) {
      const existing = this.getScheduleById(id);
      if (!existing) {
        throw new ScheduleNotFoundError(id);
      }
      throw new ScheduleConflictError(
        `Cannot transition schedule '${id}' from '${existing.status}' to '${newStatus}'.`,
        id,
        { currentStatus: existing.status, targetStatus: newStatus }
      );
    }

    return this.getScheduleById(id)!;
  }

  public async updateScheduleStatusAsync(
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
    if (this.pgStore) {
      return this.pgStore.updateScheduleStatus(id, expectedStatus, newStatus, updates);
    }
    return this.updateScheduleStatus(id, expectedStatus, newStatus, updates);
  }

  public updateScheduleConfig(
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
  ): Schedule {
    const db = this.requireSqlite('updateScheduleConfig');
    const now = updates.updatedAt ?? new Date().toISOString();
    const setClauses: string[] = ['updated_at = ?'];
    const params: Array<string | number | null> = [now];

    if (updates.name !== undefined) {
      setClauses.push('name = ?');
      params.push(updates.name);
    }
    if (updates.goal !== undefined) {
      setClauses.push('goal = ?');
      params.push(updates.goal);
    }
    if (updates.scheduleType !== undefined) {
      setClauses.push('schedule_type = ?');
      params.push(updates.scheduleType);
    }
    if ('runAt' in updates) {
      setClauses.push('run_at = ?');
      params.push(updates.runAt ?? null);
    }
    if ('intervalMs' in updates) {
      setClauses.push('interval_ms = ?');
      params.push(updates.intervalMs ?? null);
    }
    if ('cronExpression' in updates) {
      setClauses.push('cron_expression = ?');
      params.push(updates.cronExpression ?? null);
    }
    if (updates.timezone !== undefined) {
      setClauses.push('timezone = ?');
      params.push(updates.timezone);
    }
    if (updates.priority !== undefined) {
      setClauses.push('priority = ?');
      params.push(updates.priority);
    }
    if ('maintenanceConfigJson' in updates) {
      setClauses.push('maintenance_config_json = ?');
      params.push(updates.maintenanceConfigJson ?? null);
    }
    if (updates.maxRetries !== undefined) {
      setClauses.push('max_retries = ?');
      params.push(updates.maxRetries);
    }
    if (updates.retryBackoffMs !== undefined) {
      setClauses.push('retry_backoff_ms = ?');
      params.push(updates.retryBackoffMs);
    }
    if (updates.executionTimeoutMs !== undefined) {
      setClauses.push('execution_timeout_ms = ?');
      params.push(updates.executionTimeoutMs);
    }
    if (updates.missedRunPolicy !== undefined) {
      setClauses.push('missed_run_policy = ?');
      params.push(updates.missedRunPolicy);
    }
    if (updates.maxConsecutiveFailures !== undefined) {
      setClauses.push('max_consecutive_failures = ?');
      params.push(updates.maxConsecutiveFailures);
    }
    if ('metadataJson' in updates) {
      setClauses.push('metadata_json = ?');
      params.push(updates.metadataJson ?? null);
    }
    if ('nextRunAt' in updates) {
      setClauses.push('next_run_at = ?');
      params.push(updates.nextRunAt ?? null);
    }

    const res = db.prepare(`
      UPDATE schedules
      SET ${setClauses.join(', ')}
      WHERE id = ? AND status IN ('ACTIVE', 'PAUSED')
    `).run(...params, id);

    if (res.changes === 0) {
      const existing = this.getScheduleById(id);
      if (!existing) {
        throw new ScheduleNotFoundError(id);
      }
      throw new ScheduleConflictError(
        `Cannot update schedule '${id}' in terminal status '${existing.status}'.`,
        id,
        { currentStatus: existing.status }
      );
    }

    return this.getScheduleById(id)!;
  }

  public async updateScheduleConfigAsync(
    id: string,
    updates: Parameters<ScheduleRepository['updateScheduleConfig']>[1]
  ): Promise<Schedule> {
    if (this.pgStore) {
      return this.pgStore.updateScheduleConfig(id, updates);
    }
    return this.updateScheduleConfig(id, updates);
  }

  public advanceNextRunAt(id: string, nextRunAt: string | null, updatedAt?: string): Schedule {
    const db = this.requireSqlite('advanceNextRunAt');
    const now = updatedAt ?? new Date().toISOString();
    const result = db.prepare(`
      UPDATE schedules SET next_run_at = ?, updated_at = ? WHERE id = ?
    `).run(nextRunAt, now, id);
    if (result.changes === 0) {
      throw new ScheduleNotFoundError(id);
    }
    return this.getScheduleById(id)!;
  }

  public async advanceNextRunAtAsync(id: string, nextRunAt: string | null, updatedAt?: string): Promise<Schedule> {
    if (this.pgStore) {
      return this.pgStore.advanceNextRunAt(id, nextRunAt, updatedAt);
    }
    return this.advanceNextRunAt(id, nextRunAt, updatedAt);
  }

  public recordOccurrenceOutcomeOnSchedule(params: {
    scheduleId: string;
    taskId: string | null;
    succeeded: boolean;
    cancelled?: boolean;
    ranAt: string;
    nextRunAt?: string | null;
    markCompleted?: boolean;
    errorSummary?: string | null;
  }): Schedule {
    const db = this.requireSqlite('recordOccurrenceOutcomeOnSchedule');
    const existing = this.getScheduleById(params.scheduleId);
    if (!existing) {
      throw new ScheduleNotFoundError(params.scheduleId);
    }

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
      } else if (
        existing.status === 'ACTIVE' &&
        nextFailures >= existing.maxConsecutiveFailures
      ) {
        nextStatus = 'PAUSED';
        pausedReason = `Automatically paused after ${nextFailures} consecutive failures${params.errorSummary ? `: ${params.errorSummary}` : '.'}`;
      }
    }

    db.prepare(`
      UPDATE schedules
      SET status = ?,
          consecutive_failures = ?,
          paused_reason = ?,
          last_run_at = ?,
          last_task_id = COALESCE(?, last_task_id),
          next_run_at = ?,
          updated_at = ?
      WHERE id = ?
    `).run(
      nextStatus,
      nextFailures,
      pausedReason,
      now,
      params.taskId,
      nextRunAt,
      now,
      params.scheduleId
    );

    return this.getScheduleById(params.scheduleId)!;
  }

  public async recordOccurrenceOutcomeOnScheduleAsync(params: {
    scheduleId: string;
    taskId: string | null;
    succeeded: boolean;
    cancelled?: boolean;
    ranAt: string;
    nextRunAt?: string | null;
    markCompleted?: boolean;
    errorSummary?: string | null;
  }): Promise<Schedule> {
    if (this.pgStore) {
      return this.pgStore.recordOccurrenceOutcomeOnSchedule(params);
    }
    return this.recordOccurrenceOutcomeOnSchedule(params);
  }

  public tryClaimOccurrence(input: {
    id?: string;
    scheduleId: string;
    occurrenceKey: string;
    scheduledFor: string;
    claimedAt?: string;
  }): ClaimOccurrenceResult {
    const db = this.requireSqlite('tryClaimOccurrence');
    const id = input.id ?? randomUUID();
    const now = input.claimedAt ?? new Date().toISOString();

    try {
      db.prepare(`
        INSERT INTO schedule_occurrences (
          id, schedule_id, occurrence_key, scheduled_for, status, task_id,
          claimed_at, started_at, completed_at, error_summary, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'CLAIMED', NULL, ?, NULL, NULL, NULL, ?, ?)
      `).run(
        id,
        input.scheduleId,
        input.occurrenceKey,
        input.scheduledFor,
        now,
        now,
        now
      );

      return {
        claimed: true,
        occurrence: this.getOccurrenceById(id)!
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes('UNIQUE constraint failed')) {
        const existingByKey = this.getOccurrenceByScheduleAndKey(input.scheduleId, input.occurrenceKey);
        if (existingByKey) {
          return { claimed: false, reason: 'DUPLICATE_KEY' };
        }
        return { claimed: false, reason: 'ACTIVE_OVERLAP' };
      }
      throw err;
    }
  }

  public async tryClaimOccurrenceAsync(input: {
    id?: string;
    scheduleId: string;
    occurrenceKey: string;
    scheduledFor: string;
    claimedAt?: string;
  }): Promise<ClaimOccurrenceResult> {
    if (this.pgStore) {
      return this.pgStore.tryClaimOccurrence(input);
    }
    return this.tryClaimOccurrence(input);
  }

  public recordSkippedOccurrence(input: {
    id?: string;
    scheduleId: string;
    occurrenceKey: string;
    scheduledFor: string;
    status: 'SKIPPED_OVERLAP' | 'SKIPPED_MISSED';
    reason: string;
    nowIso?: string;
  }): ScheduleOccurrence | null {
    const db = this.requireSqlite('recordSkippedOccurrence');
    const id = input.id ?? randomUUID();
    const now = input.nowIso ?? new Date().toISOString();

    const result = db.prepare(`
      INSERT OR IGNORE INTO schedule_occurrences (
        id, schedule_id, occurrence_key, scheduled_for, status, task_id,
        claimed_at, started_at, completed_at, error_summary, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?, ?, ?)
    `).run(
      id,
      input.scheduleId,
      input.occurrenceKey,
      input.scheduledFor,
      input.status,
      now,
      now,
      input.reason,
      now,
      now
    );

    if (result.changes === 0) {
      return this.getOccurrenceByScheduleAndKey(input.scheduleId, input.occurrenceKey);
    }
    return this.getOccurrenceById(id);
  }

  public async recordSkippedOccurrenceAsync(input: {
    id?: string;
    scheduleId: string;
    occurrenceKey: string;
    scheduledFor: string;
    status: 'SKIPPED_OVERLAP' | 'SKIPPED_MISSED';
    reason: string;
    nowIso?: string;
  }): Promise<ScheduleOccurrence | null> {
    if (this.pgStore) {
      return this.pgStore.recordSkippedOccurrence(input);
    }
    return this.recordSkippedOccurrence(input);
  }

  public linkTaskToOccurrence(
    occurrenceId: string,
    taskId: string,
    status: OccurrenceStatus = 'TASK_CREATED',
    nowIso?: string
  ): ScheduleOccurrence {
    const db = this.requireSqlite('linkTaskToOccurrence');
    const now = nowIso ?? new Date().toISOString();
    const startedAt = status === 'RUNNING' || status === 'AWAITING_APPROVAL' ? now : null;

    const result = db.prepare(`
      UPDATE schedule_occurrences
      SET task_id = ?,
          status = ?,
          started_at = COALESCE(?, started_at),
          updated_at = ?
      WHERE id = ?
    `).run(taskId, status, startedAt, now, occurrenceId);

    if (result.changes === 0) {
      throw new ValidationError(`Schedule occurrence '${occurrenceId}' not found.`);
    }
    return this.getOccurrenceById(occurrenceId)!;
  }

  public async linkTaskToOccurrenceAsync(
    occurrenceId: string,
    taskId: string,
    status: OccurrenceStatus = 'TASK_CREATED',
    nowIso?: string
  ): Promise<ScheduleOccurrence> {
    if (this.pgStore) {
      return this.pgStore.linkTaskToOccurrence(occurrenceId, taskId, status, nowIso);
    }
    return this.linkTaskToOccurrence(occurrenceId, taskId, status, nowIso);
  }

  public updateOccurrenceStatus(
    occurrenceId: string,
    status: OccurrenceStatus,
    updates: {
      startedAt?: string | null;
      completedAt?: string | null;
      errorSummary?: string | null;
      updatedAt?: string;
    } = {}
  ): ScheduleOccurrence {
    const db = this.requireSqlite('updateOccurrenceStatus');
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

    const result = db.prepare(`
      UPDATE schedule_occurrences
      SET status = ?,
          started_at = COALESCE(?, started_at),
          completed_at = COALESCE(?, completed_at),
          error_summary = COALESCE(?, error_summary),
          updated_at = ?
      WHERE id = ?
    `).run(
      status,
      startedAt,
      completedAt,
      updates.errorSummary ?? null,
      now,
      occurrenceId
    );

    if (result.changes === 0) {
      throw new ValidationError(`Schedule occurrence '${occurrenceId}' not found.`);
    }
    return this.getOccurrenceById(occurrenceId)!;
  }

  public async updateOccurrenceStatusAsync(
    occurrenceId: string,
    status: OccurrenceStatus,
    updates: {
      startedAt?: string | null;
      completedAt?: string | null;
      errorSummary?: string | null;
      updatedAt?: string;
    } = {}
  ): Promise<ScheduleOccurrence> {
    if (this.pgStore) {
      return this.pgStore.updateOccurrenceStatus(occurrenceId, status, updates);
    }
    return this.updateOccurrenceStatus(occurrenceId, status, updates);
  }

  public getOccurrenceById(id: string): ScheduleOccurrence | null {
    const db = this.requireSqlite('getOccurrenceById');
    const row = db.prepare('SELECT * FROM schedule_occurrences WHERE id = ?')
      .get(id) as unknown as OccurrenceDbRow | undefined;
    return row ? this.mapOccurrenceRow(row) : null;
  }

  public async getOccurrenceByIdAsync(id: string): Promise<ScheduleOccurrence | null> {
    if (this.pgStore) {
      return this.pgStore.getOccurrenceById(id);
    }
    return this.getOccurrenceById(id);
  }

  public getOccurrenceByTaskId(taskId: string): ScheduleOccurrence | null {
    const db = this.requireSqlite('getOccurrenceByTaskId');
    const row = db.prepare('SELECT * FROM schedule_occurrences WHERE task_id = ?')
      .get(taskId) as unknown as OccurrenceDbRow | undefined;
    return row ? this.mapOccurrenceRow(row) : null;
  }

  public async getOccurrenceByTaskIdAsync(taskId: string): Promise<ScheduleOccurrence | null> {
    if (this.pgStore) {
      return this.pgStore.getOccurrenceByTaskId(taskId);
    }
    return this.getOccurrenceByTaskId(taskId);
  }

  public getOccurrenceByScheduleAndKey(scheduleId: string, occurrenceKey: string): ScheduleOccurrence | null {
    const db = this.requireSqlite('getOccurrenceByScheduleAndKey');
    const row = db.prepare('SELECT * FROM schedule_occurrences WHERE schedule_id = ? AND occurrence_key = ?')
      .get(scheduleId, occurrenceKey) as unknown as OccurrenceDbRow | undefined;
    return row ? this.mapOccurrenceRow(row) : null;
  }

  public async getOccurrenceByScheduleAndKeyAsync(
    scheduleId: string,
    occurrenceKey: string
  ): Promise<ScheduleOccurrence | null> {
    if (this.pgStore) {
      return this.pgStore.getOccurrenceByScheduleAndKey(scheduleId, occurrenceKey);
    }
    return this.getOccurrenceByScheduleAndKey(scheduleId, occurrenceKey);
  }

  public listOccurrencesByScheduleId(
    scheduleId: string,
    limit: number = 50,
    offset: number = 0
  ): ScheduleOccurrence[] {
    const db = this.requireSqlite('listOccurrencesByScheduleId');
    const rows = db.prepare(`
      SELECT * FROM schedule_occurrences
      WHERE schedule_id = ?
      ORDER BY scheduled_for DESC, created_at DESC
      LIMIT ? OFFSET ?
    `).all(scheduleId, limit, offset) as unknown as OccurrenceDbRow[];
    return rows.map((r) => this.mapOccurrenceRow(r));
  }

  public async listOccurrencesByScheduleIdAsync(
    scheduleId: string,
    limit: number = 50,
    offset: number = 0
  ): Promise<ScheduleOccurrence[]> {
    if (this.pgStore) {
      return this.pgStore.listOccurrencesByScheduleId(scheduleId, limit, offset);
    }
    return this.listOccurrencesByScheduleId(scheduleId, limit, offset);
  }

  public listIncompleteOccurrences(): ScheduleOccurrence[] {
    const db = this.requireSqlite('listIncompleteOccurrences');
    const rows = db.prepare(`
      SELECT * FROM schedule_occurrences
      WHERE status IN ('CLAIMED', 'TASK_CREATED', 'RUNNING', 'AWAITING_APPROVAL')
      ORDER BY claimed_at ASC, created_at ASC
    `).all() as unknown as OccurrenceDbRow[];
    return rows.map((r) => this.mapOccurrenceRow(r));
  }

  public async listIncompleteOccurrencesAsync(): Promise<ScheduleOccurrence[]> {
    if (this.pgStore) {
      return this.pgStore.listIncompleteOccurrences();
    }
    return this.listIncompleteOccurrences();
  }

  public getActiveOccurrenceForSchedule(scheduleId: string): ScheduleOccurrence | null {
    const db = this.requireSqlite('getActiveOccurrenceForSchedule');
    const row = db.prepare(`
      SELECT * FROM schedule_occurrences
      WHERE schedule_id = ?
        AND status IN ('CLAIMED', 'TASK_CREATED', 'RUNNING', 'AWAITING_APPROVAL')
      LIMIT 1
    `).get(scheduleId) as unknown as OccurrenceDbRow | undefined;
    return row ? this.mapOccurrenceRow(row) : null;
  }

  public async getActiveOccurrenceForScheduleAsync(scheduleId: string): Promise<ScheduleOccurrence | null> {
    if (this.pgStore) {
      return this.pgStore.getActiveOccurrenceForSchedule(scheduleId);
    }
    return this.getActiveOccurrenceForSchedule(scheduleId);
  }

  private mapScheduleRow(row: ScheduleDbRow): Schedule {
    return {
      id: row.id,
      name: row.name,
      goal: row.goal,
      scheduleType: row.schedule_type as ScheduleType,
      status: row.status as ScheduleStatus,
      runAt: row.run_at,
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
      nextRunAt: row.next_run_at,
      lastRunAt: row.last_run_at,
      lastTaskId: row.last_task_id,
      pausedReason: row.paused_reason,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    };
  }

  private mapOccurrenceRow(row: OccurrenceDbRow): ScheduleOccurrence {
    return {
      id: row.id,
      scheduleId: row.schedule_id,
      occurrenceKey: row.occurrence_key,
      scheduledFor: row.scheduled_for,
      status: row.status as OccurrenceStatus,
      taskId: row.task_id,
      claimedAt: row.claimed_at,
      startedAt: row.started_at,
      completedAt: row.completed_at,
      errorSummary: row.error_summary,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    };
  }
}
