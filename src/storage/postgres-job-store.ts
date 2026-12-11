/**
 * Next-Generation Dots AI Platform - PostgreSQL Background Job & Report Store
 * Phase 5E.1: Shared Multi-Host Background Job Persistence (`FOR UPDATE SKIP LOCKED`)
 */

import { randomUUID } from 'node:crypto';
import type {
  BackgroundJob,
  BackgroundJobApprovalStatus,
  BackgroundJobCallerRole,
  BackgroundJobExecution,
  BackgroundJobExecutionStatus,
  BackgroundJobFailureCategory,
  BackgroundJobKind,
  BackgroundJobStatus,
  ListBackgroundJobsFilter,
  ListMaintenanceReportsFilter,
  MemoryMaintenanceFinding,
  MemoryMaintenanceOperation,
  MemoryMaintenanceReport,
  MemoryMaintenanceReportSummary,
  MemoryScopeType
} from '../domain/types.ts';
import {
  BackgroundJobConflictError,
  BackgroundJobNotFoundError,
  LeaseFencingError,
  ValidationError
} from '../domain/errors.ts';
import { BackgroundJobStateMachine } from '../domain/state-machine.ts';
import type { DistributedLeaseAdapter } from './lease-adapter.ts';
import type {
  ClaimedBackgroundJob,
  JobLeaseCredentials,
  PersistBackgroundJobParams,
  TryClaimJobOptions
} from './background-job-repository.ts';
import {
  toUtcIso,
  validateQueryLimit,
  validateQueryOffset,
  type PostgresDatabaseManager
} from './postgres-database.ts';

interface PgJobRow {
  id: string;
  name: string;
  job_kind: string;
  goal: string;
  status: string;
  priority: number;
  schedule_id: string | null;
  occurrence_id: string | null;
  task_id: string | null;
  scope_type: string;
  scope_id: string;
  created_by: string;
  owner_principal_id: string | null;
  caller_role: string;
  idempotency_key: string | null;
  timezone: string;
  scheduled_for: string | Date;
  next_attempt_at: string | Date | null;
  started_at: string | Date | null;
  completed_at: string | Date | null;
  paused_reason: string | null;
  requires_approval: boolean;
  approval_status: string;
  approved_by: string | null;
  approved_at: string | Date | null;
  attempt_count: number;
  max_retries: number;
  base_retry_delay_ms: number;
  max_retry_delay_ms: number;
  execution_timeout_ms: number;
  failure_category: string | null;
  last_error: string | null;
  dead_lettered: boolean;
  dead_lettered_at: string | Date | null;
  worker_id: string | null;
  lease_token: string | null;
  fencing_token: string | number;
  lease_expires_at: string | Date | null;
  lease_renewed_at: string | Date | null;
  remediation_proposal_id: string | null;
  payload_json: string | null;
  result_json: string | null;
  created_at: string | Date;
  updated_at: string | Date;
}

interface PgExecutionRow {
  id: string;
  job_id: string;
  attempt_number: number;
  worker_id: string;
  status: string;
  task_id: string | null;
  failure_category: string | null;
  error_summary: string | null;
  result_summary_json: string | null;
  started_at: string | Date;
  completed_at: string | Date | null;
  duration_ms: string | number | null;
  created_at: string | Date;
}

interface PgMaintenanceReportRow {
  id: string;
  job_id: string | null;
  schedule_id: string | null;
  scope_type: string;
  scope_id: string;
  requested_by: string;
  operations_json: string;
  status: string;
  summary_json: string;
  findings_json: string;
  recommendations_json: string;
  created_at: string | Date;
}

function mapPgJobRow(row: PgJobRow): BackgroundJob {
  return {
    id: row.id,
    name: row.name,
    jobKind: row.job_kind as BackgroundJobKind,
    goal: row.goal,
    status: row.status as BackgroundJobStatus,
    priority: Number(row.priority),
    scheduleId: row.schedule_id,
    occurrenceId: row.occurrence_id,
    taskId: row.task_id,
    scopeType: row.scope_type as MemoryScopeType,
    scopeId: row.scope_id,
    createdBy: row.created_by,
    ownerPrincipalId: row.owner_principal_id,
    callerRole: row.caller_role as BackgroundJobCallerRole,
    idempotencyKey: row.idempotency_key,
    timezone: row.timezone,
    scheduledFor: toUtcIso(row.scheduled_for),
    nextAttemptAt: row.next_attempt_at ? toUtcIso(row.next_attempt_at) : null,
    startedAt: row.started_at ? toUtcIso(row.started_at) : null,
    completedAt: row.completed_at ? toUtcIso(row.completed_at) : null,
    pausedReason: row.paused_reason,
    requiresApproval: Boolean(row.requires_approval),
    approvalStatus: row.approval_status as BackgroundJobApprovalStatus,
    approvedBy: row.approved_by,
    approvedAt: row.approved_at ? toUtcIso(row.approved_at) : null,
    attemptCount: Number(row.attempt_count),
    maxRetries: Number(row.max_retries),
    baseRetryDelayMs: Number(row.base_retry_delay_ms),
    maxRetryDelayMs: Number(row.max_retry_delay_ms),
    executionTimeoutMs: Number(row.execution_timeout_ms),
    failureCategory: row.failure_category as BackgroundJobFailureCategory | null,
    lastError: row.last_error,
    deadLettered: Boolean(row.dead_lettered),
    deadLetteredAt: row.dead_lettered_at ? toUtcIso(row.dead_lettered_at) : null,
    workerId: row.worker_id,
    leaseToken: row.lease_token ?? null,
    fencingToken: Number(row.fencing_token ?? 0),
    leaseExpiresAt: row.lease_expires_at ? toUtcIso(row.lease_expires_at) : null,
    leaseRenewedAt: row.lease_renewed_at ? toUtcIso(row.lease_renewed_at) : null,
    remediationProposalId: row.remediation_proposal_id ?? null,
    payloadJson: row.payload_json,
    resultJson: row.result_json,
    createdAt: toUtcIso(row.created_at),
    updatedAt: toUtcIso(row.updated_at)
  };
}

function mapPgExecutionRow(row: PgExecutionRow): BackgroundJobExecution {
  return {
    id: row.id,
    jobId: row.job_id,
    attemptNumber: Number(row.attempt_number),
    workerId: row.worker_id,
    status: row.status as BackgroundJobExecutionStatus,
    taskId: row.task_id,
    failureCategory: row.failure_category as BackgroundJobFailureCategory | null,
    errorSummary: row.error_summary,
    resultSummaryJson: row.result_summary_json,
    startedAt: toUtcIso(row.started_at),
    completedAt: row.completed_at ? toUtcIso(row.completed_at) : null,
    durationMs: row.duration_ms !== null ? Number(row.duration_ms) : null,
    createdAt: toUtcIso(row.created_at)
  };
}

function mapPgReportRow(row: PgMaintenanceReportRow): MemoryMaintenanceReport {
  return {
    id: row.id,
    jobId: row.job_id,
    scheduleId: row.schedule_id,
    scopeType: row.scope_type as MemoryScopeType,
    scopeId: row.scope_id,
    requestedBy: row.requested_by,
    operations: JSON.parse(row.operations_json) as MemoryMaintenanceOperation[],
    status: row.status as MemoryMaintenanceReport['status'],
    summary: JSON.parse(row.summary_json) as MemoryMaintenanceReportSummary,
    findings: JSON.parse(row.findings_json) as MemoryMaintenanceFinding[],
    recommendations: JSON.parse(row.recommendations_json) as string[],
    createdAt: toUtcIso(row.created_at)
  };
}

export class PostgresBackgroundJobStore {
  public readonly pg: PostgresDatabaseManager;
  public readonly leaseAdapter: DistributedLeaseAdapter;

  constructor(pg: PostgresDatabaseManager, leaseAdapter: DistributedLeaseAdapter) {
    this.pg = pg;
    this.leaseAdapter = leaseAdapter;
  }

  public async createJob(params: PersistBackgroundJobParams): Promise<BackgroundJob> {
    const id = params.id ?? randomUUID();
    const now = toUtcIso(params.createdAt ?? new Date().toISOString());
    const scheduledFor = toUtcIso(params.scheduledFor);
    const nextAttemptAt = params.nextAttemptAt ? toUtcIso(params.nextAttemptAt) : null;

    const insertSql = `
      INSERT INTO background_jobs (
        id, name, job_kind, goal, status, priority,
        schedule_id, occurrence_id, task_id,
        scope_type, scope_id, created_by, owner_principal_id, caller_role,
        idempotency_key, timezone, scheduled_for, next_attempt_at,
        started_at, completed_at, paused_reason,
        requires_approval, approval_status, approved_by, approved_at,
        attempt_count, max_retries, base_retry_delay_ms, max_retry_delay_ms, execution_timeout_ms,
        failure_category, last_error, dead_lettered, dead_lettered_at,
        worker_id, lease_token, fencing_token, lease_expires_at, lease_renewed_at,
        remediation_proposal_id, payload_json, result_json, created_at, updated_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6,
        $7, $8, $9,
        $10, $11, $12, $13, $14,
        $15, $16, $17::timestamptz, $18::timestamptz,
        NULL, NULL, $19,
        $20, $21, NULL, NULL,
        0, $22, $23, $24, $25,
        NULL, NULL, FALSE, NULL,
        NULL, NULL, 0, NULL, NULL,
        $26, $27, NULL, $28::timestamptz, $29::timestamptz
      )
      RETURNING *
    `;

    const res = await this.pg.query<PgJobRow>(insertSql, [
      id,
      params.name,
      params.jobKind,
      params.goal,
      params.status,
      params.priority,
      params.scheduleId ?? null,
      params.occurrenceId ?? null,
      params.taskId ?? null,
      params.scopeType,
      params.scopeId,
      params.createdBy,
      params.ownerPrincipalId ?? null,
      params.callerRole,
      params.idempotencyKey ?? null,
      params.timezone,
      scheduledFor,
      nextAttemptAt,
      params.pausedReason ?? null,
      params.requiresApproval,
      params.approvalStatus,
      params.maxRetries,
      params.baseRetryDelayMs,
      params.maxRetryDelayMs,
      params.executionTimeoutMs,
      params.remediationProposalId ?? null,
      params.payloadJson,
      now,
      now
    ]);
    return mapPgJobRow(res.rows[0]!);
  }

  public async createJobIdempotent(params: PersistBackgroundJobParams): Promise<{
    readonly job: BackgroundJob;
    readonly created: boolean;
  }> {
    if (!params.idempotencyKey) {
      return { job: await this.createJob(params), created: true };
    }

    try {
      return await this.pg.withTransaction(async (tx) => {
        const dup = await tx.query<PgJobRow>(
          `SELECT * FROM background_jobs
           WHERE scope_type = $1
             AND scope_id = $2
             AND idempotency_key = $3
             AND status != 'CANCELLED'
           LIMIT 1
           FOR UPDATE`,
          [params.scopeType, params.scopeId, params.idempotencyKey]
        );
        if (dup.rows[0]) {
          return { job: mapPgJobRow(dup.rows[0]), created: false };
        }
        const id = params.id ?? randomUUID();
        const now = toUtcIso(params.createdAt ?? new Date().toISOString());
        const scheduledFor = toUtcIso(params.scheduledFor);
        const nextAttemptAt = params.nextAttemptAt ? toUtcIso(params.nextAttemptAt) : null;
        const inserted = await tx.query<PgJobRow>(
          `INSERT INTO background_jobs (
            id, name, job_kind, goal, status, priority,
            schedule_id, occurrence_id, task_id,
            scope_type, scope_id, created_by, owner_principal_id, caller_role,
            idempotency_key, timezone, scheduled_for, next_attempt_at,
            started_at, completed_at, paused_reason,
            requires_approval, approval_status, approved_by, approved_at,
            attempt_count, max_retries, base_retry_delay_ms, max_retry_delay_ms, execution_timeout_ms,
            failure_category, last_error, dead_lettered, dead_lettered_at,
            worker_id, lease_token, fencing_token, lease_expires_at, lease_renewed_at,
            remediation_proposal_id, payload_json, result_json, created_at, updated_at
          ) VALUES (
            $1, $2, $3, $4, $5, $6,
            $7, $8, $9,
            $10, $11, $12, $13, $14,
            $15, $16, $17::timestamptz, $18::timestamptz,
            NULL, NULL, $19,
            $20, $21, NULL, NULL,
            0, $22, $23, $24, $25,
            NULL, NULL, FALSE, NULL,
            NULL, NULL, 0, NULL, NULL,
            $26, $27, NULL, $28::timestamptz, $29::timestamptz
          )
          RETURNING *`,
          [
            id,
            params.name,
            params.jobKind,
            params.goal,
            params.status,
            params.priority,
            params.scheduleId ?? null,
            params.occurrenceId ?? null,
            params.taskId ?? null,
            params.scopeType,
            params.scopeId,
            params.createdBy,
            params.ownerPrincipalId ?? null,
            params.callerRole,
            params.idempotencyKey,
            params.timezone,
            scheduledFor,
            nextAttemptAt,
            params.pausedReason ?? null,
            params.requiresApproval,
            params.approvalStatus,
            params.maxRetries,
            params.baseRetryDelayMs,
            params.maxRetryDelayMs,
            params.executionTimeoutMs,
            params.remediationProposalId ?? null,
            params.payloadJson,
            now,
            now
          ]
        );
        return { job: mapPgJobRow(inserted.rows[0]!), created: true };
      });
    } catch (err) {
      const code = (err as { code?: string }).code;
      if (code === '23505') {
        const existing = await this.getActiveOrCompletedJobByIdempotencyKey(
          params.scopeType,
          params.scopeId,
          params.idempotencyKey
        );
        if (existing) {
          return { job: existing, created: false };
        }
      }
      throw err;
    }
  }

  public async getJobById(id: string): Promise<BackgroundJob | null> {
    const res = await this.pg.query<PgJobRow>(`SELECT * FROM background_jobs WHERE id = $1 LIMIT 1`, [id]);
    return res.rows[0] ? mapPgJobRow(res.rows[0]) : null;
  }

  public async getActiveOrCompletedJobByIdempotencyKey(
    scopeType: MemoryScopeType,
    scopeId: string,
    idempotencyKey: string
  ): Promise<BackgroundJob | null> {
    const res = await this.pg.query<PgJobRow>(
      `SELECT * FROM background_jobs
       WHERE scope_type = $1
         AND scope_id = $2
         AND idempotency_key = $3
         AND status != 'CANCELLED'
       LIMIT 1`,
      [scopeType, scopeId, idempotencyKey]
    );
    return res.rows[0] ? mapPgJobRow(res.rows[0]) : null;
  }

  public async listJobs(filter: ListBackgroundJobsFilter = {}): Promise<BackgroundJob[]> {
    const limit = validateQueryLimit(filter.limit, 50, 1000);
    const offset = validateQueryOffset(filter.offset, 0);
    const clauses: string[] = [];
    const args: Array<string | number | boolean> = [];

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
    if (filter.scheduleId) {
      args.push(filter.scheduleId);
      clauses.push(`schedule_id = $${args.length}`);
    }
    if (filter.deadLettered !== undefined) {
      args.push(Boolean(filter.deadLettered));
      clauses.push(`dead_lettered = $${args.length}`);
    }
    if (filter.approvalStatus) {
      args.push(filter.approvalStatus);
      clauses.push(`approval_status = $${args.length}`);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    args.push(limit, offset);
    const res = await this.pg.query<PgJobRow>(
      `SELECT * FROM background_jobs ${where}
       ORDER BY priority DESC, created_at DESC
       LIMIT $${args.length - 1} OFFSET $${args.length}`,
      args
    );
    return res.rows.map(mapPgJobRow);
  }

  public async promoteDuePendingJobs(nowIso: string): Promise<BackgroundJob[]> {
    const utcNow = toUtcIso(nowIso);
    const res = await this.pg.query<PgJobRow>(
      `UPDATE background_jobs
       SET status = 'SCHEDULED',
           next_attempt_at = COALESCE(next_attempt_at, scheduled_for),
           updated_at = $1::timestamptz
       WHERE status = 'PENDING'
         AND scheduled_for <= $1::timestamptz
         AND (requires_approval = FALSE OR approval_status = 'APPROVED')
       RETURNING *`,
      [utcNow]
    );
    return res.rows.map(mapPgJobRow);
  }

  public async reclaimExpiredJobLeases(nowIso: string = new Date().toISOString()): Promise<BackgroundJob[]> {
    const utcNow = toUtcIso(nowIso);
    await this.leaseAdapter.reclaimExpiredLeases(utcNow, 'BACKGROUND_JOB');

    return this.pg.withTransaction(async (tx) => {
      const expired = await tx.query<PgJobRow>(
        `SELECT * FROM background_jobs
         WHERE status = 'RUNNING'
           AND lease_expires_at IS NOT NULL
           AND lease_expires_at <= $1::timestamptz
         ORDER BY updated_at ASC
         FOR UPDATE SKIP LOCKED`,
        [utcNow]
      );

      const recovered: BackgroundJob[] = [];
      for (const row of expired.rows) {
        const runningExec = await tx.query<{ id: string }>(
          `SELECT id FROM background_job_executions
           WHERE job_id = $1 AND status = 'RUNNING'
           ORDER BY attempt_number DESC
           LIMIT 1`,
          [row.id]
        );
        const execId = runningExec.rows[0]?.id ?? null;

        if (Number(row.attempt_count) <= Number(row.max_retries)) {
          const upd = await tx.query<PgJobRow>(
            `UPDATE background_jobs
             SET status = 'RETRYING',
                 worker_id = NULL,
                 lease_token = NULL,
                 lease_expires_at = NULL,
                 lease_renewed_at = NULL,
                 next_attempt_at = $1::timestamptz,
                 failure_category = 'CRASH_INTERRUPTED',
                 last_error = 'Worker lease expired before completion; reclaimed for retry.',
                 updated_at = $1::timestamptz
             WHERE id = $2 AND status = 'RUNNING'
             RETURNING *`,
            [utcNow, row.id]
          );
          if (execId) {
            await tx.query(
              `UPDATE background_job_executions
               SET status = 'TIMED_OUT',
                   failure_category = 'CRASH_INTERRUPTED',
                   error_summary = 'Worker lease expired before completion.',
                   completed_at = $1::timestamptz
               WHERE id = $2`,
              [utcNow, execId]
            );
          }
          if (upd.rows[0]) {
            recovered.push(mapPgJobRow(upd.rows[0]));
          }
        } else {
          const upd = await tx.query<PgJobRow>(
            `UPDATE background_jobs
             SET status = 'FAILED',
                 worker_id = NULL,
                 lease_token = NULL,
                 lease_expires_at = NULL,
                 lease_renewed_at = NULL,
                 next_attempt_at = NULL,
                 completed_at = $1::timestamptz,
                 failure_category = 'CRASH_INTERRUPTED',
                 last_error = 'Worker lease expired and max retries exhausted; moved to dead-letter queue.',
                 dead_lettered = TRUE,
                 dead_lettered_at = $1::timestamptz,
                 updated_at = $1::timestamptz
             WHERE id = $2 AND status = 'RUNNING'
             RETURNING *`,
            [utcNow, row.id]
          );
          if (execId) {
            await tx.query(
              `UPDATE background_job_executions
               SET status = 'TIMED_OUT',
                   failure_category = 'CRASH_INTERRUPTED',
                   error_summary = 'Worker lease expired and retries exhausted.',
                   completed_at = $1::timestamptz
               WHERE id = $2`,
              [utcNow, execId]
            );
          }
          if (upd.rows[0]) {
            recovered.push(mapPgJobRow(upd.rows[0]));
          }
        }
      }
      return recovered;
    });
  }

  public async tryClaimNextJob(
    workerId: string,
    nowIso: string,
    options: TryClaimJobOptions = {}
  ): Promise<ClaimedBackgroundJob | null> {
    const utcNow = toUtcIso(nowIso);
    const leaseDurationMs = Math.max(50, options.leaseDurationMs ?? 30_000);

    await this.reclaimExpiredJobLeases(utcNow);

    if (options.maxGlobalConcurrent !== undefined) {
      const activeCount = await this.leaseAdapter.countActiveLeases(utcNow, 'BACKGROUND_JOB');
      if (activeCount >= options.maxGlobalConcurrent) {
        return null;
      }
    }

    const candidatesRes = await this.pg.query<PgJobRow>(
      `SELECT j.* FROM background_jobs j
       WHERE j.status IN ('SCHEDULED', 'RETRYING')
         AND j.next_attempt_at IS NOT NULL
         AND j.next_attempt_at <= $1::timestamptz
         AND (j.requires_approval = FALSE OR j.approval_status = 'APPROVED')
         AND (
           j.schedule_id IS NULL
           OR NOT EXISTS (
             SELECT 1 FROM background_jobs active_j
             WHERE active_j.schedule_id = j.schedule_id
               AND active_j.status = 'RUNNING'
               AND active_j.id != j.id
           )
         )
       ORDER BY j.priority DESC, j.next_attempt_at ASC, j.created_at ASC, j.id ASC
       LIMIT 10`,
      [utcNow]
    );

    for (const candidate of candidatesRes.rows) {
      const leaseResult = await this.leaseAdapter.acquireLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: candidate.id,
        workerId,
        leaseDurationMs,
        nowIso: utcNow,
        ...(options.maxGlobalConcurrent !== undefined
          ? { maxConcurrentForType: options.maxGlobalConcurrent }
          : {}),
        metadata: {
          scopeType: candidate.scope_type,
          scopeId: candidate.scope_id,
          jobKind: candidate.job_kind
        }
      });

      if (!leaseResult.acquired) {
        if (leaseResult.reason === 'MAX_CONCURRENCY_REACHED') {
          return null;
        }
        continue;
      }

      const lease = leaseResult.lease;
      const claimed = await this.pg.withTransaction(async (tx): Promise<ClaimedBackgroundJob | null> => {
        const lockedRes = await tx.query<PgJobRow>(
          `SELECT * FROM background_jobs
           WHERE id = $1
             AND status IN ('SCHEDULED', 'RETRYING')
             AND (requires_approval = FALSE OR approval_status = 'APPROVED')
           FOR UPDATE SKIP LOCKED`,
          [candidate.id]
        );
        const current = lockedRes.rows[0];
        if (!current) {
          return null;
        }
        if (current.schedule_id) {
          const sibling = await tx.query<{ id: string }>(
            `SELECT id FROM background_jobs
             WHERE schedule_id = $1 AND status = 'RUNNING' AND id != $2
             LIMIT 1`,
            [current.schedule_id, current.id]
          );
          if (sibling.rows[0]) {
            return null;
          }
        }

        const nextAttempt = Number(current.attempt_count) + 1;
        const upd = await tx.query<PgJobRow>(
          `UPDATE background_jobs
           SET status = 'RUNNING',
               worker_id = $1,
               lease_token = $2,
               fencing_token = $3,
               lease_expires_at = $4::timestamptz,
               lease_renewed_at = $5::timestamptz,
               attempt_count = $6,
               started_at = COALESCE(started_at, $7::timestamptz),
               updated_at = $7::timestamptz
           WHERE id = $8 AND status IN ('SCHEDULED', 'RETRYING')
           RETURNING *`,
          [
            workerId,
            lease.leaseToken,
            lease.fencingToken,
            lease.expiresAt,
            lease.renewedAt,
            nextAttempt,
            utcNow,
            candidate.id
          ]
        );
        if (!upd.rows[0]) {
          return null;
        }

        const execId = randomUUID();
        const execIns = await tx.query<PgExecutionRow>(
          `INSERT INTO background_job_executions (
             id, job_id, attempt_number, worker_id, status, task_id,
             failure_category, error_summary, result_summary_json,
             started_at, completed_at, duration_ms, created_at
           ) VALUES ($1, $2, $3, $4, 'RUNNING', $5, NULL, NULL, NULL, $6::timestamptz, NULL, NULL, $6::timestamptz)
           RETURNING *`,
          [execId, candidate.id, nextAttempt, workerId, current.task_id ?? null, utcNow]
        );

        return {
          job: mapPgJobRow(upd.rows[0]),
          execution: mapPgExecutionRow(execIns.rows[0]!),
          lease
        };
      });

      if (!claimed) {
        await this.leaseAdapter.releaseLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: candidate.id,
          workerId,
          leaseToken: lease.leaseToken,
          fencingToken: lease.fencingToken,
          nowIso: utcNow
        });
        continue;
      }

      return claimed;
    }

    return null;
  }

  public async renewJobLease(
    jobId: string,
    lease: JobLeaseCredentials,
    leaseDurationMs: number,
    nowIso: string = new Date().toISOString()
  ): Promise<{ readonly renewed: boolean; readonly reason?: string; readonly expiresAt?: string }> {
    const utcNow = toUtcIso(nowIso);
    const res = await this.leaseAdapter.renewLease({
      resourceType: 'BACKGROUND_JOB',
      resourceId: jobId,
      workerId: lease.workerId,
      leaseToken: lease.leaseToken,
      fencingToken: lease.fencingToken,
      leaseDurationMs,
      nowIso: utcNow
    });
    if (!res.renewed) {
      return { renewed: false, reason: res.reason };
    }

    const upd = await this.pg.query<{ id: string }>(
      `UPDATE background_jobs
       SET lease_expires_at = $1::timestamptz,
           lease_renewed_at = $2::timestamptz,
           updated_at = $2::timestamptz
       WHERE id = $3 AND status = 'RUNNING' AND lease_token = $4 AND fencing_token = $5
       RETURNING id`,
      [res.lease.expiresAt, utcNow, jobId, lease.leaseToken, lease.fencingToken]
    );
    if (!upd.rows[0]) {
      return { renewed: false, reason: 'STALE_TOKEN' };
    }
    return { renewed: true, expiresAt: res.lease.expiresAt };
  }

  private async verifyJobLease(
    jobId: string,
    job: BackgroundJob,
    lease: JobLeaseCredentials | undefined,
    nowIso: string
  ): Promise<void> {
    if (!lease) {
      return;
    }
    await this.leaseAdapter.assertValidLease({
      resourceType: 'BACKGROUND_JOB',
      resourceId: jobId,
      workerId: lease.workerId,
      leaseToken: lease.leaseToken,
      fencingToken: lease.fencingToken,
      nowIso
    });
    if (job.leaseToken !== lease.leaseToken || (job.fencingToken ?? 0) !== lease.fencingToken) {
      throw new LeaseFencingError(`Stale worker fencing credentials on job '${jobId}'.`, jobId, {
        expectedFencing: job.fencingToken,
        providedFencing: lease.fencingToken
      });
    }
  }

  private async releaseJobLease(
    jobId: string,
    job: BackgroundJob,
    lease: JobLeaseCredentials | undefined,
    nowIso: string
  ): Promise<void> {
    if (lease) {
      await this.leaseAdapter.releaseLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: jobId,
        workerId: lease.workerId,
        leaseToken: lease.leaseToken,
        fencingToken: lease.fencingToken,
        nowIso
      });
    } else if (job.leaseToken) {
      await this.leaseAdapter.releaseLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: jobId,
        workerId: job.workerId ?? '',
        leaseToken: job.leaseToken,
        fencingToken: job.fencingToken ?? 0,
        nowIso
      });
    }
  }

  public async updateJobTaskLink(
    jobId: string,
    taskId: string,
    executionId?: string,
    updatedAt?: string
  ): Promise<void> {
    const now = toUtcIso(updatedAt ?? new Date().toISOString());
    await this.pg.withTransaction(async (tx) => {
      await tx.query(
        `UPDATE background_jobs SET task_id = $1, updated_at = $2::timestamptz WHERE id = $3`,
        [taskId, now, jobId]
      );
      if (executionId) {
        await tx.query(
          `UPDATE background_job_executions SET task_id = $1 WHERE id = $2`,
          [taskId, executionId]
        );
      }
    });
  }

  public async completeJobSuccess(
    jobId: string,
    executionId: string,
    resultJson: string | null,
    nowIso: string,
    lease?: JobLeaseCredentials
  ): Promise<BackgroundJob> {
    const utcNow = toUtcIso(nowIso);
    const existing = await this.getJobById(jobId);
    if (!existing) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    await this.verifyJobLease(jobId, existing, lease, utcNow);

    const updated = await this.pg.withTransaction(async (tx) => {
      const curRes = await tx.query<PgJobRow>(
        `SELECT * FROM background_jobs WHERE id = $1 FOR UPDATE`,
        [jobId]
      );
      const cur = curRes.rows[0];
      if (!cur) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      const curJob = mapPgJobRow(cur);
      if (lease && (curJob.leaseToken !== lease.leaseToken || (curJob.fencingToken ?? 0) !== lease.fencingToken)) {
        throw new LeaseFencingError(`Stale worker fencing credentials on job '${jobId}'.`, jobId);
      }
      BackgroundJobStateMachine.assertCanTransition(curJob.status, 'COMPLETED', jobId);

      const exec = await this.getExecutionById(executionId);
      const durationMs = exec ? Math.max(0, new Date(utcNow).getTime() - new Date(exec.startedAt).getTime()) : null;

      const upd = await tx.query<PgJobRow>(
        `UPDATE background_jobs
         SET status = 'COMPLETED',
             worker_id = NULL,
             lease_token = NULL,
             lease_expires_at = NULL,
             lease_renewed_at = NULL,
             completed_at = $1::timestamptz,
             next_attempt_at = NULL,
             failure_category = NULL,
             last_error = NULL,
             result_json = $2,
             updated_at = $1::timestamptz
         WHERE id = $3 AND status = 'RUNNING'
         RETURNING *`,
        [utcNow, resultJson, jobId]
      );

      if (exec) {
        await tx.query(
          `UPDATE background_job_executions
           SET status = 'SUCCEEDED',
               result_summary_json = $1,
               completed_at = $2::timestamptz,
               duration_ms = $3
           WHERE id = $4`,
          [resultJson, utcNow, durationMs, executionId]
        );
      }
      return mapPgJobRow(upd.rows[0]!);
    });

    await this.releaseJobLease(jobId, existing, lease, utcNow);
    return updated;
  }

  public async scheduleJobRetry(
    jobId: string,
    executionId: string,
    params: {
      readonly failureCategory: BackgroundJobFailureCategory;
      readonly errorSummary: string;
      readonly nextAttemptAt: string;
      readonly nowIso: string;
      readonly executionStatus?: 'FAILED' | 'TIMED_OUT';
      readonly lease?: JobLeaseCredentials;
    }
  ): Promise<BackgroundJob> {
    const utcNow = toUtcIso(params.nowIso);
    const utcNext = toUtcIso(params.nextAttemptAt);
    const existing = await this.getJobById(jobId);
    if (!existing) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    await this.verifyJobLease(jobId, existing, params.lease, utcNow);

    const updated = await this.pg.withTransaction(async (tx) => {
      const curRes = await tx.query<PgJobRow>(
        `SELECT * FROM background_jobs WHERE id = $1 FOR UPDATE`,
        [jobId]
      );
      const cur = curRes.rows[0];
      if (!cur) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      const curJob = mapPgJobRow(cur);
      if (
        params.lease &&
        (curJob.leaseToken !== params.lease.leaseToken || (curJob.fencingToken ?? 0) !== params.lease.fencingToken)
      ) {
        throw new LeaseFencingError(`Stale worker fencing credentials on job '${jobId}'.`, jobId);
      }
      BackgroundJobStateMachine.assertCanTransition(curJob.status, 'RETRYING', jobId);

      const exec = await this.getExecutionById(executionId);
      const durationMs = exec ? Math.max(0, new Date(utcNow).getTime() - new Date(exec.startedAt).getTime()) : null;

      const upd = await tx.query<PgJobRow>(
        `UPDATE background_jobs
         SET status = 'RETRYING',
             worker_id = NULL,
             lease_token = NULL,
             lease_expires_at = NULL,
             lease_renewed_at = NULL,
             next_attempt_at = $1::timestamptz,
             failure_category = $2,
             last_error = $3,
             updated_at = $4::timestamptz
         WHERE id = $5 AND status = 'RUNNING'
         RETURNING *`,
        [utcNext, params.failureCategory, params.errorSummary, utcNow, jobId]
      );

      if (exec) {
        await tx.query(
          `UPDATE background_job_executions
           SET status = $1,
               failure_category = $2,
               error_summary = $3,
               completed_at = $4::timestamptz,
               duration_ms = $5
           WHERE id = $6`,
          [
            params.executionStatus ?? (params.failureCategory === 'TIMEOUT' ? 'TIMED_OUT' : 'FAILED'),
            params.failureCategory,
            params.errorSummary,
            utcNow,
            durationMs,
            executionId
          ]
        );
      }
      return mapPgJobRow(upd.rows[0]!);
    });

    await this.releaseJobLease(jobId, existing, params.lease, utcNow);
    return updated;
  }

  public async failJobPermanently(
    jobId: string,
    executionId: string | null,
    params: {
      readonly failureCategory: BackgroundJobFailureCategory;
      readonly errorSummary: string;
      readonly deadLetter: boolean;
      readonly nowIso: string;
      readonly executionStatus?: BackgroundJobExecutionStatus;
      readonly lease?: JobLeaseCredentials;
    }
  ): Promise<BackgroundJob> {
    const utcNow = toUtcIso(params.nowIso);
    const existing = await this.getJobById(jobId);
    if (!existing) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    await this.verifyJobLease(jobId, existing, params.lease, utcNow);

    const updated = await this.pg.withTransaction(async (tx) => {
      const curRes = await tx.query<PgJobRow>(
        `SELECT * FROM background_jobs WHERE id = $1 FOR UPDATE`,
        [jobId]
      );
      const cur = curRes.rows[0];
      if (!cur) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      const curJob = mapPgJobRow(cur);
      if (
        params.lease &&
        (curJob.leaseToken !== params.lease.leaseToken || (curJob.fencingToken ?? 0) !== params.lease.fencingToken)
      ) {
        throw new LeaseFencingError(`Stale worker fencing credentials on job '${jobId}'.`, jobId);
      }
      BackgroundJobStateMachine.assertCanTransition(curJob.status, 'FAILED', jobId);

      const upd = await tx.query<PgJobRow>(
        `UPDATE background_jobs
         SET status = 'FAILED',
             worker_id = NULL,
             lease_token = NULL,
             lease_expires_at = NULL,
             lease_renewed_at = NULL,
             next_attempt_at = NULL,
             completed_at = $1::timestamptz,
             failure_category = $2,
             last_error = $3,
             dead_lettered = $4,
             dead_lettered_at = $5::timestamptz,
             updated_at = $1::timestamptz
         WHERE id = $6
         RETURNING *`,
        [
          utcNow,
          params.failureCategory,
          params.errorSummary,
          params.deadLetter,
          params.deadLetter ? utcNow : null,
          jobId
        ]
      );

      if (executionId) {
        const exec = await this.getExecutionById(executionId);
        const durationMs = exec ? Math.max(0, new Date(utcNow).getTime() - new Date(exec.startedAt).getTime()) : null;
        await tx.query(
          `UPDATE background_job_executions
           SET status = $1,
               failure_category = $2,
               error_summary = $3,
               completed_at = $4::timestamptz,
               duration_ms = $5
           WHERE id = $6`,
          [
            params.executionStatus ?? (params.failureCategory === 'TIMEOUT' ? 'TIMED_OUT' : 'FAILED'),
            params.failureCategory,
            params.errorSummary,
            utcNow,
            durationMs,
            executionId
          ]
        );
      }
      return mapPgJobRow(upd.rows[0]!);
    });

    await this.releaseJobLease(jobId, existing, params.lease, utcNow);
    return updated;
  }

  public async pauseJob(
    jobId: string,
    reason: string,
    executionId: string | null = null,
    executionStatus: BackgroundJobExecutionStatus = 'AWAITING_APPROVAL',
    nowIso: string = new Date().toISOString(),
    lease?: JobLeaseCredentials
  ): Promise<BackgroundJob> {
    const utcNow = toUtcIso(nowIso);
    const existing = await this.getJobById(jobId);
    if (!existing) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    if (existing.status === 'PAUSED') {
      return existing;
    }
    await this.verifyJobLease(jobId, existing, lease, utcNow);

    const updated = await this.pg.withTransaction(async (tx) => {
      const curRes = await tx.query<PgJobRow>(`SELECT * FROM background_jobs WHERE id = $1 FOR UPDATE`, [jobId]);
      const cur = curRes.rows[0];
      if (!cur) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      const curJob = mapPgJobRow(cur);
      if (curJob.status === 'PAUSED') {
        return curJob;
      }
      if (lease && (curJob.leaseToken !== lease.leaseToken || (curJob.fencingToken ?? 0) !== lease.fencingToken)) {
        throw new LeaseFencingError(`Stale worker fencing credentials on job '${jobId}'.`, jobId);
      }
      BackgroundJobStateMachine.assertCanTransition(curJob.status, 'PAUSED', jobId);

      const upd = await tx.query<PgJobRow>(
        `UPDATE background_jobs
         SET status = 'PAUSED',
             worker_id = NULL,
             lease_token = NULL,
             lease_expires_at = NULL,
             lease_renewed_at = NULL,
             paused_reason = $1,
             updated_at = $2::timestamptz
         WHERE id = $3
         RETURNING *`,
        [reason, utcNow, jobId]
      );
      if (executionId) {
        const exec = await this.getExecutionById(executionId);
        const durationMs = exec ? Math.max(0, new Date(utcNow).getTime() - new Date(exec.startedAt).getTime()) : null;
        await tx.query(
          `UPDATE background_job_executions
           SET status = $1, completed_at = $2::timestamptz, duration_ms = $3
           WHERE id = $4`,
          [executionStatus, utcNow, durationMs, executionId]
        );
      }
      return mapPgJobRow(upd.rows[0]!);
    });

    await this.releaseJobLease(jobId, existing, lease, utcNow);
    return updated;
  }

  public async resumeJob(
    jobId: string,
    targetStatus: 'SCHEDULED' | 'PENDING' = 'SCHEDULED',
    nextAttemptAt?: string,
    nowIso: string = new Date().toISOString()
  ): Promise<BackgroundJob> {
    const utcNow = toUtcIso(nowIso);
    return this.pg.withTransaction(async (tx) => {
      const curRes = await tx.query<PgJobRow>(`SELECT * FROM background_jobs WHERE id = $1 FOR UPDATE`, [jobId]);
      const cur = curRes.rows[0];
      if (!cur) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      const job = mapPgJobRow(cur);
      if (job.status !== 'PAUSED') {
        throw new BackgroundJobConflictError(
          `Cannot resume background job '${jobId}' from status '${job.status}'.`,
          jobId,
          { currentStatus: job.status }
        );
      }
      BackgroundJobStateMachine.assertCanTransition('PAUSED', targetStatus, jobId);

      const effectiveNext = targetStatus === 'SCHEDULED' ? toUtcIso(nextAttemptAt ?? utcNow) : null;
      const upd = await tx.query<PgJobRow>(
        `UPDATE background_jobs
         SET status = $1,
             paused_reason = NULL,
             next_attempt_at = $2::timestamptz,
             updated_at = $3::timestamptz
         WHERE id = $4 AND status = 'PAUSED'
         RETURNING *`,
        [targetStatus, effectiveNext, utcNow, jobId]
      );
      return mapPgJobRow(upd.rows[0]!);
    });
  }

  public async recordApprovalDecision(
    jobId: string,
    decision: 'APPROVED' | 'REJECTED',
    decidedBy: string,
    nowIso: string = new Date().toISOString()
  ): Promise<BackgroundJob> {
    const utcNow = toUtcIso(nowIso);
    return this.pg.withTransaction(async (tx) => {
      const curRes = await tx.query<PgJobRow>(`SELECT * FROM background_jobs WHERE id = $1 FOR UPDATE`, [jobId]);
      const cur = curRes.rows[0];
      if (!cur) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      const job = mapPgJobRow(cur);
      if (!job.requiresApproval || job.approvalStatus !== 'PENDING') {
        throw new BackgroundJobConflictError(
          `Background job '${jobId}' is not awaiting approval (approvalStatus=${job.approvalStatus}).`,
          jobId,
          { approvalStatus: job.approvalStatus }
        );
      }

      if (decision === 'APPROVED') {
        if (job.status === 'PAUSED') {
          BackgroundJobStateMachine.assertCanTransition('PAUSED', 'SCHEDULED', jobId);
        }
        const dueAt = new Date(job.scheduledFor).getTime() <= new Date(utcNow).getTime() ? utcNow : job.scheduledFor;
        const upd = await tx.query<PgJobRow>(
          `UPDATE background_jobs
           SET approval_status = 'APPROVED',
               approved_by = $1,
               approved_at = $2::timestamptz,
               status = CASE WHEN status = 'PAUSED' THEN 'SCHEDULED' ELSE status END,
               paused_reason = CASE WHEN status = 'PAUSED' THEN NULL ELSE paused_reason END,
               next_attempt_at = CASE WHEN status = 'PAUSED' THEN $3::timestamptz ELSE next_attempt_at END,
               updated_at = $2::timestamptz
           WHERE id = $4
           RETURNING *`,
          [decidedBy, utcNow, dueAt, jobId]
        );
        return mapPgJobRow(upd.rows[0]!);
      }

      BackgroundJobStateMachine.assertCanTransition(job.status, 'FAILED', jobId);
      const upd = await tx.query<PgJobRow>(
        `UPDATE background_jobs
         SET approval_status = 'REJECTED',
             approved_by = $1,
             approved_at = $2::timestamptz,
             status = 'FAILED',
             paused_reason = 'Rejected by human approver',
             failure_category = 'APPROVAL_REJECTED',
             last_error = 'Action rejected during human approval review.',
             completed_at = $2::timestamptz,
             updated_at = $2::timestamptz
         WHERE id = $3
         RETURNING *`,
        [decidedBy, utcNow, jobId]
      );
      return mapPgJobRow(upd.rows[0]!);
    });
  }

  public async cancelJob(
    jobId: string,
    reason: string = 'Cancelled by caller',
    nowIso: string = new Date().toISOString()
  ): Promise<BackgroundJob> {
    const utcNow = toUtcIso(nowIso);
    const updated = await this.pg.withTransaction(async (tx) => {
      const curRes = await tx.query<PgJobRow>(`SELECT * FROM background_jobs WHERE id = $1 FOR UPDATE`, [jobId]);
      const cur = curRes.rows[0];
      if (!cur) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      const job = mapPgJobRow(cur);
      if (job.status === 'CANCELLED') {
        return { job, prevLeaseToken: null as string | null, prevWorkerId: null as string | null, prevFencing: 0 };
      }
      BackgroundJobStateMachine.assertCanTransition(job.status, 'CANCELLED', jobId);

      const upd = await tx.query<PgJobRow>(
        `UPDATE background_jobs
         SET status = 'CANCELLED',
             worker_id = NULL,
             lease_token = NULL,
             lease_expires_at = NULL,
             lease_renewed_at = NULL,
             paused_reason = $1,
             completed_at = $2::timestamptz,
             next_attempt_at = NULL,
             updated_at = $2::timestamptz
         WHERE id = $3
         RETURNING *`,
        [reason, utcNow, jobId]
      );
      await tx.query(
        `UPDATE background_job_executions
         SET status = 'CANCELLED', error_summary = $1, completed_at = $2::timestamptz
         WHERE job_id = $3 AND status = 'RUNNING'`,
        [reason, utcNow, jobId]
      );

      return {
        job: mapPgJobRow(upd.rows[0]!),
        prevLeaseToken: job.leaseToken,
        prevWorkerId: job.workerId,
        prevFencing: job.fencingToken ?? 0
      };
    });

    if (updated.prevLeaseToken) {
      await this.leaseAdapter.releaseLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: jobId,
        workerId: updated.prevWorkerId ?? '',
        leaseToken: updated.prevLeaseToken,
        fencingToken: updated.prevFencing,
        nowIso: utcNow
      });
    }

    return updated.job;
  }

  public async listRunningJobs(): Promise<BackgroundJob[]> {
    const res = await this.pg.query<PgJobRow>(
      `SELECT * FROM background_jobs WHERE status = 'RUNNING' ORDER BY started_at ASC, created_at ASC`
    );
    return res.rows.map(mapPgJobRow);
  }

  public async getLatestRunningExecution(jobId: string): Promise<BackgroundJobExecution | null> {
    const res = await this.pg.query<PgExecutionRow>(
      `SELECT * FROM background_job_executions
       WHERE job_id = $1 AND status = 'RUNNING'
       ORDER BY attempt_number DESC
       LIMIT 1`,
      [jobId]
    );
    return res.rows[0] ? mapPgExecutionRow(res.rows[0]) : null;
  }

  public async getExecutionById(id: string): Promise<BackgroundJobExecution | null> {
    const res = await this.pg.query<PgExecutionRow>(
      `SELECT * FROM background_job_executions WHERE id = $1 LIMIT 1`,
      [id]
    );
    return res.rows[0] ? mapPgExecutionRow(res.rows[0]) : null;
  }

  public async listExecutionsByJobId(
    jobId: string,
    limit: number = 50,
    offset: number = 0
  ): Promise<BackgroundJobExecution[]> {
    const validLimit = validateQueryLimit(limit, 50, 1000);
    const validOffset = validateQueryOffset(offset, 0);
    const res = await this.pg.query<PgExecutionRow>(
      `SELECT * FROM background_job_executions
       WHERE job_id = $1
       ORDER BY attempt_number ASC
       LIMIT $2 OFFSET $3`,
      [jobId, validLimit, validOffset]
    );
    return res.rows.map(mapPgExecutionRow);
  }

  public async saveMaintenanceReport(params: {
    readonly id?: string;
    readonly jobId?: string | null;
    readonly scheduleId?: string | null;
    readonly scopeType: MemoryScopeType;
    readonly scopeId: string;
    readonly requestedBy: string;
    readonly operations: readonly MemoryMaintenanceOperation[];
    readonly status: 'COMPLETED' | 'PARTIAL' | 'AWAITING_APPROVAL' | 'FAILED';
    readonly summary: MemoryMaintenanceReportSummary;
    readonly findings: readonly MemoryMaintenanceFinding[];
    readonly recommendations: readonly string[];
    readonly createdAt?: string;
  }): Promise<MemoryMaintenanceReport> {
    const id = params.id ?? randomUUID();
    const createdAt = toUtcIso(params.createdAt ?? new Date().toISOString());

    const res = await this.pg.query<PgMaintenanceReportRow>(
      `INSERT INTO memory_maintenance_reports (
         id, job_id, schedule_id, scope_type, scope_id, requested_by,
         operations_json, status, summary_json, findings_json, recommendations_json, created_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::timestamptz)
       RETURNING *`,
      [
        id,
        params.jobId ?? null,
        params.scheduleId ?? null,
        params.scopeType,
        params.scopeId,
        params.requestedBy,
        JSON.stringify(params.operations),
        params.status,
        JSON.stringify(params.summary),
        JSON.stringify(params.findings),
        JSON.stringify(params.recommendations),
        createdAt
      ]
    );
    return mapPgReportRow(res.rows[0]!);
  }

  public async getMaintenanceReportById(id: string): Promise<MemoryMaintenanceReport | null> {
    const res = await this.pg.query<PgMaintenanceReportRow>(
      `SELECT * FROM memory_maintenance_reports WHERE id = $1 LIMIT 1`,
      [id]
    );
    return res.rows[0] ? mapPgReportRow(res.rows[0]) : null;
  }

  public async listMaintenanceReports(filter: ListMaintenanceReportsFilter = {}): Promise<MemoryMaintenanceReport[]> {
    const limit = validateQueryLimit(filter.limit, 50, 1000);
    const offset = validateQueryOffset(filter.offset, 0);
    const clauses: string[] = [];
    const args: Array<string | number> = [];

    if (filter.scopeType) {
      args.push(filter.scopeType);
      clauses.push(`scope_type = $${args.length}`);
    }
    if (filter.scopeId) {
      args.push(filter.scopeId);
      clauses.push(`scope_id = $${args.length}`);
    }
    if (filter.jobId) {
      args.push(filter.jobId);
      clauses.push(`job_id = $${args.length}`);
    }
    if (filter.scheduleId) {
      args.push(filter.scheduleId);
      clauses.push(`schedule_id = $${args.length}`);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    args.push(limit, offset);
    const res = await this.pg.query<PgMaintenanceReportRow>(
      `SELECT * FROM memory_maintenance_reports ${where}
       ORDER BY created_at DESC
       LIMIT $${args.length - 1} OFFSET $${args.length}`,
      args
    );
    return res.rows.map(mapPgReportRow);
  }
}
