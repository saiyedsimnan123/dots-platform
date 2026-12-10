/**
 * Next-Generation Dots AI Platform - Persistent Background Job & Maintenance Report Repository
 * Phase 5A: Intelligent Background Agent & Scheduling Architecture
 *
 * Implements ACID-compliant persistence for:
 * - background_jobs (full PENDING -> SCHEDULED -> RUNNING -> COMPLETED / RETRYING / FAILED / PAUSED / CANCELLED lifecycle)
 * - background_job_executions (per-attempt execution history)
 * - memory_maintenance_reports (persistent intelligent memory maintenance telemetry & recommendations)
 */

import { randomUUID } from 'node:crypto';
import type { DatabaseManager } from './db.ts';
import { SqliteLeaseAdapter, WorkerLeaseRepository } from './worker-lease-repository.ts';
import type { DistributedLeaseAdapter } from './lease-adapter.ts';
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
  MemoryScopeType,
  WorkerLease
} from '../domain/types.ts';
import {
  BackgroundJobConflictError,
  BackgroundJobNotFoundError,
  LeaseFencingError,
  ValidationError
} from '../domain/errors.ts';
import { BackgroundJobStateMachine } from '../domain/state-machine.ts';

interface BackgroundJobDbRow {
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
  scheduled_for: string;
  next_attempt_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  paused_reason: string | null;
  requires_approval: number;
  approval_status: string;
  approved_by: string | null;
  approved_at: string | null;
  attempt_count: number;
  max_retries: number;
  base_retry_delay_ms: number;
  max_retry_delay_ms: number;
  execution_timeout_ms: number;
  failure_category: string | null;
  last_error: string | null;
  dead_lettered: number;
  dead_lettered_at: string | null;
  worker_id: string | null;
  lease_token: string | null;
  fencing_token: number;
  lease_expires_at: string | null;
  lease_renewed_at: string | null;
  remediation_proposal_id: string | null;
  payload_json: string | null;
  result_json: string | null;
  created_at: string;
  updated_at: string;
}

interface BackgroundJobExecutionDbRow {
  id: string;
  job_id: string;
  attempt_number: number;
  worker_id: string;
  status: string;
  task_id: string | null;
  failure_category: string | null;
  error_summary: string | null;
  result_summary_json: string | null;
  started_at: string;
  completed_at: string | null;
  duration_ms: number | null;
  created_at: string;
}

interface MemoryMaintenanceReportDbRow {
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
  created_at: string;
}

export interface PersistBackgroundJobParams {
  readonly id?: string;
  readonly name: string;
  readonly jobKind: BackgroundJobKind;
  readonly goal: string;
  readonly status: BackgroundJobStatus;
  readonly priority: number;
  readonly scheduleId?: string | null;
  readonly occurrenceId?: string | null;
  readonly taskId?: string | null;
  readonly scopeType: MemoryScopeType;
  readonly scopeId: string;
  readonly createdBy: string;
  readonly ownerPrincipalId?: string | null;
  readonly callerRole: BackgroundJobCallerRole;
  readonly idempotencyKey?: string | null;
  readonly timezone: string;
  readonly scheduledFor: string;
  readonly nextAttemptAt: string | null;
  readonly pausedReason?: string | null;
  readonly requiresApproval: boolean;
  readonly approvalStatus: BackgroundJobApprovalStatus;
  readonly maxRetries: number;
  readonly baseRetryDelayMs: number;
  readonly maxRetryDelayMs: number;
  readonly executionTimeoutMs: number;
  readonly remediationProposalId?: string | null;
  readonly payloadJson: string | null;
  readonly createdAt?: string;
}

export interface JobLeaseCredentials {
  readonly workerId: string;
  readonly leaseToken: string;
  readonly fencingToken: number;
}

export interface ClaimedBackgroundJob {
  readonly job: BackgroundJob;
  readonly execution: BackgroundJobExecution;
  readonly lease: WorkerLease;
}

export interface TryClaimJobOptions {
  readonly leaseDurationMs?: number;
  readonly maxGlobalConcurrent?: number;
}

export class BackgroundJobRepository {
  public readonly db: DatabaseManager;
  public readonly leaseRepo: WorkerLeaseRepository;
  public readonly leaseAdapter: DistributedLeaseAdapter;

  constructor(
    db: DatabaseManager,
    leaseRepo?: WorkerLeaseRepository,
    leaseAdapter?: DistributedLeaseAdapter
  ) {
    this.db = db;
    this.leaseRepo = leaseRepo ?? new WorkerLeaseRepository(db);
    this.leaseAdapter = leaseAdapter ?? new SqliteLeaseAdapter(this.leaseRepo);
  }

  public createJob(params: PersistBackgroundJobParams): BackgroundJob {
    const id = params.id ?? randomUUID();
    const now = params.createdAt ?? new Date().toISOString();

    this.db.prepare(`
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
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, NULL, NULL, 0, ?, ?, ?, ?, NULL, NULL, 0, NULL, NULL, NULL, 0, NULL, NULL, ?, ?, NULL, ?, ?)
    `).run(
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
      params.scheduledFor,
      params.nextAttemptAt,
      params.pausedReason ?? null,
      params.requiresApproval ? 1 : 0,
      params.approvalStatus,
      params.maxRetries,
      params.baseRetryDelayMs,
      params.maxRetryDelayMs,
      params.executionTimeoutMs,
      params.remediationProposalId ?? null,
      params.payloadJson,
      now,
      now
    );

    return this.getJobById(id)!;
  }

  public getJobById(id: string): BackgroundJob | null {
    const row = this.db.prepare('SELECT * FROM background_jobs WHERE id = ?').get(id) as unknown as BackgroundJobDbRow | undefined;
    return row ? this.mapJobRow(row) : null;
  }

  public getActiveOrCompletedJobByIdempotencyKey(
    scopeType: MemoryScopeType,
    scopeId: string,
    idempotencyKey: string
  ): BackgroundJob | null {
    const row = this.db.prepare(`
      SELECT * FROM background_jobs
      WHERE scope_type = ?
        AND scope_id = ?
        AND idempotency_key = ?
        AND status != 'CANCELLED'
      LIMIT 1
    `).get(scopeType, scopeId, idempotencyKey) as unknown as BackgroundJobDbRow | undefined;
    return row ? this.mapJobRow(row) : null;
  }

  public listJobs(filter: ListBackgroundJobsFilter = {}): BackgroundJob[] {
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
    if (filter.scheduleId) {
      clauses.push('schedule_id = ?');
      args.push(filter.scheduleId);
    }
    if (filter.deadLettered !== undefined) {
      clauses.push('dead_lettered = ?');
      args.push(filter.deadLettered ? 1 : 0);
    }
    if (filter.approvalStatus) {
      clauses.push('approval_status = ?');
      args.push(filter.approvalStatus);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const sql = `SELECT * FROM background_jobs ${where} ORDER BY priority DESC, created_at DESC LIMIT ? OFFSET ?`;
    args.push(limit, offset);

    const rows = this.db.prepare(sql).all(...args) as unknown as BackgroundJobDbRow[];
    return rows.map((r) => this.mapJobRow(r));
  }

  /**
   * Transitions due PENDING jobs whose scheduled_for <= nowIso into SCHEDULED.
   */
  public promoteDuePendingJobs(nowIso: string): BackgroundJob[] {
    return this.db.transaction(() => {
      const rows = this.db.prepare(`
        SELECT * FROM background_jobs
        WHERE status = 'PENDING'
          AND scheduled_for <= ?
          AND (requires_approval = 0 OR approval_status = 'APPROVED')
        ORDER BY priority DESC, scheduled_for ASC, created_at ASC
      `).all(nowIso) as unknown as BackgroundJobDbRow[];

      const promoted: BackgroundJob[] = [];
      for (const row of rows) {
        this.db.prepare(`
          UPDATE background_jobs
          SET status = 'SCHEDULED',
              next_attempt_at = COALESCE(next_attempt_at, scheduled_for),
              updated_at = ?
          WHERE id = ? AND status = 'PENDING'
        `).run(nowIso, row.id);
        promoted.push(this.getJobById(row.id)!);
      }
      return promoted;
    });
  }

  /**
   * Reclaims expired RUNNING job leases across all processes without touching unexpired live leases.
   */
  public reclaimExpiredJobLeases(nowIso: string = new Date().toISOString()): BackgroundJob[] {
    return this.db.transaction(() => {
      this.leaseRepo.reclaimExpiredLeases(nowIso, 'BACKGROUND_JOB');
      return this.recoverExpiredRunningJobsSync(nowIso);
    });
  }

  public async reclaimExpiredJobLeasesWithAdapter(
    nowIso: string = new Date().toISOString()
  ): Promise<BackgroundJob[]> {
    if (this.leaseAdapter.isLocalSqlite) {
      return this.reclaimExpiredJobLeases(nowIso);
    }
    await this.leaseAdapter.reclaimExpiredLeases(nowIso, 'BACKGROUND_JOB');
    return this.db.transaction(() => this.recoverExpiredRunningJobsSync(nowIso));
  }

  private recoverExpiredRunningJobsSync(nowIso: string): BackgroundJob[] {
    const expiredRunning = this.db.prepare(`
      SELECT * FROM background_jobs
      WHERE status = 'RUNNING'
        AND lease_expires_at IS NOT NULL
        AND lease_expires_at <= ?
      ORDER BY updated_at ASC
    `).all(nowIso) as unknown as BackgroundJobDbRow[];

    const recovered: BackgroundJob[] = [];
    for (const row of expiredRunning) {
      const runningExec = this.getLatestRunningExecution(row.id);
      const execId = runningExec?.id ?? null;

      if (row.attempt_count <= row.max_retries) {
        this.db.prepare(`
          UPDATE background_jobs
          SET status = 'RETRYING',
              worker_id = NULL,
              lease_token = NULL,
              lease_expires_at = NULL,
              lease_renewed_at = NULL,
              next_attempt_at = ?,
              failure_category = 'CRASH_INTERRUPTED',
              last_error = 'Worker lease expired before completion; reclaimed for retry.',
              updated_at = ?
          WHERE id = ? AND status = 'RUNNING'
        `).run(nowIso, nowIso, row.id);
        if (execId) {
          this.db.prepare(`
            UPDATE background_job_executions
            SET status = 'TIMED_OUT',
                failure_category = 'CRASH_INTERRUPTED',
                error_summary = 'Worker lease expired before completion.',
                completed_at = ?
            WHERE id = ?
          `).run(nowIso, execId);
        }
      } else {
        this.db.prepare(`
          UPDATE background_jobs
          SET status = 'FAILED',
              worker_id = NULL,
              lease_token = NULL,
              lease_expires_at = NULL,
              lease_renewed_at = NULL,
              next_attempt_at = NULL,
              completed_at = ?,
              failure_category = 'CRASH_INTERRUPTED',
              last_error = 'Worker lease expired and max retries exhausted; moved to dead-letter queue.',
              dead_lettered = 1,
              dead_lettered_at = ?,
              updated_at = ?
          WHERE id = ? AND status = 'RUNNING'
        `).run(nowIso, nowIso, nowIso, row.id);
        if (execId) {
          this.db.prepare(`
            UPDATE background_job_executions
            SET status = 'TIMED_OUT',
                failure_category = 'CRASH_INTERRUPTED',
                error_summary = 'Worker lease expired and retries exhausted.',
                completed_at = ?
            WHERE id = ?
          `).run(nowIso, execId);
        }
      }
      recovered.push(this.getJobById(row.id)!);
    }

    return recovered;
  }

  /**
   * Atomically claims the highest-priority due job in SCHEDULED or RETRYING status,
   * enforces cross-process concurrency limits, acquires a fenced WorkerLease,
   * increments attempt_count, and creates a RUNNING execution record.
   */
  public tryClaimNextJob(
    workerId: string,
    nowIso: string,
    options: TryClaimJobOptions = {}
  ): ClaimedBackgroundJob | null {
    const leaseDurationMs = Math.max(50, options.leaseDurationMs ?? 30_000);

    return this.db.transaction(() => {
      // 1. Reclaim any expired leases first so crashed workers never hold permanent locks
      this.reclaimExpiredJobLeases(nowIso);

      // 2. Enforce cross-process global concurrency ceiling via persistent active leases
      if (options.maxGlobalConcurrent !== undefined) {
        const activeCount = this.leaseRepo.countActiveLeases(nowIso, 'BACKGROUND_JOB');
        if (activeCount >= options.maxGlobalConcurrent) {
          return null;
        }
      }

      const candidate = this.db.prepare(`
        SELECT j.* FROM background_jobs j
        WHERE j.status IN ('SCHEDULED', 'RETRYING')
          AND j.next_attempt_at IS NOT NULL
          AND j.next_attempt_at <= ?
          AND (j.requires_approval = 0 OR j.approval_status = 'APPROVED')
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
        LIMIT 1
      `).get(nowIso) as unknown as BackgroundJobDbRow | undefined;

      if (!candidate) {
        return null;
      }

      const leaseResult = this.leaseRepo.acquireLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: candidate.id,
        workerId,
        leaseDurationMs,
        nowIso,
        metadata: {
          scopeType: candidate.scope_type,
          scopeId: candidate.scope_id,
          jobKind: candidate.job_kind
        }
      });

      if (!leaseResult.acquired) {
        return null;
      }

      const lease = leaseResult.lease;
      const nextAttempt = candidate.attempt_count + 1;
      const upd = this.db.prepare(`
        UPDATE background_jobs
        SET status = 'RUNNING',
            worker_id = ?,
            lease_token = ?,
            fencing_token = ?,
            lease_expires_at = ?,
            lease_renewed_at = ?,
            attempt_count = ?,
            started_at = COALESCE(started_at, ?),
            updated_at = ?
        WHERE id = ? AND status IN ('SCHEDULED', 'RETRYING')
      `).run(
        workerId,
        lease.leaseToken,
        lease.fencingToken,
        lease.expiresAt,
        lease.renewedAt,
        nextAttempt,
        nowIso,
        nowIso,
        candidate.id
      );

      if (upd.changes === 0) {
        this.leaseRepo.releaseLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: candidate.id,
          workerId,
          leaseToken: lease.leaseToken,
          fencingToken: lease.fencingToken,
          nowIso
        });
        return null;
      }

      const execId = randomUUID();
      this.db.prepare(`
        INSERT INTO background_job_executions (
          id, job_id, attempt_number, worker_id, status, task_id,
          failure_category, error_summary, result_summary_json,
          started_at, completed_at, duration_ms, created_at
        ) VALUES (?, ?, ?, ?, 'RUNNING', ?, NULL, NULL, NULL, ?, NULL, NULL, ?)
      `).run(
        execId,
        candidate.id,
        nextAttempt,
        workerId,
        candidate.task_id ?? null,
        nowIso,
        nowIso
      );

      return {
        job: this.getJobById(candidate.id)!,
        execution: this.getExecutionById(execId)!,
        lease
      };
    });
  }

  public renewJobLease(
    jobId: string,
    lease: JobLeaseCredentials,
    leaseDurationMs: number,
    nowIso: string = new Date().toISOString()
  ): { readonly renewed: boolean; readonly reason?: string; readonly expiresAt?: string } {
    return this.db.transaction(() => {
      const res = this.leaseRepo.renewLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: jobId,
        workerId: lease.workerId,
        leaseToken: lease.leaseToken,
        fencingToken: lease.fencingToken,
        leaseDurationMs,
        nowIso
      });
      if (!res.renewed) {
        return { renewed: false, reason: res.reason };
      }

      const upd = this.db.prepare(`
        UPDATE background_jobs
        SET lease_expires_at = ?, lease_renewed_at = ?, updated_at = ?
        WHERE id = ? AND status = 'RUNNING' AND lease_token = ? AND fencing_token = ?
      `).run(res.lease.expiresAt, nowIso, nowIso, jobId, lease.leaseToken, lease.fencingToken);

      if (Number(upd.changes) === 0) {
        return { renewed: false, reason: 'STALE_TOKEN' };
      }
      return { renewed: true, expiresAt: res.lease.expiresAt };
    });
  }

  private assertJobFencingAndRelease(
    jobId: string,
    job: BackgroundJob,
    lease: JobLeaseCredentials | undefined,
    nowIso: string
  ): void {
    if (lease) {
      this.leaseRepo.assertValidLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: jobId,
        workerId: lease.workerId,
        leaseToken: lease.leaseToken,
        fencingToken: lease.fencingToken,
        nowIso
      });
      if (job.leaseToken !== lease.leaseToken || (job.fencingToken ?? 0) !== lease.fencingToken) {
        throw new LeaseFencingError(
          `Stale worker fencing credentials on job '${jobId}'.`,
          jobId,
          { expectedFencing: job.fencingToken, providedFencing: lease.fencingToken }
        );
      }
      this.leaseRepo.releaseLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: jobId,
        workerId: lease.workerId,
        leaseToken: lease.leaseToken,
        fencingToken: lease.fencingToken,
        nowIso
      });
    } else if (job.leaseToken) {
      this.leaseRepo.releaseLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: jobId,
        workerId: job.workerId ?? '',
        leaseToken: job.leaseToken,
        fencingToken: job.fencingToken ?? 0,
        nowIso
      });
    }
  }

  public async tryClaimNextJobWithAdapter(
    workerId: string,
    nowIso: string,
    options: TryClaimJobOptions = {}
  ): Promise<ClaimedBackgroundJob | null> {
    if (this.leaseAdapter.isLocalSqlite) {
      return this.tryClaimNextJob(workerId, nowIso, options);
    }

    const leaseDurationMs = Math.max(50, options.leaseDurationMs ?? 30_000);
    await this.reclaimExpiredJobLeasesWithAdapter(nowIso);

    if (options.maxGlobalConcurrent !== undefined) {
      const activeCount = await this.leaseAdapter.countActiveLeases(nowIso, 'BACKGROUND_JOB');
      if (activeCount >= options.maxGlobalConcurrent) {
        return null;
      }
    }

    const candidates = this.db.prepare(`
      SELECT j.* FROM background_jobs j
      WHERE j.status IN ('SCHEDULED', 'RETRYING')
        AND j.next_attempt_at IS NOT NULL
        AND j.next_attempt_at <= ?
        AND (j.requires_approval = 0 OR j.approval_status = 'APPROVED')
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
      LIMIT 5
    `).all(nowIso) as unknown as BackgroundJobDbRow[];

    for (const candidate of candidates) {
      const leaseResult = await this.leaseAdapter.acquireLease({
        resourceType: 'BACKGROUND_JOB',
        resourceId: candidate.id,
        workerId,
        leaseDurationMs,
        nowIso,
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
      const claimedTx = this.db.transaction((): ClaimedBackgroundJob | null => {
        const current = this.db.prepare(
          'SELECT attempt_count, task_id FROM background_jobs WHERE id = ? AND status IN (\'SCHEDULED\', \'RETRYING\')'
        ).get(candidate.id) as { attempt_count: number; task_id: string | null } | undefined;
        if (!current) {
          return null;
        }
        const nextAttempt = current.attempt_count + 1;
        const upd = this.db.prepare(`
          UPDATE background_jobs
          SET status = 'RUNNING',
              worker_id = ?,
              lease_token = ?,
              fencing_token = ?,
              lease_expires_at = ?,
              lease_renewed_at = ?,
              attempt_count = ?,
              started_at = COALESCE(started_at, ?),
              updated_at = ?
          WHERE id = ? AND status IN ('SCHEDULED', 'RETRYING')
        `).run(
          workerId,
          lease.leaseToken,
          lease.fencingToken,
          lease.expiresAt,
          lease.renewedAt,
          nextAttempt,
          nowIso,
          nowIso,
          candidate.id
        );
        if (upd.changes === 0) {
          return null;
        }
        const execId = randomUUID();
        this.db.prepare(`
          INSERT INTO background_job_executions (
            id, job_id, attempt_number, worker_id, status, task_id,
            failure_category, error_summary, result_summary_json,
            started_at, completed_at, duration_ms, created_at
          ) VALUES (?, ?, ?, ?, 'RUNNING', ?, NULL, NULL, NULL, ?, NULL, NULL, ?)
        `).run(
          execId,
          candidate.id,
          nextAttempt,
          workerId,
          current.task_id ?? null,
          nowIso,
          nowIso
        );
        return {
          job: this.getJobById(candidate.id)!,
          execution: this.getExecutionById(execId)!,
          lease
        };
      });

      if (!claimedTx) {
        await this.leaseAdapter.releaseLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: candidate.id,
          workerId,
          leaseToken: lease.leaseToken,
          fencingToken: lease.fencingToken,
          nowIso
        });
        continue;
      }

      return claimedTx;
    }

    return null;
  }

  public async renewJobLeaseWithAdapter(
    jobId: string,
    lease: JobLeaseCredentials,
    leaseDurationMs: number,
    nowIso: string = new Date().toISOString()
  ): Promise<{ readonly renewed: boolean; readonly reason?: string; readonly expiresAt?: string }> {
    if (this.leaseAdapter.isLocalSqlite) {
      return this.renewJobLease(jobId, lease, leaseDurationMs, nowIso);
    }
    const res = await this.leaseAdapter.renewLease({
      resourceType: 'BACKGROUND_JOB',
      resourceId: jobId,
      workerId: lease.workerId,
      leaseToken: lease.leaseToken,
      fencingToken: lease.fencingToken,
      leaseDurationMs,
      nowIso
    });
    if (!res.renewed) {
      return { renewed: false, reason: res.reason };
    }
    const upd = this.db.prepare(`
      UPDATE background_jobs
      SET lease_expires_at = ?, lease_renewed_at = ?, updated_at = ?
      WHERE id = ? AND status = 'RUNNING' AND lease_token = ? AND fencing_token = ?
    `).run(res.lease.expiresAt, nowIso, nowIso, jobId, lease.leaseToken, lease.fencingToken);
    if (Number(upd.changes) === 0) {
      return { renewed: false, reason: 'STALE_TOKEN' };
    }
    return { renewed: true, expiresAt: res.lease.expiresAt };
  }

  private async verifyJobLeaseWithAdapter(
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
      throw new LeaseFencingError(
        `Stale worker fencing credentials on job '${jobId}'.`,
        jobId,
        { expectedFencing: job.fencingToken, providedFencing: lease.fencingToken }
      );
    }
  }

  private async releaseJobLeaseWithAdapter(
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

  public async completeJobSuccessWithAdapter(
    jobId: string,
    executionId: string,
    resultJson: string | null,
    nowIso: string,
    lease?: JobLeaseCredentials
  ): Promise<BackgroundJob> {
    if (this.leaseAdapter.isLocalSqlite) {
      return this.completeJobSuccess(jobId, executionId, resultJson, nowIso, lease);
    }
    const existing = this.getJobById(jobId);
    if (!existing) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    await this.verifyJobLeaseWithAdapter(jobId, existing, lease, nowIso);
    const updated = this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      if (lease && (job.leaseToken !== lease.leaseToken || (job.fencingToken ?? 0) !== lease.fencingToken)) {
        throw new LeaseFencingError(`Stale worker fencing credentials on job '${jobId}'.`, jobId);
      }
      BackgroundJobStateMachine.assertCanTransition(job.status, 'COMPLETED', jobId);
      const exec = this.getExecutionById(executionId);
      const durationMs = exec ? Math.max(0, new Date(nowIso).getTime() - new Date(exec.startedAt).getTime()) : null;
      this.db.prepare(`
        UPDATE background_jobs
        SET status = 'COMPLETED',
            worker_id = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_renewed_at = NULL,
            completed_at = ?,
            next_attempt_at = NULL,
            failure_category = NULL,
            last_error = NULL,
            result_json = ?,
            updated_at = ?
        WHERE id = ? AND status = 'RUNNING'
      `).run(nowIso, resultJson, nowIso, jobId);
      if (exec) {
        this.db.prepare(`
          UPDATE background_job_executions
          SET status = 'SUCCEEDED',
              result_summary_json = ?,
              completed_at = ?,
              duration_ms = ?
          WHERE id = ?
        `).run(resultJson, nowIso, durationMs, executionId);
      }
      return this.getJobById(jobId)!;
    });
    await this.releaseJobLeaseWithAdapter(jobId, existing, lease, nowIso);
    return updated;
  }

  public async scheduleJobRetryWithAdapter(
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
    if (this.leaseAdapter.isLocalSqlite) {
      return this.scheduleJobRetry(jobId, executionId, params);
    }
    const existing = this.getJobById(jobId);
    if (!existing) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    await this.verifyJobLeaseWithAdapter(jobId, existing, params.lease, params.nowIso);
    const updated = this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      if (params.lease && (job.leaseToken !== params.lease.leaseToken || (job.fencingToken ?? 0) !== params.lease.fencingToken)) {
        throw new LeaseFencingError(`Stale worker fencing credentials on job '${jobId}'.`, jobId);
      }
      BackgroundJobStateMachine.assertCanTransition(job.status, 'RETRYING', jobId);
      const exec = this.getExecutionById(executionId);
      const durationMs = exec ? Math.max(0, new Date(params.nowIso).getTime() - new Date(exec.startedAt).getTime()) : null;
      this.db.prepare(`
        UPDATE background_jobs
        SET status = 'RETRYING',
            worker_id = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_renewed_at = NULL,
            next_attempt_at = ?,
            failure_category = ?,
            last_error = ?,
            updated_at = ?
        WHERE id = ? AND status = 'RUNNING'
      `).run(params.nextAttemptAt, params.failureCategory, params.errorSummary, params.nowIso, jobId);
      if (exec) {
        this.db.prepare(`
          UPDATE background_job_executions
          SET status = ?,
              failure_category = ?,
              error_summary = ?,
              completed_at = ?,
              duration_ms = ?
          WHERE id = ?
        `).run(
          params.executionStatus ?? (params.failureCategory === 'TIMEOUT' ? 'TIMED_OUT' : 'FAILED'),
          params.failureCategory,
          params.errorSummary,
          params.nowIso,
          durationMs,
          executionId
        );
      }
      return this.getJobById(jobId)!;
    });
    await this.releaseJobLeaseWithAdapter(jobId, existing, params.lease, params.nowIso);
    return updated;
  }

  public async failJobPermanentlyWithAdapter(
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
    if (this.leaseAdapter.isLocalSqlite) {
      return this.failJobPermanently(jobId, executionId, params);
    }
    const existing = this.getJobById(jobId);
    if (!existing) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    await this.verifyJobLeaseWithAdapter(jobId, existing, params.lease, params.nowIso);
    const updated = this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      if (params.lease && (job.leaseToken !== params.lease.leaseToken || (job.fencingToken ?? 0) !== params.lease.fencingToken)) {
        throw new LeaseFencingError(`Stale worker fencing credentials on job '${jobId}'.`, jobId);
      }
      BackgroundJobStateMachine.assertCanTransition(job.status, 'FAILED', jobId);
      this.db.prepare(`
        UPDATE background_jobs
        SET status = 'FAILED',
            worker_id = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_renewed_at = NULL,
            next_attempt_at = NULL,
            completed_at = ?,
            failure_category = ?,
            last_error = ?,
            dead_lettered = ?,
            dead_lettered_at = ?,
            updated_at = ?
        WHERE id = ?
      `).run(
        params.nowIso,
        params.failureCategory,
        params.errorSummary,
        params.deadLetter ? 1 : 0,
        params.deadLetter ? params.nowIso : null,
        params.nowIso,
        jobId
      );
      if (executionId) {
        const exec = this.getExecutionById(executionId);
        const durationMs = exec ? Math.max(0, new Date(params.nowIso).getTime() - new Date(exec.startedAt).getTime()) : null;
        this.db.prepare(`
          UPDATE background_job_executions
          SET status = ?,
              failure_category = ?,
              error_summary = ?,
              completed_at = ?,
              duration_ms = ?
          WHERE id = ?
        `).run(
          params.executionStatus ?? (params.failureCategory === 'TIMEOUT' ? 'TIMED_OUT' : 'FAILED'),
          params.failureCategory,
          params.errorSummary,
          params.nowIso,
          durationMs,
          executionId
        );
      }
      return this.getJobById(jobId)!;
    });
    await this.releaseJobLeaseWithAdapter(jobId, existing, params.lease, params.nowIso);
    return updated;
  }

  public async pauseJobWithAdapter(
    jobId: string,
    reason: string,
    executionId: string | null = null,
    executionStatus: BackgroundJobExecutionStatus = 'AWAITING_APPROVAL',
    nowIso: string = new Date().toISOString(),
    lease?: JobLeaseCredentials
  ): Promise<BackgroundJob> {
    if (this.leaseAdapter.isLocalSqlite) {
      return this.pauseJob(jobId, reason, executionId, executionStatus, nowIso, lease);
    }
    const existing = this.getJobById(jobId);
    if (!existing) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    if (existing.status === 'PAUSED') {
      return existing;
    }
    await this.verifyJobLeaseWithAdapter(jobId, existing, lease, nowIso);
    const updated = this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      if (job.status === 'PAUSED') {
        return job;
      }
      if (lease && (job.leaseToken !== lease.leaseToken || (job.fencingToken ?? 0) !== lease.fencingToken)) {
        throw new LeaseFencingError(`Stale worker fencing credentials on job '${jobId}'.`, jobId);
      }
      BackgroundJobStateMachine.assertCanTransition(job.status, 'PAUSED', jobId);
      this.db.prepare(`
        UPDATE background_jobs
        SET status = 'PAUSED',
            worker_id = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_renewed_at = NULL,
            paused_reason = ?,
            updated_at = ?
        WHERE id = ?
      `).run(reason, nowIso, jobId);
      if (executionId) {
        const exec = this.getExecutionById(executionId);
        const durationMs = exec ? Math.max(0, new Date(nowIso).getTime() - new Date(exec.startedAt).getTime()) : null;
        this.db.prepare(`
          UPDATE background_job_executions
          SET status = ?,
              completed_at = ?,
              duration_ms = ?
          WHERE id = ?
        `).run(executionStatus, nowIso, durationMs, executionId);
      }
      return this.getJobById(jobId)!;
    });
    await this.releaseJobLeaseWithAdapter(jobId, existing, lease, nowIso);
    return updated;
  }

  public updateJobTaskLink(jobId: string, taskId: string, executionId?: string, updatedAt?: string): void {
    const now = updatedAt ?? new Date().toISOString();
    this.db.transaction(() => {
      this.db.prepare('UPDATE background_jobs SET task_id = ?, updated_at = ? WHERE id = ?').run(taskId, now, jobId);
      if (executionId) {
        this.db.prepare('UPDATE background_job_executions SET task_id = ? WHERE id = ?').run(taskId, executionId);
      }
    });
  }

  public completeJobSuccess(
    jobId: string,
    executionId: string,
    resultJson: string | null,
    nowIso: string,
    lease?: JobLeaseCredentials
  ): BackgroundJob {
    return this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      this.assertJobFencingAndRelease(jobId, job, lease, nowIso);
      BackgroundJobStateMachine.assertCanTransition(job.status, 'COMPLETED', jobId);

      const exec = this.getExecutionById(executionId);
      const durationMs = exec ? Math.max(0, new Date(nowIso).getTime() - new Date(exec.startedAt).getTime()) : null;

      this.db.prepare(`
        UPDATE background_jobs
        SET status = 'COMPLETED',
            worker_id = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_renewed_at = NULL,
            completed_at = ?,
            next_attempt_at = NULL,
            failure_category = NULL,
            last_error = NULL,
            result_json = ?,
            updated_at = ?
        WHERE id = ? AND status = 'RUNNING'
      `).run(nowIso, resultJson, nowIso, jobId);

      if (exec) {
        this.db.prepare(`
          UPDATE background_job_executions
          SET status = 'SUCCEEDED',
              result_summary_json = ?,
              completed_at = ?,
              duration_ms = ?
          WHERE id = ?
        `).run(resultJson, nowIso, durationMs, executionId);
      }

      return this.getJobById(jobId)!;
    });
  }

  public scheduleJobRetry(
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
  ): BackgroundJob {
    return this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      this.assertJobFencingAndRelease(jobId, job, params.lease, params.nowIso);
      BackgroundJobStateMachine.assertCanTransition(job.status, 'RETRYING', jobId);

      const exec = this.getExecutionById(executionId);
      const durationMs = exec ? Math.max(0, new Date(params.nowIso).getTime() - new Date(exec.startedAt).getTime()) : null;

      this.db.prepare(`
        UPDATE background_jobs
        SET status = 'RETRYING',
            worker_id = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_renewed_at = NULL,
            next_attempt_at = ?,
            failure_category = ?,
            last_error = ?,
            updated_at = ?
        WHERE id = ? AND status = 'RUNNING'
      `).run(params.nextAttemptAt, params.failureCategory, params.errorSummary, params.nowIso, jobId);

      if (exec) {
        this.db.prepare(`
          UPDATE background_job_executions
          SET status = ?,
              failure_category = ?,
              error_summary = ?,
              completed_at = ?,
              duration_ms = ?
          WHERE id = ?
        `).run(
          params.executionStatus ?? (params.failureCategory === 'TIMEOUT' ? 'TIMED_OUT' : 'FAILED'),
          params.failureCategory,
          params.errorSummary,
          params.nowIso,
          durationMs,
          executionId
        );
      }

      return this.getJobById(jobId)!;
    });
  }

  public failJobPermanently(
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
  ): BackgroundJob {
    return this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      this.assertJobFencingAndRelease(jobId, job, params.lease, params.nowIso);
      BackgroundJobStateMachine.assertCanTransition(job.status, 'FAILED', jobId);

      this.db.prepare(`
        UPDATE background_jobs
        SET status = 'FAILED',
            worker_id = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_renewed_at = NULL,
            next_attempt_at = NULL,
            completed_at = ?,
            failure_category = ?,
            last_error = ?,
            dead_lettered = ?,
            dead_lettered_at = ?,
            updated_at = ?
        WHERE id = ?
      `).run(
        params.nowIso,
        params.failureCategory,
        params.errorSummary,
        params.deadLetter ? 1 : 0,
        params.deadLetter ? params.nowIso : null,
        params.nowIso,
        jobId
      );

      if (executionId) {
        const exec = this.getExecutionById(executionId);
        const durationMs = exec ? Math.max(0, new Date(params.nowIso).getTime() - new Date(exec.startedAt).getTime()) : null;
        this.db.prepare(`
          UPDATE background_job_executions
          SET status = ?,
              failure_category = ?,
              error_summary = ?,
              completed_at = ?,
              duration_ms = ?
          WHERE id = ?
        `).run(
          params.executionStatus ?? (params.failureCategory === 'TIMEOUT' ? 'TIMED_OUT' : 'FAILED'),
          params.failureCategory,
          params.errorSummary,
          params.nowIso,
          durationMs,
          executionId
        );
      }

      return this.getJobById(jobId)!;
    });
  }

  public pauseJob(
    jobId: string,
    reason: string,
    executionId: string | null = null,
    executionStatus: BackgroundJobExecutionStatus = 'AWAITING_APPROVAL',
    nowIso: string = new Date().toISOString(),
    lease?: JobLeaseCredentials
  ): BackgroundJob {
    return this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      if (job.status === 'PAUSED') {
        return job;
      }
      this.assertJobFencingAndRelease(jobId, job, lease, nowIso);
      BackgroundJobStateMachine.assertCanTransition(job.status, 'PAUSED', jobId);

      this.db.prepare(`
        UPDATE background_jobs
        SET status = 'PAUSED',
            worker_id = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_renewed_at = NULL,
            paused_reason = ?,
            updated_at = ?
        WHERE id = ?
      `).run(reason, nowIso, jobId);

      if (executionId) {
        const exec = this.getExecutionById(executionId);
        const durationMs = exec ? Math.max(0, new Date(nowIso).getTime() - new Date(exec.startedAt).getTime()) : null;
        this.db.prepare(`
          UPDATE background_job_executions
          SET status = ?,
              completed_at = ?,
              duration_ms = ?
          WHERE id = ?
        `).run(executionStatus, nowIso, durationMs, executionId);
      }

      return this.getJobById(jobId)!;
    });
  }

  public resumeJob(jobId: string, targetStatus: 'SCHEDULED' | 'PENDING' = 'SCHEDULED', nextAttemptAt?: string, nowIso: string = new Date().toISOString()): BackgroundJob {
    return this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      if (job.status !== 'PAUSED') {
        throw new BackgroundJobConflictError(
          `Cannot resume background job '${jobId}' from status '${job.status}'.`,
          jobId,
          { currentStatus: job.status }
        );
      }
      BackgroundJobStateMachine.assertCanTransition('PAUSED', targetStatus, jobId);

      const effectiveNext = targetStatus === 'SCHEDULED' ? (nextAttemptAt ?? nowIso) : null;
      this.db.prepare(`
        UPDATE background_jobs
        SET status = ?,
            paused_reason = NULL,
            next_attempt_at = ?,
            updated_at = ?
        WHERE id = ? AND status = 'PAUSED'
      `).run(targetStatus, effectiveNext, nowIso, jobId);

      return this.getJobById(jobId)!;
    });
  }

  public recordApprovalDecision(
    jobId: string,
    decision: 'APPROVED' | 'REJECTED',
    decidedBy: string,
    nowIso: string = new Date().toISOString()
  ): BackgroundJob {
    return this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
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
        const dueAt = new Date(job.scheduledFor).getTime() <= new Date(nowIso).getTime()
          ? nowIso
          : job.scheduledFor;
        this.db.prepare(`
          UPDATE background_jobs
          SET approval_status = 'APPROVED',
              approved_by = ?,
              approved_at = ?,
              status = CASE WHEN status = 'PAUSED' THEN 'SCHEDULED' ELSE status END,
              paused_reason = CASE WHEN status = 'PAUSED' THEN NULL ELSE paused_reason END,
              next_attempt_at = CASE WHEN status = 'PAUSED' THEN ? ELSE next_attempt_at END,
              updated_at = ?
          WHERE id = ?
        `).run(decidedBy, nowIso, dueAt, nowIso, jobId);
      } else {
        BackgroundJobStateMachine.assertCanTransition(job.status, 'FAILED', jobId);
        this.db.prepare(`
          UPDATE background_jobs
          SET approval_status = 'REJECTED',
              approved_by = ?,
              approved_at = ?,
              status = 'FAILED',
              paused_reason = 'Rejected by human approver',
              failure_category = 'APPROVAL_REJECTED',
              last_error = 'Action rejected during human approval review.',
              completed_at = ?,
              updated_at = ?
          WHERE id = ?
        `).run(decidedBy, nowIso, nowIso, nowIso, jobId);
      }

      return this.getJobById(jobId)!;
    });
  }

  public cancelJob(jobId: string, reason: string = 'Cancelled by caller', nowIso: string = new Date().toISOString()): BackgroundJob {
    return this.db.transaction(() => {
      const job = this.getJobById(jobId);
      if (!job) {
        throw new BackgroundJobNotFoundError(jobId);
      }
      if (job.status === 'CANCELLED') {
        return job;
      }
      BackgroundJobStateMachine.assertCanTransition(job.status, 'CANCELLED', jobId);

      if (job.leaseToken) {
        this.leaseRepo.releaseLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: jobId,
          workerId: job.workerId ?? '',
          leaseToken: job.leaseToken,
          fencingToken: job.fencingToken ?? 0,
          nowIso
        });
      }

      this.db.prepare(`
        UPDATE background_jobs
        SET status = 'CANCELLED',
            worker_id = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_renewed_at = NULL,
            paused_reason = ?,
            completed_at = ?,
            next_attempt_at = NULL,
            updated_at = ?
        WHERE id = ?
      `).run(reason, nowIso, nowIso, jobId);

      this.db.prepare(`
        UPDATE background_job_executions
        SET status = 'CANCELLED',
            error_summary = ?,
            completed_at = ?
        WHERE job_id = ? AND status = 'RUNNING'
      `).run(reason, nowIso, jobId);

      return this.getJobById(jobId)!;
    });
  }

  public listRunningJobs(): BackgroundJob[] {
    const rows = this.db.prepare(`
      SELECT * FROM background_jobs
      WHERE status = 'RUNNING'
      ORDER BY started_at ASC, created_at ASC
    `).all() as unknown as BackgroundJobDbRow[];
    return rows.map((r) => this.mapJobRow(r));
  }

  public getLatestRunningExecution(jobId: string): BackgroundJobExecution | null {
    const row = this.db.prepare(`
      SELECT * FROM background_job_executions
      WHERE job_id = ? AND status = 'RUNNING'
      ORDER BY attempt_number DESC
      LIMIT 1
    `).get(jobId) as unknown as BackgroundJobExecutionDbRow | undefined;
    return row ? this.mapExecutionRow(row) : null;
  }

  public getExecutionById(id: string): BackgroundJobExecution | null {
    const row = this.db.prepare('SELECT * FROM background_job_executions WHERE id = ?').get(id) as unknown as BackgroundJobExecutionDbRow | undefined;
    return row ? this.mapExecutionRow(row) : null;
  }

  public listExecutionsByJobId(jobId: string, limit: number = 50, offset: number = 0): BackgroundJobExecution[] {
    const rows = this.db.prepare(`
      SELECT * FROM background_job_executions
      WHERE job_id = ?
      ORDER BY attempt_number ASC
      LIMIT ? OFFSET ?
    `).all(jobId, limit, offset) as unknown as BackgroundJobExecutionDbRow[];
    return rows.map((r) => this.mapExecutionRow(r));
  }

  // --- Maintenance Reports ---

  public saveMaintenanceReport(params: {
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
  }): MemoryMaintenanceReport {
    const id = params.id ?? randomUUID();
    const createdAt = params.createdAt ?? new Date().toISOString();

    this.db.prepare(`
      INSERT INTO memory_maintenance_reports (
        id, job_id, schedule_id, scope_type, scope_id, requested_by,
        operations_json, status, summary_json, findings_json, recommendations_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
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
    );

    return this.getMaintenanceReportById(id)!;
  }

  public getMaintenanceReportById(id: string): MemoryMaintenanceReport | null {
    const row = this.db.prepare('SELECT * FROM memory_maintenance_reports WHERE id = ?').get(id) as unknown as MemoryMaintenanceReportDbRow | undefined;
    return row ? this.mapReportRow(row) : null;
  }

  public listMaintenanceReports(filter: ListMaintenanceReportsFilter = {}): MemoryMaintenanceReport[] {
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
    if (filter.jobId) {
      clauses.push('job_id = ?');
      args.push(filter.jobId);
    }
    if (filter.scheduleId) {
      clauses.push('schedule_id = ?');
      args.push(filter.scheduleId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db.prepare(
      `SELECT * FROM memory_maintenance_reports ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`
    ).all(...args, limit, offset) as unknown as MemoryMaintenanceReportDbRow[];
    return rows.map((r) => this.mapReportRow(r));
  }

  private mapJobRow(row: BackgroundJobDbRow): BackgroundJob {
    return {
      id: row.id,
      name: row.name,
      jobKind: row.job_kind as BackgroundJobKind,
      goal: row.goal,
      status: row.status as BackgroundJobStatus,
      priority: row.priority,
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
      scheduledFor: row.scheduled_for,
      nextAttemptAt: row.next_attempt_at,
      startedAt: row.started_at,
      completedAt: row.completed_at,
      pausedReason: row.paused_reason,
      requiresApproval: Boolean(row.requires_approval),
      approvalStatus: row.approval_status as BackgroundJobApprovalStatus,
      approvedBy: row.approved_by,
      approvedAt: row.approved_at,
      attemptCount: row.attempt_count,
      maxRetries: row.max_retries,
      baseRetryDelayMs: row.base_retry_delay_ms,
      maxRetryDelayMs: row.max_retry_delay_ms,
      executionTimeoutMs: row.execution_timeout_ms,
      failureCategory: row.failure_category as BackgroundJobFailureCategory | null,
      lastError: row.last_error,
      deadLettered: Boolean(row.dead_lettered),
      deadLetteredAt: row.dead_lettered_at,
      workerId: row.worker_id,
      leaseToken: row.lease_token ?? null,
      fencingToken: typeof row.fencing_token === 'number' ? row.fencing_token : 0,
      leaseExpiresAt: row.lease_expires_at ?? null,
      leaseRenewedAt: row.lease_renewed_at ?? null,
      remediationProposalId: row.remediation_proposal_id ?? null,
      payloadJson: row.payload_json,
      resultJson: row.result_json,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    };
  }

  private mapExecutionRow(row: BackgroundJobExecutionDbRow): BackgroundJobExecution {
    return {
      id: row.id,
      jobId: row.job_id,
      attemptNumber: row.attempt_number,
      workerId: row.worker_id,
      status: row.status as BackgroundJobExecutionStatus,
      taskId: row.task_id,
      failureCategory: row.failure_category as BackgroundJobFailureCategory | null,
      errorSummary: row.error_summary,
      resultSummaryJson: row.result_summary_json,
      startedAt: row.started_at,
      completedAt: row.completed_at,
      durationMs: row.duration_ms,
      createdAt: row.created_at
    };
  }

  private mapReportRow(row: MemoryMaintenanceReportDbRow): MemoryMaintenanceReport {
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
      createdAt: row.created_at
    };
  }
}

export function computeExponentialBackoffMs(
  attemptNumber: number,
  baseDelayMs: number,
  maxDelayMs: number
): number {
  const safeAttempt = Math.max(1, attemptNumber);
  const raw = baseDelayMs * Math.pow(2, safeAttempt - 1);
  return Math.min(Math.max(baseDelayMs, maxDelayMs), Math.floor(raw));
}

export function validateExecutionBudget(
  maxRetries: number,
  baseRetryDelayMs: number,
  maxRetryDelayMs: number,
  executionTimeoutMs: number
): void {
  if (!Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 20) {
    throw new ValidationError('maxRetries must be an integer between 0 and 20.');
  }
  if (!Number.isInteger(baseRetryDelayMs) || baseRetryDelayMs < 100 || baseRetryDelayMs > 3_600_000) {
    throw new ValidationError('baseRetryDelayMs must be an integer between 100 and 3600000.');
  }
  if (!Number.isInteger(maxRetryDelayMs) || maxRetryDelayMs < baseRetryDelayMs || maxRetryDelayMs > 86_400_000) {
    throw new ValidationError('maxRetryDelayMs must be >= baseRetryDelayMs and <= 86400000.');
  }
  if (!Number.isInteger(executionTimeoutMs) || executionTimeoutMs < 100 || executionTimeoutMs > 3_600_000) {
    throw new ValidationError('executionTimeoutMs must be an integer between 100 and 3600000.');
  }
}
