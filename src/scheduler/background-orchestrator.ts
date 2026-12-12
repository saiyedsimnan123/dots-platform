/**
 * Next-Generation Dots AI Platform - Background Agent Orchestrator
 * Phase 5A: Intelligent Background Agent & Scheduling Architecture
 *
 * Implements reliable lifecycle orchestration:
 * PENDING -> SCHEDULED -> RUNNING -> COMPLETED | RETRYING | FAILED | PAUSED | CANCELLED
 *
 * Guarantees:
 * - Controlled concurrent worker pool (configurable maxConcurrentWorkers).
 * - Atomic SQLite-enforced job claiming (prevents duplicate execution across workers).
 * - Idempotency key deduplication within scope.
 * - Priority-based ordering and exponential backoff retries with dead-letter handling.
 * - Execution timeout protection and crash-interruption restart recovery.
 * - Strict caller ownership, scope isolation, approval non-bypass, and non-escalation
 *   (background workers execute as scoped AGENT contexts locked to READ/WRITE — never APPROVE or DELETE).
 */

import { randomUUID } from 'node:crypto';
import type {
  BackgroundJob,
  BackgroundJobCallerRole,
  BackgroundJobExecution,
  BackgroundJobFailureCategory,
  BackgroundJobKind,
  BackgroundJobStatus,
  CallerContext,
  CreateBackgroundJobInput,
  ListBackgroundJobsFilter,
  ListWorkerLeasesFilter,
  MemoryMaintenanceConfig,
  ProactiveScanScheduleConfig,
  RemediationMaintenanceConfig,
  Task,
  WorkerLease
} from '../domain/types.ts';
import {
  BackgroundJobConflictError,
  BackgroundJobNotFoundError,
  LeaseFencingError,
  SecurityViolationError,
  ValidationError
} from '../domain/errors.ts';
import { TaskStateMachine } from '../domain/state-machine.ts';
import {
  BackgroundJobRepository,
  computeExponentialBackoffMs,
  validateExecutionBudget,
  type ClaimedBackgroundJob,
  type JobLeaseCredentials,
  type PersistBackgroundJobParams
} from '../storage/background-job-repository.ts';
import type { TaskRepository } from '../storage/task-repository.ts';
import type { AuditRepository } from '../storage/audit-repository.ts';
import type { TaskCoordinator } from '../orchestrator/coordinator.ts';
import type { AuthenticatedPrincipal, MemoryAuthorizer } from '../security/memory-authorizer.ts';
import { validateScope } from '../security/memory-authorizer.ts';
import type { HostMemoryAuthority } from '../security/host-authority.ts';
import type { OperationalLogger } from '../runtime/logger.ts';
import type { RuntimeEventBus } from '../runtime/event-bus.ts';
import type { DistributedLeaseAdapter } from '../storage/lease-adapter.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';
import { validateTimezone } from './cron.ts';
import {
  MemoryMaintenanceService,
  validateMaintenanceConfig
} from '../memory/memory-maintenance-service.ts';
import {
  MemoryRemediationService,
  validateProactiveScanConfig,
  validateRemediationMaintenanceConfig
} from '../memory/memory-remediation-service.ts';

const SYSTEM_BG_TASK_ID = '__system_background_orchestrator__';

export interface BackgroundJobCustomRunner {
  (ctx: {
    readonly job: BackgroundJob;
    readonly execution: BackgroundJobExecution;
    readonly agentCaller: CallerContext;
    readonly lease: JobLeaseCredentials;
    readonly signal: AbortSignal;
    readonly now: Date;
  }): Promise<Record<string, unknown> | void>;
}

export interface BackgroundAgentOrchestratorOptions {
  readonly backgroundJobRepo: BackgroundJobRepository;
  readonly taskRepo: TaskRepository;
  readonly auditRepo: AuditRepository;
  readonly coordinator: TaskCoordinator;
  readonly authorizer: MemoryAuthorizer;
  readonly hostAuthority: HostMemoryAuthority;
  readonly leaseAdapter?: DistributedLeaseAdapter;
  readonly maintenanceService?: MemoryMaintenanceService;
  readonly remediationService?: MemoryRemediationService;
  readonly customRunners?: ReadonlyMap<string, BackgroundJobCustomRunner>;
  readonly logger?: OperationalLogger;
  readonly eventBus?: RuntimeEventBus;
  readonly maxConcurrentWorkers?: number;
  readonly pollIntervalMs?: number;
  readonly leaseDurationMs?: number;
  readonly leaseRenewIntervalMs?: number;
  readonly workerIdPrefix?: string;
  readonly defaultMaxRetries?: number;
  readonly defaultBaseRetryDelayMs?: number;
  readonly defaultMaxRetryDelayMs?: number;
  readonly defaultExecutionTimeoutMs?: number;
}

class JobTimeoutError extends Error {
  constructor(timeoutMs: number) {
    super(`Background job execution timed out after ${timeoutMs}ms.`);
    this.name = 'JobTimeoutError';
  }
}

class LeaseLostError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LeaseLostError';
  }
}

function parseIsoUtc(value: unknown, fieldName: string): Date {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new ValidationError(`${fieldName} must be a non-empty ISO 8601 UTC timestamp.`);
  }
  const parsed = new Date(value);
  if (isNaN(parsed.getTime()) || !value.endsWith('Z')) {
    throw new ValidationError(`${fieldName} must be a valid ISO 8601 UTC timestamp ending with 'Z'.`);
  }
  return parsed;
}

function deriveCallerRole(caller: CallerContext): BackgroundJobCallerRole {
  const perms = caller.permissions instanceof Set ? caller.permissions : new Set(caller.permissions);
  if (caller.actor === 'SYSTEM') return 'SYSTEM';
  if (caller.actor === 'AGENT') return 'AGENT';
  if (perms.has('APPROVE') && perms.has('DELETE')) return 'ADMIN';
  if (perms.has('WRITE')) return 'MEMBER';
  return 'VIEWER';
}

export function categorizeBackgroundFailure(err: unknown): {
  readonly category: BackgroundJobFailureCategory;
  readonly retryable: boolean;
  readonly message: string;
} {
  const rawMessage = err instanceof Error ? err.message : String(err);
  const message = defaultSecretScrubber.scrub(rawMessage);

  if (err instanceof JobTimeoutError || /\btimed?\s*out\b/i.test(rawMessage)) {
    return { category: 'TIMEOUT', retryable: true, message };
  }
  if (err instanceof LeaseFencingError || err instanceof LeaseLostError) {
    return { category: 'LEASE_LOST', retryable: false, message };
  }
  if (err instanceof Error && err.name === 'NonRetryableRemediationError') {
    const cat = (err as Error & { category?: string }).category;
    const mapped: BackgroundJobFailureCategory =
      cat === 'STALE_TARGET'
        ? 'STALE_TARGET'
        : cat === 'STALE_EVIDENCE'
          ? 'STALE_EVIDENCE'
          : 'VALIDATION';
    return { category: mapped, retryable: false, message };
  }
  if (err instanceof SecurityViolationError) {
    return { category: 'AUTHORIZATION', retryable: false, message };
  }
  if (err instanceof ValidationError) {
    return { category: 'VALIDATION', retryable: false, message };
  }
  if (/\b429\b|rate[-_\s]?limit|quota/i.test(rawMessage)) {
    return { category: 'RATE_LIMIT', retryable: true, message };
  }
  if (/\bnon[-_\s]?retryable\b|permanent/i.test(rawMessage)) {
    return { category: 'PERMANENT', retryable: false, message };
  }

  return { category: 'TRANSIENT', retryable: true, message };
}

export class BackgroundAgentOrchestrator {
  private readonly backgroundJobRepo: BackgroundJobRepository;
  private readonly taskRepo: TaskRepository;
  private readonly auditRepo: AuditRepository;
  private readonly coordinator: TaskCoordinator;
  private readonly authorizer: MemoryAuthorizer;
  private readonly hostAuthority: HostMemoryAuthority;
  private readonly leaseAdapter: DistributedLeaseAdapter;
  private readonly maintenanceService?: MemoryMaintenanceService;
  private readonly remediationService?: MemoryRemediationService;
  private readonly customRunners?: ReadonlyMap<string, BackgroundJobCustomRunner>;
  private readonly logger?: OperationalLogger;
  private readonly eventBus?: RuntimeEventBus;
  private readonly maxConcurrentWorkers: number;
  private readonly pollIntervalMs: number;
  private readonly leaseDurationMs: number;
  private readonly leaseRenewIntervalMs: number;
  private readonly workerIdPrefix: string;
  private readonly defaultMaxRetries: number;
  private readonly defaultBaseRetryDelayMs: number;
  private readonly defaultMaxRetryDelayMs: number;
  private readonly defaultExecutionTimeoutMs: number;

  private timer: ReturnType<typeof setInterval> | null = null;
  private isStarted: boolean = false;
  private isStopping: boolean = false;
  private activeTickPromise: Promise<void> | null = null;
  private readonly inFlightWorkers = new Set<Promise<void>>();
  private systemTaskInitialized: boolean = false;

  constructor(options: BackgroundAgentOrchestratorOptions) {
    if (options.backgroundJobRepo.isPostgres !== options.auditRepo.isPostgres) {
      throw new ValidationError(
        'BackgroundJobRepository and AuditRepository must use the same storage backend in BackgroundAgentOrchestrator.'
      );
    }
    if (options.backgroundJobRepo.isPostgres !== options.taskRepo.isPostgres) {
      throw new ValidationError(
        'BackgroundJobRepository and TaskRepository must use the same storage backend in BackgroundAgentOrchestrator.'
      );
    }
    this.backgroundJobRepo = options.backgroundJobRepo;
    this.taskRepo = options.taskRepo;
    this.auditRepo = options.auditRepo;
    this.coordinator = options.coordinator;
    this.authorizer = options.authorizer;
    this.hostAuthority = options.hostAuthority;
    this.leaseAdapter = options.leaseAdapter ?? options.backgroundJobRepo.leaseAdapter;
    this.maintenanceService = options.maintenanceService;
    this.remediationService = options.remediationService;
    this.customRunners = options.customRunners;
    this.logger = options.logger;
    this.eventBus = options.eventBus;
    this.maxConcurrentWorkers = Math.max(1, Math.min(32, options.maxConcurrentWorkers ?? 3));
    this.pollIntervalMs = Math.max(100, options.pollIntervalMs ?? 500);
    this.leaseDurationMs = Math.max(50, options.leaseDurationMs ?? 30_000);
    this.leaseRenewIntervalMs = Math.max(25, options.leaseRenewIntervalMs ?? Math.floor(this.leaseDurationMs / 3));
    this.workerIdPrefix = options.workerIdPrefix ?? `proc-${process.pid}`;
    this.defaultMaxRetries = options.defaultMaxRetries ?? 3;
    this.defaultBaseRetryDelayMs = options.defaultBaseRetryDelayMs ?? 1000;
    this.defaultMaxRetryDelayMs = options.defaultMaxRetryDelayMs ?? 60_000;
    this.defaultExecutionTimeoutMs = options.defaultExecutionTimeoutMs ?? 300_000;
  }

  public getConcurrency(): number {
    return this.maxConcurrentWorkers;
  }

  public async start(now: Date = new Date()): Promise<void> {
    if (this.isStarted) {
      return;
    }
    this.isStopping = false;
    this.isStarted = true;

    await this.ensureSystemTaskAsync();
    await this.recoverInterruptedJobs(now);

    this.timer = setInterval(() => {
      void this.tick();
    }, this.pollIntervalMs);
    this.timer.unref?.();

    this.logger?.info('background_orchestrator', 'started', {
      maxConcurrentWorkers: this.maxConcurrentWorkers,
      pollIntervalMs: this.pollIntervalMs
    });
  }

  public async stop(timeoutMs: number = 5000): Promise<void> {
    this.isStopping = true;
    this.isStarted = false;

    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }

    const waitWork = async (): Promise<void> => {
      if (this.activeTickPromise) {
        await this.activeTickPromise;
      }
      if (this.inFlightWorkers.size > 0) {
        await Promise.allSettled(Array.from(this.inFlightWorkers));
      }
    };

    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      waitWork(),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, Math.max(10, timeoutMs));
        timer.unref?.();
      })
    ]);
    if (timer) {
      clearTimeout(timer);
    }

    this.logger?.info('background_orchestrator', 'stopped');
  }

  // --- Job Management API ---

  public submitJob(
    caller: CallerContext,
    input: CreateBackgroundJobInput,
    options: { readonly now?: Date; readonly scheduleId?: string; readonly occurrenceId?: string } = {}
  ): BackgroundJob {
    const prep = this.prepareJobSubmission(caller, input, options);

    // Idempotency protection: return existing active/completed job in same scope if key already exists
    if (prep.idempotencyKey) {
      const existing = this.backgroundJobRepo.getActiveOrCompletedJobByIdempotencyKey(
        prep.verified.scope.scopeType,
        prep.verified.scope.scopeId,
        prep.idempotencyKey
      );
      if (existing) {
        return existing;
      }
    }

    const job = this.backgroundJobRepo.db.transaction(() => {
      if (prep.idempotencyKey) {
        const dup = this.backgroundJobRepo.getActiveOrCompletedJobByIdempotencyKey(
          prep.verified.scope.scopeType,
          prep.verified.scope.scopeId,
          prep.idempotencyKey
        );
        if (dup) {
          return dup;
        }
      }

      const created = this.backgroundJobRepo.createJob(prep.persistParams);
      this.recordCreatedJobAudits(prep.verified, created, prep.requiresApproval);
      return created;
    });

    this.emitJobUpdated(job);
    return job;
  }

  public async submitJobAsync(
    caller: CallerContext,
    input: CreateBackgroundJobInput,
    options: { readonly now?: Date; readonly scheduleId?: string; readonly occurrenceId?: string } = {}
  ): Promise<BackgroundJob> {
    await this.ensureSystemTaskAsync();
    const prep = this.prepareJobSubmission(caller, input, options);
    const { job, deduplicated } = await this.backgroundJobRepo.createJobIdempotentAsync(prep.persistParams);
    if (!deduplicated) {
      await this.recordCreatedJobAuditsAsync(prep.verified, job, prep.requiresApproval);
      await this.emitJobUpdatedAsync(job);
    }
    return job;
  }

  private prepareJobSubmission(
    caller: CallerContext,
    input: CreateBackgroundJobInput,
    options: { readonly now?: Date; readonly scheduleId?: string; readonly occurrenceId?: string } = {}
  ) {
    const verified = this.verifyCaller(caller, 'WRITE');

    if (!input || typeof input !== 'object') {
      throw new ValidationError('CreateBackgroundJobInput must be an object.');
    }
    if (!input.name || typeof input.name !== 'string' || input.name.trim() === '') {
      throw new ValidationError('Background job name must not be empty.');
    }
    if (!input.goal || typeof input.goal !== 'string' || input.goal.trim() === '') {
      throw new ValidationError('Background job goal must not be empty.');
    }

    const jobKind: BackgroundJobKind = input.jobKind ?? 'AGENT_TASK';
    if (
      jobKind !== 'AGENT_TASK' &&
      jobKind !== 'MEMORY_MAINTENANCE' &&
      jobKind !== 'MEMORY_REMEDIATION' &&
      jobKind !== 'PROACTIVE_REMEDIATION_SCAN' &&
      jobKind !== 'REMEDIATION_MAINTENANCE'
    ) {
      throw new ValidationError(`Unsupported background jobKind '${String(input.jobKind)}'.`);
    }

    const priority = input.priority ?? 50;
    if (!Number.isInteger(priority) || priority < 0 || priority > 100) {
      throw new ValidationError('Background job priority must be an integer between 0 and 100.');
    }

    const timezone = validateTimezone(input.timezone ?? 'UTC');
    const now = options.now ?? new Date();
    const nowIso = now.toISOString();
    const scheduledFor = input.scheduledFor !== undefined
      ? parseIsoUtc(input.scheduledFor, 'scheduledFor').toISOString()
      : nowIso;

    const maxRetries = input.maxRetries ?? this.defaultMaxRetries;
    const baseRetryDelayMs = input.baseRetryDelayMs ?? this.defaultBaseRetryDelayMs;
    const maxRetryDelayMs = input.maxRetryDelayMs ?? Math.max(baseRetryDelayMs, this.defaultMaxRetryDelayMs);
    const executionTimeoutMs = input.executionTimeoutMs ?? this.defaultExecutionTimeoutMs;
    validateExecutionBudget(maxRetries, baseRetryDelayMs, maxRetryDelayMs, executionTimeoutMs);

    const validatedMaintenance = jobKind === 'MEMORY_MAINTENANCE'
      ? validateMaintenanceConfig(input.maintenanceConfig)
      : undefined;
    const validatedScanConfig = jobKind === 'PROACTIVE_REMEDIATION_SCAN'
      ? validateProactiveScanConfig(input.payload?.proactiveScanConfig ?? input.payload)
      : undefined;
    const validatedRemMaintConfig = jobKind === 'REMEDIATION_MAINTENANCE'
      ? validateRemediationMaintenanceConfig(input.payload?.remediationMaintenanceConfig ?? input.payload)
      : undefined;

    const idempotencyKey = input.idempotencyKey !== undefined
      ? input.idempotencyKey.trim()
      : null;
    if (input.idempotencyKey !== undefined && idempotencyKey === '') {
      throw new ValidationError('idempotencyKey must be a non-empty string if provided.');
    }

    const requiresApproval = Boolean(
      input.requiresApproval ||
      validatedMaintenance?.proposeArchiveForStale
    );

    const isDueNow = new Date(scheduledFor).getTime() <= now.getTime();
    const initialStatus: BackgroundJobStatus = requiresApproval
      ? 'PAUSED'
      : isDueNow
        ? 'SCHEDULED'
        : 'PENDING';

    const payload = {
      ...(input.payload ?? {}),
      ...(validatedMaintenance ? { maintenanceConfig: validatedMaintenance } : {}),
      ...(validatedScanConfig ? { proactiveScanConfig: validatedScanConfig } : {}),
      ...(validatedRemMaintConfig ? { remediationMaintenanceConfig: validatedRemMaintConfig } : {})
    };

    const persistParams: PersistBackgroundJobParams = {
      id: input.id,
      name: input.name.trim(),
      jobKind,
      goal: input.goal.trim(),
      status: initialStatus,
      priority,
      scheduleId: options.scheduleId ?? null,
      occurrenceId: options.occurrenceId ?? null,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId,
      createdBy: verified.actor,
      ownerPrincipalId: verified.principalId ?? verified.actor,
      callerRole: deriveCallerRole(verified),
      idempotencyKey,
      timezone,
      scheduledFor,
      nextAttemptAt: initialStatus === 'SCHEDULED' ? scheduledFor : null,
      pausedReason: requiresApproval ? 'Awaiting human approval prior to execution.' : null,
      requiresApproval,
      approvalStatus: requiresApproval ? 'PENDING' : 'NOT_REQUIRED',
      maxRetries,
      baseRetryDelayMs,
      maxRetryDelayMs,
      executionTimeoutMs,
      payloadJson: Object.keys(payload).length > 0 ? JSON.stringify(payload) : null,
      createdAt: nowIso
    };

    return {
      verified,
      idempotencyKey,
      requiresApproval,
      persistParams
    };
  }

  private recordCreatedJobAudits(
    verified: CallerContext,
    created: BackgroundJob,
    requiresApproval: boolean
  ): void {
    this.appendAudit(
      'BACKGROUND_JOB_CREATED',
      verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER',
      {
        jobId: created.id,
        jobKind: created.jobKind,
        status: created.status,
        priority: created.priority,
        scopeType: created.scopeType,
        scopeId: created.scopeId,
        ownerPrincipalId: created.ownerPrincipalId,
        requiresApproval: created.requiresApproval,
        scheduledFor: created.scheduledFor
      },
      created.taskId ?? undefined
    );

    if (requiresApproval) {
      this.appendAudit(
        'BACKGROUND_JOB_APPROVAL_REQUESTED',
        'POLICY_ENGINE',
        {
          jobId: created.id,
          jobKind: created.jobKind,
          scopeType: created.scopeType,
          scopeId: created.scopeId,
          requestedBy: created.ownerPrincipalId
        },
        created.taskId ?? undefined
      );
    }
  }

  private async recordCreatedJobAuditsAsync(
    verified: CallerContext,
    created: BackgroundJob,
    requiresApproval: boolean
  ): Promise<void> {
    await this.appendAuditAsync(
      'BACKGROUND_JOB_CREATED',
      verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER',
      {
        jobId: created.id,
        jobKind: created.jobKind,
        status: created.status,
        priority: created.priority,
        scopeType: created.scopeType,
        scopeId: created.scopeId,
        ownerPrincipalId: created.ownerPrincipalId,
        requiresApproval: created.requiresApproval,
        scheduledFor: created.scheduledFor
      },
      created.taskId ?? undefined
    );

    if (requiresApproval) {
      await this.appendAuditAsync(
        'BACKGROUND_JOB_APPROVAL_REQUESTED',
        'POLICY_ENGINE',
        {
          jobId: created.id,
          jobKind: created.jobKind,
          scopeType: created.scopeType,
          scopeId: created.scopeId,
          requestedBy: created.ownerPrincipalId
        },
        created.taskId ?? undefined
      );
    }
  }

  public getJob(caller: CallerContext, jobId: string): BackgroundJob {
    const verified = this.verifyCaller(caller, 'READ');
    const job = this.backgroundJobRepo.getJobById(jobId);
    if (!job) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    this.assertJobScope(job, verified);
    return job;
  }

  public async getJobAsync(caller: CallerContext, jobId: string): Promise<BackgroundJob> {
    const verified = this.verifyCaller(caller, 'READ');
    const job = await this.backgroundJobRepo.getJobByIdAsync(jobId);
    if (!job) {
      throw new BackgroundJobNotFoundError(jobId);
    }
    this.assertJobScope(job, verified);
    return job;
  }

  public listJobs(caller: CallerContext, filter: ListBackgroundJobsFilter = {}): BackgroundJob[] {
    const verified = this.verifyListJobsScope(caller, filter);
    return this.backgroundJobRepo.listJobs({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  public async listJobsAsync(caller: CallerContext, filter: ListBackgroundJobsFilter = {}): Promise<BackgroundJob[]> {
    const verified = this.verifyListJobsScope(caller, filter);
    return await this.backgroundJobRepo.listJobsAsync({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  private verifyListJobsScope(caller: CallerContext, filter: ListBackgroundJobsFilter): CallerContext {
    const verified = this.verifyCaller(caller, 'READ');
    if (filter.scopeType && filter.scopeType !== verified.scope.scopeType) {
      throw new SecurityViolationError(
        `Requested scopeType '${filter.scopeType}' does not match caller scope.`,
        'BACKGROUND_JOB_SCOPE_MISMATCH'
      );
    }
    if (filter.scopeId && filter.scopeId !== verified.scope.scopeId) {
      throw new SecurityViolationError(
        `Requested scopeId '${filter.scopeId}' does not match caller scope.`,
        'BACKGROUND_JOB_SCOPE_MISMATCH'
      );
    }
    return verified;
  }

  public listExecutions(
    caller: CallerContext,
    jobId: string,
    limit: number = 50,
    offset: number = 0
  ): BackgroundJobExecution[] {
    this.getJob(caller, jobId);
    return this.backgroundJobRepo.listExecutionsByJobId(jobId, limit, offset);
  }

  public async listExecutionsAsync(
    caller: CallerContext,
    jobId: string,
    limit: number = 50,
    offset: number = 0
  ): Promise<BackgroundJobExecution[]> {
    await this.getJobAsync(caller, jobId);
    return await this.backgroundJobRepo.listExecutionsByJobIdAsync(jobId, limit, offset);
  }

  public listLeases(caller: CallerContext, filter: ListWorkerLeasesFilter = {}): WorkerLease[] {
    const verified = this.verifyCaller(caller, 'READ');
    const all = this.backgroundJobRepo.leaseRepo.listLeases({
      ...filter,
      limit: Math.max(1, Math.min(200, filter.limit ?? 100)),
      offset: filter.offset ?? 0
    });

    // Scope isolation: filter leases strictly to caller's authorized scope
    return this.filterLeasesByScope(all, verified);
  }

  public async listLeasesAsync(
    caller: CallerContext,
    filter: ListWorkerLeasesFilter = {}
  ): Promise<WorkerLease[]> {
    const verified = this.verifyCaller(caller, 'READ');
    const all = await this.leaseAdapter.listLeases({
      ...filter,
      limit: Math.max(1, Math.min(200, filter.limit ?? 100)),
      offset: filter.offset ?? 0
    });
    return await this.filterLeasesByScopeAsync(all, verified);
  }

  private async filterLeasesByScopeAsync(all: WorkerLease[], verified: CallerContext): Promise<WorkerLease[]> {
    const filtered: WorkerLease[] = [];
    for (const lease of all) {
      if (lease.metadataJson) {
        try {
          const meta = JSON.parse(lease.metadataJson) as Record<string, unknown>;
          if (meta.scopeType && meta.scopeId) {
            if (meta.scopeType === verified.scope.scopeType && meta.scopeId === verified.scope.scopeId) {
              filtered.push(lease);
            }
            continue;
          }
        } catch {
          // fall through to job lookup
        }
      }
      if (lease.resourceType === 'BACKGROUND_JOB') {
        const job = await this.backgroundJobRepo.getJobByIdAsync(lease.resourceId);
        if (job && job.scopeType === verified.scope.scopeType && job.scopeId === verified.scope.scopeId) {
          filtered.push(lease);
        }
        continue;
      }
      if (verified.scope.scopeType === 'GLOBAL') {
        filtered.push(lease);
      }
    }
    return filtered;
  }

  private filterLeasesByScope(all: WorkerLease[], verified: CallerContext): WorkerLease[] {
    return all.filter((lease) => {
      if (lease.metadataJson) {
        try {
          const meta = JSON.parse(lease.metadataJson) as Record<string, unknown>;
          if (meta.scopeType && meta.scopeId) {
            return meta.scopeType === verified.scope.scopeType && meta.scopeId === verified.scope.scopeId;
          }
        } catch {
          // fall through to job lookup
        }
      }
      if (lease.resourceType === 'BACKGROUND_JOB') {
        const job = this.backgroundJobRepo.getJobById(lease.resourceId);
        return Boolean(job && job.scopeType === verified.scope.scopeType && job.scopeId === verified.scope.scopeId);
      }
      return verified.scope.scopeType === 'GLOBAL';
    });
  }

  public pauseJob(caller: CallerContext, jobId: string, reason: string = 'Paused by caller'): BackgroundJob {
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = this.getJob(caller, jobId);
    this.assertJobOwnershipOrAdmin(existing, verified, 'pause');

    const updated = this.backgroundJobRepo.db.transaction(() => {
      const next = this.backgroundJobRepo.pauseJob(jobId, reason);
      this.appendAudit(
        'BACKGROUND_JOB_PAUSED',
        verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER',
        {
          jobId,
          reason: next.pausedReason,
          actorPrincipal: verified.principalId ?? verified.actor
        },
        next.taskId ?? undefined
      );
      return next;
    });

    this.emitJobUpdated(updated);
    return updated;
  }

  public async pauseJobAsync(
    caller: CallerContext,
    jobId: string,
    reason: string = 'Paused by caller'
  ): Promise<BackgroundJob> {
    await this.ensureSystemTaskAsync();
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = await this.getJobAsync(caller, jobId);
    this.assertJobOwnershipOrAdmin(existing, verified, 'pause');

    if (!this.backgroundJobRepo.isPostgres) {
      return this.pauseJob(caller, jobId, reason);
    }
    const next = await this.backgroundJobRepo.pauseJobWithAdapter(jobId, reason, null, 'AWAITING_APPROVAL');
    await this.appendAuditAsync(
      'BACKGROUND_JOB_PAUSED',
      verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER',
      {
        jobId,
        reason: next.pausedReason,
        actorPrincipal: verified.principalId ?? verified.actor
      },
      next.taskId ?? undefined
    );
    await this.emitJobUpdatedAsync(next);
    return next;
  }

  public resumeJob(caller: CallerContext, jobId: string, now: Date = new Date()): BackgroundJob {
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = this.getJob(caller, jobId);
    this.assertJobOwnershipOrAdmin(existing, verified, 'resume');

    if (existing.requiresApproval && existing.approvalStatus !== 'APPROVED') {
      throw new SecurityViolationError(
        `Background job '${jobId}' cannot be resumed without human approval (approvalStatus=${existing.approvalStatus}).`,
        'APPROVAL_REQUIRED'
      );
    }

    const nowIso = now.toISOString();
    const isDue = new Date(existing.scheduledFor).getTime() <= now.getTime();
    const targetStatus = isDue ? 'SCHEDULED' : 'PENDING';

    const updated = this.backgroundJobRepo.db.transaction(() => {
      const next = this.backgroundJobRepo.resumeJob(jobId, targetStatus, isDue ? nowIso : existing.scheduledFor, nowIso);
      this.appendAudit(
        'BACKGROUND_JOB_RESUMED',
        verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER',
        {
          jobId,
          status: next.status,
          actorPrincipal: verified.principalId ?? verified.actor
        },
        next.taskId ?? undefined
      );
      return next;
    });

    this.emitJobUpdated(updated);
    return updated;
  }

  public async resumeJobAsync(
    caller: CallerContext,
    jobId: string,
    now: Date = new Date()
  ): Promise<BackgroundJob> {
    await this.ensureSystemTaskAsync();
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = await this.getJobAsync(caller, jobId);
    this.assertJobOwnershipOrAdmin(existing, verified, 'resume');

    if (existing.requiresApproval && existing.approvalStatus !== 'APPROVED') {
      throw new SecurityViolationError(
        `Background job '${jobId}' cannot be resumed without human approval (approvalStatus=${existing.approvalStatus}).`,
        'APPROVAL_REQUIRED'
      );
    }

    if (!this.backgroundJobRepo.isPostgres) {
      return this.resumeJob(caller, jobId, now);
    }
    const nowIso = now.toISOString();
    const isDue = new Date(existing.scheduledFor).getTime() <= now.getTime();
    const targetStatus = isDue ? 'SCHEDULED' : 'PENDING';
    const next = await this.backgroundJobRepo.resumeJobAsync(
      jobId,
      targetStatus,
      isDue ? nowIso : existing.scheduledFor,
      nowIso
    );
    await this.appendAuditAsync(
      'BACKGROUND_JOB_RESUMED',
      verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER',
      {
        jobId,
        status: next.status,
        actorPrincipal: verified.principalId ?? verified.actor
      },
      next.taskId ?? undefined
    );
    await this.emitJobUpdatedAsync(next);
    return next;
  }

  public cancelJob(caller: CallerContext, jobId: string, reason: string = 'Cancelled by caller'): BackgroundJob {
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = this.getJob(caller, jobId);
    this.assertJobOwnershipOrAdmin(existing, verified, 'cancel');

    const updated = this.backgroundJobRepo.db.transaction(() => {
      const next = this.backgroundJobRepo.cancelJob(jobId, reason);
      if (next.taskId) {
        const task = this.taskRepo.getTaskById(next.taskId);
        if (task && !TaskStateMachine.isTerminal(task.status) && TaskStateMachine.canTransition(task.status, 'CANCELLED')) {
          this.taskRepo.updateTaskStatus(task.id, task.status, 'CANCELLED', reason);
        }
      }
      this.appendAudit(
        'BACKGROUND_JOB_CANCELLED',
        verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER',
        {
          jobId,
          reason,
          actorPrincipal: verified.principalId ?? verified.actor
        },
        next.taskId ?? undefined
      );
      return next;
    });

    this.emitJobUpdated(updated);
    return updated;
  }

  public async cancelJobAsync(
    caller: CallerContext,
    jobId: string,
    reason: string = 'Cancelled by caller'
  ): Promise<BackgroundJob> {
    await this.ensureSystemTaskAsync();
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = await this.getJobAsync(caller, jobId);
    this.assertJobOwnershipOrAdmin(existing, verified, 'cancel');

    if (!this.backgroundJobRepo.isPostgres) {
      return this.cancelJob(caller, jobId, reason);
    }
    const next = await this.backgroundJobRepo.cancelJobAsync(jobId, reason);
    if (next.taskId) {
      const task = await this.taskRepo.getTaskByIdAsync(next.taskId);
      if (task && !TaskStateMachine.isTerminal(task.status) && TaskStateMachine.canTransition(task.status, 'CANCELLED')) {
        await this.taskRepo.updateTaskStatusAsync(task.id, task.status, 'CANCELLED', reason);
      }
    }
    await this.appendAuditAsync(
      'BACKGROUND_JOB_CANCELLED',
      verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER',
      {
        jobId,
        reason,
        actorPrincipal: verified.principalId ?? verified.actor
      },
      next.taskId ?? undefined
    );
    await this.emitJobUpdatedAsync(next);
    return next;
  }

  public approveJob(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    jobId: string,
    decision: 'APPROVED' | 'REJECTED',
    now: Date = new Date()
  ): BackgroundJob {
    const verified = this.verifyCaller(caller, 'APPROVE');
    if (decision !== 'APPROVED' && decision !== 'REJECTED') {
      throw new ValidationError("Approval decision must be 'APPROVED' or 'REJECTED'.");
    }

    this.getJob(caller, jobId);
    const decidedBy = typeof principal === 'string' ? principal : principal.principalId;
    const nowIso = now.toISOString();

    const updated = this.backgroundJobRepo.db.transaction(() => {
      const next = this.backgroundJobRepo.recordApprovalDecision(jobId, decision, decidedBy, nowIso);
      this.appendAudit(
        'BACKGROUND_JOB_APPROVAL_DECIDED',
        'USER',
        {
          jobId,
          decision,
          decidedBy,
          newStatus: next.status,
          scopeType: next.scopeType,
          scopeId: next.scopeId
        },
        next.taskId ?? undefined
      );
      return next;
    });

    this.emitJobUpdated(updated);
    return updated;
  }

  public async approveJobAsync(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    jobId: string,
    decision: 'APPROVED' | 'REJECTED',
    now: Date = new Date()
  ): Promise<BackgroundJob> {
    await this.ensureSystemTaskAsync();
    this.verifyCaller(caller, 'APPROVE');
    if (decision !== 'APPROVED' && decision !== 'REJECTED') {
      throw new ValidationError("Approval decision must be 'APPROVED' or 'REJECTED'.");
    }

    await this.getJobAsync(caller, jobId);
    const decidedBy = typeof principal === 'string' ? principal : principal.principalId;
    const nowIso = now.toISOString();

    if (!this.backgroundJobRepo.isPostgres) {
      return this.approveJob(caller, principal, jobId, decision, now);
    }
    const next = await this.backgroundJobRepo.recordApprovalDecisionAsync(jobId, decision, decidedBy, nowIso);
    await this.appendAuditAsync(
      'BACKGROUND_JOB_APPROVAL_DECIDED',
      'USER',
      {
        jobId,
        decision,
        decidedBy,
        newStatus: next.status,
        scopeType: next.scopeType,
        scopeId: next.scopeId
      },
      next.taskId ?? undefined
    );
    await this.emitJobUpdatedAsync(next);
    return next;
  }

  // --- Execution & Recovery ---

  public async recoverInterruptedJobs(now: Date = new Date()): Promise<void> {
    await this.ensureSystemTaskAsync();
    const nowIso = now.toISOString();

    // 1. Reclaim only expired leases (never steal active leases held by live peer processes!)
    const reclaimedFromExpiredLeases = await this.backgroundJobRepo.reclaimExpiredJobLeasesWithAdapter(nowIso);
    for (const job of reclaimedFromExpiredLeases) {
      if (job.status === 'RETRYING') {
        await this.appendAuditAsync(
          'WORKER_LEASE_EXPIRED',
          'SYSTEM',
          { jobId: job.id, attemptCount: job.attemptCount, outcome: 'RETRY_SCHEDULED', scopeType: job.scopeType, scopeId: job.scopeId },
          job.taskId ?? undefined
        );
        await this.appendAuditAsync(
          'BACKGROUND_JOB_RECOVERED',
          'SYSTEM',
          { jobId: job.id, attemptCount: job.attemptCount, outcome: 'RETRY_SCHEDULED', nextAttemptAt: job.nextAttemptAt },
          job.taskId ?? undefined
        );
      } else {
        await this.appendAuditAsync(
          'WORKER_LEASE_EXPIRED',
          'SYSTEM',
          { jobId: job.id, attemptCount: job.attemptCount, outcome: 'DEAD_LETTERED', scopeType: job.scopeType, scopeId: job.scopeId },
          job.taskId ?? undefined
        );
        await this.appendAuditAsync(
          'BACKGROUND_JOB_DEAD_LETTERED',
          'SYSTEM',
          { jobId: job.id, attemptCount: job.attemptCount, failureCategory: 'CRASH_INTERRUPTED' },
          job.taskId ?? undefined
        );
      }
      await this.emitJobUpdatedAsync(job);
    }

    // 2. Also recover any legacy/leaseless RUNNING rows lacking a lease token
    const stuckJobs = (await this.backgroundJobRepo.listRunningJobsAsync())
      .filter((job) => !job.leaseToken);

    for (const job of stuckJobs) {
      const runningExec = await this.backgroundJobRepo.getLatestRunningExecutionAsync(job.id);
      const execId = runningExec?.id ?? null;

      if (job.attemptCount <= job.maxRetries) {
        const backoffMs = computeExponentialBackoffMs(
          Math.max(1, job.attemptCount),
          job.baseRetryDelayMs,
          job.maxRetryDelayMs
        );
        const nextAttemptAt = new Date(now.getTime() + backoffMs).toISOString();
        const recovered = await this.backgroundJobRepo.scheduleJobRetryWithAdapter(job.id, execId ?? '', {
          failureCategory: 'CRASH_INTERRUPTED',
          errorSummary: 'Worker interrupted before job completion; scheduled for bounded recovery retry.',
          nextAttemptAt,
          nowIso,
          executionStatus: 'FAILED'
        });
        await this.appendAuditAsync(
          'BACKGROUND_JOB_RECOVERED',
          'SYSTEM',
          {
            jobId: recovered.id,
            attemptCount: recovered.attemptCount,
            outcome: 'RETRY_SCHEDULED',
            nextAttemptAt
          },
          recovered.taskId ?? undefined
        );
        await this.emitJobUpdatedAsync(recovered);
      } else {
        const failed = await this.backgroundJobRepo.failJobPermanentlyWithAdapter(job.id, execId, {
          failureCategory: 'CRASH_INTERRUPTED',
          errorSummary: 'Worker interrupted and max retries exhausted; moved to dead-letter queue.',
          deadLetter: true,
          nowIso
        });
        await this.appendAuditAsync(
          'BACKGROUND_JOB_DEAD_LETTERED',
          'SYSTEM',
          {
            jobId: failed.id,
            attemptCount: failed.attemptCount,
            failureCategory: 'CRASH_INTERRUPTED'
          },
          failed.taskId ?? undefined
        );
        await this.emitJobUpdatedAsync(failed);
      }
    }
  }

  /**
   * Advances PENDING -> SCHEDULED jobs and dispatches up to `maxConcurrentWorkers`
   * due jobs concurrently across workers. Awaits all claimed workers for deterministic testing.
   */
  public async tick(now: Date = new Date()): Promise<void> {
    if (this.isStopping || this.activeTickPromise) {
      return;
    }

    const promise = this.runTickInternal(now);
    this.activeTickPromise = promise;
    try {
      await promise;
    } finally {
      if (this.activeTickPromise === promise) {
        this.activeTickPromise = null;
      }
    }
  }

  private async runTickInternal(now: Date): Promise<void> {
    await this.ensureSystemTaskAsync();
    const nowIso = now.toISOString();

    // 1. Transition PENDING jobs whose scheduledFor <= now into SCHEDULED
    const promoted = await this.backgroundJobRepo.promoteDuePendingJobsAsync(nowIso);
    for (const job of promoted) {
      await this.appendAuditAsync(
        'BACKGROUND_JOB_SCHEDULED',
        'SYSTEM',
        { jobId: job.id, scheduledFor: job.scheduledFor, priority: job.priority },
        job.taskId ?? undefined
      );
      await this.emitJobUpdatedAsync(job);
    }

    // 2. Claim up to maxConcurrentWorkers due jobs atomically with cross-process lease enforcement
    const claimedBatch: ClaimedBackgroundJob[] = [];
    for (let i = 0; i < this.maxConcurrentWorkers; i++) {
      if (this.isStopping) {
        break;
      }
      const workerId = `${this.workerIdPrefix}-w${i + 1}-${randomUUID().slice(0, 8)}`;
      const claimed = await this.backgroundJobRepo.tryClaimNextJobWithAdapter(workerId, nowIso, {
        leaseDurationMs: this.leaseDurationMs,
        maxGlobalConcurrent: this.maxConcurrentWorkers
      });
      if (!claimed) {
        break;
      }
      claimedBatch.push(claimed);
    }

    if (claimedBatch.length === 0) {
      return;
    }

    // 3. Execute claimed jobs concurrently within bounded worker pool
    const workerPromises = claimedBatch.map((item) => {
      const p = this.executeClaimedJob(item, now).finally(() => {
        this.inFlightWorkers.delete(p);
      });
      this.inFlightWorkers.add(p);
      return p;
    });

    await Promise.all(workerPromises);
  }

  private async executeClaimedJob(claimed: ClaimedBackgroundJob, now: Date): Promise<void> {
    const { job, execution, lease } = claimed;
    const leaseCreds: JobLeaseCredentials = {
      workerId: lease.workerId,
      leaseToken: lease.leaseToken,
      fencingToken: lease.fencingToken
    };
    const claimedWallMs = Date.now();
    const simNowIso = (): string =>
      new Date(now.getTime() + Math.max(0, Date.now() - claimedWallMs)).toISOString();
    const startIso = simNowIso();

    await this.appendAuditAsync(
      'WORKER_LEASE_ACQUIRED',
      'SYSTEM',
      {
        jobId: job.id,
        leaseId: lease.id,
        workerId: lease.workerId,
        fencingToken: lease.fencingToken,
        expiresAt: lease.expiresAt
      },
      job.taskId ?? undefined
    );
    await this.appendAuditAsync(
      'BACKGROUND_JOB_STARTED',
      'SYSTEM',
      {
        jobId: job.id,
        executionId: execution.id,
        attemptNumber: execution.attemptNumber,
        workerId: execution.workerId,
        fencingToken: lease.fencingToken,
        jobKind: job.jobKind
      },
      job.taskId ?? undefined
    );
    await this.emitJobUpdatedAsync(job);

    // Ensure a host-attested task exists in the exact owner scope so agent execution cannot escalate privileges
    let taskId = job.taskId;
    if (!taskId) {
      const createdTask = await this.hostAuthority.createTaskAsync(this.taskRepo, {
        id: `bg_${job.id}_a${execution.attemptNumber}`,
        goal: job.goal,
        scope: { scopeType: job.scopeType, scopeId: job.scopeId },
        ...(job.ownerPrincipalId ? { principalId: job.ownerPrincipalId } : {}),
        metadata: {
          backgroundJobId: job.id,
          attemptNumber: execution.attemptNumber,
          jobKind: job.jobKind,
          ...(job.scheduleId ? { scheduleId: job.scheduleId } : {})
        }
      });
      taskId = createdTask.id;
      await this.backgroundJobRepo.updateJobTaskLinkAsync(job.id, taskId, execution.id, startIso);
    }

    // Derive strictly non-escalating AGENT caller locked to the task's verified scope (READ + WRITE only)
    const agentCaller = await this.authorizer.authorizeAgentAsync({
      taskId,
      agentId: `bg-${execution.workerId}`
    });

    const controller = new AbortController();
    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
    let renewHandle: ReturnType<typeof setInterval> | undefined;

    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timeoutHandle = setTimeout(() => {
        const err = new JobTimeoutError(job.executionTimeoutMs);
        controller.abort(err);
        reject(err);
      }, job.executionTimeoutMs);
      timeoutHandle.unref?.();
    });

    const leaseLostPromise = new Promise<never>((_resolve, reject) => {
      let renewing = false;
      renewHandle = setInterval(() => {
        if (controller.signal.aborted || this.isStopping || renewing) {
          return;
        }
        renewing = true;
        void (async () => {
          try {
            const renewed = await this.backgroundJobRepo.renewJobLeaseWithAdapter(
              job.id,
              leaseCreds,
              this.leaseDurationMs,
              simNowIso()
            );
            if (!renewed.renewed) {
              const lostErr = new LeaseLostError(
                `Worker '${leaseCreds.workerId}' lost lease on job '${job.id}' (${renewed.reason ?? 'UNKNOWN'}).`
              );
              controller.abort(lostErr);
              reject(lostErr);
            }
          } catch (renewErr) {
            controller.abort(renewErr);
            reject(renewErr);
          } finally {
            renewing = false;
          }
        })();
      }, this.leaseRenewIntervalMs);
      renewHandle.unref?.();
    });

    try {
      const result = await Promise.race([
        this.runJobBody(job, execution, taskId, agentCaller, leaseCreds, controller.signal, now),
        timeoutPromise,
        leaseLostPromise
      ]);

      // Job body might transition into PAUSED if an internal task requested human approval
      const refreshed = await this.backgroundJobRepo.getJobByIdAsync(job.id);
      if (refreshed && (refreshed.status === 'PAUSED' || refreshed.status === 'CANCELLED')) {
        return;
      }

      const endIso = simNowIso();
      const completed = await this.backgroundJobRepo.completeJobSuccessWithAdapter(
        job.id,
        execution.id,
        result ? JSON.stringify(result) : null,
        endIso,
        leaseCreds
      );

      await this.appendAuditAsync(
        'WORKER_LEASE_RELEASED',
        'SYSTEM',
        {
          jobId: completed.id,
          workerId: leaseCreds.workerId,
          fencingToken: leaseCreds.fencingToken,
          outcome: 'COMPLETED'
        },
        taskId
      );
      await this.appendAuditAsync(
        'BACKGROUND_JOB_COMPLETED',
        'SYSTEM',
        {
          jobId: completed.id,
          executionId: execution.id,
          attemptNumber: execution.attemptNumber,
          taskId
        },
        taskId
      );
      await this.emitJobUpdatedAsync(completed);
    } catch (err) {
      const endIso = simNowIso();
      const classified = categorizeBackgroundFailure(err);

      // If this worker lost its lease or failed fencing, it MUST NOT commit retry/failure state over newer owners!
      if (classified.category === 'LEASE_LOST') {
        await this.appendAuditAsync(
          'WORKER_LEASE_FENCING_REJECTED',
          'SYSTEM',
          {
            jobId: job.id,
            workerId: leaseCreds.workerId,
            fencingToken: leaseCreds.fencingToken,
            scopeType: job.scopeType,
            scopeId: job.scopeId,
            reason: classified.message
          },
          taskId
        );
        await this.eventBus?.emitAsync({
          type: 'worker.lease_lost',
          scope: { scopeType: job.scopeType, scopeId: job.scopeId },
          scheduleId: job.scheduleId ?? undefined,
          taskId,
          data: {
            jobId: job.id,
            workerId: leaseCreds.workerId,
            fencingToken: leaseCreds.fencingToken,
            reason: classified.message
          }
        });
        return;
      }

      const currentJob = await this.backgroundJobRepo.getJobByIdAsync(job.id);
      if (!currentJob || currentJob.status === 'CANCELLED') {
        return;
      }

      try {
        // Retry if failure is retryable and retry budget remains (attemptCount starts at 1, retry allowed while attemptCount <= maxRetries)
        if (classified.retryable && job.attemptCount <= job.maxRetries) {
          const delayMs = computeExponentialBackoffMs(
            job.attemptCount,
            job.baseRetryDelayMs,
            job.maxRetryDelayMs
          );
          const nextAttemptAt = new Date(now.getTime() + delayMs).toISOString();
          const retrying = await this.backgroundJobRepo.scheduleJobRetryWithAdapter(job.id, execution.id, {
            failureCategory: classified.category,
            errorSummary: classified.message,
            nextAttemptAt,
            nowIso: endIso,
            lease: leaseCreds
          });
          await this.appendAuditAsync(
            'BACKGROUND_JOB_RETRY_SCHEDULED',
            'SYSTEM',
            {
              jobId: retrying.id,
              executionId: execution.id,
              attemptNumber: execution.attemptNumber,
              failureCategory: classified.category,
              delayMs,
              nextAttemptAt
            },
            taskId
          );
          await this.emitJobUpdatedAsync(retrying);
        } else {
          const failed = await this.backgroundJobRepo.failJobPermanentlyWithAdapter(job.id, execution.id, {
            failureCategory: classified.category,
            errorSummary: classified.message,
            deadLetter: true,
            nowIso: endIso,
            lease: leaseCreds
          });
          await this.appendAuditAsync(
            'BACKGROUND_JOB_FAILED',
            'SYSTEM',
            {
              jobId: failed.id,
              executionId: execution.id,
              attemptNumber: execution.attemptNumber,
              failureCategory: classified.category,
              deadLettered: true
            },
            taskId
          );
          await this.appendAuditAsync(
            'BACKGROUND_JOB_DEAD_LETTERED',
            'SYSTEM',
            {
              jobId: failed.id,
              failureCategory: classified.category,
              attemptCount: failed.attemptCount
            },
            taskId
          );
          await this.emitJobUpdatedAsync(failed);
        }
      } catch (commitErr) {
        if (commitErr instanceof LeaseFencingError) {
          await this.appendAuditAsync(
            'WORKER_LEASE_FENCING_REJECTED',
            'SYSTEM',
            {
              jobId: job.id,
              workerId: leaseCreds.workerId,
              fencingToken: leaseCreds.fencingToken,
              scopeType: job.scopeType,
              scopeId: job.scopeId,
              reason: defaultSecretScrubber.scrub(commitErr.message)
            },
            taskId
          );
          await this.eventBus?.emitAsync({
            type: 'worker.lease_lost',
            scope: { scopeType: job.scopeType, scopeId: job.scopeId },
            scheduleId: job.scheduleId ?? undefined,
            taskId,
            data: {
              jobId: job.id,
              workerId: leaseCreds.workerId,
              fencingToken: leaseCreds.fencingToken,
              reason: defaultSecretScrubber.scrub(commitErr.message)
            }
          });
          return;
        }
        throw commitErr;
      }
    } finally {
      if (timeoutHandle) {
        clearTimeout(timeoutHandle);
      }
      if (renewHandle) {
        clearInterval(renewHandle);
      }
    }
  }

  private async runJobBody(
    job: BackgroundJob,
    execution: BackgroundJobExecution,
    taskId: string,
    agentCaller: CallerContext,
    lease: JobLeaseCredentials,
    signal: AbortSignal,
    now: Date
  ): Promise<Record<string, unknown>> {
    const payload = job.payloadJson
      ? (JSON.parse(job.payloadJson) as Record<string, unknown>)
      : {};

    const customRunnerKey = typeof payload.runner === 'string' ? payload.runner : undefined;
    if (customRunnerKey && this.customRunners?.has(customRunnerKey)) {
      const out = await this.customRunners.get(customRunnerKey)!({
        job,
        execution,
        agentCaller,
        lease,
        signal,
        now
      });
      return (out ?? { ok: true }) as Record<string, unknown>;
    }

    if (job.jobKind === 'MEMORY_REMEDIATION') {
      if (!this.remediationService) {
        throw new ValidationError('MemoryRemediationService is not configured on BackgroundAgentOrchestrator.');
      }
      const proposalId =
        job.remediationProposalId ??
        (typeof payload.remediationProposalId === 'string' ? payload.remediationProposalId : undefined);
      if (!proposalId) {
        throw new ValidationError(`Background job '${job.id}' is missing remediationProposalId.`);
      }
      const completed = await this.remediationService.executeApprovedRemediation(proposalId, {
        workerId: execution.workerId,
        jobId: job.id,
        agentCaller,
        lease,
        now
      });
      return {
        proposalId: completed.id,
        actionType: completed.actionType,
        status: completed.status,
        targetMemoryId: completed.targetMemoryId
      };
    }

    if (job.jobKind === 'PROACTIVE_REMEDIATION_SCAN') {
      if (!this.remediationService) {
        throw new ValidationError('MemoryRemediationService is not configured on BackgroundAgentOrchestrator.');
      }
      const cfg = (payload.proactiveScanConfig ?? payload) as ProactiveScanScheduleConfig;
      const result = await this.remediationService.runProactiveMonitorAsync(agentCaller, {
        ...cfg,
        trigger: job.scheduleId ? 'SCHEDULED' : 'MANUAL',
        scheduleId: job.scheduleId,
        occurrenceId: job.occurrenceId,
        backgroundJobId: job.id,
        workerId: execution.workerId,
        fencingToken: lease.fencingToken,
        now
      });
      return {
        scanRunId: result.scanRun.id,
        status: result.scanRun.status,
        findingsCount: result.findingsCount,
        proposalsCreated: result.createdProposals.length,
        proposalsDeduplicated: result.deduplicatedCount
      };
    }

    if (job.jobKind === 'REMEDIATION_MAINTENANCE') {
      if (!this.remediationService) {
        throw new ValidationError('MemoryRemediationService is not configured on BackgroundAgentOrchestrator.');
      }
      const cfg = (payload.remediationMaintenanceConfig ?? payload) as RemediationMaintenanceConfig;
      const maintRun = await this.remediationService.runRemediationMaintenanceAsync(agentCaller, {
        config: cfg,
        scheduleId: job.scheduleId,
        backgroundJobId: job.id,
        workerId: execution.workerId,
        now
      });
      return {
        maintenanceRunId: maintRun.id,
        expiredProposalsCount: maintRun.expiredProposalsCount,
        expiredApprovalsCount: maintRun.expiredApprovalsCount,
        abandonedExecutionsRecoveredCount: maintRun.abandonedExecutionsRecoveredCount,
        cleanedLeasesCount: maintRun.cleanedLeasesCount
      };
    }

    if (job.jobKind === 'MEMORY_MAINTENANCE') {
      if (!this.maintenanceService) {
        throw new ValidationError('MemoryMaintenanceService is not configured on BackgroundAgentOrchestrator.');
      }
      const config = payload.maintenanceConfig as MemoryMaintenanceConfig | undefined;
      const report = await this.maintenanceService.runMaintenance(agentCaller, {
        jobId: job.id,
        scheduleId: job.scheduleId,
        config,
        now,
        throwOnTransientFailure: job.maxRetries > 0
      });
      return {
        reportId: report.id,
        status: report.status,
        summary: report.summary
      };
    }

    // Default AGENT_TASK: run via coordinator cleanly within attested task scope
    const finalTask: Task = await this.coordinator.runToCompletion(taskId);
    if (signal.aborted) {
      throw signal.reason ?? new JobTimeoutError(job.executionTimeoutMs);
    }

    if (finalTask.status === 'AWAITING_APPROVAL') {
      await this.backgroundJobRepo.pauseJobWithAdapter(
        job.id,
        'Linked agent task is awaiting human approval.',
        execution.id,
        'AWAITING_APPROVAL',
        new Date().toISOString(),
        lease
      );
      await this.eventBus?.emitAsync({
        type: 'approval.requested',
        scope: { scopeType: job.scopeType, scopeId: job.scopeId },
        taskId: finalTask.id,
        data: { jobId: job.id, executionId: execution.id }
      });
      return { taskId: finalTask.id, status: finalTask.status };
    }

    if (finalTask.status !== 'COMPLETED') {
      throw new Error(finalTask.errorSummary ?? `Agent task ended with status '${finalTask.status}'.`);
    }

    return {
      taskId: finalTask.id,
      status: finalTask.status,
      completedAt: finalTask.completedAt
    };
  }

  private verifyCaller(
    caller: CallerContext,
    permission: 'READ' | 'WRITE' | 'APPROVE'
  ): CallerContext {
    const verified = this.authorizer.verify(caller);
    validateScope(verified.scope.scopeType, verified.scope.scopeId);

    const perms = verified.permissions instanceof Set
      ? verified.permissions
      : new Set(verified.permissions);

    if (!perms.has(permission)) {
      throw new SecurityViolationError(
        `Caller '${verified.actor}' lacks '${permission}' permission for background job operation.`,
        'PERMISSION_DENIED'
      );
    }
    return verified;
  }

  private assertJobScope(job: BackgroundJob, caller: CallerContext): void {
    if (job.scopeType !== caller.scope.scopeType || job.scopeId !== caller.scope.scopeId) {
      throw new SecurityViolationError(
        `Background job '${job.id}' belongs to scope '${job.scopeType}:${job.scopeId}', not caller scope '${caller.scope.scopeType}:${caller.scope.scopeId}'.`,
        'BACKGROUND_JOB_SCOPE_MISMATCH'
      );
    }
  }

  private assertJobOwnershipOrAdmin(
    job: BackgroundJob,
    caller: CallerContext,
    action: string
  ): void {
    const perms = caller.permissions instanceof Set ? caller.permissions : new Set(caller.permissions);
    const isAdmin = perms.has('APPROVE') && perms.has('DELETE');
    const callerOwner = caller.principalId ?? caller.actor;
    if (job.ownerPrincipalId && callerOwner !== job.ownerPrincipalId && !isAdmin && caller.actor !== 'SYSTEM') {
      throw new SecurityViolationError(
        `Caller '${callerOwner}' is not the owner of background job '${job.id}' and cannot '${action}' it.`,
        'BACKGROUND_JOB_OWNERSHIP_VIOLATION'
      );
    }
  }

  private emitJobUpdated(job: BackgroundJob): void {
    this.eventBus?.emit({
      type: 'background_job.updated',
      scope: { scopeType: job.scopeType, scopeId: job.scopeId },
      scheduleId: job.scheduleId ?? undefined,
      taskId: job.taskId ?? undefined,
      data: { job }
    });
  }

  private async emitJobUpdatedAsync(job: BackgroundJob): Promise<void> {
    await this.eventBus?.emitAsync({
      type: 'background_job.updated',
      scope: { scopeType: job.scopeType, scopeId: job.scopeId },
      scheduleId: job.scheduleId ?? undefined,
      taskId: job.taskId ?? undefined,
      data: { job }
    });
  }

  private async appendAuditAsync(
    eventType:
      | 'BACKGROUND_JOB_CREATED'
      | 'BACKGROUND_JOB_SCHEDULED'
      | 'BACKGROUND_JOB_STARTED'
      | 'BACKGROUND_JOB_RETRY_SCHEDULED'
      | 'BACKGROUND_JOB_PAUSED'
      | 'BACKGROUND_JOB_RESUMED'
      | 'BACKGROUND_JOB_CANCELLED'
      | 'BACKGROUND_JOB_COMPLETED'
      | 'BACKGROUND_JOB_FAILED'
      | 'BACKGROUND_JOB_DEAD_LETTERED'
      | 'BACKGROUND_JOB_APPROVAL_REQUESTED'
      | 'BACKGROUND_JOB_APPROVAL_DECIDED'
      | 'BACKGROUND_JOB_RECOVERED'
      | 'WORKER_LEASE_ACQUIRED'
      | 'WORKER_LEASE_RENEWED'
      | 'WORKER_LEASE_EXPIRED'
      | 'WORKER_LEASE_RELEASED'
      | 'WORKER_LEASE_FENCING_REJECTED',
    actor: 'USER' | 'SYSTEM' | 'POLICY_ENGINE',
    details: Record<string, unknown>,
    preferredTaskId?: string
  ): Promise<void> {
    const taskId = preferredTaskId ?? (await this.ensureSystemTaskAsync());
    await this.auditRepo.appendEventAsync({
      taskId,
      eventType,
      actor,
      details
    });
  }

  private appendAudit(
    eventType:
      | 'BACKGROUND_JOB_CREATED'
      | 'BACKGROUND_JOB_SCHEDULED'
      | 'BACKGROUND_JOB_STARTED'
      | 'BACKGROUND_JOB_RETRY_SCHEDULED'
      | 'BACKGROUND_JOB_PAUSED'
      | 'BACKGROUND_JOB_RESUMED'
      | 'BACKGROUND_JOB_CANCELLED'
      | 'BACKGROUND_JOB_COMPLETED'
      | 'BACKGROUND_JOB_FAILED'
      | 'BACKGROUND_JOB_DEAD_LETTERED'
      | 'BACKGROUND_JOB_APPROVAL_REQUESTED'
      | 'BACKGROUND_JOB_APPROVAL_DECIDED'
      | 'BACKGROUND_JOB_RECOVERED'
      | 'WORKER_LEASE_ACQUIRED'
      | 'WORKER_LEASE_RENEWED'
      | 'WORKER_LEASE_EXPIRED'
      | 'WORKER_LEASE_RELEASED'
      | 'WORKER_LEASE_FENCING_REJECTED',
    actor: 'USER' | 'SYSTEM' | 'POLICY_ENGINE',
    details: Record<string, unknown>,
    preferredTaskId?: string
  ): void {
    const taskId = preferredTaskId ?? this.getOrCreateSystemTaskId();
    this.auditRepo.appendEvent({
      taskId,
      eventType,
      actor,
      details
    });
  }

  private async ensureSystemTaskAsync(): Promise<string> {
    if (!this.systemTaskInitialized) {
      const existing = await this.taskRepo.getTaskByIdAsync(SYSTEM_BG_TASK_ID);
      if (!existing) {
        await this.hostAuthority.createTaskAsync(this.taskRepo, {
          id: SYSTEM_BG_TASK_ID,
          goal: 'System background job orchestrator audit anchor',
          scope: { scopeType: 'GLOBAL', scopeId: 'default' }
        });
      }
      this.systemTaskInitialized = true;
    }
    return SYSTEM_BG_TASK_ID;
  }

  private getOrCreateSystemTaskId(): string {
    if (!this.systemTaskInitialized) {
      const existing = this.taskRepo.getTaskById(SYSTEM_BG_TASK_ID);
      if (!existing) {
        this.hostAuthority.createTask(this.taskRepo, {
          id: SYSTEM_BG_TASK_ID,
          goal: 'System background job orchestrator audit anchor',
          scope: { scopeType: 'GLOBAL', scopeId: 'default' }
        });
      }
      this.systemTaskInitialized = true;
    }
    return SYSTEM_BG_TASK_ID;
  }
}
