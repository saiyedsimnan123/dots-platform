/**
 * Next-Generation Dots AI Platform - Persistent Task Scheduler (Phase 8B)
 *
 * Architectural Mandate:
 * Provides durable, SQLite-backed scheduling for ONE_TIME and INTERVAL tasks.
 * Guarantees:
 * - Database-enforced duplicate prevention via UNIQUE(schedule_id, occurrence_key)
 *   and 1-to-1 task_id uniqueness.
 * - Crash-safe recovery across all 5 interruption points (pre-claim, post-claim,
 *   post-task-create, mid-execution, post-completion).
 * - Overlap prevention (concurrency = 1 per schedule & global single-worker loop).
 * - Missed-run policy enforcement (SKIP vs RUN_ONCE) without backlog storms.
 * - Bounded consecutive failures with automatic pause.
 * - Strict user/workspace scope isolation and human approval non-bypass.
 */

import { randomUUID } from 'node:crypto';
import type {
  BackgroundJobKind,
  CallerContext,
  CreateScheduleInput,
  ListSchedulesFilter,
  MemoryMaintenanceConfig,
  MissedRunPolicy,
  ProactiveScanScheduleConfig,
  RemediationMaintenanceConfig,
  Schedule,
  ScheduleOccurrence,
  ScheduleStatus,
  Task,
  UpdateScheduleInput
} from '../domain/types.ts';
import {
  LeaseFencingError,
  ScheduleConflictError,
  ScheduleNotFoundError,
  SecurityViolationError,
  ValidationError
} from '../domain/errors.ts';
import { TaskStateMachine } from '../domain/state-machine.ts';
import type { TaskRepository } from '../storage/task-repository.ts';
import type { AuditRepository } from '../storage/audit-repository.ts';
import type { ScheduleRepository } from '../storage/schedule-repository.ts';
import { SqliteLeaseAdapter, type WorkerLeaseRepository } from '../storage/worker-lease-repository.ts';
import type { DistributedLeaseAdapter } from '../storage/lease-adapter.ts';
import type { MemoryAuthorizer } from '../security/memory-authorizer.ts';
import { validateScope } from '../security/memory-authorizer.ts';
import type { HostMemoryAuthority } from '../security/host-authority.ts';
import type { TaskCoordinator } from '../orchestrator/coordinator.ts';
import type { OperationalLogger } from '../runtime/logger.ts';
import type { RuntimeEventBus } from '../runtime/event-bus.ts';
import { CrashRecoveryEngine } from '../storage/recovery.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';
import { computeNextCronRun, evaluateCronWindow, parseCronExpression, validateTimezone } from './cron.ts';
import { validateMaintenanceConfig, type MemoryMaintenanceService } from '../memory/memory-maintenance-service.ts';
import {
  validateProactiveScanConfig,
  validateRemediationMaintenanceConfig,
  type MemoryRemediationService
} from '../memory/memory-remediation-service.ts';

export interface SchedulerFaultHooks {
  readonly afterClaim?: (occurrence: ScheduleOccurrence) => void;
  readonly afterTaskCreate?: (occurrence: ScheduleOccurrence, task: Task) => void;
  readonly beforeFinalize?: (occurrence: ScheduleOccurrence, task: Task) => void;
}

export interface TaskSchedulerOptions {
  readonly scheduleRepo: ScheduleRepository;
  readonly taskRepo: TaskRepository;
  readonly auditRepo: AuditRepository;
  readonly coordinator: TaskCoordinator;
  readonly authorizer: MemoryAuthorizer;
  readonly hostAuthority: HostMemoryAuthority;
  readonly maintenanceService?: MemoryMaintenanceService;
  readonly remediationService?: MemoryRemediationService;
  readonly workerLeaseRepo?: WorkerLeaseRepository;
  readonly leaseAdapter?: DistributedLeaseAdapter;
  readonly logger?: OperationalLogger;
  readonly eventBus?: RuntimeEventBus;
  readonly pollIntervalMs?: number;
  readonly oneTimeMissedGraceMs?: number;
  readonly defaultMaxConsecutiveFailures?: number;
  readonly maxConcurrentSchedules?: number;
  readonly _faultHooks?: SchedulerFaultHooks;
}

const SYSTEM_SCHEDULER_TASK_ID = '__system_scheduler__';
const MIN_INTERVAL_MS = 1000;

export function deterministicTaskIdForOccurrence(occurrenceId: string): string {
  return `sched_${occurrenceId}`;
}

function parseIsoUtc(value: unknown, fieldName: string): Date {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new ValidationError(`${fieldName} must be a non-empty ISO 8601 UTC timestamp.`);
  }
  const date = new Date(value);
  if (isNaN(date.getTime()) || !value.endsWith('Z')) {
    throw new ValidationError(`${fieldName} must be a valid ISO 8601 UTC timestamp ending with 'Z'.`);
  }
  return date;
}

export class TaskScheduler {
  private readonly scheduleRepo: ScheduleRepository;
  private readonly taskRepo: TaskRepository;
  private readonly auditRepo: AuditRepository;
  private readonly coordinator: TaskCoordinator;
  private readonly authorizer: MemoryAuthorizer;
  private readonly hostAuthority: HostMemoryAuthority;
  private readonly maintenanceService?: MemoryMaintenanceService;
  private readonly remediationService?: MemoryRemediationService;
  private readonly workerLeaseRepo?: WorkerLeaseRepository;
  private readonly leaseAdapter?: DistributedLeaseAdapter;
  private readonly logger?: OperationalLogger;
  private readonly eventBus?: RuntimeEventBus;
  private readonly pollIntervalMs: number;
  private readonly oneTimeMissedGraceMs: number;
  private readonly defaultMaxConsecutiveFailures: number;
  private readonly maxConcurrentSchedules: number;
  private readonly faultHooks?: SchedulerFaultHooks;

  private timer: ReturnType<typeof setInterval> | null = null;
  private isStarted: boolean = false;
  private isStopping: boolean = false;
  private activeTickPromise: Promise<void> | null = null;
  private systemTaskInitialized: boolean = false;

  constructor(options: TaskSchedulerOptions) {
    if (options.scheduleRepo.isPostgres !== options.auditRepo.isPostgres) {
      throw new ValidationError(
        'ScheduleRepository and AuditRepository must use the same storage backend.'
      );
    }
    if (!options.scheduleRepo.isPostgres && options.scheduleRepo.db !== options.auditRepo.db) {
      throw new ValidationError(
        'ScheduleRepository and AuditRepository must share the exact same DatabaseManager instance.'
      );
    }
    if (options.scheduleRepo.isPostgres !== options.taskRepo.isPostgres) {
      throw new ValidationError(
        'ScheduleRepository and TaskRepository must use the same storage backend.'
      );
    }
    if (!options.taskRepo.isPostgres && options.scheduleRepo.db !== options.taskRepo.db) {
      throw new ValidationError(
        'ScheduleRepository, TaskRepository, and AuditRepository must share the exact same DatabaseManager instance.'
      );
    }

    this.scheduleRepo = options.scheduleRepo;
    this.taskRepo = options.taskRepo;
    this.auditRepo = options.auditRepo;
    this.coordinator = options.coordinator;
    this.authorizer = options.authorizer;
    this.hostAuthority = options.hostAuthority;
    this.maintenanceService = options.maintenanceService;
    this.remediationService = options.remediationService;
    this.workerLeaseRepo = options.workerLeaseRepo;
    this.leaseAdapter =
      options.leaseAdapter ??
      (options.workerLeaseRepo ? new SqliteLeaseAdapter(options.workerLeaseRepo) : undefined);
    this.logger = options.logger;
    this.eventBus = options.eventBus;
    this.pollIntervalMs = Math.max(100, options.pollIntervalMs ?? 1000);
    this.oneTimeMissedGraceMs = Math.max(0, options.oneTimeMissedGraceMs ?? 60_000);
    this.defaultMaxConsecutiveFailures = Math.max(1, options.defaultMaxConsecutiveFailures ?? 3);
    this.maxConcurrentSchedules = Math.max(1, Math.min(16, options.maxConcurrentSchedules ?? 1));
    this.faultHooks = options._faultHooks;
  }

  // --- Lifecycle ---

  public async start(now: Date = new Date()): Promise<void> {
    if (this.isStarted) {
      return;
    }
    this.isStopping = false;
    this.isStarted = true;

    await this.ensureSystemSchedulerTaskAsync();
    await this.recoverInterruptedOccurrences(now);

    this.timer = setInterval(() => {
      void this.tick();
    }, this.pollIntervalMs);
    this.timer.unref?.();

    this.logger?.info('scheduler', 'started', {
      pollIntervalMs: this.pollIntervalMs,
      concurrency: this.maxConcurrentSchedules
    });
  }

  public async stop(): Promise<void> {
    this.isStopping = true;
    this.isStarted = false;

    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }

    if (this.activeTickPromise) {
      await this.activeTickPromise;
    }

    this.logger?.info('scheduler', 'stopped');
  }

  // --- Schedule Management API ---

  private prepareCreateSchedule(caller: CallerContext, input: CreateScheduleInput) {
    const verified = this.verifyCaller(caller, 'WRITE');

    if (!input || typeof input !== 'object') {
      throw new ValidationError('CreateScheduleInput must be an object.');
    }
    if (!input.name || typeof input.name !== 'string' || input.name.trim() === '') {
      throw new ValidationError('Schedule name must not be empty.');
    }
    if (!input.goal || typeof input.goal !== 'string' || input.goal.trim() === '') {
      throw new ValidationError('Schedule goal must not be empty.');
    }
    if (input.scheduleType !== 'ONE_TIME' && input.scheduleType !== 'INTERVAL' && input.scheduleType !== 'CRON') {
      throw new ValidationError(
        `Unsupported scheduleType '${String(input.scheduleType)}'. Only ONE_TIME, INTERVAL, and CRON are supported.`
      );
    }

    const maxFailures = input.maxConsecutiveFailures ?? this.defaultMaxConsecutiveFailures;
    if (!Number.isInteger(maxFailures) || maxFailures < 1 || maxFailures > 100) {
      throw new ValidationError('maxConsecutiveFailures must be an integer between 1 and 100.');
    }

    const timezone = validateTimezone(input.timezone ?? 'UTC');
    const priority = input.priority ?? 50;
    if (!Number.isInteger(priority) || priority < 0 || priority > 100) {
      throw new ValidationError('Schedule priority must be an integer between 0 and 100.');
    }

    const jobKind: BackgroundJobKind = input.jobKind ?? 'AGENT_TASK';
    if (
      jobKind !== 'AGENT_TASK' &&
      jobKind !== 'MEMORY_MAINTENANCE' &&
      jobKind !== 'PROACTIVE_REMEDIATION_SCAN' &&
      jobKind !== 'REMEDIATION_MAINTENANCE'
    ) {
      throw new ValidationError(`Unsupported jobKind '${String(input.jobKind)}'.`);
    }

    const maintenanceConfig = jobKind === 'MEMORY_MAINTENANCE'
      ? validateMaintenanceConfig(input.maintenanceConfig)
      : jobKind === 'PROACTIVE_REMEDIATION_SCAN'
        ? validateProactiveScanConfig(input.proactiveScanConfig)
        : jobKind === 'REMEDIATION_MAINTENANCE'
          ? validateRemediationMaintenanceConfig(input.remediationMaintenanceConfig)
          : undefined;

    const maxRetries = input.maxRetries ?? 0;
    if (!Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 20) {
      throw new ValidationError('maxRetries must be an integer between 0 and 20.');
    }
    const retryBackoffMs = input.retryBackoffMs ?? 5000;
    if (!Number.isInteger(retryBackoffMs) || retryBackoffMs < 100 || retryBackoffMs > 3_600_000) {
      throw new ValidationError('retryBackoffMs must be an integer between 100 and 3600000.');
    }
    const executionTimeoutMs = input.executionTimeoutMs ?? 300_000;
    if (!Number.isInteger(executionTimeoutMs) || executionTimeoutMs < 100 || executionTimeoutMs > 3_600_000) {
      throw new ValidationError('executionTimeoutMs must be an integer between 100 and 3600000.');
    }
    const requireApproval = Boolean(
      input.requireApproval ||
      (jobKind === 'MEMORY_MAINTENANCE' && (maintenanceConfig as MemoryMaintenanceConfig | undefined)?.proposeArchiveForStale)
    );
    const initialStatus: ScheduleStatus = input.active === false ? 'PAUSED' : 'ACTIVE';

    let runAt: string | null = null;
    let intervalMs: number | null = null;
    let cronExpression: string | null = null;
    let nextRunAt: string;
    let missedRunPolicy: MissedRunPolicy;

    if (input.scheduleType === 'ONE_TIME') {
      if (input.intervalMs !== undefined || input.cronExpression !== undefined) {
        throw new ValidationError('ONE_TIME schedule must not specify intervalMs or cronExpression.');
      }
      const runDate = parseIsoUtc(input.runAt, 'runAt');
      runAt = runDate.toISOString();
      nextRunAt = runAt;
      missedRunPolicy = input.missedRunPolicy ?? 'RUN_ONCE';
    } else if (input.scheduleType === 'INTERVAL') {
      if (input.runAt !== undefined || input.cronExpression !== undefined) {
        throw new ValidationError('INTERVAL schedule must not specify runAt or cronExpression.');
      }
      if (
        typeof input.intervalMs !== 'number' ||
        !Number.isInteger(input.intervalMs) ||
        input.intervalMs < MIN_INTERVAL_MS
      ) {
        throw new ValidationError(`INTERVAL schedule requires integer intervalMs >= ${MIN_INTERVAL_MS}.`);
      }
      intervalMs = input.intervalMs;
      if (input.startAt !== undefined) {
        nextRunAt = parseIsoUtc(input.startAt, 'startAt').toISOString();
      } else {
        nextRunAt = new Date(Date.now() + intervalMs).toISOString();
      }
      missedRunPolicy = input.missedRunPolicy ?? 'SKIP';
    } else {
      if (input.runAt !== undefined || input.intervalMs !== undefined) {
        throw new ValidationError('CRON schedule must not specify runAt or intervalMs.');
      }
      const parsedCron = parseCronExpression(input.cronExpression);
      cronExpression = parsedCron.normalized;
      const anchorDate = input.startAt !== undefined
        ? new Date(parseIsoUtc(input.startAt, 'startAt').getTime() - 1000)
        : new Date();
      nextRunAt = computeNextCronRun(parsedCron, anchorDate, timezone).toISOString();
      missedRunPolicy = input.missedRunPolicy ?? 'SKIP';
    }

    if (missedRunPolicy !== 'SKIP' && missedRunPolicy !== 'RUN_ONCE') {
      throw new ValidationError(`Invalid missedRunPolicy '${String(missedRunPolicy)}'.`);
    }

    const metadataJson = input.metadata ? JSON.stringify(input.metadata) : null;
    const maintenanceConfigJson = maintenanceConfig ? JSON.stringify(maintenanceConfig) : null;

    return {
      verified,
      persistParams: {
        id: input.id,
        name: input.name.trim(),
        goal: input.goal.trim(),
        scheduleType: input.scheduleType,
        status: initialStatus,
        runAt,
        intervalMs,
        cronExpression,
        timezone,
        priority,
        jobKind,
        maintenanceConfigJson,
        maxRetries,
        retryBackoffMs,
        executionTimeoutMs,
        requireApproval,
        ownerPrincipalId: verified.principalId ?? verified.actor,
        missedRunPolicy,
        overlapPolicy: 'SKIP' as const,
        maxConsecutiveFailures: maxFailures,
        scopeType: verified.scope.scopeType,
        scopeId: verified.scope.scopeId,
        createdBy: verified.actor,
        metadataJson,
        nextRunAt,
        pausedReason: initialStatus === 'PAUSED' ? 'Created deactivated (active=false).' : null
      }
    };
  }

  public createSchedule(caller: CallerContext, input: CreateScheduleInput): Schedule {
    const { verified, persistParams } = this.prepareCreateSchedule(caller, input);

    const schedule = this.scheduleRepo.db.transaction(() => {
      const created = this.scheduleRepo.createSchedule(persistParams);

      this.appendSchedulerAudit('SCHEDULE_CREATED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId: created.id,
        scheduleType: created.scheduleType,
        jobKind: created.jobKind,
        timezone: created.timezone,
        priority: created.priority,
        scopeType: created.scopeType,
        scopeId: created.scopeId,
        nextRunAt: created.nextRunAt
      });

      return created;
    });

    this.eventBus?.emit({
      type: 'schedule.created',
      scope: verified.scope,
      scheduleId: schedule.id,
      data: { schedule }
    });

    this.logger?.info('scheduler', 'schedule_created', {
      scheduleId: schedule.id,
      scheduleType: schedule.scheduleType,
      scopeType: schedule.scopeType,
      scopeId: schedule.scopeId
    });

    return schedule;
  }

  public async createScheduleAsync(caller: CallerContext, input: CreateScheduleInput): Promise<Schedule> {
    if (!this.scheduleRepo.isPostgres) {
      return this.createSchedule(caller, input);
    }
    await this.ensureSystemSchedulerTaskAsync();
    const { verified, persistParams } = this.prepareCreateSchedule(caller, input);

    const schedule = await this.scheduleRepo.transactionAsync(async () => {
      const created = await this.scheduleRepo.createScheduleAsync(persistParams);
      await this.appendSchedulerAuditAsync('SCHEDULE_CREATED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId: created.id,
        scheduleType: created.scheduleType,
        jobKind: created.jobKind,
        timezone: created.timezone,
        priority: created.priority,
        scopeType: created.scopeType,
        scopeId: created.scopeId,
        nextRunAt: created.nextRunAt
      });
      return created;
    });

    await this.eventBus?.emitAsync({
      type: 'schedule.created',
      scope: verified.scope,
      scheduleId: schedule.id,
      data: { schedule }
    });

    this.logger?.info('scheduler', 'schedule_created', {
      scheduleId: schedule.id,
      scheduleType: schedule.scheduleType,
      scopeType: schedule.scopeType,
      scopeId: schedule.scopeId
    });

    return schedule;
  }

  public getSchedule(caller: CallerContext, scheduleId: string): Schedule {
    const verified = this.verifyCaller(caller, 'READ');
    const schedule = this.scheduleRepo.getScheduleById(scheduleId);
    if (!schedule) {
      throw new ScheduleNotFoundError(scheduleId);
    }
    this.assertScheduleScope(schedule, verified);
    return schedule;
  }

  public async getScheduleAsync(caller: CallerContext, scheduleId: string): Promise<Schedule> {
    if (!this.scheduleRepo.isPostgres) {
      return this.getSchedule(caller, scheduleId);
    }
    const verified = this.verifyCaller(caller, 'READ');
    const schedule = await this.scheduleRepo.getScheduleByIdAsync(scheduleId);
    if (!schedule) {
      throw new ScheduleNotFoundError(scheduleId);
    }
    this.assertScheduleScope(schedule, verified);
    return schedule;
  }

  public listSchedules(caller: CallerContext, filter: ListSchedulesFilter = {}): Schedule[] {
    const verified = this.verifyCaller(caller, 'READ');

    if (filter.scopeType && filter.scopeType !== verified.scope.scopeType) {
      throw new SecurityViolationError(
        `Requested scopeType '${filter.scopeType}' does not match caller scope.`,
        'SCHEDULE_SCOPE_MISMATCH'
      );
    }
    if (filter.scopeId && filter.scopeId !== verified.scope.scopeId) {
      throw new SecurityViolationError(
        `Requested scopeId '${filter.scopeId}' does not match caller scope.`,
        'SCHEDULE_SCOPE_MISMATCH'
      );
    }

    return this.scheduleRepo.listSchedules({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  public async listSchedulesAsync(caller: CallerContext, filter: ListSchedulesFilter = {}): Promise<Schedule[]> {
    if (!this.scheduleRepo.isPostgres) {
      return this.listSchedules(caller, filter);
    }
    const verified = this.verifyCaller(caller, 'READ');

    if (filter.scopeType && filter.scopeType !== verified.scope.scopeType) {
      throw new SecurityViolationError(
        `Requested scopeType '${filter.scopeType}' does not match caller scope.`,
        'SCHEDULE_SCOPE_MISMATCH'
      );
    }
    if (filter.scopeId && filter.scopeId !== verified.scope.scopeId) {
      throw new SecurityViolationError(
        `Requested scopeId '${filter.scopeId}' does not match caller scope.`,
        'SCHEDULE_SCOPE_MISMATCH'
      );
    }

    return this.scheduleRepo.listSchedulesAsync({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  public listOccurrences(
    caller: CallerContext,
    scheduleId: string,
    limit: number = 50,
    offset: number = 0
  ): ScheduleOccurrence[] {
    this.getSchedule(caller, scheduleId);
    return this.scheduleRepo.listOccurrencesByScheduleId(scheduleId, limit, offset);
  }

  public async listOccurrencesAsync(
    caller: CallerContext,
    scheduleId: string,
    limit: number = 50,
    offset: number = 0
  ): Promise<ScheduleOccurrence[]> {
    if (!this.scheduleRepo.isPostgres) {
      return this.listOccurrences(caller, scheduleId, limit, offset);
    }
    await this.getScheduleAsync(caller, scheduleId);
    return this.scheduleRepo.listOccurrencesByScheduleIdAsync(scheduleId, limit, offset);
  }

  public pauseSchedule(caller: CallerContext, scheduleId: string, reason?: string): Schedule {
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = this.getSchedule(caller, scheduleId);
    this.assertScheduleOwnershipOrAdmin(existing, verified, 'pause');

    if (existing.status === 'PAUSED') {
      return existing;
    }

    const updated = this.scheduleRepo.db.transaction(() => {
      const next = this.scheduleRepo.updateScheduleStatus(scheduleId, 'ACTIVE', 'PAUSED', {
        pausedReason: reason ?? 'Paused by user'
      });
      this.appendSchedulerAudit('SCHEDULE_PAUSED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId,
        reason: next.pausedReason
      });
      return next;
    });

    this.eventBus?.emit({
      type: 'schedule.updated',
      scope: { scopeType: updated.scopeType, scopeId: updated.scopeId },
      scheduleId: updated.id,
      data: { schedule: updated }
    });

    return updated;
  }

  public async pauseScheduleAsync(caller: CallerContext, scheduleId: string, reason?: string): Promise<Schedule> {
    if (!this.scheduleRepo.isPostgres) {
      return this.pauseSchedule(caller, scheduleId, reason);
    }
    await this.ensureSystemSchedulerTaskAsync();
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = await this.getScheduleAsync(caller, scheduleId);
    this.assertScheduleOwnershipOrAdmin(existing, verified, 'pause');

    if (existing.status === 'PAUSED') {
      return existing;
    }

    const updated = await this.scheduleRepo.transactionAsync(async () => {
      const next = await this.scheduleRepo.updateScheduleStatusAsync(scheduleId, 'ACTIVE', 'PAUSED', {
        pausedReason: reason ?? 'Paused by user'
      });
      await this.appendSchedulerAuditAsync('SCHEDULE_PAUSED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId,
        reason: next.pausedReason
      });
      return next;
    });

    await this.eventBus?.emitAsync({
      type: 'schedule.updated',
      scope: { scopeType: updated.scopeType, scopeId: updated.scopeId },
      scheduleId: updated.id,
      data: { schedule: updated }
    });

    return updated;
  }

  public deactivateSchedule(caller: CallerContext, scheduleId: string, reason?: string): Schedule {
    return this.pauseSchedule(caller, scheduleId, reason ?? 'Deactivated by user');
  }

  public async deactivateScheduleAsync(caller: CallerContext, scheduleId: string, reason?: string): Promise<Schedule> {
    return this.pauseScheduleAsync(caller, scheduleId, reason ?? 'Deactivated by user');
  }

  private computeResumeNextRunAt(existing: Schedule, now: Date): string | null {
    let nextRunAt = existing.nextRunAt;
    if (existing.scheduleType === 'INTERVAL' && existing.intervalMs) {
      const nextMs = nextRunAt ? new Date(nextRunAt).getTime() : 0;
      if (!nextRunAt || nextMs <= now.getTime()) {
        nextRunAt = new Date(now.getTime() + existing.intervalMs).toISOString();
      }
    } else if (existing.scheduleType === 'CRON' && existing.cronExpression) {
      const nextMs = nextRunAt ? new Date(nextRunAt).getTime() : 0;
      if (!nextRunAt || nextMs <= now.getTime()) {
        nextRunAt = computeNextCronRun(
          existing.cronExpression,
          now,
          existing.timezone ?? 'UTC'
        ).toISOString();
      }
    }
    return nextRunAt;
  }

  public resumeSchedule(caller: CallerContext, scheduleId: string, now: Date = new Date()): Schedule {
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = this.getSchedule(caller, scheduleId);
    this.assertScheduleOwnershipOrAdmin(existing, verified, 'resume');

    if (existing.status === 'ACTIVE') {
      return existing;
    }
    if (existing.status !== 'PAUSED') {
      throw new ScheduleConflictError(
        `Cannot resume schedule '${scheduleId}' from status '${existing.status}'.`,
        scheduleId,
        { currentStatus: existing.status }
      );
    }

    const nextRunAt = this.computeResumeNextRunAt(existing, now);

    const updated = this.scheduleRepo.db.transaction(() => {
      const next = this.scheduleRepo.updateScheduleStatus(scheduleId, 'PAUSED', 'ACTIVE', {
        nextRunAt,
        pausedReason: null,
        resetFailures: true,
        updatedAt: now.toISOString()
      });
      this.appendSchedulerAudit('SCHEDULE_RESUMED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId,
        nextRunAt: next.nextRunAt
      });
      return next;
    });

    this.eventBus?.emit({
      type: 'schedule.updated',
      scope: { scopeType: updated.scopeType, scopeId: updated.scopeId },
      scheduleId: updated.id,
      data: { schedule: updated }
    });

    return updated;
  }

  public async resumeScheduleAsync(caller: CallerContext, scheduleId: string, now: Date = new Date()): Promise<Schedule> {
    if (!this.scheduleRepo.isPostgres) {
      return this.resumeSchedule(caller, scheduleId, now);
    }
    await this.ensureSystemSchedulerTaskAsync();
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = await this.getScheduleAsync(caller, scheduleId);
    this.assertScheduleOwnershipOrAdmin(existing, verified, 'resume');

    if (existing.status === 'ACTIVE') {
      return existing;
    }
    if (existing.status !== 'PAUSED') {
      throw new ScheduleConflictError(
        `Cannot resume schedule '${scheduleId}' from status '${existing.status}'.`,
        scheduleId,
        { currentStatus: existing.status }
      );
    }

    const nextRunAt = this.computeResumeNextRunAt(existing, now);

    const updated = await this.scheduleRepo.transactionAsync(async () => {
      const next = await this.scheduleRepo.updateScheduleStatusAsync(scheduleId, 'PAUSED', 'ACTIVE', {
        nextRunAt,
        pausedReason: null,
        resetFailures: true,
        updatedAt: now.toISOString()
      });
      await this.appendSchedulerAuditAsync('SCHEDULE_RESUMED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId,
        nextRunAt: next.nextRunAt
      });
      return next;
    });

    await this.eventBus?.emitAsync({
      type: 'schedule.updated',
      scope: { scopeType: updated.scopeType, scopeId: updated.scopeId },
      scheduleId: updated.id,
      data: { schedule: updated }
    });

    return updated;
  }

  public activateSchedule(caller: CallerContext, scheduleId: string, now: Date = new Date()): Schedule {
    return this.resumeSchedule(caller, scheduleId, now);
  }

  public async activateScheduleAsync(caller: CallerContext, scheduleId: string, now: Date = new Date()): Promise<Schedule> {
    return this.resumeScheduleAsync(caller, scheduleId, now);
  }

  private prepareUpdateSchedule(existing: Schedule, input: UpdateScheduleInput, now: Date) {
    if (existing.status === 'CANCELLED' || existing.status === 'COMPLETED') {
      throw new ScheduleConflictError(
        `Cannot update schedule '${existing.id}' in terminal status '${existing.status}'.`,
        existing.id,
        { currentStatus: existing.status }
      );
    }
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new ValidationError('UpdateScheduleInput must be an object.');
    }

    const name = input.name !== undefined ? input.name.trim() : undefined;
    if (name !== undefined && name === '') {
      throw new ValidationError('Schedule name must not be empty.');
    }
    const goal = input.goal !== undefined ? input.goal.trim() : undefined;
    if (goal !== undefined && goal === '') {
      throw new ValidationError('Schedule goal must not be empty.');
    }

    const scheduleType = input.scheduleType ?? existing.scheduleType;
    if (scheduleType !== 'ONE_TIME' && scheduleType !== 'INTERVAL' && scheduleType !== 'CRON') {
      throw new ValidationError(`Unsupported scheduleType '${String(scheduleType)}'.`);
    }

    const timezone = input.timezone !== undefined
      ? validateTimezone(input.timezone)
      : (existing.timezone ?? 'UTC');

    const priority = input.priority;
    if (priority !== undefined && (!Number.isInteger(priority) || priority < 0 || priority > 100)) {
      throw new ValidationError('Schedule priority must be an integer between 0 and 100.');
    }
    const maxFailures = input.maxConsecutiveFailures;
    if (maxFailures !== undefined && (!Number.isInteger(maxFailures) || maxFailures < 1 || maxFailures > 100)) {
      throw new ValidationError('maxConsecutiveFailures must be an integer between 1 and 100.');
    }
    const maxRetries = input.maxRetries;
    if (maxRetries !== undefined && (!Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 20)) {
      throw new ValidationError('maxRetries must be an integer between 0 and 20.');
    }
    const retryBackoffMs = input.retryBackoffMs;
    if (retryBackoffMs !== undefined && (!Number.isInteger(retryBackoffMs) || retryBackoffMs < 100 || retryBackoffMs > 3_600_000)) {
      throw new ValidationError('retryBackoffMs must be an integer between 100 and 3600000.');
    }
    const executionTimeoutMs = input.executionTimeoutMs;
    if (executionTimeoutMs !== undefined && (!Number.isInteger(executionTimeoutMs) || executionTimeoutMs < 100 || executionTimeoutMs > 3_600_000)) {
      throw new ValidationError('executionTimeoutMs must be an integer between 100 and 3600000.');
    }
    const missedRunPolicy = input.missedRunPolicy;
    if (missedRunPolicy !== undefined && missedRunPolicy !== 'SKIP' && missedRunPolicy !== 'RUN_ONCE') {
      throw new ValidationError(`Invalid missedRunPolicy '${String(missedRunPolicy)}'.`);
    }

    let maintenanceConfigJson: string | null | undefined;
    if (existing.jobKind === 'MEMORY_MAINTENANCE' && input.maintenanceConfig !== undefined) {
      maintenanceConfigJson = JSON.stringify(validateMaintenanceConfig(input.maintenanceConfig));
    } else if (existing.jobKind === 'PROACTIVE_REMEDIATION_SCAN' && input.proactiveScanConfig !== undefined) {
      maintenanceConfigJson = JSON.stringify(validateProactiveScanConfig(input.proactiveScanConfig));
    } else if (existing.jobKind === 'REMEDIATION_MAINTENANCE' && input.remediationMaintenanceConfig !== undefined) {
      maintenanceConfigJson = JSON.stringify(validateRemediationMaintenanceConfig(input.remediationMaintenanceConfig));
    }

    let runAt: string | null | undefined;
    let intervalMs: number | null | undefined;
    let cronExpression: string | null | undefined;
    let nextRunAt: string | null | undefined;

    const timingChanged =
      input.scheduleType !== undefined ||
      input.runAt !== undefined ||
      input.intervalMs !== undefined ||
      input.cronExpression !== undefined ||
      input.timezone !== undefined ||
      input.startAt !== undefined;

    if (timingChanged) {
      if (scheduleType === 'ONE_TIME') {
        const nextRunIso = input.runAt !== undefined
          ? parseIsoUtc(input.runAt, 'runAt').toISOString()
          : (existing.runAt ?? parseIsoUtc(existing.nextRunAt, 'runAt').toISOString());
        runAt = nextRunIso;
        intervalMs = null;
        cronExpression = null;
        nextRunAt = nextRunIso;
      } else if (scheduleType === 'INTERVAL') {
        const nextInterval = input.intervalMs ?? existing.intervalMs;
        if (typeof nextInterval !== 'number' || !Number.isInteger(nextInterval) || nextInterval < MIN_INTERVAL_MS) {
          throw new ValidationError(`INTERVAL schedule requires integer intervalMs >= ${MIN_INTERVAL_MS}.`);
        }
        runAt = null;
        intervalMs = nextInterval;
        cronExpression = null;
        nextRunAt = input.startAt !== undefined
          ? parseIsoUtc(input.startAt, 'startAt').toISOString()
          : new Date(now.getTime() + nextInterval).toISOString();
      } else {
        const nextExpr = input.cronExpression !== undefined
          ? parseCronExpression(input.cronExpression).normalized
          : parseCronExpression(existing.cronExpression ?? '').normalized;
        const anchor = input.startAt !== undefined
          ? new Date(parseIsoUtc(input.startAt, 'startAt').getTime() - 1000)
          : now;
        runAt = null;
        intervalMs = null;
        cronExpression = nextExpr;
        nextRunAt = computeNextCronRun(nextExpr, anchor, timezone).toISOString();
      }
    }

    return {
      ...(name !== undefined ? { name } : {}),
      ...(goal !== undefined ? { goal } : {}),
      ...(input.scheduleType !== undefined ? { scheduleType } : {}),
      ...(runAt !== undefined ? { runAt } : {}),
      ...(intervalMs !== undefined ? { intervalMs } : {}),
      ...(cronExpression !== undefined ? { cronExpression } : {}),
      ...(input.timezone !== undefined ? { timezone } : {}),
      ...(priority !== undefined ? { priority } : {}),
      ...(maintenanceConfigJson !== undefined ? { maintenanceConfigJson } : {}),
      ...(maxRetries !== undefined ? { maxRetries } : {}),
      ...(retryBackoffMs !== undefined ? { retryBackoffMs } : {}),
      ...(executionTimeoutMs !== undefined ? { executionTimeoutMs } : {}),
      ...(missedRunPolicy !== undefined ? { missedRunPolicy } : {}),
      ...(maxFailures !== undefined ? { maxConsecutiveFailures: maxFailures } : {}),
      ...(input.metadata !== undefined ? { metadataJson: JSON.stringify(input.metadata) } : {}),
      ...(nextRunAt !== undefined ? { nextRunAt } : {}),
      updatedAt: now.toISOString()
    };
  }

  public updateSchedule(
    caller: CallerContext,
    scheduleId: string,
    input: UpdateScheduleInput,
    now: Date = new Date()
  ): Schedule {
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = this.getSchedule(caller, scheduleId);
    this.assertScheduleOwnershipOrAdmin(existing, verified, 'update');
    const updatePayload = this.prepareUpdateSchedule(existing, input, now);

    const updated = this.scheduleRepo.db.transaction(() => {
      const next = this.scheduleRepo.updateScheduleConfig(scheduleId, updatePayload);
      this.appendSchedulerAudit('SCHEDULE_UPDATED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId: next.id,
        timezone: next.timezone,
        priority: next.priority,
        nextRunAt: next.nextRunAt,
        scopeType: next.scopeType,
        scopeId: next.scopeId
      });
      return next;
    });

    this.eventBus?.emit({
      type: 'schedule.updated',
      scope: { scopeType: updated.scopeType, scopeId: updated.scopeId },
      scheduleId: updated.id,
      data: { schedule: updated }
    });

    return updated;
  }

  public async updateScheduleAsync(
    caller: CallerContext,
    scheduleId: string,
    input: UpdateScheduleInput,
    now: Date = new Date()
  ): Promise<Schedule> {
    if (!this.scheduleRepo.isPostgres) {
      return this.updateSchedule(caller, scheduleId, input, now);
    }
    await this.ensureSystemSchedulerTaskAsync();
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = await this.getScheduleAsync(caller, scheduleId);
    this.assertScheduleOwnershipOrAdmin(existing, verified, 'update');
    const updatePayload = this.prepareUpdateSchedule(existing, input, now);

    const updated = await this.scheduleRepo.transactionAsync(async () => {
      const next = await this.scheduleRepo.updateScheduleConfigAsync(scheduleId, updatePayload);
      await this.appendSchedulerAuditAsync('SCHEDULE_UPDATED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId: next.id,
        timezone: next.timezone,
        priority: next.priority,
        nextRunAt: next.nextRunAt,
        scopeType: next.scopeType,
        scopeId: next.scopeId
      });
      return next;
    });

    await this.eventBus?.emitAsync({
      type: 'schedule.updated',
      scope: { scopeType: updated.scopeType, scopeId: updated.scopeId },
      scheduleId: updated.id,
      data: { schedule: updated }
    });

    return updated;
  }

  public cancelSchedule(caller: CallerContext, scheduleId: string): Schedule {
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = this.getSchedule(caller, scheduleId);
    this.assertScheduleOwnershipOrAdmin(existing, verified, 'cancel');

    if (existing.status === 'CANCELLED') {
      return existing;
    }

    const updated = this.scheduleRepo.db.transaction(() => {
      const next = this.scheduleRepo.updateScheduleStatus(
        scheduleId,
        ['ACTIVE', 'PAUSED'],
        'CANCELLED',
        { nextRunAt: null }
      );

      // Cancel any unstarted claimed occurrence
      const activeOcc = this.scheduleRepo.getActiveOccurrenceForSchedule(scheduleId);
      if (activeOcc && (activeOcc.status === 'CLAIMED' || activeOcc.status === 'TASK_CREATED')) {
        this.scheduleRepo.updateOccurrenceStatus(activeOcc.id, 'CANCELLED', {
          errorSummary: 'Schedule cancelled before execution.'
        });
        if (activeOcc.taskId) {
          const linkedTask = this.taskRepo.getTaskById(activeOcc.taskId);
          if (linkedTask && linkedTask.status === 'SUBMITTED') {
            this.taskRepo.updateTaskStatus(linkedTask.id, 'SUBMITTED', 'CANCELLED', 'Schedule cancelled.');
          }
        }
      }

      this.appendSchedulerAudit('SCHEDULE_CANCELLED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId
      });
      return next;
    });

    this.eventBus?.emit({
      type: 'schedule.updated',
      scope: { scopeType: updated.scopeType, scopeId: updated.scopeId },
      scheduleId: updated.id,
      data: { schedule: updated }
    });

    return updated;
  }

  public async cancelScheduleAsync(caller: CallerContext, scheduleId: string): Promise<Schedule> {
    if (!this.scheduleRepo.isPostgres && !this.taskRepo.isPostgres) {
      return this.cancelSchedule(caller, scheduleId);
    }
    await this.ensureSystemSchedulerTaskAsync();
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = await this.getScheduleAsync(caller, scheduleId);
    this.assertScheduleOwnershipOrAdmin(existing, verified, 'cancel');

    if (existing.status === 'CANCELLED') {
      return existing;
    }

    let cancelTaskId: string | null = null;
    const updated = await this.scheduleRepo.transactionAsync(async () => {
      const next = await this.scheduleRepo.updateScheduleStatusAsync(
        scheduleId,
        ['ACTIVE', 'PAUSED'],
        'CANCELLED',
        { nextRunAt: null }
      );
      const activeOcc = await this.scheduleRepo.getActiveOccurrenceForScheduleAsync(scheduleId);
      if (activeOcc && (activeOcc.status === 'CLAIMED' || activeOcc.status === 'TASK_CREATED')) {
        await this.scheduleRepo.updateOccurrenceStatusAsync(activeOcc.id, 'CANCELLED', {
          errorSummary: 'Schedule cancelled before execution.'
        });
        cancelTaskId = activeOcc.taskId ?? null;
      }
      await this.appendSchedulerAuditAsync('SCHEDULE_CANCELLED', verified.actor === 'SYSTEM' ? 'SYSTEM' : 'USER', {
        scheduleId
      });
      return next;
    });

    if (cancelTaskId) {
      const linkedTask = await this.taskRepo.getTaskByIdAsync(cancelTaskId);
      if (linkedTask && linkedTask.status === 'SUBMITTED') {
        await this.taskRepo.updateTaskStatusAsync(linkedTask.id, 'SUBMITTED', 'CANCELLED', 'Schedule cancelled.');
      }
    }

    await this.eventBus?.emitAsync({
      type: 'schedule.updated',
      scope: { scopeType: updated.scopeType, scopeId: updated.scopeId },
      scheduleId: updated.id,
      data: { schedule: updated }
    });

    return updated;
  }

  // --- Execution & Recovery ---

  /**
   * Executes one scheduler tick with concurrency strictly equal to 1.
   * Accepts an explicit `now` timestamp for deterministic testing.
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

  /**
   * Recovers interrupted occurrences after a crash across all 5 interruption points.
   */
  public async recoverInterruptedOccurrences(now: Date = new Date()): Promise<void> {
    await this.ensureSystemSchedulerTaskAsync();
    const incomplete = await this.scheduleRepo.listIncompleteOccurrencesAsync();
    for (const occ of incomplete) {
      if (this.isStopping) {
        break;
      }
      await this.reconcileSingleOccurrence(occ, now);
    }
  }

  private async runTickInternal(now: Date): Promise<void> {
    await this.ensureSystemSchedulerTaskAsync();
    // 1. Reconcile any incomplete occurrences (e.g., tasks whose approvals were decided)
    const incomplete = await this.scheduleRepo.listIncompleteOccurrencesAsync();
    for (const occ of incomplete) {
      if (this.isStopping) {
        return;
      }
      await this.reconcileSingleOccurrence(occ, now);
    }

    // 2. Process due active schedules with bounded worker concurrency
    const nowIso = now.toISOString();
    const dueSchedules = await this.scheduleRepo.listDueSchedulesAsync(
      nowIso,
      Math.max(20, this.maxConcurrentSchedules * 4)
    );

    if (this.maxConcurrentSchedules <= 1) {
      for (const schedule of dueSchedules) {
        if (this.isStopping) {
          return;
        }
        await this.processDueSchedule(schedule, now);
      }
      return;
    }

    for (let i = 0; i < dueSchedules.length; i += this.maxConcurrentSchedules) {
      if (this.isStopping) {
        return;
      }
      const chunk = dueSchedules.slice(i, i + this.maxConcurrentSchedules);
      await Promise.all(chunk.map((schedule) => this.processDueSchedule(schedule, now)));
    }
  }

  private async reconcileSingleOccurrence(occ: ScheduleOccurrence, now: Date): Promise<void> {
    const schedule = await this.scheduleRepo.getScheduleByIdAsync(occ.scheduleId);
    if (!schedule) {
      return;
    }

    let currentOcc = occ;

    // Crash Case 2 & 3: CLAIMED without task_id
    if (currentOcc.status === 'CLAIMED' && !currentOcc.taskId) {
      const candidateTaskId = deterministicTaskIdForOccurrence(currentOcc.id);
      const existingTask = await this.taskRepo.getTaskByIdAsync(candidateTaskId);

      if (existingTask) {
        // Crash occurred AFTER task creation but BEFORE occurrence update
        const runLinkRecoveredTx = () => {
          const linked = this.scheduleRepo.linkTaskToOccurrence(
            currentOcc.id,
            existingTask.id,
            'TASK_CREATED',
            now.toISOString()
          );
          if (schedule.scheduleType === 'ONE_TIME') {
            this.scheduleRepo.advanceNextRunAt(schedule.id, null, now.toISOString());
          } else if (schedule.scheduleType === 'INTERVAL' && schedule.intervalMs) {
            const dueMs = new Date(currentOcc.scheduledFor).getTime();
            if (!schedule.nextRunAt || new Date(schedule.nextRunAt).getTime() <= dueMs) {
              this.scheduleRepo.advanceNextRunAt(
                schedule.id,
                this.computeNextFutureSlot(dueMs, schedule.intervalMs, now.getTime()),
                now.toISOString()
              );
            }
          } else if (schedule.scheduleType === 'CRON' && schedule.cronExpression) {
            const dueDate = new Date(currentOcc.scheduledFor);
            if (!schedule.nextRunAt || new Date(schedule.nextRunAt).getTime() <= dueDate.getTime()) {
              this.scheduleRepo.advanceNextRunAt(
                schedule.id,
                computeNextCronRun(schedule.cronExpression, now, schedule.timezone ?? 'UTC').toISOString(),
                now.toISOString()
              );
            }
          }
          this.appendSchedulerAudit('SCHEDULE_OCCURRENCE_RECOVERED', 'SYSTEM', {
            scheduleId: schedule.id,
            occurrenceId: currentOcc.id,
            taskId: existingTask.id,
            recoveryCase: 'POST_TASK_CREATE_PRE_OCCURRENCE_LINK'
          }, existingTask.id);
          return linked;
        };

        currentOcc = this.scheduleRepo.isPostgres
          ? await this.scheduleRepo.transactionAsync(async () => {
              const linked = await this.scheduleRepo.linkTaskToOccurrenceAsync(
                currentOcc.id,
                existingTask.id,
                'TASK_CREATED',
                now.toISOString()
              );
              if (schedule.scheduleType === 'ONE_TIME') {
                await this.scheduleRepo.advanceNextRunAtAsync(schedule.id, null, now.toISOString());
              } else if (schedule.scheduleType === 'INTERVAL' && schedule.intervalMs) {
                const dueMs = new Date(currentOcc.scheduledFor).getTime();
                if (!schedule.nextRunAt || new Date(schedule.nextRunAt).getTime() <= dueMs) {
                  await this.scheduleRepo.advanceNextRunAtAsync(
                    schedule.id,
                    this.computeNextFutureSlot(dueMs, schedule.intervalMs, now.getTime()),
                    now.toISOString()
                  );
                }
              } else if (schedule.scheduleType === 'CRON' && schedule.cronExpression) {
                const dueDate = new Date(currentOcc.scheduledFor);
                if (!schedule.nextRunAt || new Date(schedule.nextRunAt).getTime() <= dueDate.getTime()) {
                  await this.scheduleRepo.advanceNextRunAtAsync(
                    schedule.id,
                    computeNextCronRun(schedule.cronExpression, now, schedule.timezone ?? 'UTC').toISOString(),
                    now.toISOString()
                  );
                }
              }
              await this.appendSchedulerAuditAsync('SCHEDULE_OCCURRENCE_RECOVERED', 'SYSTEM', {
                scheduleId: schedule.id,
                occurrenceId: currentOcc.id,
                taskId: existingTask.id,
                recoveryCase: 'POST_TASK_CREATE_PRE_OCCURRENCE_LINK'
              }, existingTask.id);
              return linked;
            })
          : this.scheduleRepo.db.transaction(runLinkRecoveredTx);
      } else {
        // Crash occurred AFTER claim but BEFORE task creation
        if (schedule.status !== 'ACTIVE') {
          await this.scheduleRepo.updateOccurrenceStatusAsync(currentOcc.id, 'CANCELLED', {
            errorSummary: `Schedule was ${schedule.status} during claim recovery.`,
            updatedAt: now.toISOString()
          });
          return;
        }

        currentOcc = await this.createTaskAndLinkOccurrence(schedule, currentOcc, now, true);
      }
    }

    if (!currentOcc.taskId) {
      return;
    }

    let task = await this.taskRepo.getTaskByIdAsync(currentOcc.taskId);
    if (!task) {
      await this.finalizeOccurrenceAsync(schedule, currentOcc, 'FAILED', 'Linked task missing during recovery.', now);
      return;
    }

    // Crash Case 4: Task was interrupted mid-flight (PLANNING / EXECUTING / VERIFYING)
    if (task.status === 'PLANNING' || task.status === 'EXECUTING' || task.status === 'VERIFYING') {
      const recoveryEngine = new CrashRecoveryEngine(this.taskRepo, this.auditRepo);
      await recoveryEngine.reconcileInterruptedTasksAsync();
      task = (await this.taskRepo.getTaskByIdAsync(currentOcc.taskId))!;
    }

    // Crash Case 5: Task already reached terminal state before occurrence finalization
    if (TaskStateMachine.isTerminal(task.status)) {
      await this.finalizeFromTerminalTaskAsync(schedule, currentOcc, task, now);
      return;
    }

    // Human Approval Enforcement: NEVER auto-approve AWAITING_APPROVAL
    if (task.status === 'AWAITING_APPROVAL') {
      const approvals = await this.taskRepo.getApprovalRequestsByTaskIdAsync(task.id);
      const hasPending = approvals.some((a) => a.decision === 'PENDING');
      const hasDecision = approvals.some((a) => a.decision === 'APPROVED' || a.decision === 'REJECTED');
      if (hasPending || !hasDecision) {
        if (currentOcc.status !== 'AWAITING_APPROVAL') {
          await this.scheduleRepo.updateOccurrenceStatusAsync(currentOcc.id, 'AWAITING_APPROVAL', {
            updatedAt: now.toISOString()
          });
        }
        return;
      }
      // Decision exists (user approved or rejected) -> resume execution
      await this.executeAndFinalizeOccurrence(schedule, currentOcc, task, now);
      return;
    }

    // Crash Case 4 (continued): Task is SUBMITTED or RECOVERING
    if (task.status === 'SUBMITTED' || task.status === 'RECOVERING') {
      await this.executeAndFinalizeOccurrence(schedule, currentOcc, task, now);
    }
  }

  private async processDueSchedule(schedule: Schedule, now: Date): Promise<void> {
    if (!schedule.nextRunAt) {
      return;
    }

    const nowMs = now.getTime();
    const dueMs = new Date(schedule.nextRunAt).getTime();
    if (dueMs > nowMs) {
      return;
    }

    // Overlap prevention: if an active occurrence exists for this schedule, record skip and advance slot
    const existingActive = await this.scheduleRepo.getActiveOccurrenceForScheduleAsync(schedule.id);
    if (existingActive) {
      const skipKey = `overlap:${schedule.nextRunAt}`;
      let nextSlot: string | null = null;
      if (schedule.scheduleType === 'INTERVAL' && schedule.intervalMs) {
        nextSlot = this.computeNextFutureSlot(dueMs, schedule.intervalMs, nowMs);
      } else if (schedule.scheduleType === 'CRON' && schedule.cronExpression) {
        nextSlot = computeNextCronRun(schedule.cronExpression, now, schedule.timezone ?? 'UTC').toISOString();
      }
      await this.persistSkippedOccurrenceAsync({
        schedule,
        occurrenceKey: skipKey,
        status: 'SKIPPED_OVERLAP',
        reason: `Skipped due to active occurrence '${existingActive.id}' (${existingActive.status}).`,
        nextRunAt: nextSlot,
        markCompleted: false,
        nowIso: now.toISOString(),
        auditDetails: {
          scheduleId: schedule.id,
          occurrenceKey: skipKey,
          reason: 'ACTIVE_OVERLAP',
          activeOccurrenceId: existingActive.id
        }
      });
      return;
    }

    // Determine target occurrence timestamp and nextRunAt (handling missed runs)
    let scheduledFor = schedule.nextRunAt;
    let nextFutureRunAt: string | null = null;

    if (schedule.scheduleType === 'ONE_TIME') {
      const isMissed = nowMs - dueMs > this.oneTimeMissedGraceMs;
      if (isMissed && schedule.missedRunPolicy === 'SKIP') {
        const missKey = `missed:${schedule.nextRunAt}`;
        await this.persistSkippedOccurrenceAsync({
          schedule,
          occurrenceKey: missKey,
          status: 'SKIPPED_MISSED',
          reason: 'One-time schedule missed while offline and missedRunPolicy=SKIP.',
          nextRunAt: null,
          markCompleted: true,
          nowIso: now.toISOString(),
          auditDetails: {
            scheduleId: schedule.id,
            occurrenceKey: missKey,
            reason: 'MISSED_ONE_TIME'
          }
        });
        return;
      }
      nextFutureRunAt = null;
    } else if (schedule.scheduleType === 'CRON' && schedule.cronExpression) {
      const cronWindow = evaluateCronWindow(
        schedule.cronExpression,
        new Date(dueMs),
        now,
        schedule.timezone ?? 'UTC'
      );
      if (cronWindow.missedCount >= 1) {
        if (schedule.missedRunPolicy === 'SKIP') {
          const missKey = `missed:${schedule.nextRunAt}`;
          const nextSlot = cronWindow.nextFutureSlot.toISOString();
          await this.persistSkippedOccurrenceAsync({
            schedule,
            occurrenceKey: missKey,
            status: 'SKIPPED_MISSED',
            reason: `Skipped ${cronWindow.missedCount} missed cron slot(s) under missedRunPolicy=SKIP.`,
            nextRunAt: nextSlot,
            markCompleted: false,
            nowIso: now.toISOString(),
            auditDetails: {
              scheduleId: schedule.id,
              occurrenceKey: missKey,
              missedIntervals: cronWindow.missedCount,
              reason: 'MISSED_CRON_SKIP',
              nextRunAt: nextSlot
            }
          });
          return;
        }
        scheduledFor = cronWindow.latestDueSlot.toISOString();
        nextFutureRunAt = cronWindow.nextFutureSlot.toISOString();
      } else {
        nextFutureRunAt = cronWindow.nextFutureSlot.toISOString();
      }
    } else if (schedule.intervalMs) {
      const missedIntervals = Math.floor((nowMs - dueMs) / schedule.intervalMs);
      if (missedIntervals >= 1) {
        if (schedule.missedRunPolicy === 'SKIP') {
          const missKey = `missed:${schedule.nextRunAt}`;
          const nextSlot = this.computeNextFutureSlot(dueMs, schedule.intervalMs, nowMs);
          await this.persistSkippedOccurrenceAsync({
            schedule,
            occurrenceKey: missKey,
            status: 'SKIPPED_MISSED',
            reason: `Skipped ${missedIntervals} missed interval(s) under missedRunPolicy=SKIP.`,
            nextRunAt: nextSlot,
            markCompleted: false,
            nowIso: now.toISOString(),
            auditDetails: {
              scheduleId: schedule.id,
              occurrenceKey: missKey,
              missedIntervals,
              reason: 'MISSED_INTERVAL_SKIP',
              nextRunAt: nextSlot
            }
          });
          return;
        }
        // RUN_ONCE: fire once for the latest due slot and advance nextRunAt past now
        const latestSlotMs = dueMs + missedIntervals * schedule.intervalMs;
        scheduledFor = new Date(latestSlotMs).toISOString();
        nextFutureRunAt = new Date(latestSlotMs + schedule.intervalMs).toISOString();
      } else {
        nextFutureRunAt = new Date(dueMs + schedule.intervalMs).toISOString();
      }
    }

    const occurrenceKey = schedule.scheduleType === 'ONE_TIME'
      ? `once:${scheduledFor}`
      : `slot:${scheduledFor}`;

    // Phase 1: Durable Claim (DB-enforced uniqueness prevents duplicates & overlaps)
    const claimResult = await this.scheduleRepo.tryClaimOccurrenceAsync({
      scheduleId: schedule.id,
      occurrenceKey,
      scheduledFor,
      claimedAt: now.toISOString()
    });

    if (!claimResult.claimed) {
      if (claimResult.reason === 'ACTIVE_OVERLAP') {
        await this.scheduleRepo.recordSkippedOccurrenceAsync({
          scheduleId: schedule.id,
          occurrenceKey: `overlap:${scheduledFor}`,
          scheduledFor,
          status: 'SKIPPED_OVERLAP',
          reason: 'Skipped due to DB-enforced active occurrence constraint.',
          nowIso: now.toISOString()
        });
      }
      if (schedule.scheduleType === 'INTERVAL' && schedule.intervalMs) {
        await this.scheduleRepo.advanceNextRunAtAsync(
          schedule.id,
          this.computeNextFutureSlot(dueMs, schedule.intervalMs, nowMs),
          now.toISOString()
        );
      } else if (schedule.scheduleType === 'CRON' && schedule.cronExpression) {
        await this.scheduleRepo.advanceNextRunAtAsync(
          schedule.id,
          computeNextCronRun(schedule.cronExpression, now, schedule.timezone ?? 'UTC').toISOString(),
          now.toISOString()
        );
      } else if (schedule.scheduleType === 'ONE_TIME' && claimResult.reason === 'DUPLICATE_KEY') {
        await this.scheduleRepo.advanceNextRunAtAsync(schedule.id, null, now.toISOString());
      }
      return;
    }

    const claimedOcc = claimResult.occurrence;
    this.faultHooks?.afterClaim?.(claimedOcc);

    // Phase 2: Crash-Safe Task Creation + Occurrence Link + NextRunAt Advancement
    const linkedOcc = await this.createTaskAndLinkOccurrence(schedule, claimedOcc, now, false, nextFutureRunAt);
    const task = (await this.taskRepo.getTaskByIdAsync(linkedOcc.taskId!))!;

    // Phase 3: Execute & Finalize
    await this.executeAndFinalizeOccurrence(schedule, linkedOcc, task, now);
  }

  private async createTaskAndLinkOccurrence(
    schedule: Schedule,
    occ: ScheduleOccurrence,
    now: Date,
    isRecovery: boolean,
    nextFutureRunAt?: string | null
  ): Promise<ScheduleOccurrence> {
    const taskId = deterministicTaskIdForOccurrence(occ.id);
    const extraMeta = schedule.metadataJson
      ? (JSON.parse(schedule.metadataJson) as Record<string, unknown>)
      : {};

    // Step 2a: Idempotent task creation (deterministic task ID prevents duplicates)
    const createTaskInput = {
      id: taskId,
      goal: schedule.goal,
      scope: {
        scopeType: schedule.scopeType,
        scopeId: schedule.scopeId
      },
      metadata: {
        ...extraMeta,
        scheduleId: schedule.id,
        occurrenceId: occ.id,
        occurrenceKey: occ.occurrenceKey,
        scheduledFor: occ.scheduledFor
      }
    };

    let task: Task;
    if (this.taskRepo.isPostgres) {
      let existing = await this.taskRepo.getTaskByIdAsync(taskId);
      if (!existing) {
        existing = await this.hostAuthority.createTaskAsync(this.taskRepo, createTaskInput);
        await this.auditRepo.appendEventAsync({
          taskId: existing.id,
          eventType: 'TASK_CREATED',
          actor: 'SYSTEM',
          details: {
            goal: existing.goal,
            scope: { scopeType: schedule.scopeType, scopeId: schedule.scopeId },
            scheduleId: schedule.id,
            occurrenceId: occ.id
          }
        });
      }
      task = existing;
    } else {
      task = this.scheduleRepo.db.transaction(() => {
        let existing = this.taskRepo.getTaskById(taskId);
        if (!existing) {
          existing = this.hostAuthority.createTask(this.taskRepo, createTaskInput);

          this.auditRepo.appendEvent({
            taskId: existing.id,
            eventType: 'TASK_CREATED',
            actor: 'SYSTEM',
            details: {
              goal: existing.goal,
              scope: { scopeType: schedule.scopeType, scopeId: schedule.scopeId },
              scheduleId: schedule.id,
              occurrenceId: occ.id
            }
          });
        }
        return existing;
      });
    }

    this.faultHooks?.afterTaskCreate?.(occ, task);

    // Step 2b: Link task to occurrence and advance nextRunAt atomically
    if (!this.scheduleRepo.isPostgres) {
      return this.scheduleRepo.db.transaction(() => {
        const linked = this.scheduleRepo.linkTaskToOccurrence(occ.id, task.id, 'TASK_CREATED', now.toISOString());

        if (nextFutureRunAt !== undefined) {
          this.scheduleRepo.advanceNextRunAt(schedule.id, nextFutureRunAt, now.toISOString());
        } else if (schedule.scheduleType === 'ONE_TIME') {
          this.scheduleRepo.advanceNextRunAt(schedule.id, null, now.toISOString());
        } else if (schedule.scheduleType === 'INTERVAL' && schedule.intervalMs) {
          const dueMs = new Date(occ.scheduledFor).getTime();
          this.scheduleRepo.advanceNextRunAt(
            schedule.id,
            this.computeNextFutureSlot(dueMs, schedule.intervalMs, now.getTime()),
            now.toISOString()
          );
        } else if (schedule.scheduleType === 'CRON' && schedule.cronExpression) {
          this.scheduleRepo.advanceNextRunAt(
            schedule.id,
            computeNextCronRun(schedule.cronExpression, now, schedule.timezone ?? 'UTC').toISOString(),
            now.toISOString()
          );
        }

        this.appendSchedulerAudit(
          isRecovery ? 'SCHEDULE_OCCURRENCE_RECOVERED' : 'SCHEDULE_OCCURRENCE_CLAIMED',
          'SYSTEM',
          {
            scheduleId: schedule.id,
            occurrenceId: occ.id,
            occurrenceKey: occ.occurrenceKey,
            taskId: task.id
          },
          task.id
        );

        return linked;
      });
    }

    return this.scheduleRepo.transactionAsync(async () => {
      const linked = await this.scheduleRepo.linkTaskToOccurrenceAsync(occ.id, task.id, 'TASK_CREATED', now.toISOString());

      if (nextFutureRunAt !== undefined) {
        await this.scheduleRepo.advanceNextRunAtAsync(schedule.id, nextFutureRunAt, now.toISOString());
      } else if (schedule.scheduleType === 'ONE_TIME') {
        await this.scheduleRepo.advanceNextRunAtAsync(schedule.id, null, now.toISOString());
      } else if (schedule.scheduleType === 'INTERVAL' && schedule.intervalMs) {
        const dueMs = new Date(occ.scheduledFor).getTime();
        await this.scheduleRepo.advanceNextRunAtAsync(
          schedule.id,
          this.computeNextFutureSlot(dueMs, schedule.intervalMs, now.getTime()),
          now.toISOString()
        );
      } else if (schedule.scheduleType === 'CRON' && schedule.cronExpression) {
        await this.scheduleRepo.advanceNextRunAtAsync(
          schedule.id,
          computeNextCronRun(schedule.cronExpression, now, schedule.timezone ?? 'UTC').toISOString(),
          now.toISOString()
        );
      }

      await this.appendSchedulerAuditAsync(
        isRecovery ? 'SCHEDULE_OCCURRENCE_RECOVERED' : 'SCHEDULE_OCCURRENCE_CLAIMED',
        'SYSTEM',
        {
          scheduleId: schedule.id,
          occurrenceId: occ.id,
          occurrenceKey: occ.occurrenceKey,
          taskId: task.id
        },
        task.id
      );

      return linked;
    });
  }

  private async executeAndFinalizeOccurrence(
    schedule: Schedule,
    occ: ScheduleOccurrence,
    initialTask: Task,
    now: Date
  ): Promise<void> {
    await this.scheduleRepo.updateOccurrenceStatusAsync(occ.id, 'RUNNING', {
      startedAt: occ.startedAt ?? now.toISOString(),
      updatedAt: now.toISOString()
    });

    await this.eventBus?.emitAsync({
      type: 'occurrence.updated',
      scope: { scopeType: schedule.scopeType, scopeId: schedule.scopeId },
      scheduleId: schedule.id,
      taskId: initialTask.id,
      data: { occurrenceId: occ.id, status: 'RUNNING' }
    });

    let currentTask = (await this.taskRepo.getTaskByIdAsync(initialTask.id)) ?? initialTask;

    // Schedule-level human approval gate (never auto-approve)
    if (schedule.requireApproval) {
      const approvals = await this.taskRepo.getApprovalRequestsByTaskIdAsync(currentTask.id);
      const gateApproval = approvals.find((a) => a.actionSummary.startsWith('Approve scheduled '));
      if (!gateApproval) {
        const approvalParams = {
          gateStep: {
            taskId: currentTask.id,
            stepOrder: 0,
            description: `Human approval gate for scheduled ${schedule.jobKind ?? 'AGENT_TASK'} '${schedule.name}'`,
            toolName: schedule.jobKind === 'MEMORY_MAINTENANCE' ? 'memory_maintenance' : 'scheduled_execution',
            toolArguments: { scheduleId: schedule.id, occurrenceId: occ.id },
            maxRetries: 0
          },
          expiresAt: new Date(Math.max(Date.now(), now.getTime()) + 60 * 60_000).toISOString()
        };
        let approvalId: string;
        if (this.taskRepo.isPostgres) {
          const gateStep = await this.taskRepo.createStepAsync(approvalParams.gateStep);
          await this.taskRepo.updateStepStatusAsync(gateStep.id, 'VERIFIED');
          const approval = await this.taskRepo.createApprovalRequestAsync({
            taskId: currentTask.id,
            stepId: gateStep.id,
            riskTier: 'TIER_3',
            actionSummary: `Approve scheduled ${schedule.jobKind ?? 'AGENT_TASK'}: ${schedule.name}`,
            targetResource: `schedule:${schedule.id}`,
            parameterDiff: {
              scheduleId: schedule.id,
              occurrenceId: occ.id,
              jobKind: schedule.jobKind ?? 'AGENT_TASK',
              scopeType: schedule.scopeType,
              scopeId: schedule.scopeId
            },
            expiresAt: approvalParams.expiresAt
          });
          approvalId = approval.id;
          if (currentTask.status === 'SUBMITTED') {
            await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'SUBMITTED', 'PLANNING');
            currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'PLANNING', 'AWAITING_APPROVAL');
          }
          await this.scheduleRepo.updateOccurrenceStatusAsync(occ.id, 'AWAITING_APPROVAL', {
            updatedAt: new Date().toISOString()
          });
          await this.appendSchedulerAuditAsync('BACKGROUND_JOB_APPROVAL_REQUESTED', 'POLICY_ENGINE', {
            scheduleId: schedule.id,
            occurrenceId: occ.id,
            approvalId,
            taskId: currentTask.id
          }, currentTask.id);
        } else {
          this.scheduleRepo.db.transaction(() => {
            const gateStep = this.taskRepo.createStep(approvalParams.gateStep);
            this.taskRepo.updateStepStatus(gateStep.id, 'VERIFIED');
            const approval = this.taskRepo.createApprovalRequest({
              taskId: currentTask.id,
              stepId: gateStep.id,
              riskTier: 'TIER_3',
              actionSummary: `Approve scheduled ${schedule.jobKind ?? 'AGENT_TASK'}: ${schedule.name}`,
              targetResource: `schedule:${schedule.id}`,
              parameterDiff: {
                scheduleId: schedule.id,
                occurrenceId: occ.id,
                jobKind: schedule.jobKind ?? 'AGENT_TASK',
                scopeType: schedule.scopeType,
                scopeId: schedule.scopeId
              },
              expiresAt: approvalParams.expiresAt
            });
            approvalId = approval.id;
            if (currentTask.status === 'SUBMITTED') {
              this.taskRepo.updateTaskStatus(currentTask.id, 'SUBMITTED', 'PLANNING');
              currentTask = this.taskRepo.updateTaskStatus(currentTask.id, 'PLANNING', 'AWAITING_APPROVAL');
            }
            this.scheduleRepo.updateOccurrenceStatus(occ.id, 'AWAITING_APPROVAL', {
              updatedAt: new Date().toISOString()
            });
            this.appendSchedulerAudit('BACKGROUND_JOB_APPROVAL_REQUESTED', 'POLICY_ENGINE', {
              scheduleId: schedule.id,
              occurrenceId: occ.id,
              approvalId,
              taskId: currentTask.id
            }, currentTask.id);
          });
        }
        await this.eventBus?.emitAsync({
          type: 'approval.requested',
          scope: { scopeType: schedule.scopeType, scopeId: schedule.scopeId },
          scheduleId: schedule.id,
          taskId: currentTask.id,
          data: { occurrenceId: occ.id, status: 'AWAITING_APPROVAL' }
        });
        return;
      }

      if (gateApproval.decision === 'PENDING') {
        if (occ.status !== 'AWAITING_APPROVAL') {
          await this.scheduleRepo.updateOccurrenceStatusAsync(occ.id, 'AWAITING_APPROVAL', {
            updatedAt: new Date().toISOString()
          });
        }
        return;
      }

      if (gateApproval.decision === 'REJECTED' || gateApproval.decision === 'EXPIRED') {
        if (currentTask.status === 'AWAITING_APPROVAL') {
          currentTask = await this.taskRepo.updateTaskStatusAsync(
            currentTask.id,
            'AWAITING_APPROVAL',
            'CANCELLED',
            `Schedule approval ${gateApproval.decision.toLowerCase()}.`
          );
        }
        await this.finalizeFromTerminalTaskAsync(schedule, occ, currentTask, new Date());
        return;
      }

      // APPROVED: advance out of AWAITING_APPROVAL for planning or maintenance execution
      if (currentTask.status === 'AWAITING_APPROVAL') {
        currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'AWAITING_APPROVAL', 'EXECUTING');
        if (schedule.jobKind !== 'MEMORY_MAINTENANCE') {
          currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'EXECUTING', 'VERIFYING');
          currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'VERIFYING', 'PLANNING');
        }
      }
    }

    const timeoutMs = schedule.executionTimeoutMs ?? 300_000;
    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timeoutHandle = setTimeout(() => {
        reject(new Error(`Scheduled execution '${schedule.id}' timed out after ${timeoutMs}ms.`));
      }, timeoutMs);
      timeoutHandle.unref?.();
    });

    let finalTask: Task;
    try {
      if (schedule.jobKind === 'MEMORY_MAINTENANCE') {
        if (!this.maintenanceService) {
          throw new ValidationError('MemoryMaintenanceService is not configured on TaskScheduler.');
        }
        if (currentTask.status === 'SUBMITTED') {
          currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'SUBMITTED', 'PLANNING');
          currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'PLANNING', 'EXECUTING');
        } else if (currentTask.status === 'PLANNING') {
          currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'PLANNING', 'EXECUTING');
        }
        const agentCaller = await this.authorizer.authorizeAgentAsync({
          taskId: currentTask.id,
          agentId: 'scheduled-maintenance'
        });
        const config = schedule.maintenanceConfigJson
          ? (JSON.parse(schedule.maintenanceConfigJson) as MemoryMaintenanceConfig)
          : undefined;

        await Promise.race([
          this.maintenanceService.runMaintenance(agentCaller, {
            scheduleId: schedule.id,
            config,
            now
          }),
          timeoutPromise
        ]);

        currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'EXECUTING', 'VERIFYING');
        finalTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'VERIFYING', 'COMPLETED');
      } else if (schedule.jobKind === 'PROACTIVE_REMEDIATION_SCAN' || schedule.jobKind === 'REMEDIATION_MAINTENANCE') {
        if (!this.remediationService) {
          throw new ValidationError('MemoryRemediationService is not configured on TaskScheduler.');
        }
        if (currentTask.status === 'SUBMITTED') {
          currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'SUBMITTED', 'PLANNING');
          currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'PLANNING', 'EXECUTING');
        } else if (currentTask.status === 'PLANNING') {
          currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'PLANNING', 'EXECUTING');
        }

        const workerId = `sched-${schedule.id.slice(0, 8)}-${occ.id.slice(0, 8)}`;
        const leaseResourceId = `schedule:${schedule.id}`;
        let heldLease: { leaseToken: string; fencingToken: number } | null = null;
        if (this.leaseAdapter) {
          const acq = await this.leaseAdapter.acquireLease({
            resourceType: 'MAINTENANCE_SWEEP',
            resourceId: leaseResourceId,
            workerId,
            leaseDurationMs: Math.max(5000, timeoutMs),
            nowIso: now.toISOString(),
            metadata: {
              scopeType: schedule.scopeType,
              scopeId: schedule.scopeId,
              scheduleId: schedule.id,
              jobKind: schedule.jobKind
            }
          });
          if (!acq.acquired || !acq.lease) {
            throw new LeaseFencingError(
              `Schedule '${schedule.id}' skipped because another worker holds active lease on '${leaseResourceId}'.`,
              schedule.id
            );
          }
          heldLease = { leaseToken: acq.lease.leaseToken, fencingToken: acq.lease.fencingToken };
        }

        try {
          // Strict non-escalating AGENT identity: may scan and create proposals, NEVER approve/mutate memories!
          const agentCaller = await this.authorizer.authorizeAgentAsync({
            taskId: currentTask.id,
            agentId: schedule.jobKind === 'PROACTIVE_REMEDIATION_SCAN' ? 'scheduled-proactive-scan' : 'scheduled-remediation-maintenance'
          });
          const rawConfig = schedule.maintenanceConfigJson
            ? (JSON.parse(schedule.maintenanceConfigJson) as Record<string, unknown>)
            : {};

          if (schedule.jobKind === 'PROACTIVE_REMEDIATION_SCAN') {
            const scanCfg = rawConfig as ProactiveScanScheduleConfig;
            await Promise.race([
              this.remediationService!.runProactiveMonitorAsync(agentCaller, {
                ...scanCfg,
                trigger: 'SCHEDULED',
                scheduleId: schedule.id,
                occurrenceId: occ.id,
                workerId,
                ...(heldLease ? { leaseToken: heldLease.leaseToken, fencingToken: heldLease.fencingToken, leaseResourceId } : {}),
                now
              }),
              timeoutPromise
            ]);
          } else {
            const maintCfg = rawConfig as RemediationMaintenanceConfig;
            await Promise.race([
              this.remediationService!.runRemediationMaintenanceAsync(agentCaller, {
                config: maintCfg,
                scheduleId: schedule.id,
                workerId,
                ...(heldLease ? { leaseToken: heldLease.leaseToken, fencingToken: heldLease.fencingToken, leaseResourceId } : {}),
                now
              }),
              timeoutPromise
            ]);
          }

          if (this.leaseAdapter && heldLease) {
            await this.leaseAdapter.assertValidLease({
              resourceType: 'MAINTENANCE_SWEEP',
              resourceId: leaseResourceId,
              workerId,
              leaseToken: heldLease.leaseToken,
              fencingToken: heldLease.fencingToken,
              nowIso: now.toISOString()
            });
          }

          currentTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'EXECUTING', 'VERIFYING');
          finalTask = await this.taskRepo.updateTaskStatusAsync(currentTask.id, 'VERIFYING', 'COMPLETED');
        } catch (err) {
          if (err instanceof LeaseFencingError || (err instanceof Error && err.name === 'LeaseLostError')) {
            await this.eventBus?.emitAsync({
              type: 'worker.lease_lost',
              scope: { scopeType: schedule.scopeType, scopeId: schedule.scopeId },
              scheduleId: schedule.id,
              taskId: currentTask.id,
              data: {
                scheduleId: schedule.id,
                occurrenceId: occ.id,
                workerId,
                reason: err instanceof Error ? err.message : String(err)
              }
            });
          }
          throw err;
        } finally {
          if (this.leaseAdapter && heldLease) {
            await this.leaseAdapter.releaseLease({
              resourceType: 'MAINTENANCE_SWEEP',
              resourceId: leaseResourceId,
              workerId,
              leaseToken: heldLease.leaseToken,
              fencingToken: heldLease.fencingToken,
              nowIso: now.toISOString()
            });
          }
        }
      } else {
        finalTask = await Promise.race([
          this.coordinator.runToCompletion(currentTask.id),
          timeoutPromise
        ]);
      }
    } catch (err) {
      const msg = defaultSecretScrubber.scrub(err instanceof Error ? err.message : String(err));
      const latest = await this.taskRepo.getTaskByIdAsync(currentTask.id);
      if (latest && !TaskStateMachine.isTerminal(latest.status) && TaskStateMachine.canTransition(latest.status, 'FAILED')) {
        await this.taskRepo.updateTaskStatusAsync(latest.id, latest.status, 'FAILED', msg);
      }
      await this.finalizeOccurrenceAsync(schedule, occ, 'FAILED', msg, new Date());
      return;
    } finally {
      if (timeoutHandle) {
        clearTimeout(timeoutHandle);
      }
    }

    this.faultHooks?.beforeFinalize?.(occ, finalTask);

    if (finalTask.status === 'AWAITING_APPROVAL') {
      // NEVER auto-approve! Hold occurrence in AWAITING_APPROVAL.
      await this.scheduleRepo.updateOccurrenceStatusAsync(occ.id, 'AWAITING_APPROVAL', {
        updatedAt: new Date().toISOString()
      });
      await this.eventBus?.emitAsync({
        type: 'approval.requested',
        scope: { scopeType: schedule.scopeType, scopeId: schedule.scopeId },
        scheduleId: schedule.id,
        taskId: finalTask.id,
        data: { occurrenceId: occ.id, status: 'AWAITING_APPROVAL' }
      });
      return;
    }

    if (TaskStateMachine.isTerminal(finalTask.status)) {
      await this.finalizeFromTerminalTaskAsync(schedule, occ, finalTask, new Date());
    }
  }

  private async finalizeFromTerminalTaskAsync(
    schedule: Schedule,
    occ: ScheduleOccurrence,
    task: Task,
    now: Date
  ): Promise<void> {
    if (task.status === 'COMPLETED') {
      await this.finalizeOccurrenceAsync(schedule, occ, 'SUCCEEDED', null, now, task.id);
    } else if (task.status === 'CANCELLED') {
      await this.finalizeOccurrenceAsync(schedule, occ, 'CANCELLED', task.errorSummary ?? 'Task cancelled.', now, task.id);
    } else {
      await this.finalizeOccurrenceAsync(
        schedule,
        occ,
        'FAILED',
        task.errorSummary ?? `Task ended with status '${task.status}'.`,
        now,
        task.id
      );
    }
  }

  private async finalizeOccurrenceAsync(
    schedule: Schedule,
    occ: ScheduleOccurrence,
    outcome: 'SUCCEEDED' | 'FAILED' | 'CANCELLED',
    errorSummary: string | null,
    now: Date,
    taskId: string | null = occ.taskId
  ): Promise<void> {
    const nowIso = now.toISOString();
    const markCompleted = schedule.scheduleType === 'ONE_TIME';
    const safeError = errorSummary ? defaultSecretScrubber.scrub(errorSummary) : null;

    const { updatedSchedule, updatedOcc } = !this.scheduleRepo.isPostgres
      ? this.scheduleRepo.db.transaction(() => {
          const nextOcc = this.scheduleRepo.updateOccurrenceStatus(occ.id, outcome, {
            completedAt: nowIso,
            errorSummary: safeError,
            updatedAt: nowIso
          });

          const nextSchedule = this.scheduleRepo.recordOccurrenceOutcomeOnSchedule({
            scheduleId: schedule.id,
            taskId,
            succeeded: outcome === 'SUCCEEDED',
            cancelled: outcome === 'CANCELLED',
            ranAt: nowIso,
            markCompleted,
            errorSummary: safeError
          });

          if (outcome === 'SUCCEEDED') {
            this.appendSchedulerAudit('SCHEDULE_OCCURRENCE_SUCCEEDED', 'SYSTEM', {
              scheduleId: schedule.id,
              occurrenceId: occ.id,
              taskId
            }, taskId ?? undefined);
          } else if (outcome === 'FAILED') {
            this.appendSchedulerAudit('SCHEDULE_OCCURRENCE_FAILED', 'SYSTEM', {
              scheduleId: schedule.id,
              occurrenceId: occ.id,
              taskId,
              errorSummary,
              consecutiveFailures: nextSchedule.consecutiveFailures,
              maxConsecutiveFailures: nextSchedule.maxConsecutiveFailures
            }, taskId ?? undefined);

            if (schedule.status === 'ACTIVE' && nextSchedule.status === 'PAUSED') {
              this.appendSchedulerAudit('SCHEDULE_AUTO_PAUSED', 'SYSTEM', {
                scheduleId: schedule.id,
                consecutiveFailures: nextSchedule.consecutiveFailures,
                reason: nextSchedule.pausedReason
              });
            }
          }

          if (schedule.status === 'ACTIVE' && nextSchedule.status === 'COMPLETED') {
            this.appendSchedulerAudit('SCHEDULE_COMPLETED', 'SYSTEM', {
              scheduleId: schedule.id
            });
          }

          return { updatedSchedule: nextSchedule, updatedOcc: nextOcc };
        })
      : await this.scheduleRepo.transactionAsync(async () => {
          const nextOcc = await this.scheduleRepo.updateOccurrenceStatusAsync(occ.id, outcome, {
            completedAt: nowIso,
            errorSummary: safeError,
            updatedAt: nowIso
          });

          const nextSchedule = await this.scheduleRepo.recordOccurrenceOutcomeOnScheduleAsync({
            scheduleId: schedule.id,
            taskId,
            succeeded: outcome === 'SUCCEEDED',
            cancelled: outcome === 'CANCELLED',
            ranAt: nowIso,
            markCompleted,
            errorSummary: safeError
          });

          if (outcome === 'SUCCEEDED') {
            await this.appendSchedulerAuditAsync('SCHEDULE_OCCURRENCE_SUCCEEDED', 'SYSTEM', {
              scheduleId: schedule.id,
              occurrenceId: occ.id,
              taskId
            }, taskId ?? undefined);
          } else if (outcome === 'FAILED') {
            await this.appendSchedulerAuditAsync('SCHEDULE_OCCURRENCE_FAILED', 'SYSTEM', {
              scheduleId: schedule.id,
              occurrenceId: occ.id,
              taskId,
              errorSummary,
              consecutiveFailures: nextSchedule.consecutiveFailures,
              maxConsecutiveFailures: nextSchedule.maxConsecutiveFailures
            }, taskId ?? undefined);

            if (schedule.status === 'ACTIVE' && nextSchedule.status === 'PAUSED') {
              await this.appendSchedulerAuditAsync('SCHEDULE_AUTO_PAUSED', 'SYSTEM', {
                scheduleId: schedule.id,
                consecutiveFailures: nextSchedule.consecutiveFailures,
                reason: nextSchedule.pausedReason
              });
            }
          }

          if (schedule.status === 'ACTIVE' && nextSchedule.status === 'COMPLETED') {
            await this.appendSchedulerAuditAsync('SCHEDULE_COMPLETED', 'SYSTEM', {
              scheduleId: schedule.id
            });
          }

          return { updatedSchedule: nextSchedule, updatedOcc: nextOcc };
        });

    await this.eventBus?.emitAsync({
      type: 'occurrence.updated',
      scope: { scopeType: schedule.scopeType, scopeId: schedule.scopeId },
      scheduleId: schedule.id,
      taskId: taskId ?? undefined,
      data: { occurrence: updatedOcc }
    });

    if (updatedSchedule.status !== schedule.status) {
      await this.eventBus?.emitAsync({
        type: 'schedule.updated',
        scope: { scopeType: updatedSchedule.scopeType, scopeId: updatedSchedule.scopeId },
        scheduleId: updatedSchedule.id,
        data: { schedule: updatedSchedule }
      });
    }
  }

  private async persistSkippedOccurrenceAsync(params: {
    readonly schedule: Schedule;
    readonly occurrenceKey: string;
    readonly status: 'SKIPPED_OVERLAP' | 'SKIPPED_MISSED';
    readonly reason: string;
    readonly nextRunAt: string | null;
    readonly markCompleted: boolean;
    readonly nowIso: string;
    readonly auditDetails: Record<string, unknown>;
  }): Promise<void> {
    if (!this.scheduleRepo.isPostgres) {
      this.scheduleRepo.db.transaction(() => {
        this.scheduleRepo.recordSkippedOccurrence({
          scheduleId: params.schedule.id,
          occurrenceKey: params.occurrenceKey,
          scheduledFor: params.schedule.nextRunAt!,
          status: params.status,
          reason: params.reason,
          nowIso: params.nowIso
        });
        if (params.markCompleted) {
          this.scheduleRepo.updateScheduleStatus(params.schedule.id, 'ACTIVE', 'COMPLETED', {
            nextRunAt: null,
            updatedAt: params.nowIso
          });
        } else {
          this.scheduleRepo.advanceNextRunAt(params.schedule.id, params.nextRunAt, params.nowIso);
        }
        this.appendSchedulerAudit('SCHEDULE_OCCURRENCE_SKIPPED', 'SYSTEM', params.auditDetails);
      });
      return;
    }

    await this.scheduleRepo.transactionAsync(async () => {
      await this.scheduleRepo.recordSkippedOccurrenceAsync({
        scheduleId: params.schedule.id,
        occurrenceKey: params.occurrenceKey,
        scheduledFor: params.schedule.nextRunAt!,
        status: params.status,
        reason: params.reason,
        nowIso: params.nowIso
      });
      if (params.markCompleted) {
        await this.scheduleRepo.updateScheduleStatusAsync(params.schedule.id, 'ACTIVE', 'COMPLETED', {
          nextRunAt: null,
          updatedAt: params.nowIso
        });
      } else {
        await this.scheduleRepo.advanceNextRunAtAsync(params.schedule.id, params.nextRunAt, params.nowIso);
      }
      await this.appendSchedulerAuditAsync('SCHEDULE_OCCURRENCE_SKIPPED', 'SYSTEM', params.auditDetails);
    });
  }

  private computeNextFutureSlot(dueMs: number, intervalMs: number, nowMs: number): string {
    if (dueMs > nowMs) {
      return new Date(dueMs).toISOString();
    }
    const elapsed = Math.floor((nowMs - dueMs) / intervalMs) + 1;
    return new Date(dueMs + elapsed * intervalMs).toISOString();
  }

  private verifyCaller(caller: CallerContext, permission: 'READ' | 'WRITE'): CallerContext {
    const verified = this.authorizer.verify(caller);
    validateScope(verified.scope.scopeType, verified.scope.scopeId);

    const perms = verified.permissions instanceof Set
      ? verified.permissions
      : new Set(verified.permissions);

    if (!perms.has(permission)) {
      throw new SecurityViolationError(
        `Caller '${verified.actor}' lacks '${permission}' permission for schedule operation.`,
        'PERMISSION_DENIED'
      );
    }

    return verified;
  }

  private assertScheduleScope(schedule: Schedule, caller: CallerContext): void {
    if (schedule.scopeType !== caller.scope.scopeType || schedule.scopeId !== caller.scope.scopeId) {
      throw new SecurityViolationError(
        `Schedule '${schedule.id}' belongs to scope '${schedule.scopeType}:${schedule.scopeId}', not caller scope '${caller.scope.scopeType}:${caller.scope.scopeId}'.`,
        'SCHEDULE_SCOPE_MISMATCH'
      );
    }
  }

  private assertScheduleOwnershipOrAdmin(schedule: Schedule, caller: CallerContext, action: string): void {
    const perms = caller.permissions instanceof Set ? caller.permissions : new Set(caller.permissions);
    const isAdmin = perms.has('APPROVE') && perms.has('DELETE');
    const callerOwner = caller.principalId ?? caller.actor;
    if (schedule.ownerPrincipalId && callerOwner !== schedule.ownerPrincipalId && !isAdmin && caller.actor !== 'SYSTEM') {
      throw new SecurityViolationError(
        `Caller '${callerOwner}' is not the owner of schedule '${schedule.id}' and cannot '${action}' it.`,
        'SCHEDULE_OWNERSHIP_VIOLATION'
      );
    }
  }

  private appendSchedulerAudit(
    eventType:
      | 'SCHEDULE_CREATED'
      | 'SCHEDULE_UPDATED'
      | 'SCHEDULE_PAUSED'
      | 'SCHEDULE_RESUMED'
      | 'SCHEDULE_CANCELLED'
      | 'SCHEDULE_COMPLETED'
      | 'SCHEDULE_AUTO_PAUSED'
      | 'SCHEDULE_OCCURRENCE_CLAIMED'
      | 'SCHEDULE_OCCURRENCE_SKIPPED'
      | 'SCHEDULE_OCCURRENCE_SUCCEEDED'
      | 'SCHEDULE_OCCURRENCE_FAILED'
      | 'SCHEDULE_OCCURRENCE_RECOVERED'
      | 'BACKGROUND_JOB_APPROVAL_REQUESTED',
    actor: 'USER' | 'SYSTEM' | 'POLICY_ENGINE',
    details: Record<string, unknown>,
    preferredTaskId?: string
  ): void {
    const taskId = preferredTaskId ?? this.getOrCreateSystemSchedulerTaskId();
    this.auditRepo.appendEvent({
      taskId,
      eventType,
      actor,
      details
    });
  }

  private async appendSchedulerAuditAsync(
    eventType:
      | 'SCHEDULE_CREATED'
      | 'SCHEDULE_UPDATED'
      | 'SCHEDULE_PAUSED'
      | 'SCHEDULE_RESUMED'
      | 'SCHEDULE_CANCELLED'
      | 'SCHEDULE_COMPLETED'
      | 'SCHEDULE_AUTO_PAUSED'
      | 'SCHEDULE_OCCURRENCE_CLAIMED'
      | 'SCHEDULE_OCCURRENCE_SKIPPED'
      | 'SCHEDULE_OCCURRENCE_SUCCEEDED'
      | 'SCHEDULE_OCCURRENCE_FAILED'
      | 'SCHEDULE_OCCURRENCE_RECOVERED'
      | 'BACKGROUND_JOB_APPROVAL_REQUESTED',
    actor: 'USER' | 'SYSTEM' | 'POLICY_ENGINE',
    details: Record<string, unknown>,
    preferredTaskId?: string
  ): Promise<void> {
    const taskId = preferredTaskId ?? (await this.ensureSystemSchedulerTaskAsync());
    await this.auditRepo.appendEventAsync({
      taskId,
      eventType,
      actor,
      details
    });
  }

  private async ensureSystemSchedulerTaskAsync(): Promise<string> {
    if (!this.systemTaskInitialized) {
      const existing = await this.taskRepo.getTaskByIdAsync(SYSTEM_SCHEDULER_TASK_ID);
      if (!existing) {
        await this.hostAuthority.createTaskAsync(this.taskRepo, {
          id: SYSTEM_SCHEDULER_TASK_ID,
          goal: 'System persistent scheduler audit anchor',
          scope: { scopeType: 'GLOBAL', scopeId: 'default' }
        });
      }
      this.systemTaskInitialized = true;
    }
    return SYSTEM_SCHEDULER_TASK_ID;
  }

  private getOrCreateSystemSchedulerTaskId(): string {
    if (!this.systemTaskInitialized) {
      const existing = this.taskRepo.getTaskById(SYSTEM_SCHEDULER_TASK_ID);
      if (!existing) {
        this.hostAuthority.createTask(this.taskRepo, {
          id: SYSTEM_SCHEDULER_TASK_ID,
          goal: 'System persistent scheduler audit anchor',
          scope: { scopeType: 'GLOBAL', scopeId: 'default' }
        });
      }
      this.systemTaskInitialized = true;
    }
    return SYSTEM_SCHEDULER_TASK_ID;
  }
}
