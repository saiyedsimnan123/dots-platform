/**
 * Next-Generation Dots AI Platform - Scoped Runtime Event Bus
 *
 * Architectural Mandate:
 * Broadcasts real-time operational events (tasks, approvals, schedules) to SSE
 * subscribers while enforcing strict scope isolation and secret scrubbing.
 */

import { randomUUID } from 'node:crypto';
import type { ScopeIdentifier } from '../domain/types.ts';
import { EventPersistenceError } from '../domain/errors.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';
import {
  EVENT_JOURNAL_SCHEMA_VERSION,
  type EventJournalRepository,
  type PersistedJournalEvent
} from '../storage/event-journal-repository.ts';
import type { OperationalLogger } from './logger.ts';
import {
  PostgresEventNotificationRelay,
  type PostgresEventRelayStatus
} from './pg-event-notifier.ts';

const SENSITIVE_KEY_PATTERN = /(?:token|secret|password|passphrase|passwd|apikey|api_key|privatekey|authorization|credential|_scopeAttestation|_proof)/i;

export type RuntimeEventType =
  | 'task.created'
  | 'task.updated'
  | 'approval.requested'
  | 'approval.decided'
  | 'schedule.created'
  | 'schedule.updated'
  | 'occurrence.updated'
  | 'background_job.updated'
  | 'lease.updated'
  | 'worker.lease_lost'
  | 'maintenance.report_created'
  | 'maintenance.conflict_detected'
  | 'scan.started'
  | 'scan.completed'
  | 'scan.failed'
  | 'remediation.updated'
  | 'remediation.proposed'
  | 'remediation.awaiting_approval'
  | 'remediation.approved'
  | 'remediation.rejected'
  | 'remediation.expired'
  | 'remediation.completed'
  | 'remediation.failed'
  | 'remediation.maintenance_completed'
  | 'remediation.policy_updated';

export interface RuntimeEvent {
  readonly id: string;
  readonly seq?: number;
  readonly schemaVersion?: number;
  readonly type: RuntimeEventType;
  readonly timestamp: string;
  readonly scope: ScopeIdentifier;
  readonly taskId?: string;
  readonly scheduleId?: string;
  readonly data: Record<string, unknown>;
}

export interface EventBusJournalHealth {
  readonly journalAttached: boolean;
  readonly publishedCount: number;
  readonly publishFailureCount: number;
  readonly lastPublishError: string | null;
  readonly lastPublishFailureAt: string | null;
  readonly remoteRelay?: PostgresEventRelayStatus;
}

export interface RuntimeEventBusOptions {
  readonly journalRepo?: EventJournalRepository;
  readonly logger?: OperationalLogger;
}

export type RuntimeEventListener = (event: RuntimeEvent) => void;

function scrubPayload(value: unknown, depth: number = 0): unknown {
  if (depth > 8) {
    return '[TRUNCATED]';
  }
  if (typeof value === 'string') {
    return defaultSecretScrubber.scrub(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubPayload(item, depth + 1));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (
        k === 'approvalToken' ||
        k === 'leaseToken' ||
        k === 'approvalSignature' ||
        k === '_scopeAttestation' ||
        k === '_proof'
      ) {
        continue;
      }
      if (k === 'fencingToken') {
        out[k] = v;
      } else if (SENSITIVE_KEY_PATTERN.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = scrubPayload(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

export class RuntimeEventBus {
  private readonly listeners: Set<RuntimeEventListener> = new Set();
  private journalRepo: EventJournalRepository | null;
  private logger: OperationalLogger | null;
  private publishedCount: number = 0;
  private publishFailureCount: number = 0;
  private lastPublishError: string | null = null;
  private lastPublishFailureAt: string | null = null;
  private relay: PostgresEventNotificationRelay | null = null;
  private readonly dispatchedSeqs: Set<number> = new Set();
  private readonly dispatchedSeqQueue: number[] = [];
  private pendingPersistChain: Promise<void> = Promise.resolve();

  constructor(options: RuntimeEventBusOptions = {}) {
    this.journalRepo = options.journalRepo ?? null;
    this.logger = options.logger ?? null;
  }

  public attachJournal(journalRepo: EventJournalRepository, logger?: OperationalLogger): void {
    this.journalRepo = journalRepo;
    if (logger) {
      this.logger = logger;
    }
  }

  public async startRemoteRelay(options?: { readonly pollIntervalMs?: number }): Promise<void> {
    if (!this.journalRepo?.isPostgres || !this.journalRepo.pgDb) {
      return;
    }
    if (!this.relay) {
      this.relay = new PostgresEventNotificationRelay({
        journalRepo: this.journalRepo,
        pgDb: this.journalRepo.pgDb,
        logger: this.logger ?? undefined,
        pollIntervalMs: options?.pollIntervalMs,
        onEvent: (persisted) => {
          this.dispatchPersistedEvent(persisted);
        }
      });
    }
    await this.relay.start();
  }

  public async stopRemoteRelay(): Promise<void> {
    const activeRelay = this.relay;
    this.relay = null;
    if (activeRelay) {
      await activeRelay.close();
    }
  }

  public async triggerRemoteCatchUp(): Promise<void> {
    if (this.relay) {
      await this.relay.triggerCatchUp();
    }
  }

  public async flushPending(): Promise<void> {
    await this.pendingPersistChain;
  }

  public getJournalHealth(): EventBusJournalHealth {
    return {
      journalAttached: this.journalRepo !== null,
      publishedCount: this.publishedCount,
      publishFailureCount: this.publishFailureCount,
      lastPublishError: this.lastPublishError,
      lastPublishFailureAt: this.lastPublishFailureAt,
      ...(this.relay ? { remoteRelay: this.relay.getStatus() } : {})
    };
  }

  public subscribe(listener: RuntimeEventListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  public emit(params: {
    readonly type: RuntimeEventType;
    readonly scope: ScopeIdentifier;
    readonly taskId?: string;
    readonly scheduleId?: string;
    readonly data: Record<string, unknown>;
  }): RuntimeEvent {
    const timestamp = new Date().toISOString();
    const sanitizedData = scrubPayload(params.data) as Record<string, unknown>;
    const normalizedScope: ScopeIdentifier = {
      scopeType: params.scope.scopeType,
      scopeId: params.scope.scopeId
    };

    if (this.journalRepo?.isPostgres) {
      // Queue durable PostgreSQL persistence and broadcast ONLY after commit succeeds.
      const pendingEvent: RuntimeEvent = {
        id: randomUUID(),
        schemaVersion: EVENT_JOURNAL_SCHEMA_VERSION,
        type: params.type,
        timestamp,
        scope: normalizedScope,
        ...(params.taskId ? { taskId: params.taskId } : {}),
        ...(params.scheduleId ? { scheduleId: params.scheduleId } : {}),
        data: sanitizedData
      };
      this.pendingPersistChain = this.pendingPersistChain
        .then(async () => {
          await this.emitAsync({
            type: params.type,
            scope: normalizedScope,
            taskId: params.taskId,
            scheduleId: params.scheduleId,
            data: params.data
          });
        })
        .catch(() => {
          // Failure counter, error log, and lastPublishError were already recorded in emitAsync.
        });
      return pendingEvent;
    }

    let event: RuntimeEvent;
    if (this.journalRepo) {
      try {
        const persisted = this.journalRepo.append({
          type: params.type,
          scope: normalizedScope,
          taskId: params.taskId,
          scheduleId: params.scheduleId,
          sanitizedData,
          timestamp,
          schemaVersion: EVENT_JOURNAL_SCHEMA_VERSION
        });
        event = this.fromPersisted(persisted);
      } catch (err) {
        this.recordPersistFailure(params.type, normalizedScope, err);
        if (err instanceof EventPersistenceError) {
          throw err;
        }
        throw new EventPersistenceError(this.lastPublishError ?? 'Failed to persist runtime event.', {
          eventType: params.type,
          scopeType: normalizedScope.scopeType,
          scopeId: normalizedScope.scopeId
        });
      }
    } else {
      event = {
        id: randomUUID(),
        schemaVersion: EVENT_JOURNAL_SCHEMA_VERSION,
        type: params.type,
        timestamp,
        scope: normalizedScope,
        ...(params.taskId ? { taskId: params.taskId } : {}),
        ...(params.scheduleId ? { scheduleId: params.scheduleId } : {}),
        data: sanitizedData
      };
    }

    this.recordAndBroadcast(event);
    return event;
  }

  public async emitAsync(params: {
    readonly type: RuntimeEventType;
    readonly scope: ScopeIdentifier;
    readonly taskId?: string;
    readonly scheduleId?: string;
    readonly data: Record<string, unknown>;
  }): Promise<RuntimeEvent> {
    const timestamp = new Date().toISOString();
    const sanitizedData = scrubPayload(params.data) as Record<string, unknown>;
    const normalizedScope: ScopeIdentifier = {
      scopeType: params.scope.scopeType,
      scopeId: params.scope.scopeId
    };

    let event: RuntimeEvent;
    if (this.journalRepo) {
      try {
        const persisted = await this.journalRepo.appendAsync({
          type: params.type,
          scope: normalizedScope,
          taskId: params.taskId,
          scheduleId: params.scheduleId,
          sanitizedData,
          timestamp,
          schemaVersion: EVENT_JOURNAL_SCHEMA_VERSION
        });
        event = this.fromPersisted(persisted);
        this.relay?.advanceLocalWatermark(persisted.seq);
      } catch (err) {
        this.recordPersistFailure(params.type, normalizedScope, err);
        if (err instanceof EventPersistenceError) {
          throw err;
        }
        throw new EventPersistenceError(this.lastPublishError ?? 'Failed to persist runtime event.', {
          eventType: params.type,
          scopeType: normalizedScope.scopeType,
          scopeId: normalizedScope.scopeId
        });
      }
    } else {
      event = {
        id: randomUUID(),
        schemaVersion: EVENT_JOURNAL_SCHEMA_VERSION,
        type: params.type,
        timestamp,
        scope: normalizedScope,
        ...(params.taskId ? { taskId: params.taskId } : {}),
        ...(params.scheduleId ? { scheduleId: params.scheduleId } : {}),
        data: sanitizedData
      };
    }

    this.recordAndBroadcast(event);
    return event;
  }

  private dispatchPersistedEvent(persisted: PersistedJournalEvent): void {
    this.recordAndBroadcast(this.fromPersisted(persisted));
  }

  private fromPersisted(persisted: PersistedJournalEvent): RuntimeEvent {
    return {
      id: persisted.id,
      seq: persisted.seq,
      schemaVersion: persisted.schemaVersion,
      type: persisted.type as RuntimeEventType,
      timestamp: persisted.timestamp,
      scope: {
        scopeType: persisted.scope.scopeType,
        scopeId: persisted.scope.scopeId
      },
      ...(persisted.taskId ? { taskId: persisted.taskId } : {}),
      ...(persisted.scheduleId ? { scheduleId: persisted.scheduleId } : {}),
      data: persisted.data
    };
  }

  private recordPersistFailure(
    eventType: RuntimeEventType,
    scope: ScopeIdentifier,
    err: unknown
  ): void {
    this.publishFailureCount += 1;
    const message = err instanceof Error ? err.message : String(err);
    this.lastPublishError = defaultSecretScrubber.scrub(message);
    this.lastPublishFailureAt = new Date().toISOString();
    this.logger?.error('event_bus', 'event_journal_persist_failed', {
      eventType,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      error: this.lastPublishError
    });
  }

  private recordAndBroadcast(event: RuntimeEvent): void {
    if (event.seq !== undefined) {
      if (this.dispatchedSeqs.has(event.seq)) {
        return;
      }
      this.dispatchedSeqs.add(event.seq);
      this.dispatchedSeqQueue.push(event.seq);
      if (this.dispatchedSeqQueue.length > 10_000) {
        const pruneCount = 1_000;
        const removed = this.dispatchedSeqQueue.splice(0, pruneCount);
        for (const seq of removed) {
          this.dispatchedSeqs.delete(seq);
        }
      }
    }

    this.publishedCount += 1;
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // Never allow a slow or failed SSE listener to break core execution
      }
    }
  }

  public get subscriberCount(): number {
    return this.listeners.size;
  }
}
