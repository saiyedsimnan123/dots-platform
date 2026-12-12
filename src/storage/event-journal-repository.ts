/**
 * Next-Generation Dots AI Platform - Persistent Runtime SSE Event Journal Repository
 * Phase 5D: Durable, Scope-Isolated, Bounded Event Journal & Monotonic Cursor Replay
 *
 * Architectural Guarantees:
 * - Assigns strictly monotonic, never-reused integer sequence IDs (`INTEGER PRIMARY KEY AUTOINCREMENT`)
 *   persisted across restarts and pruning via SQLite `sqlite_sequence` + `runtime_event_journal_meta`.
 * - Enforces strict scope isolation on every replay query (`scope_type` + `scope_id`).
 * - Redacts secrets and internal tokens BEFORE persisting to disk (`schemaVersion = 1`).
 * - Tracks `highest_pruned_seq` atomically inside retention cleanup so expired cursors are always
 *   detected explicitly rather than silently pretending replay is complete.
 */

import type { ScopeIdentifier } from '../domain/types.ts';
import { EventPersistenceError, ValidationError } from '../domain/errors.ts';
import type { DatabaseManager } from './db.ts';
import type { PostgresDatabaseManager, StorageBackendMode } from './postgres-database.ts';
import {
  evaluateReplayCursor,
  PostgresEventJournalStore
} from './postgres-event-journal-store.ts';

export const EVENT_JOURNAL_SCHEMA_VERSION = 1;
const META_KEY_HIGHEST_PRUNED_SEQ = 'highest_pruned_seq';

interface EventJournalDbRow {
  seq: number;
  schema_version: number;
  event_type: string;
  scope_type: string;
  scope_id: string;
  task_id: string | null;
  schedule_id: string | null;
  payload_json: string;
  timestamp: string;
}

export interface PersistedJournalEvent {
  readonly seq: number;
  readonly id: string;
  readonly schemaVersion: number;
  readonly type: string;
  readonly scope: ScopeIdentifier;
  readonly taskId?: string;
  readonly scheduleId?: string;
  readonly data: Record<string, unknown>;
  readonly timestamp: string;
}

export interface EventJournalStats {
  readonly retainedCount: number;
  readonly earliestAvailableSeq: number | null;
  readonly latestAvailableSeq: number | null;
  readonly highWaterSeq: number;
  readonly highestPrunedSeq: number;
}

export interface ReplayCursorCheck {
  readonly status: 'OK' | 'EXPIRED' | 'UNKNOWN';
  readonly requestedCursor: number;
  readonly earliestAvailableSeq: number | null;
  readonly latestAvailableSeq: number | null;
  readonly highWaterSeq: number;
  readonly highestPrunedSeq: number;
}

export function parseEventCursor(raw: string): number {
  const trimmed = raw.trim();
  if (!/^[1-9][0-9]*$/.test(trimmed)) {
    throw new ValidationError(
      `Malformed SSE Last-Event-ID cursor '${raw}'. Expected a positive integer sequence ID.`
    );
  }
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num < 1) {
    throw new ValidationError(
      `Malformed SSE Last-Event-ID cursor '${raw}'. Sequence exceeds safe integer range.`
    );
  }
  return num;
}

export class EventJournalRepository {
  public readonly backend: StorageBackendMode;
  public readonly isPostgres: boolean;
  public readonly pgDb: PostgresDatabaseManager | null;
  private readonly sqliteDb: DatabaseManager | null;
  private readonly pgStore: PostgresEventJournalStore | null;

  constructor(db: DatabaseManager | null, postgresDb?: PostgresDatabaseManager) {
    if (postgresDb && db) {
      throw new ValidationError(
        'EventJournalRepository must be initialized with either SQLite DatabaseManager OR PostgresDatabaseManager, not both.'
      );
    }
    if (!postgresDb && !db) {
      throw new ValidationError(
        'EventJournalRepository requires either SQLite DatabaseManager or PostgresDatabaseManager.'
      );
    }
    if (postgresDb) {
      this.backend = 'postgres';
      this.isPostgres = true;
      this.pgDb = postgresDb;
      this.sqliteDb = null;
      this.pgStore = new PostgresEventJournalStore(postgresDb);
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
      throw new ValidationError("EventJournalRepository.db is unavailable when backend='postgres'.");
    }
    return this.sqliteDb;
  }

  private requireSqlite(methodName: string): DatabaseManager {
    if (!this.sqliteDb) {
      throw new ValidationError(
        `Synchronous EventJournalRepository.${methodName}() is unavailable when backend='postgres'; use ${methodName}Async().`
      );
    }
    return this.sqliteDb;
  }

  /**
   * Atomically persists a pre-sanitized event into `runtime_event_journal` and returns the
   * allocated monotonic `seq` ID. Throws `EventPersistenceError` if durable persistence fails.
   */
  public append(params: {
    readonly type: string;
    readonly scope: ScopeIdentifier;
    readonly taskId?: string;
    readonly scheduleId?: string;
    readonly sanitizedData: Record<string, unknown>;
    readonly timestamp?: string;
    readonly schemaVersion?: number;
  }): PersistedJournalEvent {
    const db = this.requireSqlite('append');
    const timestamp = params.timestamp ?? new Date().toISOString();
    const schemaVersion = params.schemaVersion ?? EVENT_JOURNAL_SCHEMA_VERSION;

    try {
      const payloadJson = JSON.stringify(params.sanitizedData);
      const res = db.prepare(`
        INSERT INTO runtime_event_journal (
          schema_version, event_type, scope_type, scope_id,
          task_id, schedule_id, payload_json, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        schemaVersion,
        params.type,
        params.scope.scopeType,
        params.scope.scopeId,
        params.taskId ?? null,
        params.scheduleId ?? null,
        payloadJson,
        timestamp
      );

      const seq = Number(res.lastInsertRowid);
      if (!Number.isSafeInteger(seq) || seq < 1) {
        throw new Error(`Invalid allocated sequence ID '${String(res.lastInsertRowid)}'.`);
      }

      return {
        seq,
        id: String(seq),
        schemaVersion,
        type: params.type,
        scope: {
          scopeType: params.scope.scopeType,
          scopeId: params.scope.scopeId
        },
        ...(params.taskId ? { taskId: params.taskId } : {}),
        ...(params.scheduleId ? { scheduleId: params.scheduleId } : {}),
        data: params.sanitizedData,
        timestamp
      };
    } catch (err) {
      if (err instanceof EventPersistenceError) {
        throw err;
      }
      throw new EventPersistenceError(
        `Failed to persist runtime event '${params.type}': ${err instanceof Error ? err.message : String(err)}`,
        {
          eventType: params.type,
          scopeType: params.scope.scopeType,
          scopeId: params.scope.scopeId
        }
      );
    }
  }

  public getStats(): EventJournalStats {
    const db = this.requireSqlite('getStats');
    const agg = db.prepare(`
      SELECT COUNT(*) AS cnt, MIN(seq) AS min_seq, MAX(seq) AS max_seq
      FROM runtime_event_journal
    `).get() as { cnt: number; min_seq: number | null; max_seq: number | null };

    const seqRow = db.prepare(`
      SELECT seq FROM sqlite_sequence WHERE name = 'runtime_event_journal' LIMIT 1
    `).get() as { seq: number } | undefined;

    const metaRow = db.prepare(`
      SELECT value FROM runtime_event_journal_meta WHERE key = ? LIMIT 1
    `).get(META_KEY_HIGHEST_PRUNED_SEQ) as { value: string } | undefined;

    const highestPrunedSeq = metaRow ? Number(metaRow.value) || 0 : 0;
    const highWaterSeq = Math.max(
      seqRow?.seq ?? 0,
      agg.max_seq ?? 0,
      highestPrunedSeq
    );

    return {
      retainedCount: agg.cnt ?? 0,
      earliestAvailableSeq: agg.min_seq ?? null,
      latestAvailableSeq: agg.max_seq ?? null,
      highWaterSeq,
      highestPrunedSeq
    };
  }

  /**
   * Validates whether a requested cursor can be cleanly replayed (`OK`), has been pruned
   * (`EXPIRED`), or exceeds any allocated sequence (`UNKNOWN`).
   */
  public checkReplayCursor(requestedCursor: number): ReplayCursorCheck {
    return evaluateReplayCursor(this.getStats(), requestedCursor);
  }

  /**
   * Queries retained events strictly after `afterSeq` within the caller's exact scope and optional filters.
   */
  public listEventsAfter(params: {
    readonly scope: ScopeIdentifier;
    readonly afterSeq: number;
    readonly taskId?: string;
    readonly scheduleId?: string;
    readonly types?: ReadonlySet<string> | null;
    readonly limit?: number;
  }): PersistedJournalEvent[] {
    const db = this.requireSqlite('listEventsAfter');
    const limit = Math.min(1000, Math.max(1, params.limit ?? 200));
    const clauses = ['scope_type = ?', 'scope_id = ?', 'seq > ?'];
    const args: Array<string | number> = [
      params.scope.scopeType,
      params.scope.scopeId,
      params.afterSeq
    ];

    if (params.taskId) {
      clauses.push('task_id = ?');
      args.push(params.taskId);
    }
    if (params.scheduleId) {
      clauses.push('schedule_id = ?');
      args.push(params.scheduleId);
    }
    if (params.types && params.types.size > 0) {
      const list = Array.from(params.types);
      clauses.push(`event_type IN (${list.map(() => '?').join(', ')})`);
      args.push(...list);
    }

    const rows = db.prepare(`
      SELECT * FROM runtime_event_journal
      WHERE ${clauses.join(' AND ')}
      ORDER BY seq ASC
      LIMIT ?
    `).all(...args, limit) as unknown as EventJournalDbRow[];

    return rows.map((r) => this.mapRow(r));
  }

  /**
   * Applies retention & max-row caps atomically, recording `highest_pruned_seq` before deleting
   * old rows so reconnecting clients with expired cursors are always notified accurately.
   */
  public prune(params: {
    readonly olderThanIso?: string;
    readonly maxRetainedRows?: number;
    readonly nowIso?: string;
  }): { readonly deletedCount: number; readonly highestPrunedSeq: number } {
    const db = this.requireSqlite('prune');
    return db.transaction(() => {
      const toDeleteSeqs = new Set<number>();

      if (params.olderThanIso) {
        const ageRows = this.db.prepare(`
          SELECT seq FROM runtime_event_journal WHERE timestamp < ?
        `).all(params.olderThanIso) as Array<{ seq: number }>;
        for (const r of ageRows) {
          toDeleteSeqs.add(r.seq);
        }
      }

      if (params.maxRetainedRows !== undefined && params.maxRetainedRows >= 0) {
        const totalRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM runtime_event_journal').get() as { cnt: number };
        const excess = Math.max(0, (totalRow.cnt ?? 0) - toDeleteSeqs.size - params.maxRetainedRows);
        if (excess > 0) {
          const capRows = this.db.prepare(`
            SELECT seq FROM runtime_event_journal
            WHERE seq NOT IN (SELECT seq FROM runtime_event_journal WHERE 0)
            ORDER BY seq ASC
            LIMIT ?
          `).all(excess + toDeleteSeqs.size) as Array<{ seq: number }>;
          let added = 0;
          for (const r of capRows) {
            if (!toDeleteSeqs.has(r.seq)) {
              toDeleteSeqs.add(r.seq);
              added += 1;
              if (added >= excess) {
                break;
              }
            }
          }
        }
      }

      const currentStats = this.getStats();
      if (toDeleteSeqs.size === 0) {
        return { deletedCount: 0, highestPrunedSeq: currentStats.highestPrunedSeq };
      }

      let maxDeleted = 0;
      for (const seq of toDeleteSeqs) {
        if (seq > maxDeleted) maxDeleted = seq;
      }

      const nextPrunedSeq = Math.max(currentStats.highestPrunedSeq, maxDeleted);
      const updatedAt = params.nowIso ?? new Date().toISOString();
      this.db.prepare(`
        INSERT INTO runtime_event_journal_meta (key, value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT (key) DO UPDATE SET
          value = excluded.value,
          updated_at = excluded.updated_at
      `).run(META_KEY_HIGHEST_PRUNED_SEQ, String(nextPrunedSeq), updatedAt);

      const seqList = Array.from(toDeleteSeqs);
      let deletedCount = 0;
      for (let i = 0; i < seqList.length; i += 200) {
        const chunk = seqList.slice(i, i + 200);
        const del = this.db.prepare(`
          DELETE FROM runtime_event_journal
          WHERE seq IN (${chunk.map(() => '?').join(', ')})
        `).run(...chunk);
        deletedCount += Number(del.changes);
      }

      return { deletedCount, highestPrunedSeq: nextPrunedSeq };
    });
  }

  public async appendAsync(params: {
    readonly type: string;
    readonly scope: ScopeIdentifier;
    readonly taskId?: string;
    readonly scheduleId?: string;
    readonly sanitizedData: Record<string, unknown>;
    readonly timestamp?: string;
    readonly schemaVersion?: number;
  }): Promise<PersistedJournalEvent> {
    if (this.pgStore) {
      return this.pgStore.append(params);
    }
    return this.append(params);
  }

  public async getStatsAsync(): Promise<EventJournalStats> {
    if (this.pgStore) {
      return this.pgStore.getStats();
    }
    return this.getStats();
  }

  public async checkReplayCursorAsync(requestedCursor: number): Promise<ReplayCursorCheck> {
    if (this.pgStore) {
      return this.pgStore.checkReplayCursor(requestedCursor);
    }
    return this.checkReplayCursor(requestedCursor);
  }

  public async listEventsAfterAsync(params: {
    readonly scope: ScopeIdentifier;
    readonly afterSeq: number;
    readonly taskId?: string;
    readonly scheduleId?: string;
    readonly types?: ReadonlySet<string> | null;
    readonly limit?: number;
  }): Promise<PersistedJournalEvent[]> {
    if (this.pgStore) {
      return this.pgStore.listEventsAfter(params);
    }
    return this.listEventsAfter(params);
  }

  public async listEventsAfterGlobalAsync(afterSeq: number, limit?: number): Promise<PersistedJournalEvent[]> {
    if (this.pgStore) {
      return this.pgStore.listEventsAfterGlobal(afterSeq, limit);
    }
    const safeLimit = Math.min(1000, Math.max(1, limit ?? 500));
    const db = this.requireSqlite('listEventsAfterGlobal');
    const rows = db.prepare(`
      SELECT * FROM runtime_event_journal
      WHERE seq > ?
      ORDER BY seq ASC
      LIMIT ?
    `).all(afterSeq, safeLimit) as unknown as EventJournalDbRow[];
    return rows.map((r) => this.mapRow(r));
  }

  public async pruneAsync(params: {
    readonly olderThanIso?: string;
    readonly maxRetainedRows?: number;
    readonly nowIso?: string;
  }): Promise<{ readonly deletedCount: number; readonly highestPrunedSeq: number }> {
    if (this.pgStore) {
      return this.pgStore.prune(params);
    }
    return this.prune(params);
  }

  private mapRow(row: EventJournalDbRow): PersistedJournalEvent {
    return {
      seq: row.seq,
      id: String(row.seq),
      schemaVersion: row.schema_version,
      type: row.event_type,
      scope: {
        scopeType: row.scope_type as ScopeIdentifier['scopeType'],
        scopeId: row.scope_id
      },
      ...(row.task_id ? { taskId: row.task_id } : {}),
      ...(row.schedule_id ? { scheduleId: row.schedule_id } : {}),
      data: JSON.parse(row.payload_json) as Record<string, unknown>,
      timestamp: row.timestamp
    };
  }
}
