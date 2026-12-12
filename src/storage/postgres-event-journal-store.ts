/**
 * Next-Generation Dots AI Platform - PostgreSQL Persistent Runtime SSE Event Journal Store
 * Phase 5E.2: Multi-Host Durable Event Journal, Replay Cursor Tracking & NOTIFY Publication
 */

import type { ScopeIdentifier } from '../domain/types.ts';
import { EventPersistenceError, ValidationError } from '../domain/errors.ts';
import {
  toUtcIso,
  validateQueryLimit,
  type PostgresDatabaseManager
} from './postgres-database.ts';
import type {
  EventJournalStats,
  PersistedJournalEvent,
  ReplayCursorCheck
} from './event-journal-repository.ts';

export const POSTGRES_EVENT_NOTIFY_CHANNEL = 'dots_runtime_events';
const META_KEY_HIGHEST_PRUNED_SEQ = 'highest_pruned_seq';

interface PgEventJournalRow {
  seq: string | number;
  schema_version: number;
  event_type: string;
  scope_type: string;
  scope_id: string;
  task_id: string | null;
  schedule_id: string | null;
  payload_json: string;
  timestamp: string | Date;
}

export function evaluateReplayCursor(
  stats: EventJournalStats,
  requestedCursor: number
): ReplayCursorCheck {
  if (requestedCursor > stats.highWaterSeq) {
    return {
      status: 'UNKNOWN',
      requestedCursor,
      earliestAvailableSeq: stats.earliestAvailableSeq,
      latestAvailableSeq: stats.latestAvailableSeq,
      highWaterSeq: stats.highWaterSeq,
      highestPrunedSeq: stats.highestPrunedSeq
    };
  }

  if (
    stats.highestPrunedSeq > 0 &&
    requestedCursor < stats.highestPrunedSeq
  ) {
    return {
      status: 'EXPIRED',
      requestedCursor,
      earliestAvailableSeq: stats.earliestAvailableSeq,
      latestAvailableSeq: stats.latestAvailableSeq,
      highWaterSeq: stats.highWaterSeq,
      highestPrunedSeq: stats.highestPrunedSeq
    };
  }

  if (
    stats.earliestAvailableSeq !== null &&
    requestedCursor + 1 < stats.earliestAvailableSeq &&
    stats.highestPrunedSeq >= requestedCursor + 1
  ) {
    return {
      status: 'EXPIRED',
      requestedCursor,
      earliestAvailableSeq: stats.earliestAvailableSeq,
      latestAvailableSeq: stats.latestAvailableSeq,
      highWaterSeq: stats.highWaterSeq,
      highestPrunedSeq: stats.highestPrunedSeq
    };
  }

  return {
    status: 'OK',
    requestedCursor,
    earliestAvailableSeq: stats.earliestAvailableSeq,
    latestAvailableSeq: stats.latestAvailableSeq,
    highWaterSeq: stats.highWaterSeq,
    highestPrunedSeq: stats.highestPrunedSeq
  };
}

export class PostgresEventJournalStore {
  private readonly pg: PostgresDatabaseManager;

  constructor(pg: PostgresDatabaseManager) {
    this.pg = pg;
  }

  public async append(params: {
    readonly type: string;
    readonly scope: ScopeIdentifier;
    readonly taskId?: string;
    readonly scheduleId?: string;
    readonly sanitizedData: Record<string, unknown>;
    readonly timestamp?: string;
    readonly schemaVersion?: number;
  }): Promise<PersistedJournalEvent> {
    if (!params.scope || (params.scope.scopeType !== 'GLOBAL' && params.scope.scopeType !== 'WORKSPACE')) {
      throw new ValidationError(`Invalid event scope type '${String(params.scope?.scopeType)}'.`);
    }
    if (!params.scope.scopeId || params.scope.scopeId.trim() === '') {
      throw new ValidationError('Event scopeId must not be empty.');
    }

    const timestamp = toUtcIso(params.timestamp ?? new Date().toISOString());
    const schemaVersion = params.schemaVersion ?? 1;

    try {
      const payloadJson = JSON.stringify(params.sanitizedData);
      return await this.pg.withTransaction(async () => {
        const res = await this.pg.query<PgEventJournalRow>(
          `INSERT INTO runtime_event_journal (
            schema_version, event_type, scope_type, scope_id,
            task_id, schedule_id, payload_json, timestamp
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz)
          RETURNING seq, schema_version, event_type, scope_type, scope_id,
                    task_id, schedule_id, payload_json, timestamp`,
          [
            schemaVersion,
            params.type,
            params.scope.scopeType,
            params.scope.scopeId,
            params.taskId ?? null,
            params.scheduleId ?? null,
            payloadJson,
            timestamp
          ]
        );

        const row = res.rows[0];
        if (!row) {
          throw new Error('PostgreSQL INSERT INTO runtime_event_journal returned no row.');
        }

        const event = this.mapRow(row);
        const notifySignal = JSON.stringify({
          seq: event.seq,
          scopeType: event.scope.scopeType,
          scopeId: event.scope.scopeId,
          type: event.type
        });
        await this.pg.query(
          `SELECT pg_notify($1, $2)`,
          [POSTGRES_EVENT_NOTIFY_CHANNEL, notifySignal]
        );
        return event;
      });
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

  public async getStats(): Promise<EventJournalStats> {
    const aggRes = await this.pg.query<{
      cnt: string | number;
      min_seq: string | number | null;
      max_seq: string | number | null;
    }>(
      `SELECT COUNT(*)::bigint AS cnt,
              MIN(seq)::bigint AS min_seq,
              MAX(seq)::bigint AS max_seq
       FROM runtime_event_journal`
    );
    const agg = aggRes.rows[0];

    const seqRes = await this.pg.query<{
      last_value: string | number | null;
    }>(
      `SELECT last_value
       FROM pg_sequences
       WHERE schemaname = current_schema()
         AND sequencename = split_part(pg_get_serial_sequence('runtime_event_journal', 'seq'), '.', 2)
       LIMIT 1`
    );
    const seqRow = seqRes.rows[0];
    const seqLast = seqRow?.last_value !== null && seqRow?.last_value !== undefined
      ? Number(seqRow.last_value)
      : 0;

    const metaRes = await this.pg.query<{ value: string }>(
      `SELECT value FROM runtime_event_journal_meta WHERE key = $1 LIMIT 1`,
      [META_KEY_HIGHEST_PRUNED_SEQ]
    );
    const highestPrunedSeq = metaRes.rows[0] ? Number(metaRes.rows[0].value) || 0 : 0;

    const earliestAvailableSeq = agg?.min_seq !== null && agg?.min_seq !== undefined
      ? Number(agg.min_seq)
      : null;
    const latestAvailableSeq = agg?.max_seq !== null && agg?.max_seq !== undefined
      ? Number(agg.max_seq)
      : null;
    const highWaterSeq = Math.max(
      Number.isFinite(seqLast) ? seqLast : 0,
      latestAvailableSeq ?? 0,
      highestPrunedSeq
    );

    return {
      retainedCount: agg ? Number(agg.cnt) : 0,
      earliestAvailableSeq,
      latestAvailableSeq,
      highWaterSeq,
      highestPrunedSeq
    };
  }

  public async checkReplayCursor(requestedCursor: number): Promise<ReplayCursorCheck> {
    const stats = await this.getStats();
    return evaluateReplayCursor(stats, requestedCursor);
  }

  public async listEventsAfter(params: {
    readonly scope: ScopeIdentifier;
    readonly afterSeq: number;
    readonly taskId?: string;
    readonly scheduleId?: string;
    readonly types?: ReadonlySet<string> | null;
    readonly limit?: number;
  }): Promise<PersistedJournalEvent[]> {
    const limit = validateQueryLimit(params.limit, 200, 1000);
    const clauses: string[] = ['scope_type = $1', 'scope_id = $2', 'seq > $3'];
    const args: unknown[] = [
      params.scope.scopeType,
      params.scope.scopeId,
      params.afterSeq
    ];

    if (params.taskId) {
      args.push(params.taskId);
      clauses.push(`task_id = $${args.length}`);
    }
    if (params.scheduleId) {
      args.push(params.scheduleId);
      clauses.push(`schedule_id = $${args.length}`);
    }
    if (params.types && params.types.size > 0) {
      args.push(Array.from(params.types));
      clauses.push(`event_type = ANY($${args.length}::text[])`);
    }

    args.push(limit);
    const res = await this.pg.query<PgEventJournalRow>(
      `SELECT seq, schema_version, event_type, scope_type, scope_id,
              task_id, schedule_id, payload_json, timestamp
       FROM runtime_event_journal
       WHERE ${clauses.join(' AND ')}
       ORDER BY seq ASC
       LIMIT $${args.length}`,
      args
    );
    return res.rows.map((r) => this.mapRow(r));
  }

  public async listEventsAfterGlobal(afterSeq: number, limit: number = 500): Promise<PersistedJournalEvent[]> {
    const safeLimit = validateQueryLimit(limit, 500, 1000);
    const safeAfter = Math.max(0, Math.floor(afterSeq));
    const res = await this.pg.query<PgEventJournalRow>(
      `SELECT seq, schema_version, event_type, scope_type, scope_id,
              task_id, schedule_id, payload_json, timestamp
       FROM runtime_event_journal
       WHERE seq > $1
       ORDER BY seq ASC
       LIMIT $2`,
      [safeAfter, safeLimit]
    );
    return res.rows.map((r) => this.mapRow(r));
  }

  public async prune(params: {
    readonly olderThanIso?: string;
    readonly maxRetainedRows?: number;
    readonly nowIso?: string;
  }): Promise<{ readonly deletedCount: number; readonly highestPrunedSeq: number }> {
    return this.pg.withTransaction(async () => {
      await this.pg.query(
        `SELECT pg_advisory_xact_lock(hashtext('dots_pg_event_journal_prune'))`
      );

      const toDeleteSeqs = new Set<number>();

      if (params.olderThanIso) {
        const olderIso = toUtcIso(params.olderThanIso);
        const ageRes = await this.pg.query<{ seq: string | number }>(
          `SELECT seq FROM runtime_event_journal WHERE timestamp < $1::timestamptz`,
          [olderIso]
        );
        for (const r of ageRes.rows) {
          toDeleteSeqs.add(Number(r.seq));
        }
      }

      if (params.maxRetainedRows !== undefined && params.maxRetainedRows >= 0) {
        const countRes = await this.pg.query<{ cnt: string | number }>(
          `SELECT COUNT(*)::bigint AS cnt FROM runtime_event_journal`
        );
        const totalCnt = Number(countRes.rows[0]?.cnt ?? 0);
        const excess = Math.max(0, totalCnt - toDeleteSeqs.size - params.maxRetainedRows);
        if (excess > 0) {
          const capRes = await this.pg.query<{ seq: string | number }>(
            `SELECT seq
             FROM runtime_event_journal
             ORDER BY seq ASC
             LIMIT $1`,
            [excess + toDeleteSeqs.size]
          );
          let added = 0;
          for (const r of capRes.rows) {
            const s = Number(r.seq);
            if (!toDeleteSeqs.has(s)) {
              toDeleteSeqs.add(s);
              added += 1;
              if (added >= excess) {
                break;
              }
            }
          }
        }
      }

      const currentStats = await this.getStats();
      if (toDeleteSeqs.size === 0) {
        return { deletedCount: 0, highestPrunedSeq: currentStats.highestPrunedSeq };
      }

      let maxDeleted = 0;
      for (const seq of toDeleteSeqs) {
        if (seq > maxDeleted) {
          maxDeleted = seq;
        }
      }

      const nextPrunedSeq = Math.max(currentStats.highestPrunedSeq, maxDeleted);
      const updatedAt = toUtcIso(params.nowIso ?? new Date().toISOString());
      await this.pg.query(
        `INSERT INTO runtime_event_journal_meta (key, value, updated_at)
         VALUES ($1, $2, $3::timestamptz)
         ON CONFLICT (key) DO UPDATE SET
           value = GREATEST(runtime_event_journal_meta.value::bigint, EXCLUDED.value::bigint)::text,
           updated_at = EXCLUDED.updated_at`,
        [META_KEY_HIGHEST_PRUNED_SEQ, String(nextPrunedSeq), updatedAt]
      );

      const seqList = Array.from(toDeleteSeqs);
      const delRes = await this.pg.query<{ seq: string | number }>(
        `DELETE FROM runtime_event_journal WHERE seq = ANY($1::bigint[]) RETURNING seq`,
        [seqList]
      );

      return {
        deletedCount: delRes.rows.length,
        highestPrunedSeq: nextPrunedSeq
      };
    });
  }

  private mapRow(row: PgEventJournalRow): PersistedJournalEvent {
    const seq = Number(row.seq);
    if (!Number.isSafeInteger(seq) || seq < 1) {
      throw new EventPersistenceError(`Invalid persisted event sequence '${String(row.seq)}'.`);
    }
    return {
      seq,
      id: String(seq),
      schemaVersion: row.schema_version,
      type: row.event_type,
      scope: {
        scopeType: row.scope_type as ScopeIdentifier['scopeType'],
        scopeId: row.scope_id
      },
      ...(row.task_id ? { taskId: row.task_id } : {}),
      ...(row.schedule_id ? { scheduleId: row.schedule_id } : {}),
      data: JSON.parse(row.payload_json) as Record<string, unknown>,
      timestamp: toUtcIso(row.timestamp)
    };
  }
}
