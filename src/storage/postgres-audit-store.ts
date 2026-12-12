/**
 * Next-Generation Dots AI Platform - PostgreSQL Immutable Audit Store
 * Phase 5E.4: Shared PostgreSQL Persistence for SHA-256 Hashed Audit Events
 */

import type { AuditEvent, AppendAuditEventInput } from '../domain/types.ts';
import { DatabaseError, ValidationError } from '../domain/errors.ts';
import { toUtcIso, type PostgresDatabaseManager } from './postgres-database.ts';
import { buildPreparedAuditEvent } from './audit-repository.ts';

interface PgAuditRow {
  id: string;
  task_id: string;
  event_type: string;
  actor: string;
  details_json: string;
  payload_hash: string;
  timestamp: string | Date;
}

export class PostgresAuditStore {
  private readonly pg: PostgresDatabaseManager;

  constructor(pg: PostgresDatabaseManager) {
    this.pg = pg;
  }

  public async appendEvent(input: AppendAuditEventInput): Promise<AuditEvent> {
    const prepared = buildPreparedAuditEvent(input);
    try {
      const res = await this.pg.query<PgAuditRow>(
        `INSERT INTO audit_events (
          id, task_id, event_type, actor, details_json, payload_hash, timestamp
        ) VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)
        RETURNING id, task_id, event_type, actor, details_json, payload_hash, timestamp`,
        [
          prepared.id,
          prepared.taskId,
          prepared.eventType,
          prepared.actor,
          prepared.detailsJson,
          prepared.payloadHash,
          prepared.timestamp
        ]
      );
      const row = res.rows[0];
      if (!row) {
        throw new DatabaseError('Failed to read back newly inserted audit event.');
      }
      return this.mapRow(row);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/foreign key|23503/i.test(msg)) {
        throw new DatabaseError(`Audit event task_id '${prepared.taskId}' does not exist.`, {
          taskId: prepared.taskId
        });
      }
      throw err;
    }
  }

  public async getEventsByTaskId(taskId: string): Promise<AuditEvent[]> {
    if (!taskId || typeof taskId !== 'string' || taskId.trim() === '') {
      throw new ValidationError('taskId must be a non-empty string.');
    }
    const res = await this.pg.query<PgAuditRow>(
      `SELECT id, task_id, event_type, actor, details_json, payload_hash, timestamp
       FROM audit_events
       WHERE task_id = $1
       ORDER BY timestamp ASC, seq ASC, id ASC`,
      [taskId]
    );
    return res.rows.map((r) => this.mapRow(r));
  }

  public async getEventById(id: string): Promise<AuditEvent | null> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      return null;
    }
    const res = await this.pg.query<PgAuditRow>(
      `SELECT id, task_id, event_type, actor, details_json, payload_hash, timestamp
       FROM audit_events
       WHERE id = $1`,
      [id]
    );
    const row = res.rows[0];
    return row ? this.mapRow(row) : null;
  }

  private mapRow(row: PgAuditRow): AuditEvent {
    return {
      id: row.id,
      taskId: row.task_id,
      eventType: row.event_type as AuditEvent['eventType'],
      actor: row.actor as AuditEvent['actor'],
      detailsJson: row.details_json,
      payloadHash: row.payload_hash,
      timestamp: toUtcIso(row.timestamp)
    };
  }
}
