/**
 * Next-Generation Dots AI Platform - Audit Repository
 *
 * Architectural Mandate:
 * Implements an immutable, append-only audit event store backed by either SQLite or PostgreSQL.
 * Every authorization check, state transition, tool execution, and human decision
 * is cryptographically hashed with SHA-256 for tamper-evidence and permanent traceability.
 */

import { randomUUID, createHash } from 'node:crypto';
import type { DatabaseManager } from './db.ts';
import type { PostgresDatabaseManager, StorageBackendMode } from './postgres-database.ts';
import { PostgresAuditStore } from './postgres-audit-store.ts';
import type { AuditEvent, AppendAuditEventInput } from '../domain/types.ts';
import { ValidationError } from '../domain/errors.ts';
import { sanitizeMemoryAuditDetails } from './audit-policy.ts';

interface AuditDbRow {
  id: string;
  task_id: string;
  event_type: string;
  actor: string;
  details_json: string;
  payload_hash: string;
  timestamp: string;
}

export function buildPreparedAuditEvent(input: AppendAuditEventInput): AuditEvent {
  if (!input.taskId) {
    throw new ValidationError('Audit event must be linked to a taskId.');
  }

  const id = input.id ?? randomUUID();
  const timestamp = new Date().toISOString();
  const sanitizedDetails = sanitizeMemoryAuditDetails(input.eventType, input.details);
  const detailsJson = JSON.stringify(sanitizedDetails);
  const payloadHash = createHash('sha256').update(detailsJson, 'utf8').digest('hex');

  return {
    id,
    taskId: input.taskId,
    eventType: input.eventType,
    actor: input.actor,
    detailsJson,
    payloadHash,
    timestamp
  };
}

export class AuditRepository {
  public readonly backend: StorageBackendMode;
  public readonly isPostgres: boolean;
  public readonly pgDb: PostgresDatabaseManager | null;
  private readonly sqliteDb: DatabaseManager | null;
  private readonly pgStore: PostgresAuditStore | null;

  constructor(db: DatabaseManager | null, postgresDb?: PostgresDatabaseManager) {
    if (postgresDb && db) {
      throw new ValidationError(
        'AuditRepository must be initialized with either SQLite DatabaseManager OR PostgresDatabaseManager, not both.'
      );
    }
    if (!postgresDb && !db) {
      throw new ValidationError('AuditRepository requires either SQLite DatabaseManager or PostgresDatabaseManager.');
    }

    if (postgresDb) {
      this.backend = 'postgres';
      this.isPostgres = true;
      this.pgDb = postgresDb;
      this.sqliteDb = null;
      this.pgStore = new PostgresAuditStore(postgresDb);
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
      throw new ValidationError("AuditRepository.db is unavailable when backend='postgres'.");
    }
    return this.sqliteDb;
  }

  private requireSqlite(methodName: string): DatabaseManager {
    if (!this.sqliteDb) {
      throw new ValidationError(
        `Synchronous AuditRepository.${methodName}() is unavailable when backend='postgres'; use ${methodName}Async().`
      );
    }
    return this.sqliteDb;
  }

  /**
   * Appends an immutable audit event with a cryptographic SHA-256 digest.
   * Centralizes and enforces privacy boundaries for all memory audit events.
   */
  public appendEvent(input: AppendAuditEventInput): AuditEvent {
    const db = this.requireSqlite('appendEvent');
    const event = buildPreparedAuditEvent(input);

    const stmt = db.prepare(`
      INSERT INTO audit_events (
        id, task_id, event_type, actor, details_json, payload_hash, timestamp
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      event.id,
      event.taskId,
      event.eventType,
      event.actor,
      event.detailsJson,
      event.payloadHash,
      event.timestamp
    );

    return event;
  }

  public async appendEventAsync(input: AppendAuditEventInput): Promise<AuditEvent> {
    if (this.pgStore) {
      return this.pgStore.appendEvent(input);
    }
    return this.appendEvent(input);
  }

  /**
   * Retrieves all audit events for a task in strict chronological order.
   */
  public getEventsByTaskId(taskId: string): AuditEvent[] {
    const db = this.requireSqlite('getEventsByTaskId');
    const stmt = db.prepare(
      'SELECT * FROM audit_events WHERE task_id = ? ORDER BY timestamp ASC, rowid ASC'
    );
    const rows = stmt.all(taskId) as unknown as AuditDbRow[];
    return rows.map((r) => this.mapAuditRow(r));
  }

  public async getEventsByTaskIdAsync(taskId: string): Promise<AuditEvent[]> {
    if (this.pgStore) {
      return this.pgStore.getEventsByTaskId(taskId);
    }
    return this.getEventsByTaskId(taskId);
  }

  /**
   * Retrieves a single audit event by ID.
   */
  public getEventById(id: string): AuditEvent | null {
    const db = this.requireSqlite('getEventById');
    const stmt = db.prepare('SELECT * FROM audit_events WHERE id = ?');
    const row = stmt.get(id) as unknown as AuditDbRow | undefined;
    if (!row) {
      return null;
    }
    return this.mapAuditRow(row);
  }

  public async getEventByIdAsync(id: string): Promise<AuditEvent | null> {
    if (this.pgStore) {
      return this.pgStore.getEventById(id);
    }
    return this.getEventById(id);
  }

  private mapAuditRow(row: AuditDbRow): AuditEvent {
    return {
      id: row.id,
      taskId: row.task_id,
      eventType: row.event_type as AuditEvent['eventType'],
      actor: row.actor as AuditEvent['actor'],
      detailsJson: row.details_json,
      payloadHash: row.payload_hash,
      timestamp: row.timestamp
    };
  }
}
