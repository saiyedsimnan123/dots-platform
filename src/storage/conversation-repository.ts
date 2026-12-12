/**
 * Next-Generation Dots AI Platform - Persistent Conversation Repository
 * Milestone 2A + Phase 5E.4: Shared SQLite & PostgreSQL Persistence for Conversations & Messages
 */

import { randomUUID } from 'node:crypto';
import type { DatabaseManager } from './db.ts';
import type { PostgresDatabaseManager, StorageBackendMode } from './postgres-database.ts';
import { PostgresConversationStore } from './postgres-conversation-store.ts';
import type {
  Conversation,
  ConversationMessage,
  ConversationMessageRole,
  ConversationStatus,
  ListConversationsFilter,
  ListMessagesFilter,
  MemoryScopeType,
  ScopeIdentifier
} from '../domain/types.ts';
import { ConversationNotFoundError, ValidationError } from '../domain/errors.ts';

interface ConversationDbRow {
  id: string;
  title: string;
  status: string;
  scope_type: string;
  scope_id: string;
  created_by: string;
  agent_id: string | null;
  metadata_json: string | null;
  created_at: string;
  updated_at: string;
}

interface MessageDbRow {
  id: string;
  conversation_id: string;
  role: string;
  content: string;
  name: string | null;
  tool_call_id: string | null;
  tool_calls_json: string | null;
  client_message_id: string | null;
  metadata_json: string | null;
  created_at: string;
}

export interface PersistConversationParams {
  readonly id?: string;
  readonly title: string;
  readonly status?: ConversationStatus;
  readonly scopeType: MemoryScopeType;
  readonly scopeId: string;
  readonly createdBy: string;
  readonly agentId?: string | null;
  readonly metadataJson?: string | null;
  readonly createdAt?: string;
  readonly updatedAt?: string;
}

export interface UpdateConversationParams {
  readonly title?: string;
  readonly status?: ConversationStatus;
  readonly agentId?: string | null;
  readonly metadataJson?: string | null;
  readonly updatedAt?: string;
}

export interface PersistMessageParams {
  readonly id?: string;
  readonly conversationId: string;
  readonly role: ConversationMessageRole;
  readonly content: string;
  readonly name?: string | null;
  readonly toolCallId?: string | null;
  readonly toolCallsJson?: string | null;
  readonly clientMessageId?: string | null;
  readonly metadataJson?: string | null;
  readonly createdAt?: string;
}

function mapConversationRow(row: ConversationDbRow): Conversation {
  return {
    id: row.id,
    title: row.title,
    status: row.status as ConversationStatus,
    scopeType: row.scope_type as MemoryScopeType,
    scopeId: row.scope_id,
    createdBy: row.created_by,
    agentId: row.agent_id,
    metadataJson: row.metadata_json,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

function mapMessageRow(row: MessageDbRow): ConversationMessage {
  return {
    id: row.id,
    conversationId: row.conversation_id,
    role: row.role as ConversationMessageRole,
    content: row.content,
    name: row.name,
    toolCallId: row.tool_call_id,
    toolCallsJson: row.tool_calls_json,
    clientMessageId: row.client_message_id,
    metadataJson: row.metadata_json,
    createdAt: row.created_at
  };
}

export class ConversationRepository {
  public readonly backend: StorageBackendMode;
  public readonly isPostgres: boolean;
  public readonly pgDb: PostgresDatabaseManager | null;
  private readonly sqliteDb: DatabaseManager | null;
  private readonly pgStore: PostgresConversationStore | null;

  constructor(db: DatabaseManager | null, postgresDb?: PostgresDatabaseManager) {
    if (postgresDb && db) {
      throw new ValidationError(
        'ConversationRepository must be initialized with either SQLite DatabaseManager OR PostgresDatabaseManager, not both.'
      );
    }
    if (!postgresDb && !db) {
      throw new ValidationError(
        'ConversationRepository requires either SQLite DatabaseManager or PostgresDatabaseManager.'
      );
    }

    if (postgresDb) {
      this.backend = 'postgres';
      this.isPostgres = true;
      this.pgDb = postgresDb;
      this.sqliteDb = null;
      this.pgStore = new PostgresConversationStore(postgresDb);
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
      throw new ValidationError("ConversationRepository.db is unavailable when backend='postgres'.");
    }
    return this.sqliteDb;
  }

  private requireSqlite(methodName: string): DatabaseManager {
    if (!this.sqliteDb) {
      throw new ValidationError(
        `Synchronous ConversationRepository.${methodName}() is unavailable when backend='postgres'; use ${methodName}Async().`
      );
    }
    return this.sqliteDb;
  }

  /**
   * Executes a callback within a database transaction.
   */
  public transaction<T>(callback: () => T): T {
    return this.requireSqlite('transaction').transaction(callback);
  }

  public async transactionAsync<T>(callback: () => Promise<T>): Promise<T> {
    if (this.pgStore) {
      return this.pgStore.transaction(callback);
    }
    return this.requireSqlite('transactionAsync').transactionAsync(callback);
  }

  public createConversation(params: PersistConversationParams): Conversation {
    const db = this.requireSqlite('createConversation');
    const id = params.id ?? randomUUID();
    const now = params.createdAt ?? new Date().toISOString();
    const status = params.status ?? 'ACTIVE';

    if (!params.title || params.title.trim() === '') {
      throw new ValidationError('Conversation title must be a non-empty string.');
    }

    const stmt = db.prepare(`
      INSERT INTO conversations (
        id, title, status, scope_type, scope_id, created_by,
        agent_id, metadata_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      id,
      params.title.trim(),
      status,
      params.scopeType,
      params.scopeId,
      params.createdBy,
      params.agentId ?? null,
      params.metadataJson ?? null,
      now,
      params.updatedAt ?? now
    );

    return {
      id,
      title: params.title.trim(),
      status,
      scopeType: params.scopeType,
      scopeId: params.scopeId,
      createdBy: params.createdBy,
      agentId: params.agentId ?? null,
      metadataJson: params.metadataJson ?? null,
      createdAt: now,
      updatedAt: params.updatedAt ?? now
    };
  }

  public async createConversationAsync(params: PersistConversationParams): Promise<Conversation> {
    if (this.pgStore) {
      return this.pgStore.createConversation(params);
    }
    return this.createConversation(params);
  }

  public getConversationById(id: string): Conversation | null {
    const db = this.requireSqlite('getConversationById');
    if (!id || typeof id !== 'string') {
      return null;
    }
    const stmt = db.prepare('SELECT * FROM conversations WHERE id = ?');
    const row = stmt.get(id.trim()) as unknown as ConversationDbRow | undefined;
    return row ? mapConversationRow(row) : null;
  }

  public async getConversationByIdAsync(id: string): Promise<Conversation | null> {
    if (this.pgStore) {
      return this.pgStore.getConversationById(id);
    }
    return this.getConversationById(id);
  }

  public getConversationByIdOrThrow(id: string): Conversation {
    const conv = this.getConversationById(id);
    if (!conv) {
      throw new ConversationNotFoundError(id);
    }
    return conv;
  }

  public async getConversationByIdOrThrowAsync(id: string): Promise<Conversation> {
    if (this.pgStore) {
      return this.pgStore.getConversationByIdOrThrow(id);
    }
    return this.getConversationByIdOrThrow(id);
  }

  public listConversations(
    filter: ListConversationsFilter & { scope: ScopeIdentifier }
  ): { conversations: Conversation[]; total: number } {
    const db = this.requireSqlite('listConversations');
    const clauses: string[] = ['scope_type = ?', 'scope_id = ?'];
    const params: (string | number)[] = [filter.scope.scopeType, filter.scope.scopeId];

    if (filter.status) {
      clauses.push('status = ?');
      params.push(filter.status);
    }

    if (filter.agentId) {
      clauses.push('agent_id = ?');
      params.push(filter.agentId);
    }

    const whereSql = clauses.join(' AND ');

    const countStmt = db.prepare(`SELECT COUNT(*) as count FROM conversations WHERE ${whereSql}`);
    const countRow = countStmt.get(...params) as unknown as { count: number } | undefined;
    const total = countRow ? Number(countRow.count) : 0;

    const limit = Math.max(1, Math.min(filter.limit ?? 50, 200));
    const offset = Math.max(0, filter.offset ?? 0);

    const queryStmt = db.prepare(`
      SELECT * FROM conversations
      WHERE ${whereSql}
      ORDER BY created_at DESC, rowid ASC
      LIMIT ? OFFSET ?
    `);

    const rows = queryStmt.all(...params, limit, offset) as unknown as ConversationDbRow[];
    return {
      conversations: rows.map(mapConversationRow),
      total
    };
  }

  public async listConversationsAsync(
    filter: ListConversationsFilter & { scope: ScopeIdentifier }
  ): Promise<{ conversations: Conversation[]; total: number }> {
    if (this.pgStore) {
      return this.pgStore.listConversations(filter);
    }
    return this.listConversations(filter);
  }

  public updateConversation(id: string, updates: UpdateConversationParams): Conversation {
    const db = this.requireSqlite('updateConversation');
    const existing = this.getConversationByIdOrThrow(id);
    const now = updates.updatedAt ?? new Date().toISOString();

    const setClauses: string[] = ['updated_at = ?'];
    const params: (string | null)[] = [now];

    if (updates.title !== undefined) {
      if (!updates.title || updates.title.trim() === '') {
        throw new ValidationError('Conversation title cannot be empty.');
      }
      setClauses.push('title = ?');
      params.push(updates.title.trim());
    }

    if (updates.status !== undefined) {
      setClauses.push('status = ?');
      params.push(updates.status);
    }

    if (updates.agentId !== undefined) {
      setClauses.push('agent_id = ?');
      params.push(updates.agentId);
    }

    if (updates.metadataJson !== undefined) {
      setClauses.push('metadata_json = ?');
      params.push(updates.metadataJson);
    }

    params.push(existing.id);

    const stmt = db.prepare(`
      UPDATE conversations
      SET ${setClauses.join(', ')}
      WHERE id = ?
    `);

    stmt.run(...params);
    return this.getConversationByIdOrThrow(existing.id);
  }

  public async updateConversationAsync(id: string, updates: UpdateConversationParams): Promise<Conversation> {
    if (this.pgStore) {
      return this.pgStore.updateConversation(id, updates);
    }
    return this.updateConversation(id, updates);
  }

  public archiveConversation(id: string): Conversation {
    return this.updateConversation(id, { status: 'ARCHIVED' });
  }

  public async archiveConversationAsync(id: string): Promise<Conversation> {
    if (this.pgStore) {
      return this.pgStore.archiveConversation(id);
    }
    return this.archiveConversation(id);
  }

  public deleteConversation(id: string): boolean {
    const db = this.requireSqlite('deleteConversation');
    const stmt = db.prepare('DELETE FROM conversations WHERE id = ?');
    const result = stmt.run(id);
    return Number(result.changes) > 0;
  }

  public async deleteConversationAsync(id: string): Promise<boolean> {
    if (this.pgStore) {
      return this.pgStore.deleteConversation(id);
    }
    return this.deleteConversation(id);
  }

  public addMessage(params: PersistMessageParams): ConversationMessage {
    const db = this.requireSqlite('addMessage');
    const id = params.id ?? randomUUID();
    const now = params.createdAt ?? new Date().toISOString();

    if (!params.content || params.content.trim() === '') {
      throw new ValidationError('Message content cannot be empty.');
    }

    return db.transaction(() => {
      this.getConversationByIdOrThrow(params.conversationId);

      const stmt = db.prepare(`
        INSERT INTO conversation_messages (
          id, conversation_id, role, content, name, tool_call_id,
          tool_calls_json, client_message_id, metadata_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);

      stmt.run(
        id,
        params.conversationId,
        params.role,
        params.content,
        params.name ?? null,
        params.toolCallId ?? null,
        params.toolCallsJson ?? null,
        params.clientMessageId ?? null,
        params.metadataJson ?? null,
        now
      );

      const touchStmt = db.prepare('UPDATE conversations SET updated_at = ? WHERE id = ?');
      touchStmt.run(now, params.conversationId);

      return {
        id,
        conversationId: params.conversationId,
        role: params.role,
        content: params.content,
        name: params.name ?? null,
        toolCallId: params.toolCallId ?? null,
        toolCallsJson: params.toolCallsJson ?? null,
        clientMessageId: params.clientMessageId ?? null,
        metadataJson: params.metadataJson ?? null,
        createdAt: now
      };
    });
  }

  public async addMessageAsync(params: PersistMessageParams): Promise<ConversationMessage> {
    if (this.pgStore) {
      return this.pgStore.addMessage(params);
    }
    return this.addMessage(params);
  }

  public getMessageById(id: string): ConversationMessage | null {
    const db = this.requireSqlite('getMessageById');
    if (!id || typeof id !== 'string') {
      return null;
    }
    const stmt = db.prepare('SELECT * FROM conversation_messages WHERE id = ?');
    const row = stmt.get(id.trim()) as unknown as MessageDbRow | undefined;
    return row ? mapMessageRow(row) : null;
  }

  public async getMessageByIdAsync(id: string): Promise<ConversationMessage | null> {
    if (this.pgStore) {
      return this.pgStore.getMessageById(id);
    }
    return this.getMessageById(id);
  }

  public getMessageByClientId(conversationId: string, clientMessageId: string): ConversationMessage | null {
    const db = this.requireSqlite('getMessageByClientId');
    if (!conversationId || !clientMessageId) {
      return null;
    }
    const stmt = db.prepare(
      'SELECT * FROM conversation_messages WHERE conversation_id = ? AND client_message_id = ?'
    );
    const row = stmt.get(conversationId.trim(), clientMessageId.trim()) as unknown as MessageDbRow | undefined;
    return row ? mapMessageRow(row) : null;
  }

  public async getMessageByClientIdAsync(
    conversationId: string,
    clientMessageId: string
  ): Promise<ConversationMessage | null> {
    if (this.pgStore) {
      return this.pgStore.getMessageByClientId(conversationId, clientMessageId);
    }
    return this.getMessageByClientId(conversationId, clientMessageId);
  }

  public listMessages(
    conversationId: string,
    filter: ListMessagesFilter = {}
  ): { messages: ConversationMessage[]; total: number } {
    const db = this.requireSqlite('listMessages');
    const countStmt = db.prepare(
      'SELECT COUNT(*) as count FROM conversation_messages WHERE conversation_id = ?'
    );
    const countRow = countStmt.get(conversationId) as unknown as { count: number } | undefined;
    const total = countRow ? Number(countRow.count) : 0;

    const limit = Math.max(1, Math.min(filter.limit ?? 50, 500));
    const offset = Math.max(0, filter.offset ?? 0);
    const order = filter.order === 'DESC' ? 'DESC' : 'ASC';

    const queryStmt = db.prepare(`
      SELECT * FROM conversation_messages
      WHERE conversation_id = ?
      ORDER BY created_at ${order}, rowid ${order}
      LIMIT ? OFFSET ?
    `);

    const rows = queryStmt.all(conversationId, limit, offset) as unknown as MessageDbRow[];
    return {
      messages: rows.map(mapMessageRow),
      total
    };
  }

  public async listMessagesAsync(
    conversationId: string,
    filter: ListMessagesFilter = {}
  ): Promise<{ messages: ConversationMessage[]; total: number }> {
    if (this.pgStore) {
      return this.pgStore.listMessages(conversationId, filter);
    }
    return this.listMessages(conversationId, filter);
  }
}
