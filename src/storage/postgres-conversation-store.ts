/**
 * Next-Generation Dots AI Platform - PostgreSQL Conversation Store
 * Phase 5E.4: Shared Multi-Host Persistence for Conversations & Messages
 */

import { randomUUID } from 'node:crypto';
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
import {
  ConcurrencyConflictError,
  ConversationNotFoundError,
  ValidationError
} from '../domain/errors.ts';
import {
  toUtcIso,
  validateQueryLimit,
  validateQueryOffset,
  type PostgresDatabaseManager
} from './postgres-database.ts';
import type { PostgresQueryClient } from './postgres-lease-adapter.ts';
import type {
  PersistConversationParams,
  PersistMessageParams,
  UpdateConversationParams
} from './conversation-repository.ts';

interface PgConversationRow {
  id: string;
  title: string;
  status: string;
  scope_type: string;
  scope_id: string;
  created_by: string;
  agent_id: string | null;
  metadata_json: string | null;
  created_at: string | Date;
  updated_at: string | Date;
}

interface PgMessageRow {
  id: string;
  conversation_id: string;
  role: string;
  content: string;
  name: string | null;
  tool_call_id: string | null;
  tool_calls_json: string | null;
  client_message_id: string | null;
  metadata_json: string | null;
  created_at: string | Date;
}

function mapPgConversationRow(row: PgConversationRow): Conversation {
  return {
    id: row.id,
    title: row.title,
    status: row.status as ConversationStatus,
    scopeType: row.scope_type as MemoryScopeType,
    scopeId: row.scope_id,
    createdBy: row.created_by,
    agentId: row.agent_id,
    metadataJson: row.metadata_json,
    createdAt: toUtcIso(row.created_at),
    updatedAt: toUtcIso(row.updated_at)
  };
}

function mapPgMessageRow(row: PgMessageRow): ConversationMessage {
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
    createdAt: toUtcIso(row.created_at)
  };
}

export class PostgresConversationStore {
  private readonly pg: PostgresDatabaseManager;

  constructor(pg: PostgresDatabaseManager) {
    this.pg = pg;
  }

  public async transaction<T>(callback: () => Promise<T>): Promise<T> {
    return this.pg.withTransaction(() => callback());
  }

  public async createConversation(params: PersistConversationParams): Promise<Conversation> {
    const id = params.id ?? randomUUID();
    const now = params.createdAt ?? new Date().toISOString();
    const updatedAt = params.updatedAt ?? now;
    const status = params.status ?? 'ACTIVE';

    if (!params.title || params.title.trim() === '') {
      throw new ValidationError('Conversation title must be a non-empty string.');
    }

    const res = await this.pg.query<PgConversationRow>(
      `INSERT INTO conversations (
        id, title, status, scope_type, scope_id, created_by,
        agent_id, metadata_json, created_at, updated_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz, $10::timestamptz)
      RETURNING *`,
      [
        id,
        params.title.trim(),
        status,
        params.scopeType,
        params.scopeId,
        params.createdBy,
        params.agentId ?? null,
        params.metadataJson ?? null,
        now,
        updatedAt
      ]
    );
    return mapPgConversationRow(res.rows[0]!);
  }

  public async getConversationById(id: string): Promise<Conversation | null> {
    if (!id || typeof id !== 'string') {
      return null;
    }
    const res = await this.pg.query<PgConversationRow>(
      'SELECT * FROM conversations WHERE id = $1',
      [id.trim()]
    );
    return res.rows[0] ? mapPgConversationRow(res.rows[0]) : null;
  }

  public async getConversationByIdOrThrow(
    id: string,
    client: PostgresQueryClient = this.pg
  ): Promise<Conversation> {
    const res = await client.query<PgConversationRow>(
      'SELECT * FROM conversations WHERE id = $1',
      [id.trim()]
    );
    if (!res.rows[0]) {
      throw new ConversationNotFoundError(id);
    }
    return mapPgConversationRow(res.rows[0]);
  }

  public async listConversations(
    filter: ListConversationsFilter & { scope: ScopeIdentifier }
  ): Promise<{ conversations: Conversation[]; total: number }> {
    const clauses: string[] = ['scope_type = $1', 'scope_id = $2'];
    const params: unknown[] = [filter.scope.scopeType, filter.scope.scopeId];

    if (filter.status) {
      params.push(filter.status);
      clauses.push(`status = $${params.length}`);
    }
    if (filter.agentId) {
      params.push(filter.agentId);
      clauses.push(`agent_id = $${params.length}`);
    }

    const whereSql = clauses.join(' AND ');
    const countRes = await this.pg.query<{ count: string | number }>(
      `SELECT COUNT(*)::bigint AS count FROM conversations WHERE ${whereSql}`,
      params
    );
    const total = Number(countRes.rows[0]?.count ?? 0);

    const limit = validateQueryLimit(filter.limit, 50, 200);
    const offset = validateQueryOffset(filter.offset ?? 0);

    const res = await this.pg.query<PgConversationRow>(
      `SELECT * FROM conversations
       WHERE ${whereSql}
       ORDER BY created_at DESC, id ASC
       LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
      [...params, limit, offset]
    );
    return {
      conversations: res.rows.map(mapPgConversationRow),
      total
    };
  }

  public async updateConversation(id: string, updates: UpdateConversationParams): Promise<Conversation> {
    return this.pg.withTransaction(async (tx) => {
      const existing = await this.getConversationByIdOrThrow(id, tx);
      const now = updates.updatedAt ?? new Date().toISOString();

      const setClauses: string[] = ['updated_at = $1::timestamptz'];
      const params: unknown[] = [now];

      if (updates.title !== undefined) {
        if (!updates.title || updates.title.trim() === '') {
          throw new ValidationError('Conversation title cannot be empty.');
        }
        params.push(updates.title.trim());
        setClauses.push(`title = $${params.length}`);
      }
      if (updates.status !== undefined) {
        params.push(updates.status);
        setClauses.push(`status = $${params.length}`);
      }
      if (updates.agentId !== undefined) {
        params.push(updates.agentId);
        setClauses.push(`agent_id = $${params.length}`);
      }
      if (updates.metadataJson !== undefined) {
        params.push(updates.metadataJson);
        setClauses.push(`metadata_json = $${params.length}`);
      }

      params.push(existing.id);
      const res = await tx.query<PgConversationRow>(
        `UPDATE conversations
         SET ${setClauses.join(', ')}
         WHERE id = $${params.length}
         RETURNING *`,
        params
      );
      if (!res.rows[0]) {
        throw new ConversationNotFoundError(id);
      }
      return mapPgConversationRow(res.rows[0]);
    });
  }

  public async archiveConversation(id: string): Promise<Conversation> {
    return this.updateConversation(id, { status: 'ARCHIVED' });
  }

  public async deleteConversation(id: string): Promise<boolean> {
    const res = await this.pg.query<{ id: string }>(
      'DELETE FROM conversations WHERE id = $1 RETURNING id',
      [id]
    );
    return res.rows.length > 0;
  }

  public async addMessage(params: PersistMessageParams): Promise<ConversationMessage> {
    const id = params.id ?? randomUUID();
    const now = params.createdAt ?? new Date().toISOString();

    if (!params.content || params.content.trim() === '') {
      throw new ValidationError('Message content cannot be empty.');
    }

    return this.pg.withTransaction(async (tx) => {
      // Serialize updates to parent conversation row and fail if conversation does not exist
      const lockRes = await tx.query<{ id: string }>(
        'SELECT id FROM conversations WHERE id = $1 FOR UPDATE',
        [params.conversationId.trim()]
      );
      if (!lockRes.rows[0]) {
        throw new ConversationNotFoundError(params.conversationId);
      }

      let inserted: PgMessageRow | undefined;
      try {
        const insRes = await tx.query<PgMessageRow>(
          `INSERT INTO conversation_messages (
            id, conversation_id, role, content, name, tool_call_id,
            tool_calls_json, client_message_id, metadata_json, created_at
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::timestamptz)
          RETURNING id, conversation_id, role, content, name, tool_call_id, tool_calls_json, client_message_id, metadata_json, created_at`,
          [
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
          ]
        );
        inserted = insRes.rows[0];
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/duplicate key|unique constraint|23505/i.test(msg)) {
          throw new ConcurrencyConflictError('conversation_message', params.clientMessageId ?? id);
        }
        throw err;
      }

      await tx.query(
        'UPDATE conversations SET updated_at = $1::timestamptz WHERE id = $2',
        [now, params.conversationId]
      );

      if (!inserted) {
        throw new ValidationError('Failed to persist conversation message.');
      }
      return mapPgMessageRow(inserted);
    });
  }

  public async getMessageById(id: string): Promise<ConversationMessage | null> {
    if (!id || typeof id !== 'string') {
      return null;
    }
    const res = await this.pg.query<PgMessageRow>(
      'SELECT * FROM conversation_messages WHERE id = $1',
      [id.trim()]
    );
    return res.rows[0] ? mapPgMessageRow(res.rows[0]) : null;
  }

  public async getMessageByClientId(
    conversationId: string,
    clientMessageId: string
  ): Promise<ConversationMessage | null> {
    if (!conversationId || !clientMessageId) {
      return null;
    }
    const res = await this.pg.query<PgMessageRow>(
      'SELECT * FROM conversation_messages WHERE conversation_id = $1 AND client_message_id = $2',
      [conversationId.trim(), clientMessageId.trim()]
    );
    return res.rows[0] ? mapPgMessageRow(res.rows[0]) : null;
  }

  public async listMessages(
    conversationId: string,
    filter: ListMessagesFilter = {}
  ): Promise<{ messages: ConversationMessage[]; total: number }> {
    const countRes = await this.pg.query<{ count: string | number }>(
      'SELECT COUNT(*)::bigint AS count FROM conversation_messages WHERE conversation_id = $1',
      [conversationId]
    );
    const total = Number(countRes.rows[0]?.count ?? 0);

    const limit = validateQueryLimit(filter.limit, 50, 500);
    const offset = validateQueryOffset(filter.offset ?? 0);
    const order = filter.order === 'DESC' ? 'DESC' : 'ASC';

    const res = await this.pg.query<PgMessageRow>(
      `SELECT id, conversation_id, role, content, name, tool_call_id, tool_calls_json, client_message_id, metadata_json, created_at
       FROM conversation_messages
       WHERE conversation_id = $1
       ORDER BY created_at ${order}, seq ${order}, id ${order}
       LIMIT $2 OFFSET $3`,
      [conversationId, limit, offset]
    );
    return {
      messages: res.rows.map(mapPgMessageRow),
      total
    };
  }
}
