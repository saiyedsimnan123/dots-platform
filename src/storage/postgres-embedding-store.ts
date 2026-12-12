/**
 * Next-Generation Dots AI Platform - PostgreSQL Memory Embedding Store
 * Phase 5E.3: Shared PostgreSQL Storage for Normalized Vector Embeddings (BYTEA Float32)
 */

import { randomUUID } from 'node:crypto';
import type { MemoryScopeType } from '../domain/types.ts';
import type {
  InsertMemoryEmbeddingInput,
  ListEmbeddingMetadataFilter,
  ListMissingEmbeddingsFilter,
  MemoryEmbedding,
  MemoryEmbeddingMetadata,
  MissingEmbeddingMemoryRecord
} from '../memory/embedding-types.ts';
import {
  deserializeBlobToVector,
  serializeVectorToBlob,
  validateVector
} from '../memory/vector-utils.ts';
import {
  DatabaseError,
  EmbeddingNotFoundError,
  MemoryConflictError,
  ValidationError
} from '../domain/errors.ts';
import type { RepositoryEmbeddingOptions } from './memory-embedding-repository.ts';
import {
  toUtcIso,
  validateQueryLimit,
  validateQueryOffset,
  type PostgresDatabaseManager
} from './postgres-database.ts';

interface PgEmbeddingRow {
  id: string;
  memory_id: string;
  model_id: string;
  model_revision: string;
  dimensions: number;
  embedding: Buffer | Uint8Array;
  created_at: string | Date;
  updated_at: string | Date;
}

interface PgEmbeddingMetadataRow {
  id: string;
  memory_id: string;
  model_id: string;
  model_revision: string;
  dimensions: number;
  created_at: string | Date;
  updated_at: string | Date;
}

export class PostgresEmbeddingStore {
  private readonly pg: PostgresDatabaseManager;

  constructor(pg: PostgresDatabaseManager) {
    this.pg = pg;
  }

  public async insertEmbedding(
    input: InsertMemoryEmbeddingInput,
    options?: RepositoryEmbeddingOptions
  ): Promise<MemoryEmbedding> {
    this.validateInsertInput(input);

    const validateNormalized = options?.validateNormalized ?? true;
    const blob = serializeVectorToBlob(input.embedding, {
      requireNormalized: validateNormalized
    });

    const id = input.id ?? randomUUID();
    const modelRevision = input.modelRevision ?? 'main';
    const now = new Date().toISOString();

    try {
      const res = await this.pg.query<PgEmbeddingRow>(
        `INSERT INTO memory_embeddings (
          id, memory_id, model_id, model_revision, dimensions, embedding, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8::timestamptz)
        RETURNING id, memory_id, model_id, model_revision, dimensions, embedding, created_at, updated_at`,
        [id, input.memoryId, input.modelId, modelRevision, input.dimensions, Buffer.from(blob), now, now]
      );
      const row = res.rows[0];
      if (!row) {
        throw new DatabaseError('Failed to read back newly inserted memory embedding.');
      }
      return this.mapRow(row);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/duplicate key|unique constraint|23505/i.test(msg)) {
        throw new MemoryConflictError(
          `${input.memoryId}:${input.modelId}:${modelRevision}`,
          'WORKSPACE',
          'memory_embeddings'
        );
      }
      if (/foreign key|23503/i.test(msg)) {
        throw new DatabaseError(
          `Foreign key constraint failed: parent memory '${input.memoryId}' does not exist.`,
          { memoryId: input.memoryId }
        );
      }
      throw err;
    }
  }

  public async upsertEmbedding(
    input: InsertMemoryEmbeddingInput,
    options?: RepositoryEmbeddingOptions
  ): Promise<MemoryEmbedding> {
    this.validateInsertInput(input);

    const validateNormalized = options?.validateNormalized ?? true;
    const blob = serializeVectorToBlob(input.embedding, {
      requireNormalized: validateNormalized
    });
    const id = input.id ?? randomUUID();
    const modelRevision = input.modelRevision ?? 'main';
    const now = new Date().toISOString();

    try {
      const res = await this.pg.query<PgEmbeddingRow>(
        `INSERT INTO memory_embeddings (
          id, memory_id, model_id, model_revision, dimensions, embedding, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8::timestamptz)
        ON CONFLICT (memory_id, model_id, model_revision) DO UPDATE SET
          embedding = EXCLUDED.embedding,
          dimensions = EXCLUDED.dimensions,
          updated_at = EXCLUDED.updated_at
        RETURNING id, memory_id, model_id, model_revision, dimensions, embedding, created_at, updated_at`,
        [id, input.memoryId, input.modelId, modelRevision, input.dimensions, Buffer.from(blob), now, now]
      );
      const row = res.rows[0];
      if (!row) {
        throw new DatabaseError('Failed to upsert memory embedding.');
      }
      return this.mapRow(row);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/foreign key|23503/i.test(msg)) {
        throw new DatabaseError(
          `Foreign key constraint failed: parent memory '${input.memoryId}' does not exist.`,
          { memoryId: input.memoryId }
        );
      }
      throw err;
    }
  }

  public async updateEmbedding(
    memoryId: string,
    modelId: string,
    embedding: Float32Array,
    modelRevision = 'main',
    options?: RepositoryEmbeddingOptions
  ): Promise<MemoryEmbedding> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    if (!modelId || typeof modelId !== 'string' || modelId.trim() === '') {
      throw new ValidationError('Model ID must be a non-empty string.');
    }

    const validateNormalized = options?.validateNormalized ?? true;
    validateVector(embedding);
    const blob = serializeVectorToBlob(embedding, {
      requireNormalized: validateNormalized
    });
    const now = new Date().toISOString();

    const res = await this.pg.query<PgEmbeddingRow>(
      `UPDATE memory_embeddings
       SET embedding = $1, dimensions = $2, updated_at = $3::timestamptz
       WHERE memory_id = $4 AND model_id = $5 AND model_revision = $6
       RETURNING id, memory_id, model_id, model_revision, dimensions, embedding, created_at, updated_at`,
      [Buffer.from(blob), embedding.length, now, memoryId, modelId, modelRevision]
    );
    const row = res.rows[0];
    if (!row) {
      throw new EmbeddingNotFoundError(memoryId, modelId);
    }
    return this.mapRow(row);
  }

  public async getEmbedding(
    memoryId: string,
    modelId: string,
    modelRevision = 'main'
  ): Promise<MemoryEmbedding | null> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    if (!modelId || typeof modelId !== 'string' || modelId.trim() === '') {
      throw new ValidationError('Model ID must be a non-empty string.');
    }

    const res = await this.pg.query<PgEmbeddingRow>(
      `SELECT id, memory_id, model_id, model_revision, dimensions, embedding, created_at, updated_at
       FROM memory_embeddings
       WHERE memory_id = $1 AND model_id = $2 AND model_revision = $3`,
      [memoryId, modelId, modelRevision]
    );
    const row = res.rows[0];
    return row ? this.mapRow(row) : null;
  }

  public async getEmbeddingsForMemories(
    memoryIds: readonly string[],
    modelId: string,
    modelRevision = 'main'
  ): Promise<MemoryEmbedding[]> {
    if (!memoryIds || !Array.isArray(memoryIds) || memoryIds.length === 0) {
      return [];
    }
    if (!modelId || typeof modelId !== 'string' || modelId.trim() === '') {
      throw new ValidationError('Model ID must be a non-empty string.');
    }

    const validIds = Array.from(
      new Set(memoryIds.filter((id) => typeof id === 'string' && id.trim() !== ''))
    );
    if (validIds.length === 0) {
      return [];
    }

    const res = await this.pg.query<PgEmbeddingRow>(
      `SELECT id, memory_id, model_id, model_revision, dimensions, embedding, created_at, updated_at
       FROM memory_embeddings
       WHERE model_id = $1 AND model_revision = $2 AND memory_id = ANY($3::text[])
       ORDER BY created_at ASC, id ASC`,
      [modelId, modelRevision, validIds]
    );
    return res.rows.map((r) => this.mapRow(r));
  }

  public async deleteEmbedding(
    memoryId: string,
    modelId: string,
    modelRevision = 'main'
  ): Promise<boolean> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    if (!modelId || typeof modelId !== 'string' || modelId.trim() === '') {
      throw new ValidationError('Model ID must be a non-empty string.');
    }

    const res = await this.pg.query<{ id: string }>(
      `DELETE FROM memory_embeddings
       WHERE memory_id = $1 AND model_id = $2 AND model_revision = $3
       RETURNING id`,
      [memoryId, modelId, modelRevision]
    );
    return res.rows.length > 0;
  }

  public async deleteEmbeddingsByMemoryId(memoryId: string): Promise<number> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    const res = await this.pg.query<{ id: string }>(
      `DELETE FROM memory_embeddings WHERE memory_id = $1 RETURNING id`,
      [memoryId]
    );
    return res.rows.length;
  }

  public async listEmbeddingMetadata(
    filter?: ListEmbeddingMetadataFilter
  ): Promise<MemoryEmbeddingMetadata[]> {
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (filter?.memoryId !== undefined) {
      params.push(filter.memoryId);
      clauses.push(`memory_id = $${params.length}`);
    }
    if (filter?.modelId !== undefined) {
      params.push(filter.modelId);
      clauses.push(`model_id = $${params.length}`);
    }
    if (filter?.modelRevision !== undefined) {
      params.push(filter.modelRevision);
      clauses.push(`model_revision = $${params.length}`);
    }

    let sql = `SELECT id, memory_id, model_id, model_revision, dimensions, created_at, updated_at
               FROM memory_embeddings`;
    if (clauses.length > 0) {
      sql += ` WHERE ${clauses.join(' AND ')}`;
    }
    sql += ' ORDER BY created_at ASC, id ASC';

    if (filter?.limit !== undefined) {
      if (typeof filter.limit !== 'number' || filter.limit <= 0) {
        throw new ValidationError('Limit must be a positive integer.');
      }
      params.push(validateQueryLimit(filter.limit, 100, 10000));
      sql += ` LIMIT $${params.length}`;
    }
    if (filter?.offset !== undefined) {
      if (typeof filter.offset !== 'number' || filter.offset < 0) {
        throw new ValidationError('Offset must be a non-negative integer.');
      }
      params.push(validateQueryOffset(filter.offset));
      sql += ` OFFSET $${params.length}`;
    }

    const res = await this.pg.query<PgEmbeddingMetadataRow>(sql, params);
    return res.rows.map((r) => ({
      id: r.id,
      memoryId: r.memory_id,
      modelId: r.model_id,
      modelRevision: r.model_revision,
      dimensions: r.dimensions,
      createdAt: toUtcIso(r.created_at),
      updatedAt: toUtcIso(r.updated_at)
    }));
  }

  public async countEmbeddings(filter?: {
    memoryId?: string;
    modelId?: string;
    modelRevision?: string;
  }): Promise<number> {
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (filter?.memoryId) {
      params.push(filter.memoryId);
      clauses.push(`memory_id = $${params.length}`);
    }
    if (filter?.modelId) {
      params.push(filter.modelId);
      clauses.push(`model_id = $${params.length}`);
    }
    if (filter?.modelRevision) {
      params.push(filter.modelRevision);
      clauses.push(`model_revision = $${params.length}`);
    }

    let sql = 'SELECT COUNT(*)::bigint AS count FROM memory_embeddings';
    if (clauses.length > 0) {
      sql += ` WHERE ${clauses.join(' AND ')}`;
    }

    const res = await this.pg.query<{ count: string | number }>(sql, params);
    return Number(res.rows[0]?.count ?? 0);
  }

  public async getMemoriesMissingEmbeddings(
    filter: ListMissingEmbeddingsFilter
  ): Promise<MissingEmbeddingMemoryRecord[]> {
    if (!filter || typeof filter !== 'object') {
      throw new ValidationError('ListMissingEmbeddingsFilter must be provided.');
    }
    if (filter.scopeType !== 'GLOBAL' && filter.scopeType !== 'WORKSPACE') {
      throw new ValidationError(`Invalid scopeType '${String(filter.scopeType)}'. Must be 'GLOBAL' or 'WORKSPACE'.`);
    }
    if (!filter.scopeId || typeof filter.scopeId !== 'string' || filter.scopeId.trim() === '') {
      throw new ValidationError('scopeId must be a non-empty string.');
    }
    if (filter.scopeType === 'GLOBAL' && filter.scopeId !== 'default') {
      throw new ValidationError(`Global scope must have scopeId 'default', received '${filter.scopeId}'.`);
    }
    if (!filter.modelId || typeof filter.modelId !== 'string' || filter.modelId.trim() === '') {
      throw new ValidationError('modelId must be a non-empty string.');
    }
    if (filter.limit !== undefined) {
      if (typeof filter.limit !== 'number' || !Number.isInteger(filter.limit) || filter.limit <= 0) {
        throw new ValidationError('limit must be a positive integer.');
      }
    }

    const modelRevision = filter.modelRevision ?? 'main';
    const params: unknown[] = [filter.modelId, modelRevision, filter.scopeType, filter.scopeId];
    let sql = `
      SELECT m.id, m.key, m.content, m.updated_at
      FROM memories m
      LEFT JOIN memory_embeddings me
        ON me.memory_id = m.id
        AND me.model_id = $1
        AND me.model_revision = $2
      WHERE m.scope_type = $3
        AND m.scope_id = $4
        AND m.status = 'ACTIVE'
        AND me.id IS NULL
      ORDER BY m.created_at ASC, m.id ASC
    `;

    if (filter.limit !== undefined) {
      params.push(validateQueryLimit(filter.limit, 100, 10000));
      sql += ` LIMIT $${params.length}`;
    }

    const res = await this.pg.query<{
      id: string;
      key: string;
      content: string;
      updated_at: string | Date;
    }>(sql, params);

    return res.rows.map((r) => ({
      id: r.id,
      key: r.key,
      content: r.content,
      updatedAt: toUtcIso(r.updated_at)
    }));
  }

  public async countMemoriesMissingEmbeddings(
    scopeType: MemoryScopeType,
    scopeId: string,
    modelId: string,
    modelRevision = 'main'
  ): Promise<number> {
    if (scopeType !== 'GLOBAL' && scopeType !== 'WORKSPACE') {
      throw new ValidationError(`Invalid scopeType '${String(scopeType)}'. Must be 'GLOBAL' or 'WORKSPACE'.`);
    }
    if (!scopeId || typeof scopeId !== 'string' || scopeId.trim() === '') {
      throw new ValidationError('scopeId must be a non-empty string.');
    }
    if (scopeType === 'GLOBAL' && scopeId !== 'default') {
      throw new ValidationError(`Global scope must have scopeId 'default', received '${scopeId}'.`);
    }
    if (!modelId || typeof modelId !== 'string' || modelId.trim() === '') {
      throw new ValidationError('modelId must be a non-empty string.');
    }

    const res = await this.pg.query<{ count: string | number }>(
      `SELECT COUNT(*)::bigint AS count
       FROM memories m
       LEFT JOIN memory_embeddings me
         ON me.memory_id = m.id
         AND me.model_id = $1
         AND me.model_revision = $2
       WHERE m.scope_type = $3
         AND m.scope_id = $4
         AND m.status = 'ACTIVE'
         AND me.id IS NULL`,
      [modelId, modelRevision, scopeType, scopeId]
    );
    return Number(res.rows[0]?.count ?? 0);
  }

  private mapRow(row: PgEmbeddingRow): MemoryEmbedding {
    const rawBytes = row.embedding instanceof Uint8Array
      ? row.embedding
      : Buffer.from(row.embedding);
    const vector = deserializeBlobToVector(rawBytes, row.dimensions);
    return {
      id: row.id,
      memoryId: row.memory_id,
      modelId: row.model_id,
      modelRevision: row.model_revision,
      dimensions: row.dimensions,
      embedding: vector,
      createdAt: toUtcIso(row.created_at),
      updatedAt: toUtcIso(row.updated_at)
    };
  }

  private validateInsertInput(input: InsertMemoryEmbeddingInput): void {
    if (!input || typeof input !== 'object') {
      throw new ValidationError('InsertMemoryEmbeddingInput must be provided.');
    }
    if (!input.memoryId || typeof input.memoryId !== 'string' || input.memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    if (!input.modelId || typeof input.modelId !== 'string' || input.modelId.trim() === '') {
      throw new ValidationError('Model ID must be a non-empty string.');
    }
    if (typeof input.dimensions !== 'number' || !Number.isInteger(input.dimensions) || input.dimensions <= 0) {
      throw new ValidationError('Dimensions must be a positive integer.');
    }
    validateVector(input.embedding, input.dimensions);
  }
}
