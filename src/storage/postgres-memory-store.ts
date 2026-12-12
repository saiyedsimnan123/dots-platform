/**
 * Next-Generation Dots AI Platform - PostgreSQL Memory, Evidence & Verification Store
 * Phase 5E.3: Shared Multi-Host Persistence for Memories, Injections, Evidence, Claims & Conflicts
 */

import { randomUUID } from 'node:crypto';
import type {
  ClaimAssociationStatus,
  ClaimConflictSummary,
  ClaimConflictType,
  ClaimConflictsResult,
  ClaimEvidenceAssociation,
  ClaimEvidenceVerification,
  ClaimVerificationCandidateOutcome,
  ClaimVerificationLifecycleStatus,
  ClaimVerificationRelationship,
  ConflictMemoryOrigin,
  CreateClaimEvidenceAssociationInput,
  CreateClaimInput,
  CreateClaimVerificationInput,
  CreateEvidenceInput,
  CreateMemoryInput,
  EvidenceRelationship,
  EvidenceSourceType,
  ListClaimConflictsFilter,
  ListClaimsFilter,
  ListClaimVerificationsFilter,
  ListMemoriesFilter,
  Memory,
  MemoryCategory,
  MemoryClaim,
  MemoryEvidence,
  MemoryScopeType,
  MemoryStatus,
  MemoryTaskInjection,
  RecordMemoryInjectionInput,
  ScopeIdentifier,
  SupersedeMemoryParams,
  UpdateMemoryInput
} from '../domain/types.ts';
import {
  MemoryConflictError,
  MemoryNotFoundError,
  MemoryScopeViolationError,
  ValidationError
} from '../domain/errors.ts';
import {
  canonicalizeClaimText,
  computeClaimHash,
  computeClaimId,
  computeVerificationAssumptionsHash,
  normalizeVerificationAssumptions
} from '../memory/claim-normalizer.ts';
import type {
  ListMissingEmbeddingsFilter,
  MissingEmbeddingMemoryRecord
} from '../memory/embedding-types.ts';
import {
  buildConflictQueryPlan,
  hydrateClaimConflicts,
  parseContextualMemoryAssumptions,
  type ConflictAssocHydrationRow
} from './conflict-engine.ts';
import {
  computeClaimEvidenceAssociationId,
  computeClaimVerificationId,
  computeEvidenceId,
  computeSnippetHash
} from './memory-repository.ts';
import {
  toUtcIso,
  validateQueryLimit,
  validateQueryOffset,
  type PostgresDatabaseManager
} from './postgres-database.ts';

interface PgMemoryRow {
  id: string;
  category: string;
  scope_type: string;
  scope_id: string;
  key: string;
  content: string;
  status: string;
  priority: number;
  tags_json: string;
  metadata_json: string;
  version: number;
  supersedes_id: string | null;
  superseded_by: string | null;
  created_at: string | Date;
  updated_at: string | Date;
  last_accessed_at: string | Date | null;
  access_count: number;
}

interface PgInjectionRow {
  id: string;
  task_id: string;
  memory_id: string | null;
  char_count: number;
  estimated_tokens: number;
  injected_at: string | Date;
}

interface PgEvidenceRow {
  id: string;
  memory_id: string;
  source_type: string;
  source_url: string | null;
  source_domain: string | null;
  source_title: string | null;
  snippet: string | null;
  snippet_hash: string;
  relationship: string;
  task_id: string;
  agent_id: string;
  created_at: string | Date;
}

interface PgClaimRow {
  id: string;
  memory_id: string | null;
  scope_type: string;
  scope_id: string;
  original_text: string;
  canonical_text: string;
  claim_hash: string;
  subject: string | null;
  predicate: string | null;
  qualifier: string | null;
  task_id: string;
  created_at: string | Date;
}

interface PgClaimVerificationRow {
  id: string;
  claim_id: string;
  evidence_id: string;
  scope_type: string;
  scope_id: string;
  proposed_relationship: string;
  verification_outcome: string;
  verifier_id: string;
  verifier_version: string;
  prompt_policy_version: string;
  prompt_policy_hash: string;
  assumptions_hash: string;
  assumptions_json: string;
  confidence: number | null;
  explanation: string;
  review_recommended: boolean | number;
  status: string;
  stale_at: string | Date | null;
  stale_reason: string | null;
  task_id: string | null;
  created_at: string | Date;
}

interface PgClaimEvidenceAssociationRow {
  id: string;
  claim_id: string;
  evidence_id: string;
  memory_id: string;
  scope_type: string;
  scope_id: string;
  relationship: string;
  status: string;
  invalidated_at: string | Date | null;
  invalidation_reason: string | null;
  created_at: string | Date;
}

const VALID_CATEGORIES: ReadonlySet<MemoryCategory> = new Set([
  'USER_PREFERENCE',
  'PROJECT_FACT',
  'LEARNED_PROCEDURE'
]);

const VALID_SCOPES: ReadonlySet<MemoryScopeType> = new Set(['GLOBAL', 'WORKSPACE']);

const VALID_STATUSES: ReadonlySet<MemoryStatus> = new Set([
  'ACTIVE',
  'PENDING_APPROVAL',
  'ARCHIVED',
  'SUPERSEDED'
]);

const VALID_EVIDENCE_SOURCE_TYPES: ReadonlySet<EvidenceSourceType> = new Set([
  'WEB_RESEARCH',
  'CODE_VERIFICATION',
  'TOOL_EXECUTION',
  'DOCUMENTATION',
  'USER_ASSERTION'
]);

const VALID_EVIDENCE_RELATIONSHIPS: ReadonlySet<EvidenceRelationship> = new Set([
  'SUPPORTS',
  'CONTRADICTS',
  'LIMITATION'
]);

const VALID_VERIFICATION_RELATIONSHIPS: ReadonlySet<ClaimVerificationRelationship> = new Set([
  'SUPPORTS',
  'CONTRADICTS',
  'LIMITATION',
  'INSUFFICIENT',
  'AMBIGUOUS'
]);

const VALID_VERIFICATION_OUTCOMES: ReadonlySet<ClaimVerificationCandidateOutcome> = new Set([
  'PROPOSED',
  'INSUFFICIENT',
  'AMBIGUOUS'
]);

const VALID_CLAIM_CONFLICT_TYPES: ReadonlySet<ClaimConflictType> = new Set([
  'EXPLICIT_CONTRADICTION',
  'VERIFIED_CONTRADICTION',
  'OPPOSING_VERIFICATIONS',
  'VERIFIER_DISAGREEMENT',
  'INCOMPARABLE_CONDITIONS'
]);

function isUniqueViolation(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /duplicate key|unique constraint|23505/i.test(msg);
}

export class PostgresMemoryStore {
  private readonly pg: PostgresDatabaseManager;

  constructor(pg: PostgresDatabaseManager) {
    this.pg = pg;
  }

  public async transaction<T>(callback: () => Promise<T>): Promise<T> {
    return this.pg.withTransaction(async () => callback());
  }

  // --- Memories CRUD & Lifecycle ---

  public async createMemory(input: CreateMemoryInput): Promise<Memory> {
    this.validateCategory(input.category);
    this.validateScope(input.scopeType, input.scopeId);
    this.validateKey(input.key);
    this.validateContent(input.content);

    const status = input.status ?? 'ACTIVE';
    this.validateStatus(status);
    if ((status as string) === 'SUPERSEDED') {
      throw new ValidationError(
        "Direct creation of memories with status 'SUPERSEDED' is not permitted. Use supersedeMemory instead."
      );
    }
    const priority = input.priority ?? 50;
    this.validatePriority(priority);

    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const trimmedKey = input.key.trim();
    const trimmedContent = input.content.trim();
    const tagsJson = JSON.stringify(input.tags ?? []);
    const metadataJson = JSON.stringify(input.metadata ?? {});

    return this.pg.withTransaction(async () => {
      if (status === 'ACTIVE') {
        const existing = await this.getActiveByKey(trimmedKey, input.scopeType, input.scopeId);
        if (existing) {
          throw new MemoryConflictError(input.key, input.scopeType, input.scopeId);
        }
      }

      try {
        const res = await this.pg.query<PgMemoryRow>(
          `INSERT INTO memories (
            id, category, scope_type, scope_id, key, content, status,
            priority, tags_json, metadata_json, version, supersedes_id, superseded_by,
            created_at, updated_at, last_accessed_at, access_count
          ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, 1, NULL, NULL,
            $11::timestamptz, $12::timestamptz, NULL, 0
          )
          RETURNING *`,
          [
            id,
            input.category,
            input.scopeType,
            input.scopeId,
            trimmedKey,
            trimmedContent,
            status,
            priority,
            tagsJson,
            metadataJson,
            now,
            now
          ]
        );
        const created = res.rows[0];
        if (!created) {
          throw new ValidationError(`Failed to retrieve newly created memory '${id}'.`);
        }
        return this.mapMemoryRow(created);
      } catch (err) {
        if (isUniqueViolation(err)) {
          throw new MemoryConflictError(input.key, input.scopeType, input.scopeId);
        }
        throw err;
      }
    });
  }

  public async getMemoryById(id: string, scope: ScopeIdentifier): Promise<Memory | null> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    if (!scope || typeof scope !== 'object') {
      throw new ValidationError('Scope must be provided to getMemoryById.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);

    const res = await this.pg.query<PgMemoryRow>(
      `SELECT * FROM memories WHERE id = $1`,
      [id]
    );
    const row = res.rows[0];
    if (!row) {
      return null;
    }

    this.assertScopeMatch(row.scope_type as MemoryScopeType, row.scope_id, scope, id);
    return this.mapMemoryRow(row);
  }

  public async getMemoryByKey(
    key: string,
    scope: ScopeIdentifier,
    status: MemoryStatus = 'ACTIVE'
  ): Promise<Memory | null> {
    this.validateKey(key);
    if (!scope || typeof scope !== 'object') {
      throw new ValidationError('Scope must be provided to getMemoryByKey.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);
    this.validateStatus(status);

    const res = await this.pg.query<PgMemoryRow>(
      `SELECT * FROM memories
       WHERE scope_type = $1 AND scope_id = $2 AND key = $3 AND status = $4`,
      [scope.scopeType, scope.scopeId, key.trim(), status]
    );
    return res.rows[0] ? this.mapMemoryRow(res.rows[0]) : null;
  }

  public async getPendingProposalsByKey(key: string, scope: ScopeIdentifier): Promise<Memory[]> {
    this.validateKey(key);
    if (!scope || typeof scope !== 'object') {
      throw new ValidationError('Scope must be provided to getPendingProposalsByKey.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);

    const res = await this.pg.query<PgMemoryRow>(
      `SELECT * FROM memories
       WHERE scope_type = $1 AND scope_id = $2 AND key = $3 AND status = 'PENDING_APPROVAL'
       ORDER BY created_at ASC, id ASC`,
      [scope.scopeType, scope.scopeId, key.trim()]
    );
    return res.rows.map((r) => this.mapMemoryRow(r));
  }

  public async listMemories(filter: ListMemoriesFilter): Promise<Memory[]> {
    if (!filter || typeof filter !== 'object') {
      throw new ValidationError('Filter must be provided to listMemories.');
    }
    this.validateScope(filter.scopeType, filter.scopeId);

    const params: unknown[] = [filter.scopeType, filter.scopeId];
    const conditions: string[] = ['scope_type = $1', 'scope_id = $2'];

    if (filter.status) {
      this.validateStatus(filter.status);
      params.push(filter.status);
      conditions.push(`status = $${params.length}`);
    }
    if (filter.category) {
      this.validateCategory(filter.category);
      params.push(filter.category);
      conditions.push(`category = $${params.length}`);
    }

    let sql = `SELECT * FROM memories WHERE ${conditions.join(' AND ')} ORDER BY priority DESC, created_at DESC, key ASC`;

    if (filter.limit !== undefined) {
      if (typeof filter.limit !== 'number' || !Number.isInteger(filter.limit) || filter.limit < 1) {
        throw new ValidationError('Limit must be a positive integer.');
      }
      params.push(validateQueryLimit(filter.limit, 50, 10000));
      sql += ` LIMIT $${params.length}`;
    }

    if (filter.offset !== undefined) {
      if (typeof filter.offset !== 'number' || !Number.isInteger(filter.offset) || filter.offset < 0) {
        throw new ValidationError('Offset must be a non-negative integer.');
      }
      params.push(validateQueryOffset(filter.offset));
      sql += ` OFFSET $${params.length}`;
    }

    const res = await this.pg.query<PgMemoryRow>(sql, params);
    return res.rows.map((r) => this.mapMemoryRow(r));
  }

  public async getArchivedMemoriesOlderThan(
    scope: ScopeIdentifier,
    cutoffTimestamp: string,
    limit?: number
  ): Promise<Memory[]> {
    if (!scope || typeof scope !== 'object') {
      throw new ValidationError('Scope must be provided to getArchivedMemoriesOlderThan.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);
    if (typeof cutoffTimestamp !== 'string' || cutoffTimestamp.trim() === '') {
      throw new ValidationError('Cutoff timestamp must be a non-empty string.');
    }

    const params: unknown[] = [scope.scopeType, scope.scopeId, toUtcIso(cutoffTimestamp)];
    let sql = `
      SELECT * FROM memories
      WHERE scope_type = $1 AND scope_id = $2 AND status = 'ARCHIVED' AND updated_at <= $3::timestamptz
        AND supersedes_id IS NULL AND superseded_by IS NULL
      ORDER BY updated_at ASC, id ASC
    `;

    if (limit !== undefined) {
      if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1) {
        throw new ValidationError('Limit must be a positive integer.');
      }
      params.push(validateQueryLimit(limit, 100, 10000));
      sql += ` LIMIT $${params.length}`;
    }

    const res = await this.pg.query<PgMemoryRow>(sql, params);
    return res.rows.map((r) => this.mapMemoryRow(r));
  }

  public async countArchivedMemoriesOlderThan(
    scope: ScopeIdentifier,
    cutoffTimestamp: string
  ): Promise<number> {
    if (!scope || typeof scope !== 'object') {
      throw new ValidationError('Scope must be provided to countArchivedMemoriesOlderThan.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);
    if (typeof cutoffTimestamp !== 'string' || cutoffTimestamp.trim() === '') {
      throw new ValidationError('Cutoff timestamp must be a non-empty string.');
    }

    const res = await this.pg.query<{ count: string | number }>(
      `SELECT COUNT(*)::bigint AS count
       FROM memories
       WHERE scope_type = $1 AND scope_id = $2 AND status = 'ARCHIVED' AND updated_at <= $3::timestamptz
         AND supersedes_id IS NULL AND superseded_by IS NULL`,
      [scope.scopeType, scope.scopeId, toUtcIso(cutoffTimestamp)]
    );
    return Number(res.rows[0]?.count ?? 0);
  }

  public async getMemoriesMissingEmbeddings(
    filter: ListMissingEmbeddingsFilter
  ): Promise<MissingEmbeddingMemoryRecord[]> {
    if (!filter || typeof filter !== 'object') {
      throw new ValidationError('ListMissingEmbeddingsFilter must be provided.');
    }
    this.validateScope(filter.scopeType, filter.scopeId);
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
    this.validateScope(scopeType, scopeId);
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

  public async updateMemory(id: string, scope: ScopeIdentifier, input: UpdateMemoryInput): Promise<Memory> {
    return this.pg.withTransaction(async () => {
      const existing = await this.getMemoryById(id, scope);
      if (!existing) {
        throw new MemoryNotFoundError(id);
      }
      if (existing.status === 'SUPERSEDED') {
        throw new ValidationError(
          `Cannot modify memory '${id}': record is superseded. Create a new revision or retrieve history via supersedeMemory / getMemoryHistory.`
        );
      }

      // Row-level lock inside transaction for atomic active-key / status transitions
      await this.pg.query(
        `SELECT id FROM memories WHERE id = $1 AND scope_type = $2 AND scope_id = $3 FOR UPDATE`,
        [id, scope.scopeType, scope.scopeId]
      );

      const updates: string[] = [];
      const params: unknown[] = [];
      const addUpdate = (column: string, val: unknown, cast = ''): void => {
        params.push(val);
        updates.push(`${column} = $${params.length}${cast}`);
      };

      if (input.content !== undefined) {
        this.validateContent(input.content);
        addUpdate('content', input.content.trim());
      }
      if (input.category !== undefined) {
        this.validateCategory(input.category);
        addUpdate('category', input.category);
      }
      if (input.priority !== undefined) {
        this.validatePriority(input.priority);
        addUpdate('priority', input.priority);
      }
      if (input.tags !== undefined) {
        addUpdate('tags_json', JSON.stringify(input.tags));
      }
      if (input.metadata !== undefined) {
        addUpdate('metadata_json', JSON.stringify(input.metadata));
      }
      if (input.status !== undefined) {
        if ((input.status as string) === 'SUPERSEDED') {
          throw new ValidationError(
            "Cannot directly transition a memory to status 'SUPERSEDED'. Use supersedeMemory instead."
          );
        }
        this.validateStatus(input.status);
        if (input.status === 'ACTIVE' && existing.status !== 'ACTIVE') {
          const conflicting = await this.getActiveByKey(existing.key, existing.scopeType, existing.scopeId);
          if (conflicting && conflicting.id !== id) {
            throw new MemoryConflictError(existing.key, existing.scopeType, existing.scopeId);
          }
        }
        addUpdate('status', input.status);
      }

      const now = new Date().toISOString();
      addUpdate('updated_at', now, '::timestamptz');

      params.push(id, scope.scopeType, scope.scopeId);
      const idIdx = params.length - 2;
      const stIdx = params.length - 1;
      const siIdx = params.length;

      try {
        const res = await this.pg.query<PgMemoryRow>(
          `UPDATE memories
           SET ${updates.join(', ')}
           WHERE id = $${idIdx} AND scope_type = $${stIdx} AND scope_id = $${siIdx}
           RETURNING *`,
          params
        );
        const updatedRow = res.rows[0];
        if (!updatedRow) {
          throw new MemoryNotFoundError(id);
        }
        return this.mapMemoryRow(updatedRow);
      } catch (err) {
        if (isUniqueViolation(err)) {
          throw new MemoryConflictError(existing.key, existing.scopeType, existing.scopeId);
        }
        throw err;
      }
    });
  }

  public async archiveMemory(id: string, scope: ScopeIdentifier): Promise<Memory> {
    const existing = await this.getMemoryById(id, scope);
    if (!existing) {
      throw new MemoryNotFoundError(id);
    }
    if (existing.status === 'SUPERSEDED') {
      throw new ValidationError(
        `Cannot archive memory '${id}': record is superseded. Superseded memories are immutable historical records.`
      );
    }
    return this.pg.withTransaction(async () => {
      const archived = await this.updateMemory(id, scope, { status: 'ARCHIVED' });
      await this.invalidateMemoryVerificationLifecycle(id, scope, 'MEMORY_ARCHIVED', archived.updatedAt);
      return archived;
    });
  }

  public async invalidateMemoryVerificationLifecycle(
    memoryId: string,
    scope: ScopeIdentifier,
    reason: string = 'MEMORY_CONTENT_UPDATED',
    now: string = new Date().toISOString()
  ): Promise<{
    readonly invalidatedClaimLinks: number;
    readonly invalidatedAssociations: number;
    readonly staledVerifications: number;
  }> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    if (!scope || typeof scope !== 'object') {
      throw new ValidationError('Scope must be provided to invalidateMemoryVerificationLifecycle.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);
    const trimmedMemoryId = memoryId.trim();
    const nowIso = toUtcIso(now);

    return this.pg.withTransaction(async () => {
      const linkRes = await this.pg.query<{ claim_id: string }>(
        `UPDATE memory_claim_links
         SET status = 'INVALIDATED',
             invalidated_at = $1::timestamptz,
             invalidation_reason = $2
         WHERE memory_id = $3
           AND scope_type = $4
           AND scope_id = $5
           AND status = 'ACTIVE'
         RETURNING claim_id`,
        [nowIso, reason, trimmedMemoryId, scope.scopeType, scope.scopeId]
      );

      const assocRes = await this.pg.query<{ id: string }>(
        `UPDATE claim_evidence_associations
         SET status = 'INVALIDATED',
             invalidated_at = $1::timestamptz,
             invalidation_reason = $2
         WHERE memory_id = $3
           AND scope_type = $4
           AND scope_id = $5
           AND status = 'ACTIVE'
         RETURNING id`,
        [nowIso, reason, trimmedMemoryId, scope.scopeType, scope.scopeId]
      );

      const staledVerifications = await this.markMemoryVerificationsStale(
        trimmedMemoryId,
        scope,
        reason,
        nowIso
      );

      return {
        invalidatedClaimLinks: linkRes.rows.length,
        invalidatedAssociations: assocRes.rows.length,
        staledVerifications
      };
    });
  }

  public async markMemoryVerificationsStale(
    memoryId: string,
    scope: ScopeIdentifier,
    reason: string = 'MEMORY_CONTENT_UPDATED',
    now: string = new Date().toISOString()
  ): Promise<number> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);
    const trimmedMemoryId = memoryId.trim();
    const nowIso = toUtcIso(now);

    const res = await this.pg.query<{ id: string }>(
      `UPDATE claim_evidence_verifications
       SET status = 'STALE',
           stale_at = $1::timestamptz,
           stale_reason = $2
       WHERE scope_type = $3
         AND scope_id = $4
         AND status = 'CURRENT'
         AND evidence_id IN (
           SELECT id FROM memory_evidence WHERE memory_id = $5
         )
       RETURNING id`,
      [nowIso, reason, scope.scopeType, scope.scopeId, trimmedMemoryId]
    );
    return res.rows.length;
  }

  public async deleteMemory(id: string, scope: ScopeIdentifier): Promise<boolean> {
    const existing = await this.getMemoryById(id, scope);
    if (!existing) {
      throw new MemoryNotFoundError(id);
    }
    if (existing.status === 'SUPERSEDED' || existing.supersedesId !== null || existing.supersededBy !== null) {
      throw new ValidationError(
        `Cannot delete memory '${id}': record is part of a supersession history chain. Archival should be used instead of hard deletion.`
      );
    }

    const res = await this.pg.query<{ id: string }>(
      `DELETE FROM memories WHERE id = $1 AND scope_type = $2 AND scope_id = $3 RETURNING id`,
      [id, scope.scopeType, scope.scopeId]
    );
    return res.rows.length > 0;
  }

  public async deleteArchivedMemory(id: string, scope: ScopeIdentifier): Promise<boolean> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    if (!scope || typeof scope !== 'object') {
      throw new ValidationError('Scope must be provided to deleteArchivedMemory.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);

    const res = await this.pg.query<{ id: string }>(
      `DELETE FROM memories
       WHERE id = $1 AND scope_type = $2 AND scope_id = $3 AND status = 'ARCHIVED'
         AND supersedes_id IS NULL AND superseded_by IS NULL
       RETURNING id`,
      [id, scope.scopeType, scope.scopeId]
    );
    return res.rows.length === 1;
  }

  public async recordAccess(id: string, scope: ScopeIdentifier): Promise<Memory> {
    const existing = await this.getMemoryById(id, scope);
    if (!existing) {
      throw new MemoryNotFoundError(id);
    }

    const now = new Date().toISOString();
    const res = await this.pg.query<PgMemoryRow>(
      `UPDATE memories
       SET last_accessed_at = $1::timestamptz, access_count = access_count + 1
       WHERE id = $2 AND scope_type = $3 AND scope_id = $4
       RETURNING *`,
      [now, id, scope.scopeType, scope.scopeId]
    );
    const updated = res.rows[0];
    if (!updated) {
      throw new MemoryNotFoundError(id);
    }
    return this.mapMemoryRow(updated);
  }

  public async recordInjection(input: RecordMemoryInjectionInput): Promise<MemoryTaskInjection> {
    if (!input.taskId || typeof input.taskId !== 'string' || input.taskId.trim() === '') {
      throw new ValidationError('Task ID must be a non-empty string.');
    }
    if (typeof input.charCount !== 'number' || input.charCount < 0) {
      throw new ValidationError('Char count must be a non-negative integer.');
    }
    if (typeof input.estimatedTokens !== 'number' || input.estimatedTokens < 0) {
      throw new ValidationError('Estimated tokens must be a non-negative integer.');
    }

    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();

    await this.pg.query(
      `INSERT INTO memory_task_injections (
        id, task_id, memory_id, char_count, estimated_tokens, injected_at
      ) VALUES ($1, $2, $3, $4, $5, $6::timestamptz)`,
      [id, input.taskId, input.memoryId ?? null, input.charCount, input.estimatedTokens, now]
    );

    return {
      id,
      taskId: input.taskId,
      memoryId: input.memoryId ?? null,
      charCount: input.charCount,
      estimatedTokens: input.estimatedTokens,
      injectedAt: now
    };
  }

  public async getInjectionsByTaskId(taskId: string): Promise<MemoryTaskInjection[]> {
    const res = await this.pg.query<PgInjectionRow>(
      `SELECT * FROM memory_task_injections WHERE task_id = $1 ORDER BY injected_at ASC`,
      [taskId]
    );
    return res.rows.map((r) => this.mapInjectionRow(r));
  }

  public async getInjectionsByMemoryId(memoryId: string): Promise<MemoryTaskInjection[]> {
    const res = await this.pg.query<PgInjectionRow>(
      `SELECT * FROM memory_task_injections WHERE memory_id = $1 ORDER BY injected_at ASC`,
      [memoryId]
    );
    return res.rows.map((r) => this.mapInjectionRow(r));
  }

  // --- Evidence ---

  public async addEvidence(input: CreateEvidenceInput): Promise<MemoryEvidence> {
    this.validateEvidenceInput(input);

    const snippetHash = input.snippetHash && input.snippetHash.trim().length > 0
      ? input.snippetHash.trim()
      : computeSnippetHash(input.snippet, input.sourceUrl ?? input.sourceTitle ?? '');

    const id = input.id && input.id.trim().length > 0
      ? input.id.trim()
      : computeEvidenceId(input.memoryId, snippetHash, input.relationship);

    const existingById = await this.getEvidenceById(id);
    if (existingById) {
      return existingById;
    }

    const existingDup = await this.pg.query<PgEvidenceRow>(
      `SELECT * FROM memory_evidence
       WHERE memory_id = $1 AND snippet_hash = $2 AND relationship = $3
       LIMIT 1`,
      [input.memoryId, snippetHash, input.relationship]
    );
    if (existingDup.rows[0]) {
      return this.mapEvidenceRow(existingDup.rows[0]);
    }

    const now = toUtcIso(input.createdAt ?? new Date().toISOString());

    const inserted = await this.pg.query<PgEvidenceRow>(
      `INSERT INTO memory_evidence (
        id, memory_id, source_type, source_url, source_domain, source_title,
        snippet, snippet_hash, relationship, task_id, agent_id, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::timestamptz)
      ON CONFLICT DO NOTHING
      RETURNING *`,
      [
        id,
        input.memoryId,
        input.sourceType,
        input.sourceUrl ?? null,
        input.sourceDomain ?? null,
        input.sourceTitle ?? null,
        input.snippet ?? null,
        snippetHash,
        input.relationship,
        input.taskId,
        input.agentId,
        now
      ]
    );
    if (inserted.rows[0]) {
      return this.mapEvidenceRow(inserted.rows[0]);
    }

    const raceById = await this.getEvidenceById(id);
    if (raceById) {
      return raceById;
    }
    const raceDup = await this.pg.query<PgEvidenceRow>(
      `SELECT * FROM memory_evidence
       WHERE memory_id = $1 AND snippet_hash = $2 AND relationship = $3
       LIMIT 1`,
      [input.memoryId, snippetHash, input.relationship]
    );
    if (raceDup.rows[0]) {
      return this.mapEvidenceRow(raceDup.rows[0]);
    }

    throw new ValidationError(`Failed to insert or retrieve memory evidence '${id}'.`);
  }

  public async getEvidenceById(id: string, scope?: ScopeIdentifier): Promise<MemoryEvidence | null> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Evidence ID must be a non-empty string.');
    }
    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      const res = await this.pg.query<PgEvidenceRow & { memory_scope_type: string; memory_scope_id: string }>(
        `SELECT e.*, m.scope_type AS memory_scope_type, m.scope_id AS memory_scope_id
         FROM memory_evidence e
         INNER JOIN memories m ON e.memory_id = m.id
         WHERE e.id = $1`,
        [id.trim()]
      );
      const row = res.rows[0];
      if (!row) {
        return null;
      }
      this.assertScopeMatch(
        row.memory_scope_type as MemoryScopeType,
        row.memory_scope_id,
        scope,
        row.memory_id
      );
      return this.mapEvidenceRow(row);
    }

    const res = await this.pg.query<PgEvidenceRow>(
      `SELECT * FROM memory_evidence WHERE id = $1`,
      [id.trim()]
    );
    return res.rows[0] ? this.mapEvidenceRow(res.rows[0]) : null;
  }

  public async getEvidenceByMemoryId(memoryId: string, scope?: ScopeIdentifier): Promise<MemoryEvidence[]> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }

    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      const res = await this.pg.query<PgEvidenceRow>(
        `SELECT e.*
         FROM memory_evidence e
         INNER JOIN memories m ON e.memory_id = m.id
         WHERE e.memory_id = $1
           AND m.scope_type = $2
           AND m.scope_id = $3
         ORDER BY e.created_at ASC, e.seq ASC, e.id ASC`,
        [memoryId.trim(), scope.scopeType, scope.scopeId]
      );
      return res.rows.map((r) => this.mapEvidenceRow(r));
    }

    const res = await this.pg.query<PgEvidenceRow>(
      `SELECT *
       FROM memory_evidence
       WHERE memory_id = $1
       ORDER BY created_at ASC, seq ASC, id ASC`,
      [memoryId.trim()]
    );
    return res.rows.map((r) => this.mapEvidenceRow(r));
  }

  // --- Claims & Links ---

  public async addClaim(input: CreateClaimInput): Promise<MemoryClaim> {
    if (!input || typeof input !== 'object') {
      throw new ValidationError('CreateClaimInput must be provided.');
    }
    const originalText = typeof input.originalText === 'string' ? input.originalText.trim() : '';
    if (originalText === '') {
      throw new ValidationError('Original claim text must be a non-empty string.');
    }
    this.validateScope(input.scopeType, input.scopeId);

    const taskId = typeof input.taskId === 'string' ? input.taskId.trim() : '';
    if (taskId === '') {
      throw new ValidationError('Claim taskId must be a non-empty string.');
    }

    const canonicalText = input.canonicalText && input.canonicalText.trim() !== ''
      ? input.canonicalText.trim()
      : canonicalizeClaimText(originalText);
    if (canonicalText === '') {
      throw new ValidationError('Claim text cannot be empty or consist solely of citation markers.');
    }

    const subject = typeof input.subject === 'string' && input.subject.trim() !== '' ? input.subject.trim() : null;
    const predicate = typeof input.predicate === 'string' && input.predicate.trim() !== '' ? input.predicate.trim() : null;
    const qualifier = typeof input.qualifier === 'string' && input.qualifier.trim() !== '' ? input.qualifier.trim() : null;

    const claimHash = input.claimHash && input.claimHash.trim() !== ''
      ? input.claimHash.trim()
      : computeClaimHash(canonicalText, { subject, predicate, qualifier });

    const id = input.id && input.id.trim() !== ''
      ? input.id.trim()
      : computeClaimId(input.scopeType, input.scopeId, claimHash);

    const now = toUtcIso(input.createdAt ?? new Date().toISOString());
    let memoryId: string | null = null;
    if (input.memoryId !== undefined && input.memoryId !== null) {
      const trimmedMemoryId = typeof input.memoryId === 'string' ? input.memoryId.trim() : '';
      if (trimmedMemoryId === '') {
        throw new ValidationError('Claim memoryId cannot be an empty string when provided.');
      }
      const targetMemory = await this.getMemoryById(trimmedMemoryId, {
        scopeType: input.scopeType,
        scopeId: input.scopeId
      });
      if (!targetMemory) {
        throw new MemoryNotFoundError(trimmedMemoryId);
      }
      memoryId = trimmedMemoryId;
    }

    return this.pg.withTransaction(async () => {
      const existingById = await this.getClaimById(id);
      if (existingById) {
        this.assertScopeMatch(existingById.scopeType, existingById.scopeId, {
          scopeType: input.scopeType,
          scopeId: input.scopeId
        }, id);
        if (memoryId) {
          await this.linkMemoryToClaim(memoryId, existingById.id, input.scopeType, input.scopeId, now);
          if (!existingById.memoryId) {
            await this.pg.query(`UPDATE memory_claims SET memory_id = $1 WHERE id = $2`, [memoryId, id]);
            return { ...existingById, memoryId };
          }
        }
        return existingById;
      }

      const existingByHash = await this.getClaimByHash(claimHash, {
        scopeType: input.scopeType,
        scopeId: input.scopeId
      });
      if (existingByHash) {
        if (memoryId) {
          await this.linkMemoryToClaim(memoryId, existingByHash.id, input.scopeType, input.scopeId, now);
          if (!existingByHash.memoryId) {
            await this.pg.query(
              `UPDATE memory_claims SET memory_id = $1 WHERE id = $2`,
              [memoryId, existingByHash.id]
            );
            return { ...existingByHash, memoryId };
          }
        }
        return existingByHash;
      }

      const inserted = await this.pg.query<PgClaimRow>(
        `INSERT INTO memory_claims (
          id, memory_id, scope_type, scope_id, original_text, canonical_text,
          claim_hash, subject, predicate, qualifier, task_id, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::timestamptz)
        ON CONFLICT DO NOTHING
        RETURNING *`,
        [
          id,
          memoryId,
          input.scopeType,
          input.scopeId,
          originalText,
          canonicalText,
          claimHash,
          subject,
          predicate,
          qualifier,
          taskId,
          now
        ]
      );

      if (!inserted.rows[0]) {
        const raceClaim = await this.getClaimByHash(claimHash, {
          scopeType: input.scopeType,
          scopeId: input.scopeId
        });
        if (raceClaim) {
          if (memoryId) {
            await this.linkMemoryToClaim(memoryId, raceClaim.id, input.scopeType, input.scopeId, now);
            if (!raceClaim.memoryId) {
              await this.pg.query(
                `UPDATE memory_claims SET memory_id = $1 WHERE id = $2`,
                [memoryId, raceClaim.id]
              );
              return { ...raceClaim, memoryId };
            }
          }
          return raceClaim;
        }
        throw new ValidationError(`Failed to insert or retrieve memory claim '${id}'.`);
      }

      if (memoryId) {
        await this.linkMemoryToClaim(memoryId, id, input.scopeType, input.scopeId, now);
      }
      return this.mapClaimRow(inserted.rows[0]);
    });
  }

  public async getClaimById(id: string, scope?: ScopeIdentifier): Promise<MemoryClaim | null> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Claim ID must be a non-empty string.');
    }
    const res = await this.pg.query<PgClaimRow>(
      `SELECT * FROM memory_claims WHERE id = $1`,
      [id.trim()]
    );
    const row = res.rows[0];
    if (!row) {
      return null;
    }
    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      this.assertScopeMatch(row.scope_type as MemoryScopeType, row.scope_id, scope, id);
    }
    return this.mapClaimRow(row);
  }

  public async getClaimByHash(claimHash: string, scope: ScopeIdentifier): Promise<MemoryClaim | null> {
    if (!claimHash || typeof claimHash !== 'string' || claimHash.trim() === '') {
      throw new ValidationError('Claim hash must be a non-empty string.');
    }
    if (!scope || typeof scope !== 'object') {
      throw new ValidationError('Scope must be provided to getClaimByHash.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);

    const res = await this.pg.query<PgClaimRow>(
      `SELECT * FROM memory_claims
       WHERE scope_type = $1 AND scope_id = $2 AND claim_hash = $3`,
      [scope.scopeType, scope.scopeId, claimHash.trim()]
    );
    return res.rows[0] ? this.mapClaimRow(res.rows[0]) : null;
  }

  public async getClaimsByMemoryId(
    memoryId: string,
    scope?: ScopeIdentifier,
    options?: { readonly includeInvalidated?: boolean }
  ): Promise<MemoryClaim[]> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    const trimmedMemoryId = memoryId.trim();
    const activeClause = options?.includeInvalidated ? '' : " AND mcl.status = 'ACTIVE'";

    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      const res = await this.pg.query<PgClaimRow>(
        `SELECT c.*
         FROM memory_claims c
         INNER JOIN memory_claim_links mcl ON mcl.claim_id = c.id
         INNER JOIN memories m ON mcl.memory_id = m.id
         WHERE mcl.memory_id = $1
           AND m.scope_type = $2
           AND m.scope_id = $3
           AND mcl.scope_type = $2
           AND mcl.scope_id = $3
           AND c.scope_type = $2
           AND c.scope_id = $3${activeClause}
         ORDER BY c.created_at ASC, c.id ASC`,
        [trimmedMemoryId, scope.scopeType, scope.scopeId]
      );
      return res.rows.map((r) => this.mapClaimRow(r));
    }

    const res = await this.pg.query<PgClaimRow>(
      `SELECT c.*
       FROM memory_claims c
       INNER JOIN memory_claim_links mcl ON mcl.claim_id = c.id
       WHERE mcl.memory_id = $1${activeClause}
       ORDER BY c.created_at ASC, c.id ASC`,
      [trimmedMemoryId]
    );
    return res.rows.map((r) => this.mapClaimRow(r));
  }

  public async listClaims(filter: ListClaimsFilter): Promise<MemoryClaim[]> {
    if (!filter || typeof filter !== 'object') {
      throw new ValidationError('Filter must be provided to listClaims.');
    }
    this.validateScope(filter.scopeType, filter.scopeId);

    const conditions: string[] = ['scope_type = $1', 'scope_id = $2'];
    const params: unknown[] = [filter.scopeType, filter.scopeId];

    if (filter.taskId) {
      params.push(filter.taskId.trim());
      conditions.push(`task_id = $${params.length}`);
    }
    if (filter.memoryId) {
      const linkStatusClause = filter.includeInvalidated ? '' : " AND mcl.status = 'ACTIVE'";
      params.push(filter.memoryId.trim());
      conditions.push(
        `EXISTS (SELECT 1 FROM memory_claim_links mcl WHERE mcl.claim_id = memory_claims.id AND mcl.memory_id = $${params.length} AND mcl.scope_type = memory_claims.scope_type AND mcl.scope_id = memory_claims.scope_id${linkStatusClause})`
      );
    }

    let sql = `SELECT * FROM memory_claims WHERE ${conditions.join(' AND ')} ORDER BY created_at ASC, id ASC`;

    if (filter.limit !== undefined) {
      if (typeof filter.limit !== 'number' || !Number.isInteger(filter.limit) || filter.limit < 1) {
        throw new ValidationError('Limit must be a positive integer.');
      }
      params.push(validateQueryLimit(filter.limit, 100, 10000));
      sql += ` LIMIT $${params.length}`;
    }

    if (filter.offset !== undefined) {
      if (typeof filter.offset !== 'number' || !Number.isInteger(filter.offset) || filter.offset < 0) {
        throw new ValidationError('Offset must be a non-negative integer.');
      }
      params.push(validateQueryOffset(filter.offset));
      sql += ` OFFSET $${params.length}`;
    }

    const res = await this.pg.query<PgClaimRow>(sql, params);
    return res.rows.map((r) => this.mapClaimRow(r));
  }

  // --- Verifications & Associations ---

  public async addClaimVerification(input: CreateClaimVerificationInput): Promise<ClaimEvidenceVerification> {
    this.validateClaimVerificationInput(input);

    const claimId = input.claimId.trim();
    const evidenceId = input.evidenceId.trim();
    const verifierId = input.verifierId.trim();
    const verifierVersion = input.verifierVersion.trim();
    const promptPolicyVersion = input.promptPolicyVersion.trim();
    const promptPolicyHash = input.promptPolicyHash.trim();
    const assumptions = normalizeVerificationAssumptions(input.assumptions);
    const assumptionsHash = input.assumptionsHash !== undefined
      ? input.assumptionsHash.trim()
      : computeVerificationAssumptionsHash(assumptions);
    const assumptionsJson = JSON.stringify(assumptions);
    const status: ClaimVerificationLifecycleStatus = input.status ?? 'CURRENT';
    const staleAt = status === 'STALE' ? toUtcIso(input.staleAt ?? input.createdAt ?? new Date().toISOString()) : null;
    const staleReason = status === 'STALE' ? (input.staleReason ?? 'INVALIDATED') : null;
    const scope: ScopeIdentifier = { scopeType: input.scopeType, scopeId: input.scopeId };

    const claim = await this.getClaimById(claimId, scope);
    if (!claim) {
      throw new ValidationError(`Claim '${claimId}' was not found in scope '${scope.scopeType}:${scope.scopeId}'.`);
    }
    const evidence = await this.getEvidenceById(evidenceId, scope);
    if (!evidence) {
      throw new ValidationError(`Evidence '${evidenceId}' was not found in scope '${scope.scopeType}:${scope.scopeId}'.`);
    }

    if (status === 'CURRENT') {
      const existingByKey = await this.findClaimVerification({
        claimId,
        evidenceId,
        verifierId,
        verifierVersion,
        promptPolicyHash,
        assumptionsHash,
        scope
      });
      if (existingByKey) {
        return existingByKey;
      }
    }

    const baseId = input.id && input.id.trim() !== ''
      ? input.id.trim()
      : computeClaimVerificationId(claimId, evidenceId, verifierId, verifierVersion, promptPolicyHash, assumptionsHash);
    const existingById = await this.getClaimVerificationById(baseId, scope);
    if (existingById && existingById.status === 'CURRENT' && status === 'CURRENT') {
      return existingById;
    }
    const id = existingById ? randomUUID() : baseId;

    const confidence = input.confidence === undefined || input.confidence === null ? null : input.confidence;
    const explanation = input.explanation.trim();
    const reviewRecommended = Boolean(input.reviewRecommended);
    const taskId = typeof input.taskId === 'string' && input.taskId.trim() !== '' ? input.taskId.trim() : null;
    const now = toUtcIso(input.createdAt && input.createdAt.trim() !== '' ? input.createdAt.trim() : new Date().toISOString());

    const inserted = await this.pg.query<PgClaimVerificationRow>(
      `INSERT INTO claim_evidence_verifications (
        id, claim_id, evidence_id, scope_type, scope_id,
        proposed_relationship, verification_outcome,
        verifier_id, verifier_version, prompt_policy_version, prompt_policy_hash,
        assumptions_hash, assumptions_json,
        confidence, explanation, review_recommended,
        status, stale_at, stale_reason,
        task_id, created_at
      ) VALUES (
        $1, $2, $3, $4, $5,
        $6, $7,
        $8, $9, $10, $11,
        $12, $13,
        $14, $15, $16,
        $17, $18::timestamptz, $19,
        $20, $21::timestamptz
      )
      ON CONFLICT DO NOTHING
      RETURNING *`,
      [
        id,
        claimId,
        evidenceId,
        input.scopeType,
        input.scopeId,
        input.proposedRelationship,
        input.verificationOutcome,
        verifierId,
        verifierVersion,
        promptPolicyVersion,
        promptPolicyHash,
        assumptionsHash,
        assumptionsJson,
        confidence,
        explanation,
        reviewRecommended,
        status,
        staleAt,
        staleReason,
        taskId,
        now
      ]
    );
    if (inserted.rows[0]) {
      return this.mapClaimVerificationRow(inserted.rows[0]);
    }

    const raceRow = await this.findClaimVerification({
      claimId,
      evidenceId,
      verifierId,
      verifierVersion,
      promptPolicyHash,
      assumptionsHash,
      scope
    });
    if (raceRow) {
      return raceRow;
    }
    throw new ValidationError(`Failed to insert or retrieve claim verification '${id}'.`);
  }

  public async getClaimVerificationById(
    id: string,
    scope?: ScopeIdentifier
  ): Promise<ClaimEvidenceVerification | null> {
    if (!id || typeof id !== 'string' || id.trim() === '') {
      throw new ValidationError('Verification ID must be a non-empty string.');
    }
    const res = await this.pg.query<PgClaimVerificationRow>(
      `SELECT * FROM claim_evidence_verifications WHERE id = $1`,
      [id.trim()]
    );
    const row = res.rows[0];
    if (!row) {
      return null;
    }
    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      this.assertScopeMatch(row.scope_type as MemoryScopeType, row.scope_id, scope, id);
    }
    return this.mapClaimVerificationRow(row);
  }

  public async findClaimVerification(params: {
    readonly claimId: string;
    readonly evidenceId: string;
    readonly verifierId: string;
    readonly verifierVersion: string;
    readonly promptPolicyHash: string;
    readonly assumptionsHash?: string;
    readonly scope: ScopeIdentifier;
  }): Promise<ClaimEvidenceVerification | null> {
    this.validateScope(params.scope.scopeType, params.scope.scopeId);
    const assumptionsHash = params.assumptionsHash !== undefined ? params.assumptionsHash.trim() : '';
    const res = await this.pg.query<PgClaimVerificationRow>(
      `SELECT * FROM claim_evidence_verifications
       WHERE claim_id = $1
         AND evidence_id = $2
         AND verifier_id = $3
         AND verifier_version = $4
         AND prompt_policy_hash = $5
         AND assumptions_hash = $6
         AND status = 'CURRENT'
         AND scope_type = $7
         AND scope_id = $8`,
      [
        params.claimId.trim(),
        params.evidenceId.trim(),
        params.verifierId.trim(),
        params.verifierVersion.trim(),
        params.promptPolicyHash.trim(),
        assumptionsHash,
        params.scope.scopeType,
        params.scope.scopeId
      ]
    );
    return res.rows[0] ? this.mapClaimVerificationRow(res.rows[0]) : null;
  }

  public async checkVerificationTargetState(
    claimId: string,
    evidenceId: string,
    scope: ScopeIdentifier
  ): Promise<{ readonly eligible: boolean; readonly reason?: string }> {
    this.validateScope(scope.scopeType, scope.scopeId);
    const ev = await this.getEvidenceById(evidenceId.trim(), scope);
    if (!ev) {
      return {
        eligible: false,
        reason: `Evidence '${evidenceId}' was not found in scope '${scope.scopeType}:${scope.scopeId}'.`
      };
    }

    const mem = await this.getMemoryById(ev.memoryId, scope);
    if (!mem) {
      return {
        eligible: false,
        reason: `Backing memory '${ev.memoryId}' was not found in scope '${scope.scopeType}:${scope.scopeId}'.`
      };
    }

    if (mem.status === 'ARCHIVED' || mem.status === 'SUPERSEDED') {
      return {
        eligible: false,
        reason: `Backing memory '${mem.id}' is '${mem.status}' and cannot receive new CURRENT verifications.`
      };
    }

    const assocRes = await this.pg.query<{ status: string }>(
      `SELECT status
       FROM claim_evidence_associations
       WHERE claim_id = $1 AND evidence_id = $2 AND scope_type = $3 AND scope_id = $4`,
      [claimId.trim(), evidenceId.trim(), scope.scopeType, scope.scopeId]
    );

    if (assocRes.rows.length > 0 && !assocRes.rows.some((r) => r.status === 'ACTIVE')) {
      return {
        eligible: false,
        reason: `Association between claim '${claimId}' and evidence '${evidenceId}' has been invalidated.`
      };
    }

    return { eligible: true };
  }

  public async addClaimEvidenceAssociation(
    input: CreateClaimEvidenceAssociationInput
  ): Promise<ClaimEvidenceAssociation> {
    if (!input || typeof input !== 'object') {
      throw new ValidationError('CreateClaimEvidenceAssociationInput must be provided.');
    }
    this.validateScope(input.scopeType, input.scopeId);

    const claimId = typeof input.claimId === 'string' ? input.claimId.trim() : '';
    const evidenceId = typeof input.evidenceId === 'string' ? input.evidenceId.trim() : '';
    const memoryId = typeof input.memoryId === 'string' ? input.memoryId.trim() : '';
    if (!claimId) throw new ValidationError('Association claimId must be a non-empty string.');
    if (!evidenceId) throw new ValidationError('Association evidenceId must be a non-empty string.');
    if (!memoryId) throw new ValidationError('Association memoryId must be a non-empty string.');

    const scope: ScopeIdentifier = { scopeType: input.scopeType, scopeId: input.scopeId };
    const memory = await this.getMemoryById(memoryId, scope);
    if (!memory) {
      throw new MemoryNotFoundError(memoryId);
    }

    const claim = await this.getClaimById(claimId, scope);
    if (!claim) {
      throw new ValidationError(`Claim '${claimId}' does not exist in scope ${scope.scopeType}:${scope.scopeId}.`);
    }

    const evidence = await this.getEvidenceById(evidenceId, scope);
    if (!evidence) {
      throw new ValidationError(`Evidence '${evidenceId}' does not exist in scope ${scope.scopeType}:${scope.scopeId}.`);
    }

    if (evidence.memoryId !== memory.id) {
      throw new ValidationError(
        `Evidence '${evidence.id}' belongs to memory '${evidence.memoryId}', not '${memory.id}'.`
      );
    }

    const linkedRes = await this.pg.query<{ present: number }>(
      `SELECT 1 AS present
       FROM memory_claim_links
       WHERE memory_id = $1 AND claim_id = $2 AND scope_type = $3 AND scope_id = $4 AND status = 'ACTIVE'`,
      [memory.id, claim.id, scope.scopeType, scope.scopeId]
    );
    if (linkedRes.rows.length === 0) {
      throw new ValidationError(
        `Claim '${claim.id}' does not have an active link to memory '${memory.id}' in scope ${scope.scopeType}:${scope.scopeId}.`
      );
    }

    if (input.relationship !== undefined) {
      if (!VALID_EVIDENCE_RELATIONSHIPS.has(input.relationship)) {
        throw new ValidationError(`Invalid association relationship '${String(input.relationship)}'.`);
      }
      if (input.relationship !== evidence.relationship) {
        throw new ValidationError(
          `Association relationship '${input.relationship}' conflicts with evidence relationship '${evidence.relationship}'.`
        );
      }
    }

    const relationship = evidence.relationship;
    const existingRes = await this.pg.query<PgClaimEvidenceAssociationRow>(
      `SELECT * FROM claim_evidence_associations
       WHERE claim_id = $1 AND evidence_id = $2 AND status = 'ACTIVE'`,
      [claim.id, evidence.id]
    );
    if (existingRes.rows[0]) {
      const existing = existingRes.rows[0];
      this.assertScopeMatch(existing.scope_type as MemoryScopeType, existing.scope_id, scope, existing.id);
      if (existing.memory_id !== memory.id || existing.relationship !== relationship) {
        throw new ValidationError(
          `Conflicting existing association for claim '${claim.id}' and evidence '${evidence.id}'.`
        );
      }
      return this.mapClaimEvidenceAssociationRow(existing);
    }

    const baseAssocId = input.id && input.id.trim() !== ''
      ? input.id.trim()
      : computeClaimEvidenceAssociationId(claim.id, evidence.id);
    const existingAny = await this.pg.query<{ id: string }>(
      `SELECT id FROM claim_evidence_associations WHERE id = $1`,
      [baseAssocId]
    );
    const id = input.id && input.id.trim() !== ''
      ? input.id.trim()
      : existingAny.rows.length > 0
        ? randomUUID()
        : computeClaimEvidenceAssociationId(claim.id, evidence.id);
    const now = toUtcIso(input.createdAt ?? new Date().toISOString());

    const inserted = await this.pg.query<PgClaimEvidenceAssociationRow>(
      `INSERT INTO claim_evidence_associations (
        id, claim_id, evidence_id, memory_id, scope_type, scope_id, relationship, status, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'ACTIVE', $8::timestamptz)
      ON CONFLICT DO NOTHING
      RETURNING *`,
      [id, claim.id, evidence.id, memory.id, scope.scopeType, scope.scopeId, relationship, now]
    );
    if (inserted.rows[0]) {
      return this.mapClaimEvidenceAssociationRow(inserted.rows[0]);
    }

    const raceRes = await this.pg.query<PgClaimEvidenceAssociationRow>(
      `SELECT * FROM claim_evidence_associations
       WHERE claim_id = $1 AND evidence_id = $2 AND status = 'ACTIVE'`,
      [claim.id, evidence.id]
    );
    if (raceRes.rows[0]) {
      const raceRow = raceRes.rows[0];
      this.assertScopeMatch(raceRow.scope_type as MemoryScopeType, raceRow.scope_id, scope, raceRow.id);
      return this.mapClaimEvidenceAssociationRow(raceRow);
    }
    throw new ValidationError(`Failed to insert or retrieve association '${id}'.`);
  }

  public async getClaimEvidenceAssociationsByMemoryId(
    memoryId: string,
    scope?: ScopeIdentifier,
    options?: { readonly includeInvalidated?: boolean }
  ): Promise<ClaimEvidenceAssociation[]> {
    if (!memoryId || typeof memoryId !== 'string' || memoryId.trim() === '') {
      throw new ValidationError('Memory ID must be a non-empty string.');
    }
    const trimmedMemoryId = memoryId.trim();
    const activeCea = options?.includeInvalidated ? '' : " AND cea.status = 'ACTIVE'";
    const activeMcl = options?.includeInvalidated ? '' : " AND mcl.status = 'ACTIVE'";

    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      const mem = await this.getMemoryById(trimmedMemoryId, scope);
      if (!mem) {
        return [];
      }
      const res = await this.pg.query<PgClaimEvidenceAssociationRow>(
        `SELECT cea.*
         FROM claim_evidence_associations cea
         INNER JOIN memory_claim_links mcl
           ON mcl.claim_id = cea.claim_id
           AND mcl.memory_id = cea.memory_id
           AND mcl.scope_type = cea.scope_type
           AND mcl.scope_id = cea.scope_id${activeMcl}
         INNER JOIN memory_evidence ev
           ON ev.id = cea.evidence_id
           AND ev.memory_id = cea.memory_id
         WHERE cea.memory_id = $1
           AND cea.scope_type = $2
           AND cea.scope_id = $3${activeCea}
         ORDER BY cea.created_at ASC, cea.id ASC`,
        [trimmedMemoryId, scope.scopeType, scope.scopeId]
      );
      return res.rows.map((r) => this.mapClaimEvidenceAssociationRow(r));
    }

    const res = await this.pg.query<PgClaimEvidenceAssociationRow>(
      `SELECT * FROM claim_evidence_associations cea
       WHERE cea.memory_id = $1${activeCea}
       ORDER BY cea.created_at ASC, cea.id ASC`,
      [trimmedMemoryId]
    );
    return res.rows.map((r) => this.mapClaimEvidenceAssociationRow(r));
  }

  public async getClaimEvidenceAssociationsByClaimId(
    claimId: string,
    scope?: ScopeIdentifier,
    options?: { readonly includeInvalidated?: boolean }
  ): Promise<ClaimEvidenceAssociation[]> {
    if (!claimId || typeof claimId !== 'string' || claimId.trim() === '') {
      throw new ValidationError('Claim ID must be a non-empty string.');
    }
    const trimmedClaimId = claimId.trim();
    const statusClause = options?.includeInvalidated ? '' : " AND status = 'ACTIVE'";

    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      await this.getClaimById(trimmedClaimId, scope);
      const res = await this.pg.query<PgClaimEvidenceAssociationRow>(
        `SELECT * FROM claim_evidence_associations
         WHERE claim_id = $1 AND scope_type = $2 AND scope_id = $3${statusClause}
         ORDER BY created_at ASC, id ASC`,
        [trimmedClaimId, scope.scopeType, scope.scopeId]
      );
      return res.rows.map((r) => this.mapClaimEvidenceAssociationRow(r));
    }

    const res = await this.pg.query<PgClaimEvidenceAssociationRow>(
      `SELECT * FROM claim_evidence_associations
       WHERE claim_id = $1${statusClause}
       ORDER BY created_at ASC, id ASC`,
      [trimmedClaimId]
    );
    return res.rows.map((r) => this.mapClaimEvidenceAssociationRow(r));
  }

  public async getClaimEvidenceAssociationsByEvidenceId(
    evidenceId: string,
    scope?: ScopeIdentifier,
    options?: { readonly includeInvalidated?: boolean }
  ): Promise<ClaimEvidenceAssociation[]> {
    if (!evidenceId || typeof evidenceId !== 'string' || evidenceId.trim() === '') {
      throw new ValidationError('Evidence ID must be a non-empty string.');
    }
    const trimmedEvidenceId = evidenceId.trim();
    const statusClause = options?.includeInvalidated ? '' : " AND status = 'ACTIVE'";

    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      await this.getEvidenceById(trimmedEvidenceId, scope);
      const res = await this.pg.query<PgClaimEvidenceAssociationRow>(
        `SELECT * FROM claim_evidence_associations
         WHERE evidence_id = $1 AND scope_type = $2 AND scope_id = $3${statusClause}
         ORDER BY created_at ASC, id ASC`,
        [trimmedEvidenceId, scope.scopeType, scope.scopeId]
      );
      return res.rows.map((r) => this.mapClaimEvidenceAssociationRow(r));
    }

    const res = await this.pg.query<PgClaimEvidenceAssociationRow>(
      `SELECT * FROM claim_evidence_associations
       WHERE evidence_id = $1${statusClause}
       ORDER BY created_at ASC, id ASC`,
      [trimmedEvidenceId]
    );
    return res.rows.map((r) => this.mapClaimEvidenceAssociationRow(r));
  }

  public async getVerificationsByClaimId(
    claimId: string,
    scope?: ScopeIdentifier,
    options?: { readonly includeStale?: boolean; readonly status?: ClaimVerificationLifecycleStatus }
  ): Promise<ClaimEvidenceVerification[]> {
    if (!claimId || typeof claimId !== 'string' || claimId.trim() === '') {
      throw new ValidationError('Claim ID must be a non-empty string.');
    }

    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      await this.getClaimById(claimId.trim(), scope);
      const params: unknown[] = [claimId.trim(), scope.scopeType, scope.scopeId];
      const statusClause = options?.status
        ? (params.push(options.status), ` AND status = $${params.length}`)
        : options?.includeStale
          ? ''
          : " AND status = 'CURRENT'";
      const res = await this.pg.query<PgClaimVerificationRow>(
        `SELECT * FROM claim_evidence_verifications
         WHERE claim_id = $1 AND scope_type = $2 AND scope_id = $3${statusClause}
         ORDER BY created_at ASC, seq ASC, id ASC`,
        params
      );
      return res.rows.map((r) => this.mapClaimVerificationRow(r));
    }

    const params: unknown[] = [claimId.trim()];
    const statusClause = options?.status
      ? (params.push(options.status), ` AND status = $${params.length}`)
      : options?.includeStale
        ? ''
        : " AND status = 'CURRENT'";
    const res = await this.pg.query<PgClaimVerificationRow>(
      `SELECT * FROM claim_evidence_verifications
       WHERE claim_id = $1${statusClause}
       ORDER BY created_at ASC, seq ASC, id ASC`,
      params
    );
    return res.rows.map((r) => this.mapClaimVerificationRow(r));
  }

  public async getVerificationsByEvidenceId(
    evidenceId: string,
    scope?: ScopeIdentifier,
    options?: { readonly includeStale?: boolean; readonly status?: ClaimVerificationLifecycleStatus }
  ): Promise<ClaimEvidenceVerification[]> {
    if (!evidenceId || typeof evidenceId !== 'string' || evidenceId.trim() === '') {
      throw new ValidationError('Evidence ID must be a non-empty string.');
    }

    if (scope) {
      this.validateScope(scope.scopeType, scope.scopeId);
      await this.getEvidenceById(evidenceId.trim(), scope);
      const params: unknown[] = [evidenceId.trim(), scope.scopeType, scope.scopeId];
      const statusClause = options?.status
        ? (params.push(options.status), ` AND status = $${params.length}`)
        : options?.includeStale
          ? ''
          : " AND status = 'CURRENT'";
      const res = await this.pg.query<PgClaimVerificationRow>(
        `SELECT * FROM claim_evidence_verifications
         WHERE evidence_id = $1 AND scope_type = $2 AND scope_id = $3${statusClause}
         ORDER BY created_at ASC, seq ASC, id ASC`,
        params
      );
      return res.rows.map((r) => this.mapClaimVerificationRow(r));
    }

    const params: unknown[] = [evidenceId.trim()];
    const statusClause = options?.status
      ? (params.push(options.status), ` AND status = $${params.length}`)
      : options?.includeStale
        ? ''
        : " AND status = 'CURRENT'";
    const res = await this.pg.query<PgClaimVerificationRow>(
      `SELECT * FROM claim_evidence_verifications
       WHERE evidence_id = $1${statusClause}
       ORDER BY created_at ASC, seq ASC, id ASC`,
      params
    );
    return res.rows.map((r) => this.mapClaimVerificationRow(r));
  }

  public async listClaimVerifications(filter: ListClaimVerificationsFilter): Promise<ClaimEvidenceVerification[]> {
    if (!filter || typeof filter !== 'object') {
      throw new ValidationError('Filter must be provided to listClaimVerifications.');
    }
    this.validateScope(filter.scopeType, filter.scopeId);

    const conditions: string[] = ['scope_type = $1', 'scope_id = $2'];
    const params: unknown[] = [filter.scopeType, filter.scopeId];

    if (filter.status !== undefined) {
      if (filter.status !== 'CURRENT' && filter.status !== 'STALE') {
        throw new ValidationError(`Invalid verification status '${String(filter.status)}'.`);
      }
      params.push(filter.status);
      conditions.push(`status = $${params.length}`);
    } else if (!filter.includeStale) {
      conditions.push("status = 'CURRENT'");
    }

    if (filter.claimId) {
      params.push(filter.claimId.trim());
      conditions.push(`claim_id = $${params.length}`);
    }
    if (filter.evidenceId) {
      params.push(filter.evidenceId.trim());
      conditions.push(`evidence_id = $${params.length}`);
    }
    if (filter.memoryId) {
      params.push(filter.memoryId.trim());
      conditions.push(`evidence_id IN (SELECT id FROM memory_evidence WHERE memory_id = $${params.length})`);
    }
    if (filter.proposedRelationship) {
      if (!VALID_VERIFICATION_RELATIONSHIPS.has(filter.proposedRelationship)) {
        throw new ValidationError(`Invalid proposedRelationship '${String(filter.proposedRelationship)}'.`);
      }
      params.push(filter.proposedRelationship);
      conditions.push(`proposed_relationship = $${params.length}`);
    }

    let sql = `SELECT * FROM claim_evidence_verifications WHERE ${conditions.join(' AND ')} ORDER BY created_at ASC, seq ASC, id ASC`;

    if (filter.limit !== undefined) {
      if (typeof filter.limit !== 'number' || !Number.isInteger(filter.limit) || filter.limit < 1) {
        throw new ValidationError('Limit must be a positive integer.');
      }
      params.push(validateQueryLimit(filter.limit, 100, 10000));
      sql += ` LIMIT $${params.length}`;

      if (filter.offset !== undefined) {
        if (typeof filter.offset !== 'number' || !Number.isInteger(filter.offset) || filter.offset < 0) {
          throw new ValidationError('Offset must be a non-negative integer.');
        }
        params.push(validateQueryOffset(filter.offset));
        sql += ` OFFSET $${params.length}`;
      }
    }

    const res = await this.pg.query<PgClaimVerificationRow>(sql, params);
    return res.rows.map((r) => this.mapClaimVerificationRow(r));
  }

  // --- Conflict Surfacing ---

  public async listClaimConflicts(filter: ListClaimConflictsFilter): Promise<ClaimConflictsResult> {
    if (!filter || typeof filter !== 'object') {
      throw new ValidationError('Filter must be provided to listClaimConflicts.');
    }
    this.validateScope(filter.scopeType, filter.scopeId);

    if (filter.includeHistorical !== undefined && typeof filter.includeHistorical !== 'boolean') {
      throw new ValidationError('includeHistorical must be a boolean when provided.');
    }
    const includeHistorical = filter.includeHistorical === true;

    if (filter.conflictType !== undefined && !VALID_CLAIM_CONFLICT_TYPES.has(filter.conflictType)) {
      throw new ValidationError(`Invalid conflictType '${String(filter.conflictType)}'.`);
    }

    const limit = filter.limit ?? 50;
    if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > 200) {
      throw new ValidationError('Conflict query limit must be an integer between 1 and 200.');
    }

    const offset = filter.offset ?? 0;
    if (typeof offset !== 'number' || !Number.isInteger(offset) || offset < 0) {
      throw new ValidationError('Conflict query offset must be a non-negative integer.');
    }

    const scope: ScopeIdentifier = { scopeType: filter.scopeType, scopeId: filter.scopeId };

    let targetClaimId: string | undefined;
    if (filter.claimId !== undefined) {
      if (typeof filter.claimId !== 'string' || filter.claimId.trim() === '') {
        throw new ValidationError('Filter claimId must be a non-empty string when provided.');
      }
      targetClaimId = filter.claimId.trim();
      const claimExists = await this.getClaimById(targetClaimId, scope);
      if (!claimExists) {
        return { conflicts: [], total: 0, includeHistorical };
      }
    }

    let targetMemoryId: string | undefined;
    if (filter.memoryId !== undefined) {
      if (typeof filter.memoryId !== 'string' || filter.memoryId.trim() === '') {
        throw new ValidationError('Filter memoryId must be a non-empty string when provided.');
      }
      targetMemoryId = filter.memoryId.trim();
      const memExists = await this.getMemoryById(targetMemoryId, scope);
      if (!memExists) {
        return { conflicts: [], total: 0, includeHistorical };
      }
    }

    const plan = buildConflictQueryPlan({
      dialect: 'postgres',
      scopeType: filter.scopeType,
      scopeId: filter.scopeId,
      includeHistorical,
      targetClaimId,
      targetMemoryId,
      conflictType: filter.conflictType,
      limit,
      offset
    });

    type PagedQueryRow = Partial<PgClaimRow> & {
      _total: string | number;
      detected_at?: string | Date | null;
    };

    const rawRes = await this.pg.query<PagedQueryRow>(plan.mainSql, plan.mainParams);
    const total = Number(rawRes.rows[0]?._total ?? 0);
    const pageRows = rawRes.rows.filter(
      (row): row is PgClaimRow & { _total: string | number; detected_at: string | Date } =>
        typeof row.id === 'string' && row.id.length > 0
    );

    if (total === 0 || pageRows.length === 0) {
      return { conflicts: [], total, includeHistorical };
    }

    const pageClaimIds = pageRows.map((row) => row.id);

    const linkRes = await this.pg.query<{
      claim_id: string;
      memory_id: string;
      memory_key: string;
      memory_status: string;
      memory_category: string;
      memory_version: number;
      memory_metadata_json: string;
      link_status: string;
      invalidated_at: string | Date | null;
      invalidation_reason: string | null;
    }>(
      `SELECT
        mcl.claim_id AS claim_id,
        m.id AS memory_id,
        m.key AS memory_key,
        m.status AS memory_status,
        m.category AS memory_category,
        m.version AS memory_version,
        m.metadata_json AS memory_metadata_json,
        mcl.status AS link_status,
        mcl.invalidated_at AS invalidated_at,
        mcl.invalidation_reason AS invalidation_reason
       FROM memory_claim_links mcl
       INNER JOIN memories m
         ON m.id = mcl.memory_id
         AND m.scope_type = mcl.scope_type
         AND m.scope_id = mcl.scope_id
       WHERE mcl.claim_id = ANY($1::text[])
         AND mcl.scope_type = $2
         AND mcl.scope_id = $3${plan.linkCond('mcl')}${plan.memCond('m')}
       ORDER BY mcl.claim_id ASC, m.id ASC`,
      [pageClaimIds, filter.scopeType, filter.scopeId]
    );

    const assocRes = await this.pg.query<{
      association_id: string;
      claim_id: string;
      evidence_id: string;
      memory_id: string;
      association_relationship: string;
      association_status: string;
      invalidated_at: string | Date | null;
      invalidation_reason: string | null;
      source_type: string;
      source_url: string | null;
      source_domain: string | null;
      source_title: string | null;
      snippet: string | null;
      snippet_hash: string;
      evidence_relationship: string;
      task_id: string;
      agent_id: string;
      evidence_created_at: string | Date;
    }>(
      `SELECT
        cea.id AS association_id,
        cea.claim_id AS claim_id,
        cea.evidence_id AS evidence_id,
        cea.memory_id AS memory_id,
        cea.relationship AS association_relationship,
        cea.status AS association_status,
        cea.invalidated_at AS invalidated_at,
        cea.invalidation_reason AS invalidation_reason,
        ev.source_type AS source_type,
        ev.source_url AS source_url,
        ev.source_domain AS source_domain,
        ev.source_title AS source_title,
        ev.snippet AS snippet,
        ev.snippet_hash AS snippet_hash,
        ev.relationship AS evidence_relationship,
        ev.task_id AS task_id,
        ev.agent_id AS agent_id,
        ev.created_at AS evidence_created_at
       FROM claim_evidence_associations cea
       INNER JOIN memory_evidence ev
         ON ev.id = cea.evidence_id
         AND ev.memory_id = cea.memory_id
       WHERE cea.claim_id = ANY($1::text[])
         AND cea.scope_type = $2
         AND cea.scope_id = $3${plan.assocCond('cea')}
       ORDER BY cea.claim_id ASC, ev.created_at ASC, ev.seq ASC, ev.id ASC`,
      [pageClaimIds, filter.scopeType, filter.scopeId]
    );

    const verifRes = await this.pg.query<PgClaimVerificationRow>(
      `SELECT *
       FROM claim_evidence_verifications
       WHERE claim_id = ANY($1::text[])
         AND scope_type = $2
         AND scope_id = $3${plan.verifCond('claim_evidence_verifications')}
       ORDER BY claim_id ASC, created_at ASC, seq ASC, id ASC`,
      [pageClaimIds, filter.scopeType, filter.scopeId]
    );

    const linksByClaimId = new Map<string, Map<string, ConflictMemoryOrigin>>();
    for (const lr of linkRes.rows) {
      let memMap = linksByClaimId.get(lr.claim_id);
      if (!memMap) {
        memMap = new Map<string, ConflictMemoryOrigin>();
        linksByClaimId.set(lr.claim_id, memMap);
      }
      memMap.set(lr.memory_id, {
        memoryId: lr.memory_id,
        key: lr.memory_key,
        status: lr.memory_status as MemoryStatus,
        category: lr.memory_category as MemoryCategory,
        version: lr.memory_version,
        linkStatus: (lr.link_status as ClaimAssociationStatus) ?? 'ACTIVE',
        invalidatedAt: lr.invalidated_at ? toUtcIso(lr.invalidated_at) : null,
        invalidationReason: lr.invalidation_reason ?? null,
        verificationAssumptions: parseContextualMemoryAssumptions(lr.memory_metadata_json)
      });
    }

    const assocsByClaimId = new Map<string, ConflictAssocHydrationRow[]>();
    for (const ar of assocRes.rows) {
      const list = assocsByClaimId.get(ar.claim_id) ?? [];
      list.push({
        claimId: ar.claim_id,
        evidenceId: ar.evidence_id,
        memoryId: ar.memory_id,
        associationId: ar.association_id,
        associationStatus: ar.association_status,
        invalidatedAt: ar.invalidated_at ? toUtcIso(ar.invalidated_at) : null,
        invalidationReason: ar.invalidation_reason ?? null,
        sourceType: ar.source_type,
        sourceUrl: ar.source_url,
        sourceDomain: ar.source_domain,
        sourceTitle: ar.source_title,
        snippet: ar.snippet,
        snippetHash: ar.snippet_hash,
        evidenceRelationship: ar.evidence_relationship,
        taskId: ar.task_id,
        agentId: ar.agent_id,
        evidenceCreatedAt: toUtcIso(ar.evidence_created_at)
      });
      assocsByClaimId.set(ar.claim_id, list);
    }

    const verifsByClaimAndEvidenceId = new Map<string, Map<string, ClaimEvidenceVerification[]>>();
    const seenVerifIds = new Set<string>();
    for (const vr of verifRes.rows) {
      if (seenVerifIds.has(vr.id)) {
        continue;
      }
      seenVerifIds.add(vr.id);
      const mapped = this.mapClaimVerificationRow(vr);
      let evMap = verifsByClaimAndEvidenceId.get(mapped.claimId);
      if (!evMap) {
        evMap = new Map<string, ClaimEvidenceVerification[]>();
        verifsByClaimAndEvidenceId.set(mapped.claimId, evMap);
      }
      const list = evMap.get(mapped.evidenceId) ?? [];
      list.push(mapped);
      evMap.set(mapped.evidenceId, list);
    }

    const conflicts: ClaimConflictSummary[] = hydrateClaimConflicts({
      candidates: pageRows.map((cRow) => ({
        claim: this.mapClaimRow(cRow),
        detectedAt: toUtcIso(cRow.detected_at)
      })),
      linksByClaimId,
      assocsByClaimId,
      verifsByClaimAndEvidenceId,
      includeHistorical
    });

    return {
      conflicts,
      total,
      includeHistorical
    };
  }

  // --- History & Supersession ---

  public async getMemoryHistory(key: string, scope: ScopeIdentifier): Promise<Memory[]> {
    this.validateKey(key);
    if (!scope || typeof scope !== 'object') {
      throw new ValidationError('Scope must be provided to getMemoryHistory.');
    }
    this.validateScope(scope.scopeType, scope.scopeId);

    const res = await this.pg.query<PgMemoryRow>(
      `SELECT * FROM memories
       WHERE scope_type = $1 AND scope_id = $2 AND key = $3
       ORDER BY version ASC, created_at ASC, id ASC`,
      [scope.scopeType, scope.scopeId, key.trim()]
    );
    return res.rows.map((r) => this.mapMemoryRow(r));
  }

  public async supersedeMemory(
    params: SupersedeMemoryParams
  ): Promise<{ previous: Memory; replacement: Memory }> {
    if (!params || typeof params !== 'object') {
      throw new ValidationError('Parameters must be provided to supersedeMemory.');
    }
    if (!params.previousId || typeof params.previousId !== 'string' || params.previousId.trim() === '') {
      throw new ValidationError('previousId must be a non-empty string.');
    }
    if (!params.replacementId || typeof params.replacementId !== 'string' || params.replacementId.trim() === '') {
      throw new ValidationError('replacementId must be a non-empty string.');
    }
    if (!params.scope || typeof params.scope !== 'object') {
      throw new ValidationError('Scope must be provided to supersedeMemory.');
    }
    this.validateScope(params.scope.scopeType, params.scope.scopeId);

    const prevId = params.previousId.trim();
    const repId = params.replacementId.trim();

    if (prevId === repId) {
      throw new ValidationError(`Cannot supersede memory '${prevId}' with itself.`);
    }

    if (params.replacementStatus !== undefined) {
      if (params.replacementStatus === 'SUPERSEDED') {
        throw new ValidationError("Replacement memory status cannot be 'SUPERSEDED'.");
      }
      this.validateStatus(params.replacementStatus);
    }
    if (params.newVersion !== undefined) {
      this.validateVersion(params.newVersion);
    }

    return this.pg.withTransaction(async () => {
      // Deterministic lock acquisition order prevents AB-BA deadlocks across concurrent workers
      const orderedIds = [prevId, repId].sort();
      await this.pg.query(
        `SELECT id FROM memories
         WHERE id = ANY($1::text[]) AND scope_type = $2 AND scope_id = $3
         ORDER BY id ASC
         FOR UPDATE`,
        [orderedIds, params.scope.scopeType, params.scope.scopeId]
      );

      const previous = await this.getMemoryById(prevId, params.scope);
      if (!previous) {
        throw new MemoryNotFoundError(prevId);
      }

      const replacement = await this.getMemoryById(repId, params.scope);
      if (!replacement) {
        throw new MemoryNotFoundError(repId);
      }

      if (previous.key.trim() !== replacement.key.trim()) {
        throw new ValidationError(
          `Cannot supersede memory '${previous.id}' (key '${previous.key}') with memory '${replacement.id}' (key '${replacement.key}'): keys must match.`
        );
      }

      if (previous.status !== 'ACTIVE') {
        throw new ValidationError(
          `Cannot supersede memory '${previous.id}': status is '${previous.status}'. Only ACTIVE memories can be superseded.`
        );
      }

      if (previous.supersededBy !== null) {
        throw new ValidationError(
          `Memory '${previous.id}' is already superseded by '${previous.supersededBy}'.`
        );
      }

      if (replacement.status === 'SUPERSEDED' || replacement.supersededBy !== null) {
        throw new ValidationError(
          `Replacement memory '${replacement.id}' is already superseded and cannot be linked as active replacement.`
        );
      }

      if (replacement.supersedesId !== null && replacement.supersedesId !== previous.id) {
        throw new ValidationError(
          `Replacement memory '${replacement.id}' already supersedes another memory ('${replacement.supersedesId}').`
        );
      }

      // Lineage cycle check — ancestors of previous & descendants of replacement
      const visitedAncestors = new Set<string>([previous.id]);
      let ancestorId: string | null = previous.supersedesId;
      while (ancestorId) {
        if (ancestorId === replacement.id) {
          throw new ValidationError(
            `Supersession cycle detected: replacement '${replacement.id}' is an ancestor of '${previous.id}'.`
          );
        }
        if (visitedAncestors.has(ancestorId)) {
          throw new ValidationError(`Existing supersession cycle detected at ancestor '${ancestorId}'.`);
        }
        visitedAncestors.add(ancestorId);
        const ancestor = await this.getMemoryByIdInternal(ancestorId);
        ancestorId = ancestor?.supersedesId ?? null;
      }

      const visitedDescendants = new Set<string>([replacement.id]);
      let descendantId: string | null = replacement.supersededBy;
      while (descendantId) {
        if (descendantId === previous.id) {
          throw new ValidationError(
            `Supersession cycle detected: previous '${previous.id}' is already a descendant of '${replacement.id}'.`
          );
        }
        if (visitedDescendants.has(descendantId)) {
          throw new ValidationError(`Existing supersession cycle detected at descendant '${descendantId}'.`);
        }
        visitedDescendants.add(descendantId);
        const descendant = await this.getMemoryByIdInternal(descendantId);
        descendantId = descendant?.supersededBy ?? null;
      }

      let targetVersion: number;
      if (params.newVersion !== undefined) {
        if (params.newVersion <= previous.version) {
          throw new ValidationError(
            `Replacement version (${params.newVersion}) must be strictly greater than previous version (${previous.version}).`
          );
        }
        targetVersion = params.newVersion;
      } else {
        targetVersion = previous.version + 1;
      }

      const now = new Date().toISOString();

      await this.pg.query(
        `UPDATE memories
         SET status = 'SUPERSEDED', superseded_by = $1, updated_at = $2::timestamptz
         WHERE id = $3 AND scope_type = $4 AND scope_id = $5`,
        [replacement.id, now, previous.id, params.scope.scopeType, params.scope.scopeId]
      );

      const finalStatus = params.replacementStatus ?? replacement.status;
      try {
        await this.pg.query(
          `UPDATE memories
           SET supersedes_id = $1, version = $2, status = $3, updated_at = $4::timestamptz
           WHERE id = $5 AND scope_type = $6 AND scope_id = $7`,
          [
            previous.id,
            targetVersion,
            finalStatus,
            now,
            replacement.id,
            params.scope.scopeType,
            params.scope.scopeId
          ]
        );
      } catch (err) {
        if (isUniqueViolation(err)) {
          throw new MemoryConflictError(replacement.key, params.scope.scopeType, params.scope.scopeId);
        }
        throw err;
      }

      const updatedPrevious = await this.getMemoryById(previous.id, params.scope);
      const updatedReplacement = await this.getMemoryById(replacement.id, params.scope);
      if (!updatedPrevious || !updatedReplacement) {
        throw new ValidationError('Failed to retrieve updated memories after supersession.');
      }

      await this.invalidateMemoryVerificationLifecycle(
        previous.id,
        params.scope,
        'MEMORY_SUPERSEDED',
        now
      );

      return {
        previous: updatedPrevious,
        replacement: updatedReplacement
      };
    });
  }

  // --- Private Helpers ---

  private async linkMemoryToClaim(
    memoryId: string,
    claimId: string,
    scopeType: MemoryScopeType,
    scopeId: string,
    createdAt: string
  ): Promise<void> {
    await this.pg.query(
      `INSERT INTO memory_claim_links (
        memory_id, claim_id, scope_type, scope_id, status, created_at
      ) VALUES ($1, $2, $3, $4, 'ACTIVE', $5::timestamptz)
      ON CONFLICT (memory_id, claim_id) DO UPDATE SET
        status = 'ACTIVE',
        invalidated_at = NULL,
        invalidation_reason = NULL,
        created_at = EXCLUDED.created_at
      WHERE memory_claim_links.status = 'INVALIDATED'`,
      [memoryId, claimId, scopeType, scopeId, toUtcIso(createdAt)]
    );
  }

  private async getMemoryByIdInternal(id: string): Promise<Memory | null> {
    const res = await this.pg.query<PgMemoryRow>(
      `SELECT * FROM memories WHERE id = $1`,
      [id]
    );
    return res.rows[0] ? this.mapMemoryRow(res.rows[0]) : null;
  }

  private async getActiveByKey(
    key: string,
    scopeType: MemoryScopeType,
    scopeId: string
  ): Promise<PgMemoryRow | undefined> {
    const res = await this.pg.query<PgMemoryRow>(
      `SELECT * FROM memories
       WHERE scope_type = $1 AND scope_id = $2 AND key = $3 AND status = 'ACTIVE'`,
      [scopeType, scopeId, key.trim()]
    );
    return res.rows[0];
  }

  private assertScopeMatch(
    actualType: MemoryScopeType,
    actualId: string,
    expected: ScopeIdentifier,
    memoryId: string
  ): void {
    if (actualType !== expected.scopeType || actualId !== expected.scopeId) {
      throw new MemoryScopeViolationError(
        `${expected.scopeType}:${expected.scopeId}`,
        `${actualType}:${actualId}`,
        memoryId
      );
    }
  }

  private validateKey(key: unknown): void {
    if (typeof key !== 'string' || key.trim() === '') {
      throw new ValidationError('Memory key must be a non-empty string.');
    }
    if (key.length > 256) {
      throw new ValidationError(`Memory key exceeds limit of 256 characters (${key.length} > 256).`);
    }
  }

  private validateContent(content: unknown): void {
    if (typeof content !== 'string' || content.trim() === '') {
      throw new ValidationError('Memory content must be a non-empty string.');
    }
  }

  private validateCategory(category: unknown): void {
    if (!category || !VALID_CATEGORIES.has(category as MemoryCategory)) {
      throw new ValidationError(
        `Invalid memory category '${String(category)}'. Must be one of: ${Array.from(VALID_CATEGORIES).join(', ')}.`
      );
    }
  }

  private validateScope(scopeType: unknown, scopeId: unknown): void {
    if (!scopeType || !VALID_SCOPES.has(scopeType as MemoryScopeType)) {
      throw new ValidationError(
        `Invalid memory scope type '${String(scopeType)}'. Must be one of: ${Array.from(VALID_SCOPES).join(', ')}.`
      );
    }
    if (typeof scopeId !== 'string' || scopeId.trim() === '') {
      throw new ValidationError('Memory scopeId must be a non-empty string.');
    }
    if (scopeType === 'GLOBAL' && scopeId !== 'default') {
      throw new ValidationError(`Global memory scopeId must be 'default', received '${scopeId}'.`);
    }
  }

  private validateStatus(status: unknown): void {
    if (!status || !VALID_STATUSES.has(status as MemoryStatus)) {
      throw new ValidationError(
        `Invalid memory status '${String(status)}'. Must be one of: ${Array.from(VALID_STATUSES).join(', ')}.`
      );
    }
  }

  private validatePriority(priority: unknown): void {
    if (typeof priority !== 'number' || !Number.isInteger(priority) || priority < 0 || priority > 100) {
      throw new ValidationError(
        `Memory priority must be an integer between 0 and 100, received '${String(priority)}'.`
      );
    }
  }

  private validateVersion(version: unknown): void {
    if (typeof version !== 'number' || !Number.isInteger(version) || version < 1) {
      throw new ValidationError(`Memory version must be an integer >= 1, received '${String(version)}'.`);
    }
  }

  private validateClaimVerificationInput(input: CreateClaimVerificationInput): void {
    if (!input || typeof input !== 'object') {
      throw new ValidationError('CreateClaimVerificationInput must be provided.');
    }
    this.validateScope(input.scopeType, input.scopeId);
    if (!input.claimId || typeof input.claimId !== 'string' || input.claimId.trim() === '') {
      throw new ValidationError('Verification claimId must be a non-empty string.');
    }
    if (!input.evidenceId || typeof input.evidenceId !== 'string' || input.evidenceId.trim() === '') {
      throw new ValidationError('Verification evidenceId must be a non-empty string.');
    }
    if (!input.proposedRelationship || !VALID_VERIFICATION_RELATIONSHIPS.has(input.proposedRelationship)) {
      throw new ValidationError(`Invalid proposedRelationship '${String(input.proposedRelationship)}'.`);
    }
    if (!input.verificationOutcome || !VALID_VERIFICATION_OUTCOMES.has(input.verificationOutcome)) {
      throw new ValidationError(`Invalid verificationOutcome '${String(input.verificationOutcome)}'.`);
    }
    if (!input.verifierId || typeof input.verifierId !== 'string' || input.verifierId.trim() === '') {
      throw new ValidationError('Verification verifierId must be a non-empty string.');
    }
    if (!input.verifierVersion || typeof input.verifierVersion !== 'string' || input.verifierVersion.trim() === '') {
      throw new ValidationError('Verification verifierVersion must be a non-empty string.');
    }
    if (!input.promptPolicyVersion || typeof input.promptPolicyVersion !== 'string' || input.promptPolicyVersion.trim() === '') {
      throw new ValidationError('Verification promptPolicyVersion must be a non-empty string.');
    }
    if (!input.promptPolicyHash || typeof input.promptPolicyHash !== 'string' || input.promptPolicyHash.trim() === '') {
      throw new ValidationError('Verification promptPolicyHash must be a non-empty string.');
    }
    if (
      input.confidence !== undefined &&
      input.confidence !== null &&
      (typeof input.confidence !== 'number' || !Number.isFinite(input.confidence) || input.confidence < 0 || input.confidence > 1)
    ) {
      throw new ValidationError(`Verification confidence must be a finite number in [0, 1], received '${String(input.confidence)}'.`);
    }
    if (typeof input.explanation !== 'string' || input.explanation.trim() === '') {
      throw new ValidationError('Verification explanation must be a non-empty string.');
    }
    if (input.explanation.length > 1000) {
      throw new ValidationError(`Verification explanation exceeds limit of 1000 characters (${input.explanation.length}).`);
    }
  }

  private validateEvidenceInput(input: CreateEvidenceInput): void {
    if (!input || typeof input !== 'object') {
      throw new ValidationError('CreateEvidenceInput must be provided.');
    }
    if (!input.memoryId || typeof input.memoryId !== 'string' || input.memoryId.trim() === '') {
      throw new ValidationError('Evidence memoryId must be a non-empty string.');
    }
    if (!input.sourceType || !VALID_EVIDENCE_SOURCE_TYPES.has(input.sourceType)) {
      throw new ValidationError(
        `Invalid evidence sourceType '${String(input.sourceType)}'. Must be one of: ${Array.from(VALID_EVIDENCE_SOURCE_TYPES).join(', ')}.`
      );
    }
    if (!input.relationship || !VALID_EVIDENCE_RELATIONSHIPS.has(input.relationship)) {
      throw new ValidationError(
        `Invalid evidence relationship '${String(input.relationship)}'. Must be one of: ${Array.from(VALID_EVIDENCE_RELATIONSHIPS).join(', ')}.`
      );
    }
    if (!input.taskId || typeof input.taskId !== 'string' || input.taskId.trim() === '') {
      throw new ValidationError('Evidence taskId must be a non-empty string.');
    }
    if (!input.agentId || typeof input.agentId !== 'string' || input.agentId.trim() === '') {
      throw new ValidationError('Evidence agentId must be a non-empty string.');
    }
  }

  private mapMemoryRow(row: PgMemoryRow): Memory {
    return {
      id: row.id,
      category: row.category as MemoryCategory,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      key: row.key,
      content: row.content,
      status: row.status as MemoryStatus,
      priority: row.priority,
      tagsJson: row.tags_json,
      metadataJson: row.metadata_json,
      version: row.version,
      supersedesId: row.supersedes_id,
      supersededBy: row.superseded_by,
      createdAt: toUtcIso(row.created_at),
      updatedAt: toUtcIso(row.updated_at),
      lastAccessedAt: row.last_accessed_at ? toUtcIso(row.last_accessed_at) : null,
      accessCount: row.access_count
    };
  }

  private mapInjectionRow(row: PgInjectionRow): MemoryTaskInjection {
    return {
      id: row.id,
      taskId: row.task_id,
      memoryId: row.memory_id,
      charCount: row.char_count,
      estimatedTokens: row.estimated_tokens,
      injectedAt: toUtcIso(row.injected_at)
    };
  }

  private mapEvidenceRow(row: PgEvidenceRow): MemoryEvidence {
    return {
      id: row.id,
      memoryId: row.memory_id,
      sourceType: row.source_type as EvidenceSourceType,
      sourceUrl: row.source_url,
      sourceDomain: row.source_domain,
      sourceTitle: row.source_title,
      snippet: row.snippet,
      snippetHash: row.snippet_hash,
      relationship: row.relationship as EvidenceRelationship,
      taskId: row.task_id,
      agentId: row.agent_id,
      createdAt: toUtcIso(row.created_at)
    };
  }

  private mapClaimRow(row: PgClaimRow): MemoryClaim {
    return {
      id: row.id,
      memoryId: row.memory_id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      originalText: row.original_text,
      canonicalText: row.canonical_text,
      claimHash: row.claim_hash,
      subject: row.subject,
      predicate: row.predicate,
      qualifier: row.qualifier,
      taskId: row.task_id,
      createdAt: toUtcIso(row.created_at)
    };
  }

  private mapClaimEvidenceAssociationRow(row: PgClaimEvidenceAssociationRow): ClaimEvidenceAssociation {
    return {
      id: row.id,
      claimId: row.claim_id,
      evidenceId: row.evidence_id,
      memoryId: row.memory_id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      relationship: row.relationship as EvidenceRelationship,
      status: (row.status as ClaimAssociationStatus) ?? 'ACTIVE',
      invalidatedAt: row.invalidated_at ? toUtcIso(row.invalidated_at) : null,
      invalidationReason: row.invalidation_reason ?? null,
      createdAt: toUtcIso(row.created_at)
    };
  }

  private mapClaimVerificationRow(row: PgClaimVerificationRow): ClaimEvidenceVerification {
    let parsedAssumptions: string[] = [];
    if (row.assumptions_json) {
      try {
        const parsed = JSON.parse(row.assumptions_json);
        if (Array.isArray(parsed)) {
          parsedAssumptions = parsed.filter((item): item is string => typeof item === 'string');
        }
      } catch {
        parsedAssumptions = [];
      }
    }
    return {
      id: row.id,
      claimId: row.claim_id,
      evidenceId: row.evidence_id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      proposedRelationship: row.proposed_relationship as ClaimVerificationRelationship,
      verificationOutcome: row.verification_outcome as ClaimVerificationCandidateOutcome,
      verifierId: row.verifier_id,
      verifierVersion: row.verifier_version,
      promptPolicyVersion: row.prompt_policy_version,
      promptPolicyHash: row.prompt_policy_hash,
      assumptionsHash: row.assumptions_hash ?? '',
      assumptions: parsedAssumptions,
      confidence: row.confidence,
      explanation: row.explanation,
      reviewRecommended: Boolean(row.review_recommended),
      status: (row.status as ClaimVerificationLifecycleStatus) ?? 'CURRENT',
      staleAt: row.stale_at ? toUtcIso(row.stale_at) : null,
      staleReason: row.stale_reason ?? null,
      taskId: row.task_id,
      createdAt: toUtcIso(row.created_at)
    };
  }
}
