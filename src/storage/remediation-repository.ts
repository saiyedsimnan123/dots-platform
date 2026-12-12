/**
 * Next-Generation Dots AI Platform - Persistent Memory Remediation Repository
 * Phase 5B: Proactive Remediation Lifecycle & Cryptographic Approval Binding
 *
 * Implements ACID persistence for:
 * - memory_remediation_proposals (DETECTED -> PROPOSED -> AWAITING_APPROVAL -> APPROVED -> EXECUTING -> COMPLETED)
 * - remediation_approvals (HMAC-bound tamper-resistant approval grants bound to proposal, memory, version, evidence, scope & action)
 * - memory_remediation_events (immutable chronological transition log)
 */

import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import type { DatabaseManager } from './db.ts';
import type { PostgresDatabaseManager, StorageBackendMode } from './postgres-database.ts';
import { PostgresRemediationStore } from './postgres-remediation-store.ts';
import type {
  ListProactiveScanRunsFilter,
  ListRemediationMaintenanceRunsFilter,
  ListRemediationsFilter,
  MemoryScopeType,
  MemoryStatus,
  ProactiveScanFindingRecord,
  ProactiveScanRun,
  ProactiveScanRunStatus,
  RemediationActionPayload,
  RemediationActionType,
  RemediationApprovalPolicy,
  RemediationApprovalRecord,
  RemediationApproverRole,
  RemediationFindingType,
  RemediationHistoryEvent,
  RemediationMaintenanceRun,
  RemediationMetricsSummary,
  RemediationPolicyEvent,
  RemediationProposal,
  RemediationStatus,
  UpdateRemediationPolicyInput
} from '../domain/types.ts';
import {
  RemediationConflictError,
  RemediationNotFoundError,
  SecurityViolationError,
  ValidationError
} from '../domain/errors.ts';
import { RemediationStateMachine } from '../domain/state-machine.ts';
import { canonicalJsonStringify } from '../memory/canonical-json.ts';

interface RemediationProposalDbRow {
  id: string;
  scope_type: string;
  scope_id: string;
  finding_type: string;
  action_type: string;
  status: string;
  target_memory_id: string;
  target_key: string;
  target_status_at_proposal: string;
  target_version: number;
  target_content_hash: string;
  claim_id: string | null;
  evidence_id: string | null;
  report_id: string | null;
  schedule_id: string | null;
  scan_run_id: string | null;
  background_job_id: string | null;
  dedup_key: string;
  reason: string;
  severity: string;
  action_payload_json: string;
  evidence_snapshot_json: string;
  evidence_snapshot_hash: string;
  proposal_digest: string;
  requires_approval: number;
  created_by: string;
  owner_principal_id: string | null;
  attempt_count: number;
  max_retries: number;
  next_retry_at: string | null;
  last_error: string | null;
  failure_category: string | null;
  result_json: string | null;
  detected_at: string;
  proposed_at: string | null;
  expires_at: string;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

interface RemediationApprovalDbRow {
  id: string;
  proposal_id: string;
  scope_type: string;
  scope_id: string;
  decision: string;
  decided_by: string;
  decided_at: string;
  expires_at: string;
  bound_proposal_digest: string;
  bound_action_type: string;
  bound_target_memory_id: string;
  bound_target_version: number;
  bound_target_content_hash: string;
  bound_evidence_snapshot_hash: string;
  approval_signature: string;
  reason: string | null;
  consumed_at: string | null;
  consumed_by_job_id: string | null;
  expired_at: string | null;
}

interface ProactiveScanRunDbRow {
  id: string;
  schedule_id: string | null;
  occurrence_id: string | null;
  background_job_id: string | null;
  scope_type: string;
  scope_id: string;
  trigger: string;
  status: string;
  requested_by: string;
  worker_id: string | null;
  fencing_token: number | null;
  scanned_memories_count: number;
  findings_count: number;
  findings_by_category_json: string;
  proposals_created_count: number;
  proposals_deduplicated_count: number;
  partial_failure_count: number;
  errors_json: string;
  findings_json: string;
  report_id: string | null;
  started_at: string;
  completed_at: string | null;
  duration_ms: number | null;
  created_at: string;
  updated_at: string;
}

interface RemediationPolicyDbRow {
  scope_type: string;
  scope_id: string;
  approval_expiration_ms: number;
  authorized_approver_roles_json: string;
  require_reason_on_approve: number;
  require_reason_on_reject: number;
  max_pending_proposals: number;
  max_proposals_per_scan: number;
  max_findings_per_scan: number;
  max_batch_approve_size: number;
  lease_cleanup_retention_ms: number;
  updated_by: string;
  reason: string | null;
  created_at: string;
  updated_at: string;
}

interface RemediationPolicyEventDbRow {
  id: string;
  scope_type: string;
  scope_id: string;
  changed_by: string;
  reason: string | null;
  previous_policy_json: string | null;
  new_policy_json: string;
  created_at: string;
}

interface RemediationMaintenanceRunDbRow {
  id: string;
  schedule_id: string | null;
  background_job_id: string | null;
  scope_type: string;
  scope_id: string;
  status: string;
  worker_id: string | null;
  fencing_token: number | null;
  expired_proposals_count: number;
  expired_approvals_count: number;
  abandoned_executions_recovered_count: number;
  retried_jobs_count: number;
  permanently_failed_jobs_count: number;
  cleaned_leases_count: number;
  errors_json: string;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  created_at: string;
}

export const DEFAULT_APPROVAL_EXPIRATION_MS = 7 * 24 * 60 * 60_000;
export const DEFAULT_LEASE_CLEANUP_RETENTION_MS = 24 * 60 * 60_000;

interface RemediationEventDbRow {
  id: string;
  proposal_id: string;
  scope_type: string;
  scope_id: string;
  from_status: string | null;
  to_status: string;
  actor: string;
  reason: string | null;
  details_json: string;
  created_at: string;
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function computeProposalDigest(input: {
  readonly id: string;
  readonly scopeType: MemoryScopeType;
  readonly scopeId: string;
  readonly findingType: RemediationFindingType;
  readonly actionType: RemediationActionType;
  readonly targetMemoryId: string;
  readonly targetStatusAtProposal: MemoryStatus;
  readonly targetVersion: number;
  readonly targetContentHash: string;
  readonly claimId: string | null;
  readonly evidenceId: string | null;
  readonly actionPayloadJson: string;
  readonly evidenceSnapshotHash: string;
  readonly requiresApproval: boolean;
}): string {
  return sha256Hex(canonicalJsonStringify(input) ?? '{}');
}

export function signGrantHmac(
  secret: Buffer,
  grant: {
    readonly approvalId: string;
    readonly proposalId: string;
    readonly scopeType: MemoryScopeType;
    readonly scopeId: string;
    readonly decision: 'APPROVED' | 'REJECTED';
    readonly decidedBy: string;
    readonly decidedAt: string;
    readonly expiresAt: string;
    readonly boundProposalDigest: string;
    readonly boundActionType: RemediationActionType;
    readonly boundTargetMemoryId: string;
    readonly boundTargetVersion: number;
    readonly boundTargetContentHash: string;
    readonly boundEvidenceSnapshotHash: string;
  }
): string {
  return createHmac('sha256', secret).update(canonicalJsonStringify(grant) ?? '{}', 'utf8').digest('hex');
}

export function verifyApprovalBindingCore(input: {
  readonly signingSecret: Buffer;
  readonly proposal: RemediationProposal;
  readonly approval: RemediationApprovalRecord;
  readonly recomputedDigest: string;
  readonly nowIso: string;
}): void {
  const { signingSecret, proposal, approval, recomputedDigest, nowIso } = input;
  if (approval.decision !== 'APPROVED') {
    throw new SecurityViolationError(
      `Remediation approval '${approval.id}' has decision '${approval.decision}', not 'APPROVED'.`,
      'APPROVAL_NOT_GRANTED',
      { proposalId: proposal.id, approvalId: approval.id }
    );
  }
  if (approval.consumedAt !== null) {
    throw new SecurityViolationError(
      `Remediation approval '${approval.id}' has already been consumed at ${approval.consumedAt}.`,
      'APPROVAL_ALREADY_CONSUMED',
      { proposalId: proposal.id, approvalId: approval.id, consumedAt: approval.consumedAt }
    );
  }
  if (approval.expiredAt !== null) {
    throw new RemediationConflictError(
      `Remediation approval '${approval.id}' was marked expired at ${approval.expiredAt}.`,
      proposal.id,
      { approvalId: approval.id, expiredAt: approval.expiredAt }
    );
  }
  if (approval.expiresAt <= nowIso || proposal.expiresAt <= nowIso) {
    throw new RemediationConflictError(
      `Remediation approval '${approval.id}' has expired.`,
      proposal.id,
      { approvalExpiresAt: approval.expiresAt, proposalExpiresAt: proposal.expiresAt }
    );
  }

  if (
    recomputedDigest !== proposal.proposalDigest ||
    approval.boundProposalDigest !== proposal.proposalDigest ||
    approval.boundActionType !== proposal.actionType ||
    approval.boundTargetMemoryId !== proposal.targetMemoryId ||
    approval.boundTargetVersion !== proposal.targetVersion ||
    approval.boundTargetContentHash !== proposal.targetContentHash ||
    approval.boundEvidenceSnapshotHash !== proposal.evidenceSnapshotHash ||
    approval.scopeType !== proposal.scopeType ||
    approval.scopeId !== proposal.scopeId
  ) {
    throw new SecurityViolationError(
      `Remediation approval '${approval.id}' binding does not match current proposal or target state.`,
      'APPROVAL_BINDING_MISMATCH',
      { proposalId: proposal.id, approvalId: approval.id }
    );
  }

  const expectedSig = signGrantHmac(signingSecret, {
    approvalId: approval.id,
    proposalId: approval.proposalId,
    scopeType: approval.scopeType,
    scopeId: approval.scopeId,
    decision: approval.decision,
    decidedBy: approval.decidedBy,
    decidedAt: approval.decidedAt,
    expiresAt: approval.expiresAt,
    boundProposalDigest: approval.boundProposalDigest,
    boundActionType: approval.boundActionType,
    boundTargetMemoryId: approval.boundTargetMemoryId,
    boundTargetVersion: approval.boundTargetVersion,
    boundTargetContentHash: approval.boundTargetContentHash,
    boundEvidenceSnapshotHash: approval.boundEvidenceSnapshotHash
  });

  const sigBuf = Buffer.from(approval.approvalSignature, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !timingSafeEqual(sigBuf, expBuf)) {
    throw new SecurityViolationError(
      `Remediation approval '${approval.id}' failed cryptographic signature verification.`,
      'APPROVAL_TAMPERED',
      { proposalId: proposal.id, approvalId: approval.id }
    );
  }
}

export interface PersistRemediationProposalParams {
  readonly id?: string;
  readonly scopeType: MemoryScopeType;
  readonly scopeId: string;
  readonly findingType: RemediationFindingType;
  readonly actionType: RemediationActionType;
  readonly targetMemoryId: string;
  readonly targetKey: string;
  readonly targetStatusAtProposal: MemoryStatus;
  readonly targetVersion: number;
  readonly targetContentHash: string;
  readonly claimId?: string | null;
  readonly evidenceId?: string | null;
  readonly reportId?: string | null;
  readonly scheduleId?: string | null;
  readonly scanRunId?: string | null;
  readonly dedupKey: string;
  readonly reason: string;
  readonly severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH';
  readonly actionPayload: RemediationActionPayload;
  readonly evidenceSnapshotJson: string;
  readonly evidenceSnapshotHash: string;
  readonly requiresApproval: boolean;
  readonly createdBy: string;
  readonly ownerPrincipalId: string | null;
  readonly maxRetries: number;
  readonly expiresAt: string;
  readonly maxPendingProposals?: number;
  readonly nowIso?: string;
}

export class RemediationRepository {
  public readonly backend: StorageBackendMode;
  public readonly isPostgres: boolean;
  public readonly pgDb: PostgresDatabaseManager | null;
  private readonly sqliteDb: DatabaseManager | null;
  private readonly pgStore: PostgresRemediationStore | null;
  readonly #signingSecret: Buffer;

  constructor(
    db: DatabaseManager | null,
    signingSecret?: Buffer | string,
    postgresDb?: PostgresDatabaseManager
  ) {
    if (postgresDb && db) {
      throw new ValidationError(
        'RemediationRepository must be initialized with either SQLite DatabaseManager OR PostgresDatabaseManager, not both.'
      );
    }
    if (!postgresDb && !db) {
      throw new ValidationError(
        'RemediationRepository requires either SQLite DatabaseManager or PostgresDatabaseManager.'
      );
    }

    this.#signingSecret = signingSecret
      ? (typeof signingSecret === 'string' ? Buffer.from(signingSecret, 'utf8') : signingSecret)
      : randomBytes(32);

    if (postgresDb) {
      this.backend = 'postgres';
      this.isPostgres = true;
      this.pgDb = postgresDb;
      this.sqliteDb = null;
      this.pgStore = new PostgresRemediationStore(postgresDb, this.#signingSecret);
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
      throw new ValidationError("RemediationRepository.db is unavailable when backend='postgres'.");
    }
    return this.sqliteDb;
  }

  private requireSqlite(methodName: string): DatabaseManager {
    if (!this.sqliteDb) {
      throw new ValidationError(
        `Synchronous RemediationRepository.${methodName}() is unavailable when backend='postgres'; use ${methodName}Async().`
      );
    }
    return this.sqliteDb;
  }

  public async transactionAsync<T>(callback: () => Promise<T>): Promise<T> {
    if (this.pgStore) {
      return this.pgStore.transaction(callback);
    }
    return this.requireSqlite('transactionAsync').transactionAsync(callback);
  }

  public createProposal(
    params: PersistRemediationProposalParams
  ): { readonly proposal: RemediationProposal; readonly deduplicated: boolean } {
    this.requireSqlite('createProposal');
    const nowIso = params.nowIso ?? new Date().toISOString();

    return this.db.transaction(() => {
      // Expire any stale proposals first so expired ones don't block fresh remediation
      this.expireStaleProposals(nowIso);

      const existing = this.db.prepare(`
        SELECT * FROM memory_remediation_proposals
        WHERE scope_type = ?
          AND scope_id = ?
          AND target_memory_id = ?
          AND action_type = ?
          AND dedup_key = ?
          AND status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED', 'EXECUTING', 'RETRYING')
        LIMIT 1
      `).get(
        params.scopeType,
        params.scopeId,
        params.targetMemoryId,
        params.actionType,
        params.dedupKey
      ) as unknown as RemediationProposalDbRow | undefined;

      if (existing) {
        return { proposal: this.mapProposalRow(existing), deduplicated: true };
      }

      if (params.maxPendingProposals !== undefined) {
        const pendingCount = this.countActivePendingProposals(params.scopeType, params.scopeId);
        if (pendingCount >= params.maxPendingProposals) {
          throw new RemediationConflictError(
            `Scope '${params.scopeType}:${params.scopeId}' reached maxPendingProposals limit (${params.maxPendingProposals}).`,
            params.targetMemoryId,
            { maxPendingProposals: params.maxPendingProposals, pendingCount }
          );
        }
      }

      const id = params.id ?? randomUUID();
      const actionPayloadJson = canonicalJsonStringify(params.actionPayload ?? {}) ?? '{}';
      const proposalDigest = computeProposalDigest({
        id,
        scopeType: params.scopeType,
        scopeId: params.scopeId,
        findingType: params.findingType,
        actionType: params.actionType,
        targetMemoryId: params.targetMemoryId,
        targetStatusAtProposal: params.targetStatusAtProposal,
        targetVersion: params.targetVersion,
        targetContentHash: params.targetContentHash,
        claimId: params.claimId ?? null,
        evidenceId: params.evidenceId ?? null,
        actionPayloadJson,
        evidenceSnapshotHash: params.evidenceSnapshotHash,
        requiresApproval: params.requiresApproval
      });

      this.db.prepare(`
        INSERT INTO memory_remediation_proposals (
          id, scope_type, scope_id, finding_type, action_type, status,
          target_memory_id, target_key, target_status_at_proposal, target_version, target_content_hash,
          claim_id, evidence_id, report_id, schedule_id, scan_run_id, background_job_id,
          dedup_key, reason, severity, action_payload_json,
          evidence_snapshot_json, evidence_snapshot_hash, proposal_digest,
          requires_approval, created_by, owner_principal_id,
          attempt_count, max_retries, next_retry_at, last_error, failure_category, result_json,
          detected_at, proposed_at, expires_at, completed_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'DETECTED', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, NULL, NULL, NULL, ?, ?, ?, NULL, ?, ?)
      `).run(
        id,
        params.scopeType,
        params.scopeId,
        params.findingType,
        params.actionType,
        params.targetMemoryId,
        params.targetKey,
        params.targetStatusAtProposal,
        params.targetVersion,
        params.targetContentHash,
        params.claimId ?? null,
        params.evidenceId ?? null,
        params.reportId ?? null,
        params.scheduleId ?? null,
        params.scanRunId ?? null,
        params.dedupKey,
        params.reason,
        params.severity,
        actionPayloadJson,
        params.evidenceSnapshotJson,
        params.evidenceSnapshotHash,
        proposalDigest,
        params.requiresApproval ? 1 : 0,
        params.createdBy,
        params.ownerPrincipalId,
        params.maxRetries,
        nowIso,
        nowIso,
        params.expiresAt,
        nowIso,
        nowIso
      );

      this.appendHistoryEvent({
        proposalId: id,
        scopeType: params.scopeType,
        scopeId: params.scopeId,
        fromStatus: null,
        toStatus: 'DETECTED',
        actor: params.createdBy,
        reason: params.reason,
        details: { findingType: params.findingType, targetMemoryId: params.targetMemoryId },
        nowIso
      });

      this.transitionStatus(id, 'DETECTED', 'PROPOSED', {
        actor: params.createdBy,
        reason: `Proposed remediation action '${params.actionType}'.`,
        details: { actionType: params.actionType, proposalDigest },
        nowIso
      });

      this.transitionStatus(id, 'PROPOSED', 'AWAITING_APPROVAL', {
        actor: 'POLICY_ENGINE',
        reason: 'Remediation requires explicit human approval prior to execution.',
        details: { expiresAt: params.expiresAt },
        nowIso
      });

      return { proposal: this.getProposalById(id)!, deduplicated: false };
    });
  }

  public getProposalById(id: string): RemediationProposal | null {
    const row = this.db.prepare('SELECT * FROM memory_remediation_proposals WHERE id = ?').get(id) as unknown as
      | RemediationProposalDbRow
      | undefined;
    return row ? this.mapProposalRow(row) : null;
  }

  public listProposals(filter: ListRemediationsFilter = {}): RemediationProposal[] {
    const limit = filter.limit ?? 50;
    const offset = filter.offset ?? 0;
    const clauses: string[] = [];
    const args: Array<string | number> = [];

    if (filter.scopeType) {
      clauses.push('scope_type = ?');
      args.push(filter.scopeType);
    }
    if (filter.scopeId) {
      clauses.push('scope_id = ?');
      args.push(filter.scopeId);
    }
    if (filter.status) {
      clauses.push('status = ?');
      args.push(filter.status);
    }
    if (filter.findingType) {
      clauses.push('finding_type = ?');
      args.push(filter.findingType);
    }
    if (filter.actionType) {
      clauses.push('action_type = ?');
      args.push(filter.actionType);
    }
    if (filter.targetMemoryId) {
      clauses.push('target_memory_id = ?');
      args.push(filter.targetMemoryId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db.prepare(
      `SELECT * FROM memory_remediation_proposals ${where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`
    ).all(...args, limit, offset) as unknown as RemediationProposalDbRow[];
    return rows.map((r) => this.mapProposalRow(r));
  }

  public getApprovalByProposalId(proposalId: string): RemediationApprovalRecord | null {
    const row = this.db.prepare(`
      SELECT * FROM remediation_approvals WHERE proposal_id = ? LIMIT 1
    `).get(proposalId) as unknown as RemediationApprovalDbRow | undefined;
    return row ? this.mapApprovalRow(row) : null;
  }

  public listHistoryEvents(proposalId: string): RemediationHistoryEvent[] {
    const rows = this.db.prepare(`
      SELECT * FROM memory_remediation_events
      WHERE proposal_id = ?
      ORDER BY created_at ASC, rowid ASC
    `).all(proposalId) as unknown as RemediationEventDbRow[];
    return rows.map((r) => this.mapEventRow(r));
  }

  public recordApprovalDecision(params: {
    readonly proposalId: string;
    readonly decision: 'APPROVED' | 'REJECTED';
    readonly decidedBy: string;
    readonly reason?: string;
    readonly nowIso?: string;
  }): { readonly proposal: RemediationProposal; readonly approval: RemediationApprovalRecord } {
    const nowIso = params.nowIso ?? new Date().toISOString();

    const txResult = this.db.transaction(() => {
      const proposal = this.getProposalById(params.proposalId);
      if (!proposal) {
        throw new RemediationNotFoundError(params.proposalId);
      }

      if (proposal.expiresAt <= nowIso && !RemediationStateMachine.isTerminal(proposal.status)) {
        this.transitionStatus(proposal.id, proposal.status, 'EXPIRED', {
          actor: 'SYSTEM',
          reason: 'Remediation proposal expired before decision.',
          nowIso
        });
        return { expired: true as const, proposalId: proposal.id, expiresAt: proposal.expiresAt };
      }

      const existingApproval = this.getApprovalByProposalId(proposal.id);
      if (existingApproval) {
        throw new RemediationConflictError(
          `Remediation proposal '${proposal.id}' already has an approval decision (${existingApproval.decision}).`,
          proposal.id,
          { decision: existingApproval.decision, decidedBy: existingApproval.decidedBy }
        );
      }

      if (proposal.status !== 'AWAITING_APPROVAL') {
        throw new RemediationConflictError(
          `Cannot decide remediation proposal '${proposal.id}' in status '${proposal.status}'.`,
          proposal.id,
          { currentStatus: proposal.status }
        );
      }

      // Detect any post-proposal database tampering before signing approval
      const currentDigest = this.recomputeDigestForProposal(proposal);
      if (currentDigest !== proposal.proposalDigest) {
        throw new SecurityViolationError(
          `Remediation proposal '${proposal.id}' failed integrity check (digest mismatch).`,
          'PROPOSAL_TAMPERED',
          { proposalId: proposal.id }
        );
      }

      const approvalId = randomUUID();
      const approvalExpiresAt = proposal.expiresAt;
      const approvalSignature = signGrantHmac(this.#signingSecret, {
        approvalId,
        proposalId: proposal.id,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId,
        decision: params.decision,
        decidedBy: params.decidedBy,
        decidedAt: nowIso,
        expiresAt: approvalExpiresAt,
        boundProposalDigest: proposal.proposalDigest,
        boundActionType: proposal.actionType,
        boundTargetMemoryId: proposal.targetMemoryId,
        boundTargetVersion: proposal.targetVersion,
        boundTargetContentHash: proposal.targetContentHash,
        boundEvidenceSnapshotHash: proposal.evidenceSnapshotHash
      });

      this.db.prepare(`
        INSERT INTO remediation_approvals (
          id, proposal_id, scope_type, scope_id, decision, decided_by, decided_at, expires_at,
          bound_proposal_digest, bound_action_type, bound_target_memory_id,
          bound_target_version, bound_target_content_hash, bound_evidence_snapshot_hash,
          approval_signature, reason, consumed_at, consumed_by_job_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
      `).run(
        approvalId,
        proposal.id,
        proposal.scopeType,
        proposal.scopeId,
        params.decision,
        params.decidedBy,
        nowIso,
        approvalExpiresAt,
        proposal.proposalDigest,
        proposal.actionType,
        proposal.targetMemoryId,
        proposal.targetVersion,
        proposal.targetContentHash,
        proposal.evidenceSnapshotHash,
        approvalSignature,
        params.reason ?? null
      );

      const nextStatus: RemediationStatus = params.decision === 'APPROVED' ? 'APPROVED' : 'REJECTED';
      const updated = this.transitionStatus(proposal.id, 'AWAITING_APPROVAL', nextStatus, {
        actor: params.decidedBy,
        reason: params.reason ?? `Human approver recorded '${params.decision}'.`,
        details: { approvalId, boundProposalDigest: proposal.proposalDigest },
        nowIso
      });

      return {
        expired: false as const,
        proposal: updated,
        approval: this.getApprovalByProposalId(proposal.id)!
      };
    });

    if (txResult.expired) {
      throw new RemediationConflictError(
        `Remediation proposal '${txResult.proposalId}' has expired (${txResult.expiresAt}).`,
        txResult.proposalId,
        { expiresAt: txResult.expiresAt }
      );
    }

    return {
      proposal: txResult.proposal,
      approval: txResult.approval
    };
  }

  public linkBackgroundJob(proposalId: string, backgroundJobId: string, nowIso: string = new Date().toISOString()): void {
    this.db.prepare(`
      UPDATE memory_remediation_proposals
      SET background_job_id = ?, updated_at = ?
      WHERE id = ?
    `).run(backgroundJobId, nowIso, proposalId);
  }

  /**
   * Verifies cryptographic approval binding, non-expiration, non-consumption, and transitions
   * APPROVED / RETRYING -> EXECUTING inside a transaction.
   */
  public verifyAndBeginExecution(
    proposalId: string,
    actor: string,
    nowIso: string = new Date().toISOString()
  ): { readonly proposal: RemediationProposal; readonly approval: RemediationApprovalRecord } {
    const txResult = this.db.transaction(() => {
      const proposal = this.getProposalById(proposalId);
      if (!proposal) {
        throw new RemediationNotFoundError(proposalId);
      }

      if (proposal.expiresAt <= nowIso && !RemediationStateMachine.isTerminal(proposal.status)) {
        this.transitionStatus(proposal.id, proposal.status, 'EXPIRED', {
          actor: 'SYSTEM',
          reason: 'Remediation proposal expired prior to execution.',
          nowIso
        });
        return { expired: true as const, proposalId: proposal.id };
      }

      if (proposal.status !== 'APPROVED' && proposal.status !== 'RETRYING') {
        throw new RemediationConflictError(
          `Cannot execute remediation proposal '${proposal.id}' from status '${proposal.status}'.`,
          proposal.id,
          { currentStatus: proposal.status }
        );
      }

      const approval = this.getApprovalByProposalId(proposal.id);
      if (!approval) {
        throw new SecurityViolationError(
          `Remediation proposal '${proposal.id}' lacks an approval grant record.`,
          'APPROVAL_REQUIRED',
          { proposalId: proposal.id }
        );
      }

      this.assertValidApprovalBinding(proposal, approval, nowIso);

      const nextAttempt = proposal.attemptCount + 1;
      const fromStatus = proposal.status;
      RemediationStateMachine.assertCanTransition(fromStatus, 'EXECUTING', proposal.id);

      this.db.prepare(`
        UPDATE memory_remediation_proposals
        SET status = 'EXECUTING',
            attempt_count = ?,
            updated_at = ?
        WHERE id = ? AND status = ?
      `).run(nextAttempt, nowIso, proposal.id, fromStatus);

      this.appendHistoryEvent({
        proposalId: proposal.id,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId,
        fromStatus,
        toStatus: 'EXECUTING',
        actor,
        reason: `Starting remediation execution attempt #${nextAttempt}.`,
        details: { attemptNumber: nextAttempt, approvalId: approval.id },
        nowIso
      });

      return {
        expired: false as const,
        proposal: this.getProposalById(proposal.id)!,
        approval
      };
    });

    if (txResult.expired) {
      throw new RemediationConflictError(
        `Remediation proposal '${txResult.proposalId}' has expired prior to execution.`,
        txResult.proposalId
      );
    }

    return {
      proposal: txResult.proposal,
      approval: txResult.approval
    };
  }

  public assertValidApprovalBinding(
    proposal: RemediationProposal,
    approval: RemediationApprovalRecord,
    nowIso: string = new Date().toISOString()
  ): void {
    const recomputedDigest = this.recomputeDigestForProposal(proposal);
    verifyApprovalBindingCore({
      signingSecret: this.#signingSecret,
      proposal,
      approval,
      recomputedDigest,
      nowIso
    });
  }

  public async assertValidApprovalBindingAsync(
    proposal: RemediationProposal,
    approval: RemediationApprovalRecord,
    nowIso: string = new Date().toISOString()
  ): Promise<void> {
    if (this.pgStore) {
      this.pgStore.assertValidApprovalBinding(proposal, approval, nowIso);
      return;
    }
    this.assertValidApprovalBinding(proposal, approval, nowIso);
  }

  public completeExecution(params: {
    readonly proposalId: string;
    readonly approvalId: string;
    readonly jobId: string | null;
    readonly actor: string;
    readonly result: Record<string, unknown>;
    readonly nowIso?: string;
  }): RemediationProposal {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.db.transaction(() => {
      const proposal = this.getProposalById(params.proposalId);
      if (!proposal) {
        throw new RemediationNotFoundError(params.proposalId);
      }
      RemediationStateMachine.assertCanTransition(proposal.status, 'COMPLETED', proposal.id);

      const consumeRes = this.db.prepare(`
        UPDATE remediation_approvals
        SET consumed_at = ?, consumed_by_job_id = ?
        WHERE id = ? AND proposal_id = ? AND consumed_at IS NULL
      `).run(nowIso, params.jobId, params.approvalId, proposal.id);

      if (Number(consumeRes.changes) === 0) {
        throw new SecurityViolationError(
          `Approval '${params.approvalId}' could not be consumed (missing or already consumed).`,
          'APPROVAL_ALREADY_CONSUMED',
          { proposalId: proposal.id, approvalId: params.approvalId }
        );
      }

      const resultJson = JSON.stringify(params.result);
      this.db.prepare(`
        UPDATE memory_remediation_proposals
        SET status = 'COMPLETED',
            result_json = ?,
            completed_at = ?,
            last_error = NULL,
            failure_category = NULL,
            updated_at = ?
        WHERE id = ? AND status = 'EXECUTING'
      `).run(resultJson, nowIso, nowIso, proposal.id);

      this.appendHistoryEvent({
        proposalId: proposal.id,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId,
        fromStatus: 'EXECUTING',
        toStatus: 'COMPLETED',
        actor: params.actor,
        reason: `Completed remediation '${proposal.actionType}'.`,
        details: { approvalId: params.approvalId, jobId: params.jobId, result: params.result },
        nowIso
      });

      return this.getProposalById(proposal.id)!;
    });
  }

  public scheduleRetryExecution(params: {
    readonly proposalId: string;
    readonly actor: string;
    readonly failureCategory: string;
    readonly errorSummary: string;
    readonly nextRetryAt: string;
    readonly nowIso?: string;
  }): RemediationProposal {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.db.transaction(() => {
      const proposal = this.getProposalById(params.proposalId);
      if (!proposal) {
        throw new RemediationNotFoundError(params.proposalId);
      }
      RemediationStateMachine.assertCanTransition(proposal.status, 'RETRYING', proposal.id);

      this.db.prepare(`
        UPDATE memory_remediation_proposals
        SET status = 'RETRYING',
            failure_category = ?,
            last_error = ?,
            next_retry_at = ?,
            updated_at = ?
        WHERE id = ? AND status = 'EXECUTING'
      `).run(params.failureCategory, params.errorSummary, params.nextRetryAt, nowIso, proposal.id);

      this.appendHistoryEvent({
        proposalId: proposal.id,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId,
        fromStatus: 'EXECUTING',
        toStatus: 'RETRYING',
        actor: params.actor,
        reason: params.errorSummary,
        details: { failureCategory: params.failureCategory, nextRetryAt: params.nextRetryAt },
        nowIso
      });

      return this.getProposalById(proposal.id)!;
    });
  }

  public failExecution(params: {
    readonly proposalId: string;
    readonly actor: string;
    readonly failureCategory: string;
    readonly errorSummary: string;
    readonly nowIso?: string;
  }): RemediationProposal {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.db.transaction(() => {
      const proposal = this.getProposalById(params.proposalId);
      if (!proposal) {
        throw new RemediationNotFoundError(params.proposalId);
      }
      if (RemediationStateMachine.isTerminal(proposal.status)) {
        return proposal;
      }
      RemediationStateMachine.assertCanTransition(proposal.status, 'FAILED', proposal.id);

      this.db.prepare(`
        UPDATE memory_remediation_proposals
        SET status = 'FAILED',
            failure_category = ?,
            last_error = ?,
            next_retry_at = NULL,
            completed_at = ?,
            updated_at = ?
        WHERE id = ?
      `).run(params.failureCategory, params.errorSummary, nowIso, nowIso, proposal.id);

      this.appendHistoryEvent({
        proposalId: proposal.id,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId,
        fromStatus: proposal.status,
        toStatus: 'FAILED',
        actor: params.actor,
        reason: params.errorSummary,
        details: { failureCategory: params.failureCategory },
        nowIso
      });

      return this.getProposalById(proposal.id)!;
    });
  }

  public cancelProposal(
    proposalId: string,
    actor: string,
    reason: string = 'Cancelled by caller',
    nowIso: string = new Date().toISOString()
  ): RemediationProposal {
    return this.db.transaction(() => {
      const proposal = this.getProposalById(proposalId);
      if (!proposal) {
        throw new RemediationNotFoundError(proposalId);
      }
      if (proposal.status === 'CANCELLED') {
        return proposal;
      }
      if (RemediationStateMachine.isTerminal(proposal.status)) {
        throw new RemediationConflictError(
          `Cannot cancel remediation proposal '${proposalId}' from terminal status '${proposal.status}'.`,
          proposalId,
          { currentStatus: proposal.status }
        );
      }
      return this.transitionStatus(proposal.id, proposal.status, 'CANCELLED', {
        actor,
        reason,
        nowIso
      });
    });
  }

  public expireStaleProposals(
    nowIso: string = new Date().toISOString(),
    scope?: { readonly scopeType: MemoryScopeType; readonly scopeId: string }
  ): RemediationProposal[] {
    return this.expireStaleProposalsAndApprovals(nowIso, scope).expiredProposals;
  }

  public expireStaleProposalsAndApprovals(
    nowIso: string = new Date().toISOString(),
    scope?: { readonly scopeType: MemoryScopeType; readonly scopeId: string }
  ): { readonly expiredProposals: RemediationProposal[]; readonly expiredApprovalsCount: number } {
    return this.db.transaction(() => {
      const clauses = [
        "status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED', 'RETRYING')",
        'expires_at <= ?'
      ];
      const args: Array<string> = [nowIso];
      if (scope) {
        clauses.push('scope_type = ?', 'scope_id = ?');
        args.push(scope.scopeType, scope.scopeId);
      }

      const rows = this.db.prepare(`
        SELECT * FROM memory_remediation_proposals
        WHERE ${clauses.join(' AND ')}
      `).all(...args) as unknown as RemediationProposalDbRow[];

      const expiredProposals: RemediationProposal[] = [];
      let expiredApprovalsCount = 0;

      for (const row of rows) {
        const updated = this.transitionStatus(row.id, row.status as RemediationStatus, 'EXPIRED', {
          actor: 'SYSTEM',
          reason: `Proposal expired at ${row.expires_at}.`,
          nowIso
        });
        expiredProposals.push(updated);
      }

      // Also expire any unused, unconsumed APPROVED grants whose window elapsed (or whose proposal expired)
      const approvalClauses = [
        "decision = 'APPROVED'",
        'consumed_at IS NULL',
        'expired_at IS NULL',
        '(expires_at <= ? OR proposal_id IN (SELECT id FROM memory_remediation_proposals WHERE status = \'EXPIRED\'))'
      ];
      const approvalArgs: Array<string> = [nowIso, nowIso];
      if (scope) {
        approvalClauses.push('scope_type = ?', 'scope_id = ?');
        approvalArgs.push(scope.scopeType, scope.scopeId);
      }
      const appRes = this.db.prepare(`
        UPDATE remediation_approvals
        SET expired_at = ?
        WHERE ${approvalClauses.join(' AND ')}
      `).run(...approvalArgs);
      expiredApprovalsCount = Number(appRes.changes);

      return { expiredProposals, expiredApprovalsCount };
    });
  }

  /**
   * Detects abandoned EXECUTING proposals whose job failed/cancelled or lost its lease,
   * transitioning retryable ones back to RETRYING and exhausted ones to FAILED.
   */
  public recoverAbandonedExecutions(params: {
    readonly scopeType: MemoryScopeType;
    readonly scopeId: string;
    readonly staleBeforeIso: string;
    readonly nowIso?: string;
  }): RemediationProposal[] {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.db.transaction(() => {
      const candidates = this.db.prepare(`
        SELECT p.* FROM memory_remediation_proposals p
        LEFT JOIN background_jobs j ON p.background_job_id = j.id
        WHERE p.scope_type = ?
          AND p.scope_id = ?
          AND p.status = 'EXECUTING'
          AND p.updated_at <= ?
          AND (
            p.background_job_id IS NULL
            OR j.status IN ('FAILED', 'CANCELLED')
            OR (j.status = 'RUNNING' AND (j.lease_expires_at IS NULL OR j.lease_expires_at <= ?))
            OR (j.status = 'RETRYING')
          )
      `).all(
        params.scopeType,
        params.scopeId,
        params.staleBeforeIso,
        nowIso
      ) as unknown as RemediationProposalDbRow[];

      const recovered: RemediationProposal[] = [];
      for (const row of candidates) {
        if (row.attempt_count <= row.max_retries) {
          this.db.prepare(`
            UPDATE memory_remediation_proposals
            SET status = 'RETRYING',
                failure_category = 'CRASH_INTERRUPTED',
                last_error = 'Abandoned EXECUTING remediation detected during maintenance sweep.',
                next_retry_at = ?,
                updated_at = ?
            WHERE id = ? AND status = 'EXECUTING'
          `).run(nowIso, nowIso, row.id);
          this.appendHistoryEvent({
            proposalId: row.id,
            scopeType: row.scope_type as MemoryScopeType,
            scopeId: row.scope_id,
            fromStatus: 'EXECUTING',
            toStatus: 'RETRYING',
            actor: 'SYSTEM',
            reason: 'Abandoned execution recovered for retry.',
            nowIso
          });
          recovered.push(this.getProposalById(row.id)!);
        } else {
          this.db.prepare(`
            UPDATE memory_remediation_proposals
            SET status = 'FAILED',
                failure_category = 'CRASH_INTERRUPTED',
                last_error = 'Abandoned EXECUTING remediation exceeded retry limit.',
                completed_at = COALESCE(completed_at, ?),
                updated_at = ?
            WHERE id = ? AND status = 'EXECUTING'
          `).run(nowIso, nowIso, row.id);
          this.appendHistoryEvent({
            proposalId: row.id,
            scopeType: row.scope_type as MemoryScopeType,
            scopeId: row.scope_id,
            fromStatus: 'EXECUTING',
            toStatus: 'FAILED',
            actor: 'SYSTEM',
            reason: 'Abandoned execution exceeded retry limit.',
            nowIso
          });
          recovered.push(this.getProposalById(row.id)!);
        }
      }
      return recovered;
    });
  }

  public countActivePendingProposals(scopeType: MemoryScopeType, scopeId: string): number {
    const row = this.db.prepare(`
      SELECT COUNT(*) AS cnt FROM memory_remediation_proposals
      WHERE scope_type = ? AND scope_id = ?
        AND status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL')
    `).get(scopeType, scopeId) as { cnt: number };
    return row.cnt;
  }

  public createScanRun(params: {
    readonly id?: string;
    readonly scheduleId?: string | null;
    readonly occurrenceId?: string | null;
    readonly backgroundJobId?: string | null;
    readonly scopeType: MemoryScopeType;
    readonly scopeId: string;
    readonly trigger: 'MANUAL' | 'SCHEDULED';
    readonly requestedBy: string;
    readonly workerId?: string | null;
    readonly fencingToken?: number | null;
    readonly startedAt?: string;
  }): ProactiveScanRun {
    const id = params.id ?? randomUUID();
    const nowIso = params.startedAt ?? new Date().toISOString();
    this.db.prepare(`
      INSERT INTO proactive_scan_runs (
        id, schedule_id, occurrence_id, background_job_id,
        scope_type, scope_id, trigger, status, requested_by,
        worker_id, fencing_token,
        scanned_memories_count, findings_count, findings_by_category_json,
        proposals_created_count, proposals_deduplicated_count, partial_failure_count,
        errors_json, findings_json, report_id,
        started_at, completed_at, duration_ms, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'RUNNING', ?, ?, ?, 0, 0, '{}', 0, 0, 0, '[]', '[]', NULL, ?, NULL, NULL, ?, ?)
    `).run(
      id,
      params.scheduleId ?? null,
      params.occurrenceId ?? null,
      params.backgroundJobId ?? null,
      params.scopeType,
      params.scopeId,
      params.trigger,
      params.requestedBy,
      params.workerId ?? null,
      params.fencingToken ?? null,
      nowIso,
      nowIso,
      nowIso
    );
    return this.getScanRunById(id)!;
  }

  public finalizeScanRun(params: {
    readonly scanRunId: string;
    readonly status: Exclude<ProactiveScanRunStatus, 'RUNNING'>;
    readonly scannedMemoriesCount: number;
    readonly findingsCount: number;
    readonly findingsByCategory: Record<string, number>;
    readonly proposalsCreatedCount: number;
    readonly proposalsDeduplicatedCount: number;
    readonly partialFailureCount: number;
    readonly errors: readonly string[];
    readonly findings: readonly ProactiveScanFindingRecord[];
    readonly reportId: string | null;
    readonly completedAt: string;
    readonly durationMs: number;
  }): ProactiveScanRun {
    const res = this.db.prepare(`
      UPDATE proactive_scan_runs
      SET status = ?,
          scanned_memories_count = ?,
          findings_count = ?,
          findings_by_category_json = ?,
          proposals_created_count = ?,
          proposals_deduplicated_count = ?,
          partial_failure_count = ?,
          errors_json = ?,
          findings_json = ?,
          report_id = ?,
          completed_at = ?,
          duration_ms = ?,
          updated_at = ?
      WHERE id = ?
    `).run(
      params.status,
      params.scannedMemoriesCount,
      params.findingsCount,
      JSON.stringify(params.findingsByCategory),
      params.proposalsCreatedCount,
      params.proposalsDeduplicatedCount,
      params.partialFailureCount,
      JSON.stringify(params.errors),
      JSON.stringify(params.findings),
      params.reportId,
      params.completedAt,
      Math.max(0, Math.round(params.durationMs)),
      params.completedAt,
      params.scanRunId
    );
    if (Number(res.changes) === 0) {
      throw new RemediationNotFoundError(params.scanRunId);
    }
    return this.getScanRunById(params.scanRunId)!;
  }

  public getScanRunById(id: string): ProactiveScanRun | null {
    const row = this.db.prepare('SELECT * FROM proactive_scan_runs WHERE id = ?').get(id) as
      | ProactiveScanRunDbRow
      | undefined;
    return row ? this.mapScanRunRow(row) : null;
  }

  public listScanRuns(filter: ListProactiveScanRunsFilter = {}): ProactiveScanRun[] {
    const limit = Math.min(200, Math.max(1, filter.limit ?? 50));
    const offset = Math.max(0, filter.offset ?? 0);
    const clauses: string[] = [];
    const args: Array<string | number> = [];

    if (filter.scopeType) {
      clauses.push('scope_type = ?');
      args.push(filter.scopeType);
    }
    if (filter.scopeId) {
      clauses.push('scope_id = ?');
      args.push(filter.scopeId);
    }
    if (filter.scheduleId) {
      clauses.push('schedule_id = ?');
      args.push(filter.scheduleId);
    }
    if (filter.status) {
      clauses.push('status = ?');
      args.push(filter.status);
    }
    if (filter.trigger) {
      clauses.push('trigger = ?');
      args.push(filter.trigger);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db.prepare(`
      SELECT * FROM proactive_scan_runs ${where} ORDER BY started_at DESC, rowid DESC LIMIT ? OFFSET ?
    `).all(...args, limit, offset) as unknown as ProactiveScanRunDbRow[];
    return rows.map((r) => this.mapScanRunRow(r));
  }

  public getApprovalPolicy(scopeType: MemoryScopeType, scopeId: string): RemediationApprovalPolicy {
    const row = this.db.prepare(`
      SELECT * FROM remediation_approval_policies WHERE scope_type = ? AND scope_id = ? LIMIT 1
    `).get(scopeType, scopeId) as unknown as RemediationPolicyDbRow | undefined;

    if (row) {
      return this.mapPolicyRow(row);
    }

    const epochIso = '1970-01-01T00:00:00.000Z';
    return {
      scopeType,
      scopeId,
      approvalExpirationMs: DEFAULT_APPROVAL_EXPIRATION_MS,
      authorizedApproverRoles: ['ADMIN'],
      requireReasonOnApprove: false,
      requireReasonOnReject: false,
      maxPendingProposals: 200,
      maxProposalsPerScan: 50,
      maxFindingsPerScan: 100,
      maxBatchApproveSize: 25,
      leaseCleanupRetentionMs: DEFAULT_LEASE_CLEANUP_RETENTION_MS,
      updatedBy: 'SYSTEM_DEFAULT',
      reason: null,
      createdAt: epochIso,
      updatedAt: epochIso
    };
  }

  public upsertApprovalPolicy(params: {
    readonly scopeType: MemoryScopeType;
    readonly scopeId: string;
    readonly updates: UpdateRemediationPolicyInput;
    readonly changedBy: string;
    readonly nowIso?: string;
  }): { readonly policy: RemediationApprovalPolicy; readonly event: RemediationPolicyEvent } {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.db.transaction(() => {
      const existingRow = this.db.prepare(`
        SELECT * FROM remediation_approval_policies WHERE scope_type = ? AND scope_id = ? LIMIT 1
      `).get(params.scopeType, params.scopeId) as unknown as RemediationPolicyDbRow | undefined;

      const previousPolicy = existingRow ? this.mapPolicyRow(existingRow) : null;
      const base = this.getApprovalPolicy(params.scopeType, params.scopeId);

      const next: RemediationApprovalPolicy = {
        scopeType: params.scopeType,
        scopeId: params.scopeId,
        approvalExpirationMs: params.updates.approvalExpirationMs ?? base.approvalExpirationMs,
        authorizedApproverRoles: params.updates.authorizedApproverRoles
          ? [...params.updates.authorizedApproverRoles]
          : [...base.authorizedApproverRoles],
        requireReasonOnApprove: params.updates.requireReasonOnApprove ?? base.requireReasonOnApprove,
        requireReasonOnReject: params.updates.requireReasonOnReject ?? base.requireReasonOnReject,
        maxPendingProposals: params.updates.maxPendingProposals ?? base.maxPendingProposals,
        maxProposalsPerScan: params.updates.maxProposalsPerScan ?? base.maxProposalsPerScan,
        maxFindingsPerScan: params.updates.maxFindingsPerScan ?? base.maxFindingsPerScan,
        maxBatchApproveSize: params.updates.maxBatchApproveSize ?? base.maxBatchApproveSize,
        leaseCleanupRetentionMs: params.updates.leaseCleanupRetentionMs ?? base.leaseCleanupRetentionMs,
        updatedBy: params.changedBy,
        reason: params.updates.reason ?? null,
        createdAt: previousPolicy ? previousPolicy.createdAt : nowIso,
        updatedAt: nowIso
      };

      this.db.prepare(`
        INSERT INTO remediation_approval_policies (
          scope_type, scope_id, approval_expiration_ms, authorized_approver_roles_json,
          require_reason_on_approve, require_reason_on_reject,
          max_pending_proposals, max_proposals_per_scan, max_findings_per_scan,
          max_batch_approve_size, lease_cleanup_retention_ms,
          updated_by, reason, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (scope_type, scope_id) DO UPDATE SET
          approval_expiration_ms = excluded.approval_expiration_ms,
          authorized_approver_roles_json = excluded.authorized_approver_roles_json,
          require_reason_on_approve = excluded.require_reason_on_approve,
          require_reason_on_reject = excluded.require_reason_on_reject,
          max_pending_proposals = excluded.max_pending_proposals,
          max_proposals_per_scan = excluded.max_proposals_per_scan,
          max_findings_per_scan = excluded.max_findings_per_scan,
          max_batch_approve_size = excluded.max_batch_approve_size,
          lease_cleanup_retention_ms = excluded.lease_cleanup_retention_ms,
          updated_by = excluded.updated_by,
          reason = excluded.reason,
          updated_at = excluded.updated_at
      `).run(
        next.scopeType,
        next.scopeId,
        next.approvalExpirationMs,
        JSON.stringify(next.authorizedApproverRoles),
        next.requireReasonOnApprove ? 1 : 0,
        next.requireReasonOnReject ? 1 : 0,
        next.maxPendingProposals,
        next.maxProposalsPerScan,
        next.maxFindingsPerScan,
        next.maxBatchApproveSize,
        next.leaseCleanupRetentionMs,
        next.updatedBy,
        next.reason,
        next.createdAt,
        next.updatedAt
      );

      const eventId = randomUUID();
      this.db.prepare(`
        INSERT INTO remediation_policy_events (
          id, scope_type, scope_id, changed_by, reason, previous_policy_json, new_policy_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        eventId,
        next.scopeType,
        next.scopeId,
        params.changedBy,
        params.updates.reason ?? null,
        previousPolicy ? JSON.stringify(previousPolicy) : null,
        JSON.stringify(next),
        nowIso
      );

      const eventRow = this.db.prepare('SELECT * FROM remediation_policy_events WHERE id = ?').get(eventId) as unknown as
        | RemediationPolicyEventDbRow;

      return {
        policy: next,
        event: this.mapPolicyEventRow(eventRow)
      };
    });
  }

  public listApprovalPolicyHistory(
    scopeType: MemoryScopeType,
    scopeId: string,
    limit: number = 50,
    offset: number = 0
  ): RemediationPolicyEvent[] {
    const safeLimit = Math.min(200, Math.max(1, limit));
    const safeOffset = Math.max(0, offset);
    const rows = this.db.prepare(`
      SELECT * FROM remediation_policy_events
      WHERE scope_type = ? AND scope_id = ?
      ORDER BY created_at DESC, rowid DESC
      LIMIT ? OFFSET ?
    `).all(scopeType, scopeId, safeLimit, safeOffset) as unknown as RemediationPolicyEventDbRow[];
    return rows.map((r) => this.mapPolicyEventRow(r));
  }

  public createMaintenanceRun(params: {
    readonly id?: string;
    readonly scheduleId?: string | null;
    readonly backgroundJobId?: string | null;
    readonly scopeType: MemoryScopeType;
    readonly scopeId: string;
    readonly status: 'COMPLETED' | 'PARTIAL' | 'FAILED';
    readonly workerId?: string | null;
    readonly fencingToken?: number | null;
    readonly expiredProposalsCount: number;
    readonly expiredApprovalsCount: number;
    readonly abandonedExecutionsRecoveredCount: number;
    readonly retriedJobsCount: number;
    readonly permanentlyFailedJobsCount: number;
    readonly cleanedLeasesCount: number;
    readonly errors: readonly string[];
    readonly startedAt: string;
    readonly completedAt: string;
    readonly durationMs: number;
  }): RemediationMaintenanceRun {
    const id = params.id ?? randomUUID();
    this.db.prepare(`
      INSERT INTO remediation_maintenance_runs (
        id, schedule_id, background_job_id, scope_type, scope_id,
        status, worker_id, fencing_token,
        expired_proposals_count, expired_approvals_count,
        abandoned_executions_recovered_count, retried_jobs_count,
        permanently_failed_jobs_count, cleaned_leases_count,
        errors_json, started_at, completed_at, duration_ms, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      params.scheduleId ?? null,
      params.backgroundJobId ?? null,
      params.scopeType,
      params.scopeId,
      params.status,
      params.workerId ?? null,
      params.fencingToken ?? null,
      params.expiredProposalsCount,
      params.expiredApprovalsCount,
      params.abandonedExecutionsRecoveredCount,
      params.retriedJobsCount,
      params.permanentlyFailedJobsCount,
      params.cleanedLeasesCount,
      JSON.stringify(params.errors),
      params.startedAt,
      params.completedAt,
      Math.max(0, Math.round(params.durationMs)),
      params.completedAt
    );

    const row = this.db.prepare('SELECT * FROM remediation_maintenance_runs WHERE id = ?').get(id) as unknown as
      | RemediationMaintenanceRunDbRow;
    return this.mapMaintenanceRunRow(row);
  }

  public listMaintenanceRuns(filter: ListRemediationMaintenanceRunsFilter = {}): RemediationMaintenanceRun[] {
    const limit = Math.min(200, Math.max(1, filter.limit ?? 50));
    const offset = Math.max(0, filter.offset ?? 0);
    const clauses: string[] = [];
    const args: Array<string | number> = [];

    if (filter.scopeType) {
      clauses.push('scope_type = ?');
      args.push(filter.scopeType);
    }
    if (filter.scopeId) {
      clauses.push('scope_id = ?');
      args.push(filter.scopeId);
    }
    if (filter.scheduleId) {
      clauses.push('schedule_id = ?');
      args.push(filter.scheduleId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db.prepare(`
      SELECT * FROM remediation_maintenance_runs ${where} ORDER BY started_at DESC, rowid DESC LIMIT ? OFFSET ?
    `).all(...args, limit, offset) as unknown as RemediationMaintenanceRunDbRow[];
    return rows.map((r) => this.mapMaintenanceRunRow(r));
  }

  public getMetrics(scopeType: MemoryScopeType, scopeId: string): RemediationMetricsSummary {
    const scanAgg = this.db.prepare(`
      SELECT
        COUNT(*) AS total_scans,
        SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END) AS successful_scans,
        SUM(CASE WHEN status = 'PARTIAL' THEN 1 ELSE 0 END) AS partial_scans,
        SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_scans,
        COALESCE(AVG(duration_ms), 0) AS avg_duration_ms,
        COALESCE(SUM(proposals_created_count), 0) AS proposals_created,
        COALESCE(SUM(proposals_deduplicated_count), 0) AS proposals_deduplicated
      FROM proactive_scan_runs
      WHERE scope_type = ? AND scope_id = ?
    `).get(scopeType, scopeId) as {
      total_scans: number;
      successful_scans: number | null;
      partial_scans: number | null;
      failed_scans: number | null;
      avg_duration_ms: number;
      proposals_created: number;
      proposals_deduplicated: number;
    };

    const scanCategoryRows = this.db.prepare(`
      SELECT findings_by_category_json FROM proactive_scan_runs WHERE scope_type = ? AND scope_id = ?
    `).all(scopeType, scopeId) as Array<{ findings_by_category_json: string }>;
    const findingsByCategory: Record<string, number> = {};
    for (const r of scanCategoryRows) {
      try {
        const parsed = JSON.parse(r.findings_by_category_json) as Record<string, unknown>;
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v === 'number' && Number.isFinite(v)) {
            findingsByCategory[k] = (findingsByCategory[k] ?? 0) + v;
          }
        }
      } catch {
        // ignore malformed json
      }
    }

    const propAgg = this.db.prepare(`
      SELECT
        SUM(CASE WHEN status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL') THEN 1 ELSE 0 END) AS pending_approvals,
        SUM(CASE WHEN status = 'EXPIRED' THEN 1 ELSE 0 END) AS expired_proposals,
        SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END) AS completed_remediations,
        SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_remediations,
        COALESCE(SUM(attempt_count), 0) AS total_attempts
      FROM memory_remediation_proposals
      WHERE scope_type = ? AND scope_id = ?
    `).get(scopeType, scopeId) as {
      pending_approvals: number | null;
      expired_proposals: number | null;
      completed_remediations: number | null;
      failed_remediations: number | null;
      total_attempts: number;
    };

    const retryEvents = this.db.prepare(`
      SELECT COUNT(*) AS cnt FROM memory_remediation_events
      WHERE scope_type = ? AND scope_id = ? AND to_status = 'RETRYING'
    `).get(scopeType, scopeId) as { cnt: number };

    const leaseLossRow = this.db.prepare(`
      SELECT COUNT(*) AS cnt FROM audit_events a
      LEFT JOIN tasks t ON a.task_id = t.id
      WHERE a.event_type IN ('WORKER_LEASE_FENCING_REJECTED', 'WORKER_LEASE_EXPIRED')
        AND (
          json_extract(a.details_json, '$.scopeType') = ?
          AND json_extract(a.details_json, '$.scopeId') = ?
        )
    `).get(scopeType, scopeId) as { cnt: number };

    const maintRow = this.db.prepare(`
      SELECT COUNT(*) AS cnt FROM remediation_maintenance_runs WHERE scope_type = ? AND scope_id = ?
    `).get(scopeType, scopeId) as { cnt: number };

    return {
      scopeType,
      scopeId,
      totalScansExecuted: scanAgg.total_scans ?? 0,
      successfulScans: scanAgg.successful_scans ?? 0,
      partialScans: scanAgg.partial_scans ?? 0,
      failedScans: scanAgg.failed_scans ?? 0,
      averageScanDurationMs: Math.round(scanAgg.avg_duration_ms ?? 0),
      findingsByCategory,
      proposalsCreated: scanAgg.proposals_created ?? 0,
      proposalsDeduplicated: scanAgg.proposals_deduplicated ?? 0,
      pendingApprovals: propAgg.pending_approvals ?? 0,
      expiredProposals: propAgg.expired_proposals ?? 0,
      completedRemediations: propAgg.completed_remediations ?? 0,
      failedRemediations: propAgg.failed_remediations ?? 0,
      totalRetries: retryEvents.cnt ?? 0,
      leaseLosses: leaseLossRow.cnt ?? 0,
      maintenanceRuns: maintRow.cnt ?? 0
    };
  }

  public transitionStatus(
    proposalId: string,
    expectedFrom: RemediationStatus,
    toStatus: RemediationStatus,
    opts: {
      readonly actor: string;
      readonly reason?: string;
      readonly details?: Record<string, unknown>;
      readonly nowIso?: string;
    }
  ): RemediationProposal {
    const nowIso = opts.nowIso ?? new Date().toISOString();
    RemediationStateMachine.assertCanTransition(expectedFrom, toStatus, proposalId);

    const terminalSet = RemediationStateMachine.isTerminal(toStatus);
    const res = this.db.prepare(`
      UPDATE memory_remediation_proposals
      SET status = ?,
          completed_at = CASE WHEN ? = 1 THEN COALESCE(completed_at, ?) ELSE completed_at END,
          updated_at = ?
      WHERE id = ? AND status = ?
    `).run(toStatus, terminalSet ? 1 : 0, nowIso, nowIso, proposalId, expectedFrom);

    if (Number(res.changes) === 0) {
      throw new RemediationConflictError(
        `Failed to transition remediation proposal '${proposalId}' from '${expectedFrom}' to '${toStatus}'.`,
        proposalId
      );
    }

    const updated = this.getProposalById(proposalId)!;
    this.appendHistoryEvent({
      proposalId,
      scopeType: updated.scopeType,
      scopeId: updated.scopeId,
      fromStatus: expectedFrom,
      toStatus,
      actor: opts.actor,
      reason: opts.reason,
      details: opts.details,
      nowIso
    });
    return updated;
  }

  private recomputeDigestForProposal(proposal: RemediationProposal): string {
    const rawRow = this.db.prepare(
      'SELECT action_payload_json FROM memory_remediation_proposals WHERE id = ?'
    ).get(proposal.id) as { action_payload_json: string } | undefined;

    return computeProposalDigest({
      id: proposal.id,
      scopeType: proposal.scopeType,
      scopeId: proposal.scopeId,
      findingType: proposal.findingType,
      actionType: proposal.actionType,
      targetMemoryId: proposal.targetMemoryId,
      targetStatusAtProposal: proposal.targetStatusAtProposal,
      targetVersion: proposal.targetVersion,
      targetContentHash: proposal.targetContentHash,
      claimId: proposal.claimId,
      evidenceId: proposal.evidenceId,
      actionPayloadJson: rawRow?.action_payload_json ?? (canonicalJsonStringify(proposal.actionPayload) ?? '{}'),
      evidenceSnapshotHash: proposal.evidenceSnapshotHash,
      requiresApproval: proposal.requiresApproval
    });
  }

  private appendHistoryEvent(params: {
    readonly proposalId: string;
    readonly scopeType: MemoryScopeType;
    readonly scopeId: string;
    readonly fromStatus: RemediationStatus | null;
    readonly toStatus: RemediationStatus;
    readonly actor: string;
    readonly reason?: string;
    readonly details?: Record<string, unknown>;
    readonly nowIso: string;
  }): void {
    this.db.prepare(`
      INSERT INTO memory_remediation_events (
        id, proposal_id, scope_type, scope_id, from_status, to_status,
        actor, reason, details_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      randomUUID(),
      params.proposalId,
      params.scopeType,
      params.scopeId,
      params.fromStatus,
      params.toStatus,
      params.actor,
      params.reason ?? null,
      JSON.stringify(params.details ?? {}),
      params.nowIso
    );
  }

  private mapProposalRow(row: RemediationProposalDbRow): RemediationProposal {
    return {
      id: row.id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      findingType: row.finding_type as RemediationFindingType,
      actionType: row.action_type as RemediationActionType,
      status: row.status as RemediationStatus,
      targetMemoryId: row.target_memory_id,
      targetKey: row.target_key,
      targetStatusAtProposal: row.target_status_at_proposal as MemoryStatus,
      targetVersion: row.target_version,
      targetContentHash: row.target_content_hash,
      claimId: row.claim_id,
      evidenceId: row.evidence_id,
      reportId: row.report_id,
      scheduleId: row.schedule_id,
      scanRunId: row.scan_run_id ?? null,
      backgroundJobId: row.background_job_id,
      dedupKey: row.dedup_key,
      reason: row.reason,
      severity: row.severity as RemediationProposal['severity'],
      actionPayload: JSON.parse(row.action_payload_json) as RemediationActionPayload,
      evidenceSnapshotJson: row.evidence_snapshot_json,
      evidenceSnapshotHash: row.evidence_snapshot_hash,
      proposalDigest: row.proposal_digest,
      requiresApproval: Boolean(row.requires_approval),
      createdBy: row.created_by,
      ownerPrincipalId: row.owner_principal_id,
      attemptCount: row.attempt_count,
      maxRetries: row.max_retries,
      nextRetryAt: row.next_retry_at,
      lastError: row.last_error,
      failureCategory: row.failure_category,
      resultJson: row.result_json,
      detectedAt: row.detected_at,
      proposedAt: row.proposed_at,
      expiresAt: row.expires_at,
      completedAt: row.completed_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    };
  }

  private mapApprovalRow(row: RemediationApprovalDbRow): RemediationApprovalRecord {
    return {
      id: row.id,
      proposalId: row.proposal_id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      decision: row.decision as 'APPROVED' | 'REJECTED',
      decidedBy: row.decided_by,
      decidedAt: row.decided_at,
      expiresAt: row.expires_at,
      boundProposalDigest: row.bound_proposal_digest,
      boundActionType: row.bound_action_type as RemediationActionType,
      boundTargetMemoryId: row.bound_target_memory_id,
      boundTargetVersion: row.bound_target_version,
      boundTargetContentHash: row.bound_target_content_hash,
      boundEvidenceSnapshotHash: row.bound_evidence_snapshot_hash,
      approvalSignature: row.approval_signature,
      reason: row.reason,
      consumedAt: row.consumed_at,
      consumedByJobId: row.consumed_by_job_id,
      expiredAt: row.expired_at ?? null
    };
  }

  private mapScanRunRow(row: ProactiveScanRunDbRow): ProactiveScanRun {
    return {
      id: row.id,
      scheduleId: row.schedule_id,
      occurrenceId: row.occurrence_id,
      backgroundJobId: row.background_job_id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      trigger: row.trigger as 'MANUAL' | 'SCHEDULED',
      status: row.status as ProactiveScanRunStatus,
      requestedBy: row.requested_by,
      workerId: row.worker_id,
      fencingToken: row.fencing_token,
      scannedMemoriesCount: row.scanned_memories_count,
      findingsCount: row.findings_count,
      findingsByCategory: JSON.parse(row.findings_by_category_json) as Record<string, number>,
      proposalsCreatedCount: row.proposals_created_count,
      proposalsDeduplicatedCount: row.proposals_deduplicated_count,
      partialFailureCount: row.partial_failure_count,
      errors: JSON.parse(row.errors_json) as string[],
      findings: JSON.parse(row.findings_json) as ProactiveScanFindingRecord[],
      reportId: row.report_id,
      startedAt: row.started_at,
      completedAt: row.completed_at,
      durationMs: row.duration_ms,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    };
  }

  private mapPolicyRow(row: RemediationPolicyDbRow): RemediationApprovalPolicy {
    return {
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      approvalExpirationMs: row.approval_expiration_ms,
      authorizedApproverRoles: JSON.parse(row.authorized_approver_roles_json) as RemediationApproverRole[],
      requireReasonOnApprove: Boolean(row.require_reason_on_approve),
      requireReasonOnReject: Boolean(row.require_reason_on_reject),
      maxPendingProposals: row.max_pending_proposals,
      maxProposalsPerScan: row.max_proposals_per_scan,
      maxFindingsPerScan: row.max_findings_per_scan,
      maxBatchApproveSize: row.max_batch_approve_size,
      leaseCleanupRetentionMs: row.lease_cleanup_retention_ms,
      updatedBy: row.updated_by,
      reason: row.reason,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    };
  }

  private mapPolicyEventRow(row: RemediationPolicyEventDbRow): RemediationPolicyEvent {
    return {
      id: row.id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      changedBy: row.changed_by,
      reason: row.reason,
      previousPolicy: row.previous_policy_json
        ? (JSON.parse(row.previous_policy_json) as RemediationApprovalPolicy)
        : null,
      newPolicy: JSON.parse(row.new_policy_json) as RemediationApprovalPolicy,
      createdAt: row.created_at
    };
  }

  private mapMaintenanceRunRow(row: RemediationMaintenanceRunDbRow): RemediationMaintenanceRun {
    return {
      id: row.id,
      scheduleId: row.schedule_id,
      backgroundJobId: row.background_job_id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      status: row.status as 'COMPLETED' | 'PARTIAL' | 'FAILED',
      workerId: row.worker_id,
      fencingToken: row.fencing_token,
      expiredProposalsCount: row.expired_proposals_count,
      expiredApprovalsCount: row.expired_approvals_count,
      abandonedExecutionsRecoveredCount: row.abandoned_executions_recovered_count,
      retriedJobsCount: row.retried_jobs_count,
      permanentlyFailedJobsCount: row.permanently_failed_jobs_count,
      cleanedLeasesCount: row.cleaned_leases_count,
      errors: JSON.parse(row.errors_json) as string[],
      startedAt: row.started_at,
      completedAt: row.completed_at,
      durationMs: row.duration_ms,
      createdAt: row.created_at
    };
  }

  private mapEventRow(row: RemediationEventDbRow): RemediationHistoryEvent {
    return {
      id: row.id,
      proposalId: row.proposal_id,
      scopeType: row.scope_type as MemoryScopeType,
      scopeId: row.scope_id,
      fromStatus: row.from_status as RemediationStatus | null,
      toStatus: row.to_status as RemediationStatus,
      actor: row.actor,
      reason: row.reason,
      details: JSON.parse(row.details_json) as Record<string, unknown>,
      createdAt: row.created_at
    };
  }

  public async createProposalAsync(
    params: PersistRemediationProposalParams
  ): Promise<{ readonly proposal: RemediationProposal; readonly deduplicated: boolean }> {
    if (this.pgStore) {
      return this.pgStore.createProposal(params);
    }
    return this.createProposal(params);
  }

  public async getProposalByIdAsync(id: string): Promise<RemediationProposal | null> {
    if (this.pgStore) {
      return this.pgStore.getProposalById(id);
    }
    return this.getProposalById(id);
  }

  public async listProposalsAsync(filter: ListRemediationsFilter = {}): Promise<RemediationProposal[]> {
    if (this.pgStore) {
      return this.pgStore.listProposals(filter);
    }
    return this.listProposals(filter);
  }

  public async getApprovalByProposalIdAsync(proposalId: string): Promise<RemediationApprovalRecord | null> {
    if (this.pgStore) {
      return this.pgStore.getApprovalByProposalId(proposalId);
    }
    return this.getApprovalByProposalId(proposalId);
  }

  public async listHistoryEventsAsync(proposalId: string): Promise<RemediationHistoryEvent[]> {
    if (this.pgStore) {
      return this.pgStore.listHistoryEvents(proposalId);
    }
    return this.listHistoryEvents(proposalId);
  }

  public async recordApprovalDecisionAsync(
    params: Parameters<RemediationRepository['recordApprovalDecision']>[0]
  ): Promise<{ readonly proposal: RemediationProposal; readonly approval: RemediationApprovalRecord }> {
    if (this.pgStore) {
      return this.pgStore.recordApprovalDecision(params);
    }
    return this.recordApprovalDecision(params);
  }

  public async linkBackgroundJobAsync(
    proposalId: string,
    backgroundJobId: string,
    nowIso: string = new Date().toISOString()
  ): Promise<void> {
    if (this.pgStore) {
      return this.pgStore.linkBackgroundJob(proposalId, backgroundJobId, nowIso);
    }
    this.linkBackgroundJob(proposalId, backgroundJobId, nowIso);
  }

  public async verifyAndBeginExecutionAsync(
    proposalId: string,
    actor: string,
    nowIso: string = new Date().toISOString()
  ): Promise<{ readonly proposal: RemediationProposal; readonly approval: RemediationApprovalRecord }> {
    if (this.pgStore) {
      return this.pgStore.verifyAndBeginExecution(proposalId, actor, nowIso);
    }
    return this.verifyAndBeginExecution(proposalId, actor, nowIso);
  }

  public async completeExecutionAsync(
    params: Parameters<RemediationRepository['completeExecution']>[0]
  ): Promise<RemediationProposal> {
    if (this.pgStore) {
      return this.pgStore.completeExecution(params);
    }
    return this.completeExecution(params);
  }

  public async scheduleRetryExecutionAsync(
    params: Parameters<RemediationRepository['scheduleRetryExecution']>[0]
  ): Promise<RemediationProposal> {
    if (this.pgStore) {
      return this.pgStore.scheduleRetryExecution(params);
    }
    return this.scheduleRetryExecution(params);
  }

  public async failExecutionAsync(
    params: Parameters<RemediationRepository['failExecution']>[0]
  ): Promise<RemediationProposal> {
    if (this.pgStore) {
      return this.pgStore.failExecution(params);
    }
    return this.failExecution(params);
  }

  public async cancelProposalAsync(
    proposalId: string,
    actor: string,
    reason: string = 'Cancelled by caller',
    nowIso: string = new Date().toISOString()
  ): Promise<RemediationProposal> {
    if (this.pgStore) {
      return this.pgStore.cancelProposal(proposalId, actor, reason, nowIso);
    }
    return this.cancelProposal(proposalId, actor, reason, nowIso);
  }

  public async expireStaleProposalsAsync(
    nowIso: string = new Date().toISOString(),
    scope?: { readonly scopeType: MemoryScopeType; readonly scopeId: string }
  ): Promise<RemediationProposal[]> {
    if (this.pgStore) {
      return this.pgStore.expireStaleProposals(nowIso, scope);
    }
    return this.expireStaleProposals(nowIso, scope);
  }

  public async expireStaleProposalsAndApprovalsAsync(
    nowIso: string = new Date().toISOString(),
    scope?: { readonly scopeType: MemoryScopeType; readonly scopeId: string }
  ): Promise<{ readonly expiredProposals: RemediationProposal[]; readonly expiredApprovalsCount: number }> {
    if (this.pgStore) {
      return this.pgStore.expireStaleProposalsAndApprovals(nowIso, scope);
    }
    return this.expireStaleProposalsAndApprovals(nowIso, scope);
  }

  public async recoverAbandonedExecutionsAsync(
    params: Parameters<RemediationRepository['recoverAbandonedExecutions']>[0]
  ): Promise<RemediationProposal[]> {
    if (this.pgStore) {
      return this.pgStore.recoverAbandonedExecutions(params);
    }
    return this.recoverAbandonedExecutions(params);
  }

  public async countActivePendingProposalsAsync(scopeType: MemoryScopeType, scopeId: string): Promise<number> {
    if (this.pgStore) {
      return this.pgStore.countActivePendingProposals(scopeType, scopeId);
    }
    return this.countActivePendingProposals(scopeType, scopeId);
  }

  public async createScanRunAsync(
    params: Parameters<RemediationRepository['createScanRun']>[0]
  ): Promise<ProactiveScanRun> {
    if (this.pgStore) {
      return this.pgStore.createScanRun(params);
    }
    return this.createScanRun(params);
  }

  public async finalizeScanRunAsync(
    params: Parameters<RemediationRepository['finalizeScanRun']>[0]
  ): Promise<ProactiveScanRun> {
    if (this.pgStore) {
      return this.pgStore.finalizeScanRun(params);
    }
    return this.finalizeScanRun(params);
  }

  public async getScanRunByIdAsync(id: string): Promise<ProactiveScanRun | null> {
    if (this.pgStore) {
      return this.pgStore.getScanRunById(id);
    }
    return this.getScanRunById(id);
  }

  public async listScanRunsAsync(filter: ListProactiveScanRunsFilter = {}): Promise<ProactiveScanRun[]> {
    if (this.pgStore) {
      return this.pgStore.listScanRuns(filter);
    }
    return this.listScanRuns(filter);
  }

  public async getApprovalPolicyAsync(
    scopeType: MemoryScopeType,
    scopeId: string
  ): Promise<RemediationApprovalPolicy> {
    if (this.pgStore) {
      return this.pgStore.getApprovalPolicy(scopeType, scopeId);
    }
    return this.getApprovalPolicy(scopeType, scopeId);
  }

  public async upsertApprovalPolicyAsync(
    params: Parameters<RemediationRepository['upsertApprovalPolicy']>[0]
  ): Promise<{ readonly policy: RemediationApprovalPolicy; readonly event: RemediationPolicyEvent }> {
    if (this.pgStore) {
      return this.pgStore.upsertApprovalPolicy(params);
    }
    return this.upsertApprovalPolicy(params);
  }

  public async listApprovalPolicyHistoryAsync(
    scopeType: MemoryScopeType,
    scopeId: string,
    limit: number = 50,
    offset: number = 0
  ): Promise<RemediationPolicyEvent[]> {
    if (this.pgStore) {
      return this.pgStore.listApprovalPolicyHistory(scopeType, scopeId, limit, offset);
    }
    return this.listApprovalPolicyHistory(scopeType, scopeId, limit, offset);
  }

  public async createMaintenanceRunAsync(
    params: Parameters<RemediationRepository['createMaintenanceRun']>[0]
  ): Promise<RemediationMaintenanceRun> {
    if (this.pgStore) {
      return this.pgStore.createMaintenanceRun(params);
    }
    return this.createMaintenanceRun(params);
  }

  public async listMaintenanceRunsAsync(
    filter: ListRemediationMaintenanceRunsFilter = {}
  ): Promise<RemediationMaintenanceRun[]> {
    if (this.pgStore) {
      return this.pgStore.listMaintenanceRuns(filter);
    }
    return this.listMaintenanceRuns(filter);
  }

  public async getMetricsAsync(
    scopeType: MemoryScopeType,
    scopeId: string
  ): Promise<RemediationMetricsSummary> {
    if (this.pgStore) {
      return this.pgStore.getMetrics(scopeType, scopeId);
    }
    return this.getMetrics(scopeType, scopeId);
  }

  public async transitionStatusAsync(
    proposalId: string,
    expectedFrom: RemediationStatus,
    toStatus: RemediationStatus,
    opts: Parameters<RemediationRepository['transitionStatus']>[3]
  ): Promise<RemediationProposal> {
    if (this.pgStore) {
      return this.pgStore.transitionStatus(proposalId, expectedFrom, toStatus, opts);
    }
    return this.transitionStatus(proposalId, expectedFrom, toStatus, opts);
  }
}
