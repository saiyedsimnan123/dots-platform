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
import type {
  ListRemediationsFilter,
  MemoryScopeType,
  MemoryStatus,
  RemediationActionPayload,
  RemediationActionType,
  RemediationApprovalRecord,
  RemediationFindingType,
  RemediationHistoryEvent,
  RemediationProposal,
  RemediationStatus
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
}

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

function signGrantHmac(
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
  readonly nowIso?: string;
}

export class RemediationRepository {
  public readonly db: DatabaseManager;
  readonly #signingSecret: Buffer;

  constructor(db: DatabaseManager, signingSecret?: Buffer | string) {
    this.db = db;
    this.#signingSecret = signingSecret
      ? (typeof signingSecret === 'string' ? Buffer.from(signingSecret, 'utf8') : signingSecret)
      : randomBytes(32);
  }

  public createProposal(
    params: PersistRemediationProposalParams
  ): { readonly proposal: RemediationProposal; readonly deduplicated: boolean } {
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
          claim_id, evidence_id, report_id, schedule_id, background_job_id,
          dedup_key, reason, severity, action_payload_json,
          evidence_snapshot_json, evidence_snapshot_hash, proposal_digest,
          requires_approval, created_by, owner_principal_id,
          attempt_count, max_retries, next_retry_at, last_error, failure_category, result_json,
          detected_at, proposed_at, expires_at, completed_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'DETECTED', ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, NULL, NULL, NULL, ?, ?, ?, NULL, ?, ?)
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
    if (approval.expiresAt <= nowIso || proposal.expiresAt <= nowIso) {
      throw new RemediationConflictError(
        `Remediation approval '${approval.id}' has expired.`,
        proposal.id,
        { approvalExpiresAt: approval.expiresAt, proposalExpiresAt: proposal.expiresAt }
      );
    }

    const recomputedDigest = this.recomputeDigestForProposal(proposal);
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

    const expectedSig = signGrantHmac(this.#signingSecret, {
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

  public expireStaleProposals(nowIso: string = new Date().toISOString()): RemediationProposal[] {
    return this.db.transaction(() => {
      const rows = this.db.prepare(`
        SELECT * FROM memory_remediation_proposals
        WHERE status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED', 'RETRYING')
          AND expires_at <= ?
      `).all(nowIso) as unknown as RemediationProposalDbRow[];

      const expired: RemediationProposal[] = [];
      for (const row of rows) {
        const updated = this.transitionStatus(row.id, row.status as RemediationStatus, 'EXPIRED', {
          actor: 'SYSTEM',
          reason: `Proposal expired at ${row.expires_at}.`,
          nowIso
        });
        expired.push(updated);
      }
      return expired;
    });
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
      consumedByJobId: row.consumed_by_job_id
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
}
