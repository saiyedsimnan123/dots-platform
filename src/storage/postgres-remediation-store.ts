/**
 * Next-Generation Dots AI Platform - PostgreSQL Memory Remediation Store
 * Phase 5E.4: Shared Multi-Host Remediation Lifecycle & Cryptographic Approval Binding
 */

import { randomUUID } from 'node:crypto';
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
  SecurityViolationError
} from '../domain/errors.ts';
import { RemediationStateMachine } from '../domain/state-machine.ts';
import { canonicalJsonStringify } from '../memory/canonical-json.ts';
import {
  toUtcIso,
  toUtcIsoOrNull,
  validateQueryLimit,
  validateQueryOffset,
  type PostgresDatabaseManager
} from './postgres-database.ts';
import type { PostgresQueryClient } from './postgres-lease-adapter.ts';
import {
  computeProposalDigest,
  DEFAULT_APPROVAL_EXPIRATION_MS,
  DEFAULT_LEASE_CLEANUP_RETENTION_MS,
  signGrantHmac,
  verifyApprovalBindingCore,
  type PersistRemediationProposalParams
} from './remediation-repository.ts';

interface PgProposalRow {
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
  requires_approval: boolean;
  created_by: string;
  owner_principal_id: string | null;
  attempt_count: number;
  max_retries: number;
  next_retry_at: string | Date | null;
  last_error: string | null;
  failure_category: string | null;
  result_json: string | null;
  detected_at: string | Date;
  proposed_at: string | Date | null;
  expires_at: string | Date;
  completed_at: string | Date | null;
  created_at: string | Date;
  updated_at: string | Date;
}

interface PgApprovalRow {
  id: string;
  proposal_id: string;
  scope_type: string;
  scope_id: string;
  decision: string;
  decided_by: string;
  decided_at: string | Date;
  expires_at: string | Date;
  bound_proposal_digest: string;
  bound_action_type: string;
  bound_target_memory_id: string;
  bound_target_version: number;
  bound_target_content_hash: string;
  bound_evidence_snapshot_hash: string;
  approval_signature: string;
  reason: string | null;
  consumed_at: string | Date | null;
  consumed_by_job_id: string | null;
  expired_at: string | Date | null;
}

interface PgScanRunRow {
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
  started_at: string | Date;
  completed_at: string | Date | null;
  duration_ms: number | null;
  created_at: string | Date;
  updated_at: string | Date;
}

interface PgPolicyRow {
  scope_type: string;
  scope_id: string;
  approval_expiration_ms: number;
  authorized_approver_roles_json: string;
  require_reason_on_approve: boolean;
  require_reason_on_reject: boolean;
  max_pending_proposals: number;
  max_proposals_per_scan: number;
  max_findings_per_scan: number;
  max_batch_approve_size: number;
  lease_cleanup_retention_ms: number;
  updated_by: string;
  reason: string | null;
  created_at: string | Date;
  updated_at: string | Date;
}

interface PgPolicyEventRow {
  id: string;
  scope_type: string;
  scope_id: string;
  changed_by: string;
  reason: string | null;
  previous_policy_json: string | null;
  new_policy_json: string;
  created_at: string | Date;
}

interface PgMaintenanceRunRow {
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
  started_at: string | Date;
  completed_at: string | Date;
  duration_ms: number;
  created_at: string | Date;
}

interface PgEventRow {
  id: string;
  proposal_id: string;
  scope_type: string;
  scope_id: string;
  from_status: string | null;
  to_status: string;
  actor: string;
  reason: string | null;
  details_json: string;
  created_at: string | Date;
}

function mapPgProposalRow(row: PgProposalRow): RemediationProposal {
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
    nextRetryAt: toUtcIsoOrNull(row.next_retry_at),
    lastError: row.last_error,
    failureCategory: row.failure_category,
    resultJson: row.result_json,
    detectedAt: toUtcIso(row.detected_at),
    proposedAt: toUtcIsoOrNull(row.proposed_at),
    expiresAt: toUtcIso(row.expires_at),
    completedAt: toUtcIsoOrNull(row.completed_at),
    createdAt: toUtcIso(row.created_at),
    updatedAt: toUtcIso(row.updated_at)
  };
}

function mapPgApprovalRow(row: PgApprovalRow): RemediationApprovalRecord {
  return {
    id: row.id,
    proposalId: row.proposal_id,
    scopeType: row.scope_type as MemoryScopeType,
    scopeId: row.scope_id,
    decision: row.decision as 'APPROVED' | 'REJECTED',
    decidedBy: row.decided_by,
    decidedAt: toUtcIso(row.decided_at),
    expiresAt: toUtcIso(row.expires_at),
    boundProposalDigest: row.bound_proposal_digest,
    boundActionType: row.bound_action_type as RemediationActionType,
    boundTargetMemoryId: row.bound_target_memory_id,
    boundTargetVersion: row.bound_target_version,
    boundTargetContentHash: row.bound_target_content_hash,
    boundEvidenceSnapshotHash: row.bound_evidence_snapshot_hash,
    approvalSignature: row.approval_signature,
    reason: row.reason,
    consumedAt: toUtcIsoOrNull(row.consumed_at),
    consumedByJobId: row.consumed_by_job_id,
    expiredAt: toUtcIsoOrNull(row.expired_at)
  };
}

function mapPgScanRunRow(row: PgScanRunRow): ProactiveScanRun {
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
    startedAt: toUtcIso(row.started_at),
    completedAt: toUtcIsoOrNull(row.completed_at),
    durationMs: row.duration_ms,
    createdAt: toUtcIso(row.created_at),
    updatedAt: toUtcIso(row.updated_at)
  };
}

function mapPgPolicyRow(row: PgPolicyRow): RemediationApprovalPolicy {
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
    createdAt: toUtcIso(row.created_at),
    updatedAt: toUtcIso(row.updated_at)
  };
}

function mapPgPolicyEventRow(row: PgPolicyEventRow): RemediationPolicyEvent {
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
    createdAt: toUtcIso(row.created_at)
  };
}

function mapPgMaintenanceRunRow(row: PgMaintenanceRunRow): RemediationMaintenanceRun {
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
    startedAt: toUtcIso(row.started_at),
    completedAt: toUtcIso(row.completed_at),
    durationMs: row.duration_ms,
    createdAt: toUtcIso(row.created_at)
  };
}

function mapPgEventRow(row: PgEventRow): RemediationHistoryEvent {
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
    createdAt: toUtcIso(row.created_at)
  };
}

export class PostgresRemediationStore {
  private readonly pg: PostgresDatabaseManager;
  readonly #signingSecret: Buffer;

  constructor(pg: PostgresDatabaseManager, signingSecret: Buffer) {
    this.pg = pg;
    this.#signingSecret = signingSecret;
  }

  public async transaction<T>(callback: () => Promise<T>): Promise<T> {
    return this.pg.withTransaction(() => callback());
  }

  public async createProposal(
    params: PersistRemediationProposalParams
  ): Promise<{ readonly proposal: RemediationProposal; readonly deduplicated: boolean }> {
    const nowIso = params.nowIso ?? new Date().toISOString();

    return this.pg.withTransaction(async (tx) => {
      // Serialize concurrent active proposal creation on the same target/action/dedup key
      await tx.query(
        "SELECT pg_advisory_xact_lock(hashtext('dots_pg_remed_prop'), hashtext($1))",
        [`${params.scopeType}:${params.scopeId}:${params.targetMemoryId}:${params.actionType}:${params.dedupKey}`]
      );

      await this.expireStaleProposalsWithClient(tx, nowIso);

      const existingRes = await tx.query<PgProposalRow>(
        `SELECT * FROM memory_remediation_proposals
         WHERE scope_type = $1
           AND scope_id = $2
           AND target_memory_id = $3
           AND action_type = $4
           AND dedup_key = $5
           AND status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED', 'EXECUTING', 'RETRYING')
         LIMIT 1`,
        [params.scopeType, params.scopeId, params.targetMemoryId, params.actionType, params.dedupKey]
      );
      if (existingRes.rows[0]) {
        return { proposal: mapPgProposalRow(existingRes.rows[0]), deduplicated: true };
      }

      if (params.maxPendingProposals !== undefined) {
        const pendingCount = await this.countActivePendingProposals(params.scopeType, params.scopeId, tx);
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

      await tx.query(
        `INSERT INTO memory_remediation_proposals (
          id, scope_type, scope_id, finding_type, action_type, status,
          target_memory_id, target_key, target_status_at_proposal, target_version, target_content_hash,
          claim_id, evidence_id, report_id, schedule_id, scan_run_id, background_job_id,
          dedup_key, reason, severity, action_payload_json,
          evidence_snapshot_json, evidence_snapshot_hash, proposal_digest,
          requires_approval, created_by, owner_principal_id,
          attempt_count, max_retries, next_retry_at, last_error, failure_category, result_json,
          detected_at, proposed_at, expires_at, completed_at, created_at, updated_at
        ) VALUES (
          $1, $2, $3, $4, $5, 'DETECTED',
          $6, $7, $8, $9, $10,
          $11, $12, $13, $14, $15, NULL,
          $16, $17, $18, $19,
          $20, $21, $22,
          $23, $24, $25,
          0, $26, NULL, NULL, NULL, NULL,
          $27::timestamptz, $28::timestamptz, $29::timestamptz, NULL, $30::timestamptz, $31::timestamptz
        )`,
        [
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
          Boolean(params.requiresApproval),
          params.createdBy,
          params.ownerPrincipalId,
          params.maxRetries,
          nowIso,
          nowIso,
          params.expiresAt,
          nowIso,
          nowIso
        ]
      );

      await this.appendHistoryEventWithClient(tx, {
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

      await this.transitionStatusWithClient(tx, id, 'DETECTED', 'PROPOSED', {
        actor: params.createdBy,
        reason: `Proposed remediation action '${params.actionType}'.`,
        details: { actionType: params.actionType, proposalDigest },
        nowIso
      });

      await this.transitionStatusWithClient(tx, id, 'PROPOSED', 'AWAITING_APPROVAL', {
        actor: 'POLICY_ENGINE',
        reason: 'Remediation requires explicit human approval prior to execution.',
        details: { expiresAt: params.expiresAt },
        nowIso
      });

      return { proposal: (await this.getProposalById(id, tx))!, deduplicated: false };
    });
  }

  public async getProposalById(
    id: string,
    client: PostgresQueryClient = this.pg
  ): Promise<RemediationProposal | null> {
    const res = await client.query<PgProposalRow>(
      'SELECT * FROM memory_remediation_proposals WHERE id = $1',
      [id]
    );
    return res.rows[0] ? mapPgProposalRow(res.rows[0]) : null;
  }

  public async listProposals(filter: ListRemediationsFilter = {}): Promise<RemediationProposal[]> {
    const limit = validateQueryLimit(filter.limit, 50, 500);
    const offset = validateQueryOffset(filter.offset ?? 0);
    const clauses: string[] = [];
    const args: unknown[] = [];

    if (filter.scopeType) {
      args.push(filter.scopeType);
      clauses.push(`scope_type = $${args.length}`);
    }
    if (filter.scopeId) {
      args.push(filter.scopeId);
      clauses.push(`scope_id = $${args.length}`);
    }
    if (filter.status) {
      args.push(filter.status);
      clauses.push(`status = $${args.length}`);
    }
    if (filter.findingType) {
      args.push(filter.findingType);
      clauses.push(`finding_type = $${args.length}`);
    }
    if (filter.actionType) {
      args.push(filter.actionType);
      clauses.push(`action_type = $${args.length}`);
    }
    if (filter.targetMemoryId) {
      args.push(filter.targetMemoryId);
      clauses.push(`target_memory_id = $${args.length}`);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await this.pg.query<PgProposalRow>(
      `SELECT * FROM memory_remediation_proposals ${where}
       ORDER BY created_at DESC, id DESC
       LIMIT $${args.length + 1} OFFSET $${args.length + 2}`,
      [...args, limit, offset]
    );
    return res.rows.map(mapPgProposalRow);
  }

  public async getApprovalByProposalId(
    proposalId: string,
    client: PostgresQueryClient = this.pg
  ): Promise<RemediationApprovalRecord | null> {
    const res = await client.query<PgApprovalRow>(
      'SELECT * FROM remediation_approvals WHERE proposal_id = $1 LIMIT 1',
      [proposalId]
    );
    return res.rows[0] ? mapPgApprovalRow(res.rows[0]) : null;
  }

  public async listHistoryEvents(proposalId: string): Promise<RemediationHistoryEvent[]> {
    const res = await this.pg.query<PgEventRow>(
      `SELECT * FROM memory_remediation_events
       WHERE proposal_id = $1
       ORDER BY created_at ASC, id ASC`,
      [proposalId]
    );
    return res.rows.map(mapPgEventRow);
  }

  public async recordApprovalDecision(params: {
    readonly proposalId: string;
    readonly decision: 'APPROVED' | 'REJECTED';
    readonly decidedBy: string;
    readonly reason?: string;
    readonly nowIso?: string;
  }): Promise<{ readonly proposal: RemediationProposal; readonly approval: RemediationApprovalRecord }> {
    const nowIso = params.nowIso ?? new Date().toISOString();

    const txResult = await this.pg.withTransaction(async (tx) => {
      const lockRes = await tx.query<PgProposalRow>(
        'SELECT * FROM memory_remediation_proposals WHERE id = $1 FOR UPDATE',
        [params.proposalId]
      );
      if (!lockRes.rows[0]) {
        throw new RemediationNotFoundError(params.proposalId);
      }
      const rawRow = lockRes.rows[0];
      const proposal = mapPgProposalRow(rawRow);

      if (proposal.expiresAt <= nowIso && !RemediationStateMachine.isTerminal(proposal.status)) {
        await this.transitionStatusWithClient(tx, proposal.id, proposal.status, 'EXPIRED', {
          actor: 'SYSTEM',
          reason: 'Remediation proposal expired before decision.',
          nowIso
        });
        return { expired: true as const, proposalId: proposal.id, expiresAt: proposal.expiresAt };
      }

      const existingApproval = await this.getApprovalByProposalId(proposal.id, tx);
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

      const currentDigest = this.recomputeDigest(proposal, rawRow.action_payload_json);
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

      await tx.query(
        `INSERT INTO remediation_approvals (
          id, proposal_id, scope_type, scope_id, decision, decided_by, decided_at, expires_at,
          bound_proposal_digest, bound_action_type, bound_target_memory_id,
          bound_target_version, bound_target_content_hash, bound_evidence_snapshot_hash,
          approval_signature, reason, consumed_at, consumed_by_job_id
        ) VALUES (
          $1, $2, $3, $4, $5, $6, $7::timestamptz, $8::timestamptz,
          $9, $10, $11, $12, $13, $14, $15, $16, NULL, NULL
        )`,
        [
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
        ]
      );

      const nextStatus: RemediationStatus = params.decision === 'APPROVED' ? 'APPROVED' : 'REJECTED';
      const updated = await this.transitionStatusWithClient(tx, proposal.id, 'AWAITING_APPROVAL', nextStatus, {
        actor: params.decidedBy,
        reason: params.reason ?? `Human approver recorded '${params.decision}'.`,
        details: { approvalId, boundProposalDigest: proposal.proposalDigest },
        nowIso
      });

      return {
        expired: false as const,
        proposal: updated,
        approval: (await this.getApprovalByProposalId(proposal.id, tx))!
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

  public async linkBackgroundJob(
    proposalId: string,
    backgroundJobId: string,
    nowIso: string = new Date().toISOString()
  ): Promise<void> {
    await this.pg.query(
      `UPDATE memory_remediation_proposals
       SET background_job_id = $1, updated_at = $2::timestamptz
       WHERE id = $3`,
      [backgroundJobId, nowIso, proposalId]
    );
  }

  public async verifyAndBeginExecution(
    proposalId: string,
    actor: string,
    nowIso: string = new Date().toISOString()
  ): Promise<{ readonly proposal: RemediationProposal; readonly approval: RemediationApprovalRecord }> {
    const txResult = await this.pg.withTransaction(async (tx) => {
      const lockRes = await tx.query<PgProposalRow>(
        'SELECT * FROM memory_remediation_proposals WHERE id = $1 FOR UPDATE',
        [proposalId]
      );
      if (!lockRes.rows[0]) {
        throw new RemediationNotFoundError(proposalId);
      }
      const rawRow = lockRes.rows[0];
      const proposal = mapPgProposalRow(rawRow);

      if (proposal.expiresAt <= nowIso && !RemediationStateMachine.isTerminal(proposal.status)) {
        await this.transitionStatusWithClient(tx, proposal.id, proposal.status, 'EXPIRED', {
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

      const approval = await this.getApprovalByProposalId(proposal.id, tx);
      if (!approval) {
        throw new SecurityViolationError(
          `Remediation proposal '${proposal.id}' lacks an approval grant record.`,
          'APPROVAL_REQUIRED',
          { proposalId: proposal.id }
        );
      }

      this.assertValidApprovalBinding(proposal, approval, nowIso, rawRow.action_payload_json);

      const nextAttempt = proposal.attemptCount + 1;
      const fromStatus = proposal.status;
      RemediationStateMachine.assertCanTransition(fromStatus, 'EXECUTING', proposal.id);

      const updRes = await tx.query<PgProposalRow>(
        `UPDATE memory_remediation_proposals
         SET status = 'EXECUTING',
             attempt_count = $1,
             updated_at = $2::timestamptz
         WHERE id = $3 AND status = $4
         RETURNING *`,
        [nextAttempt, nowIso, proposal.id, fromStatus]
      );

      await this.appendHistoryEventWithClient(tx, {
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
        proposal: mapPgProposalRow(updRes.rows[0]!),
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
    nowIso: string = new Date().toISOString(),
    rawActionPayloadJson?: string
  ): void {
    const recomputedDigest = this.recomputeDigest(proposal, rawActionPayloadJson);
    verifyApprovalBindingCore({
      signingSecret: this.#signingSecret,
      proposal,
      approval,
      recomputedDigest,
      nowIso
    });
  }

  public async completeExecution(params: {
    readonly proposalId: string;
    readonly approvalId: string;
    readonly jobId: string | null;
    readonly actor: string;
    readonly result: Record<string, unknown>;
    readonly nowIso?: string;
  }): Promise<RemediationProposal> {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.pg.withTransaction(async (tx) => {
      const proposal = await this.getProposalById(params.proposalId, tx);
      if (!proposal) {
        throw new RemediationNotFoundError(params.proposalId);
      }
      RemediationStateMachine.assertCanTransition(proposal.status, 'COMPLETED', proposal.id);

      const consumeRes = await tx.query<{ id: string }>(
        `UPDATE remediation_approvals
         SET consumed_at = $1::timestamptz, consumed_by_job_id = $2
         WHERE id = $3 AND proposal_id = $4 AND consumed_at IS NULL
         RETURNING id`,
        [nowIso, params.jobId, params.approvalId, proposal.id]
      );
      if (consumeRes.rows.length === 0) {
        throw new SecurityViolationError(
          `Approval '${params.approvalId}' could not be consumed (missing or already consumed).`,
          'APPROVAL_ALREADY_CONSUMED',
          { proposalId: proposal.id, approvalId: params.approvalId }
        );
      }

      const resultJson = JSON.stringify(params.result);
      const updRes = await tx.query<PgProposalRow>(
        `UPDATE memory_remediation_proposals
         SET status = 'COMPLETED',
             result_json = $1,
             completed_at = $2::timestamptz,
             last_error = NULL,
             failure_category = NULL,
             updated_at = $3::timestamptz
         WHERE id = $4 AND status = 'EXECUTING'
         RETURNING *`,
        [resultJson, nowIso, nowIso, proposal.id]
      );

      await this.appendHistoryEventWithClient(tx, {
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

      return mapPgProposalRow(updRes.rows[0]!);
    });
  }

  public async scheduleRetryExecution(params: {
    readonly proposalId: string;
    readonly actor: string;
    readonly failureCategory: string;
    readonly errorSummary: string;
    readonly nextRetryAt: string;
    readonly nowIso?: string;
  }): Promise<RemediationProposal> {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.pg.withTransaction(async (tx) => {
      const proposal = await this.getProposalById(params.proposalId, tx);
      if (!proposal) {
        throw new RemediationNotFoundError(params.proposalId);
      }
      RemediationStateMachine.assertCanTransition(proposal.status, 'RETRYING', proposal.id);

      const updRes = await tx.query<PgProposalRow>(
        `UPDATE memory_remediation_proposals
         SET status = 'RETRYING',
             failure_category = $1,
             last_error = $2,
             next_retry_at = $3::timestamptz,
             updated_at = $4::timestamptz
         WHERE id = $5 AND status = 'EXECUTING'
         RETURNING *`,
        [params.failureCategory, params.errorSummary, params.nextRetryAt, nowIso, proposal.id]
      );

      await this.appendHistoryEventWithClient(tx, {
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

      return mapPgProposalRow(updRes.rows[0]!);
    });
  }

  public async failExecution(params: {
    readonly proposalId: string;
    readonly actor: string;
    readonly failureCategory: string;
    readonly errorSummary: string;
    readonly nowIso?: string;
  }): Promise<RemediationProposal> {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.pg.withTransaction(async (tx) => {
      const proposal = await this.getProposalById(params.proposalId, tx);
      if (!proposal) {
        throw new RemediationNotFoundError(params.proposalId);
      }
      if (RemediationStateMachine.isTerminal(proposal.status)) {
        return proposal;
      }
      RemediationStateMachine.assertCanTransition(proposal.status, 'FAILED', proposal.id);

      const updRes = await tx.query<PgProposalRow>(
        `UPDATE memory_remediation_proposals
         SET status = 'FAILED',
             failure_category = $1,
             last_error = $2,
             next_retry_at = NULL,
             completed_at = $3::timestamptz,
             updated_at = $4::timestamptz
         WHERE id = $5
         RETURNING *`,
        [params.failureCategory, params.errorSummary, nowIso, nowIso, proposal.id]
      );

      await this.appendHistoryEventWithClient(tx, {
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

      return mapPgProposalRow(updRes.rows[0]!);
    });
  }

  public async cancelProposal(
    proposalId: string,
    actor: string,
    reason: string = 'Cancelled by caller',
    nowIso: string = new Date().toISOString()
  ): Promise<RemediationProposal> {
    return this.pg.withTransaction(async (tx) => {
      const proposal = await this.getProposalById(proposalId, tx);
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
      return this.transitionStatusWithClient(tx, proposal.id, proposal.status, 'CANCELLED', {
        actor,
        reason,
        nowIso
      });
    });
  }

  public async expireStaleProposals(
    nowIso: string = new Date().toISOString(),
    scope?: { readonly scopeType: MemoryScopeType; readonly scopeId: string }
  ): Promise<RemediationProposal[]> {
    const res = await this.expireStaleProposalsAndApprovals(nowIso, scope);
    return res.expiredProposals;
  }

  public async expireStaleProposalsAndApprovals(
    nowIso: string = new Date().toISOString(),
    scope?: { readonly scopeType: MemoryScopeType; readonly scopeId: string }
  ): Promise<{ readonly expiredProposals: RemediationProposal[]; readonly expiredApprovalsCount: number }> {
    return this.pg.withTransaction((tx) => this.expireStaleProposalsWithClient(tx, nowIso, scope));
  }

  private async expireStaleProposalsWithClient(
    tx: PostgresQueryClient,
    nowIso: string,
    scope?: { readonly scopeType: MemoryScopeType; readonly scopeId: string }
  ): Promise<{ readonly expiredProposals: RemediationProposal[]; readonly expiredApprovalsCount: number }> {
    const clauses = [
      "status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED', 'RETRYING')",
      'expires_at <= $1::timestamptz'
    ];
    const args: unknown[] = [nowIso];
    if (scope) {
      args.push(scope.scopeType, scope.scopeId);
      clauses.push(`scope_type = $${args.length - 1}`, `scope_id = $${args.length}`);
    }

    const rowsRes = await tx.query<PgProposalRow>(
      `SELECT * FROM memory_remediation_proposals WHERE ${clauses.join(' AND ')} FOR UPDATE`,
      args
    );

    const expiredProposals: RemediationProposal[] = [];
    for (const row of rowsRes.rows) {
      const updated = await this.transitionStatusWithClient(
        tx,
        row.id,
        row.status as RemediationStatus,
        'EXPIRED',
        {
          actor: 'SYSTEM',
          reason: `Proposal expired at ${toUtcIso(row.expires_at)}.`,
          nowIso
        }
      );
      expiredProposals.push(updated);
    }

    const appClauses = [
      "decision = 'APPROVED'",
      'consumed_at IS NULL',
      'expired_at IS NULL',
      "(expires_at <= $1::timestamptz OR proposal_id IN (SELECT id FROM memory_remediation_proposals WHERE status = 'EXPIRED'))"
    ];
    const appArgs: unknown[] = [nowIso];
    if (scope) {
      appArgs.push(scope.scopeType, scope.scopeId);
      appClauses.push(`scope_type = $${appArgs.length - 1}`, `scope_id = $${appArgs.length}`);
    }

    const appRes = await tx.query<{ id: string }>(
      `UPDATE remediation_approvals
       SET expired_at = $1::timestamptz
       WHERE ${appClauses.join(' AND ')}
       RETURNING id`,
      appArgs
    );

    return {
      expiredProposals,
      expiredApprovalsCount: appRes.rows.length
    };
  }

  public async recoverAbandonedExecutions(params: {
    readonly scopeType: MemoryScopeType;
    readonly scopeId: string;
    readonly staleBeforeIso: string;
    readonly nowIso?: string;
  }): Promise<RemediationProposal[]> {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.pg.withTransaction(async (tx) => {
      const candRes = await tx.query<PgProposalRow>(
        `SELECT p.* FROM memory_remediation_proposals p
         LEFT JOIN background_jobs j ON p.background_job_id = j.id
         WHERE p.scope_type = $1
           AND p.scope_id = $2
           AND p.status = 'EXECUTING'
           AND p.updated_at <= $3::timestamptz
           AND (
             p.background_job_id IS NULL
             OR j.status IN ('FAILED', 'CANCELLED')
             OR (j.status = 'RUNNING' AND (j.lease_expires_at IS NULL OR j.lease_expires_at <= $4::timestamptz))
             OR (j.status = 'RETRYING')
           )
         FOR UPDATE OF p`,
        [params.scopeType, params.scopeId, params.staleBeforeIso, nowIso]
      );

      const recovered: RemediationProposal[] = [];
      for (const row of candRes.rows) {
        if (row.attempt_count <= row.max_retries) {
          const upd = await tx.query<PgProposalRow>(
            `UPDATE memory_remediation_proposals
             SET status = 'RETRYING',
                 failure_category = 'CRASH_INTERRUPTED',
                 last_error = 'Abandoned EXECUTING remediation detected during maintenance sweep.',
                 next_retry_at = $1::timestamptz,
                 updated_at = $2::timestamptz
             WHERE id = $3 AND status = 'EXECUTING'
             RETURNING *`,
            [nowIso, nowIso, row.id]
          );
          await this.appendHistoryEventWithClient(tx, {
            proposalId: row.id,
            scopeType: row.scope_type as MemoryScopeType,
            scopeId: row.scope_id,
            fromStatus: 'EXECUTING',
            toStatus: 'RETRYING',
            actor: 'SYSTEM',
            reason: 'Abandoned execution recovered for retry.',
            nowIso
          });
          recovered.push(mapPgProposalRow(upd.rows[0]!));
        } else {
          const upd = await tx.query<PgProposalRow>(
            `UPDATE memory_remediation_proposals
             SET status = 'FAILED',
                 failure_category = 'CRASH_INTERRUPTED',
                 last_error = 'Abandoned EXECUTING remediation exceeded retry limit.',
                 completed_at = COALESCE(completed_at, $1::timestamptz),
                 updated_at = $2::timestamptz
             WHERE id = $3 AND status = 'EXECUTING'
             RETURNING *`,
            [nowIso, nowIso, row.id]
          );
          await this.appendHistoryEventWithClient(tx, {
            proposalId: row.id,
            scopeType: row.scope_type as MemoryScopeType,
            scopeId: row.scope_id,
            fromStatus: 'EXECUTING',
            toStatus: 'FAILED',
            actor: 'SYSTEM',
            reason: 'Abandoned execution exceeded retry limit.',
            nowIso
          });
          recovered.push(mapPgProposalRow(upd.rows[0]!));
        }
      }
      return recovered;
    });
  }

  public async countActivePendingProposals(
    scopeType: MemoryScopeType,
    scopeId: string,
    client: PostgresQueryClient = this.pg
  ): Promise<number> {
    const res = await client.query<{ cnt: string | number }>(
      `SELECT COUNT(*)::bigint AS cnt
       FROM memory_remediation_proposals
       WHERE scope_type = $1 AND scope_id = $2
         AND status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL')`,
      [scopeType, scopeId]
    );
    return Number(res.rows[0]?.cnt ?? 0);
  }

  public async createScanRun(params: {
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
  }): Promise<ProactiveScanRun> {
    const id = params.id ?? randomUUID();
    const nowIso = params.startedAt ?? new Date().toISOString();
    const res = await this.pg.query<PgScanRunRow>(
      `INSERT INTO proactive_scan_runs (
        id, schedule_id, occurrence_id, background_job_id,
        scope_type, scope_id, trigger, status, requested_by,
        worker_id, fencing_token,
        scanned_memories_count, findings_count, findings_by_category_json,
        proposals_created_count, proposals_deduplicated_count, partial_failure_count,
        errors_json, findings_json, report_id,
        started_at, completed_at, duration_ms, created_at, updated_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, 'RUNNING', $8, $9, $10,
        0, 0, '{}', 0, 0, 0, '[]', '[]', NULL,
        $11::timestamptz, NULL, NULL, $12::timestamptz, $13::timestamptz
      )
      RETURNING *`,
      [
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
      ]
    );
    return mapPgScanRunRow(res.rows[0]!);
  }

  public async finalizeScanRun(params: {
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
  }): Promise<ProactiveScanRun> {
    const res = await this.pg.query<PgScanRunRow>(
      `UPDATE proactive_scan_runs
       SET status = $1,
           scanned_memories_count = $2,
           findings_count = $3,
           findings_by_category_json = $4,
           proposals_created_count = $5,
           proposals_deduplicated_count = $6,
           partial_failure_count = $7,
           errors_json = $8,
           findings_json = $9,
           report_id = $10,
           completed_at = $11::timestamptz,
           duration_ms = $12,
           updated_at = $13::timestamptz
       WHERE id = $14
       RETURNING *`,
      [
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
      ]
    );
    if (!res.rows[0]) {
      throw new RemediationNotFoundError(params.scanRunId);
    }
    return mapPgScanRunRow(res.rows[0]);
  }

  public async getScanRunById(id: string): Promise<ProactiveScanRun | null> {
    const res = await this.pg.query<PgScanRunRow>(
      'SELECT * FROM proactive_scan_runs WHERE id = $1',
      [id]
    );
    return res.rows[0] ? mapPgScanRunRow(res.rows[0]) : null;
  }

  public async listScanRuns(filter: ListProactiveScanRunsFilter = {}): Promise<ProactiveScanRun[]> {
    const limit = validateQueryLimit(filter.limit, 50, 200);
    const offset = validateQueryOffset(filter.offset ?? 0);
    const clauses: string[] = [];
    const args: unknown[] = [];

    if (filter.scopeType) {
      args.push(filter.scopeType);
      clauses.push(`scope_type = $${args.length}`);
    }
    if (filter.scopeId) {
      args.push(filter.scopeId);
      clauses.push(`scope_id = $${args.length}`);
    }
    if (filter.scheduleId) {
      args.push(filter.scheduleId);
      clauses.push(`schedule_id = $${args.length}`);
    }
    if (filter.status) {
      args.push(filter.status);
      clauses.push(`status = $${args.length}`);
    }
    if (filter.trigger) {
      args.push(filter.trigger);
      clauses.push(`trigger = $${args.length}`);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await this.pg.query<PgScanRunRow>(
      `SELECT * FROM proactive_scan_runs ${where}
       ORDER BY started_at DESC, id DESC
       LIMIT $${args.length + 1} OFFSET $${args.length + 2}`,
      [...args, limit, offset]
    );
    return res.rows.map(mapPgScanRunRow);
  }

  public async getApprovalPolicy(
    scopeType: MemoryScopeType,
    scopeId: string,
    client: PostgresQueryClient = this.pg
  ): Promise<RemediationApprovalPolicy> {
    const res = await client.query<PgPolicyRow>(
      'SELECT * FROM remediation_approval_policies WHERE scope_type = $1 AND scope_id = $2 LIMIT 1',
      [scopeType, scopeId]
    );
    if (res.rows[0]) {
      return mapPgPolicyRow(res.rows[0]);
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

  public async upsertApprovalPolicy(params: {
    readonly scopeType: MemoryScopeType;
    readonly scopeId: string;
    readonly updates: UpdateRemediationPolicyInput;
    readonly changedBy: string;
    readonly nowIso?: string;
  }): Promise<{ readonly policy: RemediationApprovalPolicy; readonly event: RemediationPolicyEvent }> {
    const nowIso = params.nowIso ?? new Date().toISOString();
    return this.pg.withTransaction(async (tx) => {
      const existingRes = await tx.query<PgPolicyRow>(
        `SELECT * FROM remediation_approval_policies
         WHERE scope_type = $1 AND scope_id = $2
         FOR UPDATE`,
        [params.scopeType, params.scopeId]
      );
      const previousPolicy = existingRes.rows[0] ? mapPgPolicyRow(existingRes.rows[0]) : null;
      const base = previousPolicy ?? (await this.getApprovalPolicy(params.scopeType, params.scopeId, tx));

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

      await tx.query(
        `INSERT INTO remediation_approval_policies (
          scope_type, scope_id, approval_expiration_ms, authorized_approver_roles_json,
          require_reason_on_approve, require_reason_on_reject,
          max_pending_proposals, max_proposals_per_scan, max_findings_per_scan,
          max_batch_approve_size, lease_cleanup_retention_ms,
          updated_by, reason, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::timestamptz, $15::timestamptz)
        ON CONFLICT (scope_type, scope_id) DO UPDATE SET
          approval_expiration_ms = EXCLUDED.approval_expiration_ms,
          authorized_approver_roles_json = EXCLUDED.authorized_approver_roles_json,
          require_reason_on_approve = EXCLUDED.require_reason_on_approve,
          require_reason_on_reject = EXCLUDED.require_reason_on_reject,
          max_pending_proposals = EXCLUDED.max_pending_proposals,
          max_proposals_per_scan = EXCLUDED.max_proposals_per_scan,
          max_findings_per_scan = EXCLUDED.max_findings_per_scan,
          max_batch_approve_size = EXCLUDED.max_batch_approve_size,
          lease_cleanup_retention_ms = EXCLUDED.lease_cleanup_retention_ms,
          updated_by = EXCLUDED.updated_by,
          reason = EXCLUDED.reason,
          updated_at = EXCLUDED.updated_at`,
        [
          next.scopeType,
          next.scopeId,
          next.approvalExpirationMs,
          JSON.stringify(next.authorizedApproverRoles),
          next.requireReasonOnApprove,
          next.requireReasonOnReject,
          next.maxPendingProposals,
          next.maxProposalsPerScan,
          next.maxFindingsPerScan,
          next.maxBatchApproveSize,
          next.leaseCleanupRetentionMs,
          next.updatedBy,
          next.reason,
          next.createdAt,
          next.updatedAt
        ]
      );

      const eventId = randomUUID();
      const evRes = await tx.query<PgPolicyEventRow>(
        `INSERT INTO remediation_policy_events (
          id, scope_type, scope_id, changed_by, reason, previous_policy_json, new_policy_json, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz)
        RETURNING *`,
        [
          eventId,
          next.scopeType,
          next.scopeId,
          params.changedBy,
          params.updates.reason ?? null,
          previousPolicy ? JSON.stringify(previousPolicy) : null,
          JSON.stringify(next),
          nowIso
        ]
      );

      return {
        policy: next,
        event: mapPgPolicyEventRow(evRes.rows[0]!)
      };
    });
  }

  public async listApprovalPolicyHistory(
    scopeType: MemoryScopeType,
    scopeId: string,
    limit: number = 50,
    offset: number = 0
  ): Promise<RemediationPolicyEvent[]> {
    const safeLimit = validateQueryLimit(limit, 50, 200);
    const safeOffset = validateQueryOffset(offset);
    const res = await this.pg.query<PgPolicyEventRow>(
      `SELECT * FROM remediation_policy_events
       WHERE scope_type = $1 AND scope_id = $2
       ORDER BY created_at DESC, id DESC
       LIMIT $3 OFFSET $4`,
      [scopeType, scopeId, safeLimit, safeOffset]
    );
    return res.rows.map(mapPgPolicyEventRow);
  }

  public async createMaintenanceRun(params: {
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
  }): Promise<RemediationMaintenanceRun> {
    const id = params.id ?? randomUUID();
    const res = await this.pg.query<PgMaintenanceRunRow>(
      `INSERT INTO remediation_maintenance_runs (
        id, schedule_id, background_job_id, scope_type, scope_id,
        status, worker_id, fencing_token,
        expired_proposals_count, expired_approvals_count,
        abandoned_executions_recovered_count, retried_jobs_count,
        permanently_failed_jobs_count, cleaned_leases_count,
        errors_json, started_at, completed_at, duration_ms, created_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8,
        $9, $10, $11, $12, $13, $14,
        $15, $16::timestamptz, $17::timestamptz, $18, $19::timestamptz
      )
      RETURNING *`,
      [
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
      ]
    );
    return mapPgMaintenanceRunRow(res.rows[0]!);
  }

  public async listMaintenanceRuns(
    filter: ListRemediationMaintenanceRunsFilter = {}
  ): Promise<RemediationMaintenanceRun[]> {
    const limit = validateQueryLimit(filter.limit, 50, 200);
    const offset = validateQueryOffset(filter.offset ?? 0);
    const clauses: string[] = [];
    const args: unknown[] = [];

    if (filter.scopeType) {
      args.push(filter.scopeType);
      clauses.push(`scope_type = $${args.length}`);
    }
    if (filter.scopeId) {
      args.push(filter.scopeId);
      clauses.push(`scope_id = $${args.length}`);
    }
    if (filter.scheduleId) {
      args.push(filter.scheduleId);
      clauses.push(`schedule_id = $${args.length}`);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await this.pg.query<PgMaintenanceRunRow>(
      `SELECT * FROM remediation_maintenance_runs ${where}
       ORDER BY started_at DESC, id DESC
       LIMIT $${args.length + 1} OFFSET $${args.length + 2}`,
      [...args, limit, offset]
    );
    return res.rows.map(mapPgMaintenanceRunRow);
  }

  public async getMetrics(scopeType: MemoryScopeType, scopeId: string): Promise<RemediationMetricsSummary> {
    const scanRes = await this.pg.query<{
      total_scans: string | number;
      successful_scans: string | number | null;
      partial_scans: string | number | null;
      failed_scans: string | number | null;
      avg_duration_ms: string | number | null;
      proposals_created: string | number;
      proposals_deduplicated: string | number;
    }>(
      `SELECT
         COUNT(*)::bigint AS total_scans,
         SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END)::bigint AS successful_scans,
         SUM(CASE WHEN status = 'PARTIAL' THEN 1 ELSE 0 END)::bigint AS partial_scans,
         SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END)::bigint AS failed_scans,
         COALESCE(AVG(duration_ms), 0)::double precision AS avg_duration_ms,
         COALESCE(SUM(proposals_created_count), 0)::bigint AS proposals_created,
         COALESCE(SUM(proposals_deduplicated_count), 0)::bigint AS proposals_deduplicated
       FROM proactive_scan_runs
       WHERE scope_type = $1 AND scope_id = $2`,
      [scopeType, scopeId]
    );
    const scanAgg = scanRes.rows[0];

    const catRes = await this.pg.query<{ findings_by_category_json: string }>(
      'SELECT findings_by_category_json FROM proactive_scan_runs WHERE scope_type = $1 AND scope_id = $2',
      [scopeType, scopeId]
    );
    const findingsByCategory: Record<string, number> = {};
    for (const r of catRes.rows) {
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

    const propRes = await this.pg.query<{
      pending_approvals: string | number | null;
      expired_proposals: string | number | null;
      completed_remediations: string | number | null;
      failed_remediations: string | number | null;
    }>(
      `SELECT
         SUM(CASE WHEN status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL') THEN 1 ELSE 0 END)::bigint AS pending_approvals,
         SUM(CASE WHEN status = 'EXPIRED' THEN 1 ELSE 0 END)::bigint AS expired_proposals,
         SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END)::bigint AS completed_remediations,
         SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END)::bigint AS failed_remediations
       FROM memory_remediation_proposals
       WHERE scope_type = $1 AND scope_id = $2`,
      [scopeType, scopeId]
    );
    const propAgg = propRes.rows[0];

    const retryRes = await this.pg.query<{ cnt: string | number }>(
      `SELECT COUNT(*)::bigint AS cnt FROM memory_remediation_events
       WHERE scope_type = $1 AND scope_id = $2 AND to_status = 'RETRYING'`,
      [scopeType, scopeId]
    );

    const leaseLossRes = await this.pg.query<{ cnt: string | number }>(
      `SELECT COUNT(*)::bigint AS cnt FROM audit_events a
       WHERE a.event_type IN ('WORKER_LEASE_FENCING_REJECTED', 'WORKER_LEASE_EXPIRED')
         AND (a.details_json::jsonb ->> 'scopeType') = $1
         AND (a.details_json::jsonb ->> 'scopeId') = $2`,
      [scopeType, scopeId]
    );

    const maintRes = await this.pg.query<{ cnt: string | number }>(
      'SELECT COUNT(*)::bigint AS cnt FROM remediation_maintenance_runs WHERE scope_type = $1 AND scope_id = $2',
      [scopeType, scopeId]
    );

    return {
      scopeType,
      scopeId,
      totalScansExecuted: Number(scanAgg?.total_scans ?? 0),
      successfulScans: Number(scanAgg?.successful_scans ?? 0),
      partialScans: Number(scanAgg?.partial_scans ?? 0),
      failedScans: Number(scanAgg?.failed_scans ?? 0),
      averageScanDurationMs: Math.round(Number(scanAgg?.avg_duration_ms ?? 0)),
      findingsByCategory,
      proposalsCreated: Number(scanAgg?.proposals_created ?? 0),
      proposalsDeduplicated: Number(scanAgg?.proposals_deduplicated ?? 0),
      pendingApprovals: Number(propAgg?.pending_approvals ?? 0),
      expiredProposals: Number(propAgg?.expired_proposals ?? 0),
      completedRemediations: Number(propAgg?.completed_remediations ?? 0),
      failedRemediations: Number(propAgg?.failed_remediations ?? 0),
      totalRetries: Number(retryRes.rows[0]?.cnt ?? 0),
      leaseLosses: Number(leaseLossRes.rows[0]?.cnt ?? 0),
      maintenanceRuns: Number(maintRes.rows[0]?.cnt ?? 0)
    };
  }

  public async transitionStatus(
    proposalId: string,
    expectedFrom: RemediationStatus,
    toStatus: RemediationStatus,
    opts: {
      readonly actor: string;
      readonly reason?: string;
      readonly details?: Record<string, unknown>;
      readonly nowIso?: string;
    }
  ): Promise<RemediationProposal> {
    return this.pg.withTransaction((tx) =>
      this.transitionStatusWithClient(tx, proposalId, expectedFrom, toStatus, opts)
    );
  }

  private async transitionStatusWithClient(
    tx: PostgresQueryClient,
    proposalId: string,
    expectedFrom: RemediationStatus,
    toStatus: RemediationStatus,
    opts: {
      readonly actor: string;
      readonly reason?: string;
      readonly details?: Record<string, unknown>;
      readonly nowIso?: string;
    }
  ): Promise<RemediationProposal> {
    const nowIso = opts.nowIso ?? new Date().toISOString();
    RemediationStateMachine.assertCanTransition(expectedFrom, toStatus, proposalId);

    const terminalSet = RemediationStateMachine.isTerminal(toStatus);
    const updRes = await tx.query<PgProposalRow>(
      `UPDATE memory_remediation_proposals
       SET status = $1,
           completed_at = CASE WHEN $2 THEN COALESCE(completed_at, $3::timestamptz) ELSE completed_at END,
           updated_at = $4::timestamptz
       WHERE id = $5 AND status = $6
       RETURNING *`,
      [toStatus, terminalSet, nowIso, nowIso, proposalId, expectedFrom]
    );
    if (!updRes.rows[0]) {
      throw new RemediationConflictError(
        `Failed to transition remediation proposal '${proposalId}' from '${expectedFrom}' to '${toStatus}'.`,
        proposalId
      );
    }

    const updated = mapPgProposalRow(updRes.rows[0]);
    await this.appendHistoryEventWithClient(tx, {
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

  private recomputeDigest(proposal: RemediationProposal, rawActionPayloadJson?: string): string {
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
      actionPayloadJson:
        rawActionPayloadJson ?? (canonicalJsonStringify(proposal.actionPayload) ?? '{}'),
      evidenceSnapshotHash: proposal.evidenceSnapshotHash,
      requiresApproval: proposal.requiresApproval
    });
  }

  private async appendHistoryEventWithClient(
    tx: PostgresQueryClient,
    params: {
      readonly proposalId: string;
      readonly scopeType: MemoryScopeType;
      readonly scopeId: string;
      readonly fromStatus: RemediationStatus | null;
      readonly toStatus: RemediationStatus;
      readonly actor: string;
      readonly reason?: string;
      readonly details?: Record<string, unknown>;
      readonly nowIso: string;
    }
  ): Promise<void> {
    await tx.query(
      `INSERT INTO memory_remediation_events (
        id, proposal_id, scope_type, scope_id, from_status, to_status,
        actor, reason, details_json, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::timestamptz)`,
      [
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
      ]
    );
  }
}
