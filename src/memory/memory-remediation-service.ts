/**
 * Next-Generation Dots AI Platform - Proactive Memory Monitoring & Remediation Service
 * Phase 5B: Approval-Backed Memory Remediation & Cryptographic Approval Enforcement
 *
 * Architectural Mandate:
 * - Proactively identifies stale, conflicting, unsupported, invalidated, repeatedly
 *   failing, low-confidence, or unverified memories within caller scope.
 * - Never assumes old age alone makes a memory false, and never silently mutates,
 *   overwrites, archives, or deletes memories without explicit human authorization.
 * - Enforces DETECTED -> PROPOSED -> AWAITING_APPROVAL -> APPROVED -> EXECUTING -> COMPLETED
 *   (plus REJECTED, EXPIRED, CANCELLED, FAILED, RETRYING).
 * - Binds human approvals cryptographically (HMAC-SHA256 + proposal digest + target
 *   memory version/content hash + evidence snapshot hash + scope + action) and
 *   revalidates live target/evidence state immediately before execution.
 */

import { randomUUID } from 'node:crypto';
import type {
  BackgroundJob,
  CallerContext,
  CreateRemediationProposalInput,
  ListRemediationsFilter,
  Memory,
  MemoryMaintenanceFinding,
  MemoryMaintenanceReport,
  MemoryMaintenanceReportSummary,
  MemoryScopeType,
  ProactiveMonitorOptions,
  ProactiveMonitorResult,
  RemediationActionPayload,
  RemediationActionType,
  RemediationApprovalRecord,
  RemediationFindingType,
  RemediationHistoryEvent,
  RemediationProposal,
  ScopeIdentifier
} from '../domain/types.ts';
import {
  RemediationConflictError,
  RemediationNotFoundError,
  SecurityViolationError,
  ValidationError
} from '../domain/errors.ts';
import type { MemoryService } from './memory-service.ts';
import type { MemoryRepository } from '../storage/memory-repository.ts';
import type { EvidenceVerificationEngine } from './evidence-verifier.ts';
import { canonicalJsonStringify } from './canonical-json.ts';
import {
  BackgroundJobRepository,
  computeExponentialBackoffMs,
  type JobLeaseCredentials
} from '../storage/background-job-repository.ts';
import { RemediationRepository, sha256Hex } from '../storage/remediation-repository.ts';
import type { AuditRepository } from '../storage/audit-repository.ts';
import type { TaskRepository } from '../storage/task-repository.ts';
import type { AuthenticatedPrincipal, MemoryAuthorizer } from '../security/memory-authorizer.ts';
import { validateScope } from '../security/memory-authorizer.ts';
import type { HostMemoryAuthority } from '../security/host-authority.ts';
import type { RuntimeEventBus } from '../runtime/event-bus.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';

const SYSTEM_REMEDIATION_TASK_ID = '__system_memory_remediation__';
const DEFAULT_EXPIRY_MS = 7 * 24 * 60 * 60_000;

const VALID_FINDING_TYPES: ReadonlySet<RemediationFindingType> = new Set([
  'STALE_MEMORY',
  'CONFLICTING_CLAIMS',
  'EVIDENCE_UNSUPPORTED',
  'INVALIDATED_VERIFICATION',
  'REPEATED_VERIFICATION_FAILURES',
  'LOW_CONFIDENCE',
  'REVERIFICATION_REQUIRED'
]);

const VALID_ACTION_TYPES: ReadonlySet<RemediationActionType> = new Set([
  'REVERIFY_MEMORY',
  'MARK_POTENTIALLY_STALE',
  'PROPOSE_CORRECTION',
  'PROPOSE_SUPERSEDE',
  'PROPOSE_ARCHIVE',
  'REQUEST_HUMAN_REVIEW'
]);

export interface MemoryRemediationServiceOptions {
  readonly memoryService: MemoryService;
  readonly memoryRepo: MemoryRepository;
  readonly evidenceVerifier?: EvidenceVerificationEngine;
  readonly remediationRepo: RemediationRepository;
  readonly backgroundJobRepo: BackgroundJobRepository;
  readonly auditRepo: AuditRepository;
  readonly taskRepo: TaskRepository;
  readonly authorizer: MemoryAuthorizer;
  readonly hostAuthority: HostMemoryAuthority;
  readonly eventBus?: RuntimeEventBus;
}

class NonRetryableRemediationError extends Error {
  public readonly category: string;

  constructor(category: string, message: string) {
    super(message);
    this.name = 'NonRetryableRemediationError';
    this.category = category;
  }
}

export class MemoryRemediationService {
  private readonly memoryService: MemoryService;
  private readonly memoryRepo: MemoryRepository;
  private readonly evidenceVerifier?: EvidenceVerificationEngine;
  private readonly remediationRepo: RemediationRepository;
  private readonly backgroundJobRepo: BackgroundJobRepository;
  private readonly auditRepo: AuditRepository;
  private readonly taskRepo: TaskRepository;
  private readonly authorizer: MemoryAuthorizer;
  private readonly hostAuthority: HostMemoryAuthority;
  private readonly eventBus?: RuntimeEventBus;
  private systemTaskInitialized: boolean = false;

  constructor(options: MemoryRemediationServiceOptions) {
    this.memoryService = options.memoryService;
    this.memoryRepo = options.memoryRepo;
    this.evidenceVerifier = options.evidenceVerifier;
    this.remediationRepo = options.remediationRepo;
    this.backgroundJobRepo = options.backgroundJobRepo;
    this.auditRepo = options.auditRepo;
    this.taskRepo = options.taskRepo;
    this.authorizer = options.authorizer;
    this.hostAuthority = options.hostAuthority;
    this.eventBus = options.eventBus;
  }

  /**
   * Computes a deterministic snapshot of the target memory's claims, evidence,
   * associations, current/stale verifications, and active conflicts for tamper detection
   * and live pre-execution revalidation.
   */
  public buildEvidenceSnapshot(scope: ScopeIdentifier, memoryId: string): {
    readonly json: string;
    readonly hash: string;
    readonly claimIds: readonly string[];
    readonly evidenceIds: readonly string[];
  } {
    const claims = this.memoryRepo.getClaimsByMemoryId(memoryId, scope, { includeInvalidated: false });
    const evidence = this.memoryRepo.getEvidenceByMemoryId(memoryId, scope);
    const associations = this.memoryRepo.getClaimEvidenceAssociationsByMemoryId(memoryId, scope, {
      includeInvalidated: true
    });
    const verifications = claims.flatMap((c) =>
      this.memoryRepo.getVerificationsByClaimId(c.id, scope, { includeStale: true })
    );
    const conflicts = this.memoryRepo.listClaimConflicts({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      memoryId,
      includeHistorical: false
    });

    const snapshotObj = {
      claimIds: claims.map((c) => c.id).sort(),
      evidence: evidence.map((e) => ({
        id: e.id,
        relationship: e.relationship,
        snippetHash: e.snippetHash
      })).sort((a, b) => a.id.localeCompare(b.id)),
      associations: associations.map((a) => ({
        id: a.id,
        claimId: a.claimId,
        evidenceId: a.evidenceId,
        relationship: a.relationship,
        status: a.status
      })).sort((a, b) => a.id.localeCompare(b.id)),
      verifications: verifications.map((v) => ({
        id: v.id,
        claimId: v.claimId,
        evidenceId: v.evidenceId,
        proposedRelationship: v.proposedRelationship,
        verificationOutcome: v.verificationOutcome,
        confidence: v.confidence,
        status: v.status
      })).sort((a, b) => a.id.localeCompare(b.id)),
      conflictTypes: conflicts.conflicts
        .map((c) => `${c.claim.id}:${c.conflictType}`)
        .sort()
    };

    const json = canonicalJsonStringify(snapshotObj) ?? '{}';
    const hash = sha256Hex(json);
    return {
      json,
      hash,
      claimIds: snapshotObj.claimIds,
      evidenceIds: snapshotObj.evidence.map((e) => e.id)
    };
  }

  /**
   * Scans caller's authorized scope for all 7 health conditions and optionally creates
   * approval-backed remediation proposals (never auto-approving or auto-mutating).
   */
  public runProactiveMonitor(
    caller: CallerContext,
    options: ProactiveMonitorOptions = {}
  ): ProactiveMonitorResult {
    const verified = this.verifyCaller(caller, 'READ');
    const maxItems = options.maxItems ?? 100;
    const staleAfterDays = options.staleAfterDays ?? 30;
    const minConfidence = options.minConfidence ?? 0.6;
    const minRepeatedFailures = options.minRepeatedFailures ?? 2;
    const proposeRemediations = options.proposeRemediations ?? true;
    const now = options.now ?? new Date();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();

    if (!Number.isInteger(maxItems) || maxItems < 1 || maxItems > 500) {
      throw new ValidationError('Proactive monitor maxItems must be an integer between 1 and 500.');
    }

    if (proposeRemediations) {
      this.verifyCaller(verified, 'WRITE');
    }

    const activeMemories = options.memoryIds && options.memoryIds.length > 0
      ? options.memoryIds
        .slice(0, maxItems)
        .map((id) => this.memoryService.getMemoryById(verified, id))
        .filter((m): m is Memory => Boolean(m && m.status === 'ACTIVE'))
      : this.memoryService.listMemories(verified, { status: 'ACTIVE', limit: maxItems });

    const scope: ScopeIdentifier = verified.scope;
    const currentVerifs = this.memoryRepo.listClaimVerifications({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      status: 'CURRENT'
    });
    const allVerifsWithStale = this.memoryRepo.listClaimVerifications({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      includeStale: true
    });
    const pastReports = this.backgroundJobRepo.listMaintenanceReports({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      limit: 25
    });

    const failureCountByMemoryId = new Map<string, number>();
    for (const r of pastReports) {
      for (const f of r.findings) {
        if (f.category === 'VERIFICATION_FAILED' && f.memoryId) {
          failureCountByMemoryId.set(f.memoryId, (failureCountByMemoryId.get(f.memoryId) ?? 0) + 1);
        }
      }
    }

    const activeConflicts = this.memoryRepo.listClaimConflicts({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      includeHistorical: false,
      limit: maxItems
    });
    const conflictsByMemoryId = new Map<string, typeof activeConflicts.conflicts[number][]>();
    for (const c of activeConflicts.conflicts) {
      for (const origin of c.memories) {
        const list = conflictsByMemoryId.get(origin.memoryId) ?? [];
        list.push(c);
        conflictsByMemoryId.set(origin.memoryId, list);
      }
    }

    const maintenanceFindings: MemoryMaintenanceFinding[] = [];
    const recommendations = new Set<string>();
    const createdProposals: RemediationProposal[] = [];
    let deduplicatedCount = 0;
    let staleDetected = 0;
    let inconsistenciesDetected = 0;
    let conflictsDetected = activeConflicts.conflicts.length;
    const conflictsByType: Record<string, number> = {};
    for (const c of activeConflicts.conflicts) {
      conflictsByType[c.conflictType] = (conflictsByType[c.conflictType] ?? 0) + 1;
    }

    const queueCandidate = (candidate: {
      readonly memory: Memory;
      readonly findingType: RemediationFindingType;
      readonly actionType: RemediationActionType;
      readonly severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH';
      readonly reason: string;
      readonly claimId?: string | null;
      readonly evidenceId?: string | null;
      readonly dedupKey: string;
      readonly actionPayload?: RemediationActionPayload;
    }) => {
      maintenanceFindings.push({
        category:
          candidate.findingType === 'STALE_MEMORY'
            ? 'STALE_MEMORY'
            : candidate.findingType === 'CONFLICTING_CLAIMS'
              ? 'CONFLICT'
              : candidate.findingType === 'REPEATED_VERIFICATION_FAILURES'
                ? 'VERIFICATION_FAILED'
                : 'INCONSISTENCY',
        severity: candidate.severity,
        memoryId: candidate.memory.id,
        ...(candidate.claimId ? { claimId: candidate.claimId } : {}),
        ...(candidate.evidenceId ? { evidenceId: candidate.evidenceId } : {}),
        message: candidate.reason,
        details: {
          findingType: candidate.findingType,
          recommendedAction: candidate.actionType,
          scopeType: scope.scopeType,
          scopeId: scope.scopeId,
          detectedAt: nowIso
        }
      });

      if (!proposeRemediations) {
        return;
      }

      const result = this.createProposalInternal(verified, candidate.memory, {
        targetMemoryId: candidate.memory.id,
        findingType: candidate.findingType,
        actionType: candidate.actionType,
        severity: candidate.severity,
        reason: candidate.reason,
        claimId: candidate.claimId ?? null,
        evidenceId: candidate.evidenceId ?? null,
        dedupKey: candidate.dedupKey,
        actionPayload: candidate.actionPayload
      }, now);

      if (result.deduplicated) {
        deduplicatedCount += 1;
      } else {
        createdProposals.push(result.proposal);
      }
    };

    for (const memory of activeMemories) {
      const claims = this.memoryRepo.getClaimsByMemoryId(memory.id, scope);
      const claimIds = new Set(claims.map((c) => c.id));
      const assocsAll = this.memoryRepo.getClaimEvidenceAssociationsByMemoryId(memory.id, scope, {
        includeInvalidated: true
      });
      const activeAssocs = assocsAll.filter((a) => a.status === 'ACTIVE');
      const invalidatedAssocs = assocsAll.filter((a) => a.status === 'INVALIDATED');
      const memCurrentVerifs = currentVerifs.filter((v) => claimIds.has(v.claimId));
      const memStaleVerifs = allVerifsWithStale.filter((v) => v.status === 'STALE' && claimIds.has(v.claimId));

      // 1. Conflicting claims
      const memConflicts = conflictsByMemoryId.get(memory.id) ?? [];
      for (const conflict of memConflicts) {
        queueCandidate({
          memory,
          findingType: 'CONFLICTING_CLAIMS',
          actionType: 'REQUEST_HUMAN_REVIEW',
          severity: conflict.conflictType === 'VERIFIED_CONTRADICTION' || conflict.conflictType === 'EXPLICIT_CONTRADICTION'
            ? 'HIGH'
            : 'MEDIUM',
          reason: `Active conflict (${conflict.conflictType}) affects claim '${conflict.claim.id}' on memory '${memory.id}'.`,
          claimId: conflict.claim.id,
          dedupKey: `conflict:${conflict.claim.id}:${conflict.conflictType}`
        });
        recommendations.add(`Human review requested for conflict '${conflict.claim.id}' on memory '${memory.id}'.`);
      }

      // 2. Evidence that no longer supports a claim (active SUPPORTS association downgraded/contradicted
      // or unsupported CONTRADICTS verification)
      const verifByPair = new Map<string, (typeof memCurrentVerifs)[number]>();
      for (const v of memCurrentVerifs) {
        verifByPair.set(`${v.claimId}:${v.evidenceId}`, v);
      }
      const downgradedSupportAssoc = activeAssocs.find((a) => {
        if (a.relationship !== 'SUPPORTS') {
          return false;
        }
        const v = verifByPair.get(`${a.claimId}:${a.evidenceId}`);
        return Boolean(
          v &&
          (v.proposedRelationship === 'CONTRADICTS' ||
            v.proposedRelationship === 'LIMITATION' ||
            v.proposedRelationship === 'INSUFFICIENT' ||
            v.verificationOutcome === 'INSUFFICIENT')
        );
      });
      const fallbackUnsupported =
        !downgradedSupportAssoc && memConflicts.length === 0
          ? memCurrentVerifs.find((v) => v.proposedRelationship === 'CONTRADICTS')
          : undefined;
      const firstUnsupported = downgradedSupportAssoc
        ? verifByPair.get(`${downgradedSupportAssoc.claimId}:${downgradedSupportAssoc.evidenceId}`)!
        : fallbackUnsupported;
      if (firstUnsupported) {
        queueCandidate({
          memory,
          findingType: 'EVIDENCE_UNSUPPORTED',
          actionType: 'REQUEST_HUMAN_REVIEW',
          severity: 'HIGH',
          reason: `Verification indicates evidence '${firstUnsupported.evidenceId}' no longer supports claim '${firstUnsupported.claimId}' (proposedRelationship=${firstUnsupported.proposedRelationship}, outcome=${firstUnsupported.verificationOutcome}).`,
          claimId: firstUnsupported.claimId,
          evidenceId: firstUnsupported.evidenceId,
          dedupKey: `unsupported:${firstUnsupported.claimId}:${firstUnsupported.evidenceId}`
        });
      }

      // 3. Invalidated verification results / invalidated associations
      if (memStaleVerifs.length > 0 || (invalidatedAssocs.length > 0 && activeAssocs.length === 0)) {
        inconsistenciesDetected += 1;
        const sampleVerif = memStaleVerifs[0];
        queueCandidate({
          memory,
          findingType: 'INVALIDATED_VERIFICATION',
          actionType: 'REVERIFY_MEMORY',
          severity: 'MEDIUM',
          reason: memStaleVerifs.length > 0
            ? `Memory '${memory.id}' has ${memStaleVerifs.length} invalidated/stale verification record(s).`
            : `Memory '${memory.id}' has invalidated claim-evidence associations requiring re-verification.`,
          claimId: sampleVerif?.claimId ?? null,
          evidenceId: sampleVerif?.evidenceId ?? null,
          dedupKey: `invalidated:${memory.id}:v${memory.version}`
        });
      }

      // 4. Repeated verification failures
      const unresolvedVerifs = memCurrentVerifs.filter(
        (v) => v.verificationOutcome === 'AMBIGUOUS' || v.verificationOutcome === 'INSUFFICIENT'
      );
      const recordedFailures = failureCountByMemoryId.get(memory.id) ?? 0;
      const totalFailureSignals = recordedFailures + unresolvedVerifs.length;
      if (totalFailureSignals >= minRepeatedFailures) {
        queueCandidate({
          memory,
          findingType: 'REPEATED_VERIFICATION_FAILURES',
          actionType: 'REQUEST_HUMAN_REVIEW',
          severity: 'MEDIUM',
          reason: `Memory '${memory.id}' has ${totalFailureSignals} repeated verification failure/unresolved signals.`,
          claimId: unresolvedVerifs[0]?.claimId ?? null,
          dedupKey: `repeated-fail:${memory.id}:v${memory.version}`
        });
      }

      // 5. Low-confidence or insufficiently supported memories
      const lowConfVerifs = memCurrentVerifs.filter(
        (v) =>
          v.verificationOutcome === 'INSUFFICIENT' ||
          (v.confidence !== null && v.confidence < minConfidence)
      );
      if (lowConfVerifs.length > 0) {
        const sample = lowConfVerifs[0]!;
        queueCandidate({
          memory,
          findingType: 'LOW_CONFIDENCE',
          actionType: 'REVERIFY_MEMORY',
          severity: 'MEDIUM',
          reason: sample.confidence !== null && sample.confidence < minConfidence
            ? `Memory '${memory.id}' verification confidence (${sample.confidence}) is below threshold (${minConfidence}).`
            : `Memory '${memory.id}' has insufficient structured verification support.`,
          claimId: sample.claimId,
          evidenceId: sample.evidenceId,
          dedupKey: `low-conf:${memory.id}:v${memory.version}`
        });
      }

      // 6. Memories requiring re-verification (unverified active claim-evidence pairs)
      const currentPairKeys = new Set(memCurrentVerifs.map((v) => `${v.claimId}:${v.evidenceId}`));
      const unverifiedAssocs = activeAssocs.filter((a) => !currentPairKeys.has(`${a.claimId}:${a.evidenceId}`));
      if (unverifiedAssocs.length > 0) {
        const firstUnverified = unverifiedAssocs[0]!;
        queueCandidate({
          memory,
          findingType: 'REVERIFICATION_REQUIRED',
          actionType: 'REVERIFY_MEMORY',
          severity: 'LOW',
          reason: `Memory '${memory.id}' has ${unverifiedAssocs.length} unverified claim-evidence pair(s).`,
          claimId: firstUnverified.claimId,
          evidenceId: firstUnverified.evidenceId,
          dedupKey: `reverify:${memory.id}:v${memory.version}`,
          actionPayload: {
            claimIds: Array.from(new Set(unverifiedAssocs.map((a) => a.claimId))),
            evidenceIds: Array.from(new Set(unverifiedAssocs.map((a) => a.evidenceId)))
          }
        });
      }

      // 7. Potentially stale memories (Age alone NEVER marks a memory false!)
      if (options.includeStale ?? true) {
        const lastTouchIso = memory.lastAccessedAt ?? memory.updatedAt;
        const lastTouchMs = new Date(lastTouchIso).getTime();
        const ageMs = Number.isFinite(lastTouchMs) ? Math.max(0, nowMs - lastTouchMs) : 0;
        const ageDays = Math.floor(ageMs / 86_400_000);
        if (ageMs >= staleAfterDays * 86_400_000) {
          staleDetected += 1;
          queueCandidate({
            memory,
            findingType: 'STALE_MEMORY',
            actionType: 'MARK_POTENTIALLY_STALE',
            severity: 'LOW',
            reason: `Memory '${memory.id}' has not been updated or accessed in ${ageDays} day(s) (>= ${staleAfterDays}); age suggests review without assuming falsity.`,
            dedupKey: `stale:${memory.id}:v${memory.version}`,
            actionPayload: {
              staleReason: `Age ${ageDays}d exceeded ${staleAfterDays}d staleness review threshold.`
            }
          });
          recommendations.add(`Review potentially stale memory '${memory.id}' (never treated as automatically false).`);
        }
      }
    }

    const summary: MemoryMaintenanceReportSummary = {
      totalActiveMemoriesScanned: activeMemories.length,
      verifiedPairsCount: 0,
      failedVerificationsCount: 0,
      staleMemoriesDetected: staleDetected,
      inconsistenciesDetected,
      activeConflictsDetected: conflictsDetected,
      conflictsByType,
      retriedVerificationsCount: 0,
      autoMutatedCount: 0, // Strictly zero unapproved mutations
      pendingApprovalActionsCount: createdProposals.length
    };

    const report = this.backgroundJobRepo.saveMaintenanceReport({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      requestedBy: verified.principalId ?? verified.actor,
      operations: ['DETECT_STALE', 'CONSISTENCY_CHECK', 'MONITOR_CONFLICTS', 'VERIFY_MEMORIES'],
      status: createdProposals.length > 0 ? 'AWAITING_APPROVAL' : 'COMPLETED',
      summary,
      findings: maintenanceFindings,
      recommendations: Array.from(recommendations),
      createdAt: nowIso
    });

    return {
      scannedMemoriesCount: activeMemories.length,
      findingsCount: maintenanceFindings.length,
      createdProposals,
      deduplicatedCount,
      report
    };
  }

  /**
   * Explicitly creates an approval-backed remediation proposal for a scoped memory.
   */
  public createProposal(
    caller: CallerContext,
    input: CreateRemediationProposalInput,
    now: Date = new Date()
  ): { readonly proposal: RemediationProposal; readonly deduplicated: boolean } {
    const verified = this.verifyCaller(caller, 'WRITE');

    if (!input || typeof input !== 'object') {
      throw new ValidationError('CreateRemediationProposalInput must be an object.');
    }
    if (!input.targetMemoryId || typeof input.targetMemoryId !== 'string' || input.targetMemoryId.trim() === '') {
      throw new ValidationError('targetMemoryId must be a non-empty string.');
    }
    if (!VALID_FINDING_TYPES.has(input.findingType)) {
      throw new ValidationError(`Invalid remediation findingType '${String(input.findingType)}'.`);
    }
    if (!VALID_ACTION_TYPES.has(input.actionType)) {
      throw new ValidationError(`Invalid remediation actionType '${String(input.actionType)}'.`);
    }
    if (!input.reason || typeof input.reason !== 'string' || input.reason.trim() === '') {
      throw new ValidationError('Remediation reason must be non-empty.');
    }

    if (
      (input.actionType === 'PROPOSE_CORRECTION' || input.actionType === 'PROPOSE_SUPERSEDE') &&
      (!input.actionPayload?.proposedContent || input.actionPayload.proposedContent.trim() === '')
    ) {
      throw new ValidationError(
        `Action '${input.actionType}' requires non-empty actionPayload.proposedContent.`
      );
    }

    const memory = this.memoryService.getMemoryById(verified, input.targetMemoryId.trim());
    if (!memory) {
      throw new RemediationNotFoundError(input.targetMemoryId);
    }

    return this.createProposalInternal(verified, memory, input, now);
  }

  private createProposalInternal(
    verifiedCaller: CallerContext,
    memory: Memory,
    input: CreateRemediationProposalInput,
    now: Date
  ): { readonly proposal: RemediationProposal; readonly deduplicated: boolean } {
    const nowIso = now.toISOString();
    const expiresInMs = input.expiresInMs ?? DEFAULT_EXPIRY_MS;
    if (!Number.isInteger(expiresInMs) || expiresInMs < 100 || expiresInMs > 90 * 24 * 60 * 60_000) {
      throw new ValidationError('expiresInMs must be an integer between 100 and 7776000000.');
    }
    const maxRetries = input.maxRetries ?? 2;
    if (!Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 10) {
      throw new ValidationError('maxRetries must be an integer between 0 and 10.');
    }

    const snapshot = this.buildEvidenceSnapshot(verifiedCaller.scope, memory.id);
    const dedupKey = input.dedupKey?.trim() || `${input.findingType}:${memory.id}:v${memory.version}`;
    const expiresAt = new Date(now.getTime() + expiresInMs).toISOString();
    const contentHash = sha256Hex(memory.content);

    const { proposal, deduplicated } = this.remediationRepo.createProposal({
      id: input.id,
      scopeType: verifiedCaller.scope.scopeType,
      scopeId: verifiedCaller.scope.scopeId,
      findingType: input.findingType,
      actionType: input.actionType,
      targetMemoryId: memory.id,
      targetKey: memory.key,
      targetStatusAtProposal: memory.status,
      targetVersion: memory.version,
      targetContentHash: contentHash,
      claimId: input.claimId ?? null,
      evidenceId: input.evidenceId ?? null,
      reportId: input.reportId ?? null,
      scheduleId: input.scheduleId ?? null,
      dedupKey,
      reason: defaultSecretScrubber.scrub(input.reason.trim()),
      severity: input.severity ?? 'MEDIUM',
      actionPayload: input.actionPayload ?? {},
      evidenceSnapshotJson: snapshot.json,
      evidenceSnapshotHash: snapshot.hash,
      requiresApproval: true,
      createdBy: verifiedCaller.actor,
      ownerPrincipalId: verifiedCaller.principalId ?? verifiedCaller.actor,
      maxRetries,
      expiresAt,
      nowIso
    });

    if (!deduplicated) {
      this.appendAudit(verifiedCaller, 'MEMORY_REMEDIATION_DETECTED', {
        proposalId: proposal.id,
        findingType: proposal.findingType,
        targetMemoryId: proposal.targetMemoryId,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId
      });
      this.appendAudit(verifiedCaller, 'MEMORY_REMEDIATION_PROPOSED', {
        proposalId: proposal.id,
        actionType: proposal.actionType,
        targetMemoryId: proposal.targetMemoryId,
        targetVersion: proposal.targetVersion,
        proposalDigest: proposal.proposalDigest,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId
      });
      this.emitProposalUpdated(proposal);
    }

    return { proposal, deduplicated };
  }

  public getProposal(
    caller: CallerContext,
    proposalId: string
  ): {
    readonly proposal: RemediationProposal;
    readonly approval: RemediationApprovalRecord | null;
    readonly history: readonly RemediationHistoryEvent[];
  } {
    const verified = this.verifyCaller(caller, 'READ');
    const proposal = this.remediationRepo.getProposalById(proposalId);
    if (!proposal) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(proposal, verified);
    return {
      proposal,
      approval: this.remediationRepo.getApprovalByProposalId(proposal.id),
      history: this.remediationRepo.listHistoryEvents(proposal.id)
    };
  }

  public listProposals(
    caller: CallerContext,
    filter: Omit<ListRemediationsFilter, 'scopeType' | 'scopeId'> = {}
  ): RemediationProposal[] {
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.listProposals({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  public listHistory(caller: CallerContext, proposalId: string): RemediationHistoryEvent[] {
    const verified = this.verifyCaller(caller, 'READ');
    const proposal = this.remediationRepo.getProposalById(proposalId);
    if (!proposal) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(proposal, verified);
    return this.remediationRepo.listHistoryEvents(proposalId);
  }

  /**
   * Explicit human authorization gate: requires caller.actor === 'USER' and 'APPROVE'
   * permission within matching scope. Rejects AGENT/SYSTEM/MEMBER/VIEWER & cross-scope attempts.
   */
  public approveProposal(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    proposalId: string,
    decision: 'APPROVED' | 'REJECTED',
    options: {
      readonly reason?: string;
      readonly enqueueExecution?: boolean;
      readonly now?: Date;
    } = {}
  ): {
    readonly proposal: RemediationProposal;
    readonly approval: RemediationApprovalRecord;
    readonly job: BackgroundJob | null;
  } {
    const verified = this.authorizer.verify(caller);
    validateScope(verified.scope.scopeType, verified.scope.scopeId);

    if (verified.actor !== 'USER') {
      this.appendAudit(verified, 'MEMORY_ACCESS_DENIED', {
        reason: 'NON_USER_REMEDIATION_APPROVAL_ATTEMPT',
        proposalId,
        actor: verified.actor
      });
      throw new SecurityViolationError(
        `Only human USER callers may approve or reject remediation proposals (received actor='${verified.actor}').`,
        'UNAUTHORIZED_APPROVAL',
        { proposalId, actor: verified.actor }
      );
    }

    const perms = verified.permissions instanceof Set
      ? verified.permissions
      : new Set(verified.permissions);
    if (!perms.has('APPROVE')) {
      this.appendAudit(verified, 'MEMORY_ACCESS_DENIED', {
        reason: 'MISSING_APPROVE_PERMISSION',
        proposalId
      });
      throw new SecurityViolationError(
        `Caller '${verified.principalId ?? verified.actor}' lacks 'APPROVE' permission for remediation decision.`,
        'PERMISSION_DENIED',
        { proposalId }
      );
    }

    if (decision !== 'APPROVED' && decision !== 'REJECTED') {
      throw new ValidationError("Remediation decision must be 'APPROVED' or 'REJECTED'.");
    }

    const existing = this.remediationRepo.getProposalById(proposalId);
    if (!existing) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(existing, verified);

    const decidedBy = typeof principal === 'string' ? principal : principal.principalId;
    const now = options.now ?? new Date();
    const startWallMs = Date.now();
    const nowIso = now.toISOString();
    const currentNowIso = (): string =>
      new Date(now.getTime() + Math.max(0, Date.now() - startWallMs)).toISOString();

    const { proposal, approval } = this.remediationRepo.recordApprovalDecision({
      proposalId,
      decision,
      decidedBy,
      reason: options.reason,
      nowIso
    });

    this.appendAudit(
      verified,
      decision === 'APPROVED' ? 'MEMORY_REMEDIATION_APPROVED' : 'MEMORY_REMEDIATION_REJECTED',
      {
        proposalId: proposal.id,
        actionType: proposal.actionType,
        targetMemoryId: proposal.targetMemoryId,
        decision,
        decidedBy,
        boundProposalDigest: approval.boundProposalDigest,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId
      }
    );

    let job: BackgroundJob | null = null;
    if (decision === 'APPROVED' && (options.enqueueExecution ?? true)) {
      const createdJob = this.enqueueExecutionJobInternal(verified, proposal, now);
      this.remediationRepo.linkBackgroundJob(proposal.id, createdJob.id, nowIso);
      job = createdJob;
    }

    const updatedProposal = this.remediationRepo.getProposalById(proposal.id)!;
    this.emitProposalUpdated(updatedProposal);
    return { proposal: updatedProposal, approval, job };
  }

  public cancelProposal(
    caller: CallerContext,
    proposalId: string,
    reason: string = 'Cancelled by caller',
    now: Date = new Date()
  ): RemediationProposal {
    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = this.remediationRepo.getProposalById(proposalId);
    if (!existing) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(existing, verified);
    this.assertOwnershipOrAdmin(existing, verified, 'cancel');

    const nowIso = now.toISOString();
    const cancelled = this.remediationRepo.db.transaction(() => {
      const updated = this.remediationRepo.cancelProposal(
        proposalId,
        verified.principalId ?? verified.actor,
        reason,
        nowIso
      );
      if (updated.backgroundJobId) {
        const job = this.backgroundJobRepo.getJobById(updated.backgroundJobId);
        if (job && job.status !== 'COMPLETED' && job.status !== 'FAILED' && job.status !== 'CANCELLED') {
          this.backgroundJobRepo.cancelJob(job.id, reason, nowIso);
        }
      }
      return updated;
    });

    this.appendAudit(verified, 'MEMORY_REMEDIATION_CANCELLED', {
      proposalId: cancelled.id,
      reason,
      scopeType: cancelled.scopeType,
      scopeId: cancelled.scopeId
    });
    this.emitProposalUpdated(cancelled);
    return cancelled;
  }

  /**
   * Enqueues or returns the idempotent background job executing an APPROVED remediation proposal.
   */
  public enqueueExecutionJob(
    caller: CallerContext,
    proposalId: string,
    now: Date = new Date()
  ): BackgroundJob {
    const verified = this.verifyCaller(caller, 'WRITE');
    const proposal = this.remediationRepo.getProposalById(proposalId);
    if (!proposal) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(proposal, verified);
    if (proposal.status !== 'APPROVED' && proposal.status !== 'RETRYING') {
      throw new RemediationConflictError(
        `Remediation proposal '${proposalId}' must be APPROVED before scheduling execution (current=${proposal.status}).`,
        proposalId
      );
    }
    const job = this.enqueueExecutionJobInternal(verified, proposal, now);
    this.remediationRepo.linkBackgroundJob(proposal.id, job.id, now.toISOString());
    return job;
  }

  private enqueueExecutionJobInternal(
    verifiedCaller: CallerContext,
    proposal: RemediationProposal,
    now: Date
  ): BackgroundJob {
    const nowIso = now.toISOString();
    const idempotencyKey = `remediation:${proposal.id}`;
    const existing = this.backgroundJobRepo.getActiveOrCompletedJobByIdempotencyKey(
      proposal.scopeType,
      proposal.scopeId,
      idempotencyKey
    );
    if (existing) {
      return existing;
    }

    return this.backgroundJobRepo.createJob({
      name: `remediate-${proposal.actionType.toLowerCase()}-${proposal.id.slice(0, 8)}`,
      jobKind: 'MEMORY_REMEDIATION',
      goal: `Execute approved memory remediation (${proposal.actionType}) on memory ${proposal.targetMemoryId}`,
      status: 'SCHEDULED',
      priority: proposal.severity === 'HIGH' ? 90 : proposal.severity === 'MEDIUM' ? 75 : 60,
      scopeType: proposal.scopeType,
      scopeId: proposal.scopeId,
      createdBy: verifiedCaller.actor,
      ownerPrincipalId: proposal.ownerPrincipalId,
      callerRole: 'AGENT',
      idempotencyKey,
      timezone: 'UTC',
      scheduledFor: nowIso,
      nextAttemptAt: nowIso,
      requiresApproval: false,
      approvalStatus: 'NOT_REQUIRED',
      maxRetries: proposal.maxRetries,
      baseRetryDelayMs: 500,
      maxRetryDelayMs: 30_000,
      executionTimeoutMs: 120_000,
      remediationProposalId: proposal.id,
      payloadJson: JSON.stringify({ remediationProposalId: proposal.id }),
      createdAt: nowIso
    });
  }

  /**
   * Executes an APPROVED remediation proposal under active worker lease & fencing protection.
   * Revalidates HMAC approval binding, target memory version/content, and live evidence snapshot
   * immediately prior to committing any change.
   */
  public async executeApprovedRemediation(
    proposalId: string,
    options: {
      readonly workerId: string;
      readonly jobId?: string | null;
      readonly agentCaller?: CallerContext;
      readonly lease?: JobLeaseCredentials;
      readonly now?: Date;
    }
  ): Promise<RemediationProposal> {
    const now = options.now ?? new Date();
    const startWallMs = Date.now();
    const nowIso = now.toISOString();
    const currentNowIso = (): string =>
      new Date(now.getTime() + Math.max(0, Date.now() - startWallMs)).toISOString();

    const { proposal, approval } = this.remediationRepo.verifyAndBeginExecution(
      proposalId,
      options.workerId,
      nowIso
    );

    const scope: ScopeIdentifier = {
      scopeType: proposal.scopeType,
      scopeId: proposal.scopeId
    };

    try {
      // 1. Verify worker lease BEFORE mutating or doing expensive work
      if (options.lease && options.jobId) {
        this.backgroundJobRepo.leaseRepo.assertValidLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: options.jobId,
          workerId: options.lease.workerId,
          leaseToken: options.lease.leaseToken,
          fencingToken: options.lease.fencingToken,
          nowIso: currentNowIso()
        });
      }

      // 2. Revalidate live target memory state immediately prior to execution
      const currentMemory = this.memoryRepo.getMemoryById(proposal.targetMemoryId, scope);
      if (!currentMemory) {
        throw new NonRetryableRemediationError(
          'STALE_TARGET',
          `Target memory '${proposal.targetMemoryId}' no longer exists.`
        );
      }
      if (
        currentMemory.status !== proposal.targetStatusAtProposal ||
        currentMemory.version !== proposal.targetVersion ||
        sha256Hex(currentMemory.content) !== proposal.targetContentHash
      ) {
        throw new NonRetryableRemediationError(
          'STALE_TARGET',
          `Target memory '${proposal.targetMemoryId}' changed since proposal creation (expected status=${proposal.targetStatusAtProposal}/v${proposal.targetVersion}, got status=${currentMemory.status}/v${currentMemory.version}).`
        );
      }

      // 3. Revalidate live evidence & conflict snapshot immediately prior to execution
      const liveSnapshot = this.buildEvidenceSnapshot(scope, currentMemory.id);
      if (liveSnapshot.hash !== proposal.evidenceSnapshotHash) {
        throw new NonRetryableRemediationError(
          'STALE_EVIDENCE',
          `Evidence, associations, or verification state changed between proposal/approval and execution for memory '${currentMemory.id}'.`
        );
      }

      // 4. Execute exact bound action
      let executionResult: Record<string, unknown>;
      if (proposal.actionType === 'REVERIFY_MEMORY') {
        executionResult = await this.executeReverifyAction(proposal, currentMemory, options.agentCaller);
      } else if (proposal.actionType === 'MARK_POTENTIALLY_STALE') {
        executionResult = this.executeMarkPotentiallyStale(proposal, currentMemory, approval, nowIso);
      } else if (proposal.actionType === 'PROPOSE_CORRECTION') {
        executionResult = this.executeCorrectionAction(proposal, currentMemory, approval, nowIso);
      } else if (proposal.actionType === 'PROPOSE_SUPERSEDE') {
        executionResult = this.executeSupersedeAction(proposal, currentMemory, approval, nowIso);
      } else if (proposal.actionType === 'PROPOSE_ARCHIVE') {
        executionResult = this.executeArchiveAction(proposal, currentMemory, approval, nowIso);
      } else {
        executionResult = this.executeHumanReviewAck(proposal, currentMemory, approval, nowIso);
      }

      // 5. Fence check right before marking COMPLETED & consuming approval grant
      if (options.lease && options.jobId) {
        this.backgroundJobRepo.leaseRepo.assertValidLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: options.jobId,
          workerId: options.lease.workerId,
          leaseToken: options.lease.leaseToken,
          fencingToken: options.lease.fencingToken,
          nowIso: currentNowIso()
        });
      }

      const completed = this.remediationRepo.completeExecution({
        proposalId: proposal.id,
        approvalId: approval.id,
        jobId: options.jobId ?? null,
        actor: options.workerId,
        result: executionResult,
        nowIso: currentNowIso()
      });

      this.appendAudit(
        this.hostAuthority.authorizeSystem({ scope, principalId: approval.decidedBy }),
        'MEMORY_REMEDIATION_EXECUTED',
        {
          proposalId: completed.id,
          approvalId: approval.id,
          actionType: completed.actionType,
          targetMemoryId: completed.targetMemoryId,
          decidedBy: approval.decidedBy,
          scopeType: completed.scopeType,
          scopeId: completed.scopeId
        }
      );

      this.emitProposalUpdated(completed);
      return completed;
    } catch (err) {
      const msg = defaultSecretScrubber.scrub(err instanceof Error ? err.message : String(err));
      const endIso = currentNowIso();

      // Re-throw lease loss immediately without mutating proposal state under stale lease!
      if (err instanceof Error && err.name === 'LeaseFencingError') {
        this.appendAudit(
          this.hostAuthority.authorizeSystem({ scope }),
          'WORKER_LEASE_FENCING_REJECTED',
          {
            proposalId: proposal.id,
            workerId: options.workerId,
            jobId: options.jobId ?? null,
            reason: msg
          }
        );
        throw err;
      }

      if (err instanceof NonRetryableRemediationError) {
        const failed = this.remediationRepo.failExecution({
          proposalId: proposal.id,
          actor: options.workerId,
          failureCategory: err.category,
          errorSummary: msg,
          nowIso: endIso
        });
        this.emitProposalUpdated(failed);
        throw err;
      }

      if (proposal.attemptCount <= proposal.maxRetries) {
        const delayMs = computeExponentialBackoffMs(proposal.attemptCount, 500, 30_000);
        const retrying = this.remediationRepo.scheduleRetryExecution({
          proposalId: proposal.id,
          actor: options.workerId,
          failureCategory: 'TRANSIENT',
          errorSummary: msg,
          nextRetryAt: new Date(now.getTime() + delayMs).toISOString(),
          nowIso: endIso
        });
        this.emitProposalUpdated(retrying);
      } else {
        const failed = this.remediationRepo.failExecution({
          proposalId: proposal.id,
          actor: options.workerId,
          failureCategory: 'PERMANENT',
          errorSummary: msg,
          nowIso: endIso
        });
        this.emitProposalUpdated(failed);
      }
      throw err;
    }
  }

  private async executeReverifyAction(
    proposal: RemediationProposal,
    targetMemory: Memory,
    providedAgentCaller?: CallerContext
  ): Promise<Record<string, unknown>> {
    if (!this.evidenceVerifier) {
      throw new NonRetryableRemediationError(
        'VALIDATION',
        'EvidenceVerificationEngine is required to execute REVERIFY_MEMORY remediation.'
      );
    }

    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const agentCaller = providedAgentCaller ?? this.createScopedAgentCaller(scope, `remed-${proposal.id}`);
    const assocs = this.memoryRepo.getClaimEvidenceAssociationsByMemoryId(targetMemory.id, scope);
    if (assocs.length === 0) {
      return { verifiedPairs: 0, message: 'No active claim-evidence associations remaining to re-verify.' };
    }

    let verifiedPairs = 0;
    const outcomes: Array<Record<string, unknown>> = [];
    for (const assoc of assocs) {
      const res = await this.evidenceVerifier.verifyClaimAgainstEvidence(agentCaller, {
        claimId: assoc.claimId,
        evidenceId: assoc.evidenceId,
        assumptions: ['remediation_reverify']
      });
      if (!res.ok) {
        const isTransient =
          res.errorCode === 'PROVIDER_UNAVAILABLE' ||
          res.errorCode === 'VERIFICATION_TIMEOUT' ||
          res.errorCode === 'RATE_LIMITED' ||
          res.errorCode === 'PROVIDER_ERROR';
        if (isTransient) {
          throw new Error(res.failureReason ?? res.errorCode ?? 'Transient verification error');
        }
        throw new NonRetryableRemediationError('VALIDATION', res.failureReason ?? 'Verification rejected target.');
      }
      verifiedPairs += 1;
      outcomes.push({
        claimId: assoc.claimId,
        evidenceId: assoc.evidenceId,
        outcome: res.outcome,
        proposedRelationship: res.proposedRelationship
      });
    }

    return { verifiedPairs, outcomes };
  }

  private executeMarkPotentiallyStale(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    nowIso: string
  ): Record<string, unknown> {
    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const existingMeta = safeParseObj(targetMemory.metadataJson);
    const sysCaller = this.hostAuthority.authorizeSystem({
      scope,
      principalId: approval.decidedBy
    });

    const updated = this.memoryService.updateMemory(sysCaller, targetMemory.id, {
      metadata: {
        ...existingMeta,
        remediationFlags: {
          potentiallyStale: true,
          flaggedAt: nowIso,
          proposalId: proposal.id,
          approvalId: approval.id,
          approvedBy: approval.decidedBy,
          reason: proposal.actionPayload.staleReason ?? proposal.reason
        }
      }
    });

    return {
      memoryId: updated.id,
      version: updated.version,
      markedPotentiallyStale: true
    };
  }

  private executeCorrectionAction(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    nowIso: string
  ): Record<string, unknown> {
    const nextContent = proposal.actionPayload.proposedContent?.trim();
    if (!nextContent) {
      throw new NonRetryableRemediationError('VALIDATION', 'PROPOSE_CORRECTION requires actionPayload.proposedContent.');
    }

    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const existingMeta = safeParseObj(targetMemory.metadataJson);
    const sysCaller = this.hostAuthority.authorizeSystem({
      scope,
      principalId: approval.decidedBy
    });

    const updated = this.memoryService.updateMemory(sysCaller, targetMemory.id, {
      content: nextContent,
      ...(proposal.actionPayload.proposedCategory ? { category: proposal.actionPayload.proposedCategory } : {}),
      ...(proposal.actionPayload.proposedPriority !== undefined ? { priority: proposal.actionPayload.proposedPriority } : {}),
      ...(proposal.actionPayload.proposedTags ? { tags: [...proposal.actionPayload.proposedTags] } : {}),
      metadata: {
        ...existingMeta,
        lastRemediationCorrection: {
          proposalId: proposal.id,
          approvalId: approval.id,
          approvedBy: approval.decidedBy,
          correctedAt: nowIso,
          note: proposal.actionPayload.correctionNote ?? proposal.reason
        }
      }
    });

    return {
      memoryId: updated.id,
      previousVersion: proposal.targetVersion,
      newVersion: updated.version
    };
  }

  private executeSupersedeAction(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    nowIso: string
  ): Record<string, unknown> {
    const replacementContent = proposal.actionPayload.proposedContent?.trim();
    if (!replacementContent) {
      throw new NonRetryableRemediationError('VALIDATION', 'PROPOSE_SUPERSEDE requires actionPayload.proposedContent.');
    }

    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const replacement = this.memoryRepo.transaction(() => {
      const rep = this.memoryRepo.createMemory({
        category: proposal.actionPayload.proposedCategory ?? targetMemory.category,
        scopeType: targetMemory.scopeType,
        scopeId: targetMemory.scopeId,
        key: proposal.actionPayload.proposedKey ?? targetMemory.key,
        content: replacementContent,
        status: 'PENDING_APPROVAL',
        priority: proposal.actionPayload.proposedPriority ?? targetMemory.priority,
        tags: proposal.actionPayload.proposedTags ? [...proposal.actionPayload.proposedTags] : safeParseArr(targetMemory.tagsJson),
        metadata: {
          ...safeParseObj(targetMemory.metadataJson),
          remediationSupersession: {
            proposalId: proposal.id,
            approvalId: approval.id,
            approvedBy: approval.decidedBy,
            supersedesMemoryId: targetMemory.id,
            executedAt: nowIso
          }
        }
      });

      const superseded = this.memoryRepo.supersedeMemory({
        previousId: targetMemory.id,
        replacementId: rep.id,
        scope,
        replacementStatus: 'ACTIVE'
      });

      this.memoryRepo.invalidateMemoryVerificationLifecycle(
        superseded.previous.id,
        scope,
        'MEMORY_SUPERSEDED',
        nowIso
      );

      return superseded;
    });

    return {
      supersededMemoryId: replacement.previous.id,
      replacementMemoryId: replacement.replacement.id,
      newVersion: replacement.replacement.version
    };
  }

  private executeArchiveAction(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    _nowIso: string
  ): Record<string, unknown> {
    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const sysCaller = this.hostAuthority.authorizeSystem({
      scope,
      principalId: approval.decidedBy
    });
    const archived = this.memoryService.archiveMemory(sysCaller, targetMemory.id);
    return {
      archivedMemoryId: archived.id,
      status: archived.status
    };
  }

  private executeHumanReviewAck(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    nowIso: string
  ): Record<string, unknown> {
    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const existingMeta = safeParseObj(targetMemory.metadataJson);
    const sysCaller = this.hostAuthority.authorizeSystem({
      scope,
      principalId: approval.decidedBy
    });

    const updated = this.memoryService.updateMemory(sysCaller, targetMemory.id, {
      metadata: {
        ...existingMeta,
        humanReviewResolution: {
          proposalId: proposal.id,
          approvalId: approval.id,
          reviewedBy: approval.decidedBy,
          reviewedAt: nowIso,
          reason: approval.reason ?? proposal.reason
        }
      }
    });

    return {
      memoryId: updated.id,
      reviewedBy: approval.decidedBy,
      reviewedAt: nowIso
    };
  }

  private createScopedAgentCaller(scope: ScopeIdentifier, tag: string): CallerContext {
    const task = this.hostAuthority.createTask(this.taskRepo, {
      id: `${tag}_${randomUUID().slice(0, 8)}`,
      goal: 'Scoped remediation verification task',
      scope
    });
    return this.authorizer.authorizeAgent({
      taskId: task.id,
      agentId: 'remediation-worker'
    });
  }

  private verifyCaller(caller: CallerContext, permission: 'READ' | 'WRITE' | 'APPROVE'): CallerContext {
    const verified = this.authorizer.verify(caller);
    validateScope(verified.scope.scopeType, verified.scope.scopeId);
    const perms = verified.permissions instanceof Set ? verified.permissions : new Set(verified.permissions);
    if (!perms.has(permission)) {
      throw new SecurityViolationError(
        `Caller '${verified.actor}' lacks '${permission}' permission for memory remediation.`,
        'PERMISSION_DENIED'
      );
    }
    return verified;
  }

  private assertProposalScope(proposal: RemediationProposal, caller: CallerContext): void {
    if (proposal.scopeType !== caller.scope.scopeType || proposal.scopeId !== caller.scope.scopeId) {
      throw new SecurityViolationError(
        `Remediation proposal '${proposal.id}' belongs to scope '${proposal.scopeType}:${proposal.scopeId}', not caller scope '${caller.scope.scopeType}:${caller.scope.scopeId}'.`,
        'MEMORY_SCOPE_VIOLATION'
      );
    }
  }

  private assertOwnershipOrAdmin(
    proposal: RemediationProposal,
    caller: CallerContext,
    action: string
  ): void {
    const perms = caller.permissions instanceof Set ? caller.permissions : new Set(caller.permissions);
    const isAdmin = perms.has('APPROVE') && perms.has('DELETE');
    const callerOwner = caller.principalId ?? caller.actor;
    if (proposal.ownerPrincipalId && callerOwner !== proposal.ownerPrincipalId && !isAdmin && caller.actor !== 'SYSTEM') {
      throw new SecurityViolationError(
        `Caller '${callerOwner}' is not authorized to '${action}' remediation proposal '${proposal.id}'.`,
        'REMEDIATION_OWNERSHIP_VIOLATION'
      );
    }
  }

  private emitProposalUpdated(proposal: RemediationProposal): void {
    this.eventBus?.emit({
      type: 'remediation.updated',
      scope: { scopeType: proposal.scopeType, scopeId: proposal.scopeId },
      data: { proposal }
    });
  }

  private appendAudit(
    caller: CallerContext,
    eventType:
      | 'MEMORY_REMEDIATION_DETECTED'
      | 'MEMORY_REMEDIATION_PROPOSED'
      | 'MEMORY_REMEDIATION_APPROVED'
      | 'MEMORY_REMEDIATION_REJECTED'
      | 'MEMORY_REMEDIATION_EXECUTED'
      | 'MEMORY_REMEDIATION_FAILED'
      | 'MEMORY_REMEDIATION_CANCELLED'
      | 'MEMORY_REMEDIATION_EXPIRED'
      | 'WORKER_LEASE_FENCING_REJECTED'
      | 'MEMORY_ACCESS_DENIED',
    details: Record<string, unknown>
  ): void {
    const taskId = caller.taskId ?? this.getOrCreateAnchorTaskId();
    this.auditRepo.appendEvent({
      taskId,
      eventType,
      actor: caller.actor === 'SYSTEM' ? 'SYSTEM' : caller.actor === 'AGENT' ? 'AGENT' : 'USER',
      details
    });
  }

  private getOrCreateAnchorTaskId(): string {
    if (!this.systemTaskInitialized) {
      const existing = this.taskRepo.getTaskById(SYSTEM_REMEDIATION_TASK_ID);
      if (!existing) {
        this.hostAuthority.createTask(this.taskRepo, {
          id: SYSTEM_REMEDIATION_TASK_ID,
          goal: 'System memory remediation audit anchor',
          scope: { scopeType: 'GLOBAL', scopeId: 'default' }
        });
      }
      this.systemTaskInitialized = true;
    }
    return SYSTEM_REMEDIATION_TASK_ID;
  }
}

function safeParseObj(raw: string | null): Record<string, unknown> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function safeParseArr(raw: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}
