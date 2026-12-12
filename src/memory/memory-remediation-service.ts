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
  BatchApproveRemediationInput,
  BatchApproveRemediationItemResult,
  BatchApproveRemediationResult,
  CallerContext,
  CreateRemediationProposalInput,
  ListProactiveScanRunsFilter,
  ListRemediationMaintenanceRunsFilter,
  ListRemediationsFilter,
  Memory,
  MemoryMaintenanceFinding,
  MemoryMaintenanceReport,
  MemoryMaintenanceReportSummary,
  MemoryScopeType,
  ProactiveMonitorOptions,
  ProactiveMonitorResult,
  ProactiveScanFindingRecord,
  ProactiveScanRun,
  ProactiveScanScheduleConfig,
  RemediationActionPayload,
  RemediationActionType,
  RemediationApprovalPolicy,
  RemediationApprovalRecord,
  RemediationApproverRole,
  RemediationFindingType,
  RemediationHistoryEvent,
  RemediationMaintenanceConfig,
  RemediationMaintenanceRun,
  RemediationMetricsSummary,
  RemediationPolicyEvent,
  RemediationProposal,
  ScopeIdentifier,
  UpdateRemediationPolicyInput
} from '../domain/types.ts';
import {
  LeaseFencingError,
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
import type { DistributedLeaseAdapter } from '../storage/lease-adapter.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';

const SYSTEM_REMEDIATION_TASK_ID = '__system_memory_remediation__';
const DEFAULT_EXPIRY_MS = 7 * 24 * 60 * 60_000;
const VALID_APPROVER_ROLES: ReadonlySet<RemediationApproverRole> = new Set(['ADMIN', 'MEMBER']);

export function validateProactiveScanConfig(raw: unknown): ProactiveScanScheduleConfig {
  if (raw === undefined || raw === null) {
    return {};
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new ValidationError('proactiveScanConfig must be an object.');
  }
  const obj = raw as Record<string, unknown>;
  const out: {
    memoryIds?: readonly string[];
    staleAfterDays?: number;
    minConfidence?: number;
    minRepeatedFailures?: number;
    maxFindingsPerScan?: number;
    maxProposalsPerScan?: number;
    proposeRemediations?: boolean;
    includeStale?: boolean;
  } = {};

  if (obj.memoryIds !== undefined) {
    if (!Array.isArray(obj.memoryIds) || obj.memoryIds.some((id) => typeof id !== 'string' || id.trim() === '')) {
      throw new ValidationError('proactiveScanConfig.memoryIds must be an array of non-empty strings.');
    }
    out.memoryIds = [...obj.memoryIds];
  }
  if (obj.staleAfterDays !== undefined) {
    if (typeof obj.staleAfterDays !== 'number' || !Number.isInteger(obj.staleAfterDays) || obj.staleAfterDays < 1 || obj.staleAfterDays > 3650) {
      throw new ValidationError('proactiveScanConfig.staleAfterDays must be an integer between 1 and 3650.');
    }
    out.staleAfterDays = obj.staleAfterDays;
  }
  if (obj.minConfidence !== undefined) {
    if (typeof obj.minConfidence !== 'number' || !Number.isFinite(obj.minConfidence) || obj.minConfidence < 0 || obj.minConfidence > 1) {
      throw new ValidationError('proactiveScanConfig.minConfidence must be a number between 0 and 1.');
    }
    out.minConfidence = obj.minConfidence;
  }
  if (obj.minRepeatedFailures !== undefined) {
    if (typeof obj.minRepeatedFailures !== 'number' || !Number.isInteger(obj.minRepeatedFailures) || obj.minRepeatedFailures < 1 || obj.minRepeatedFailures > 50) {
      throw new ValidationError('proactiveScanConfig.minRepeatedFailures must be an integer between 1 and 50.');
    }
    out.minRepeatedFailures = obj.minRepeatedFailures;
  }
  if (obj.maxFindingsPerScan !== undefined) {
    if (typeof obj.maxFindingsPerScan !== 'number' || !Number.isInteger(obj.maxFindingsPerScan) || obj.maxFindingsPerScan < 1 || obj.maxFindingsPerScan > 5000) {
      throw new ValidationError('proactiveScanConfig.maxFindingsPerScan must be an integer between 1 and 5000.');
    }
    out.maxFindingsPerScan = obj.maxFindingsPerScan;
  }
  if (obj.maxProposalsPerScan !== undefined) {
    if (typeof obj.maxProposalsPerScan !== 'number' || !Number.isInteger(obj.maxProposalsPerScan) || obj.maxProposalsPerScan < 1 || obj.maxProposalsPerScan > 1000) {
      throw new ValidationError('proactiveScanConfig.maxProposalsPerScan must be an integer between 1 and 1000.');
    }
    out.maxProposalsPerScan = obj.maxProposalsPerScan;
  }
  if (obj.proposeRemediations !== undefined) {
    if (typeof obj.proposeRemediations !== 'boolean') {
      throw new ValidationError('proactiveScanConfig.proposeRemediations must be a boolean.');
    }
    out.proposeRemediations = obj.proposeRemediations;
  }
  if (obj.includeStale !== undefined) {
    if (typeof obj.includeStale !== 'boolean') {
      throw new ValidationError('proactiveScanConfig.includeStale must be a boolean.');
    }
    out.includeStale = obj.includeStale;
  }
  return out;
}

export function validateRemediationMaintenanceConfig(raw: unknown): RemediationMaintenanceConfig {
  if (raw === undefined || raw === null) {
    return {};
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new ValidationError('remediationMaintenanceConfig must be an object.');
  }
  const obj = raw as Record<string, unknown>;
  const out: {
    expireStaleProposals?: boolean;
    recoverAbandonedExecutions?: boolean;
    cleanupExpiredLeases?: boolean;
    leaseRetentionMs?: number;
    executionAbandonmentTimeoutMs?: number;
  } = {};

  if (obj.expireStaleProposals !== undefined) {
    if (typeof obj.expireStaleProposals !== 'boolean') {
      throw new ValidationError('remediationMaintenanceConfig.expireStaleProposals must be a boolean.');
    }
    out.expireStaleProposals = obj.expireStaleProposals;
  }
  if (obj.recoverAbandonedExecutions !== undefined) {
    if (typeof obj.recoverAbandonedExecutions !== 'boolean') {
      throw new ValidationError('remediationMaintenanceConfig.recoverAbandonedExecutions must be a boolean.');
    }
    out.recoverAbandonedExecutions = obj.recoverAbandonedExecutions;
  }
  if (obj.cleanupExpiredLeases !== undefined) {
    if (typeof obj.cleanupExpiredLeases !== 'boolean') {
      throw new ValidationError('remediationMaintenanceConfig.cleanupExpiredLeases must be a boolean.');
    }
    out.cleanupExpiredLeases = obj.cleanupExpiredLeases;
  }
  if (obj.leaseRetentionMs !== undefined) {
    if (typeof obj.leaseRetentionMs !== 'number' || !Number.isInteger(obj.leaseRetentionMs) || obj.leaseRetentionMs < 100 || obj.leaseRetentionMs > 30 * 24 * 60 * 60_000) {
      throw new ValidationError('remediationMaintenanceConfig.leaseRetentionMs must be an integer between 100 and 2592000000.');
    }
    out.leaseRetentionMs = obj.leaseRetentionMs;
  }
  if (obj.executionAbandonmentTimeoutMs !== undefined) {
    if (typeof obj.executionAbandonmentTimeoutMs !== 'number' || !Number.isInteger(obj.executionAbandonmentTimeoutMs) || obj.executionAbandonmentTimeoutMs < 100 || obj.executionAbandonmentTimeoutMs > 24 * 60 * 60_000) {
      throw new ValidationError('remediationMaintenanceConfig.executionAbandonmentTimeoutMs must be an integer between 100 and 86400000.');
    }
    out.executionAbandonmentTimeoutMs = obj.executionAbandonmentTimeoutMs;
  }
  return out;
}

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
  readonly leaseAdapter?: DistributedLeaseAdapter;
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
  private readonly leaseAdapter: DistributedLeaseAdapter;
  private readonly eventBus?: RuntimeEventBus;
  private systemTaskInitialized: boolean = false;

  constructor(options: MemoryRemediationServiceOptions) {
    if (options.remediationRepo.isPostgres !== options.memoryRepo.isPostgres) {
      throw new ValidationError(
        'RemediationRepository and MemoryRepository must use the same storage backend.'
      );
    }
    if (options.remediationRepo.isPostgres !== options.backgroundJobRepo.isPostgres) {
      throw new ValidationError(
        'RemediationRepository and BackgroundJobRepository must use the same storage backend.'
      );
    }
    if (options.remediationRepo.isPostgres !== options.auditRepo.isPostgres) {
      throw new ValidationError(
        'RemediationRepository and AuditRepository must use the same storage backend.'
      );
    }
    if (options.remediationRepo.isPostgres !== options.taskRepo.isPostgres) {
      throw new ValidationError(
        'RemediationRepository and TaskRepository must use the same storage backend.'
      );
    }
    this.memoryService = options.memoryService;
    this.memoryRepo = options.memoryRepo;
    this.evidenceVerifier = options.evidenceVerifier;
    this.remediationRepo = options.remediationRepo;
    this.backgroundJobRepo = options.backgroundJobRepo;
    this.auditRepo = options.auditRepo;
    this.taskRepo = options.taskRepo;
    this.authorizer = options.authorizer;
    this.hostAuthority = options.hostAuthority;
    this.leaseAdapter = options.leaseAdapter ?? options.backgroundJobRepo.leaseAdapter;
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

    return this.formatEvidenceSnapshot({ claims, evidence, associations, verifications, conflicts });
  }

  public async buildEvidenceSnapshotAsync(scope: ScopeIdentifier, memoryId: string): Promise<{
    readonly json: string;
    readonly hash: string;
    readonly claimIds: readonly string[];
    readonly evidenceIds: readonly string[];
  }> {
    const claims = await this.memoryRepo.getClaimsByMemoryIdAsync(memoryId, scope, { includeInvalidated: false });
    const evidence = await this.memoryRepo.getEvidenceByMemoryIdAsync(memoryId, scope);
    const associations = await this.memoryRepo.getClaimEvidenceAssociationsByMemoryIdAsync(memoryId, scope, {
      includeInvalidated: true
    });
    const verifications = [];
    for (const c of claims) {
      const list = await this.memoryRepo.getVerificationsByClaimIdAsync(c.id, scope, { includeStale: true });
      verifications.push(...list);
    }
    const conflicts = await this.memoryRepo.listClaimConflictsAsync({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      memoryId,
      includeHistorical: false
    });

    return this.formatEvidenceSnapshot({ claims, evidence, associations, verifications, conflicts });
  }

  private formatEvidenceSnapshot(data: {
    readonly claims: readonly ReturnType<MemoryRepository['getClaimsByMemoryId']>[number][];
    readonly evidence: readonly ReturnType<MemoryRepository['getEvidenceByMemoryId']>[number][];
    readonly associations: readonly ReturnType<MemoryRepository['getClaimEvidenceAssociationsByMemoryId']>[number][];
    readonly verifications: readonly ReturnType<MemoryRepository['getVerificationsByClaimId']>[number][];
    readonly conflicts: ReturnType<MemoryRepository['listClaimConflicts']>;
  }): {
    readonly json: string;
    readonly hash: string;
    readonly claimIds: readonly string[];
    readonly evidenceIds: readonly string[];
  } {
    const snapshotObj = {
      claimIds: data.claims.map((c) => c.id).sort(),
      evidence: data.evidence.map((e) => ({
        id: e.id,
        relationship: e.relationship,
        snippetHash: e.snippetHash
      })).sort((a, b) => a.id.localeCompare(b.id)),
      associations: data.associations.map((a) => ({
        id: a.id,
        claimId: a.claimId,
        evidenceId: a.evidenceId,
        relationship: a.relationship,
        status: a.status
      })).sort((a, b) => a.id.localeCompare(b.id)),
      verifications: data.verifications.map((v) => ({
        id: v.id,
        claimId: v.claimId,
        evidenceId: v.evidenceId,
        proposedRelationship: v.proposedRelationship,
        verificationOutcome: v.verificationOutcome,
        confidence: v.confidence,
        status: v.status
      })).sort((a, b) => a.id.localeCompare(b.id)),
      conflictTypes: data.conflicts.conflicts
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
   * Scans caller's authorized scope for all 7 health conditions, persists scan run history,
   * respects finding/proposal limits & partial failure isolation, and optionally creates
   * approval-backed remediation proposals (never auto-approving or auto-mutating).
   */
  public runProactiveMonitor(
    caller: CallerContext,
    options: ProactiveMonitorOptions = {}
  ): ProactiveMonitorResult {
    const step = this.runProactiveMonitorCore(caller, options, {});
    return step.finishSync();
  }

  public async runProactiveMonitorAsync(
    caller: CallerContext,
    options: ProactiveMonitorOptions = {}
  ): Promise<ProactiveMonitorResult> {
    await this.ensureAnchorTaskAsync();
    const verified = this.verifyCaller(caller, 'READ');
    const now = options.now ?? new Date();
    const startWallMs = Date.now();
    const currentNowIso = (): string =>
      new Date(now.getTime() + Math.max(0, Date.now() - startWallMs)).toISOString();

    if (
      options.leaseToken &&
      options.fencingToken !== undefined &&
      options.fencingToken !== null &&
      options.workerId &&
      options.leaseResourceId
    ) {
      await this.leaseAdapter.assertValidLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: options.leaseResourceId,
        workerId: options.workerId,
        leaseToken: options.leaseToken,
        fencingToken: options.fencingToken,
        nowIso: currentNowIso()
      });
    }

    const pastReports = await this.backgroundJobRepo.listMaintenanceReportsAsync({
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId,
      limit: 25
    });

    const step = await this.runProactiveMonitorCoreAsync(caller, options, { preloadedReports: pastReports });
    if (
      options.leaseToken &&
      options.fencingToken !== undefined &&
      options.fencingToken !== null &&
      options.workerId &&
      options.leaseResourceId
    ) {
      await this.leaseAdapter.assertValidLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: options.leaseResourceId,
        workerId: options.workerId,
        leaseToken: options.leaseToken,
        fencingToken: options.fencingToken,
        nowIso: currentNowIso()
      });
    }

    const savedReport = await this.backgroundJobRepo.saveMaintenanceReportAsync(step.reportParams);
    return await step.finalizeWithReport(savedReport);
  }

  private async runProactiveMonitorCoreAsync(
    caller: CallerContext,
    options: ProactiveMonitorOptions,
    internals: { readonly preloadedReports?: readonly MemoryMaintenanceReport[] }
  ): Promise<{
    readonly reportParams: Parameters<BackgroundJobRepository['saveMaintenanceReport']>[0];
    readonly finalizeWithReport: (report: MemoryMaintenanceReport) => Promise<ProactiveMonitorResult>;
  }> {
    const verified = this.verifyCaller(caller, 'READ');
    const scope: ScopeIdentifier = verified.scope;
    const policy = await this.remediationRepo.getApprovalPolicyAsync(scope.scopeType, scope.scopeId);

    const maxItems = options.maxItems ?? 100;
    const staleAfterDays = options.staleAfterDays ?? 30;
    const minConfidence = options.minConfidence ?? 0.6;
    const minRepeatedFailures = options.minRepeatedFailures ?? 2;
    const maxFindingsPerScan = options.maxFindingsPerScan ?? policy.maxFindingsPerScan;
    const maxProposalsPerScan = options.maxProposalsPerScan ?? policy.maxProposalsPerScan;
    const proposeRemediations = options.proposeRemediations ?? true;
    const now = options.now ?? new Date();
    const startWallMs = Date.now();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();
    const currentNowIso = (): string =>
      new Date(now.getTime() + Math.max(0, Date.now() - startWallMs)).toISOString();

    if (!Number.isInteger(maxItems) || maxItems < 1 || maxItems > 500) {
      throw new ValidationError('Proactive monitor maxItems must be an integer between 1 and 500.');
    }
    if (!Number.isInteger(maxFindingsPerScan) || maxFindingsPerScan < 1 || maxFindingsPerScan > 5000) {
      throw new ValidationError('Proactive monitor maxFindingsPerScan must be an integer between 1 and 5000.');
    }
    if (!Number.isInteger(maxProposalsPerScan) || maxProposalsPerScan < 1 || maxProposalsPerScan > 1000) {
      throw new ValidationError('Proactive monitor maxProposalsPerScan must be an integer between 1 and 1000.');
    }

    if (proposeRemediations) {
      this.verifyCaller(verified, 'WRITE');
    }

    const trigger = options.trigger ?? (options.scheduleId ? 'SCHEDULED' : 'MANUAL');
    const scanRun = await this.remediationRepo.createScanRunAsync({
      scheduleId: options.scheduleId ?? null,
      occurrenceId: options.occurrenceId ?? null,
      backgroundJobId: options.backgroundJobId ?? null,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      trigger,
      requestedBy: verified.principalId ?? verified.actor,
      workerId: options.workerId ?? null,
      fencingToken: options.fencingToken ?? null,
      startedAt: nowIso
    });

    await this.appendAuditAsync(verified, 'PROACTIVE_SCAN_STARTED', {
      scanRunId: scanRun.id,
      trigger,
      scheduleId: options.scheduleId ?? null,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId
    });
    await this.eventBus?.emitAsync({
      type: 'scan.started',
      scope,
      scheduleId: options.scheduleId ?? undefined,
      data: {
        scanRunId: scanRun.id,
        trigger,
        scheduleId: options.scheduleId ?? null,
        startedAt: nowIso
      }
    });

    const assertScanLeaseIfAny = async (): Promise<void> => {
      if (
        options.leaseToken &&
        options.fencingToken !== undefined &&
        options.fencingToken !== null &&
        options.workerId &&
        options.leaseResourceId
      ) {
        await this.leaseAdapter.assertValidLease({
          resourceType: 'MAINTENANCE_SWEEP',
          resourceId: options.leaseResourceId,
          workerId: options.workerId,
          leaseToken: options.leaseToken,
          fencingToken: options.fencingToken,
          nowIso: currentNowIso()
        });
      }
    };

    try {
      await assertScanLeaseIfAny();

      const activeMemories: Memory[] = [];
      if (options.memoryIds && options.memoryIds.length > 0) {
        for (const id of options.memoryIds.slice(0, maxItems)) {
          const m = await this.memoryService.getMemoryByIdAsync(verified, id);
          if (m && m.status === 'ACTIVE') {
            activeMemories.push(m);
          }
        }
      } else {
        activeMemories.push(
          ...(await this.memoryService.listMemoriesAsync(verified, { status: 'ACTIVE', limit: maxItems }))
        );
      }

      const currentVerifs = await this.memoryRepo.listClaimVerificationsAsync({
        scopeType: scope.scopeType,
        scopeId: scope.scopeId,
        status: 'CURRENT'
      });
      const allVerifsWithStale = await this.memoryRepo.listClaimVerificationsAsync({
        scopeType: scope.scopeType,
        scopeId: scope.scopeId,
        includeStale: true
      });
      const pastReports = internals.preloadedReports ?? await this.backgroundJobRepo.listMaintenanceReportsAsync({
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

      const activeConflicts = await this.memoryRepo.listClaimConflictsAsync({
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
      const scanFindings: ProactiveScanFindingRecord[] = [];
      const findingsByCategory: Record<string, number> = {};
      const recommendations = new Set<string>();
      const createdProposals: RemediationProposal[] = [];
      const errors: string[] = [];
      let deduplicatedCount = 0;
      let staleDetected = 0;
      let inconsistenciesDetected = 0;
      const conflictsDetected = activeConflicts.conflicts.length;
      const conflictsByType: Record<string, number> = {};
      for (const c of activeConflicts.conflicts) {
        conflictsByType[c.conflictType] = (conflictsByType[c.conflictType] ?? 0) + 1;
      }

      const queueCandidate = async (candidate: {
        readonly memory: Memory;
        readonly findingType: RemediationFindingType;
        readonly actionType: RemediationActionType;
        readonly severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH';
        readonly reason: string;
        readonly claimId?: string | null;
        readonly evidenceId?: string | null;
        readonly dedupKey: string;
        readonly actionPayload?: RemediationActionPayload;
      }): Promise<void> => {
        if (scanFindings.length >= maxFindingsPerScan) {
          return;
        }

        findingsByCategory[candidate.findingType] = (findingsByCategory[candidate.findingType] ?? 0) + 1;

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
            scanRunId: scanRun.id,
            detectedAt: nowIso
          }
        });

        let proposalId: string | null = null;
        let deduplicated = false;

        if (proposeRemediations) {
          if (createdProposals.length >= maxProposalsPerScan) {
            scanFindings.push({
              memoryId: candidate.memory.id,
              findingType: candidate.findingType,
              actionType: candidate.actionType,
              severity: candidate.severity,
              reason: candidate.reason,
              claimId: candidate.claimId ?? null,
              evidenceId: candidate.evidenceId ?? null,
              detectedAt: nowIso,
              proposalId: null,
              deduplicated: false
            });
            return;
          }

          try {
            await assertScanLeaseIfAny();
            const result = await this.createProposalInternalAsync(verified, candidate.memory, {
              targetMemoryId: candidate.memory.id,
              findingType: candidate.findingType,
              actionType: candidate.actionType,
              severity: candidate.severity,
              reason: candidate.reason,
              claimId: candidate.claimId ?? null,
              evidenceId: candidate.evidenceId ?? null,
              scheduleId: options.scheduleId ?? null,
              scanRunId: scanRun.id,
              dedupKey: candidate.dedupKey,
              actionPayload: candidate.actionPayload
            }, now, { enforceMaxPendingLimit: true });

            proposalId = result.proposal.id;
            deduplicated = result.deduplicated;
            if (result.deduplicated) {
              deduplicatedCount += 1;
            } else {
              createdProposals.push(result.proposal);
            }
          } catch (propErr) {
            if (propErr instanceof LeaseFencingError || (propErr instanceof Error && propErr.name === 'LeaseLostError')) {
              throw propErr;
            }
            const errMsg = defaultSecretScrubber.scrub(propErr instanceof Error ? propErr.message : String(propErr));
            errors.push(`proposal(${candidate.memory.id}/${candidate.findingType}): ${errMsg}`);
          }
        }

        scanFindings.push({
          memoryId: candidate.memory.id,
          findingType: candidate.findingType,
          actionType: candidate.actionType,
          severity: candidate.severity,
          reason: candidate.reason,
          claimId: candidate.claimId ?? null,
          evidenceId: candidate.evidenceId ?? null,
          detectedAt: nowIso,
          proposalId,
          deduplicated
        });
      };

      for (const memory of activeMemories) {
        if (scanFindings.length >= maxFindingsPerScan) {
          break;
        }
        await assertScanLeaseIfAny();
        try {
          const claims = await this.memoryRepo.getClaimsByMemoryIdAsync(memory.id, scope);
          const claimIds = new Set(claims.map((c) => c.id));
          const assocsAll = await this.memoryRepo.getClaimEvidenceAssociationsByMemoryIdAsync(memory.id, scope, {
            includeInvalidated: true
          });
          const activeAssocs = assocsAll.filter((a) => a.status === 'ACTIVE');
          const invalidatedAssocs = assocsAll.filter((a) => a.status === 'INVALIDATED');
          const memCurrentVerifs = currentVerifs.filter((v) => claimIds.has(v.claimId));
          const memStaleVerifs = allVerifsWithStale.filter((v) => v.status === 'STALE' && claimIds.has(v.claimId));

          const memConflicts = conflictsByMemoryId.get(memory.id) ?? [];
          for (const conflict of memConflicts) {
            await queueCandidate({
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
            await queueCandidate({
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

          if (memStaleVerifs.length > 0 || (invalidatedAssocs.length > 0 && activeAssocs.length === 0)) {
            inconsistenciesDetected += 1;
            const sampleVerif = memStaleVerifs[0];
            await queueCandidate({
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

          const unresolvedVerifs = memCurrentVerifs.filter(
            (v) => v.verificationOutcome === 'AMBIGUOUS' || v.verificationOutcome === 'INSUFFICIENT'
          );
          const recordedFailures = failureCountByMemoryId.get(memory.id) ?? 0;
          const totalFailureSignals = recordedFailures + unresolvedVerifs.length;
          if (totalFailureSignals >= minRepeatedFailures) {
            await queueCandidate({
              memory,
              findingType: 'REPEATED_VERIFICATION_FAILURES',
              actionType: 'REQUEST_HUMAN_REVIEW',
              severity: 'MEDIUM',
              reason: `Memory '${memory.id}' has ${totalFailureSignals} repeated verification failure/unresolved signals.`,
              claimId: unresolvedVerifs[0]?.claimId ?? null,
              dedupKey: `repeated-fail:${memory.id}:v${memory.version}`
            });
          }

          const lowConfVerifs = memCurrentVerifs.filter(
            (v) =>
              v.verificationOutcome === 'INSUFFICIENT' ||
              (v.confidence !== null && v.confidence < minConfidence)
          );
          if (lowConfVerifs.length > 0) {
            const sample = lowConfVerifs[0]!;
            await queueCandidate({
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

          const currentPairKeys = new Set(memCurrentVerifs.map((v) => `${v.claimId}:${v.evidenceId}`));
          const unverifiedAssocs = activeAssocs.filter((a) => !currentPairKeys.has(`${a.claimId}:${a.evidenceId}`));
          if (unverifiedAssocs.length > 0) {
            const firstUnverified = unverifiedAssocs[0]!;
            await queueCandidate({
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

          if (options.includeStale ?? true) {
            const lastTouchIso = memory.lastAccessedAt ?? memory.updatedAt;
            const lastTouchMs = new Date(lastTouchIso).getTime();
            const ageMs = Number.isFinite(lastTouchMs) ? Math.max(0, nowMs - lastTouchMs) : 0;
            const ageDays = Math.floor(ageMs / 86_400_000);
            if (ageMs >= staleAfterDays * 86_400_000) {
              staleDetected += 1;
              await queueCandidate({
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
        } catch (memErr) {
          if (memErr instanceof LeaseFencingError || (memErr instanceof Error && memErr.name === 'LeaseLostError')) {
            throw memErr;
          }
          const errMsg = defaultSecretScrubber.scrub(memErr instanceof Error ? memErr.message : String(memErr));
          errors.push(`memory(${memory.id}): ${errMsg}`);
        }
      }

      await assertScanLeaseIfAny();

      const summary: MemoryMaintenanceReportSummary = {
        totalActiveMemoriesScanned: activeMemories.length,
        verifiedPairsCount: 0,
        failedVerificationsCount: 0,
        staleMemoriesDetected: staleDetected,
        inconsistenciesDetected,
        activeConflictsDetected: conflictsDetected,
        conflictsByType,
        retriedVerificationsCount: 0,
        autoMutatedCount: 0,
        pendingApprovalActionsCount: createdProposals.length
      };

      const completedIso = currentNowIso();
      const reportParams: Parameters<BackgroundJobRepository['saveMaintenanceReport']>[0] = {
        jobId: options.backgroundJobId ?? null,
        scheduleId: options.scheduleId ?? null,
        scopeType: scope.scopeType,
        scopeId: scope.scopeId,
        requestedBy: verified.principalId ?? verified.actor,
        operations: ['DETECT_STALE', 'CONSISTENCY_CHECK', 'MONITOR_CONFLICTS', 'VERIFY_MEMORIES'],
        status: errors.length > 0 ? 'PARTIAL' : createdProposals.length > 0 ? 'AWAITING_APPROVAL' : 'COMPLETED',
        summary,
        findings: maintenanceFindings,
        recommendations: Array.from(recommendations),
        createdAt: completedIso
      };

      const finalizeWithReport = async (report: MemoryMaintenanceReport): Promise<ProactiveMonitorResult> => {
        const finalizedRun = await this.remediationRepo.finalizeScanRunAsync({
          scanRunId: scanRun.id,
          status: errors.length > 0 ? 'PARTIAL' : 'COMPLETED',
          scannedMemoriesCount: activeMemories.length,
          findingsCount: scanFindings.length,
          findingsByCategory,
          proposalsCreatedCount: createdProposals.length,
          proposalsDeduplicatedCount: deduplicatedCount,
          partialFailureCount: errors.length,
          errors,
          findings: scanFindings,
          reportId: report.id,
          completedAt: completedIso,
          durationMs: Math.max(0, Date.now() - startWallMs)
        });

        await this.appendAuditAsync(verified, 'PROACTIVE_SCAN_COMPLETED', {
          scanRunId: finalizedRun.id,
          scheduleId: options.scheduleId ?? null,
          status: finalizedRun.status,
          findingsCount: finalizedRun.findingsCount,
          proposalsCreatedCount: finalizedRun.proposalsCreatedCount,
          proposalsDeduplicatedCount: finalizedRun.proposalsDeduplicatedCount,
          partialFailureCount: finalizedRun.partialFailureCount,
          durationMs: finalizedRun.durationMs,
          scopeType: scope.scopeType,
          scopeId: scope.scopeId
        });

        await this.eventBus?.emitAsync({
          type: 'scan.completed',
          scope,
          scheduleId: options.scheduleId ?? undefined,
          data: {
            scanRunId: finalizedRun.id,
            scheduleId: options.scheduleId ?? null,
            status: finalizedRun.status,
            scannedMemoriesCount: finalizedRun.scannedMemoriesCount,
            findingsCount: finalizedRun.findingsCount,
            findingsByCategory: finalizedRun.findingsByCategory,
            proposalsCreatedCount: finalizedRun.proposalsCreatedCount,
            proposalsDeduplicatedCount: finalizedRun.proposalsDeduplicatedCount,
            partialFailureCount: finalizedRun.partialFailureCount,
            durationMs: finalizedRun.durationMs
          }
        });

        return {
          scanRun: finalizedRun,
          scannedMemoriesCount: activeMemories.length,
          findingsCount: scanFindings.length,
          createdProposals,
          deduplicatedCount,
          report
        };
      };

      return {
        reportParams,
        finalizeWithReport
      };
    } catch (scanErr) {
      const errMsg = defaultSecretScrubber.scrub(scanErr instanceof Error ? scanErr.message : String(scanErr));
      const completedIso = currentNowIso();
      const isLeaseLoss = scanErr instanceof LeaseFencingError || (scanErr instanceof Error && scanErr.name === 'LeaseLostError');

      if (isLeaseLoss) {
        await this.appendAuditAsync(verified, 'WORKER_LEASE_FENCING_REJECTED', {
          scanRunId: scanRun.id,
          scheduleId: options.scheduleId ?? null,
          workerId: options.workerId ?? null,
          fencingToken: options.fencingToken ?? null,
          scopeType: scope.scopeType,
          scopeId: scope.scopeId,
          reason: errMsg
        });
        await this.eventBus?.emitAsync({
          type: 'worker.lease_lost',
          scope,
          scheduleId: options.scheduleId ?? undefined,
          data: {
            scanRunId: scanRun.id,
            workerId: options.workerId ?? null,
            fencingToken: options.fencingToken ?? null,
            reason: errMsg
          }
        });
      } else {
        await this.remediationRepo.finalizeScanRunAsync({
          scanRunId: scanRun.id,
          status: 'FAILED',
          scannedMemoriesCount: 0,
          findingsCount: 0,
          findingsByCategory: {},
          proposalsCreatedCount: 0,
          proposalsDeduplicatedCount: 0,
          partialFailureCount: 1,
          errors: [errMsg],
          findings: [],
          reportId: null,
          completedAt: completedIso,
          durationMs: Math.max(0, Date.now() - startWallMs)
        });
        await this.appendAuditAsync(verified, 'PROACTIVE_SCAN_FAILED', {
          scanRunId: scanRun.id,
          scheduleId: options.scheduleId ?? null,
          scopeType: scope.scopeType,
          scopeId: scope.scopeId,
          error: errMsg
        });
        await this.eventBus?.emitAsync({
          type: 'scan.failed',
          scope,
          scheduleId: options.scheduleId ?? undefined,
          data: {
            scanRunId: scanRun.id,
            scheduleId: options.scheduleId ?? null,
            error: errMsg
          }
        });
      }

      throw scanErr;
    }
  }

  private runProactiveMonitorCore(
    caller: CallerContext,
    options: ProactiveMonitorOptions,
    internals: { readonly preloadedReports?: readonly MemoryMaintenanceReport[] }
  ): {
    readonly reportParams: Parameters<BackgroundJobRepository['saveMaintenanceReport']>[0];
    readonly finishSync: () => ProactiveMonitorResult;
    readonly finalizeWithReport: (report: MemoryMaintenanceReport) => ProactiveMonitorResult;
  } {
    const verified = this.verifyCaller(caller, 'READ');
    const scope: ScopeIdentifier = verified.scope;
    const policy = this.remediationRepo.getApprovalPolicy(scope.scopeType, scope.scopeId);

    const maxItems = options.maxItems ?? 100;
    const staleAfterDays = options.staleAfterDays ?? 30;
    const minConfidence = options.minConfidence ?? 0.6;
    const minRepeatedFailures = options.minRepeatedFailures ?? 2;
    const maxFindingsPerScan = options.maxFindingsPerScan ?? policy.maxFindingsPerScan;
    const maxProposalsPerScan = options.maxProposalsPerScan ?? policy.maxProposalsPerScan;
    const proposeRemediations = options.proposeRemediations ?? true;
    const now = options.now ?? new Date();
    const startWallMs = Date.now();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();
    const currentNowIso = (): string =>
      new Date(now.getTime() + Math.max(0, Date.now() - startWallMs)).toISOString();

    if (!Number.isInteger(maxItems) || maxItems < 1 || maxItems > 500) {
      throw new ValidationError('Proactive monitor maxItems must be an integer between 1 and 500.');
    }
    if (!Number.isInteger(maxFindingsPerScan) || maxFindingsPerScan < 1 || maxFindingsPerScan > 5000) {
      throw new ValidationError('Proactive monitor maxFindingsPerScan must be an integer between 1 and 5000.');
    }
    if (!Number.isInteger(maxProposalsPerScan) || maxProposalsPerScan < 1 || maxProposalsPerScan > 1000) {
      throw new ValidationError('Proactive monitor maxProposalsPerScan must be an integer between 1 and 1000.');
    }

    if (proposeRemediations) {
      this.verifyCaller(verified, 'WRITE');
    }

    const trigger = options.trigger ?? (options.scheduleId ? 'SCHEDULED' : 'MANUAL');
    const scanRun = this.remediationRepo.createScanRun({
      scheduleId: options.scheduleId ?? null,
      occurrenceId: options.occurrenceId ?? null,
      backgroundJobId: options.backgroundJobId ?? null,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      trigger,
      requestedBy: verified.principalId ?? verified.actor,
      workerId: options.workerId ?? null,
      fencingToken: options.fencingToken ?? null,
      startedAt: nowIso
    });

    this.appendAudit(verified, 'PROACTIVE_SCAN_STARTED', {
      scanRunId: scanRun.id,
      trigger,
      scheduleId: options.scheduleId ?? null,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId
    });
    this.eventBus?.emit({
      type: 'scan.started',
      scope,
      scheduleId: options.scheduleId ?? undefined,
      data: {
        scanRunId: scanRun.id,
        trigger,
        scheduleId: options.scheduleId ?? null,
        startedAt: nowIso
      }
    });

    const assertScanLeaseIfAny = () => {
      if (
        !internals.preloadedReports &&
        this.leaseAdapter.isLocalSqlite &&
        options.leaseToken &&
        options.fencingToken !== undefined &&
        options.fencingToken !== null &&
        options.workerId &&
        options.leaseResourceId
      ) {
        this.backgroundJobRepo.leaseRepo.assertValidLease({
          resourceType: 'MAINTENANCE_SWEEP',
          resourceId: options.leaseResourceId,
          workerId: options.workerId,
          leaseToken: options.leaseToken,
          fencingToken: options.fencingToken,
          nowIso: currentNowIso()
        });
      }
    };

    try {
      assertScanLeaseIfAny();

      const activeMemories = options.memoryIds && options.memoryIds.length > 0
        ? options.memoryIds
          .slice(0, maxItems)
          .map((id) => this.memoryService.getMemoryById(verified, id))
          .filter((m): m is Memory => Boolean(m && m.status === 'ACTIVE'))
        : this.memoryService.listMemories(verified, { status: 'ACTIVE', limit: maxItems });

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
      const pastReports = internals.preloadedReports ?? this.backgroundJobRepo.listMaintenanceReports({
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
      const scanFindings: ProactiveScanFindingRecord[] = [];
      const findingsByCategory: Record<string, number> = {};
      const recommendations = new Set<string>();
      const createdProposals: RemediationProposal[] = [];
      const errors: string[] = [];
      let deduplicatedCount = 0;
      let staleDetected = 0;
      let inconsistenciesDetected = 0;
      const conflictsDetected = activeConflicts.conflicts.length;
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
        if (scanFindings.length >= maxFindingsPerScan) {
          return;
        }

        findingsByCategory[candidate.findingType] = (findingsByCategory[candidate.findingType] ?? 0) + 1;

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
            scanRunId: scanRun.id,
            detectedAt: nowIso
          }
        });

        let proposalId: string | null = null;
        let deduplicated = false;

        if (proposeRemediations) {
          if (createdProposals.length >= maxProposalsPerScan) {
            scanFindings.push({
              memoryId: candidate.memory.id,
              findingType: candidate.findingType,
              actionType: candidate.actionType,
              severity: candidate.severity,
              reason: candidate.reason,
              claimId: candidate.claimId ?? null,
              evidenceId: candidate.evidenceId ?? null,
              detectedAt: nowIso,
              proposalId: null,
              deduplicated: false
            });
            return;
          }

          try {
            assertScanLeaseIfAny();
            const result = this.createProposalInternal(verified, candidate.memory, {
              targetMemoryId: candidate.memory.id,
              findingType: candidate.findingType,
              actionType: candidate.actionType,
              severity: candidate.severity,
              reason: candidate.reason,
              claimId: candidate.claimId ?? null,
              evidenceId: candidate.evidenceId ?? null,
              scheduleId: options.scheduleId ?? null,
              scanRunId: scanRun.id,
              dedupKey: candidate.dedupKey,
              actionPayload: candidate.actionPayload
            }, now, { enforceMaxPendingLimit: true });

            proposalId = result.proposal.id;
            deduplicated = result.deduplicated;
            if (result.deduplicated) {
              deduplicatedCount += 1;
            } else {
              createdProposals.push(result.proposal);
            }
          } catch (propErr) {
            if (propErr instanceof LeaseFencingError || (propErr instanceof Error && propErr.name === 'LeaseLostError')) {
              throw propErr;
            }
            const errMsg = defaultSecretScrubber.scrub(propErr instanceof Error ? propErr.message : String(propErr));
            errors.push(`proposal(${candidate.memory.id}/${candidate.findingType}): ${errMsg}`);
          }
        }

        scanFindings.push({
          memoryId: candidate.memory.id,
          findingType: candidate.findingType,
          actionType: candidate.actionType,
          severity: candidate.severity,
          reason: candidate.reason,
          claimId: candidate.claimId ?? null,
          evidenceId: candidate.evidenceId ?? null,
          detectedAt: nowIso,
          proposalId,
          deduplicated
        });
      };

      for (const memory of activeMemories) {
        if (scanFindings.length >= maxFindingsPerScan) {
          break;
        }
        assertScanLeaseIfAny();
        try {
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
        } catch (memErr) {
          if (memErr instanceof LeaseFencingError || (memErr instanceof Error && memErr.name === 'LeaseLostError')) {
            throw memErr;
          }
          const errMsg = defaultSecretScrubber.scrub(memErr instanceof Error ? memErr.message : String(memErr));
          errors.push(`memory(${memory.id}): ${errMsg}`);
        }
      }

      assertScanLeaseIfAny();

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

      const completedIso = currentNowIso();
      const reportParams: Parameters<BackgroundJobRepository['saveMaintenanceReport']>[0] = {
        jobId: options.backgroundJobId ?? null,
        scheduleId: options.scheduleId ?? null,
        scopeType: scope.scopeType,
        scopeId: scope.scopeId,
        requestedBy: verified.principalId ?? verified.actor,
        operations: ['DETECT_STALE', 'CONSISTENCY_CHECK', 'MONITOR_CONFLICTS', 'VERIFY_MEMORIES'],
        status: errors.length > 0 ? 'PARTIAL' : createdProposals.length > 0 ? 'AWAITING_APPROVAL' : 'COMPLETED',
        summary,
        findings: maintenanceFindings,
        recommendations: Array.from(recommendations),
        createdAt: completedIso
      };

      const finalizeWithReport = (report: MemoryMaintenanceReport): ProactiveMonitorResult => {
        const finalizedRun = this.remediationRepo.finalizeScanRun({
          scanRunId: scanRun.id,
          status: errors.length > 0 ? 'PARTIAL' : 'COMPLETED',
          scannedMemoriesCount: activeMemories.length,
          findingsCount: scanFindings.length,
          findingsByCategory,
          proposalsCreatedCount: createdProposals.length,
          proposalsDeduplicatedCount: deduplicatedCount,
          partialFailureCount: errors.length,
          errors,
          findings: scanFindings,
          reportId: report.id,
          completedAt: completedIso,
          durationMs: Math.max(0, Date.now() - startWallMs)
        });

        this.appendAudit(verified, 'PROACTIVE_SCAN_COMPLETED', {
          scanRunId: finalizedRun.id,
          scheduleId: options.scheduleId ?? null,
          status: finalizedRun.status,
          findingsCount: finalizedRun.findingsCount,
          proposalsCreatedCount: finalizedRun.proposalsCreatedCount,
          proposalsDeduplicatedCount: finalizedRun.proposalsDeduplicatedCount,
          partialFailureCount: finalizedRun.partialFailureCount,
          durationMs: finalizedRun.durationMs,
          scopeType: scope.scopeType,
          scopeId: scope.scopeId
        });

        this.eventBus?.emit({
          type: 'scan.completed',
          scope,
          scheduleId: options.scheduleId ?? undefined,
          data: {
            scanRunId: finalizedRun.id,
            scheduleId: options.scheduleId ?? null,
            status: finalizedRun.status,
            scannedMemoriesCount: finalizedRun.scannedMemoriesCount,
            findingsCount: finalizedRun.findingsCount,
            findingsByCategory: finalizedRun.findingsByCategory,
            proposalsCreatedCount: finalizedRun.proposalsCreatedCount,
            proposalsDeduplicatedCount: finalizedRun.proposalsDeduplicatedCount,
            partialFailureCount: finalizedRun.partialFailureCount,
            durationMs: finalizedRun.durationMs
          }
        });

        return {
          scanRun: finalizedRun,
          scannedMemoriesCount: activeMemories.length,
          findingsCount: scanFindings.length,
          createdProposals,
          deduplicatedCount,
          report
        };
      };

      return {
        reportParams,
        finalizeWithReport,
        finishSync: () => {
          const report = this.backgroundJobRepo.saveMaintenanceReport(reportParams);
          return finalizeWithReport(report);
        }
      };
    } catch (scanErr) {
      const errMsg = defaultSecretScrubber.scrub(scanErr instanceof Error ? scanErr.message : String(scanErr));
      const completedIso = currentNowIso();
      const isLeaseLoss = scanErr instanceof LeaseFencingError || (scanErr instanceof Error && scanErr.name === 'LeaseLostError');

      if (isLeaseLoss) {
        this.appendAudit(verified, 'WORKER_LEASE_FENCING_REJECTED', {
          scanRunId: scanRun.id,
          scheduleId: options.scheduleId ?? null,
          workerId: options.workerId ?? null,
          fencingToken: options.fencingToken ?? null,
          scopeType: scope.scopeType,
          scopeId: scope.scopeId,
          reason: errMsg
        });
        this.eventBus?.emit({
          type: 'worker.lease_lost',
          scope,
          scheduleId: options.scheduleId ?? undefined,
          data: {
            scanRunId: scanRun.id,
            workerId: options.workerId ?? null,
            fencingToken: options.fencingToken ?? null,
            reason: errMsg
          }
        });
      } else {
        this.remediationRepo.finalizeScanRun({
          scanRunId: scanRun.id,
          status: 'FAILED',
          scannedMemoriesCount: 0,
          findingsCount: 0,
          findingsByCategory: {},
          proposalsCreatedCount: 0,
          proposalsDeduplicatedCount: 0,
          partialFailureCount: 1,
          errors: [errMsg],
          findings: [],
          reportId: null,
          completedAt: completedIso,
          durationMs: Math.max(0, Date.now() - startWallMs)
        });
        this.appendAudit(verified, 'PROACTIVE_SCAN_FAILED', {
          scanRunId: scanRun.id,
          scheduleId: options.scheduleId ?? null,
          scopeType: scope.scopeType,
          scopeId: scope.scopeId,
          error: errMsg
        });
        this.eventBus?.emit({
          type: 'scan.failed',
          scope,
          scheduleId: options.scheduleId ?? undefined,
          data: {
            scanRunId: scanRun.id,
            scheduleId: options.scheduleId ?? null,
            error: errMsg
          }
        });
      }

      throw scanErr;
    }
  }

  /**
   * Explicitly creates an approval-backed remediation proposal for a scoped memory.
   */
  public async createProposalAsync(
    caller: CallerContext,
    input: CreateRemediationProposalInput,
    now: Date = new Date()
  ): Promise<{ readonly proposal: RemediationProposal; readonly deduplicated: boolean }> {
    await this.ensureAnchorTaskAsync();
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

    const memory = await this.memoryService.getMemoryByIdAsync(verified, input.targetMemoryId.trim());
    if (!memory) {
      throw new RemediationNotFoundError(input.targetMemoryId);
    }

    return this.createProposalInternalAsync(verified, memory, input, now);
  }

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
    input: CreateRemediationProposalInput & { readonly scanRunId?: string | null },
    now: Date,
    internalOpts: { readonly enforceMaxPendingLimit?: boolean } = {}
  ): { readonly proposal: RemediationProposal; readonly deduplicated: boolean } {
    const nowIso = now.toISOString();
    const policy = this.remediationRepo.getApprovalPolicy(verifiedCaller.scope.scopeType, verifiedCaller.scope.scopeId);
    const expiresInMs = input.expiresInMs ?? policy.approvalExpirationMs;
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
      scanRunId: input.scanRunId ?? null,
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
      ...(internalOpts.enforceMaxPendingLimit !== false ? { maxPendingProposals: policy.maxPendingProposals } : {}),
      nowIso
    });

    if (!deduplicated) {
      this.appendAudit(verifiedCaller, 'MEMORY_REMEDIATION_DETECTED', {
        proposalId: proposal.id,
        findingType: proposal.findingType,
        targetMemoryId: proposal.targetMemoryId,
        scanRunId: proposal.scanRunId,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId
      });
      this.appendAudit(verifiedCaller, 'MEMORY_REMEDIATION_PROPOSED', {
        proposalId: proposal.id,
        actionType: proposal.actionType,
        targetMemoryId: proposal.targetMemoryId,
        targetVersion: proposal.targetVersion,
        proposalDigest: proposal.proposalDigest,
        scanRunId: proposal.scanRunId,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId
      });
      this.eventBus?.emit({
        type: 'remediation.proposed',
        scope: { scopeType: proposal.scopeType, scopeId: proposal.scopeId },
        scheduleId: proposal.scheduleId ?? undefined,
        data: {
          proposalId: proposal.id,
          findingType: proposal.findingType,
          actionType: proposal.actionType,
          targetMemoryId: proposal.targetMemoryId,
          severity: proposal.severity,
          scanRunId: proposal.scanRunId,
          status: proposal.status,
          expiresAt: proposal.expiresAt
        }
      });
      this.eventBus?.emit({
        type: 'remediation.awaiting_approval',
        scope: { scopeType: proposal.scopeType, scopeId: proposal.scopeId },
        scheduleId: proposal.scheduleId ?? undefined,
        data: {
          proposalId: proposal.id,
          findingType: proposal.findingType,
          actionType: proposal.actionType,
          targetMemoryId: proposal.targetMemoryId,
          severity: proposal.severity,
          reason: proposal.reason,
          expiresAt: proposal.expiresAt
        }
      });
      this.emitProposalUpdated(proposal);
    }

    return { proposal, deduplicated };
  }

  private async createProposalInternalAsync(
    verifiedCaller: CallerContext,
    memory: Memory,
    input: CreateRemediationProposalInput & { readonly scanRunId?: string | null },
    now: Date,
    internalOpts: { readonly enforceMaxPendingLimit?: boolean } = {}
  ): Promise<{ readonly proposal: RemediationProposal; readonly deduplicated: boolean }> {
    const nowIso = now.toISOString();
    const policy = await this.remediationRepo.getApprovalPolicyAsync(verifiedCaller.scope.scopeType, verifiedCaller.scope.scopeId);
    const expiresInMs = input.expiresInMs ?? policy.approvalExpirationMs;
    if (!Number.isInteger(expiresInMs) || expiresInMs < 100 || expiresInMs > 90 * 24 * 60 * 60_000) {
      throw new ValidationError('expiresInMs must be an integer between 100 and 7776000000.');
    }
    const maxRetries = input.maxRetries ?? 2;
    if (!Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 10) {
      throw new ValidationError('maxRetries must be an integer between 0 and 10.');
    }

    const snapshot = await this.buildEvidenceSnapshotAsync(verifiedCaller.scope, memory.id);
    const dedupKey = input.dedupKey?.trim() || `${input.findingType}:${memory.id}:v${memory.version}`;
    const expiresAt = new Date(now.getTime() + expiresInMs).toISOString();
    const contentHash = sha256Hex(memory.content);

    const { proposal, deduplicated } = await this.remediationRepo.createProposalAsync({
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
      scanRunId: input.scanRunId ?? null,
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
      ...(internalOpts.enforceMaxPendingLimit !== false ? { maxPendingProposals: policy.maxPendingProposals } : {}),
      nowIso
    });

    if (!deduplicated) {
      await this.appendAuditAsync(verifiedCaller, 'MEMORY_REMEDIATION_DETECTED', {
        proposalId: proposal.id,
        findingType: proposal.findingType,
        targetMemoryId: proposal.targetMemoryId,
        scanRunId: proposal.scanRunId,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId
      });
      await this.appendAuditAsync(verifiedCaller, 'MEMORY_REMEDIATION_PROPOSED', {
        proposalId: proposal.id,
        actionType: proposal.actionType,
        targetMemoryId: proposal.targetMemoryId,
        targetVersion: proposal.targetVersion,
        proposalDigest: proposal.proposalDigest,
        scanRunId: proposal.scanRunId,
        scopeType: proposal.scopeType,
        scopeId: proposal.scopeId
      });
      await this.eventBus?.emitAsync({
        type: 'remediation.proposed',
        scope: { scopeType: proposal.scopeType, scopeId: proposal.scopeId },
        scheduleId: proposal.scheduleId ?? undefined,
        data: {
          proposalId: proposal.id,
          findingType: proposal.findingType,
          actionType: proposal.actionType,
          targetMemoryId: proposal.targetMemoryId,
          severity: proposal.severity,
          scanRunId: proposal.scanRunId,
          status: proposal.status,
          expiresAt: proposal.expiresAt
        }
      });
      await this.eventBus?.emitAsync({
        type: 'remediation.awaiting_approval',
        scope: { scopeType: proposal.scopeType, scopeId: proposal.scopeId },
        scheduleId: proposal.scheduleId ?? undefined,
        data: {
          proposalId: proposal.id,
          findingType: proposal.findingType,
          actionType: proposal.actionType,
          targetMemoryId: proposal.targetMemoryId,
          severity: proposal.severity,
          reason: proposal.reason,
          expiresAt: proposal.expiresAt
        }
      });
      await this.emitProposalUpdatedAsync(proposal);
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

  public async getProposalAsync(
    caller: CallerContext,
    proposalId: string
  ): Promise<{
    readonly proposal: RemediationProposal;
    readonly approval: RemediationApprovalRecord | null;
    readonly history: readonly RemediationHistoryEvent[];
  }> {
    if (!this.remediationRepo.isPostgres) {
      return this.getProposal(caller, proposalId);
    }
    const verified = this.verifyCaller(caller, 'READ');
    const proposal = await this.remediationRepo.getProposalByIdAsync(proposalId);
    if (!proposal) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(proposal, verified);
    const [approval, history] = await Promise.all([
      this.remediationRepo.getApprovalByProposalIdAsync(proposal.id),
      this.remediationRepo.listHistoryEventsAsync(proposal.id)
    ]);
    return { proposal, approval, history };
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

  public async listProposalsAsync(
    caller: CallerContext,
    filter: Omit<ListRemediationsFilter, 'scopeType' | 'scopeId'> = {}
  ): Promise<RemediationProposal[]> {
    if (!this.remediationRepo.isPostgres) {
      return this.listProposals(caller, filter);
    }
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.listProposalsAsync({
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

  public async listHistoryAsync(caller: CallerContext, proposalId: string): Promise<RemediationHistoryEvent[]> {
    if (!this.remediationRepo.isPostgres) {
      return this.listHistory(caller, proposalId);
    }
    const verified = this.verifyCaller(caller, 'READ');
    const proposal = await this.remediationRepo.getProposalByIdAsync(proposalId);
    if (!proposal) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(proposal, verified);
    return this.remediationRepo.listHistoryEventsAsync(proposalId);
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

    const policy = this.remediationRepo.getApprovalPolicy(verified.scope.scopeType, verified.scope.scopeId);
    const callerRole: RemediationApproverRole =
      typeof principal === 'object' && principal !== null
        ? (principal.role as RemediationApproverRole)
        : perms.has('DELETE')
          ? 'ADMIN'
          : 'MEMBER';
    if (!policy.authorizedApproverRoles.includes(callerRole)) {
      this.appendAudit(verified, 'MEMORY_ACCESS_DENIED', {
        reason: 'POLICY_APPROVER_ROLE_DENIED',
        proposalId,
        role: callerRole,
        allowedRoles: policy.authorizedApproverRoles
      });
      throw new SecurityViolationError(
        `Role '${callerRole}' is not authorized by scope approval policy to decide remediation proposals.`,
        'PERMISSION_DENIED',
        { proposalId, role: callerRole }
      );
    }
    if (decision === 'APPROVED' && policy.requireReasonOnApprove && (!options.reason || options.reason.trim() === '')) {
      throw new ValidationError('Scope approval policy requires a non-empty reason when approving.');
    }
    if (decision === 'REJECTED' && policy.requireReasonOnReject && (!options.reason || options.reason.trim() === '')) {
      throw new ValidationError('Scope approval policy requires a non-empty reason when rejecting.');
    }

    const existing = this.remediationRepo.getProposalById(proposalId);
    if (!existing) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(existing, verified);

    const decidedBy = typeof principal === 'string' ? principal : principal.principalId;
    const now = options.now ?? new Date();
    const nowIso = now.toISOString();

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
    this.eventBus?.emit({
      type: decision === 'APPROVED' ? 'remediation.approved' : 'remediation.rejected',
      scope: { scopeType: updatedProposal.scopeType, scopeId: updatedProposal.scopeId },
      scheduleId: updatedProposal.scheduleId ?? undefined,
      data: {
        proposalId: updatedProposal.id,
        actionType: updatedProposal.actionType,
        targetMemoryId: updatedProposal.targetMemoryId,
        decision,
        decidedBy,
        status: updatedProposal.status,
        reason: options.reason ?? null
      }
    });
    this.emitProposalUpdated(updatedProposal);
    return { proposal: updatedProposal, approval, job };
  }

  public async approveProposalAsync(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    proposalId: string,
    decision: 'APPROVED' | 'REJECTED',
    options: {
      readonly reason?: string;
      readonly enqueueExecution?: boolean;
      readonly now?: Date;
    } = {}
  ): Promise<{
    readonly proposal: RemediationProposal;
    readonly approval: RemediationApprovalRecord;
    readonly job: BackgroundJob | null;
  }> {
    await this.ensureAnchorTaskAsync();
    if (!this.remediationRepo.isPostgres && !this.backgroundJobRepo.isPostgres) {
      return this.approveProposal(caller, principal, proposalId, decision, options);
    }

    const verified = this.authorizer.verify(caller);
    validateScope(verified.scope.scopeType, verified.scope.scopeId);

    if (verified.actor !== 'USER') {
      await this.appendAuditAsync(verified, 'MEMORY_ACCESS_DENIED', {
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
      await this.appendAuditAsync(verified, 'MEMORY_ACCESS_DENIED', {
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

    const policy = await this.remediationRepo.getApprovalPolicyAsync(verified.scope.scopeType, verified.scope.scopeId);
    const callerRole: RemediationApproverRole =
      typeof principal === 'object' && principal !== null
        ? (principal.role as RemediationApproverRole)
        : perms.has('DELETE')
          ? 'ADMIN'
          : 'MEMBER';
    if (!policy.authorizedApproverRoles.includes(callerRole)) {
      await this.appendAuditAsync(verified, 'MEMORY_ACCESS_DENIED', {
        reason: 'POLICY_APPROVER_ROLE_DENIED',
        proposalId,
        role: callerRole,
        allowedRoles: policy.authorizedApproverRoles
      });
      throw new SecurityViolationError(
        `Role '${callerRole}' is not authorized by scope approval policy to decide remediation proposals.`,
        'PERMISSION_DENIED',
        { proposalId, role: callerRole }
      );
    }
    if (decision === 'APPROVED' && policy.requireReasonOnApprove && (!options.reason || options.reason.trim() === '')) {
      throw new ValidationError('Scope approval policy requires a non-empty reason when approving.');
    }
    if (decision === 'REJECTED' && policy.requireReasonOnReject && (!options.reason || options.reason.trim() === '')) {
      throw new ValidationError('Scope approval policy requires a non-empty reason when rejecting.');
    }

    const existing = await this.remediationRepo.getProposalByIdAsync(proposalId);
    if (!existing) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(existing, verified);

    const decidedBy = typeof principal === 'string' ? principal : principal.principalId;
    const now = options.now ?? new Date();
    const nowIso = now.toISOString();

    const { proposal, approval } = await this.remediationRepo.recordApprovalDecisionAsync({
      proposalId,
      decision,
      decidedBy,
      reason: options.reason,
      nowIso
    });

    await this.appendAuditAsync(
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
      job = await this.enqueueExecutionJobInternalAsync(verified, proposal, now);
      await this.remediationRepo.linkBackgroundJobAsync(proposal.id, job.id, nowIso);
    }

    const updatedProposal = (await this.remediationRepo.getProposalByIdAsync(proposal.id))!;
    await this.eventBus?.emitAsync({
      type: decision === 'APPROVED' ? 'remediation.approved' : 'remediation.rejected',
      scope: { scopeType: updatedProposal.scopeType, scopeId: updatedProposal.scopeId },
      scheduleId: updatedProposal.scheduleId ?? undefined,
      data: {
        proposalId: updatedProposal.id,
        actionType: updatedProposal.actionType,
        targetMemoryId: updatedProposal.targetMemoryId,
        decision,
        decidedBy,
        status: updatedProposal.status,
        reason: options.reason ?? null
      }
    });
    await this.emitProposalUpdatedAsync(updatedProposal);
    return { proposal: updatedProposal, approval, job };
  }

  /**
   * Processes batch decisions while enforcing independent per-proposal validation,
   * role/permission checks, and cryptographic grant binding (zero bypass).
   */
  public approveProposalsBatch(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    input: BatchApproveRemediationInput,
    now: Date = new Date()
  ): BatchApproveRemediationResult {
    const verified = this.verifyCaller(caller, 'APPROVE');
    if (verified.actor !== 'USER') {
      throw new SecurityViolationError(
        `Only human USER callers may batch-approve remediation proposals (received actor='${verified.actor}').`,
        'UNAUTHORIZED_APPROVAL'
      );
    }
    if (!input || !Array.isArray(input.proposalIds) || input.proposalIds.length === 0) {
      throw new ValidationError('proposalIds must be a non-empty array of remediation proposal IDs.');
    }

    const policy = this.remediationRepo.getApprovalPolicy(verified.scope.scopeType, verified.scope.scopeId);
    if (input.proposalIds.length > policy.maxBatchApproveSize) {
      throw new ValidationError(
        `Batch size (${input.proposalIds.length}) exceeds scope policy maxBatchApproveSize (${policy.maxBatchApproveSize}).`
      );
    }

    const uniqueIds = Array.from(new Set(input.proposalIds.map((id) => id.trim()).filter(Boolean)));
    if (uniqueIds.length !== input.proposalIds.length) {
      throw new ValidationError('proposalIds must contain non-empty unique IDs.');
    }

    const results: BatchApproveRemediationItemResult[] = [];
    let succeededCount = 0;
    let failedCount = 0;

    for (const proposalId of uniqueIds) {
      try {
        const res = this.approveProposal(verified, principal, proposalId, input.decision, {
          reason: input.reason,
          enqueueExecution: input.enqueueExecution,
          now
        });
        succeededCount += 1;
        results.push({
          proposalId,
          ok: true,
          proposal: res.proposal,
          approval: res.approval,
          job: res.job
        });
      } catch (err) {
        failedCount += 1;
        const code = err && typeof err === 'object' && 'code' in err ? String((err as { code: unknown }).code) : 'ERROR';
        const message = defaultSecretScrubber.scrub(err instanceof Error ? err.message : String(err));
        results.push({
          proposalId,
          ok: false,
          error: { code, message }
        });
      }
    }

    this.appendAudit(verified, 'REMEDIATION_BATCH_DECIDED', {
      decision: input.decision,
      totalRequested: uniqueIds.length,
      succeededCount,
      failedCount,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });

    return {
      decision: input.decision,
      totalRequested: uniqueIds.length,
      succeededCount,
      failedCount,
      results
    };
  }

  public async approveProposalsBatchAsync(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    input: BatchApproveRemediationInput,
    now: Date = new Date()
  ): Promise<BatchApproveRemediationResult> {
    await this.ensureAnchorTaskAsync();
    if (!this.remediationRepo.isPostgres && !this.backgroundJobRepo.isPostgres) {
      return this.approveProposalsBatch(caller, principal, input, now);
    }

    const verified = this.verifyCaller(caller, 'APPROVE');
    if (verified.actor !== 'USER') {
      throw new SecurityViolationError(
        `Only human USER callers may batch-approve remediation proposals (received actor='${verified.actor}').`,
        'UNAUTHORIZED_APPROVAL'
      );
    }
    if (!input || !Array.isArray(input.proposalIds) || input.proposalIds.length === 0) {
      throw new ValidationError('proposalIds must be a non-empty array of remediation proposal IDs.');
    }

    const policy = await this.remediationRepo.getApprovalPolicyAsync(verified.scope.scopeType, verified.scope.scopeId);
    if (input.proposalIds.length > policy.maxBatchApproveSize) {
      throw new ValidationError(
        `Batch size (${input.proposalIds.length}) exceeds scope policy maxBatchApproveSize (${policy.maxBatchApproveSize}).`
      );
    }

    const uniqueIds = Array.from(new Set(input.proposalIds.map((id) => id.trim()).filter(Boolean)));
    if (uniqueIds.length !== input.proposalIds.length) {
      throw new ValidationError('proposalIds must contain non-empty unique IDs.');
    }

    const results: BatchApproveRemediationItemResult[] = [];
    let succeededCount = 0;
    let failedCount = 0;

    for (const proposalId of uniqueIds) {
      try {
        const res = await this.approveProposalAsync(verified, principal, proposalId, input.decision, {
          reason: input.reason,
          enqueueExecution: input.enqueueExecution,
          now
        });
        succeededCount += 1;
        results.push({
          proposalId,
          ok: true,
          proposal: res.proposal,
          approval: res.approval,
          job: res.job
        });
      } catch (err) {
        failedCount += 1;
        const code = err && typeof err === 'object' && 'code' in err ? String((err as { code: unknown }).code) : 'ERROR';
        const message = defaultSecretScrubber.scrub(err instanceof Error ? err.message : String(err));
        results.push({
          proposalId,
          ok: false,
          error: { code, message }
        });
      }
    }

    await this.appendAuditAsync(verified, 'REMEDIATION_BATCH_DECIDED', {
      decision: input.decision,
      totalRequested: uniqueIds.length,
      succeededCount,
      failedCount,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });

    return {
      decision: input.decision,
      totalRequested: uniqueIds.length,
      succeededCount,
      failedCount,
      results
    };
  }

  public listPendingApprovals(
    caller: CallerContext,
    limit: number = 50,
    offset: number = 0
  ): RemediationProposal[] {
    return this.listProposals(caller, { status: 'AWAITING_APPROVAL', limit, offset });
  }

  public async listPendingApprovalsAsync(
    caller: CallerContext,
    limit: number = 50,
    offset: number = 0
  ): Promise<RemediationProposal[]> {
    return this.listProposalsAsync(caller, { status: 'AWAITING_APPROVAL', limit, offset });
  }

  public listScanRuns(
    caller: CallerContext,
    filter: Omit<ListProactiveScanRunsFilter, 'scopeType' | 'scopeId'> = {}
  ): ProactiveScanRun[] {
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.listScanRuns({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  public async listScanRunsAsync(
    caller: CallerContext,
    filter: Omit<ListProactiveScanRunsFilter, 'scopeType' | 'scopeId'> = {}
  ): Promise<ProactiveScanRun[]> {
    if (!this.remediationRepo.isPostgres) {
      return this.listScanRuns(caller, filter);
    }
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.listScanRunsAsync({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  public getScanRun(caller: CallerContext, scanRunId: string): ProactiveScanRun {
    const verified = this.verifyCaller(caller, 'READ');
    const scanRun = this.remediationRepo.getScanRunById(scanRunId);
    if (!scanRun) {
      throw new RemediationNotFoundError(scanRunId);
    }
    if (scanRun.scopeType !== verified.scope.scopeType || scanRun.scopeId !== verified.scope.scopeId) {
      throw new SecurityViolationError(
        `Scan run '${scanRunId}' belongs to scope '${scanRun.scopeType}:${scanRun.scopeId}', not caller scope '${verified.scope.scopeType}:${verified.scope.scopeId}'.`,
        'MEMORY_SCOPE_VIOLATION'
      );
    }
    return scanRun;
  }

  public async getScanRunAsync(caller: CallerContext, scanRunId: string): Promise<ProactiveScanRun> {
    if (!this.remediationRepo.isPostgres) {
      return this.getScanRun(caller, scanRunId);
    }
    const verified = this.verifyCaller(caller, 'READ');
    const scanRun = await this.remediationRepo.getScanRunByIdAsync(scanRunId);
    if (!scanRun) {
      throw new RemediationNotFoundError(scanRunId);
    }
    if (scanRun.scopeType !== verified.scope.scopeType || scanRun.scopeId !== verified.scope.scopeId) {
      throw new SecurityViolationError(
        `Scan run '${scanRunId}' belongs to scope '${scanRun.scopeType}:${scanRun.scopeId}', not caller scope '${verified.scope.scopeType}:${verified.scope.scopeId}'.`,
        'MEMORY_SCOPE_VIOLATION'
      );
    }
    return scanRun;
  }

  public getApprovalPolicy(caller: CallerContext): RemediationApprovalPolicy {
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.getApprovalPolicy(verified.scope.scopeType, verified.scope.scopeId);
  }

  public async getApprovalPolicyAsync(caller: CallerContext): Promise<RemediationApprovalPolicy> {
    if (!this.remediationRepo.isPostgres) {
      return this.getApprovalPolicy(caller);
    }
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.getApprovalPolicyAsync(verified.scope.scopeType, verified.scope.scopeId);
  }

  public listApprovalPolicyHistory(
    caller: CallerContext,
    limit: number = 50,
    offset: number = 0
  ): RemediationPolicyEvent[] {
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.listApprovalPolicyHistory(
      verified.scope.scopeType,
      verified.scope.scopeId,
      limit,
      offset
    );
  }

  public async listApprovalPolicyHistoryAsync(
    caller: CallerContext,
    limit: number = 50,
    offset: number = 0
  ): Promise<RemediationPolicyEvent[]> {
    if (!this.remediationRepo.isPostgres) {
      return this.listApprovalPolicyHistory(caller, limit, offset);
    }
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.listApprovalPolicyHistoryAsync(
      verified.scope.scopeType,
      verified.scope.scopeId,
      limit,
      offset
    );
  }

  private validateUpdatePolicyRequest(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    updates: UpdateRemediationPolicyInput
  ): { readonly verified: CallerContext; readonly changedBy: string } {
    const verified = this.verifyCaller(caller, 'APPROVE');
    if (verified.actor !== 'USER') {
      throw new SecurityViolationError(
        `Only authorized human USER callers may update remediation approval policies (actor='${verified.actor}').`,
        'PERMISSION_DENIED'
      );
    }
    const perms = verified.permissions instanceof Set ? verified.permissions : new Set(verified.permissions);
    if (!perms.has('DELETE')) {
      throw new SecurityViolationError(
        'Only ADMIN callers may modify scope approval policies.',
        'PERMISSION_DENIED'
      );
    }
    if (!updates || typeof updates !== 'object' || Array.isArray(updates)) {
      throw new ValidationError('UpdateRemediationPolicyInput must be an object.');
    }

    if (updates.approvalExpirationMs !== undefined) {
      if (!Number.isInteger(updates.approvalExpirationMs) || updates.approvalExpirationMs < 100 || updates.approvalExpirationMs > 90 * 24 * 60 * 60_000) {
        throw new ValidationError('approvalExpirationMs must be an integer between 100 and 7776000000.');
      }
    }
    if (updates.authorizedApproverRoles !== undefined) {
      if (!Array.isArray(updates.authorizedApproverRoles) || updates.authorizedApproverRoles.length === 0) {
        throw new ValidationError('authorizedApproverRoles must be a non-empty array.');
      }
      for (const r of updates.authorizedApproverRoles) {
        if (!VALID_APPROVER_ROLES.has(r)) {
          throw new ValidationError(`Unsupported approver role '${String(r)}'.`);
        }
      }
    }
    if (updates.maxPendingProposals !== undefined) {
      if (!Number.isInteger(updates.maxPendingProposals) || updates.maxPendingProposals < 1 || updates.maxPendingProposals > 5000) {
        throw new ValidationError('maxPendingProposals must be an integer between 1 and 5000.');
      }
    }
    if (updates.maxProposalsPerScan !== undefined) {
      if (!Number.isInteger(updates.maxProposalsPerScan) || updates.maxProposalsPerScan < 1 || updates.maxProposalsPerScan > 1000) {
        throw new ValidationError('maxProposalsPerScan must be an integer between 1 and 1000.');
      }
    }
    if (updates.maxFindingsPerScan !== undefined) {
      if (!Number.isInteger(updates.maxFindingsPerScan) || updates.maxFindingsPerScan < 1 || updates.maxFindingsPerScan > 5000) {
        throw new ValidationError('maxFindingsPerScan must be an integer between 1 and 5000.');
      }
    }
    if (updates.maxBatchApproveSize !== undefined) {
      if (!Number.isInteger(updates.maxBatchApproveSize) || updates.maxBatchApproveSize < 1 || updates.maxBatchApproveSize > 200) {
        throw new ValidationError('maxBatchApproveSize must be an integer between 1 and 200.');
      }
    }
    if (updates.leaseCleanupRetentionMs !== undefined) {
      if (!Number.isInteger(updates.leaseCleanupRetentionMs) || updates.leaseCleanupRetentionMs < 100 || updates.leaseCleanupRetentionMs > 30 * 24 * 60 * 60_000) {
        throw new ValidationError('leaseCleanupRetentionMs must be an integer between 100 and 2592000000.');
      }
    }

    const changedBy = typeof principal === 'string' ? principal : principal.principalId;
    return { verified, changedBy };
  }

  public updateApprovalPolicy(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    updates: UpdateRemediationPolicyInput,
    now: Date = new Date()
  ): { readonly policy: RemediationApprovalPolicy; readonly event: RemediationPolicyEvent } {
    const { verified, changedBy } = this.validateUpdatePolicyRequest(caller, principal, updates);
    const nowIso = now.toISOString();
    const res = this.remediationRepo.upsertApprovalPolicy({
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId,
      updates,
      changedBy,
      nowIso
    });

    this.appendAudit(verified, 'REMEDIATION_POLICY_UPDATED', {
      scopeType: res.policy.scopeType,
      scopeId: res.policy.scopeId,
      changedBy,
      reason: res.policy.reason
    });
    this.eventBus?.emit({
      type: 'remediation.policy_updated',
      scope: verified.scope,
      data: {
        policy: res.policy,
        changedBy,
        reason: res.policy.reason
      }
    });

    return res;
  }

  public async updateApprovalPolicyAsync(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    updates: UpdateRemediationPolicyInput,
    now: Date = new Date()
  ): Promise<{ readonly policy: RemediationApprovalPolicy; readonly event: RemediationPolicyEvent }> {
    if (!this.remediationRepo.isPostgres) {
      return this.updateApprovalPolicy(caller, principal, updates, now);
    }
    await this.ensureAnchorTaskAsync();
    const { verified, changedBy } = this.validateUpdatePolicyRequest(caller, principal, updates);
    const nowIso = now.toISOString();
    const res = await this.remediationRepo.upsertApprovalPolicyAsync({
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId,
      updates,
      changedBy,
      nowIso
    });

    await this.appendAuditAsync(verified, 'REMEDIATION_POLICY_UPDATED', {
      scopeType: res.policy.scopeType,
      scopeId: res.policy.scopeId,
      changedBy,
      reason: res.policy.reason
    });
    await this.eventBus?.emitAsync({
      type: 'remediation.policy_updated',
      scope: verified.scope,
      data: {
        policy: res.policy,
        changedBy,
        reason: res.policy.reason
      }
    });

    return res;
  }

  /**
   * Executes idempotent scope maintenance: expires elapsed proposals and unused approval grants,
   * reclaims abandoned EXECUTING proposals and expired leases safely (never touching unexpired active leases
   * or memory content), reports permanently failed jobs, and cleans historical lease rows.
   */
  public runRemediationMaintenance(
    caller: CallerContext,
    options: {
      readonly config?: RemediationMaintenanceConfig;
      readonly scheduleId?: string | null;
      readonly backgroundJobId?: string | null;
      readonly workerId?: string;
      readonly leaseToken?: string;
      readonly fencingToken?: number;
      readonly leaseResourceId?: string;
      readonly now?: Date;
    } = {}
  ): RemediationMaintenanceRun {
    if (!this.leaseAdapter.isLocalSqlite) {
      throw new ValidationError(
        `Synchronous runRemediationMaintenance is only supported with local SQLite leases (backend='${this.leaseAdapter.backend}'); use runRemediationMaintenanceAsync().`
      );
    }
    const verified = this.verifyCaller(caller, 'WRITE');
    const scope = verified.scope;
    const policy = this.remediationRepo.getApprovalPolicy(scope.scopeType, scope.scopeId);
    const config = validateRemediationMaintenanceConfig(options.config);
    const now = options.now ?? new Date();
    const startWallMs = Date.now();
    const startedIso = now.toISOString();
    const currentNowIso = (): string =>
      new Date(now.getTime() + Math.max(0, Date.now() - startWallMs)).toISOString();

    const workerId = options.workerId ?? `remed-maint-${randomUUID().slice(0, 8)}`;
    const leaseResourceId = options.leaseResourceId ?? `maint:${scope.scopeType}:${scope.scopeId}`;
    let acquiredOwnLease: { leaseToken: string; fencingToken: number } | null = null;

    if (options.leaseToken && options.fencingToken !== undefined) {
      this.backgroundJobRepo.leaseRepo.assertValidLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: leaseResourceId,
        workerId,
        leaseToken: options.leaseToken,
        fencingToken: options.fencingToken,
        nowIso: currentNowIso()
      });
    } else {
      const acq = this.backgroundJobRepo.leaseRepo.acquireLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: leaseResourceId,
        workerId,
        leaseDurationMs: 30_000,
        nowIso: startedIso
      });
      if (!acq.acquired || !acq.lease) {
        throw new RemediationConflictError(
          `Another worker currently holds maintenance lease for scope '${scope.scopeType}:${scope.scopeId}'.`,
          leaseResourceId
        );
      }
      acquiredOwnLease = {
        leaseToken: acq.lease.leaseToken,
        fencingToken: acq.lease.fencingToken
      };
    }

    const activeLeaseToken = options.leaseToken ?? acquiredOwnLease!.leaseToken;
    const activeFencingToken = options.fencingToken ?? acquiredOwnLease!.fencingToken;

    const assertMaintLease = () => {
      this.backgroundJobRepo.leaseRepo.assertValidLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: leaseResourceId,
        workerId,
        leaseToken: activeLeaseToken,
        fencingToken: activeFencingToken,
        nowIso: currentNowIso()
      });
    };

    try {
      const errors: string[] = [];
      let expiredProposalsCount = 0;
      let expiredApprovalsCount = 0;
      let abandonedExecutionsRecoveredCount = 0;
      let retriedJobsCount = 0;
      let permanentlyFailedJobsCount = 0;
      let cleanedLeasesCount = 0;

      if (config.expireStaleProposals ?? true) {
        assertMaintLease();
        const expiredRes = this.runMaintenanceExpireProposalsStep(verified, scope, currentNowIso());
        expiredProposalsCount = expiredRes.expiredProposalsCount;
        expiredApprovalsCount = expiredRes.expiredApprovalsCount;
      }

      if (config.recoverAbandonedExecutions ?? true) {
        assertMaintLease();
        const reclaimedJobs = this.backgroundJobRepo.reclaimExpiredJobLeases(currentNowIso());
        const recRes = this.runMaintenanceRecoverStep(verified, scope, config, reclaimedJobs, now, currentNowIso(), errors);
        retriedJobsCount = recRes.retriedJobsCount;
        abandonedExecutionsRecoveredCount = recRes.abandonedExecutionsRecoveredCount;
      }

      permanentlyFailedJobsCount = this.countDeadLetterJobsInScope(scope);

      if (config.cleanupExpiredLeases ?? true) {
        assertMaintLease();
        const retentionMs = config.leaseRetentionMs ?? policy.leaseCleanupRetentionMs;
        const olderThanIso = new Date(now.getTime() - retentionMs).toISOString();
        const cleaned = this.backgroundJobRepo.leaseRepo.cleanupExpiredOrReleasedLeases({
          olderThanIso,
          nowIso: currentNowIso()
        });
        cleanedLeasesCount = cleaned.deletedCount;
      }

      assertMaintLease();
      return this.recordCompletedMaintenanceRun(verified, scope, {
        scheduleId: options.scheduleId ?? null,
        backgroundJobId: options.backgroundJobId ?? null,
        workerId,
        fencingToken: activeFencingToken,
        expiredProposalsCount,
        expiredApprovalsCount,
        abandonedExecutionsRecoveredCount,
        retriedJobsCount,
        permanentlyFailedJobsCount,
        cleanedLeasesCount,
        errors,
        startedIso,
        completedIso: currentNowIso(),
        durationMs: Math.max(0, Date.now() - startWallMs)
      });
    } finally {
      if (acquiredOwnLease) {
        this.backgroundJobRepo.leaseRepo.releaseLease({
          resourceType: 'MAINTENANCE_SWEEP',
          resourceId: leaseResourceId,
          workerId,
          leaseToken: acquiredOwnLease.leaseToken,
          fencingToken: acquiredOwnLease.fencingToken,
          nowIso: currentNowIso()
        });
      }
    }
  }

  public async runRemediationMaintenanceAsync(
    caller: CallerContext,
    options: {
      readonly config?: RemediationMaintenanceConfig;
      readonly scheduleId?: string | null;
      readonly backgroundJobId?: string | null;
      readonly workerId?: string;
      readonly leaseToken?: string;
      readonly fencingToken?: number;
      readonly leaseResourceId?: string;
      readonly now?: Date;
    } = {}
  ): Promise<RemediationMaintenanceRun> {
    await this.ensureAnchorTaskAsync();
    if (this.leaseAdapter.isLocalSqlite && !this.remediationRepo.isPostgres) {
      return this.runRemediationMaintenance(caller, options);
    }
    const verified = this.verifyCaller(caller, 'WRITE');
    const scope = verified.scope;
    const policy = await this.remediationRepo.getApprovalPolicyAsync(scope.scopeType, scope.scopeId);
    const config = validateRemediationMaintenanceConfig(options.config);
    const now = options.now ?? new Date();
    const startWallMs = Date.now();
    const startedIso = now.toISOString();
    const currentNowIso = (): string =>
      new Date(now.getTime() + Math.max(0, Date.now() - startWallMs)).toISOString();

    const workerId = options.workerId ?? `remed-maint-${randomUUID().slice(0, 8)}`;
    const leaseResourceId = options.leaseResourceId ?? `maint:${scope.scopeType}:${scope.scopeId}`;
    let acquiredOwnLease: { leaseToken: string; fencingToken: number } | null = null;

    if (options.leaseToken && options.fencingToken !== undefined) {
      await this.leaseAdapter.assertValidLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: leaseResourceId,
        workerId,
        leaseToken: options.leaseToken,
        fencingToken: options.fencingToken,
        nowIso: currentNowIso()
      });
    } else {
      const acq = await this.leaseAdapter.acquireLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: leaseResourceId,
        workerId,
        leaseDurationMs: 30_000,
        nowIso: startedIso
      });
      if (!acq.acquired || !acq.lease) {
        throw new RemediationConflictError(
          `Another worker currently holds maintenance lease for scope '${scope.scopeType}:${scope.scopeId}'.`,
          leaseResourceId
        );
      }
      acquiredOwnLease = {
        leaseToken: acq.lease.leaseToken,
        fencingToken: acq.lease.fencingToken
      };
    }

    const activeLeaseToken = options.leaseToken ?? acquiredOwnLease!.leaseToken;
    const activeFencingToken = options.fencingToken ?? acquiredOwnLease!.fencingToken;

    const assertMaintLease = async () => {
      await this.leaseAdapter.assertValidLease({
        resourceType: 'MAINTENANCE_SWEEP',
        resourceId: leaseResourceId,
        workerId,
        leaseToken: activeLeaseToken,
        fencingToken: activeFencingToken,
        nowIso: currentNowIso()
      });
    };

    try {
      const errors: string[] = [];
      let expiredProposalsCount = 0;
      let expiredApprovalsCount = 0;
      let abandonedExecutionsRecoveredCount = 0;
      let retriedJobsCount = 0;
      let permanentlyFailedJobsCount = 0;
      let cleanedLeasesCount = 0;

      if (config.expireStaleProposals ?? true) {
        await assertMaintLease();
        const expiredRes = await this.runMaintenanceExpireProposalsStepAsync(verified, scope, currentNowIso());
        expiredProposalsCount = expiredRes.expiredProposalsCount;
        expiredApprovalsCount = expiredRes.expiredApprovalsCount;
      }

      if (config.recoverAbandonedExecutions ?? true) {
        await assertMaintLease();
        const reclaimedJobs = await this.backgroundJobRepo.reclaimExpiredJobLeasesWithAdapter(currentNowIso());
        const recRes = await this.runMaintenanceRecoverStepAsync(
          verified,
          scope,
          config,
          reclaimedJobs,
          now,
          currentNowIso(),
          errors
        );
        retriedJobsCount = recRes.retriedJobsCount;
        abandonedExecutionsRecoveredCount = recRes.abandonedExecutionsRecoveredCount;
      }

      permanentlyFailedJobsCount = await this.countDeadLetterJobsInScopeAsync(scope);

      if (config.cleanupExpiredLeases ?? true) {
        await assertMaintLease();
        const retentionMs = config.leaseRetentionMs ?? policy.leaseCleanupRetentionMs;
        const olderThanIso = new Date(now.getTime() - retentionMs).toISOString();
        const cleaned = await this.leaseAdapter.cleanupExpiredOrReleasedLeases({
          olderThanIso,
          nowIso: currentNowIso()
        });
        cleanedLeasesCount = cleaned.deletedCount;
      }

      await assertMaintLease();
      return await this.recordCompletedMaintenanceRunAsync(verified, scope, {
        scheduleId: options.scheduleId ?? null,
        backgroundJobId: options.backgroundJobId ?? null,
        workerId,
        fencingToken: activeFencingToken,
        expiredProposalsCount,
        expiredApprovalsCount,
        abandonedExecutionsRecoveredCount,
        retriedJobsCount,
        permanentlyFailedJobsCount,
        cleanedLeasesCount,
        errors,
        startedIso,
        completedIso: currentNowIso(),
        durationMs: Math.max(0, Date.now() - startWallMs)
      });
    } finally {
      if (acquiredOwnLease) {
        await this.leaseAdapter.releaseLease({
          resourceType: 'MAINTENANCE_SWEEP',
          resourceId: leaseResourceId,
          workerId,
          leaseToken: acquiredOwnLease.leaseToken,
          fencingToken: acquiredOwnLease.fencingToken,
          nowIso: currentNowIso()
        });
      }
    }
  }

  private runMaintenanceExpireProposalsStep(
    verified: CallerContext,
    scope: ScopeIdentifier,
    nowIso: string
  ): { readonly expiredProposalsCount: number; readonly expiredApprovalsCount: number } {
    const { expiredProposals, expiredApprovalsCount } =
      this.remediationRepo.expireStaleProposalsAndApprovals(nowIso, scope);
    if (expiredProposals.length > 0) {
      this.appendAudit(verified, 'REMEDIATION_PROPOSALS_EXPIRED', {
        scopeType: scope.scopeType,
        scopeId: scope.scopeId,
        expiredProposalsCount: expiredProposals.length,
        expiredApprovalsCount,
        proposalIds: expiredProposals.map((p) => p.id)
      });
      for (const p of expiredProposals) {
        this.eventBus?.emit({
          type: 'remediation.expired',
          scope,
          scheduleId: p.scheduleId ?? undefined,
          data: {
            proposalId: p.id,
            targetMemoryId: p.targetMemoryId,
            actionType: p.actionType,
            expiresAt: p.expiresAt,
            status: 'EXPIRED'
          }
        });
      }
    }
    return { expiredProposalsCount: expiredProposals.length, expiredApprovalsCount };
  }

  private async runMaintenanceExpireProposalsStepAsync(
    verified: CallerContext,
    scope: ScopeIdentifier,
    nowIso: string
  ): Promise<{ readonly expiredProposalsCount: number; readonly expiredApprovalsCount: number }> {
    const { expiredProposals, expiredApprovalsCount } =
      await this.remediationRepo.expireStaleProposalsAndApprovalsAsync(nowIso, scope);
    if (expiredProposals.length > 0) {
      await this.appendAuditAsync(verified, 'REMEDIATION_PROPOSALS_EXPIRED', {
        scopeType: scope.scopeType,
        scopeId: scope.scopeId,
        expiredProposalsCount: expiredProposals.length,
        expiredApprovalsCount,
        proposalIds: expiredProposals.map((p) => p.id)
      });
      for (const p of expiredProposals) {
        await this.eventBus?.emitAsync({
          type: 'remediation.expired',
          scope,
          scheduleId: p.scheduleId ?? undefined,
          data: {
            proposalId: p.id,
            targetMemoryId: p.targetMemoryId,
            actionType: p.actionType,
            expiresAt: p.expiresAt,
            status: 'EXPIRED'
          }
        });
      }
    }
    return { expiredProposalsCount: expiredProposals.length, expiredApprovalsCount };
  }

  private runMaintenanceRecoverStep(
    verified: CallerContext,
    scope: ScopeIdentifier,
    config: RemediationMaintenanceConfig,
    reclaimedJobs: BackgroundJob[],
    now: Date,
    nowIso: string,
    errors: string[]
  ): { readonly retriedJobsCount: number; readonly abandonedExecutionsRecoveredCount: number } {
    const scopedReclaimed = reclaimedJobs.filter(
      (j) => j.scopeType === scope.scopeType && j.scopeId === scope.scopeId
    );
    const retriedJobsCount = scopedReclaimed.filter((j) => j.status === 'RETRYING').length;
    const abandonTimeoutMs = config.executionAbandonmentTimeoutMs ?? 60_000;
    const staleBeforeIso = new Date(now.getTime() - abandonTimeoutMs).toISOString();
    const recovered = this.remediationRepo.recoverAbandonedExecutions({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      staleBeforeIso,
      nowIso
    });
    for (const rec of recovered) {
      if (rec.status === 'RETRYING') {
        try {
          const retryJob = this.enqueueExecutionJobInternal(verified, rec, now);
          this.remediationRepo.linkBackgroundJob(rec.id, retryJob.id, nowIso);
        } catch (enqErr) {
          errors.push(`enqueueRetry(${rec.id}): ${enqErr instanceof Error ? enqErr.message : String(enqErr)}`);
        }
      }
    }
    return { retriedJobsCount, abandonedExecutionsRecoveredCount: recovered.length };
  }

  private async runMaintenanceRecoverStepAsync(
    verified: CallerContext,
    scope: ScopeIdentifier,
    config: RemediationMaintenanceConfig,
    reclaimedJobs: BackgroundJob[],
    now: Date,
    nowIso: string,
    errors: string[]
  ): Promise<{ readonly retriedJobsCount: number; readonly abandonedExecutionsRecoveredCount: number }> {
    const scopedReclaimed = reclaimedJobs.filter(
      (j) => j.scopeType === scope.scopeType && j.scopeId === scope.scopeId
    );
    const retriedJobsCount = scopedReclaimed.filter((j) => j.status === 'RETRYING').length;
    const abandonTimeoutMs = config.executionAbandonmentTimeoutMs ?? 60_000;
    const staleBeforeIso = new Date(now.getTime() - abandonTimeoutMs).toISOString();
    const recovered = await this.remediationRepo.recoverAbandonedExecutionsAsync({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      staleBeforeIso,
      nowIso
    });
    for (const rec of recovered) {
      if (rec.status === 'RETRYING') {
        try {
          const retryJob = await this.enqueueExecutionJobInternalAsync(verified, rec, now);
          await this.remediationRepo.linkBackgroundJobAsync(rec.id, retryJob.id, nowIso);
        } catch (enqErr) {
          errors.push(`enqueueRetry(${rec.id}): ${enqErr instanceof Error ? enqErr.message : String(enqErr)}`);
        }
      }
    }
    return { retriedJobsCount, abandonedExecutionsRecoveredCount: recovered.length };
  }

  private countDeadLetterJobsInScope(scope: ScopeIdentifier): number {
    return this.backgroundJobRepo.listJobs({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      deadLettered: true,
      limit: 200
    }).length;
  }

  private async countDeadLetterJobsInScopeAsync(scope: ScopeIdentifier): Promise<number> {
    const jobs = await this.backgroundJobRepo.listJobsAsync({
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      deadLettered: true,
      limit: 200
    });
    return jobs.length;
  }

  private recordCompletedMaintenanceRun(
    verified: CallerContext,
    scope: ScopeIdentifier,
    params: {
      readonly scheduleId: string | null;
      readonly backgroundJobId: string | null;
      readonly workerId: string;
      readonly fencingToken: number;
      readonly expiredProposalsCount: number;
      readonly expiredApprovalsCount: number;
      readonly abandonedExecutionsRecoveredCount: number;
      readonly retriedJobsCount: number;
      readonly permanentlyFailedJobsCount: number;
      readonly cleanedLeasesCount: number;
      readonly errors: string[];
      readonly startedIso: string;
      readonly completedIso: string;
      readonly durationMs: number;
    }
  ): RemediationMaintenanceRun {
    const run = this.remediationRepo.createMaintenanceRun({
      scheduleId: params.scheduleId,
      backgroundJobId: params.backgroundJobId,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      status: params.errors.length > 0 ? 'PARTIAL' : 'COMPLETED',
      workerId: params.workerId,
      fencingToken: params.fencingToken,
      expiredProposalsCount: params.expiredProposalsCount,
      expiredApprovalsCount: params.expiredApprovalsCount,
      abandonedExecutionsRecoveredCount: params.abandonedExecutionsRecoveredCount,
      retriedJobsCount: params.retriedJobsCount,
      permanentlyFailedJobsCount: params.permanentlyFailedJobsCount,
      cleanedLeasesCount: params.cleanedLeasesCount,
      errors: params.errors,
      startedAt: params.startedIso,
      completedAt: params.completedIso,
      durationMs: params.durationMs
    });

    this.appendAudit(verified, 'REMEDIATION_MAINTENANCE_COMPLETED', {
      maintenanceRunId: run.id,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      expiredProposalsCount: params.expiredProposalsCount,
      expiredApprovalsCount: params.expiredApprovalsCount,
      abandonedExecutionsRecoveredCount: params.abandonedExecutionsRecoveredCount,
      retriedJobsCount: params.retriedJobsCount,
      permanentlyFailedJobsCount: params.permanentlyFailedJobsCount,
      cleanedLeasesCount: params.cleanedLeasesCount
    });

    this.eventBus?.emit({
      type: 'remediation.maintenance_completed',
      scope,
      scheduleId: params.scheduleId ?? undefined,
      data: {
        maintenanceRunId: run.id,
        expiredProposalsCount: params.expiredProposalsCount,
        expiredApprovalsCount: params.expiredApprovalsCount,
        abandonedExecutionsRecoveredCount: params.abandonedExecutionsRecoveredCount,
        retriedJobsCount: params.retriedJobsCount,
        permanentlyFailedJobsCount: params.permanentlyFailedJobsCount,
        cleanedLeasesCount: params.cleanedLeasesCount,
        durationMs: run.durationMs
      }
    });

    return run;
  }

  private async recordCompletedMaintenanceRunAsync(
    verified: CallerContext,
    scope: ScopeIdentifier,
    params: {
      readonly scheduleId: string | null;
      readonly backgroundJobId: string | null;
      readonly workerId: string;
      readonly fencingToken: number;
      readonly expiredProposalsCount: number;
      readonly expiredApprovalsCount: number;
      readonly abandonedExecutionsRecoveredCount: number;
      readonly retriedJobsCount: number;
      readonly permanentlyFailedJobsCount: number;
      readonly cleanedLeasesCount: number;
      readonly errors: string[];
      readonly startedIso: string;
      readonly completedIso: string;
      readonly durationMs: number;
    }
  ): Promise<RemediationMaintenanceRun> {
    const run = await this.remediationRepo.createMaintenanceRunAsync({
      scheduleId: params.scheduleId,
      backgroundJobId: params.backgroundJobId,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      status: params.errors.length > 0 ? 'PARTIAL' : 'COMPLETED',
      workerId: params.workerId,
      fencingToken: params.fencingToken,
      expiredProposalsCount: params.expiredProposalsCount,
      expiredApprovalsCount: params.expiredApprovalsCount,
      abandonedExecutionsRecoveredCount: params.abandonedExecutionsRecoveredCount,
      retriedJobsCount: params.retriedJobsCount,
      permanentlyFailedJobsCount: params.permanentlyFailedJobsCount,
      cleanedLeasesCount: params.cleanedLeasesCount,
      errors: params.errors,
      startedAt: params.startedIso,
      completedAt: params.completedIso,
      durationMs: params.durationMs
    });

    await this.appendAuditAsync(verified, 'REMEDIATION_MAINTENANCE_COMPLETED', {
      maintenanceRunId: run.id,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      expiredProposalsCount: params.expiredProposalsCount,
      expiredApprovalsCount: params.expiredApprovalsCount,
      abandonedExecutionsRecoveredCount: params.abandonedExecutionsRecoveredCount,
      retriedJobsCount: params.retriedJobsCount,
      permanentlyFailedJobsCount: params.permanentlyFailedJobsCount,
      cleanedLeasesCount: params.cleanedLeasesCount
    });

    await this.eventBus?.emitAsync({
      type: 'remediation.maintenance_completed',
      scope,
      scheduleId: params.scheduleId ?? undefined,
      data: {
        maintenanceRunId: run.id,
        expiredProposalsCount: params.expiredProposalsCount,
        expiredApprovalsCount: params.expiredApprovalsCount,
        abandonedExecutionsRecoveredCount: params.abandonedExecutionsRecoveredCount,
        retriedJobsCount: params.retriedJobsCount,
        permanentlyFailedJobsCount: params.permanentlyFailedJobsCount,
        cleanedLeasesCount: params.cleanedLeasesCount,
        durationMs: run.durationMs
      }
    });

    return run;
  }

  public listMaintenanceRuns(
    caller: CallerContext,
    filter: Omit<ListRemediationMaintenanceRunsFilter, 'scopeType' | 'scopeId'> = {}
  ): RemediationMaintenanceRun[] {
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.listMaintenanceRuns({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  public async listMaintenanceRunsAsync(
    caller: CallerContext,
    filter: Omit<ListRemediationMaintenanceRunsFilter, 'scopeType' | 'scopeId'> = {}
  ): Promise<RemediationMaintenanceRun[]> {
    if (!this.remediationRepo.isPostgres) {
      return this.listMaintenanceRuns(caller, filter);
    }
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.listMaintenanceRunsAsync({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  public getMetrics(caller: CallerContext): RemediationMetricsSummary {
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.getMetrics(verified.scope.scopeType, verified.scope.scopeId);
  }

  public async getMetricsAsync(caller: CallerContext): Promise<RemediationMetricsSummary> {
    if (!this.remediationRepo.isPostgres) {
      return this.getMetrics(caller);
    }
    const verified = this.verifyCaller(caller, 'READ');
    return this.remediationRepo.getMetricsAsync(verified.scope.scopeType, verified.scope.scopeId);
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

  public async cancelProposalAsync(
    caller: CallerContext,
    proposalId: string,
    reason: string = 'Cancelled by caller',
    now: Date = new Date()
  ): Promise<RemediationProposal> {
    await this.ensureAnchorTaskAsync();
    if (!this.remediationRepo.isPostgres && !this.backgroundJobRepo.isPostgres) {
      return this.cancelProposal(caller, proposalId, reason, now);
    }

    const verified = this.verifyCaller(caller, 'WRITE');
    const existing = await this.remediationRepo.getProposalByIdAsync(proposalId);
    if (!existing) {
      throw new RemediationNotFoundError(proposalId);
    }
    this.assertProposalScope(existing, verified);
    this.assertOwnershipOrAdmin(existing, verified, 'cancel');

    const nowIso = now.toISOString();
    const updated = await this.remediationRepo.cancelProposalAsync(
      proposalId,
      verified.principalId ?? verified.actor,
      reason,
      nowIso
    );
    if (updated.backgroundJobId) {
      const job = await this.backgroundJobRepo.getJobByIdAsync(updated.backgroundJobId);
      if (job && job.status !== 'COMPLETED' && job.status !== 'FAILED' && job.status !== 'CANCELLED') {
        await this.backgroundJobRepo.cancelJobAsync(job.id, reason, nowIso);
      }
    }

    await this.appendAuditAsync(verified, 'MEMORY_REMEDIATION_CANCELLED', {
      proposalId: updated.id,
      reason,
      scopeType: updated.scopeType,
      scopeId: updated.scopeId
    });
    await this.emitProposalUpdatedAsync(updated);
    return updated;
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

  public async enqueueExecutionJobAsync(
    caller: CallerContext,
    proposalId: string,
    now: Date = new Date()
  ): Promise<BackgroundJob> {
    await this.ensureAnchorTaskAsync();
    const verified = this.verifyCaller(caller, 'WRITE');
    const proposal = await this.remediationRepo.getProposalByIdAsync(proposalId);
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
    const job = await this.enqueueExecutionJobInternalAsync(verified, proposal, now);
    await this.remediationRepo.linkBackgroundJobAsync(proposal.id, job.id, now.toISOString());
    return job;
  }

  private buildExecutionJobParams(
    verifiedCaller: CallerContext,
    proposal: RemediationProposal,
    now: Date
  ) {
    const nowIso = now.toISOString();
    const idempotencyKey = `remediation:${proposal.id}`;
    return {
      name: `remediate-${proposal.actionType.toLowerCase()}-${proposal.id.slice(0, 8)}`,
      jobKind: 'MEMORY_REMEDIATION' as const,
      goal: `Execute approved memory remediation (${proposal.actionType}) on memory ${proposal.targetMemoryId}`,
      status: 'SCHEDULED' as const,
      priority: proposal.severity === 'HIGH' ? 90 : proposal.severity === 'MEDIUM' ? 75 : 60,
      scopeType: proposal.scopeType,
      scopeId: proposal.scopeId,
      createdBy: verifiedCaller.actor,
      ownerPrincipalId: proposal.ownerPrincipalId,
      callerRole: 'AGENT' as const,
      idempotencyKey,
      timezone: 'UTC',
      scheduledFor: nowIso,
      nextAttemptAt: nowIso,
      requiresApproval: false,
      approvalStatus: 'NOT_REQUIRED' as const,
      maxRetries: proposal.maxRetries,
      baseRetryDelayMs: 500,
      maxRetryDelayMs: 30_000,
      executionTimeoutMs: 120_000,
      remediationProposalId: proposal.id,
      payloadJson: JSON.stringify({ remediationProposalId: proposal.id }),
      createdAt: nowIso
    };
  }

  private enqueueExecutionJobInternal(
    verifiedCaller: CallerContext,
    proposal: RemediationProposal,
    now: Date
  ): BackgroundJob {
    const params = this.buildExecutionJobParams(verifiedCaller, proposal, now);
    const existing = this.backgroundJobRepo.getActiveOrCompletedJobByIdempotencyKey(
      proposal.scopeType,
      proposal.scopeId,
      params.idempotencyKey
    );
    if (existing) {
      return existing;
    }
    return this.backgroundJobRepo.createJob(params);
  }

  private async enqueueExecutionJobInternalAsync(
    verifiedCaller: CallerContext,
    proposal: RemediationProposal,
    now: Date
  ): Promise<BackgroundJob> {
    const params = this.buildExecutionJobParams(verifiedCaller, proposal, now);
    const res = await this.backgroundJobRepo.createJobIdempotentAsync(params);
    return res.job;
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
    await this.ensureAnchorTaskAsync();
    const now = options.now ?? new Date();
    const startWallMs = Date.now();
    const nowIso = now.toISOString();
    const currentNowIso = (): string =>
      new Date(now.getTime() + Math.max(0, Date.now() - startWallMs)).toISOString();

    const { proposal, approval } = await this.remediationRepo.verifyAndBeginExecutionAsync(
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
        await this.leaseAdapter.assertValidLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: options.jobId,
          workerId: options.lease.workerId,
          leaseToken: options.lease.leaseToken,
          fencingToken: options.lease.fencingToken,
          nowIso: currentNowIso()
        });
      }

      // 2. Revalidate live target memory state immediately prior to execution
      const currentMemory = await this.memoryRepo.getMemoryByIdAsync(proposal.targetMemoryId, scope);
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
      const liveSnapshot = await this.buildEvidenceSnapshotAsync(scope, currentMemory.id);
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
        executionResult = await this.executeMarkPotentiallyStaleAsync(proposal, currentMemory, approval, nowIso);
      } else if (proposal.actionType === 'PROPOSE_CORRECTION') {
        executionResult = await this.executeCorrectionActionAsync(proposal, currentMemory, approval, nowIso);
      } else if (proposal.actionType === 'PROPOSE_SUPERSEDE') {
        executionResult = await this.executeSupersedeActionAsync(proposal, currentMemory, approval, nowIso);
      } else if (proposal.actionType === 'PROPOSE_ARCHIVE') {
        executionResult = await this.executeArchiveActionAsync(proposal, currentMemory, approval, nowIso);
      } else {
        executionResult = await this.executeHumanReviewAckAsync(proposal, currentMemory, approval, nowIso);
      }

      // 5. Fence check right before marking COMPLETED & consuming approval grant
      if (options.lease && options.jobId) {
        await this.leaseAdapter.assertValidLease({
          resourceType: 'BACKGROUND_JOB',
          resourceId: options.jobId,
          workerId: options.lease.workerId,
          leaseToken: options.lease.leaseToken,
          fencingToken: options.lease.fencingToken,
          nowIso: currentNowIso()
        });
      }

      const completed = await this.remediationRepo.completeExecutionAsync({
        proposalId: proposal.id,
        approvalId: approval.id,
        jobId: options.jobId ?? null,
        actor: options.workerId,
        result: executionResult,
        nowIso: currentNowIso()
      });

      await this.appendAuditAsync(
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

      await this.eventBus?.emitAsync({
        type: 'remediation.completed',
        scope,
        scheduleId: completed.scheduleId ?? undefined,
        data: {
          proposalId: completed.id,
          actionType: completed.actionType,
          targetMemoryId: completed.targetMemoryId,
          status: completed.status
        }
      });
      await this.emitProposalUpdatedAsync(completed);
      return completed;
    } catch (err) {
      const msg = defaultSecretScrubber.scrub(err instanceof Error ? err.message : String(err));
      const endIso = currentNowIso();

      // Re-throw lease loss immediately without mutating proposal state under stale lease!
      if (err instanceof Error && err.name === 'LeaseFencingError') {
        await this.appendAuditAsync(
          this.hostAuthority.authorizeSystem({ scope }),
          'WORKER_LEASE_FENCING_REJECTED',
          {
            proposalId: proposal.id,
            workerId: options.workerId,
            jobId: options.jobId ?? null,
            scopeType: proposal.scopeType,
            scopeId: proposal.scopeId,
            reason: msg
          }
        );
        await this.eventBus?.emitAsync({
          type: 'worker.lease_lost',
          scope,
          scheduleId: proposal.scheduleId ?? undefined,
          data: {
            proposalId: proposal.id,
            workerId: options.workerId,
            jobId: options.jobId ?? null,
            reason: msg
          }
        });
        throw err;
      }

      if (err instanceof NonRetryableRemediationError) {
        const failed = await this.remediationRepo.failExecutionAsync({
          proposalId: proposal.id,
          actor: options.workerId,
          failureCategory: err.category,
          errorSummary: msg,
          nowIso: endIso
        });
        await this.eventBus?.emitAsync({
          type: 'remediation.failed',
          scope,
          scheduleId: failed.scheduleId ?? undefined,
          data: {
            proposalId: failed.id,
            actionType: failed.actionType,
            targetMemoryId: failed.targetMemoryId,
            failureCategory: failed.failureCategory,
            error: msg
          }
        });
        await this.emitProposalUpdatedAsync(failed);
        throw err;
      }

      if (proposal.attemptCount <= proposal.maxRetries) {
        const delayMs = computeExponentialBackoffMs(proposal.attemptCount, 500, 30_000);
        const retrying = await this.remediationRepo.scheduleRetryExecutionAsync({
          proposalId: proposal.id,
          actor: options.workerId,
          failureCategory: 'TRANSIENT',
          errorSummary: msg,
          nextRetryAt: new Date(now.getTime() + delayMs).toISOString(),
          nowIso: endIso
        });
        await this.emitProposalUpdatedAsync(retrying);
      } else {
        const failed = await this.remediationRepo.failExecutionAsync({
          proposalId: proposal.id,
          actor: options.workerId,
          failureCategory: 'PERMANENT',
          errorSummary: msg,
          nowIso: endIso
        });
        await this.eventBus?.emitAsync({
          type: 'remediation.failed',
          scope,
          scheduleId: failed.scheduleId ?? undefined,
          data: {
            proposalId: failed.id,
            actionType: failed.actionType,
            targetMemoryId: failed.targetMemoryId,
            failureCategory: failed.failureCategory,
            error: msg
          }
        });
        await this.emitProposalUpdatedAsync(failed);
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
    const agentCaller = providedAgentCaller ?? (await this.createScopedAgentCallerAsync(scope, `remed-${proposal.id}`));
    const assocs = await this.memoryRepo.getClaimEvidenceAssociationsByMemoryIdAsync(targetMemory.id, scope);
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

  private async executeMarkPotentiallyStaleAsync(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    nowIso: string
  ): Promise<Record<string, unknown>> {
    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const existingMeta = safeParseObj(targetMemory.metadataJson);
    const sysCaller = this.hostAuthority.authorizeSystem({
      scope,
      principalId: approval.decidedBy
    });

    const updated = await this.memoryService.updateMemoryAsync(sysCaller, targetMemory.id, {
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

  private async executeCorrectionActionAsync(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    nowIso: string
  ): Promise<Record<string, unknown>> {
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

    const updated = await this.memoryService.updateMemoryAsync(sysCaller, targetMemory.id, {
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

  private async executeSupersedeActionAsync(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    nowIso: string
  ): Promise<Record<string, unknown>> {
    const replacementContent = proposal.actionPayload.proposedContent?.trim();
    if (!replacementContent) {
      throw new NonRetryableRemediationError('VALIDATION', 'PROPOSE_SUPERSEDE requires actionPayload.proposedContent.');
    }

    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const replacement = await this.memoryRepo.transactionAsync(async () => {
      const rep = await this.memoryRepo.createMemoryAsync({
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

      const superseded = await this.memoryRepo.supersedeMemoryAsync({
        previousId: targetMemory.id,
        replacementId: rep.id,
        scope,
        replacementStatus: 'ACTIVE'
      });

      await this.memoryRepo.invalidateMemoryVerificationLifecycleAsync(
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

  private async executeArchiveActionAsync(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    _nowIso: string
  ): Promise<Record<string, unknown>> {
    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const sysCaller = this.hostAuthority.authorizeSystem({
      scope,
      principalId: approval.decidedBy
    });
    const archived = await this.memoryService.archiveMemoryAsync(sysCaller, targetMemory.id);
    return {
      archivedMemoryId: archived.id,
      status: archived.status
    };
  }

  private async executeHumanReviewAckAsync(
    proposal: RemediationProposal,
    targetMemory: Memory,
    approval: RemediationApprovalRecord,
    nowIso: string
  ): Promise<Record<string, unknown>> {
    const scope: ScopeIdentifier = { scopeType: proposal.scopeType, scopeId: proposal.scopeId };
    const existingMeta = safeParseObj(targetMemory.metadataJson);
    const sysCaller = this.hostAuthority.authorizeSystem({
      scope,
      principalId: approval.decidedBy
    });

    const updated = await this.memoryService.updateMemoryAsync(sysCaller, targetMemory.id, {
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

  private async createScopedAgentCallerAsync(scope: ScopeIdentifier, tag: string): Promise<CallerContext> {
    const task = await this.hostAuthority.createTaskAsync(this.taskRepo, {
      id: `${tag}_${randomUUID().slice(0, 8)}`,
      goal: 'Scoped remediation verification task',
      scope
    });
    return await this.authorizer.authorizeAgentAsync({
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

  private async emitProposalUpdatedAsync(proposal: RemediationProposal): Promise<void> {
    await this.eventBus?.emitAsync({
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
      | 'PROACTIVE_SCAN_STARTED'
      | 'PROACTIVE_SCAN_COMPLETED'
      | 'PROACTIVE_SCAN_FAILED'
      | 'REMEDIATION_POLICY_UPDATED'
      | 'REMEDIATION_PROPOSALS_EXPIRED'
      | 'REMEDIATION_MAINTENANCE_COMPLETED'
      | 'REMEDIATION_BATCH_DECIDED'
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

  private async appendAuditAsync(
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
      | 'PROACTIVE_SCAN_STARTED'
      | 'PROACTIVE_SCAN_COMPLETED'
      | 'PROACTIVE_SCAN_FAILED'
      | 'REMEDIATION_POLICY_UPDATED'
      | 'REMEDIATION_PROPOSALS_EXPIRED'
      | 'REMEDIATION_MAINTENANCE_COMPLETED'
      | 'REMEDIATION_BATCH_DECIDED'
      | 'WORKER_LEASE_FENCING_REJECTED'
      | 'MEMORY_ACCESS_DENIED',
    details: Record<string, unknown>
  ): Promise<void> {
    const taskId = caller.taskId ?? (await this.ensureAnchorTaskAsync());
    await this.auditRepo.appendEventAsync({
      taskId,
      eventType,
      actor: caller.actor === 'SYSTEM' ? 'SYSTEM' : caller.actor === 'AGENT' ? 'AGENT' : 'USER',
      details
    });
  }

  private async ensureAnchorTaskAsync(): Promise<string> {
    if (!this.systemTaskInitialized) {
      const existing = await this.taskRepo.getTaskByIdAsync(SYSTEM_REMEDIATION_TASK_ID);
      if (!existing) {
        await this.hostAuthority.createTaskAsync(this.taskRepo, {
          id: SYSTEM_REMEDIATION_TASK_ID,
          goal: 'System memory remediation audit anchor',
          scope: { scopeType: 'GLOBAL', scopeId: 'default' }
        });
      }
      this.systemTaskInitialized = true;
    }
    return SYSTEM_REMEDIATION_TASK_ID;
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
