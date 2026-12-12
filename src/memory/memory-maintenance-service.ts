/**
 * Next-Generation Dots AI Platform - Intelligent Memory Maintenance Service
 * Phase 5A: Scheduled & On-Demand Memory Maintenance
 *
 * Architectural Mandate:
 * Performs proactive memory health, verification, stale detection, consistency,
 * conflict monitoring, and verification-retry operations strictly within the
 * authorized caller scope. Never auto-overwrites, archives, or deletes active
 * memories without explicit human approval.
 */

import type {
  CallerContext,
  ClaimConflictSummary,
  Memory,
  MemoryMaintenanceConfig,
  MemoryMaintenanceFinding,
  MemoryMaintenanceOperation,
  MemoryMaintenanceReport,
  MemoryMaintenanceReportSummary,
  ListMaintenanceReportsFilter
} from '../domain/types.ts';
import { SecurityViolationError, ValidationError } from '../domain/errors.ts';
import type { MemoryService } from './memory-service.ts';
import type { EvidenceVerificationEngine } from './evidence-verifier.ts';
import type { BackgroundJobRepository } from '../storage/background-job-repository.ts';
import type { AuditRepository } from '../storage/audit-repository.ts';
import type { TaskRepository } from '../storage/task-repository.ts';
import type { MemoryAuthorizer } from '../security/memory-authorizer.ts';
import { validateScope } from '../security/memory-authorizer.ts';
import type { HostMemoryAuthority } from '../security/host-authority.ts';
import type { RuntimeEventBus } from '../runtime/event-bus.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';

const VALID_OPERATIONS: ReadonlySet<MemoryMaintenanceOperation> = new Set([
  'VERIFY_MEMORIES',
  'DETECT_STALE',
  'CONSISTENCY_CHECK',
  'MONITOR_CONFLICTS',
  'RETRY_VERIFICATIONS'
]);

const DEFAULT_OPERATIONS: readonly MemoryMaintenanceOperation[] = [
  'VERIFY_MEMORIES',
  'DETECT_STALE',
  'CONSISTENCY_CHECK',
  'MONITOR_CONFLICTS'
];

const SYSTEM_MAINTENANCE_TASK_ID = '__system_memory_maintenance__';

export interface MemoryMaintenanceServiceOptions {
  readonly memoryService: MemoryService;
  readonly evidenceVerifier?: EvidenceVerificationEngine;
  readonly backgroundJobRepo: BackgroundJobRepository;
  readonly auditRepo: AuditRepository;
  readonly taskRepo: TaskRepository;
  readonly authorizer: MemoryAuthorizer;
  readonly hostAuthority: HostMemoryAuthority;
  readonly eventBus?: RuntimeEventBus;
}

export interface RunMaintenanceOptions {
  readonly jobId?: string | null;
  readonly scheduleId?: string | null;
  readonly config?: MemoryMaintenanceConfig;
  readonly now?: Date;
  readonly throwOnTransientFailure?: boolean;
}

export function validateMaintenanceConfig(config?: MemoryMaintenanceConfig): MemoryMaintenanceConfig {
  if (!config) {
    return { operations: [...DEFAULT_OPERATIONS] };
  }
  if (typeof config !== 'object' || Array.isArray(config)) {
    throw new ValidationError('maintenanceConfig must be an object.');
  }

  const operations = config.operations ?? DEFAULT_OPERATIONS;
  if (!Array.isArray(operations) || operations.length === 0) {
    throw new ValidationError('maintenanceConfig.operations must be a non-empty array.');
  }
  for (const op of operations) {
    if (!VALID_OPERATIONS.has(op)) {
      throw new ValidationError(`Unsupported maintenance operation '${String(op)}'.`);
    }
  }

  if (config.staleAfterDays !== undefined) {
    if (typeof config.staleAfterDays !== 'number' || !Number.isFinite(config.staleAfterDays) || config.staleAfterDays <= 0 || config.staleAfterDays > 3650) {
      throw new ValidationError('maintenanceConfig.staleAfterDays must be between 0 (exclusive) and 3650.');
    }
  }

  if (config.maxItems !== undefined) {
    if (!Number.isInteger(config.maxItems) || config.maxItems < 1 || config.maxItems > 500) {
      throw new ValidationError('maintenanceConfig.maxItems must be an integer between 1 and 500.');
    }
  }

  if (config.retryLimit !== undefined) {
    if (!Number.isInteger(config.retryLimit) || config.retryLimit < 0 || config.retryLimit > 20) {
      throw new ValidationError('maintenanceConfig.retryLimit must be an integer between 0 and 20.');
    }
  }

  if (config.memoryIds !== undefined) {
    if (!Array.isArray(config.memoryIds) || config.memoryIds.some((id) => typeof id !== 'string' || id.trim() === '')) {
      throw new ValidationError('maintenanceConfig.memoryIds must contain only non-empty strings.');
    }
  }

  return {
    operations: Array.from(new Set(operations)),
    ...(config.memoryIds ? { memoryIds: Array.from(new Set(config.memoryIds.map((id) => id.trim()))) } : {}),
    ...(config.staleAfterDays !== undefined ? { staleAfterDays: config.staleAfterDays } : {}),
    ...(config.maxItems !== undefined ? { maxItems: config.maxItems } : {}),
    ...(config.retryLimit !== undefined ? { retryLimit: config.retryLimit } : {}),
    ...(config.proposeArchiveForStale !== undefined ? { proposeArchiveForStale: Boolean(config.proposeArchiveForStale) } : {})
  };
}

export class MemoryMaintenanceService {
  private readonly memoryService: MemoryService;
  private readonly evidenceVerifier?: EvidenceVerificationEngine;
  private readonly backgroundJobRepo: BackgroundJobRepository;
  private readonly auditRepo: AuditRepository;
  private readonly taskRepo: TaskRepository;
  private readonly authorizer: MemoryAuthorizer;
  private readonly hostAuthority: HostMemoryAuthority;
  private readonly eventBus?: RuntimeEventBus;
  private systemTaskInitialized: boolean = false;

  constructor(options: MemoryMaintenanceServiceOptions) {
    this.memoryService = options.memoryService;
    this.evidenceVerifier = options.evidenceVerifier;
    this.backgroundJobRepo = options.backgroundJobRepo;
    this.auditRepo = options.auditRepo;
    this.taskRepo = options.taskRepo;
    this.authorizer = options.authorizer;
    this.hostAuthority = options.hostAuthority;
    this.eventBus = options.eventBus;
  }

  public async runMaintenance(
    caller: CallerContext,
    options: RunMaintenanceOptions = {}
  ): Promise<MemoryMaintenanceReport> {
    await this.ensureAnchorTaskAsync();
    const verified = this.verifyCaller(caller, 'READ');
    const config = validateMaintenanceConfig(options.config);
    const operations = config.operations ?? DEFAULT_OPERATIONS;
    const maxItems = config.maxItems ?? 100;
    const staleAfterDays = config.staleAfterDays ?? 30;
    const now = options.now ?? new Date();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();

    const needsWrite = operations.includes('VERIFY_MEMORIES') || operations.includes('RETRY_VERIFICATIONS');
    if (needsWrite && this.evidenceVerifier) {
      this.verifyCaller(verified, 'WRITE');
    }

    const activeMemories = await this.loadTargetMemoriesAsync(verified, config.memoryIds, maxItems, 'ACTIVE');
    const findings: MemoryMaintenanceFinding[] = [];
    const recommendations = new Set<string>();
    const conflictsByType: Record<string, number> = {};

    let verifiedPairsCount = 0;
    let failedVerificationsCount = 0;
    let staleMemoriesDetected = 0;
    let inconsistenciesDetected = 0;
    let activeConflictsDetected = 0;
    let retriedVerificationsCount = 0;
    let pendingApprovalActionsCount = 0;
    let sawTransientVerificationFailure = false;
    let lastTransientMessage: string | null = null;

    if (operations.includes('VERIFY_MEMORIES')) {
      for (const memory of activeMemories) {
        const claims = await this.memoryService.getClaimsByMemoryIdAsync(verified, memory.id);
        const associations = await this.memoryService.getClaimEvidenceAssociationsByMemoryIdAsync(verified, memory.id);
        const existingVerifs = await this.memoryService.listClaimVerificationsAsync(verified, { status: 'CURRENT' });
        const verifiedKeys = new Set(existingVerifs.map((v) => `${v.claimId}:${v.evidenceId}`));

        const pairs: Array<{ claimId: string; evidenceId: string }> = [];
        for (const assoc of associations) {
          if (assoc.status === 'ACTIVE' && !verifiedKeys.has(`${assoc.claimId}:${assoc.evidenceId}`)) {
            pairs.push({ claimId: assoc.claimId, evidenceId: assoc.evidenceId });
          }
        }
        // Fallback: if claims exist with evidence directly tied to the memory but no association row yet
        if (pairs.length === 0 && claims.length > 0) {
          const evidenceList = await this.memoryService.getEvidenceByMemoryIdAsync(verified, memory.id);
          for (const claim of claims) {
            for (const ev of evidenceList) {
              const key = `${claim.id}:${ev.id}`;
              if (!verifiedKeys.has(key)) {
                pairs.push({ claimId: claim.id, evidenceId: ev.id });
              }
            }
          }
        }

        for (const pair of pairs) {
          if (!this.evidenceVerifier) {
            recommendations.add(
              `Configure an evidence verification provider to verify unverified claim '${pair.claimId}' against evidence '${pair.evidenceId}'.`
            );
            continue;
          }

          const res = await this.evidenceVerifier.verifyClaimAgainstEvidence(verified, {
            claimId: pair.claimId,
            evidenceId: pair.evidenceId,
            assumptions: ['background_maintenance']
          });

          if (res.ok) {
            verifiedPairsCount += 1;
            findings.push({
              category: 'VERIFIED',
              severity: 'INFO',
              memoryId: memory.id,
              claimId: pair.claimId,
              evidenceId: pair.evidenceId,
              message: `Verified claim-evidence pair with outcome '${res.outcome}'.`,
              details: { outcome: res.outcome, proposedRelationship: res.proposedRelationship }
            });
          } else {
            failedVerificationsCount += 1;
            const transient =
              res.errorCode === 'PROVIDER_UNAVAILABLE' ||
              res.errorCode === 'VERIFICATION_TIMEOUT' ||
              res.errorCode === 'RATE_LIMITED' ||
              res.errorCode === 'PROVIDER_ERROR';
            if (transient) {
              sawTransientVerificationFailure = true;
              lastTransientMessage = res.failureReason ?? res.errorCode ?? 'Transient verification failure';
            }
            findings.push({
              category: 'VERIFICATION_FAILED',
              severity: transient ? 'MEDIUM' : 'LOW',
              memoryId: memory.id,
              claimId: pair.claimId,
              evidenceId: pair.evidenceId,
              message: defaultSecretScrubber.scrub(res.failureReason ?? `Verification failed (${res.errorCode ?? 'UNKNOWN'}).`),
              details: { errorCode: res.errorCode ?? 'UNKNOWN', retryRecommended: transient }
            });
          }
        }
      }
    }

    if (operations.includes('RETRY_VERIFICATIONS')) {
      const retryLimit = config.retryLimit ?? maxItems;
      const staleVerifs = await this.memoryService.listClaimVerificationsAsync(verified, { status: 'STALE' });
      const activeIds = new Set(activeMemories.map((m) => m.id));
      const candidatePairs = new Map<string, { claimId: string; evidenceId: string }>();

      for (const verif of staleVerifs) {
        if (candidatePairs.size >= retryLimit) {
          break;
        }
        const claim = await this.memoryService.getClaimByIdAsync(verified, verif.claimId);
        if (!claim) {
          continue;
        }
        if (config.memoryIds && claim.memoryId && !activeIds.has(claim.memoryId)) {
          continue;
        }
        // Only retry pairs whose claim still belongs to an ACTIVE memory in scope
        if (claim.memoryId) {
          const mem = await this.memoryService.getMemoryByIdAsync(verified, claim.memoryId);
          if (!mem || mem.status !== 'ACTIVE') {
            continue;
          }
        }
        candidatePairs.set(`${verif.claimId}:${verif.evidenceId}`, {
          claimId: verif.claimId,
          evidenceId: verif.evidenceId
        });
      }

      // Also retry any ACTIVE unverified pairs when memoryIds specified or pairs lack CURRENT verif
      for (const memory of activeMemories) {
        if (candidatePairs.size >= retryLimit) {
          break;
        }
        const associations = await this.memoryService.getClaimEvidenceAssociationsByMemoryIdAsync(verified, memory.id);
        const currentVerifs = await this.memoryService.listClaimVerificationsAsync(verified, { status: 'CURRENT' });
        const currentKeys = new Set(currentVerifs.map((v) => `${v.claimId}:${v.evidenceId}`));
        for (const assoc of associations) {
          if (candidatePairs.size >= retryLimit) {
            break;
          }
          const key = `${assoc.claimId}:${assoc.evidenceId}`;
          if (assoc.status === 'ACTIVE' && !currentKeys.has(key) && !candidatePairs.has(key)) {
            candidatePairs.set(key, { claimId: assoc.claimId, evidenceId: assoc.evidenceId });
          }
        }
      }

      for (const pair of candidatePairs.values()) {
        if (!this.evidenceVerifier) {
          recommendations.add(`Retry verification manually for claim '${pair.claimId}' and evidence '${pair.evidenceId}'.`);
          continue;
        }
        const res = await this.evidenceVerifier.verifyClaimAgainstEvidence(verified, {
          claimId: pair.claimId,
          evidenceId: pair.evidenceId,
          assumptions: ['background_verification_retry']
        });
        if (res.ok) {
          retriedVerificationsCount += 1;
          findings.push({
            category: 'VERIFIED',
            severity: 'INFO',
            claimId: pair.claimId,
            evidenceId: pair.evidenceId,
            message: `Verification retry succeeded with outcome '${res.outcome}'.`,
            details: { outcome: res.outcome }
          });
        } else {
          failedVerificationsCount += 1;
          const transient =
            res.errorCode === 'PROVIDER_UNAVAILABLE' ||
            res.errorCode === 'VERIFICATION_TIMEOUT' ||
            res.errorCode === 'RATE_LIMITED' ||
            res.errorCode === 'PROVIDER_ERROR';
          if (transient) {
            sawTransientVerificationFailure = true;
            lastTransientMessage = res.failureReason ?? res.errorCode ?? 'Transient verification retry failure';
          }
          findings.push({
            category: 'VERIFICATION_FAILED',
            severity: 'MEDIUM',
            claimId: pair.claimId,
            evidenceId: pair.evidenceId,
            message: defaultSecretScrubber.scrub(res.failureReason ?? 'Verification retry failed.'),
            details: { errorCode: res.errorCode ?? 'UNKNOWN', retryRecommended: transient }
          });
        }
      }
    }

    if (options.throwOnTransientFailure && sawTransientVerificationFailure) {
      throw new Error(lastTransientMessage ?? 'Transient verification failure during maintenance.');
    }

    if (operations.includes('DETECT_STALE')) {
      const staleCutoffMs = staleAfterDays * 86_400_000;
      const staleVerifClaimIds = new Set(
        (await this.memoryService.listClaimVerificationsAsync(verified, { status: 'STALE' })).map((v) => v.claimId)
      );

      for (const memory of activeMemories) {
        const lastTouchIso = memory.lastAccessedAt ?? memory.updatedAt;
        const lastTouchMs = new Date(lastTouchIso).getTime();
        const ageMs = Number.isFinite(lastTouchMs) ? Math.max(0, nowMs - lastTouchMs) : 0;
        const claims = await this.memoryService.getClaimsByMemoryIdAsync(verified, memory.id);
        const hasStaleVerif = claims.some((c) => staleVerifClaimIds.has(c.id));

        if (ageMs >= staleCutoffMs || hasStaleVerif) {
          staleMemoriesDetected += 1;
          if (config.proposeArchiveForStale) {
            pendingApprovalActionsCount += 1;
          }
          findings.push({
            category: 'STALE_MEMORY',
            severity: hasStaleVerif ? 'MEDIUM' : 'LOW',
            memoryId: memory.id,
            message: hasStaleVerif
              ? `Memory '${memory.id}' has stale verification records requiring review.`
              : `Memory '${memory.id}' has not been updated or accessed in over ${staleAfterDays} day(s).`,
            details: {
              ageDays: Math.floor(ageMs / 86_400_000),
              hasStaleVerification: hasStaleVerif,
              autoModified: false,
              requiresHumanApproval: true
            }
          });
          recommendations.add(
            `Human approval required before archiving or superseding stale memory '${memory.id}'.`
          );
        }
      }
    }

    if (operations.includes('CONSISTENCY_CHECK')) {
      const inactiveMemories = [
        ...(await this.memoryService.listMemoriesAsync(verified, { status: 'ARCHIVED', limit: maxItems })),
        ...(await this.memoryService.listMemoriesAsync(verified, { status: 'SUPERSEDED', limit: maxItems }))
      ];
      const currentVerifs = await this.memoryService.listClaimVerificationsAsync(verified, { status: 'CURRENT' });
      const currentVerifsByClaimId = new Map<string, number>();
      for (const v of currentVerifs) {
        currentVerifsByClaimId.set(v.claimId, (currentVerifsByClaimId.get(v.claimId) ?? 0) + 1);
      }

      for (const mem of inactiveMemories) {
        const claims = await this.memoryService.getClaimsByMemoryIdAsync(verified, mem.id);
        for (const claim of claims) {
          const currentCount = currentVerifsByClaimId.get(claim.id) ?? 0;
          if (currentCount > 0) {
            inconsistenciesDetected += 1;
            findings.push({
              category: 'INCONSISTENCY',
              severity: 'MEDIUM',
              memoryId: mem.id,
              claimId: claim.id,
              message: `Inactive (${mem.status}) memory '${mem.id}' retains ${currentCount} CURRENT verification record(s) on claim '${claim.id}'.`,
              details: { memoryStatus: mem.status, currentVerificationCount: currentCount }
            });
            recommendations.add(
              `Reconcile stale verification lifecycle for ${mem.status} memory '${mem.id}'.`
            );
          }
        }
      }

      // Check active memories whose claims have associations referencing invalidated state
      for (const mem of activeMemories) {
        const assocs = await this.memoryService.getClaimEvidenceAssociationsByMemoryIdAsync(verified, mem.id, {
          includeInvalidated: true
        });
        const invalidatedActiveRef = assocs.filter((a) => a.status === 'INVALIDATED');
        if (invalidatedActiveRef.length > 0) {
          // Only flag if claim is STILL actively linked and has NO active replacement association
          const activeAssocs = assocs.filter((a) => a.status === 'ACTIVE');
          if (activeAssocs.length === 0) {
            inconsistenciesDetected += 1;
            findings.push({
              category: 'INCONSISTENCY',
              severity: 'LOW',
              memoryId: mem.id,
              message: `Active memory '${mem.id}' has ${invalidatedActiveRef.length} invalidated association(s) and no active replacement evidence.`,
              details: { invalidatedAssociationCount: invalidatedActiveRef.length }
            });
            recommendations.add(`Re-verify evidence for active memory '${mem.id}' whose prior associations were invalidated.`);
          }
        }
      }
    }

    if (operations.includes('MONITOR_CONFLICTS')) {
      const pageSize = Math.min(100, maxItems);
      let offset = 0;
      const seenConflicts: ClaimConflictSummary[] = [];

      while (seenConflicts.length < maxItems) {
        const result = await this.memoryService.listClaimConflictsAsync(verified, {
          includeHistorical: false,
          limit: pageSize,
          offset
        });
        if (result.conflicts.length === 0) {
          break;
        }
        seenConflicts.push(...result.conflicts);
        if (seenConflicts.length >= result.total || result.conflicts.length < pageSize) {
          break;
        }
        offset += result.conflicts.length;
      }

      for (const conflict of seenConflicts.slice(0, maxItems)) {
        activeConflictsDetected += 1;
        conflictsByType[conflict.conflictType] = (conflictsByType[conflict.conflictType] ?? 0) + 1;
        const highSeverity =
          conflict.conflictType === 'VERIFIED_CONTRADICTION' ||
          conflict.conflictType === 'EXPLICIT_CONTRADICTION';

        findings.push({
          category: 'CONFLICT',
          severity: highSeverity ? 'HIGH' : 'MEDIUM',
          claimId: conflict.claim.id,
          memoryId: conflict.memories[0]?.memoryId,
          message: `Active conflict '${conflict.conflictType}' detected for claim '${conflict.claim.id}'.`,
          details: {
            conflictType: conflict.conflictType,
            memoryIds: conflict.memories.map((m) => m.memoryId),
            hasVerifierDisagreement: conflict.verifierDisagreements.length > 0
          }
        });
      }

      if (activeConflictsDetected > 0) {
        recommendations.add(
          `Review ${activeConflictsDetected} active claim conflict(s) with human oversight before mutating memory state.`
        );
        await this.appendAuditAsync(verified, 'MEMORY_MAINTENANCE_CONFLICT_DETECTED', {
          scopeType: verified.scope.scopeType,
          scopeId: verified.scope.scopeId,
          jobId: options.jobId ?? null,
          scheduleId: options.scheduleId ?? null,
          activeConflictsDetected,
          conflictsByType
        });
        await this.eventBus?.emitAsync({
          type: 'maintenance.conflict_detected',
          scope: verified.scope,
          scheduleId: options.scheduleId ?? undefined,
          data: {
            jobId: options.jobId ?? null,
            activeConflictsDetected,
            conflictsByType
          }
        });
      }
    }

    const summary: MemoryMaintenanceReportSummary = {
      totalActiveMemoriesScanned: activeMemories.length,
      verifiedPairsCount,
      failedVerificationsCount,
      staleMemoriesDetected,
      inconsistenciesDetected,
      activeConflictsDetected,
      conflictsByType,
      retriedVerificationsCount,
      autoMutatedCount: 0, // Strictly never auto-overwrites/deletes important memories
      pendingApprovalActionsCount
    };

    const status: MemoryMaintenanceReport['status'] =
      pendingApprovalActionsCount > 0
        ? 'AWAITING_APPROVAL'
        : failedVerificationsCount > 0 && verifiedPairsCount === 0 && retriedVerificationsCount === 0
          ? 'PARTIAL'
          : 'COMPLETED';

    const report = await this.backgroundJobRepo.saveMaintenanceReportAsync({
      jobId: options.jobId ?? null,
      scheduleId: options.scheduleId ?? null,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId,
      requestedBy: verified.principalId ?? verified.actor,
      operations,
      status,
      summary,
      findings,
      recommendations: Array.from(recommendations),
      createdAt: nowIso
    });

    await this.appendAuditAsync(verified, 'MEMORY_MAINTENANCE_EXECUTED', {
      reportId: report.id,
      jobId: options.jobId ?? null,
      scheduleId: options.scheduleId ?? null,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId,
      operations,
      status: report.status,
      summary
    });

    await this.eventBus?.emitAsync({
      type: 'maintenance.report_created',
      scope: verified.scope,
      scheduleId: options.scheduleId ?? undefined,
      data: { report }
    });

    return report;
  }

  public getReport(caller: CallerContext, reportId: string): MemoryMaintenanceReport | null {
    const verified = this.verifyCaller(caller, 'READ');
    const report = this.backgroundJobRepo.getMaintenanceReportById(reportId);
    return this.assertReportScope(verified, reportId, report);
  }

  public async getReportAsync(caller: CallerContext, reportId: string): Promise<MemoryMaintenanceReport | null> {
    const verified = this.verifyCaller(caller, 'READ');
    const report = await this.backgroundJobRepo.getMaintenanceReportByIdAsync(reportId);
    return this.assertReportScope(verified, reportId, report);
  }

  private assertReportScope(
    verified: CallerContext,
    reportId: string,
    report: MemoryMaintenanceReport | null
  ): MemoryMaintenanceReport | null {
    if (!report) {
      return null;
    }
    if (report.scopeType !== verified.scope.scopeType || report.scopeId !== verified.scope.scopeId) {
      throw new SecurityViolationError(
        `Maintenance report '${reportId}' belongs to scope '${report.scopeType}:${report.scopeId}', not caller scope '${verified.scope.scopeType}:${verified.scope.scopeId}'.`,
        'MEMORY_SCOPE_VIOLATION'
      );
    }
    return report;
  }

  public listReports(
    caller: CallerContext,
    filter: Omit<ListMaintenanceReportsFilter, 'scopeType' | 'scopeId'> = {}
  ): MemoryMaintenanceReport[] {
    const verified = this.verifyCaller(caller, 'READ');
    return this.backgroundJobRepo.listMaintenanceReports({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  public async listReportsAsync(
    caller: CallerContext,
    filter: Omit<ListMaintenanceReportsFilter, 'scopeType' | 'scopeId'> = {}
  ): Promise<MemoryMaintenanceReport[]> {
    const verified = this.verifyCaller(caller, 'READ');
    return await this.backgroundJobRepo.listMaintenanceReportsAsync({
      ...filter,
      scopeType: verified.scope.scopeType,
      scopeId: verified.scope.scopeId
    });
  }

  private async loadTargetMemoriesAsync(
    caller: CallerContext,
    memoryIds: readonly string[] | undefined,
    maxItems: number,
    status: Memory['status']
  ): Promise<Memory[]> {
    if (memoryIds && memoryIds.length > 0) {
      const out: Memory[] = [];
      for (const id of memoryIds.slice(0, maxItems)) {
        const mem = await this.memoryService.getMemoryByIdAsync(caller, id);
        if (mem && mem.status === status) {
          out.push(mem);
        }
      }
      return out;
    }
    return this.memoryService.listMemoriesAsync(caller, { status, limit: maxItems });
  }

  private verifyCaller(caller: CallerContext, permission: 'READ' | 'WRITE'): CallerContext {
    const verified = this.authorizer.verify(caller);
    validateScope(verified.scope.scopeType, verified.scope.scopeId);
    const perms = verified.permissions instanceof Set ? verified.permissions : new Set(verified.permissions);
    if (!perms.has(permission)) {
      throw new SecurityViolationError(
        `Caller '${verified.actor}' lacks '${permission}' permission for memory maintenance.`,
        'PERMISSION_DENIED'
      );
    }
    return verified;
  }

  private async appendAuditAsync(
    caller: CallerContext,
    eventType: 'MEMORY_MAINTENANCE_EXECUTED' | 'MEMORY_MAINTENANCE_CONFLICT_DETECTED',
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

  private appendAudit(
    caller: CallerContext,
    eventType: 'MEMORY_MAINTENANCE_EXECUTED' | 'MEMORY_MAINTENANCE_CONFLICT_DETECTED',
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

  private async ensureAnchorTaskAsync(): Promise<string> {
    if (!this.systemTaskInitialized) {
      const existing = await this.taskRepo.getTaskByIdAsync(SYSTEM_MAINTENANCE_TASK_ID);
      if (!existing) {
        await this.hostAuthority.createTaskAsync(this.taskRepo, {
          id: SYSTEM_MAINTENANCE_TASK_ID,
          goal: 'System memory maintenance audit anchor',
          scope: { scopeType: 'GLOBAL', scopeId: 'default' }
        });
      }
      this.systemTaskInitialized = true;
    }
    return SYSTEM_MAINTENANCE_TASK_ID;
  }

  private getOrCreateAnchorTaskId(): string {
    if (!this.systemTaskInitialized) {
      const existing = this.taskRepo.getTaskById(SYSTEM_MAINTENANCE_TASK_ID);
      if (!existing) {
        this.hostAuthority.createTask(this.taskRepo, {
          id: SYSTEM_MAINTENANCE_TASK_ID,
          goal: 'System memory maintenance audit anchor',
          scope: { scopeType: 'GLOBAL', scopeId: 'default' }
        });
      }
      this.systemTaskInitialized = true;
    }
    return SYSTEM_MAINTENANCE_TASK_ID;
  }
}
