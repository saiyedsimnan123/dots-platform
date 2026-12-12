/**
 * Next-Generation Dots AI Platform - Human Approval Broker
 * 
 * Architectural Mandate:
 * Coordinates Human-in-the-Loop (HITL) approval gates.
 * Pauses task execution, assigns cryptographic approval tokens, logs immutable
 * audit records, and resumes or aborts workflows based on explicit human decisions.
 */

import type { TaskRepository } from '../storage/task-repository.ts';
import type { AuditRepository } from '../storage/audit-repository.ts';
import type { ApprovalRequest, ApprovalDecision, RiskTier } from '../domain/types.ts';
import { ValidationError } from '../domain/errors.ts';

export interface RequestApprovalInput {
  readonly taskId: string;
  readonly stepId: string;
  readonly riskTier: RiskTier;
  readonly actionSummary: string;
  readonly targetResource: string;
  readonly parameterDiff: Record<string, unknown>;
  readonly expiresInMinutes?: number;
}

export class ApprovalBroker {
  private readonly taskRepo: TaskRepository;
  private readonly auditRepo?: AuditRepository;

  constructor(taskRepo: TaskRepository, auditRepo?: AuditRepository) {
    if (auditRepo && auditRepo.isPostgres !== taskRepo.isPostgres) {
      throw new ValidationError('TaskRepository and AuditRepository must use the same storage backend.');
    }
    this.taskRepo = taskRepo;
    this.auditRepo = auditRepo;
  }

  /**
   * Generates a pending approval request and transitions the task to AWAITING_APPROVAL.
   */
  public requestApproval(input: RequestApprovalInput): ApprovalRequest {
    const expiresAt = this.computeExpiresAt(input);
    const request = this.taskRepo.createApprovalRequest({
      taskId: input.taskId,
      stepId: input.stepId,
      riskTier: input.riskTier,
      actionSummary: input.actionSummary,
      targetResource: input.targetResource,
      parameterDiff: input.parameterDiff,
      expiresAt
    });
    this.auditApprovalRequested(input, request, expiresAt);
    return request;
  }

  public async requestApprovalAsync(input: RequestApprovalInput): Promise<ApprovalRequest> {
    const expiresAt = this.computeExpiresAt(input);
    const request = await this.taskRepo.createApprovalRequestAsync({
      taskId: input.taskId,
      stepId: input.stepId,
      riskTier: input.riskTier,
      actionSummary: input.actionSummary,
      targetResource: input.targetResource,
      parameterDiff: input.parameterDiff,
      expiresAt
    });
    await this.auditApprovalRequestedAsync(input, request, expiresAt);
    return request;
  }

  /**
   * Submits a human decision (APPROVED or REJECTED) for an active approval request.
   */
  public submitDecision(
    token: string,
    decision: 'APPROVED' | 'REJECTED',
    decidedBy: string
  ): ApprovalRequest {
    const existing = this.taskRepo.getApprovalRequestByToken(token);
    if (!existing) {
      throw new ValidationError(`Approval request token '${token}' is invalid or does not exist.`);
    }

    if (existing.decision !== 'PENDING') {
      throw new ValidationError(`Approval request '${existing.id}' has already been decided (${existing.decision}).`);
    }

    if (new Date(existing.expiresAt).getTime() < Date.now()) {
      this.taskRepo.updateApprovalDecision(existing.id, 'EXPIRED', decidedBy);
      throw new ValidationError(`Approval request '${existing.id}' has expired.`);
    }

    const updated = this.taskRepo.updateApprovalDecision(existing.id, decision, decidedBy);
    this.auditApprovalDecided(existing, decision, decidedBy, updated.decidedAt);
    return updated;
  }

  public async submitDecisionAsync(
    token: string,
    decision: 'APPROVED' | 'REJECTED',
    decidedBy: string
  ): Promise<ApprovalRequest> {
    const existing = await this.taskRepo.getApprovalRequestByTokenAsync(token);
    if (!existing) {
      throw new ValidationError(`Approval request token '${token}' is invalid or does not exist.`);
    }

    if (existing.decision !== 'PENDING') {
      throw new ValidationError(`Approval request '${existing.id}' has already been decided (${existing.decision}).`);
    }

    if (new Date(existing.expiresAt).getTime() < Date.now()) {
      await this.taskRepo.updateApprovalDecisionAsync(existing.id, 'EXPIRED', decidedBy);
      throw new ValidationError(`Approval request '${existing.id}' has expired.`);
    }

    const updated = await this.taskRepo.updateApprovalDecisionAsync(existing.id, decision, decidedBy);
    await this.auditApprovalDecidedAsync(existing, decision, decidedBy, updated.decidedAt);
    return updated;
  }

  /**
   * Checks whether an approval request token has been approved and is not expired.
   */
  public isApproved(token: string): boolean {
    const existing = this.taskRepo.getApprovalRequestByToken(token);
    return Boolean(existing && existing.decision === 'APPROVED' && new Date(existing.expiresAt).getTime() >= Date.now());
  }

  public async isApprovedAsync(token: string): Promise<boolean> {
    const existing = await this.taskRepo.getApprovalRequestByTokenAsync(token);
    return Boolean(existing && existing.decision === 'APPROVED' && new Date(existing.expiresAt).getTime() >= Date.now());
  }

  private computeExpiresAt(input: RequestApprovalInput): string {
    const minutes = input.expiresInMinutes ?? 10;
    return new Date(Date.now() + minutes * 60 * 1000).toISOString();
  }

  private auditApprovalRequested(
    input: RequestApprovalInput,
    request: ApprovalRequest,
    expiresAt: string
  ): void {
    if (this.auditRepo) {
      this.auditRepo.appendEvent({
        taskId: input.taskId,
        eventType: 'APPROVAL_REQUESTED',
        actor: 'POLICY_ENGINE',
        details: {
          approvalId: request.id,
          stepId: input.stepId,
          riskTier: input.riskTier,
          actionSummary: input.actionSummary,
          targetResource: input.targetResource,
          expiresAt
        }
      });
    }
  }

  private async auditApprovalRequestedAsync(
    input: RequestApprovalInput,
    request: ApprovalRequest,
    expiresAt: string
  ): Promise<void> {
    if (this.auditRepo) {
      await this.auditRepo.appendEventAsync({
        taskId: input.taskId,
        eventType: 'APPROVAL_REQUESTED',
        actor: 'POLICY_ENGINE',
        details: {
          approvalId: request.id,
          stepId: input.stepId,
          riskTier: input.riskTier,
          actionSummary: input.actionSummary,
          targetResource: input.targetResource,
          expiresAt
        }
      });
    }
  }

  private auditApprovalDecided(
    existing: ApprovalRequest,
    decision: 'APPROVED' | 'REJECTED',
    decidedBy: string,
    decidedAt: string | null
  ): void {
    if (this.auditRepo) {
      this.auditRepo.appendEvent({
        taskId: existing.taskId,
        eventType: 'APPROVAL_DECIDED',
        actor: 'USER',
        details: {
          approvalId: existing.id,
          decision,
          decidedBy,
          decidedAt
        }
      });
    }
  }

  private async auditApprovalDecidedAsync(
    existing: ApprovalRequest,
    decision: 'APPROVED' | 'REJECTED',
    decidedBy: string,
    decidedAt: string | null
  ): Promise<void> {
    if (this.auditRepo) {
      await this.auditRepo.appendEventAsync({
        taskId: existing.taskId,
        eventType: 'APPROVAL_DECIDED',
        actor: 'USER',
        details: {
          approvalId: existing.id,
          decision,
          decidedBy,
          decidedAt
        }
      });
    }
  }
}
