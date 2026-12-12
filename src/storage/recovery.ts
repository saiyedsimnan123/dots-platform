/**
 * Next-Generation Dots AI Platform - Crash Recovery Engine
 * 
 * Architectural Mandate:
 * Guarantees state rehydration and clean reconciliation after abrupt process
 * termination (kill -9, power loss, or unhandled exception).
 * 
 * On boot, this engine scans SQLite for active tasks that were left in non-terminal
 * executing/planning states, logs audit records, and transitions tasks to
 * RECOVERING or FAILED within bounded limits.
 */

import { ValidationError } from '../domain/errors.ts';
import { TaskRepository } from './task-repository.ts';
import { AuditRepository } from './audit-repository.ts';
import type { TaskStatus } from '../domain/types.ts';

export interface ReconciledTaskResult {
  readonly taskId: string;
  readonly previousStatus: TaskStatus;
  readonly newStatus: TaskStatus;
  readonly actionTaken: string;
}

export interface RecoveryReport {
  readonly scannedCount: number;
  readonly reconciledTasks: ReconciledTaskResult[];
}

export class CrashRecoveryEngine {
  private readonly taskRepo: TaskRepository;
  private readonly auditRepo: AuditRepository;

  constructor(taskRepo: TaskRepository, auditRepo: AuditRepository) {
    if (taskRepo.isPostgres !== auditRepo.isPostgres) {
      throw new ValidationError(
        'TaskRepository and AuditRepository must use the same storage backend in CrashRecoveryEngine.'
      );
    }
    this.taskRepo = taskRepo;
    this.auditRepo = auditRepo;
  }

  /**
   * Reconciles all interrupted tasks upon application startup.
   */
  public reconcileInterruptedTasks(): RecoveryReport {
    const activeStatuses: TaskStatus[] = [
      'PLANNING',
      'EXECUTING',
      'VERIFYING',
      'RECOVERING'
    ];

    const results: ReconciledTaskResult[] = [];
    const processedTaskIds = new Set<string>();
    let scannedCount = 0;

    for (const status of activeStatuses) {
      const tasks = this.taskRepo.listTasks({ status, limit: 100 });

      for (const task of tasks) {
        if (processedTaskIds.has(task.id)) {
          continue;
        }
        processedTaskIds.add(task.id);
        scannedCount++;

        const steps = this.taskRepo.getStepsByTaskId(task.id);
        const latestStep = steps.length > 0 ? steps[steps.length - 1] : null;
        const plan = this.determineReconciliationAction(task, latestStep);

        if (plan.stepStatusUpdate) {
          this.taskRepo.updateStepStatus(
            plan.stepStatusUpdate.stepId,
            plan.stepStatusUpdate.status,
            plan.stepStatusUpdate.retryCount
          );
        }

        const updatedTask = this.taskRepo.updateTaskStatus(
          task.id,
          task.status,
          plan.newTaskStatus,
          plan.errorSummary
        );

        this.auditRepo.appendEvent({
          taskId: task.id,
          eventType: 'CRASH_INTERRUPTION_DETECTED',
          actor: 'SYSTEM',
          details: plan.auditDetails(updatedTask.status)
        });

        results.push({
          taskId: task.id,
          previousStatus: task.status,
          newStatus: updatedTask.status,
          actionTaken: plan.actionTaken
        });
      }
    }

    return {
      scannedCount,
      reconciledTasks: results
    };
  }

  public async reconcileInterruptedTasksAsync(): Promise<RecoveryReport> {
    const activeStatuses: TaskStatus[] = [
      'PLANNING',
      'EXECUTING',
      'VERIFYING',
      'RECOVERING'
    ];

    const results: ReconciledTaskResult[] = [];
    const processedTaskIds = new Set<string>();
    let scannedCount = 0;

    for (const status of activeStatuses) {
      const tasks = await this.taskRepo.listTasksAsync({ status, limit: 100 });

      for (const task of tasks) {
        if (processedTaskIds.has(task.id)) {
          continue;
        }
        processedTaskIds.add(task.id);
        scannedCount++;

        const steps = await this.taskRepo.getStepsByTaskIdAsync(task.id);
        const latestStep = steps.length > 0 ? steps[steps.length - 1] : null;
        const plan = this.determineReconciliationAction(task, latestStep);

        if (plan.stepStatusUpdate) {
          await this.taskRepo.updateStepStatusAsync(
            plan.stepStatusUpdate.stepId,
            plan.stepStatusUpdate.status,
            plan.stepStatusUpdate.retryCount
          );
        }

        const updatedTask = await this.taskRepo.updateTaskStatusAsync(
          task.id,
          task.status,
          plan.newTaskStatus,
          plan.errorSummary
        );

        await this.auditRepo.appendEventAsync({
          taskId: task.id,
          eventType: 'CRASH_INTERRUPTION_DETECTED',
          actor: 'SYSTEM',
          details: plan.auditDetails(updatedTask.status)
        });

        results.push({
          taskId: task.id,
          previousStatus: task.status,
          newStatus: updatedTask.status,
          actionTaken: plan.actionTaken
        });
      }
    }

    return {
      scannedCount,
      reconciledTasks: results
    };
  }

  private determineReconciliationAction(
    task: { readonly id: string; readonly status: TaskStatus },
    latestStep: { readonly id: string; readonly status: string; readonly stepOrder: number; readonly retryCount: number; readonly maxRetries: number } | null
  ): {
    readonly stepStatusUpdate?: { readonly stepId: string; readonly status: 'FAILED'; readonly retryCount?: number };
    readonly newTaskStatus: TaskStatus;
    readonly errorSummary: string;
    readonly actionTaken: string;
    readonly auditDetails: (newStatus: TaskStatus) => Record<string, unknown>;
  } {
    if (latestStep && latestStep.status === 'EXECUTING') {
      if (latestStep.retryCount < latestStep.maxRetries) {
        const nextRetry = latestStep.retryCount + 1;
        return {
          stepStatusUpdate: { stepId: latestStep.id, status: 'FAILED', retryCount: nextRetry },
          newTaskStatus: 'RECOVERING',
          errorSummary: `Process interrupted during step ${latestStep.stepOrder} execution. Recovery scheduled (retry ${nextRetry}/${latestStep.maxRetries}).`,
          actionTaken: `Step ${latestStep.stepOrder} marked for bounded retry ${nextRetry}/${latestStep.maxRetries}.`,
          auditDetails: (newStatus) => ({
            previousStatus: task.status,
            newStatus,
            interruptedStepId: latestStep.id,
            retryCount: nextRetry,
            maxRetries: latestStep.maxRetries
          })
        };
      }
      return {
        stepStatusUpdate: { stepId: latestStep.id, status: 'FAILED' },
        newTaskStatus: 'FAILED',
        errorSummary: `Process interrupted during step ${latestStep.stepOrder} execution. Max retries exhausted.`,
        actionTaken: `Task marked FAILED because step ${latestStep.stepOrder} exhausted retries.`,
        auditDetails: (newStatus) => ({
          previousStatus: task.status,
          newStatus,
          interruptedStepId: latestStep.id,
          reason: 'MAX_RETRIES_EXHAUSTED_AFTER_CRASH'
        })
      };
    }

    return {
      newTaskStatus: 'FAILED',
      errorSummary: 'Process interrupted during planning/coordination phase.',
      actionTaken: 'Interrupted coordination marked FAILED.',
      auditDetails: (newStatus) => ({
        previousStatus: task.status,
        newStatus,
        reason: 'PROCESS_TERMINATION_DURING_COORDINATION'
      })
    };
  }
}
