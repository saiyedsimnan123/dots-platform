/**
 * Next-Generation Dots AI Platform - PostgreSQL Task Store
 * Phase 5E.1: Shared PostgreSQL Implementation of Tasks, Steps, Executions, Verifications & Approvals
 */

import { randomUUID } from 'node:crypto';
import type {
  ApprovalDecision,
  ApprovalRequest,
  CreateApprovalInput,
  CreateStepInput,
  CreateTaskInput,
  CreateToolExecutionInput,
  CreateVerificationInput,
  Task,
  TaskStatus,
  TaskStep,
  TaskStepStatus,
  ToolExecution,
  VerificationRecord
} from '../domain/types.ts';
import {
  ConcurrencyConflictError,
  TaskNotFoundError,
  ValidationError
} from '../domain/errors.ts';
import { TaskStateMachine } from '../domain/state-machine.ts';
import type { PostgresQueryClient } from './postgres-lease-adapter.ts';
import {
  toUtcIso,
  validateQueryLimit,
  validateQueryOffset,
  type PostgresDatabaseManager
} from './postgres-database.ts';

interface PgTaskRow {
  id: string;
  goal: string;
  status: string;
  current_step_index: number;
  created_at: string | Date;
  updated_at: string | Date;
  completed_at: string | Date | null;
  error_summary: string | null;
  metadata_json: string | null;
}

interface PgStepRow {
  id: string;
  task_id: string;
  step_order: number;
  description: string;
  tool_name: string;
  tool_arguments_json: string;
  status: string;
  retry_count: number;
  max_retries: number;
  created_at: string | Date;
  completed_at: string | Date | null;
}

interface PgToolExecutionRow {
  id: string;
  step_id: string;
  tool_name: string;
  input_json: string;
  output_json: string;
  exit_code: number;
  duration_ms: number;
  created_at: string | Date;
}

interface PgVerificationRow {
  id: string;
  step_id: string;
  check_type: string;
  passed: boolean;
  expected_value: string;
  actual_value: string;
  evidence_data_json: string;
  verified_at: string | Date;
}

interface PgApprovalRow {
  id: string;
  task_id: string;
  step_id: string;
  risk_tier: string;
  action_summary: string;
  target_resource: string;
  parameter_diff_json: string;
  approval_token: string;
  decision: string;
  decided_by: string | null;
  decided_at: string | Date | null;
  expires_at: string | Date;
  created_at: string | Date;
}

function mapPgTaskRow(row: PgTaskRow): Task {
  return {
    id: row.id,
    goal: row.goal,
    status: row.status as TaskStatus,
    currentStepIndex: Number(row.current_step_index),
    createdAt: toUtcIso(row.created_at),
    updatedAt: toUtcIso(row.updated_at),
    completedAt: row.completed_at ? toUtcIso(row.completed_at) : null,
    errorSummary: row.error_summary,
    metadataJson: row.metadata_json
  };
}

function mapPgStepRow(row: PgStepRow): TaskStep {
  return {
    id: row.id,
    taskId: row.task_id,
    stepOrder: Number(row.step_order),
    description: row.description,
    toolName: row.tool_name,
    toolArgumentsJson: row.tool_arguments_json,
    status: row.status as TaskStepStatus,
    retryCount: Number(row.retry_count),
    maxRetries: Number(row.max_retries),
    createdAt: toUtcIso(row.created_at),
    completedAt: row.completed_at ? toUtcIso(row.completed_at) : null
  };
}

function mapPgApprovalRow(row: PgApprovalRow): ApprovalRequest {
  return {
    id: row.id,
    taskId: row.task_id,
    stepId: row.step_id,
    riskTier: row.risk_tier as ApprovalRequest['riskTier'],
    actionSummary: row.action_summary,
    targetResource: row.target_resource,
    parameterDiffJson: row.parameter_diff_json,
    approvalToken: row.approval_token,
    decision: row.decision as ApprovalDecision,
    decidedBy: row.decided_by,
    decidedAt: row.decided_at ? toUtcIso(row.decided_at) : null,
    expiresAt: toUtcIso(row.expires_at),
    createdAt: toUtcIso(row.created_at)
  };
}

export class PostgresTaskStore {
  public readonly pg: PostgresDatabaseManager;

  constructor(pg: PostgresDatabaseManager) {
    this.pg = pg;
  }

  public async createTask(input: CreateTaskInput, client?: PostgresQueryClient): Promise<Task> {
    if (!input.goal || input.goal.trim() === '') {
      throw new ValidationError('Task goal must not be empty.');
    }
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const metadataJson = input.metadata ? JSON.stringify(input.metadata) : null;
    const exec = client ?? this.pg;

    const res = await exec.query<PgTaskRow>(
      `INSERT INTO tasks (
         id, goal, status, current_step_index, created_at, updated_at,
         completed_at, error_summary, metadata_json
       ) VALUES ($1, $2, 'SUBMITTED', 0, $3::timestamptz, $4::timestamptz, NULL, NULL, $5)
       RETURNING *`,
      [id, input.goal.trim(), now, now, metadataJson]
    );
    return mapPgTaskRow(res.rows[0]!);
  }

  public async getTaskById(id: string, client?: PostgresQueryClient): Promise<Task | null> {
    const exec = client ?? this.pg;
    const res = await exec.query<PgTaskRow>(`SELECT * FROM tasks WHERE id = $1 LIMIT 1`, [id]);
    return res.rows[0] ? mapPgTaskRow(res.rows[0]) : null;
  }

  public async getTaskByIdOrThrow(id: string): Promise<Task> {
    const task = await this.getTaskById(id);
    if (!task) {
      throw new TaskNotFoundError(id);
    }
    return task;
  }

  public async updateTaskMetadata(taskId: string, metadata: Record<string, unknown>): Promise<Task> {
    return this.pg.withTransaction(async (tx) => {
      const res = await tx.query<PgTaskRow>(`SELECT * FROM tasks WHERE id = $1 FOR UPDATE`, [taskId]);
      const row = res.rows[0];
      if (!row) {
        throw new TaskNotFoundError(taskId);
      }
      const now = new Date().toISOString();
      const currentMeta = row.metadata_json ? (JSON.parse(row.metadata_json) as Record<string, unknown>) : {};
      const merged = { ...currentMeta, ...metadata };
      const upd = await tx.query<PgTaskRow>(
        `UPDATE tasks SET metadata_json = $1, updated_at = $2::timestamptz WHERE id = $3 RETURNING *`,
        [JSON.stringify(merged), now, taskId]
      );
      return mapPgTaskRow(upd.rows[0]!);
    });
  }

  public async listTasks(options: { status?: TaskStatus; limit?: number; offset?: number } = {}): Promise<Task[]> {
    const limit = validateQueryLimit(options.limit, 50, 1000);
    const offset = validateQueryOffset(options.offset, 0);

    if (options.status) {
      const res = await this.pg.query<PgTaskRow>(
        `SELECT * FROM tasks WHERE status = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
        [options.status, limit, offset]
      );
      return res.rows.map(mapPgTaskRow);
    }

    const res = await this.pg.query<PgTaskRow>(
      `SELECT * FROM tasks ORDER BY created_at DESC LIMIT $1 OFFSET $2`,
      [limit, offset]
    );
    return res.rows.map(mapPgTaskRow);
  }

  public async updateTaskStatus(
    taskId: string,
    expectedCurrentStatus: TaskStatus,
    newStatus: TaskStatus,
    errorSummary?: string
  ): Promise<Task> {
    TaskStateMachine.assertCanTransition(expectedCurrentStatus, newStatus, taskId);
    const now = new Date().toISOString();
    const completedAt = TaskStateMachine.isTerminal(newStatus) ? now : null;

    const upd = await this.pg.query<PgTaskRow>(
      `UPDATE tasks
       SET status = $1,
           updated_at = $2::timestamptz,
           completed_at = COALESCE($3::timestamptz, completed_at),
           error_summary = COALESCE($4, error_summary)
       WHERE id = $5 AND status = $6
       RETURNING *`,
      [newStatus, now, completedAt, errorSummary ?? null, taskId, expectedCurrentStatus]
    );

    if (!upd.rows[0]) {
      const existing = await this.getTaskById(taskId);
      if (!existing) {
        throw new TaskNotFoundError(taskId);
      }
      throw new ConcurrencyConflictError(taskId, expectedCurrentStatus, existing.status);
    }

    return mapPgTaskRow(upd.rows[0]);
  }

  public async updateCurrentStepIndex(taskId: string, stepIndex: number): Promise<void> {
    if (!Number.isInteger(stepIndex) || stepIndex < 0) {
      throw new ValidationError('stepIndex must be a non-negative integer.');
    }
    const now = new Date().toISOString();
    const res = await this.pg.query<{ id: string }>(
      `UPDATE tasks SET current_step_index = $1, updated_at = $2::timestamptz WHERE id = $3 RETURNING id`,
      [stepIndex, now, taskId]
    );
    if (!res.rows[0]) {
      throw new TaskNotFoundError(taskId);
    }
  }

  public async createStep(input: CreateStepInput, client?: PostgresQueryClient): Promise<TaskStep> {
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const argsJson = JSON.stringify(input.toolArguments);
    const maxRetries = input.maxRetries ?? 2;
    const exec = client ?? this.pg;

    const res = await exec.query<PgStepRow>(
      `INSERT INTO task_steps (
         id, task_id, step_order, description, tool_name, tool_arguments_json,
         status, retry_count, max_retries, created_at, completed_at
       ) VALUES ($1, $2, $3, $4, $5, $6, 'PENDING', 0, $7, $8::timestamptz, NULL)
       RETURNING *`,
      [id, input.taskId, input.stepOrder, input.description, input.toolName, argsJson, maxRetries, now]
    );
    return mapPgStepRow(res.rows[0]!);
  }

  public async createStepsBatch(inputs: readonly CreateStepInput[]): Promise<TaskStep[]> {
    return this.pg.withTransaction(async (tx) => {
      const created: TaskStep[] = [];
      for (const inp of inputs) {
        created.push(await this.createStep(inp, tx));
      }
      return created;
    });
  }

  public async getStepsByTaskId(taskId: string): Promise<TaskStep[]> {
    const res = await this.pg.query<PgStepRow>(
      `SELECT * FROM task_steps WHERE task_id = $1 ORDER BY step_order ASC`,
      [taskId]
    );
    return res.rows.map(mapPgStepRow);
  }

  public async getStepById(stepId: string): Promise<TaskStep | null> {
    const res = await this.pg.query<PgStepRow>(`SELECT * FROM task_steps WHERE id = $1 LIMIT 1`, [stepId]);
    return res.rows[0] ? mapPgStepRow(res.rows[0]) : null;
  }

  public async updateStepStatus(
    stepId: string,
    status: TaskStepStatus,
    retryCount?: number
  ): Promise<TaskStep> {
    const isCompleted = status === 'VERIFIED' || status === 'FAILED' || status === 'SKIPPED';
    const completedAt = isCompleted ? new Date().toISOString() : null;

    const res =
      retryCount !== undefined
        ? await this.pg.query<PgStepRow>(
            `UPDATE task_steps
             SET status = $1,
                 retry_count = $2,
                 completed_at = COALESCE($3::timestamptz, completed_at)
             WHERE id = $4
             RETURNING *`,
            [status, retryCount, completedAt, stepId]
          )
        : await this.pg.query<PgStepRow>(
            `UPDATE task_steps
             SET status = $1,
                 completed_at = COALESCE($2::timestamptz, completed_at)
             WHERE id = $3
             RETURNING *`,
            [status, completedAt, stepId]
          );

    if (!res.rows[0]) {
      throw new ValidationError(`Task step with ID '${stepId}' not found.`);
    }
    return mapPgStepRow(res.rows[0]);
  }

  public async updateStepArguments(stepId: string, toolArguments: Record<string, unknown>): Promise<TaskStep> {
    const argsJson = JSON.stringify(toolArguments);
    const res = await this.pg.query<PgStepRow>(
      `UPDATE task_steps SET tool_arguments_json = $1 WHERE id = $2 RETURNING *`,
      [argsJson, stepId]
    );
    if (!res.rows[0]) {
      throw new ValidationError(`Task step with ID '${stepId}' not found.`);
    }
    return mapPgStepRow(res.rows[0]);
  }

  public async recordToolExecution(input: CreateToolExecutionInput): Promise<ToolExecution> {
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const inputJson = JSON.stringify(input.input);
    const outputJson = JSON.stringify(input.output);

    const res = await this.pg.query<PgToolExecutionRow>(
      `INSERT INTO tool_executions (
         id, step_id, tool_name, input_json, output_json, exit_code, duration_ms, created_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz)
       RETURNING *`,
      [id, input.stepId, input.toolName, inputJson, outputJson, input.exitCode, input.durationMs, now]
    );
    const r = res.rows[0]!;
    return {
      id: r.id,
      stepId: r.step_id,
      toolName: r.tool_name,
      inputJson: r.input_json,
      outputJson: r.output_json,
      exitCode: Number(r.exit_code),
      durationMs: Number(r.duration_ms),
      createdAt: toUtcIso(r.created_at)
    };
  }

  public async getToolExecutionsByStepId(stepId: string): Promise<ToolExecution[]> {
    const res = await this.pg.query<PgToolExecutionRow>(
      `SELECT * FROM tool_executions WHERE step_id = $1 ORDER BY created_at ASC`,
      [stepId]
    );
    return res.rows.map((r) => ({
      id: r.id,
      stepId: r.step_id,
      toolName: r.tool_name,
      inputJson: r.input_json,
      outputJson: r.output_json,
      exitCode: Number(r.exit_code),
      durationMs: Number(r.duration_ms),
      createdAt: toUtcIso(r.created_at)
    }));
  }

  public async recordVerification(input: CreateVerificationInput): Promise<VerificationRecord> {
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const evidenceJson = JSON.stringify(input.evidenceData);

    const res = await this.pg.query<PgVerificationRow>(
      `INSERT INTO verifications (
         id, step_id, check_type, passed, expected_value, actual_value, evidence_data_json, verified_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz)
       RETURNING *`,
      [id, input.stepId, input.checkType, input.passed, input.expectedValue, input.actualValue, evidenceJson, now]
    );
    const r = res.rows[0]!;
    return {
      id: r.id,
      stepId: r.step_id,
      checkType: r.check_type,
      passed: Boolean(r.passed),
      expectedValue: r.expected_value,
      actualValue: r.actual_value,
      evidenceDataJson: r.evidence_data_json,
      verifiedAt: toUtcIso(r.verified_at)
    };
  }

  public async getVerificationsByStepId(stepId: string): Promise<VerificationRecord[]> {
    const res = await this.pg.query<PgVerificationRow>(
      `SELECT * FROM verifications WHERE step_id = $1 ORDER BY verified_at ASC`,
      [stepId]
    );
    return res.rows.map((r) => ({
      id: r.id,
      stepId: r.step_id,
      checkType: r.check_type,
      passed: Boolean(r.passed),
      expectedValue: r.expected_value,
      actualValue: r.actual_value,
      evidenceDataJson: r.evidence_data_json,
      verifiedAt: toUtcIso(r.verified_at)
    }));
  }

  public async createApprovalRequest(input: CreateApprovalInput): Promise<ApprovalRequest> {
    const id = input.id ?? randomUUID();
    const approvalToken = randomUUID();
    const now = new Date().toISOString();
    const expiresAt = toUtcIso(input.expiresAt ?? new Date(Date.now() + 5 * 60 * 1000));
    const diffJson = JSON.stringify(input.parameterDiff);

    const res = await this.pg.query<PgApprovalRow>(
      `INSERT INTO approval_requests (
         id, task_id, step_id, risk_tier, action_summary, target_resource,
         parameter_diff_json, approval_token, decision, decided_by, decided_at, expires_at, created_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'PENDING', NULL, NULL, $9::timestamptz, $10::timestamptz)
       RETURNING *`,
      [
        id,
        input.taskId,
        input.stepId,
        input.riskTier,
        input.actionSummary,
        input.targetResource,
        diffJson,
        approvalToken,
        expiresAt,
        now
      ]
    );
    return mapPgApprovalRow(res.rows[0]!);
  }

  public async getApprovalRequestByToken(token: string): Promise<ApprovalRequest | null> {
    const res = await this.pg.query<PgApprovalRow>(
      `SELECT * FROM approval_requests WHERE approval_token = $1 LIMIT 1`,
      [token]
    );
    return res.rows[0] ? mapPgApprovalRow(res.rows[0]) : null;
  }

  public async getApprovalRequestById(id: string): Promise<ApprovalRequest | null> {
    const res = await this.pg.query<PgApprovalRow>(
      `SELECT * FROM approval_requests WHERE id = $1 LIMIT 1`,
      [id]
    );
    return res.rows[0] ? mapPgApprovalRow(res.rows[0]) : null;
  }

  public async listApprovalRequests(options: { decision?: ApprovalDecision; limit?: number } = {}): Promise<ApprovalRequest[]> {
    const limit = validateQueryLimit(options.limit, 100, 1000);
    if (options.decision) {
      const res = await this.pg.query<PgApprovalRow>(
        `SELECT * FROM approval_requests WHERE decision = $1 ORDER BY created_at DESC LIMIT $2`,
        [options.decision, limit]
      );
      return res.rows.map(mapPgApprovalRow);
    }
    const res = await this.pg.query<PgApprovalRow>(
      `SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT $1`,
      [limit]
    );
    return res.rows.map(mapPgApprovalRow);
  }

  public async getApprovalRequestsByTaskId(taskId: string): Promise<ApprovalRequest[]> {
    const res = await this.pg.query<PgApprovalRow>(
      `SELECT * FROM approval_requests WHERE task_id = $1 ORDER BY created_at ASC`,
      [taskId]
    );
    return res.rows.map(mapPgApprovalRow);
  }

  public async updateApprovalDecision(
    id: string,
    decision: ApprovalDecision,
    decidedBy: string
  ): Promise<ApprovalRequest> {
    const now = new Date().toISOString();
    const res = await this.pg.query<PgApprovalRow>(
      `UPDATE approval_requests
       SET decision = $1, decided_by = $2, decided_at = $3::timestamptz
       WHERE id = $4 AND decision = 'PENDING'
       RETURNING *`,
      [decision, decidedBy, now, id]
    );
    if (!res.rows[0]) {
      throw new ValidationError(`Approval request '${id}' is not in PENDING state or does not exist.`);
    }
    return mapPgApprovalRow(res.rows[0]);
  }
}
