/**
 * Next-Generation Dots AI Platform - Task Repository
 * 
 * Architectural Mandate:
 * Implements durable, ACID-compliant persistence for all workflow tasks, steps,
 * tool executions, verifications, and approvals.
 * 
 * Guarantees:
 * 1. 100% parameterized SQL to prevent SQL injection.
 * 2. Optimistic concurrency control via atomic status updates.
 * 3. Application-level validation of FSM state transitions before database write.
 */

import { randomUUID } from 'node:crypto';
import { DatabaseManager } from './db.ts';
import type {
  Task,
  TaskStatus,
  TaskStep,
  TaskStepStatus,
  ToolExecution,
  VerificationRecord,
  ApprovalRequest,
  ApprovalDecision,
  CreateTaskInput,
  CreateStepInput,
  CreateToolExecutionInput,
  CreateVerificationInput,
  CreateApprovalInput
} from '../domain/types.ts';
import { TaskStateMachine } from '../domain/state-machine.ts';
import {
  TaskNotFoundError,
  ConcurrencyConflictError,
  ValidationError
} from '../domain/errors.ts';
import {
  validateQueryLimit,
  validateQueryOffset,
  type PostgresDatabaseManager,
  type StorageBackendMode
} from './postgres-database.ts';
import { PostgresTaskStore } from './postgres-task-store.ts';

interface TaskDbRow {
  id: string;
  goal: string;
  status: string;
  current_step_index: number;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  error_summary: string | null;
  metadata_json: string | null;
}

interface StepDbRow {
  id: string;
  task_id: string;
  step_order: number;
  description: string;
  tool_name: string;
  tool_arguments_json: string;
  status: string;
  retry_count: number;
  max_retries: number;
  created_at: string;
  completed_at: string | null;
}

interface ToolExecutionDbRow {
  id: string;
  step_id: string;
  tool_name: string;
  input_json: string;
  output_json: string;
  exit_code: number;
  duration_ms: number;
  created_at: string;
}

interface VerificationDbRow {
  id: string;
  step_id: string;
  check_type: string;
  passed: number;
  expected_value: string;
  actual_value: string;
  evidence_data_json: string;
  verified_at: string;
}

interface ApprovalDbRow {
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
  decided_at: string | null;
  expires_at: string;
  created_at: string;
}

export class TaskRepository {
  public readonly backend: StorageBackendMode;
  public readonly isPostgres: boolean;
  private readonly sqliteDb: DatabaseManager | null;
  private readonly pgStore: PostgresTaskStore | null;

  constructor(db: DatabaseManager | null, postgresDb?: PostgresDatabaseManager) {
    if (postgresDb && db) {
      throw new ValidationError('TaskRepository must be initialized with either SQLite DatabaseManager OR PostgresDatabaseManager, not both.');
    }
    if (!postgresDb && !db) {
      throw new ValidationError('TaskRepository requires either SQLite DatabaseManager or PostgresDatabaseManager.');
    }
    if (postgresDb) {
      this.backend = 'postgres';
      this.isPostgres = true;
      this.sqliteDb = null;
      this.pgStore = new PostgresTaskStore(postgresDb);
    } else {
      this.backend = 'sqlite';
      this.isPostgres = false;
      this.sqliteDb = db;
      this.pgStore = null;
    }
  }

  public get db(): DatabaseManager {
    if (!this.sqliteDb) {
      throw new ValidationError("TaskRepository.db is unavailable when backend='postgres'.");
    }
    return this.sqliteDb;
  }

  private requireSqlite(methodName: string): DatabaseManager {
    if (!this.sqliteDb) {
      throw new ValidationError(
        `Synchronous TaskRepository.${methodName}() is unavailable when backend='postgres'; use ${methodName}Async().`
      );
    }
    return this.sqliteDb;
  }

  /**
   * Creates and persists a new task in SUBMITTED state.
   */
  public createTask(input: CreateTaskInput): Task {
    const db = this.requireSqlite('createTask');
    if (!input.goal || input.goal.trim() === '') {
      throw new ValidationError('Task goal must not be empty.');
    }

    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const metadataJson = input.metadata ? JSON.stringify(input.metadata) : null;

    const stmt = db.prepare(`
      INSERT INTO tasks (
        id, goal, status, current_step_index, created_at, updated_at,
        completed_at, error_summary, metadata_json
      ) VALUES (?, ?, 'SUBMITTED', 0, ?, ?, NULL, NULL, ?)
    `);

    stmt.run(id, input.goal.trim(), now, now, metadataJson);

    return {
      id,
      goal: input.goal.trim(),
      status: 'SUBMITTED',
      currentStepIndex: 0,
      createdAt: now,
      updatedAt: now,
      completedAt: null,
      errorSummary: null,
      metadataJson
    };
  }

  public async createTaskAsync(input: CreateTaskInput): Promise<Task> {
    if (this.pgStore) {
      return await this.pgStore.createTask(input);
    }
    return this.createTask(input);
  }

  /**
   * Retrieves a task by its unique ID.
   */
  public getTaskById(id: string): Task | null {
    const db = this.requireSqlite('getTaskById');
    const stmt = db.prepare('SELECT * FROM tasks WHERE id = ?');
    const row = stmt.get(id) as unknown as TaskDbRow | undefined;
    if (!row) {
      return null;
    }
    return this.mapTaskRow(row);
  }

  public async getTaskByIdAsync(id: string): Promise<Task | null> {
    if (this.pgStore) {
      return await this.pgStore.getTaskById(id);
    }
    return this.getTaskById(id);
  }

  /**
   * Retrieves a task by its unique ID or throws TaskNotFoundError.
   */
  public getTaskByIdOrThrow(id: string): Task {
    const task = this.getTaskById(id);
    if (!task) {
      throw new TaskNotFoundError(id);
    }
    return task;
  }

  public async getTaskByIdOrThrowAsync(id: string): Promise<Task> {
    if (this.pgStore) {
      return await this.pgStore.getTaskByIdOrThrow(id);
    }
    return this.getTaskByIdOrThrow(id);
  }

  /**
   * Updates metadata on an existing task.
   */
  public updateTaskMetadata(taskId: string, metadata: Record<string, unknown>): Task {
    const db = this.requireSqlite('updateTaskMetadata');
    const existing = this.getTaskByIdOrThrow(taskId);
    const now = new Date().toISOString();
    const currentMeta = existing.metadataJson ? (JSON.parse(existing.metadataJson) as Record<string, unknown>) : {};
    const merged = { ...currentMeta, ...metadata };
    const stmt = db.prepare('UPDATE tasks SET metadata_json = ?, updated_at = ? WHERE id = ?');
    stmt.run(JSON.stringify(merged), now, taskId);
    return this.getTaskByIdOrThrow(taskId);
  }

  public async updateTaskMetadataAsync(taskId: string, metadata: Record<string, unknown>): Promise<Task> {
    if (this.pgStore) {
      return await this.pgStore.updateTaskMetadata(taskId, metadata);
    }
    return this.updateTaskMetadata(taskId, metadata);
  }

  /**
   * Lists tasks with optional status filter, limit, and offset.
   */
  public listTasks(options: { status?: TaskStatus; limit?: number; offset?: number } = {}): Task[] {
    const db = this.requireSqlite('listTasks');
    const limit = validateQueryLimit(options.limit, 50, 1000);
    const offset = validateQueryOffset(options.offset, 0);

    if (options.status) {
      const stmt = db.prepare(
        'SELECT * FROM tasks WHERE status = ? ORDER BY created_at DESC LIMIT ? OFFSET ?'
      );
      const rows = stmt.all(options.status, limit, offset) as unknown as TaskDbRow[];
      return rows.map((r) => this.mapTaskRow(r));
    }

    const stmt = db.prepare(
      'SELECT * FROM tasks ORDER BY created_at DESC LIMIT ? OFFSET ?'
    );
    const rows = stmt.all(limit, offset) as unknown as TaskDbRow[];
    return rows.map((r) => this.mapTaskRow(r));
  }

  public async listTasksAsync(options: { status?: TaskStatus; limit?: number; offset?: number } = {}): Promise<Task[]> {
    if (this.pgStore) {
      return await this.pgStore.listTasks(options);
    }
    return this.listTasks(options);
  }

  /**
   * Atomically updates a task's status with FSM transition validation and optimistic locking.
   */
  public updateTaskStatus(
    taskId: string,
    expectedCurrentStatus: TaskStatus,
    newStatus: TaskStatus,
    errorSummary?: string
  ): Task {
    const db = this.requireSqlite('updateTaskStatus');
    TaskStateMachine.assertCanTransition(expectedCurrentStatus, newStatus, taskId);

    const now = new Date().toISOString();
    const isTerminal = TaskStateMachine.isTerminal(newStatus);
    const completedAt = isTerminal ? now : null;

    const stmt = db.prepare(`
      UPDATE tasks
      SET status = ?,
          updated_at = ?,
          completed_at = COALESCE(?, completed_at),
          error_summary = COALESCE(?, error_summary)
      WHERE id = ? AND status = ?
    `);

    const result = stmt.run(
      newStatus,
      now,
      completedAt,
      errorSummary ?? null,
      taskId,
      expectedCurrentStatus
    );

    if (result.changes === 0) {
      const existing = this.getTaskById(taskId);
      if (!existing) {
        throw new TaskNotFoundError(taskId);
      }
      throw new ConcurrencyConflictError(taskId, expectedCurrentStatus, existing.status);
    }

    const updated = this.getTaskById(taskId);
    if (!updated) {
      throw new TaskNotFoundError(taskId);
    }
    return updated;
  }

  public async updateTaskStatusAsync(
    taskId: string,
    expectedCurrentStatus: TaskStatus,
    newStatus: TaskStatus,
    errorSummary?: string
  ): Promise<Task> {
    if (this.pgStore) {
      return await this.pgStore.updateTaskStatus(taskId, expectedCurrentStatus, newStatus, errorSummary);
    }
    return this.updateTaskStatus(taskId, expectedCurrentStatus, newStatus, errorSummary);
  }

  /**
   * Updates currentStepIndex on a task.
   */
  public updateCurrentStepIndex(taskId: string, stepIndex: number): void {
    const db = this.requireSqlite('updateCurrentStepIndex');
    if (!Number.isInteger(stepIndex) || stepIndex < 0) {
      throw new ValidationError('stepIndex must be a non-negative integer.');
    }
    const now = new Date().toISOString();
    const stmt = db.prepare(`
      UPDATE tasks SET current_step_index = ?, updated_at = ? WHERE id = ?
    `);
    const result = stmt.run(stepIndex, now, taskId);
    if (result.changes === 0) {
      throw new TaskNotFoundError(taskId);
    }
  }

  public async updateCurrentStepIndexAsync(taskId: string, stepIndex: number): Promise<void> {
    if (this.pgStore) {
      await this.pgStore.updateCurrentStepIndex(taskId, stepIndex);
      return;
    }
    this.updateCurrentStepIndex(taskId, stepIndex);
  }

  /**
   * Creates and persists a plan step for a task.
   */
  public createStep(input: CreateStepInput): TaskStep {
    const db = this.requireSqlite('createStep');
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const argsJson = JSON.stringify(input.toolArguments);
    const maxRetries = input.maxRetries ?? 2;

    const stmt = db.prepare(`
      INSERT INTO task_steps (
        id, task_id, step_order, description, tool_name, tool_arguments_json,
        status, retry_count, max_retries, created_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, NULL)
    `);

    stmt.run(
      id,
      input.taskId,
      input.stepOrder,
      input.description,
      input.toolName,
      argsJson,
      maxRetries,
      now
    );

    return {
      id,
      taskId: input.taskId,
      stepOrder: input.stepOrder,
      description: input.description,
      toolName: input.toolName,
      toolArgumentsJson: argsJson,
      status: 'PENDING',
      retryCount: 0,
      maxRetries,
      createdAt: now,
      completedAt: null
    };
  }

  public async createStepAsync(input: CreateStepInput): Promise<TaskStep> {
    if (this.pgStore) {
      return await this.pgStore.createStep(input);
    }
    return this.createStep(input);
  }

  public async createStepsBatchAsync(inputs: readonly CreateStepInput[]): Promise<TaskStep[]> {
    if (this.pgStore) {
      return await this.pgStore.createStepsBatch(inputs);
    }
    const db = this.requireSqlite('createStepsBatchAsync');
    return db.transaction(() => inputs.map((inp) => this.createStep(inp)));
  }

  /**
   * Lists all steps for a given task, ordered by step_order.
   */
  public getStepsByTaskId(taskId: string): TaskStep[] {
    const db = this.requireSqlite('getStepsByTaskId');
    const stmt = db.prepare(
      'SELECT * FROM task_steps WHERE task_id = ? ORDER BY step_order ASC'
    );
    const rows = stmt.all(taskId) as unknown as StepDbRow[];
    return rows.map((r) => this.mapStepRow(r));
  }

  public async getStepsByTaskIdAsync(taskId: string): Promise<TaskStep[]> {
    if (this.pgStore) {
      return await this.pgStore.getStepsByTaskId(taskId);
    }
    return this.getStepsByTaskId(taskId);
  }

  /**
   * Retrieves a single step by ID.
   */
  public getStepById(stepId: string): TaskStep | null {
    const db = this.requireSqlite('getStepById');
    const stmt = db.prepare('SELECT * FROM task_steps WHERE id = ?');
    const row = stmt.get(stepId) as unknown as StepDbRow | undefined;
    if (!row) {
      return null;
    }
    return this.mapStepRow(row);
  }

  public async getStepByIdAsync(stepId: string): Promise<TaskStep | null> {
    if (this.pgStore) {
      return await this.pgStore.getStepById(stepId);
    }
    return this.getStepById(stepId);
  }

  /**
   * Updates step execution status and optional retry count.
   */
  public updateStepStatus(
    stepId: string,
    status: TaskStepStatus,
    retryCount?: number
  ): TaskStep {
    const db = this.requireSqlite('updateStepStatus');
    const isCompleted = status === 'VERIFIED' || status === 'FAILED' || status === 'SKIPPED';
    const completedAt = isCompleted ? new Date().toISOString() : null;

    let stmt: ReturnType<DatabaseManager['prepare']>;
    let result: { changes: number | bigint };

    if (retryCount !== undefined) {
      stmt = db.prepare(`
        UPDATE task_steps
        SET status = ?,
            retry_count = ?,
            completed_at = COALESCE(?, completed_at)
        WHERE id = ?
      `);
      result = stmt.run(status, retryCount, completedAt, stepId);
    } else {
      stmt = db.prepare(`
        UPDATE task_steps
        SET status = ?,
            completed_at = COALESCE(?, completed_at)
        WHERE id = ?
      `);
      result = stmt.run(status, completedAt, stepId);
    }

    if (result.changes === 0) {
      throw new ValidationError(`Task step with ID '${stepId}' not found.`);
    }

    const updated = this.getStepById(stepId);
    if (!updated) {
      throw new ValidationError(`Task step with ID '${stepId}' not found.`);
    }
    return updated;
  }

  public async updateStepStatusAsync(
    stepId: string,
    status: TaskStepStatus,
    retryCount?: number
  ): Promise<TaskStep> {
    if (this.pgStore) {
      return await this.pgStore.updateStepStatus(stepId, status, retryCount);
    }
    return this.updateStepStatus(stepId, status, retryCount);
  }

  /**
   * Updates the tool arguments for a step (e.g. after variable interpolation).
   */
  public updateStepArguments(stepId: string, toolArguments: Record<string, unknown>): TaskStep {
    const db = this.requireSqlite('updateStepArguments');
    const argsJson = JSON.stringify(toolArguments);
    const stmt = db.prepare('UPDATE task_steps SET tool_arguments_json = ? WHERE id = ?');
    const result = stmt.run(argsJson, stepId);
    if (result.changes === 0) {
      throw new ValidationError(`Task step with ID '${stepId}' not found.`);
    }
    const updated = this.getStepById(stepId);
    if (!updated) {
      throw new ValidationError(`Task step with ID '${stepId}' not found.`);
    }
    return updated;
  }

  public async updateStepArgumentsAsync(
    stepId: string,
    toolArguments: Record<string, unknown>
  ): Promise<TaskStep> {
    if (this.pgStore) {
      return await this.pgStore.updateStepArguments(stepId, toolArguments);
    }
    return this.updateStepArguments(stepId, toolArguments);
  }

  /**
   * Records a completed tool execution in the audit store.
   */
  public recordToolExecution(input: CreateToolExecutionInput): ToolExecution {
    const db = this.requireSqlite('recordToolExecution');
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const inputJson = JSON.stringify(input.input);
    const outputJson = JSON.stringify(input.output);

    const stmt = db.prepare(`
      INSERT INTO tool_executions (
        id, step_id, tool_name, input_json, output_json, exit_code, duration_ms, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      id,
      input.stepId,
      input.toolName,
      inputJson,
      outputJson,
      input.exitCode,
      input.durationMs,
      now
    );

    return {
      id,
      stepId: input.stepId,
      toolName: input.toolName,
      inputJson,
      outputJson,
      exitCode: input.exitCode,
      durationMs: input.durationMs,
      createdAt: now
    };
  }

  public async recordToolExecutionAsync(input: CreateToolExecutionInput): Promise<ToolExecution> {
    if (this.pgStore) {
      return await this.pgStore.recordToolExecution(input);
    }
    return this.recordToolExecution(input);
  }

  /**
   * Retrieves tool executions for a step.
   */
  public getToolExecutionsByStepId(stepId: string): ToolExecution[] {
    const db = this.requireSqlite('getToolExecutionsByStepId');
    const stmt = db.prepare(
      'SELECT * FROM tool_executions WHERE step_id = ? ORDER BY created_at ASC'
    );
    const rows = stmt.all(stepId) as unknown as ToolExecutionDbRow[];
    return rows.map((r) => ({
      id: r.id,
      stepId: r.step_id,
      toolName: r.tool_name,
      inputJson: r.input_json,
      outputJson: r.output_json,
      exitCode: r.exit_code,
      durationMs: r.duration_ms,
      createdAt: r.created_at
    }));
  }

  public async getToolExecutionsByStepIdAsync(stepId: string): Promise<ToolExecution[]> {
    if (this.pgStore) {
      return await this.pgStore.getToolExecutionsByStepId(stepId);
    }
    return this.getToolExecutionsByStepId(stepId);
  }

  /**
   * Records a verification check.
   */
  public recordVerification(input: CreateVerificationInput): VerificationRecord {
    const db = this.requireSqlite('recordVerification');
    const id = input.id ?? randomUUID();
    const now = new Date().toISOString();
    const evidenceJson = JSON.stringify(input.evidenceData);

    const stmt = db.prepare(`
      INSERT INTO verifications (
        id, step_id, check_type, passed, expected_value, actual_value, evidence_data_json, verified_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      id,
      input.stepId,
      input.checkType,
      input.passed ? 1 : 0,
      input.expectedValue,
      input.actualValue,
      evidenceJson,
      now
    );

    return {
      id,
      stepId: input.stepId,
      checkType: input.checkType,
      passed: input.passed,
      expectedValue: input.expectedValue,
      actualValue: input.actualValue,
      evidenceDataJson: evidenceJson,
      verifiedAt: now
    };
  }

  public async recordVerificationAsync(input: CreateVerificationInput): Promise<VerificationRecord> {
    if (this.pgStore) {
      return await this.pgStore.recordVerification(input);
    }
    return this.recordVerification(input);
  }

  /**
   * Retrieves verification records for a step.
   */
  public getVerificationsByStepId(stepId: string): VerificationRecord[] {
    const db = this.requireSqlite('getVerificationsByStepId');
    const stmt = db.prepare(
      'SELECT * FROM verifications WHERE step_id = ? ORDER BY verified_at ASC'
    );
    const rows = stmt.all(stepId) as unknown as VerificationDbRow[];
    return rows.map((r) => ({
      id: r.id,
      stepId: r.step_id,
      checkType: r.check_type,
      passed: r.passed === 1,
      expectedValue: r.expected_value,
      actualValue: r.actual_value,
      evidenceDataJson: r.evidence_data_json,
      verifiedAt: r.verified_at
    }));
  }

  public async getVerificationsByStepIdAsync(stepId: string): Promise<VerificationRecord[]> {
    if (this.pgStore) {
      return await this.pgStore.getVerificationsByStepId(stepId);
    }
    return this.getVerificationsByStepId(stepId);
  }

  /**
   * Creates a human approval request.
   */
  public createApprovalRequest(input: CreateApprovalInput): ApprovalRequest {
    const db = this.requireSqlite('createApprovalRequest');
    const id = input.id ?? randomUUID();
    const approvalToken = randomUUID();
    const now = new Date().toISOString();
    const expiresAt = input.expiresAt ?? new Date(Date.now() + 5 * 60 * 1000).toISOString();
    const diffJson = JSON.stringify(input.parameterDiff);

    const stmt = db.prepare(`
      INSERT INTO approval_requests (
        id, task_id, step_id, risk_tier, action_summary, target_resource,
        parameter_diff_json, approval_token, decision, decided_by, decided_at, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL, NULL, ?, ?)
    `);

    stmt.run(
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
    );

    return {
      id,
      taskId: input.taskId,
      stepId: input.stepId,
      riskTier: input.riskTier,
      actionSummary: input.actionSummary,
      targetResource: input.targetResource,
      parameterDiffJson: diffJson,
      approvalToken,
      decision: 'PENDING',
      decidedBy: null,
      decidedAt: null,
      expiresAt,
      createdAt: now
    };
  }

  public async createApprovalRequestAsync(input: CreateApprovalInput): Promise<ApprovalRequest> {
    if (this.pgStore) {
      return await this.pgStore.createApprovalRequest(input);
    }
    return this.createApprovalRequest(input);
  }

  /**
   * Retrieves an approval request by its token.
   */
  public getApprovalRequestByToken(token: string): ApprovalRequest | null {
    const db = this.requireSqlite('getApprovalRequestByToken');
    const stmt = db.prepare('SELECT * FROM approval_requests WHERE approval_token = ?');
    const row = stmt.get(token) as unknown as ApprovalDbRow | undefined;
    if (!row) {
      return null;
    }
    return this.mapApprovalRow(row);
  }

  public async getApprovalRequestByTokenAsync(token: string): Promise<ApprovalRequest | null> {
    if (this.pgStore) {
      return await this.pgStore.getApprovalRequestByToken(token);
    }
    return this.getApprovalRequestByToken(token);
  }

  /**
   * Retrieves an approval request by its ID.
   */
  public getApprovalRequestById(id: string): ApprovalRequest | null {
    const db = this.requireSqlite('getApprovalRequestById');
    const stmt = db.prepare('SELECT * FROM approval_requests WHERE id = ?');
    const row = stmt.get(id) as unknown as ApprovalDbRow | undefined;
    if (!row) {
      return null;
    }
    return this.mapApprovalRow(row);
  }

  public async getApprovalRequestByIdAsync(id: string): Promise<ApprovalRequest | null> {
    if (this.pgStore) {
      return await this.pgStore.getApprovalRequestById(id);
    }
    return this.getApprovalRequestById(id);
  }

  /**
   * Lists approval requests optionally filtered by decision.
   */
  public listApprovalRequests(options: { decision?: ApprovalDecision; limit?: number } = {}): ApprovalRequest[] {
    const db = this.requireSqlite('listApprovalRequests');
    const limit = validateQueryLimit(options.limit, 100, 1000);
    if (options.decision) {
      const stmt = db.prepare('SELECT * FROM approval_requests WHERE decision = ? ORDER BY created_at DESC LIMIT ?');
      const rows = stmt.all(options.decision, limit) as unknown as ApprovalDbRow[];
      return rows.map((r) => this.mapApprovalRow(r));
    }
    const stmt = db.prepare('SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT ?');
    const rows = stmt.all(limit) as unknown as ApprovalDbRow[];
    return rows.map((r) => this.mapApprovalRow(r));
  }

  public async listApprovalRequestsAsync(
    options: { decision?: ApprovalDecision; limit?: number } = {}
  ): Promise<ApprovalRequest[]> {
    if (this.pgStore) {
      return await this.pgStore.listApprovalRequests(options);
    }
    return this.listApprovalRequests(options);
  }

  /**
   * Retrieves all approval requests for a task.
   */
  public getApprovalRequestsByTaskId(taskId: string): ApprovalRequest[] {
    const db = this.requireSqlite('getApprovalRequestsByTaskId');
    const stmt = db.prepare('SELECT * FROM approval_requests WHERE task_id = ? ORDER BY created_at ASC');
    const rows = stmt.all(taskId) as unknown as ApprovalDbRow[];
    return rows.map((r) => this.mapApprovalRow(r));
  }

  public async getApprovalRequestsByTaskIdAsync(taskId: string): Promise<ApprovalRequest[]> {
    if (this.pgStore) {
      return await this.pgStore.getApprovalRequestsByTaskId(taskId);
    }
    return this.getApprovalRequestsByTaskId(taskId);
  }

  /**
   * Updates an approval request decision.
   */
  public updateApprovalDecision(
    id: string,
    decision: ApprovalDecision,
    decidedBy: string
  ): ApprovalRequest {
    const db = this.requireSqlite('updateApprovalDecision');
    const now = new Date().toISOString();
    const stmt = db.prepare(`
      UPDATE approval_requests
      SET decision = ?, decided_by = ?, decided_at = ?
      WHERE id = ? AND decision = 'PENDING'
    `);
    const result = stmt.run(decision, decidedBy, now, id);

    if (result.changes === 0) {
      throw new ValidationError(`Approval request '${id}' is not in PENDING state or does not exist.`);
    }

    const stmtGet = db.prepare('SELECT * FROM approval_requests WHERE id = ?');
    const row = stmtGet.get(id) as unknown as ApprovalDbRow;
    return this.mapApprovalRow(row);
  }

  public async updateApprovalDecisionAsync(
    id: string,
    decision: ApprovalDecision,
    decidedBy: string
  ): Promise<ApprovalRequest> {
    if (this.pgStore) {
      return await this.pgStore.updateApprovalDecision(id, decision, decidedBy);
    }
    return this.updateApprovalDecision(id, decision, decidedBy);
  }

  // --- Mapper Utilities ---

  private mapTaskRow(row: TaskDbRow): Task {
    return {
      id: row.id,
      goal: row.goal,
      status: row.status as TaskStatus,
      currentStepIndex: row.current_step_index,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      completedAt: row.completed_at,
      errorSummary: row.error_summary,
      metadataJson: row.metadata_json
    };
  }

  private mapStepRow(row: StepDbRow): TaskStep {
    return {
      id: row.id,
      taskId: row.task_id,
      stepOrder: row.step_order,
      description: row.description,
      toolName: row.tool_name,
      toolArgumentsJson: row.tool_arguments_json,
      status: row.status as TaskStepStatus,
      retryCount: row.retry_count,
      maxRetries: row.max_retries,
      createdAt: row.created_at,
      completedAt: row.completed_at
    };
  }

  private mapApprovalRow(row: ApprovalDbRow): ApprovalRequest {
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
      decidedAt: row.decided_at,
      expiresAt: row.expires_at,
      createdAt: row.created_at
    };
  }
}
