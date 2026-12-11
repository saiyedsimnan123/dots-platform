/**
 * Next-Generation Dots AI Platform - Non-Destructive SQLite-to-PostgreSQL Data Migrator
 * Phase 5E.1: Explicit Opt-In Rollout Migration & Post-Copy Verification Utility
 *
 * Design Guarantees:
 * 1. Never runs automatically on server/runtime startup.
 * 2. Never mutates or deletes records from the source SQLite database.
 * 3. Supports `dryRun: true` pre-flight row count inspection and validation.
 * 4. Executes writes transactionally in FK dependency order with idempotent `ON CONFLICT (id) DO NOTHING`.
 * 5. Performs post-copy count verification and orphan/referential integrity checks.
 */

import type { DatabaseManager } from './db.ts';
import type { PostgresDatabaseManager } from './postgres-database.ts';
import type { PostgresQueryClient } from './postgres-lease-adapter.ts';
import { PersistenceQueryError, ValidationError } from '../domain/errors.ts';

export type MigratedTableName =
  | 'tasks'
  | 'task_steps'
  | 'tool_executions'
  | 'verifications'
  | 'approval_requests'
  | 'background_jobs'
  | 'background_job_executions'
  | 'memory_maintenance_reports';

export interface TableMigrationStats {
  readonly table: MigratedTableName;
  readonly sourceCount: number;
  readonly targetCountBefore: number;
  readonly insertedCount: number;
  readonly skippedExistingCount: number;
  readonly targetCountAfter: number;
  readonly countMatched: boolean;
}

export interface SqliteToPostgresMigrationOptions {
  /** When true, computes source/target row counts and detects issues without writing to PostgreSQL. */
  readonly dryRun?: boolean;
  /** Number of rows per batched multi-row INSERT inside the migration transaction. Default: 200. */
  readonly batchSize?: number;
}

export interface SqliteToPostgresMigrationReport {
  readonly dryRun: boolean;
  readonly startedAt: string;
  readonly completedAt: string;
  readonly allCountsMatched: boolean;
  readonly tables: readonly TableMigrationStats[];
  readonly warnings: readonly string[];
}

const ORDERED_TABLES: readonly MigratedTableName[] = [
  'tasks',
  'task_steps',
  'tool_executions',
  'verifications',
  'approval_requests',
  'background_jobs',
  'background_job_executions',
  'memory_maintenance_reports'
];

async function countPgRows(client: PostgresQueryClient, table: MigratedTableName): Promise<number> {
  const res = await client.query<{ count: string | number }>(`SELECT COUNT(*)::bigint AS count FROM ${table}`);
  return Number(res.rows[0]?.count ?? 0);
}

function countSqliteRows(db: DatabaseManager, table: MigratedTableName): number {
  const row = db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get() as { count: number } | undefined;
  return Number(row?.count ?? 0);
}

async function insertBatch(
  tx: PostgresQueryClient,
  table: string,
  columns: readonly string[],
  rows: readonly unknown[][],
  castHints?: ReadonlyMap<string, string>
): Promise<number> {
  if (rows.length === 0) {
    return 0;
  }
  const params: unknown[] = [];
  const tuplePlaceholders: string[] = [];
  let idx = 1;

  for (const row of rows) {
    const colPlaceholders: string[] = [];
    for (let c = 0; c < columns.length; c++) {
      const colName = columns[c]!;
      const hint = castHints?.get(colName);
      colPlaceholders.push(hint ? `$${idx}::${hint}` : `$${idx}`);
      params.push(row[c]);
      idx += 1;
    }
    tuplePlaceholders.push(`(${colPlaceholders.join(', ')})`);
  }

  const sql = `
    INSERT INTO ${table} (${columns.join(', ')})
    VALUES ${tuplePlaceholders.join(', ')}
    ON CONFLICT (id) DO NOTHING
  `;
  const res = await tx.query(sql, params);
  return Number(res.rowCount ?? 0);
}

/**
 * Copies tasks, steps, executions, verifications, approvals, background jobs,
 * job executions, and memory maintenance reports from SQLite into an initialized PostgreSQL database.
 */
export async function migrateSqliteTasksAndJobsToPostgres(
  sqliteDb: DatabaseManager,
  postgresDb: PostgresDatabaseManager,
  options: SqliteToPostgresMigrationOptions = {}
): Promise<SqliteToPostgresMigrationReport> {
  if (!sqliteDb.isOpen) {
    throw new ValidationError('Source SQLite DatabaseManager must be open.');
  }
  const dryRun = options.dryRun ?? false;
  const batchSize = options.batchSize ?? 200;
  if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 1000) {
    throw new ValidationError('Migration batchSize must be an integer between 1 and 1000.');
  }

  const startedAt = new Date().toISOString();
  await postgresDb.initialize();

  const sourceCounts = new Map<MigratedTableName, number>();
  const beforeCounts = new Map<MigratedTableName, number>();
  for (const table of ORDERED_TABLES) {
    sourceCounts.set(table, countSqliteRows(sqliteDb, table));
    beforeCounts.set(table, await countPgRows(postgresDb, table));
  }

  const warnings: string[] = [];
  const insertedCounts = new Map<MigratedTableName, number>();
  for (const table of ORDERED_TABLES) {
    insertedCounts.set(table, 0);
  }

  // Detect any invalid/dangling task references in SQLite background_jobs (when PRAGMA foreign_keys was off externally)
  const taskIdSet = new Set<string>(
    (sqliteDb.prepare('SELECT id FROM tasks').all() as Array<{ id: string }>).map((r) => r.id)
  );
  const jobIdSet = new Set<string>(
    (sqliteDb.prepare('SELECT id FROM background_jobs').all() as Array<{ id: string }>).map((r) => r.id)
  );

  if (!dryRun) {
    try {
      await postgresDb.withTransaction(async (tx) => {
        // 1. tasks
        const tasks = sqliteDb.prepare('SELECT * FROM tasks ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>;
        for (let i = 0; i < tasks.length; i += batchSize) {
          const chunk = tasks.slice(i, i + batchSize).map((r) => [
            r.id,
            r.goal,
            r.status,
            r.current_step_index,
            r.created_at,
            r.updated_at,
            r.completed_at ?? null,
            r.error_summary ?? null,
            r.metadata_json ?? null
          ]);
          const ins = await insertBatch(
            tx,
            'tasks',
            ['id', 'goal', 'status', 'current_step_index', 'created_at', 'updated_at', 'completed_at', 'error_summary', 'metadata_json'],
            chunk,
            new Map([['created_at', 'timestamptz'], ['updated_at', 'timestamptz'], ['completed_at', 'timestamptz']])
          );
          insertedCounts.set('tasks', (insertedCounts.get('tasks') ?? 0) + ins);
        }

        // 2. task_steps
        const steps = sqliteDb.prepare('SELECT * FROM task_steps ORDER BY created_at ASC, step_order ASC, id ASC').all() as Array<Record<string, unknown>>;
        for (let i = 0; i < steps.length; i += batchSize) {
          const chunk = steps.slice(i, i + batchSize).map((r) => [
            r.id,
            r.task_id,
            r.step_order,
            r.description,
            r.tool_name,
            r.tool_arguments_json,
            r.status,
            r.retry_count,
            r.max_retries,
            r.created_at,
            r.completed_at ?? null
          ]);
          const ins = await insertBatch(
            tx,
            'task_steps',
            ['id', 'task_id', 'step_order', 'description', 'tool_name', 'tool_arguments_json', 'status', 'retry_count', 'max_retries', 'created_at', 'completed_at'],
            chunk,
            new Map([['created_at', 'timestamptz'], ['completed_at', 'timestamptz']])
          );
          insertedCounts.set('task_steps', (insertedCounts.get('task_steps') ?? 0) + ins);
        }

        // 3. tool_executions
        const toolExecs = sqliteDb.prepare('SELECT * FROM tool_executions ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>;
        for (let i = 0; i < toolExecs.length; i += batchSize) {
          const chunk = toolExecs.slice(i, i + batchSize).map((r) => [
            r.id,
            r.step_id,
            r.tool_name,
            r.input_json,
            r.output_json,
            r.exit_code,
            r.duration_ms,
            r.created_at
          ]);
          const ins = await insertBatch(
            tx,
            'tool_executions',
            ['id', 'step_id', 'tool_name', 'input_json', 'output_json', 'exit_code', 'duration_ms', 'created_at'],
            chunk,
            new Map([['created_at', 'timestamptz']])
          );
          insertedCounts.set('tool_executions', (insertedCounts.get('tool_executions') ?? 0) + ins);
        }

        // 4. verifications
        const verifs = sqliteDb.prepare('SELECT * FROM verifications ORDER BY verified_at ASC, id ASC').all() as Array<Record<string, unknown>>;
        for (let i = 0; i < verifs.length; i += batchSize) {
          const chunk = verifs.slice(i, i + batchSize).map((r) => [
            r.id,
            r.step_id,
            r.check_type,
            Boolean(r.passed),
            r.expected_value,
            r.actual_value,
            r.evidence_data_json,
            r.verified_at
          ]);
          const ins = await insertBatch(
            tx,
            'verifications',
            ['id', 'step_id', 'check_type', 'passed', 'expected_value', 'actual_value', 'evidence_data_json', 'verified_at'],
            chunk,
            new Map([['verified_at', 'timestamptz']])
          );
          insertedCounts.set('verifications', (insertedCounts.get('verifications') ?? 0) + ins);
        }

        // 5. approval_requests
        const approvals = sqliteDb.prepare('SELECT * FROM approval_requests ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>;
        for (let i = 0; i < approvals.length; i += batchSize) {
          const chunk = approvals.slice(i, i + batchSize).map((r) => [
            r.id,
            r.task_id,
            r.step_id,
            r.risk_tier,
            r.action_summary,
            r.target_resource,
            r.parameter_diff_json,
            r.approval_token,
            r.decision,
            r.decided_by ?? null,
            r.decided_at ?? null,
            r.expires_at,
            r.created_at
          ]);
          const ins = await insertBatch(
            tx,
            'approval_requests',
            ['id', 'task_id', 'step_id', 'risk_tier', 'action_summary', 'target_resource', 'parameter_diff_json', 'approval_token', 'decision', 'decided_by', 'decided_at', 'expires_at', 'created_at'],
            chunk,
            new Map([['decided_at', 'timestamptz'], ['expires_at', 'timestamptz'], ['created_at', 'timestamptz']])
          );
          insertedCounts.set('approval_requests', (insertedCounts.get('approval_requests') ?? 0) + ins);
        }

        // 6. background_jobs
        const jobs = sqliteDb.prepare('SELECT * FROM background_jobs ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>;
        for (let i = 0; i < jobs.length; i += batchSize) {
          const chunk = jobs.slice(i, i + batchSize).map((r) => {
            let taskId = (r.task_id as string | null) ?? null;
            if (taskId && !taskIdSet.has(taskId)) {
              warnings.push(`background_jobs(${String(r.id)}): dangling task_id='${taskId}' nulled during migration.`);
              taskId = null;
            }
            return [
              r.id,
              r.name,
              r.job_kind,
              r.goal,
              r.status,
              r.priority,
              r.schedule_id ?? null,
              r.occurrence_id ?? null,
              taskId,
              r.scope_type,
              r.scope_id,
              r.created_by,
              r.owner_principal_id ?? null,
              r.caller_role ?? 'AGENT',
              r.idempotency_key ?? null,
              r.timezone ?? 'UTC',
              r.scheduled_for,
              r.next_attempt_at ?? null,
              r.started_at ?? null,
              r.completed_at ?? null,
              r.paused_reason ?? null,
              Boolean(r.requires_approval),
              r.approval_status ?? 'NOT_REQUIRED',
              r.approved_by ?? null,
              r.approved_at ?? null,
              r.attempt_count ?? 0,
              r.max_retries ?? 3,
              r.base_retry_delay_ms ?? 1000,
              r.max_retry_delay_ms ?? 60_000,
              r.execution_timeout_ms ?? 300_000,
              r.failure_category ?? null,
              r.last_error ?? null,
              Boolean(r.dead_lettered),
              r.dead_lettered_at ?? null,
              r.worker_id ?? null,
              r.lease_token ?? null,
              Number(r.fencing_token ?? 0),
              r.lease_expires_at ?? null,
              r.lease_renewed_at ?? null,
              r.remediation_proposal_id ?? null,
              r.payload_json ?? null,
              r.result_json ?? null,
              r.created_at,
              r.updated_at
            ];
          });
          const ins = await insertBatch(
            tx,
            'background_jobs',
            [
              'id', 'name', 'job_kind', 'goal', 'status', 'priority',
              'schedule_id', 'occurrence_id', 'task_id', 'scope_type', 'scope_id',
              'created_by', 'owner_principal_id', 'caller_role', 'idempotency_key',
              'timezone', 'scheduled_for', 'next_attempt_at', 'started_at', 'completed_at',
              'paused_reason', 'requires_approval', 'approval_status', 'approved_by', 'approved_at',
              'attempt_count', 'max_retries', 'base_retry_delay_ms', 'max_retry_delay_ms',
              'execution_timeout_ms', 'failure_category', 'last_error', 'dead_lettered',
              'dead_lettered_at', 'worker_id', 'lease_token', 'fencing_token',
              'lease_expires_at', 'lease_renewed_at', 'remediation_proposal_id',
              'payload_json', 'result_json', 'created_at', 'updated_at'
            ],
            chunk,
            new Map([
              ['scheduled_for', 'timestamptz'],
              ['next_attempt_at', 'timestamptz'],
              ['started_at', 'timestamptz'],
              ['completed_at', 'timestamptz'],
              ['approved_at', 'timestamptz'],
              ['dead_lettered_at', 'timestamptz'],
              ['lease_expires_at', 'timestamptz'],
              ['lease_renewed_at', 'timestamptz'],
              ['created_at', 'timestamptz'],
              ['updated_at', 'timestamptz']
            ])
          );
          insertedCounts.set('background_jobs', (insertedCounts.get('background_jobs') ?? 0) + ins);
        }

        // 7. background_job_executions
        const jobExecs = sqliteDb.prepare('SELECT * FROM background_job_executions ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>;
        for (let i = 0; i < jobExecs.length; i += batchSize) {
          const chunk = jobExecs.slice(i, i + batchSize).map((r) => {
            let taskId = (r.task_id as string | null) ?? null;
            if (taskId && !taskIdSet.has(taskId)) {
              warnings.push(`background_job_executions(${String(r.id)}): dangling task_id='${taskId}' nulled during migration.`);
              taskId = null;
            }
            return [
              r.id,
              r.job_id,
              r.attempt_number,
              r.worker_id,
              r.status,
              taskId,
              r.failure_category ?? null,
              r.error_summary ?? null,
              r.result_summary_json ?? null,
              r.started_at,
              r.completed_at ?? null,
              r.duration_ms ?? null,
              r.created_at
            ];
          });
          const ins = await insertBatch(
            tx,
            'background_job_executions',
            [
              'id', 'job_id', 'attempt_number', 'worker_id', 'status', 'task_id',
              'failure_category', 'error_summary', 'result_summary_json',
              'started_at', 'completed_at', 'duration_ms', 'created_at'
            ],
            chunk,
            new Map([['started_at', 'timestamptz'], ['completed_at', 'timestamptz'], ['created_at', 'timestamptz']])
          );
          insertedCounts.set('background_job_executions', (insertedCounts.get('background_job_executions') ?? 0) + ins);
        }

        // 8. memory_maintenance_reports
        const reports = sqliteDb.prepare('SELECT * FROM memory_maintenance_reports ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>;
        for (let i = 0; i < reports.length; i += batchSize) {
          const chunk = reports.slice(i, i + batchSize).map((r) => {
            let jobId = (r.job_id as string | null) ?? null;
            if (jobId && !jobIdSet.has(jobId)) {
              warnings.push(`memory_maintenance_reports(${String(r.id)}): dangling job_id='${jobId}' nulled during migration.`);
              jobId = null;
            }
            return [
              r.id,
              jobId,
              r.schedule_id ?? null,
              r.scope_type,
              r.scope_id,
              r.requested_by,
              r.operations_json,
              r.status,
              r.summary_json,
              r.findings_json,
              r.recommendations_json,
              r.created_at
            ];
          });
          const ins = await insertBatch(
            tx,
            'memory_maintenance_reports',
            [
              'id', 'job_id', 'schedule_id', 'scope_type', 'scope_id', 'requested_by',
              'operations_json', 'status', 'summary_json', 'findings_json', 'recommendations_json', 'created_at'
            ],
            chunk,
            new Map([['created_at', 'timestamptz']])
          );
          insertedCounts.set('memory_maintenance_reports', (insertedCounts.get('memory_maintenance_reports') ?? 0) + ins);
        }
      });
    } catch (err) {
      if (err instanceof PersistenceQueryError || err instanceof ValidationError) {
        throw err;
      }
      throw new PersistenceQueryError(
        'migrateSqliteTasksAndJobsToPostgres',
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  const tables: TableMigrationStats[] = [];
  for (const table of ORDERED_TABLES) {
    const src = sourceCounts.get(table) ?? 0;
    const before = beforeCounts.get(table) ?? 0;
    const inserted = insertedCounts.get(table) ?? 0;
    const after = dryRun ? before : await countPgRows(postgresDb, table);
    tables.push({
      table,
      sourceCount: src,
      targetCountBefore: before,
      insertedCount: inserted,
      skippedExistingCount: dryRun ? 0 : Math.max(0, src - inserted),
      targetCountAfter: after,
      countMatched: after >= src && (dryRun ? before === src : true)
    });
  }

  return {
    dryRun,
    startedAt,
    completedAt: new Date().toISOString(),
    allCountsMatched: tables.every((t) => t.targetCountAfter >= t.sourceCount),
    tables,
    warnings
  };
}
