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
  | 'memory_maintenance_reports'
  | 'runtime_event_journal'
  | 'runtime_event_journal_meta'
  | 'memories'
  | 'memory_task_injections'
  | 'memory_embeddings'
  | 'embedding_jobs'
  | 'memory_evidence'
  | 'memory_claims'
  | 'memory_claim_links'
  | 'claim_evidence_associations'
  | 'claim_evidence_verifications'
  | 'audit_events'
  | 'token_usages'
  | 'conversations'
  | 'conversation_messages'
  | 'schedules'
  | 'schedule_occurrences'
  | 'proactive_scan_runs'
  | 'memory_remediation_proposals'
  | 'remediation_approvals'
  | 'memory_remediation_events'
  | 'remediation_approval_policies'
  | 'remediation_policy_events'
  | 'remediation_maintenance_runs';

export interface TableMigrationStats {
  readonly table: MigratedTableName;
  readonly sourceCount: number;
  readonly targetCountBefore: number;
  readonly insertedCount: number;
  readonly skippedExistingCount: number;
  readonly conflictCount?: number;
  readonly targetCountAfter: number;
  readonly countMatched: boolean;
}

export interface MigrationConflict {
  readonly table: MigratedTableName;
  readonly keyOrId: string;
  readonly reason:
    | 'PK_CONTENT_MISMATCH'
    | 'UNIQUE_KEY_CONFLICT'
    | 'INTEGRITY_ERROR'
    | 'LINEAGE_CYCLE';
  readonly detail: string;
}

export interface SqliteToPostgresMigrationOptions {
  /** When true, computes source/target row counts and detects issues without writing to PostgreSQL. */
  readonly dryRun?: boolean;
  /** Number of rows per batched multi-row INSERT inside the migration transaction. Default: 200. */
  readonly batchSize?: number;
  /** When true, throws PersistenceQueryError if any data conflicts are detected. Default: false (reports conflicts without overwriting PG). */
  readonly failOnConflict?: boolean;
}

export interface SqliteToPostgresMigrationReport {
  readonly dryRun: boolean;
  readonly startedAt: string;
  readonly completedAt: string;
  readonly allCountsMatched: boolean;
  readonly tables: readonly TableMigrationStats[];
  readonly warnings: readonly string[];
  readonly conflicts?: readonly MigrationConflict[];
  readonly integrityVerified?: boolean;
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

const ALL_ORDERED_TABLES: readonly MigratedTableName[] = [
  ...ORDERED_TABLES,
  'runtime_event_journal',
  'runtime_event_journal_meta',
  'memories',
  'memory_task_injections',
  'memory_embeddings',
  'embedding_jobs',
  'memory_evidence',
  'memory_claims',
  'memory_claim_links',
  'claim_evidence_associations',
  'claim_evidence_verifications',
  'audit_events',
  'token_usages',
  'conversations',
  'conversation_messages',
  'schedules',
  'schedule_occurrences',
  'proactive_scan_runs',
  'memory_remediation_proposals',
  'remediation_approvals',
  'memory_remediation_events',
  'remediation_approval_policies',
  'remediation_policy_events',
  'remediation_maintenance_runs'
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
  castHints?: ReadonlyMap<string, string>,
  conflictTarget: string = '(id)'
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
    ON CONFLICT ${conflictTarget} DO NOTHING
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
      await postgresDb.withTransaction((tx) =>
        runStage1TableCopy(tx, sqliteDb, batchSize, insertedCounts, warnings, taskIdSet, jobIdSet)
      );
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

async function runStage1TableCopy(
  tx: PostgresQueryClient,
  sqliteDb: DatabaseManager,
  batchSize: number,
  insertedCounts: Map<MigratedTableName, number>,
  warnings: string[],
  taskIdSet: Set<string>,
  jobIdSet: Set<string>
): Promise<void> {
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
}

function toBufferOrNull(val: unknown): Buffer | null {
  if (val instanceof Uint8Array) {
    return Buffer.from(val.buffer, val.byteOffset, val.byteLength);
  }
  if (Buffer.isBuffer(val)) {
    return val;
  }
  return null;
}

/**
 * Full opt-in non-destructive SQLite-to-PostgreSQL migration covering:
 * - Phase 5E.1: tasks, steps, executions, verifications, approvals, jobs, reports
 * - Phase 5E.2: runtime_event_journal (with seq sequence parity), runtime_event_journal_meta
 * - Phase 5E.3: memories (two-pass self-FK ordering + cycle check), memory_task_injections,
 *   memory_embeddings (ByteLength/dim validation), embedding_jobs, memory_evidence (rowid/seq order),
 *   memory_claims, memory_claim_links, claim_evidence_associations, claim_evidence_verifications
 *
 * Detects PK mismatches and unique-constraint collisions instead of silently overwriting PG rows.
 */
export async function migrateSqliteToPostgres(
  sqliteDb: DatabaseManager,
  postgresDb: PostgresDatabaseManager,
  options: SqliteToPostgresMigrationOptions = {}
): Promise<SqliteToPostgresMigrationReport> {
  if (!sqliteDb.isOpen) {
    throw new ValidationError('Source SQLite DatabaseManager must be open.');
  }
  const dryRun = options.dryRun ?? false;
  const failOnConflict = options.failOnConflict ?? false;
  const batchSize = options.batchSize ?? 200;
  if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 1000) {
    throw new ValidationError('Migration batchSize must be an integer between 1 and 1000.');
  }

  const startedAt = new Date().toISOString();
  await postgresDb.initialize();

  const sourceCounts = new Map<MigratedTableName, number>();
  const beforeCounts = new Map<MigratedTableName, number>();
  for (const table of ALL_ORDERED_TABLES) {
    sourceCounts.set(table, countSqliteRows(sqliteDb, table));
    beforeCounts.set(table, await countPgRows(postgresDb, table));
  }

  const warnings: string[] = [];
  const conflicts: MigrationConflict[] = [];
  const conflictCountsByTable = new Map<MigratedTableName, number>();
  const insertedCounts = new Map<MigratedTableName, number>();
  for (const table of ALL_ORDERED_TABLES) {
    insertedCounts.set(table, 0);
    conflictCountsByTable.set(table, 0);
  }
  const addConflict = (c: MigrationConflict): void => {
    conflicts.push(c);
    conflictCountsByTable.set(c.table, (conflictCountsByTable.get(c.table) ?? 0) + 1);
  };

  // Pre-load source datasets once so dryRun and actual execution share identical validation
  const taskIdSet = new Set<string>(
    (sqliteDb.prepare('SELECT id FROM tasks').all() as Array<{ id: string }>).map((r) => r.id)
  );
  const jobIdSet = new Set<string>(
    (sqliteDb.prepare('SELECT id FROM background_jobs').all() as Array<{ id: string }>).map((r) => r.id)
  );

  // Include pre-existing PG task/memory IDs so partial incremental migrations resolve FKs cleanly
  const pgTaskIds = new Set<string>(
    (await postgresDb.query<{ id: string }>('SELECT id FROM tasks')).rows.map((r) => r.id)
  );
  const combinedTaskIdSet = new Set<string>([...taskIdSet, ...pgTaskIds]);

  const sqliteMemories = sqliteDb
    .prepare('SELECT * FROM memories ORDER BY created_at ASC, version ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const sqliteMemoryIds = new Set<string>(sqliteMemories.map((m) => String(m.id)));
  const pgMemoriesRows = (
    await postgresDb.query<{
      id: string;
      scope_type: string;
      scope_id: string;
      key: string;
      content: string;
      status: string;
    }>('SELECT id, scope_type, scope_id, key, content, status FROM memories')
  ).rows;
  const pgMemoryById = new Map(pgMemoriesRows.map((m) => [m.id, m]));
  const pgActiveMemoryKeyToId = new Map<string, string>();
  const combinedMemoryIds = new Set<string>(sqliteMemoryIds);
  for (const pm of pgMemoriesRows) {
    combinedMemoryIds.add(pm.id);
    if (pm.status === 'ACTIVE') {
      pgActiveMemoryKeyToId.set(`${pm.scope_type}\u0000${pm.scope_id}\u0000${pm.key}`, pm.id);
    }
  }

  // Detect lineage cycles in SQLite supersedes_id chain
  const supersedesMap = new Map<string, string>();
  for (const m of sqliteMemories) {
    if (m.supersedes_id) {
      supersedesMap.set(String(m.id), String(m.supersedes_id));
    }
  }
  const cycleBrokenIds = new Set<string>();
  for (const id of supersedesMap.keys()) {
    const visited = new Set<string>([id]);
    let cur = supersedesMap.get(id);
    while (cur) {
      if (visited.has(cur)) {
        addConflict({
          table: 'memories',
          keyOrId: id,
          reason: 'LINEAGE_CYCLE',
          detail: `supersedes_id cycle detected involving memory '${id}' and '${cur}'.`
        });
        cycleBrokenIds.add(id);
        break;
      }
      visited.add(cur);
      cur = supersedesMap.get(cur);
    }
  }

  const eligibleMemories: Array<Record<string, unknown>> = [];
  for (const m of sqliteMemories) {
    const id = String(m.id);
    const existing = pgMemoryById.get(id);
    if (existing) {
      if (
        existing.content !== String(m.content) ||
        existing.status !== String(m.status) ||
        existing.key !== String(m.key) ||
        existing.scope_type !== String(m.scope_type) ||
        existing.scope_id !== String(m.scope_id)
      ) {
        addConflict({
          table: 'memories',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL memory '${id}' already exists with different content/status/key; skipped without overwrite.`
        });
      }
      continue;
    }
    if (String(m.status) === 'ACTIVE') {
      const activeSlotKey = `${String(m.scope_type)}\u0000${String(m.scope_id)}\u0000${String(m.key)}`;
      const holderId = pgActiveMemoryKeyToId.get(activeSlotKey);
      if (holderId && holderId !== id) {
        addConflict({
          table: 'memories',
          keyOrId: id,
          reason: 'UNIQUE_KEY_CONFLICT',
          detail: `PostgreSQL already has ACTIVE memory '${holderId}' for (${String(m.scope_type)}, ${String(m.scope_id)}, ${String(m.key)}); skipped '${id}'.`
        });
        continue;
      }
      pgActiveMemoryKeyToId.set(activeSlotKey, id);
    }
    eligibleMemories.push(m);
  }

  // Event journal pre-check
  const sqliteEvents = sqliteDb
    .prepare('SELECT * FROM runtime_event_journal ORDER BY seq ASC')
    .all() as Array<Record<string, unknown>>;
  const pgEventsRows = (
    await postgresDb.query<{
      seq: string | number;
      event_type: string;
      scope_type: string;
      scope_id: string;
      payload_json: string;
    }>('SELECT seq, event_type, scope_type, scope_id, payload_json FROM runtime_event_journal')
  ).rows;
  const pgEventBySeq = new Map<number, (typeof pgEventsRows)[number]>(
    pgEventsRows.map((r) => [Number(r.seq), r])
  );
  const eligibleEvents: Array<Record<string, unknown>> = [];
  for (const ev of sqliteEvents) {
    const seq = Number(ev.seq);
    const existing = pgEventBySeq.get(seq);
    if (existing) {
      if (
        existing.event_type !== String(ev.event_type) ||
        existing.scope_type !== String(ev.scope_type) ||
        existing.scope_id !== String(ev.scope_id) ||
        existing.payload_json !== String(ev.payload_json)
      ) {
        addConflict({
          table: 'runtime_event_journal',
          keyOrId: `seq=${seq}`,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL runtime_event_journal seq=${seq} differs from SQLite; skipped without overwrite.`
        });
      }
      continue;
    }
    eligibleEvents.push(ev);
  }

  const sqliteEventMeta = sqliteDb
    .prepare('SELECT * FROM runtime_event_journal_meta ORDER BY key ASC')
    .all() as Array<Record<string, unknown>>;
  const pgEventMetaRows = (
    await postgresDb.query<{ key: string; value: string }>(
      'SELECT key, value FROM runtime_event_journal_meta'
    )
  ).rows;
  const pgEventMetaByKey = new Map(pgEventMetaRows.map((r) => [r.key, r.value]));
  const eligibleEventMeta: Array<Record<string, unknown>> = [];
  for (const meta of sqliteEventMeta) {
    const key = String(meta.key);
    const val = String(meta.value);
    const existingVal = pgEventMetaByKey.get(key);
    if (existingVal !== undefined) {
      if (existingVal !== val) {
        addConflict({
          table: 'runtime_event_journal_meta',
          keyOrId: key,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL meta '${key}' is '${existingVal}' vs SQLite '${val}'; preserved existing PG value.`
        });
      }
      continue;
    }
    eligibleEventMeta.push(meta);
  }

  // Evidence pre-check
  const sqliteEvidence = sqliteDb
    .prepare('SELECT * FROM memory_evidence ORDER BY created_at ASC, rowid ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgEvidenceRows = (
    await postgresDb.query<{
      id: string;
      memory_id: string;
      snippet_hash: string;
      relationship: string;
    }>('SELECT id, memory_id, snippet_hash, relationship FROM memory_evidence')
  ).rows;
  const pgEvidenceById = new Map(pgEvidenceRows.map((r) => [r.id, r]));
  const pgEvidenceDedupToId = new Map<string, string>(
    pgEvidenceRows.map((r) => [`${r.memory_id}\u0000${r.snippet_hash}\u0000${r.relationship}`, r.id])
  );
  const eligibleEvidence: Array<Record<string, unknown>> = [];
  const combinedEvidenceIds = new Set<string>(pgEvidenceRows.map((r) => r.id));
  for (const r of sqliteEvidence) {
    const id = String(r.id);
    const memoryId = String(r.memory_id);
    const snippetHash = String(r.snippet_hash ?? '');
    const rel = String(r.relationship);
    if (!snippetHash) {
      addConflict({
        table: 'memory_evidence',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `SQLite memory_evidence '${id}' has empty snippet_hash.`
      });
      continue;
    }
    if (!combinedMemoryIds.has(memoryId)) {
      addConflict({
        table: 'memory_evidence',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `SQLite memory_evidence '${id}' references missing memory_id '${memoryId}'.`
      });
      continue;
    }
    const existing = pgEvidenceById.get(id);
    if (existing) {
      if (
        existing.memory_id !== memoryId ||
        existing.snippet_hash !== snippetHash ||
        existing.relationship !== rel
      ) {
        addConflict({
          table: 'memory_evidence',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL memory_evidence '${id}' differs from SQLite; skipped without overwrite.`
        });
      }
      continue;
    }
    const dedupKey = `${memoryId}\u0000${snippetHash}\u0000${rel}`;
    const holderId = pgEvidenceDedupToId.get(dedupKey);
    if (holderId && holderId !== id) {
      addConflict({
        table: 'memory_evidence',
        keyOrId: id,
        reason: 'UNIQUE_KEY_CONFLICT',
        detail: `PostgreSQL memory_evidence '${holderId}' already owns (${memoryId}, ${snippetHash}, ${rel}).`
      });
      continue;
    }
    pgEvidenceDedupToId.set(dedupKey, id);
    combinedEvidenceIds.add(id);
    eligibleEvidence.push(r);
  }

  // Claims pre-check
  const sqliteClaims = sqliteDb
    .prepare('SELECT * FROM memory_claims ORDER BY created_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgClaimsRows = (
    await postgresDb.query<{
      id: string;
      scope_type: string;
      scope_id: string;
      claim_hash: string;
    }>('SELECT id, scope_type, scope_id, claim_hash FROM memory_claims')
  ).rows;
  const pgClaimById = new Map(pgClaimsRows.map((r) => [r.id, r]));
  const pgClaimScopeHashToId = new Map<string, string>(
    pgClaimsRows.map((r) => [`${r.scope_type}\u0000${r.scope_id}\u0000${r.claim_hash}`, r.id])
  );
  const eligibleClaims: Array<Record<string, unknown>> = [];
  const combinedClaimIds = new Set<string>(pgClaimsRows.map((r) => r.id));
  for (const r of sqliteClaims) {
    const id = String(r.id);
    const scopeType = String(r.scope_type);
    const scopeId = String(r.scope_id);
    const claimHash = String(r.claim_hash ?? '');
    if (!claimHash) {
      addConflict({
        table: 'memory_claims',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `SQLite memory_claims '${id}' has empty claim_hash.`
      });
      continue;
    }
    const existing = pgClaimById.get(id);
    if (existing) {
      if (
        existing.scope_type !== scopeType ||
        existing.scope_id !== scopeId ||
        existing.claim_hash !== claimHash
      ) {
        addConflict({
          table: 'memory_claims',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL memory_claims '${id}' differs from SQLite; skipped without overwrite.`
        });
      }
      continue;
    }
    const scopeHashKey = `${scopeType}\u0000${scopeId}\u0000${claimHash}`;
    const holderId = pgClaimScopeHashToId.get(scopeHashKey);
    if (holderId && holderId !== id) {
      addConflict({
        table: 'memory_claims',
        keyOrId: id,
        reason: 'UNIQUE_KEY_CONFLICT',
        detail: `PostgreSQL memory_claims '${holderId}' already owns (${scopeType}, ${scopeId}, ${claimHash}).`
      });
      continue;
    }
    pgClaimScopeHashToId.set(scopeHashKey, id);
    combinedClaimIds.add(id);
    eligibleClaims.push(r);
  }

  // Embeddings pre-check
  const sqliteEmbeddings = sqliteDb
    .prepare('SELECT * FROM memory_embeddings ORDER BY created_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgEmbeddingRows = (
    await postgresDb.query<{
      id: string;
      memory_id: string;
      model_id: string;
      model_revision: string;
      dimensions: number;
    }>('SELECT id, memory_id, model_id, model_revision, dimensions FROM memory_embeddings')
  ).rows;
  const pgEmbById = new Map(pgEmbeddingRows.map((r) => [r.id, r]));
  const pgEmbModelToId = new Map<string, string>(
    pgEmbeddingRows.map((r) => [`${r.memory_id}\u0000${r.model_id}\u0000${r.model_revision}`, r.id])
  );
  const eligibleEmbeddings: Array<{ row: Record<string, unknown>; buffer: Buffer }> = [];
  for (const r of sqliteEmbeddings) {
    const id = String(r.id);
    const memoryId = String(r.memory_id);
    const dims = Number(r.dimensions);
    const buf = toBufferOrNull(r.embedding);
    if (!buf || dims <= 0 || buf.byteLength !== dims * 4) {
      addConflict({
        table: 'memory_embeddings',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `Embedding '${id}' byteLength (${buf?.byteLength ?? 0}) does not match dimensions (${dims}) * 4.`
      });
      continue;
    }
    if (!combinedMemoryIds.has(memoryId)) {
      addConflict({
        table: 'memory_embeddings',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `Embedding '${id}' references missing memory_id '${memoryId}'.`
      });
      continue;
    }
    const existing = pgEmbById.get(id);
    if (existing) {
      if (existing.memory_id !== memoryId || existing.dimensions !== dims) {
        addConflict({
          table: 'memory_embeddings',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL memory_embeddings '${id}' differs from SQLite; skipped.`
        });
      }
      continue;
    }
    const modelKey = `${memoryId}\u0000${String(r.model_id)}\u0000${String(r.model_revision ?? 'main')}`;
    const holderId = pgEmbModelToId.get(modelKey);
    if (holderId && holderId !== id) {
      addConflict({
        table: 'memory_embeddings',
        keyOrId: id,
        reason: 'UNIQUE_KEY_CONFLICT',
        detail: `PostgreSQL memory_embeddings '${holderId}' already exists for (${memoryId}, ${String(r.model_id)}).`
      });
      continue;
    }
    pgEmbModelToId.set(modelKey, id);
    eligibleEmbeddings.push({ row: r, buffer: buf });
  }

  // Verifications pre-check
  const sqliteVerifs = sqliteDb
    .prepare('SELECT * FROM claim_evidence_verifications ORDER BY created_at ASC, rowid ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgVerifRows = (
    await postgresDb.query<{
      id: string;
      claim_id: string;
      evidence_id: string;
      verifier_id: string;
      verifier_version: string;
      prompt_policy_hash: string;
      assumptions_hash: string;
      status: string;
    }>(
      'SELECT id, claim_id, evidence_id, verifier_id, verifier_version, prompt_policy_hash, assumptions_hash, status FROM claim_evidence_verifications'
    )
  ).rows;
  const pgVerifById = new Map(pgVerifRows.map((r) => [r.id, r]));
  const pgVerifCurrentKeyToId = new Map<string, string>();
  for (const pv of pgVerifRows) {
    if (pv.status === 'CURRENT') {
      pgVerifCurrentKeyToId.set(
        `${pv.claim_id}\u0000${pv.evidence_id}\u0000${pv.verifier_id}\u0000${pv.verifier_version}\u0000${pv.prompt_policy_hash}\u0000${pv.assumptions_hash}`,
        pv.id
      );
    }
  }
  const eligibleVerifs: Array<Record<string, unknown>> = [];
  for (const r of sqliteVerifs) {
    const id = String(r.id);
    const claimId = String(r.claim_id);
    const evidenceId = String(r.evidence_id);
    if (!combinedClaimIds.has(claimId) || !combinedEvidenceIds.has(evidenceId)) {
      addConflict({
        table: 'claim_evidence_verifications',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `Verification '${id}' references missing claim '${claimId}' or evidence '${evidenceId}'.`
      });
      continue;
    }
    const existing = pgVerifById.get(id);
    if (existing) {
      if (existing.status !== String(r.status)) {
        addConflict({
          table: 'claim_evidence_verifications',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL verification '${id}' status '${existing.status}' differs from SQLite '${String(r.status)}'.`
        });
      }
      continue;
    }
    if (String(r.status) === 'CURRENT') {
      const k = `${claimId}\u0000${evidenceId}\u0000${String(r.verifier_id)}\u0000${String(r.verifier_version)}\u0000${String(r.prompt_policy_hash)}\u0000${String(r.assumptions_hash ?? '')}`;
      const holderId = pgVerifCurrentKeyToId.get(k);
      if (holderId && holderId !== id) {
        addConflict({
          table: 'claim_evidence_verifications',
          keyOrId: id,
          reason: 'UNIQUE_KEY_CONFLICT',
          detail: `PostgreSQL verification '${holderId}' already occupies CURRENT dedup slot for claim '${claimId}', evidence '${evidenceId}'.`
        });
        continue;
      }
      pgVerifCurrentKeyToId.set(k, id);
    }
    eligibleVerifs.push(r);
  }

  // Stage 4 (Phase 5E.4): audit_events, token_usages, conversations, conversation_messages,
  // schedules, schedule_occurrences, proactive_scan_runs, memory_remediation_proposals,
  // remediation_approvals, memory_remediation_events, remediation_approval_policies,
  // remediation_policy_events, remediation_maintenance_runs.
  const stage4Plan = await prepareStage4Migration({
    sqliteDb,
    postgresDb,
    combinedTaskIdSet,
    combinedMemoryIds,
    jobIdSet,
    warnings,
    addConflict
  });

  if (failOnConflict && conflicts.length > 0) {
    throw new PersistenceQueryError(
      'migrateSqliteToPostgres',
      `Detected ${conflicts.length} conflict(s) against existing PostgreSQL rows; aborting without overwriting: ${conflicts[0]!.table}(${conflicts[0]!.keyOrId}) ${conflicts[0]!.detail}`
    );
  }

  if (!dryRun) {
    try {
      await postgresDb.withTransaction(async (tx) => {
        // Stage 1 (Phase 5E.1): tasks, steps, executions, verifications, approvals, jobs, reports
        await runStage1TableCopy(tx, sqliteDb, batchSize, insertedCounts, warnings, taskIdSet, jobIdSet);

        // Stage 2 (Phase 5E.2): runtime_event_journal + meta + sequence parity
        for (let i = 0; i < eligibleEvents.length; i += batchSize) {
          const chunk = eligibleEvents.slice(i, i + batchSize).map((r) => [
            Number(r.seq),
            Number(r.schema_version ?? 1),
            r.event_type,
            r.scope_type,
            r.scope_id,
            r.task_id ?? null,
            r.schedule_id ?? null,
            r.payload_json,
            r.timestamp
          ]);
          const ins = await insertBatch(
            tx,
            'runtime_event_journal',
            ['seq', 'schema_version', 'event_type', 'scope_type', 'scope_id', 'task_id', 'schedule_id', 'payload_json', 'timestamp'],
            chunk,
            new Map([['timestamp', 'timestamptz']]),
            '(seq)'
          );
          insertedCounts.set('runtime_event_journal', (insertedCounts.get('runtime_event_journal') ?? 0) + ins);
        }

        for (let i = 0; i < eligibleEventMeta.length; i += batchSize) {
          const chunk = eligibleEventMeta.slice(i, i + batchSize).map((r) => [
            r.key,
            r.value,
            r.updated_at
          ]);
          const ins = await insertBatch(
            tx,
            'runtime_event_journal_meta',
            ['key', 'value', 'updated_at'],
            chunk,
            new Map([['updated_at', 'timestamptz']]),
            '(key)'
          );
          insertedCounts.set('runtime_event_journal_meta', (insertedCounts.get('runtime_event_journal_meta') ?? 0) + ins);
        }

        const seqMaxRes = await tx.query<{ max_seq: string | number | null }>(
          'SELECT MAX(seq)::bigint AS max_seq FROM runtime_event_journal'
        );
        const prunedMetaRes = await tx.query<{ value: string }>(
          "SELECT value FROM runtime_event_journal_meta WHERE key = 'highest_pruned_seq'"
        );
        const maxJournalSeq = Math.max(
          Number(seqMaxRes.rows[0]?.max_seq ?? 0),
          Number(prunedMetaRes.rows[0]?.value ?? 0) || 0
        );
        if (maxJournalSeq > 0) {
          await tx.query(
            "SELECT setval(pg_get_serial_sequence('runtime_event_journal', 'seq'), $1::bigint, true)",
            [maxJournalSeq]
          );
        }

        // Stage 3 (Phase 5E.3): memories (Pass 1 insert without self-FKs, Pass 2 set supersedes_id / superseded_by)
        const pendingLineageUpdates: Array<{ id: string; supersedesId: string | null; supersededBy: string | null }> = [];
        for (let i = 0; i < eligibleMemories.length; i += batchSize) {
          const chunk = eligibleMemories.slice(i, i + batchSize).map((r) => {
            const id = String(r.id);
            let supId = r.supersedes_id ? String(r.supersedes_id) : null;
            let supBy = r.superseded_by ? String(r.superseded_by) : null;
            if (cycleBrokenIds.has(id)) {
              supId = null;
            }
            if (supId && !combinedMemoryIds.has(supId)) {
              warnings.push(`memories(${id}): dangling supersedes_id='${supId}' nulled during migration.`);
              supId = null;
            }
            if (supBy && !combinedMemoryIds.has(supBy)) {
              warnings.push(`memories(${id}): dangling superseded_by='${supBy}' nulled during migration.`);
              supBy = null;
            }
            if (supId || supBy) {
              pendingLineageUpdates.push({ id, supersedesId: supId, supersededBy: supBy });
            }
            return [
              id,
              r.category,
              r.scope_type,
              r.scope_id,
              r.key,
              r.content,
              r.status ?? 'ACTIVE',
              r.priority ?? 50,
              r.tags_json ?? '[]',
              r.metadata_json ?? '{}',
              r.version ?? 1,
              null,
              null,
              r.created_at,
              r.updated_at,
              r.last_accessed_at ?? null,
              r.access_count ?? 0
            ];
          });
          const ins = await insertBatch(
            tx,
            'memories',
            [
              'id', 'category', 'scope_type', 'scope_id', 'key', 'content', 'status', 'priority',
              'tags_json', 'metadata_json', 'version', 'supersedes_id', 'superseded_by',
              'created_at', 'updated_at', 'last_accessed_at', 'access_count'
            ],
            chunk,
            new Map([['created_at', 'timestamptz'], ['updated_at', 'timestamptz'], ['last_accessed_at', 'timestamptz']])
          );
          insertedCounts.set('memories', (insertedCounts.get('memories') ?? 0) + ins);
        }

        // Pass 2: bind self-FK lineage links after all rows exist
        for (const upd of pendingLineageUpdates) {
          await tx.query(
            `UPDATE memories
             SET supersedes_id = COALESCE($2, supersedes_id),
                 superseded_by = COALESCE($3, superseded_by)
             WHERE id = $1`,
            [upd.id, upd.supersedesId, upd.supersededBy]
          );
        }

        // memory_task_injections
        const injections = sqliteDb
          .prepare('SELECT * FROM memory_task_injections ORDER BY injected_at ASC, id ASC')
          .all() as Array<Record<string, unknown>>;
        const eligibleInjections: unknown[][] = [];
        for (const r of injections) {
          const id = String(r.id);
          const taskId = String(r.task_id);
          if (!combinedTaskIdSet.has(taskId)) {
            addConflict({
              table: 'memory_task_injections',
              keyOrId: id,
              reason: 'INTEGRITY_ERROR',
              detail: `memory_task_injections '${id}' references missing task_id '${taskId}'.`
            });
            continue;
          }
          let memId = r.memory_id ? String(r.memory_id) : null;
          if (memId && !combinedMemoryIds.has(memId)) {
            warnings.push(`memory_task_injections(${id}): dangling memory_id='${memId}' nulled during migration.`);
            memId = null;
          }
          eligibleInjections.push([id, taskId, memId, r.char_count, r.estimated_tokens, r.injected_at]);
        }
        for (let i = 0; i < eligibleInjections.length; i += batchSize) {
          const ins = await insertBatch(
            tx,
            'memory_task_injections',
            ['id', 'task_id', 'memory_id', 'char_count', 'estimated_tokens', 'injected_at'],
            eligibleInjections.slice(i, i + batchSize),
            new Map([['injected_at', 'timestamptz']])
          );
          insertedCounts.set('memory_task_injections', (insertedCounts.get('memory_task_injections') ?? 0) + ins);
        }

        // memory_embeddings
        for (let i = 0; i < eligibleEmbeddings.length; i += batchSize) {
          const chunk = eligibleEmbeddings.slice(i, i + batchSize).map(({ row, buffer }) => [
            row.id,
            row.memory_id,
            row.model_id,
            row.model_revision ?? 'main',
            row.dimensions,
            buffer,
            row.created_at,
            row.updated_at
          ]);
          const ins = await insertBatch(
            tx,
            'memory_embeddings',
            ['id', 'memory_id', 'model_id', 'model_revision', 'dimensions', 'embedding', 'created_at', 'updated_at'],
            chunk,
            new Map([['created_at', 'timestamptz'], ['updated_at', 'timestamptz']])
          );
          insertedCounts.set('memory_embeddings', (insertedCounts.get('memory_embeddings') ?? 0) + ins);
        }

        // embedding_jobs
        const sqliteEmbJobs = sqliteDb
          .prepare('SELECT * FROM embedding_jobs ORDER BY created_at ASC, id ASC')
          .all() as Array<Record<string, unknown>>;
        const pgEmbJobs = (
          await tx.query<{ id: string; memory_id: string; model_id: string; model_revision: string; status: string }>(
            'SELECT id, memory_id, model_id, model_revision, status FROM embedding_jobs'
          )
        ).rows;
        const pgEmbJobById = new Set(pgEmbJobs.map((r) => r.id));
        const pgPendingJobKeyToId = new Map<string, string>();
        for (const r of pgEmbJobs) {
          if (r.status === 'PENDING') {
            pgPendingJobKeyToId.set(`${r.memory_id}\u0000${r.model_id}\u0000${r.model_revision}`, r.id);
          }
        }
        const eligibleEmbJobs: unknown[][] = [];
        for (const r of sqliteEmbJobs) {
          const id = String(r.id);
          const memoryId = String(r.memory_id);
          if (!combinedMemoryIds.has(memoryId)) {
            addConflict({
              table: 'embedding_jobs',
              keyOrId: id,
              reason: 'INTEGRITY_ERROR',
              detail: `embedding_jobs '${id}' references missing memory_id '${memoryId}'.`
            });
            continue;
          }
          if (pgEmbJobById.has(id)) continue;
          const pendingKey = `${memoryId}\u0000${String(r.model_id)}\u0000${String(r.model_revision ?? 'main')}`;
          if (String(r.status) === 'PENDING') {
            const holder = pgPendingJobKeyToId.get(pendingKey);
            if (holder && holder !== id) {
              addConflict({
                table: 'embedding_jobs',
                keyOrId: id,
                reason: 'UNIQUE_KEY_CONFLICT',
                detail: `PostgreSQL already has PENDING embedding job '${holder}' for (${memoryId}, ${String(r.model_id)}).`
              });
              continue;
            }
            pgPendingJobKeyToId.set(pendingKey, id);
          }
          eligibleEmbJobs.push([
            id,
            memoryId,
            r.scope_type,
            r.scope_id,
            r.model_id,
            r.model_revision ?? 'main',
            r.status ?? 'PENDING',
            r.attempt_count ?? 0,
            r.max_attempts ?? 5,
            r.scheduled_at,
            r.last_error ?? null,
            r.created_at,
            r.updated_at
          ]);
        }
        for (let i = 0; i < eligibleEmbJobs.length; i += batchSize) {
          const ins = await insertBatch(
            tx,
            'embedding_jobs',
            [
              'id', 'memory_id', 'scope_type', 'scope_id', 'model_id', 'model_revision',
              'status', 'attempt_count', 'max_attempts', 'scheduled_at', 'last_error',
              'created_at', 'updated_at'
            ],
            eligibleEmbJobs.slice(i, i + batchSize),
            new Map([['scheduled_at', 'timestamptz'], ['created_at', 'timestamptz'], ['updated_at', 'timestamptz']])
          );
          insertedCounts.set('embedding_jobs', (insertedCounts.get('embedding_jobs') ?? 0) + ins);
        }

        // memory_evidence (preserve ordered seq identity)
        for (let i = 0; i < eligibleEvidence.length; i += batchSize) {
          const chunk = eligibleEvidence.slice(i, i + batchSize).map((r) => [
            r.id,
            r.memory_id,
            r.source_type,
            r.source_url ?? null,
            r.source_domain ?? null,
            r.source_title ?? null,
            r.snippet ?? null,
            r.snippet_hash,
            r.relationship,
            r.task_id,
            r.agent_id,
            r.created_at
          ]);
          const ins = await insertBatch(
            tx,
            'memory_evidence',
            [
              'id', 'memory_id', 'source_type', 'source_url', 'source_domain', 'source_title',
              'snippet', 'snippet_hash', 'relationship', 'task_id', 'agent_id', 'created_at'
            ],
            chunk,
            new Map([['created_at', 'timestamptz']])
          );
          insertedCounts.set('memory_evidence', (insertedCounts.get('memory_evidence') ?? 0) + ins);
        }
        const evSeqMax = await tx.query<{ max_seq: string | number | null }>(
          'SELECT MAX(seq)::bigint AS max_seq FROM memory_evidence'
        );
        if (Number(evSeqMax.rows[0]?.max_seq ?? 0) > 0) {
          await tx.query(
            "SELECT setval(pg_get_serial_sequence('memory_evidence', 'seq'), $1::bigint, true)",
            [Number(evSeqMax.rows[0]!.max_seq)]
          );
        }

        // memory_claims
        for (let i = 0; i < eligibleClaims.length; i += batchSize) {
          const chunk = eligibleClaims.slice(i, i + batchSize).map((r) => {
            let memId = r.memory_id ? String(r.memory_id) : null;
            if (memId && !combinedMemoryIds.has(memId)) {
              warnings.push(`memory_claims(${String(r.id)}): dangling memory_id='${memId}' nulled during migration.`);
              memId = null;
            }
            return [
              r.id,
              memId,
              r.scope_type,
              r.scope_id,
              r.original_text,
              r.canonical_text,
              r.claim_hash,
              r.subject ?? null,
              r.predicate ?? null,
              r.qualifier ?? null,
              r.task_id,
              r.created_at
            ];
          });
          const ins = await insertBatch(
            tx,
            'memory_claims',
            [
              'id', 'memory_id', 'scope_type', 'scope_id', 'original_text', 'canonical_text',
              'claim_hash', 'subject', 'predicate', 'qualifier', 'task_id', 'created_at'
            ],
            chunk,
            new Map([['created_at', 'timestamptz']])
          );
          insertedCounts.set('memory_claims', (insertedCounts.get('memory_claims') ?? 0) + ins);
        }

        // memory_claim_links
        const sqliteLinks = sqliteDb
          .prepare('SELECT * FROM memory_claim_links ORDER BY created_at ASC, memory_id ASC, claim_id ASC')
          .all() as Array<Record<string, unknown>>;
        const pgLinkRows = (
          await tx.query<{ memory_id: string; claim_id: string; status: string }>(
            'SELECT memory_id, claim_id, status FROM memory_claim_links'
          )
        ).rows;
        const pgLinkStatus = new Map(pgLinkRows.map((r) => [`${r.memory_id}\u0000${r.claim_id}`, r.status]));
        const eligibleLinks: unknown[][] = [];
        for (const r of sqliteLinks) {
          const memId = String(r.memory_id);
          const claimId = String(r.claim_id);
          if (!combinedMemoryIds.has(memId) || !combinedClaimIds.has(claimId)) {
            addConflict({
              table: 'memory_claim_links',
              keyOrId: `${memId}:${claimId}`,
              reason: 'INTEGRITY_ERROR',
              detail: `memory_claim_links references missing memory '${memId}' or claim '${claimId}'.`
            });
            continue;
          }
          const k = `${memId}\u0000${claimId}`;
          const existingStatus = pgLinkStatus.get(k);
          if (existingStatus !== undefined) {
            if (existingStatus !== String(r.status ?? 'ACTIVE')) {
              addConflict({
                table: 'memory_claim_links',
                keyOrId: `${memId}:${claimId}`,
                reason: 'PK_CONTENT_MISMATCH',
                detail: `PostgreSQL link (${memId}, ${claimId}) status '${existingStatus}' differs from SQLite '${String(r.status)}'.`
              });
            }
            continue;
          }
          eligibleLinks.push([
            memId,
            claimId,
            r.scope_type,
            r.scope_id,
            r.status ?? 'ACTIVE',
            r.invalidated_at ?? null,
            r.invalidation_reason ?? null,
            r.created_at
          ]);
        }
        for (let i = 0; i < eligibleLinks.length; i += batchSize) {
          const ins = await insertBatch(
            tx,
            'memory_claim_links',
            ['memory_id', 'claim_id', 'scope_type', 'scope_id', 'status', 'invalidated_at', 'invalidation_reason', 'created_at'],
            eligibleLinks.slice(i, i + batchSize),
            new Map([['invalidated_at', 'timestamptz'], ['created_at', 'timestamptz']]),
            '(memory_id, claim_id)'
          );
          insertedCounts.set('memory_claim_links', (insertedCounts.get('memory_claim_links') ?? 0) + ins);
        }

        // claim_evidence_associations
        const sqliteAssocs = sqliteDb
          .prepare('SELECT * FROM claim_evidence_associations ORDER BY created_at ASC, id ASC')
          .all() as Array<Record<string, unknown>>;
        const pgAssocRows = (
          await tx.query<{ id: string; claim_id: string; evidence_id: string; status: string; relationship: string }>(
            'SELECT id, claim_id, evidence_id, status, relationship FROM claim_evidence_associations'
          )
        ).rows;
        const pgAssocById = new Map(pgAssocRows.map((r) => [r.id, r]));
        const pgActiveAssocKeyToId = new Map<string, string>();
        for (const r of pgAssocRows) {
          if (r.status === 'ACTIVE') {
            pgActiveAssocKeyToId.set(`${r.claim_id}\u0000${r.evidence_id}`, r.id);
          }
        }
        const eligibleAssocs: unknown[][] = [];
        for (const r of sqliteAssocs) {
          const id = String(r.id);
          const claimId = String(r.claim_id);
          const evidenceId = String(r.evidence_id);
          const memoryId = String(r.memory_id);
          if (!combinedClaimIds.has(claimId) || !combinedEvidenceIds.has(evidenceId) || !combinedMemoryIds.has(memoryId)) {
            addConflict({
              table: 'claim_evidence_associations',
              keyOrId: id,
              reason: 'INTEGRITY_ERROR',
              detail: `Association '${id}' references missing claim '${claimId}', evidence '${evidenceId}', or memory '${memoryId}'.`
            });
            continue;
          }
          const existing = pgAssocById.get(id);
          if (existing) {
            if (existing.status !== String(r.status ?? 'ACTIVE') || existing.relationship !== String(r.relationship)) {
              addConflict({
                table: 'claim_evidence_associations',
                keyOrId: id,
                reason: 'PK_CONTENT_MISMATCH',
                detail: `PostgreSQL association '${id}' differs from SQLite; skipped without overwrite.`
              });
            }
            continue;
          }
          if (String(r.status ?? 'ACTIVE') === 'ACTIVE') {
            const activeKey = `${claimId}\u0000${evidenceId}`;
            const holder = pgActiveAssocKeyToId.get(activeKey);
            if (holder && holder !== id) {
              addConflict({
                table: 'claim_evidence_associations',
                keyOrId: id,
                reason: 'UNIQUE_KEY_CONFLICT',
                detail: `PostgreSQL already has ACTIVE association '${holder}' for (${claimId}, ${evidenceId}).`
              });
              continue;
            }
            pgActiveAssocKeyToId.set(activeKey, id);
          }
          eligibleAssocs.push([
            id,
            claimId,
            evidenceId,
            memoryId,
            r.scope_type,
            r.scope_id,
            r.relationship,
            r.status ?? 'ACTIVE',
            r.invalidated_at ?? null,
            r.invalidation_reason ?? null,
            r.created_at
          ]);
        }
        for (let i = 0; i < eligibleAssocs.length; i += batchSize) {
          const ins = await insertBatch(
            tx,
            'claim_evidence_associations',
            ['id', 'claim_id', 'evidence_id', 'memory_id', 'scope_type', 'scope_id', 'relationship', 'status', 'invalidated_at', 'invalidation_reason', 'created_at'],
            eligibleAssocs.slice(i, i + batchSize),
            new Map([['invalidated_at', 'timestamptz'], ['created_at', 'timestamptz']])
          );
          insertedCounts.set('claim_evidence_associations', (insertedCounts.get('claim_evidence_associations') ?? 0) + ins);
        }

        // claim_evidence_verifications (preserve ordered seq identity)
        for (let i = 0; i < eligibleVerifs.length; i += batchSize) {
          const chunk = eligibleVerifs.slice(i, i + batchSize).map((r) => [
            r.id,
            r.claim_id,
            r.evidence_id,
            r.scope_type,
            r.scope_id,
            r.proposed_relationship,
            r.verification_outcome,
            r.verifier_id,
            r.verifier_version,
            r.prompt_policy_version,
            r.prompt_policy_hash,
            r.assumptions_hash ?? '',
            r.assumptions_json ?? '[]',
            r.confidence ?? null,
            r.explanation,
            Boolean(r.review_recommended),
            r.status ?? 'CURRENT',
            r.stale_at ?? null,
            r.stale_reason ?? null,
            r.task_id ?? null,
            r.created_at
          ]);
          const ins = await insertBatch(
            tx,
            'claim_evidence_verifications',
            [
              'id', 'claim_id', 'evidence_id', 'scope_type', 'scope_id',
              'proposed_relationship', 'verification_outcome',
              'verifier_id', 'verifier_version', 'prompt_policy_version', 'prompt_policy_hash',
              'assumptions_hash', 'assumptions_json', 'confidence', 'explanation', 'review_recommended',
              'status', 'stale_at', 'stale_reason', 'task_id', 'created_at'
            ],
            chunk,
            new Map([['stale_at', 'timestamptz'], ['created_at', 'timestamptz']])
          );
          insertedCounts.set('claim_evidence_verifications', (insertedCounts.get('claim_evidence_verifications') ?? 0) + ins);
        }
        const verifSeqMax = await tx.query<{ max_seq: string | number | null }>(
          'SELECT MAX(seq)::bigint AS max_seq FROM claim_evidence_verifications'
        );
        if (Number(verifSeqMax.rows[0]?.max_seq ?? 0) > 0) {
          await tx.query(
            "SELECT setval(pg_get_serial_sequence('claim_evidence_verifications', 'seq'), $1::bigint, true)",
            [Number(verifSeqMax.rows[0]!.max_seq)]
          );
        }

        // Stage 4 (Phase 5E.4): remaining shared tables
        await runStage4TableCopy(tx, batchSize, stage4Plan, insertedCounts, warnings);
      });
    } catch (err) {
      if (err instanceof PersistenceQueryError || err instanceof ValidationError) {
        throw err;
      }
      throw new PersistenceQueryError(
        'migrateSqliteToPostgres',
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  const tables: TableMigrationStats[] = [];
  for (const table of ALL_ORDERED_TABLES) {
    const src = sourceCounts.get(table) ?? 0;
    const before = beforeCounts.get(table) ?? 0;
    const inserted = insertedCounts.get(table) ?? 0;
    const conflictCount = conflictCountsByTable.get(table) ?? 0;
    const after = dryRun ? before : await countPgRows(postgresDb, table);
    tables.push({
      table,
      sourceCount: src,
      targetCountBefore: before,
      insertedCount: inserted,
      skippedExistingCount: dryRun ? 0 : Math.max(0, src - inserted - conflictCount),
      conflictCount,
      targetCountAfter: after,
      countMatched: after >= src - conflictCount && (dryRun ? before === src && conflictCount === 0 : conflictCount === 0 && after >= src)
    });
  }

  const integrityVerified = conflicts.length === 0 && tables.every((t) => t.targetCountAfter >= t.sourceCount);

  return {
    dryRun,
    startedAt,
    completedAt: new Date().toISOString(),
    allCountsMatched: integrityVerified,
    tables,
    warnings,
    conflicts,
    integrityVerified
  };
}

interface Stage4MigrationPlan {
  readonly auditEvents: Array<Record<string, unknown>>;
  readonly tokenUsages: Array<Record<string, unknown>>;
  readonly conversations: Array<Record<string, unknown>>;
  readonly conversationMessages: Array<Record<string, unknown>>;
  readonly schedules: Array<Record<string, unknown>>;
  readonly scheduleOccurrences: Array<Record<string, unknown>>;
  readonly proactiveScanRuns: Array<Record<string, unknown>>;
  readonly remediationProposals: Array<Record<string, unknown>>;
  readonly remediationApprovals: Array<Record<string, unknown>>;
  readonly remediationEvents: Array<Record<string, unknown>>;
  readonly approvalPolicies: Array<Record<string, unknown>>;
  readonly policyEvents: Array<Record<string, unknown>>;
  readonly maintenanceRuns: Array<Record<string, unknown>>;
  readonly combinedTaskIdSet: Set<string>;
  readonly combinedJobIdSet: Set<string>;
  readonly combinedReportIdSet: Set<string>;
  readonly combinedScheduleIdSet: Set<string>;
  readonly combinedOccurrenceIdSet: Set<string>;
  readonly combinedScanRunIdSet: Set<string>;
}

async function prepareStage4Migration(ctx: {
  sqliteDb: DatabaseManager;
  postgresDb: PostgresDatabaseManager;
  combinedTaskIdSet: Set<string>;
  combinedMemoryIds: Set<string>;
  jobIdSet: Set<string>;
  warnings: string[];
  addConflict: (c: MigrationConflict) => void;
}): Promise<Stage4MigrationPlan> {
  const { sqliteDb, postgresDb, combinedTaskIdSet, combinedMemoryIds, jobIdSet, warnings, addConflict } = ctx;

  const pgJobs = (await postgresDb.query<{ id: string }>('SELECT id FROM background_jobs')).rows;
  const combinedJobIdSet = new Set<string>([...jobIdSet, ...pgJobs.map((r) => r.id)]);

  const sqliteReportIds = (
    sqliteDb.prepare('SELECT id FROM memory_maintenance_reports').all() as Array<{ id: string }>
  ).map((r) => r.id);
  const pgReportIds = (
    await postgresDb.query<{ id: string }>('SELECT id FROM memory_maintenance_reports')
  ).rows.map((r) => r.id);
  const combinedReportIdSet = new Set<string>([...sqliteReportIds, ...pgReportIds]);

  // 1. audit_events
  const sqliteAudit = sqliteDb
    .prepare('SELECT * FROM audit_events ORDER BY timestamp ASC, rowid ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgAuditById = new Map<string, string>(
    (await postgresDb.query<{ id: string; payload_hash: string }>('SELECT id, payload_hash FROM audit_events')).rows.map(
      (r) => [r.id, r.payload_hash]
    )
  );
  const auditEvents: Array<Record<string, unknown>> = [];
  for (const r of sqliteAudit) {
    const id = String(r.id);
    const taskId = String(r.task_id);
    if (!combinedTaskIdSet.has(taskId)) {
      addConflict({
        table: 'audit_events',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `audit_events '${id}' references missing task_id '${taskId}'.`
      });
      continue;
    }
    const existingHash = pgAuditById.get(id);
    if (existingHash !== undefined) {
      if (existingHash !== String(r.payload_hash)) {
        addConflict({
          table: 'audit_events',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL audit_events '${id}' payload_hash '${existingHash}' differs from SQLite '${String(r.payload_hash)}'.`
        });
      }
      continue;
    }
    auditEvents.push(r);
  }

  // 2. token_usages
  const sqliteTokenUsages = sqliteDb
    .prepare('SELECT * FROM token_usages ORDER BY timestamp ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgUsageById = new Map(
    (
      await postgresDb.query<{ id: string; task_id: string; estimated_cost_usd: number }>(
        'SELECT id, task_id, estimated_cost_usd FROM token_usages'
      )
    ).rows.map((r) => [r.id, r])
  );
  const tokenUsages: Array<Record<string, unknown>> = [];
  for (const r of sqliteTokenUsages) {
    const id = String(r.id);
    const taskId = String(r.task_id);
    if (!combinedTaskIdSet.has(taskId)) {
      addConflict({
        table: 'token_usages',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `token_usages '${id}' references missing task_id '${taskId}'.`
      });
      continue;
    }
    const existing = pgUsageById.get(id);
    if (existing) {
      if (existing.task_id !== taskId) {
        addConflict({
          table: 'token_usages',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL token_usages '${id}' belongs to task '${existing.task_id}', not '${taskId}'.`
        });
      }
      continue;
    }
    tokenUsages.push(r);
  }

  // 3. conversations
  const sqliteConvs = sqliteDb
    .prepare('SELECT * FROM conversations ORDER BY created_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgConvRows = (
    await postgresDb.query<{ id: string; scope_type: string; scope_id: string; title: string }>(
      'SELECT id, scope_type, scope_id, title FROM conversations'
    )
  ).rows;
  const pgConvById = new Map(pgConvRows.map((r) => [r.id, r]));
  const combinedConvIds = new Set<string>(pgConvRows.map((r) => r.id));
  const conversations: Array<Record<string, unknown>> = [];
  for (const r of sqliteConvs) {
    const id = String(r.id);
    const existing = pgConvById.get(id);
    if (existing) {
      if (existing.scope_type !== String(r.scope_type) || existing.scope_id !== String(r.scope_id)) {
        addConflict({
          table: 'conversations',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL conversation '${id}' scope (${existing.scope_type}:${existing.scope_id}) differs from SQLite (${String(r.scope_type)}:${String(r.scope_id)}).`
        });
      }
      continue;
    }
    combinedConvIds.add(id);
    conversations.push(r);
  }

  // 4. conversation_messages
  const sqliteConvMsgs = sqliteDb
    .prepare('SELECT * FROM conversation_messages ORDER BY created_at ASC, rowid ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgMsgRows = (
    await postgresDb.query<{ id: string; conversation_id: string; client_message_id: string | null; content: string }>(
      'SELECT id, conversation_id, client_message_id, content FROM conversation_messages'
    )
  ).rows;
  const pgMsgById = new Map(pgMsgRows.map((r) => [r.id, r]));
  const pgClientMsgKeyToId = new Map<string, string>();
  for (const pm of pgMsgRows) {
    if (pm.client_message_id) {
      pgClientMsgKeyToId.set(`${pm.conversation_id}\u0000${pm.client_message_id}`, pm.id);
    }
  }
  const conversationMessages: Array<Record<string, unknown>> = [];
  for (const r of sqliteConvMsgs) {
    const id = String(r.id);
    const convId = String(r.conversation_id);
    if (!combinedConvIds.has(convId)) {
      addConflict({
        table: 'conversation_messages',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `conversation_messages '${id}' references missing conversation_id '${convId}'.`
      });
      continue;
    }
    const existing = pgMsgById.get(id);
    if (existing) {
      if (existing.conversation_id !== convId || existing.content !== String(r.content)) {
        addConflict({
          table: 'conversation_messages',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL conversation_messages '${id}' differs from SQLite; skipped without overwrite.`
        });
      }
      continue;
    }
    const clientMsgId = r.client_message_id ? String(r.client_message_id) : null;
    if (clientMsgId) {
      const k = `${convId}\u0000${clientMsgId}`;
      const holderId = pgClientMsgKeyToId.get(k);
      if (holderId && holderId !== id) {
        addConflict({
          table: 'conversation_messages',
          keyOrId: id,
          reason: 'UNIQUE_KEY_CONFLICT',
          detail: `PostgreSQL conversation_messages '${holderId}' already owns client_message_id '${clientMsgId}' in conversation '${convId}'.`
        });
        continue;
      }
      pgClientMsgKeyToId.set(k, id);
    }
    conversationMessages.push(r);
  }

  // 5. schedules
  const sqliteSchedules = sqliteDb
    .prepare('SELECT * FROM schedules ORDER BY created_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgScheduleRows = (
    await postgresDb.query<{ id: string; scope_type: string; scope_id: string; name: string }>(
      'SELECT id, scope_type, scope_id, name FROM schedules'
    )
  ).rows;
  const pgScheduleById = new Map(pgScheduleRows.map((r) => [r.id, r]));
  const combinedScheduleIdSet = new Set<string>(pgScheduleRows.map((r) => r.id));
  const schedules: Array<Record<string, unknown>> = [];
  for (const r of sqliteSchedules) {
    const id = String(r.id);
    const existing = pgScheduleById.get(id);
    if (existing) {
      if (existing.scope_type !== String(r.scope_type) || existing.scope_id !== String(r.scope_id)) {
        addConflict({
          table: 'schedules',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL schedule '${id}' scope differs from SQLite.`
        });
      }
      continue;
    }
    combinedScheduleIdSet.add(id);
    schedules.push(r);
  }

  // 6. schedule_occurrences
  const sqliteOccs = sqliteDb
    .prepare('SELECT * FROM schedule_occurrences ORDER BY created_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgOccRows = (
    await postgresDb.query<{ id: string; schedule_id: string; occurrence_key: string; status: string; task_id: string | null }>(
      'SELECT id, schedule_id, occurrence_key, status, task_id FROM schedule_occurrences'
    )
  ).rows;
  const pgOccById = new Map(pgOccRows.map((r) => [r.id, r]));
  const pgOccKeyToId = new Map<string, string>(
    pgOccRows.map((r) => [`${r.schedule_id}\u0000${r.occurrence_key}`, r.id])
  );
  const pgOccTaskToId = new Map<string, string>();
  const pgOccActiveBySchedule = new Map<string, string>();
  const ACTIVE_OCC = new Set(['CLAIMED', 'TASK_CREATED', 'RUNNING', 'AWAITING_APPROVAL']);
  for (const po of pgOccRows) {
    if (po.task_id) pgOccTaskToId.set(po.task_id, po.id);
    if (ACTIVE_OCC.has(po.status)) pgOccActiveBySchedule.set(po.schedule_id, po.id);
  }
  const combinedOccurrenceIdSet = new Set<string>(pgOccRows.map((r) => r.id));
  const scheduleOccurrences: Array<Record<string, unknown>> = [];
  for (const r of sqliteOccs) {
    const id = String(r.id);
    const scheduleId = String(r.schedule_id);
    const occKey = String(r.occurrence_key);
    const status = String(r.status);
    if (!combinedScheduleIdSet.has(scheduleId)) {
      addConflict({
        table: 'schedule_occurrences',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `schedule_occurrences '${id}' references missing schedule_id '${scheduleId}'.`
      });
      continue;
    }
    const existing = pgOccById.get(id);
    if (existing) {
      if (existing.schedule_id !== scheduleId || existing.occurrence_key !== occKey) {
        addConflict({
          table: 'schedule_occurrences',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL schedule_occurrences '${id}' differs from SQLite.`
        });
      }
      continue;
    }
    const keyHolder = pgOccKeyToId.get(`${scheduleId}\u0000${occKey}`);
    if (keyHolder && keyHolder !== id) {
      addConflict({
        table: 'schedule_occurrences',
        keyOrId: id,
        reason: 'UNIQUE_KEY_CONFLICT',
        detail: `PostgreSQL schedule_occurrences '${keyHolder}' already owns (${scheduleId}, ${occKey}).`
      });
      continue;
    }
    if (ACTIVE_OCC.has(status)) {
      const activeHolder = pgOccActiveBySchedule.get(scheduleId);
      if (activeHolder && activeHolder !== id) {
        addConflict({
          table: 'schedule_occurrences',
          keyOrId: id,
          reason: 'UNIQUE_KEY_CONFLICT',
          detail: `PostgreSQL schedule '${scheduleId}' already has active occurrence '${activeHolder}'.`
        });
        continue;
      }
      pgOccActiveBySchedule.set(scheduleId, id);
    }
    const taskId = r.task_id && combinedTaskIdSet.has(String(r.task_id)) ? String(r.task_id) : null;
    if (taskId) {
      const taskHolder = pgOccTaskToId.get(taskId);
      if (taskHolder && taskHolder !== id) {
        addConflict({
          table: 'schedule_occurrences',
          keyOrId: id,
          reason: 'UNIQUE_KEY_CONFLICT',
          detail: `PostgreSQL schedule_occurrences '${taskHolder}' already references unique task_id '${taskId}'.`
        });
        continue;
      }
      pgOccTaskToId.set(taskId, id);
    }
    pgOccKeyToId.set(`${scheduleId}\u0000${occKey}`, id);
    combinedOccurrenceIdSet.add(id);
    scheduleOccurrences.push(r);
  }

  // 7. proactive_scan_runs
  const sqliteScanRuns = sqliteDb
    .prepare('SELECT * FROM proactive_scan_runs ORDER BY started_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgScanRows = (
    await postgresDb.query<{ id: string; scope_type: string; scope_id: string }>(
      'SELECT id, scope_type, scope_id FROM proactive_scan_runs'
    )
  ).rows;
  const pgScanById = new Map(pgScanRows.map((r) => [r.id, r]));
  const combinedScanRunIdSet = new Set<string>(pgScanRows.map((r) => r.id));
  const proactiveScanRuns: Array<Record<string, unknown>> = [];
  for (const r of sqliteScanRuns) {
    const id = String(r.id);
    const existing = pgScanById.get(id);
    if (existing) {
      if (existing.scope_type !== String(r.scope_type) || existing.scope_id !== String(r.scope_id)) {
        addConflict({
          table: 'proactive_scan_runs',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL proactive_scan_runs '${id}' scope differs from SQLite.`
        });
      }
      continue;
    }
    combinedScanRunIdSet.add(id);
    proactiveScanRuns.push(r);
  }

  // 8. memory_remediation_proposals
  const sqliteProposals = sqliteDb
    .prepare('SELECT * FROM memory_remediation_proposals ORDER BY created_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgPropRows = (
    await postgresDb.query<{
      id: string;
      scope_type: string;
      scope_id: string;
      target_memory_id: string;
      action_type: string;
      dedup_key: string;
      status: string;
      proposal_digest: string;
    }>(
      'SELECT id, scope_type, scope_id, target_memory_id, action_type, dedup_key, status, proposal_digest FROM memory_remediation_proposals'
    )
  ).rows;
  const pgPropById = new Map(pgPropRows.map((r) => [r.id, r]));
  const pgActiveDedupToId = new Map<string, string>();
  const ACTIVE_PROP = new Set(['DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED', 'EXECUTING', 'RETRYING']);
  for (const pp of pgPropRows) {
    if (ACTIVE_PROP.has(pp.status)) {
      pgActiveDedupToId.set(
        `${pp.scope_type}\u0000${pp.scope_id}\u0000${pp.target_memory_id}\u0000${pp.action_type}\u0000${pp.dedup_key}`,
        pp.id
      );
    }
  }
  const combinedProposalIds = new Set<string>(pgPropRows.map((r) => r.id));
  const remediationProposals: Array<Record<string, unknown>> = [];
  for (const r of sqliteProposals) {
    const id = String(r.id);
    const targetMemoryId = String(r.target_memory_id);
    if (!combinedMemoryIds.has(targetMemoryId)) {
      addConflict({
        table: 'memory_remediation_proposals',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `Proposal '${id}' references missing target_memory_id '${targetMemoryId}'.`
      });
      continue;
    }
    const existing = pgPropById.get(id);
    if (existing) {
      if (existing.proposal_digest !== String(r.proposal_digest)) {
        addConflict({
          table: 'memory_remediation_proposals',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL proposal '${id}' digest differs from SQLite; skipped without overwrite.`
        });
      }
      continue;
    }
    if (ACTIVE_PROP.has(String(r.status))) {
      const k = `${String(r.scope_type)}\u0000${String(r.scope_id)}\u0000${targetMemoryId}\u0000${String(r.action_type)}\u0000${String(r.dedup_key)}`;
      const holder = pgActiveDedupToId.get(k);
      if (holder && holder !== id) {
        addConflict({
          table: 'memory_remediation_proposals',
          keyOrId: id,
          reason: 'UNIQUE_KEY_CONFLICT',
          detail: `PostgreSQL proposal '${holder}' already occupies active dedup key '${String(r.dedup_key)}'.`
        });
        continue;
      }
      pgActiveDedupToId.set(k, id);
    }
    combinedProposalIds.add(id);
    remediationProposals.push(r);
  }

  // 9. remediation_approvals
  const sqliteRemApprovals = sqliteDb
    .prepare('SELECT * FROM remediation_approvals ORDER BY decided_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgRemAppRows = (
    await postgresDb.query<{ id: string; proposal_id: string; approval_signature: string }>(
      'SELECT id, proposal_id, approval_signature FROM remediation_approvals'
    )
  ).rows;
  const pgRemAppById = new Map(pgRemAppRows.map((r) => [r.id, r]));
  const pgRemAppByProposal = new Map(pgRemAppRows.map((r) => [r.proposal_id, r.id]));
  const remediationApprovals: Array<Record<string, unknown>> = [];
  for (const r of sqliteRemApprovals) {
    const id = String(r.id);
    const proposalId = String(r.proposal_id);
    if (!combinedProposalIds.has(proposalId)) {
      addConflict({
        table: 'remediation_approvals',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `remediation_approvals '${id}' references missing proposal_id '${proposalId}'.`
      });
      continue;
    }
    const existing = pgRemAppById.get(id);
    if (existing) {
      if (existing.approval_signature !== String(r.approval_signature)) {
        addConflict({
          table: 'remediation_approvals',
          keyOrId: id,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL remediation_approvals '${id}' signature differs from SQLite.`
        });
      }
      continue;
    }
    const propHolder = pgRemAppByProposal.get(proposalId);
    if (propHolder && propHolder !== id) {
      addConflict({
        table: 'remediation_approvals',
        keyOrId: id,
        reason: 'UNIQUE_KEY_CONFLICT',
        detail: `PostgreSQL remediation_approvals '${propHolder}' already exists for proposal '${proposalId}'.`
      });
      continue;
    }
    pgRemAppByProposal.set(proposalId, id);
    remediationApprovals.push(r);
  }

  // 10. memory_remediation_events
  const sqliteRemEvents = sqliteDb
    .prepare('SELECT * FROM memory_remediation_events ORDER BY created_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgRemEventIds = new Set(
    (await postgresDb.query<{ id: string }>('SELECT id FROM memory_remediation_events')).rows.map((r) => r.id)
  );
  const remediationEvents: Array<Record<string, unknown>> = [];
  for (const r of sqliteRemEvents) {
    const id = String(r.id);
    const proposalId = String(r.proposal_id);
    if (!combinedProposalIds.has(proposalId)) {
      addConflict({
        table: 'memory_remediation_events',
        keyOrId: id,
        reason: 'INTEGRITY_ERROR',
        detail: `memory_remediation_events '${id}' references missing proposal_id '${proposalId}'.`
      });
      continue;
    }
    if (pgRemEventIds.has(id)) continue;
    remediationEvents.push(r);
  }

  // 11. remediation_approval_policies (composite PK scope_type, scope_id)
  const sqlitePolicies = sqliteDb
    .prepare('SELECT * FROM remediation_approval_policies ORDER BY created_at ASC')
    .all() as Array<Record<string, unknown>>;
  const pgPolicyByScope = new Map(
    (
      await postgresDb.query<{
        scope_type: string;
        scope_id: string;
        approval_expiration_ms: number;
        authorized_approver_roles_json: string;
      }>('SELECT scope_type, scope_id, approval_expiration_ms, authorized_approver_roles_json FROM remediation_approval_policies')
    ).rows.map((r) => [`${r.scope_type}\u0000${r.scope_id}`, r])
  );
  const approvalPolicies: Array<Record<string, unknown>> = [];
  for (const r of sqlitePolicies) {
    const key = `${String(r.scope_type)}\u0000${String(r.scope_id)}`;
    const existing = pgPolicyByScope.get(key);
    if (existing) {
      if (
        Number(existing.approval_expiration_ms) !== Number(r.approval_expiration_ms) ||
        existing.authorized_approver_roles_json !== String(r.authorized_approver_roles_json)
      ) {
        addConflict({
          table: 'remediation_approval_policies',
          keyOrId: `${String(r.scope_type)}:${String(r.scope_id)}`,
          reason: 'PK_CONTENT_MISMATCH',
          detail: `PostgreSQL remediation policy for '${String(r.scope_type)}:${String(r.scope_id)}' differs from SQLite.`
        });
      }
      continue;
    }
    approvalPolicies.push(r);
  }

  // 12. remediation_policy_events
  const sqlitePolicyEvents = sqliteDb
    .prepare('SELECT * FROM remediation_policy_events ORDER BY created_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgPolicyEventIds = new Set(
    (await postgresDb.query<{ id: string }>('SELECT id FROM remediation_policy_events')).rows.map((r) => r.id)
  );
  const policyEvents = sqlitePolicyEvents.filter((r) => !pgPolicyEventIds.has(String(r.id)));

  // 13. remediation_maintenance_runs
  const sqliteMaintRuns = sqliteDb
    .prepare('SELECT * FROM remediation_maintenance_runs ORDER BY created_at ASC, id ASC')
    .all() as Array<Record<string, unknown>>;
  const pgMaintIds = new Set(
    (await postgresDb.query<{ id: string }>('SELECT id FROM remediation_maintenance_runs')).rows.map((r) => r.id)
  );
  const maintenanceRuns = sqliteMaintRuns.filter((r) => !pgMaintIds.has(String(r.id)));

  if (warnings.length > 1000) {
    warnings.splice(1000);
  }

  return {
    auditEvents,
    tokenUsages,
    conversations,
    conversationMessages,
    schedules,
    scheduleOccurrences,
    proactiveScanRuns,
    remediationProposals,
    remediationApprovals,
    remediationEvents,
    approvalPolicies,
    policyEvents,
    maintenanceRuns,
    combinedTaskIdSet,
    combinedJobIdSet,
    combinedReportIdSet,
    combinedScheduleIdSet,
    combinedOccurrenceIdSet,
    combinedScanRunIdSet
  };
}

async function runStage4TableCopy(
  tx: PostgresQueryClient,
  batchSize: number,
  plan: Stage4MigrationPlan,
  insertedCounts: Map<MigratedTableName, number>,
  warnings: string[]
): Promise<void> {
  // 1. audit_events (seq assigned monotonically by PG identity column)
  for (let i = 0; i < plan.auditEvents.length; i += batchSize) {
    const chunk = plan.auditEvents.slice(i, i + batchSize).map((r) => [
      r.id,
      r.task_id,
      r.event_type,
      r.actor,
      r.details_json,
      r.payload_hash,
      r.timestamp
    ]);
    const ins = await insertBatch(
      tx,
      'audit_events',
      ['id', 'task_id', 'event_type', 'actor', 'details_json', 'payload_hash', 'timestamp'],
      chunk,
      new Map([['timestamp', 'timestamptz']])
    );
    insertedCounts.set('audit_events', (insertedCounts.get('audit_events') ?? 0) + ins);
  }

  // 2. token_usages
  for (let i = 0; i < plan.tokenUsages.length; i += batchSize) {
    const chunk = plan.tokenUsages.slice(i, i + batchSize).map((r) => [
      r.id,
      r.task_id,
      r.provider,
      r.model,
      Number(r.prompt_tokens),
      Number(r.completion_tokens),
      Number(r.estimated_cost_usd ?? 0),
      r.timestamp
    ]);
    const ins = await insertBatch(
      tx,
      'token_usages',
      ['id', 'task_id', 'provider', 'model', 'prompt_tokens', 'completion_tokens', 'estimated_cost_usd', 'timestamp'],
      chunk,
      new Map([['timestamp', 'timestamptz']])
    );
    insertedCounts.set('token_usages', (insertedCounts.get('token_usages') ?? 0) + ins);
  }

  // 3. conversations
  for (let i = 0; i < plan.conversations.length; i += batchSize) {
    const chunk = plan.conversations.slice(i, i + batchSize).map((r) => [
      r.id,
      r.title,
      r.status,
      r.scope_type,
      r.scope_id,
      r.created_by,
      r.agent_id ?? null,
      r.metadata_json ?? null,
      r.created_at,
      r.updated_at
    ]);
    const ins = await insertBatch(
      tx,
      'conversations',
      ['id', 'title', 'status', 'scope_type', 'scope_id', 'created_by', 'agent_id', 'metadata_json', 'created_at', 'updated_at'],
      chunk,
      new Map([['created_at', 'timestamptz'], ['updated_at', 'timestamptz']])
    );
    insertedCounts.set('conversations', (insertedCounts.get('conversations') ?? 0) + ins);
  }

  // 4. conversation_messages (seq assigned monotonically by PG identity column)
  for (let i = 0; i < plan.conversationMessages.length; i += batchSize) {
    const chunk = plan.conversationMessages.slice(i, i + batchSize).map((r) => [
      r.id,
      r.conversation_id,
      r.role,
      r.content,
      r.name ?? null,
      r.tool_call_id ?? null,
      r.tool_calls_json ?? null,
      r.client_message_id ?? null,
      r.metadata_json ?? null,
      r.created_at
    ]);
    const ins = await insertBatch(
      tx,
      'conversation_messages',
      ['id', 'conversation_id', 'role', 'content', 'name', 'tool_call_id', 'tool_calls_json', 'client_message_id', 'metadata_json', 'created_at'],
      chunk,
      new Map([['created_at', 'timestamptz']])
    );
    insertedCounts.set('conversation_messages', (insertedCounts.get('conversation_messages') ?? 0) + ins);
  }

  // 5. schedules
  for (let i = 0; i < plan.schedules.length; i += batchSize) {
    const chunk = plan.schedules.slice(i, i + batchSize).map((r) => {
      let lastTaskId = (r.last_task_id as string | null) ?? null;
      if (lastTaskId && !plan.combinedTaskIdSet.has(lastTaskId)) {
        warnings.push(`schedules(${String(r.id)}): dangling last_task_id='${lastTaskId}' nulled during migration.`);
        lastTaskId = null;
      }
      return [
        r.id,
        r.name,
        r.goal,
        r.schedule_type,
        r.status,
        r.run_at ?? null,
        r.interval_ms ?? null,
        r.cron_expression ?? null,
        r.timezone ?? 'UTC',
        r.priority ?? 50,
        r.job_kind ?? 'AGENT_TASK',
        r.maintenance_config_json ?? null,
        r.max_retries ?? 0,
        r.retry_backoff_ms ?? 5000,
        r.execution_timeout_ms ?? 300000,
        Boolean(r.require_approval),
        r.owner_principal_id ?? null,
        r.missed_run_policy ?? 'SKIP',
        r.overlap_policy ?? 'SKIP',
        r.max_consecutive_failures ?? 3,
        r.consecutive_failures ?? 0,
        r.scope_type,
        r.scope_id,
        r.created_by,
        r.metadata_json ?? null,
        r.next_run_at ?? null,
        r.last_run_at ?? null,
        lastTaskId,
        r.paused_reason ?? null,
        r.created_at,
        r.updated_at
      ];
    });
    const ins = await insertBatch(
      tx,
      'schedules',
      [
        'id', 'name', 'goal', 'schedule_type', 'status', 'run_at', 'interval_ms', 'cron_expression',
        'timezone', 'priority', 'job_kind', 'maintenance_config_json', 'max_retries', 'retry_backoff_ms',
        'execution_timeout_ms', 'require_approval', 'owner_principal_id', 'missed_run_policy',
        'overlap_policy', 'max_consecutive_failures', 'consecutive_failures', 'scope_type', 'scope_id',
        'created_by', 'metadata_json', 'next_run_at', 'last_run_at', 'last_task_id', 'paused_reason',
        'created_at', 'updated_at'
      ],
      chunk,
      new Map([
        ['run_at', 'timestamptz'],
        ['next_run_at', 'timestamptz'],
        ['last_run_at', 'timestamptz'],
        ['created_at', 'timestamptz'],
        ['updated_at', 'timestamptz']
      ])
    );
    insertedCounts.set('schedules', (insertedCounts.get('schedules') ?? 0) + ins);
  }

  // 6. schedule_occurrences
  for (let i = 0; i < plan.scheduleOccurrences.length; i += batchSize) {
    const chunk = plan.scheduleOccurrences.slice(i, i + batchSize).map((r) => {
      let taskId = (r.task_id as string | null) ?? null;
      if (taskId && !plan.combinedTaskIdSet.has(taskId)) {
        warnings.push(`schedule_occurrences(${String(r.id)}): dangling task_id='${taskId}' nulled during migration.`);
        taskId = null;
      }
      return [
        r.id,
        r.schedule_id,
        r.occurrence_key,
        r.scheduled_for,
        r.status,
        taskId,
        r.claimed_at,
        r.started_at ?? null,
        r.completed_at ?? null,
        r.error_summary ?? null,
        r.created_at,
        r.updated_at
      ];
    });
    const ins = await insertBatch(
      tx,
      'schedule_occurrences',
      [
        'id', 'schedule_id', 'occurrence_key', 'scheduled_for', 'status', 'task_id',
        'claimed_at', 'started_at', 'completed_at', 'error_summary', 'created_at', 'updated_at'
      ],
      chunk,
      new Map([
        ['scheduled_for', 'timestamptz'],
        ['claimed_at', 'timestamptz'],
        ['started_at', 'timestamptz'],
        ['completed_at', 'timestamptz'],
        ['created_at', 'timestamptz'],
        ['updated_at', 'timestamptz']
      ])
    );
    insertedCounts.set('schedule_occurrences', (insertedCounts.get('schedule_occurrences') ?? 0) + ins);
  }

  // 7. proactive_scan_runs
  for (let i = 0; i < plan.proactiveScanRuns.length; i += batchSize) {
    const chunk = plan.proactiveScanRuns.slice(i, i + batchSize).map((r) => {
      const scheduleId = r.schedule_id && plan.combinedScheduleIdSet.has(String(r.schedule_id)) ? String(r.schedule_id) : null;
      const occurrenceId = r.occurrence_id && plan.combinedOccurrenceIdSet.has(String(r.occurrence_id)) ? String(r.occurrence_id) : null;
      const jobId = r.background_job_id && plan.combinedJobIdSet.has(String(r.background_job_id)) ? String(r.background_job_id) : null;
      const reportId = r.report_id && plan.combinedReportIdSet.has(String(r.report_id)) ? String(r.report_id) : null;
      return [
        r.id,
        scheduleId,
        occurrenceId,
        jobId,
        r.scope_type,
        r.scope_id,
        r.trigger,
        r.status,
        r.requested_by,
        r.worker_id ?? null,
        r.fencing_token ?? null,
        r.scanned_memories_count ?? 0,
        r.findings_count ?? 0,
        r.findings_by_category_json ?? '{}',
        r.proposals_created_count ?? 0,
        r.proposals_deduplicated_count ?? 0,
        r.partial_failure_count ?? 0,
        r.errors_json ?? '[]',
        r.findings_json ?? '[]',
        reportId,
        r.started_at,
        r.completed_at ?? null,
        r.duration_ms ?? null,
        r.created_at,
        r.updated_at
      ];
    });
    const ins = await insertBatch(
      tx,
      'proactive_scan_runs',
      [
        'id', 'schedule_id', 'occurrence_id', 'background_job_id', 'scope_type', 'scope_id',
        'trigger', 'status', 'requested_by', 'worker_id', 'fencing_token', 'scanned_memories_count',
        'findings_count', 'findings_by_category_json', 'proposals_created_count',
        'proposals_deduplicated_count', 'partial_failure_count', 'errors_json', 'findings_json',
        'report_id', 'started_at', 'completed_at', 'duration_ms', 'created_at', 'updated_at'
      ],
      chunk,
      new Map([
        ['started_at', 'timestamptz'],
        ['completed_at', 'timestamptz'],
        ['created_at', 'timestamptz'],
        ['updated_at', 'timestamptz']
      ])
    );
    insertedCounts.set('proactive_scan_runs', (insertedCounts.get('proactive_scan_runs') ?? 0) + ins);
  }

  // 8. memory_remediation_proposals
  for (let i = 0; i < plan.remediationProposals.length; i += batchSize) {
    const chunk = plan.remediationProposals.slice(i, i + batchSize).map((r) => {
      const reportId = r.report_id && plan.combinedReportIdSet.has(String(r.report_id)) ? String(r.report_id) : null;
      const scheduleId = r.schedule_id && plan.combinedScheduleIdSet.has(String(r.schedule_id)) ? String(r.schedule_id) : null;
      const jobId = r.background_job_id && plan.combinedJobIdSet.has(String(r.background_job_id)) ? String(r.background_job_id) : null;
      const scanRunId = r.scan_run_id && plan.combinedScanRunIdSet.has(String(r.scan_run_id)) ? String(r.scan_run_id) : null;
      return [
        r.id,
        r.scope_type,
        r.scope_id,
        r.finding_type,
        r.action_type,
        r.status,
        r.target_memory_id,
        r.target_key,
        r.target_status_at_proposal,
        r.target_version,
        r.target_content_hash,
        r.claim_id ?? null,
        r.evidence_id ?? null,
        reportId,
        scheduleId,
        jobId,
        scanRunId,
        r.dedup_key,
        r.reason,
        r.severity,
        r.action_payload_json ?? '{}',
        r.evidence_snapshot_json,
        r.evidence_snapshot_hash,
        r.proposal_digest,
        Boolean(r.requires_approval),
        r.created_by,
        r.owner_principal_id ?? null,
        r.attempt_count ?? 0,
        r.max_retries ?? 2,
        r.next_retry_at ?? null,
        r.last_error ?? null,
        r.failure_category ?? null,
        r.result_json ?? null,
        r.detected_at,
        r.proposed_at ?? null,
        r.expires_at,
        r.completed_at ?? null,
        r.created_at,
        r.updated_at
      ];
    });
    const ins = await insertBatch(
      tx,
      'memory_remediation_proposals',
      [
        'id', 'scope_type', 'scope_id', 'finding_type', 'action_type', 'status',
        'target_memory_id', 'target_key', 'target_status_at_proposal', 'target_version', 'target_content_hash',
        'claim_id', 'evidence_id', 'report_id', 'schedule_id', 'background_job_id', 'scan_run_id',
        'dedup_key', 'reason', 'severity', 'action_payload_json', 'evidence_snapshot_json', 'evidence_snapshot_hash',
        'proposal_digest', 'requires_approval', 'created_by', 'owner_principal_id', 'attempt_count', 'max_retries',
        'next_retry_at', 'last_error', 'failure_category', 'result_json',
        'detected_at', 'proposed_at', 'expires_at', 'completed_at', 'created_at', 'updated_at'
      ],
      chunk,
      new Map([
        ['next_retry_at', 'timestamptz'],
        ['detected_at', 'timestamptz'],
        ['proposed_at', 'timestamptz'],
        ['expires_at', 'timestamptz'],
        ['completed_at', 'timestamptz'],
        ['created_at', 'timestamptz'],
        ['updated_at', 'timestamptz']
      ])
    );
    insertedCounts.set('memory_remediation_proposals', (insertedCounts.get('memory_remediation_proposals') ?? 0) + ins);
  }

  // 9. remediation_approvals
  for (let i = 0; i < plan.remediationApprovals.length; i += batchSize) {
    const chunk = plan.remediationApprovals.slice(i, i + batchSize).map((r) => [
      r.id,
      r.proposal_id,
      r.scope_type,
      r.scope_id,
      r.decision,
      r.decided_by,
      r.decided_at,
      r.expires_at,
      r.bound_proposal_digest,
      r.bound_action_type,
      r.bound_target_memory_id,
      r.bound_target_version,
      r.bound_target_content_hash,
      r.bound_evidence_snapshot_hash,
      r.approval_signature,
      r.reason ?? null,
      r.consumed_at ?? null,
      r.consumed_by_job_id ?? null,
      r.expired_at ?? null
    ]);
    const ins = await insertBatch(
      tx,
      'remediation_approvals',
      [
        'id', 'proposal_id', 'scope_type', 'scope_id', 'decision', 'decided_by', 'decided_at', 'expires_at',
        'bound_proposal_digest', 'bound_action_type', 'bound_target_memory_id', 'bound_target_version',
        'bound_target_content_hash', 'bound_evidence_snapshot_hash', 'approval_signature', 'reason',
        'consumed_at', 'consumed_by_job_id', 'expired_at'
      ],
      chunk,
      new Map([
        ['decided_at', 'timestamptz'],
        ['expires_at', 'timestamptz'],
        ['consumed_at', 'timestamptz'],
        ['expired_at', 'timestamptz']
      ])
    );
    insertedCounts.set('remediation_approvals', (insertedCounts.get('remediation_approvals') ?? 0) + ins);
  }

  // 10. memory_remediation_events
  for (let i = 0; i < plan.remediationEvents.length; i += batchSize) {
    const chunk = plan.remediationEvents.slice(i, i + batchSize).map((r) => [
      r.id,
      r.proposal_id,
      r.scope_type,
      r.scope_id,
      r.from_status ?? null,
      r.to_status,
      r.actor,
      r.reason ?? null,
      r.details_json ?? '{}',
      r.created_at
    ]);
    const ins = await insertBatch(
      tx,
      'memory_remediation_events',
      ['id', 'proposal_id', 'scope_type', 'scope_id', 'from_status', 'to_status', 'actor', 'reason', 'details_json', 'created_at'],
      chunk,
      new Map([['created_at', 'timestamptz']])
    );
    insertedCounts.set('memory_remediation_events', (insertedCounts.get('memory_remediation_events') ?? 0) + ins);
  }

  // 11. remediation_approval_policies
  for (let i = 0; i < plan.approvalPolicies.length; i += batchSize) {
    const chunk = plan.approvalPolicies.slice(i, i + batchSize).map((r) => [
      r.scope_type,
      r.scope_id,
      r.approval_expiration_ms,
      r.authorized_approver_roles_json,
      Boolean(r.require_reason_on_approve),
      Boolean(r.require_reason_on_reject),
      r.max_pending_proposals,
      r.max_proposals_per_scan,
      r.max_findings_per_scan,
      r.max_batch_approve_size,
      r.lease_cleanup_retention_ms,
      r.updated_by,
      r.reason ?? null,
      r.created_at,
      r.updated_at
    ]);
    const ins = await insertBatch(
      tx,
      'remediation_approval_policies',
      [
        'scope_type', 'scope_id', 'approval_expiration_ms', 'authorized_approver_roles_json',
        'require_reason_on_approve', 'require_reason_on_reject', 'max_pending_proposals',
        'max_proposals_per_scan', 'max_findings_per_scan', 'max_batch_approve_size',
        'lease_cleanup_retention_ms', 'updated_by', 'reason', 'created_at', 'updated_at'
      ],
      chunk,
      new Map([['created_at', 'timestamptz'], ['updated_at', 'timestamptz']]),
      '(scope_type, scope_id)'
    );
    insertedCounts.set('remediation_approval_policies', (insertedCounts.get('remediation_approval_policies') ?? 0) + ins);
  }

  // 12. remediation_policy_events
  for (let i = 0; i < plan.policyEvents.length; i += batchSize) {
    const chunk = plan.policyEvents.slice(i, i + batchSize).map((r) => [
      r.id,
      r.scope_type,
      r.scope_id,
      r.changed_by,
      r.reason ?? null,
      r.previous_policy_json ?? null,
      r.new_policy_json,
      r.created_at
    ]);
    const ins = await insertBatch(
      tx,
      'remediation_policy_events',
      ['id', 'scope_type', 'scope_id', 'changed_by', 'reason', 'previous_policy_json', 'new_policy_json', 'created_at'],
      chunk,
      new Map([['created_at', 'timestamptz']])
    );
    insertedCounts.set('remediation_policy_events', (insertedCounts.get('remediation_policy_events') ?? 0) + ins);
  }

  // 13. remediation_maintenance_runs
  for (let i = 0; i < plan.maintenanceRuns.length; i += batchSize) {
    const chunk = plan.maintenanceRuns.slice(i, i + batchSize).map((r) => {
      const scheduleId = r.schedule_id && plan.combinedScheduleIdSet.has(String(r.schedule_id)) ? String(r.schedule_id) : null;
      const jobId = r.background_job_id && plan.combinedJobIdSet.has(String(r.background_job_id)) ? String(r.background_job_id) : null;
      return [
        r.id,
        scheduleId,
        jobId,
        r.scope_type,
        r.scope_id,
        r.status,
        r.worker_id ?? null,
        r.fencing_token ?? null,
        r.expired_proposals_count ?? 0,
        r.expired_approvals_count ?? 0,
        r.abandoned_executions_recovered_count ?? 0,
        r.retried_jobs_count ?? 0,
        r.permanently_failed_jobs_count ?? 0,
        r.cleaned_leases_count ?? 0,
        r.errors_json ?? '[]',
        r.started_at,
        r.completed_at,
        r.duration_ms ?? 0,
        r.created_at
      ];
    });
    const ins = await insertBatch(
      tx,
      'remediation_maintenance_runs',
      [
        'id', 'schedule_id', 'background_job_id', 'scope_type', 'scope_id', 'status',
        'worker_id', 'fencing_token', 'expired_proposals_count', 'expired_approvals_count',
        'abandoned_executions_recovered_count', 'retried_jobs_count', 'permanently_failed_jobs_count',
        'cleaned_leases_count', 'errors_json', 'started_at', 'completed_at', 'duration_ms', 'created_at'
      ],
      chunk,
      new Map([['started_at', 'timestamptz'], ['completed_at', 'timestamptz'], ['created_at', 'timestamptz']])
    );
    insertedCounts.set('remediation_maintenance_runs', (insertedCounts.get('remediation_maintenance_runs') ?? 0) + ins);
  }
}
