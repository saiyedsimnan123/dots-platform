/**
 * Next-Generation Dots AI Platform - Versioned PostgreSQL Migrations
 * Phase 5D + Phase 5E.1: Shared Distributed Leases, Tasks & Background Jobs
 */

import { POSTGRES_LEASE_MIGRATION_SQL } from './postgres-lease-adapter.ts';

export interface PostgresMigrationDefinition {
  readonly version: string;
  readonly description: string;
  readonly sql: string;
}

export const POSTGRES_TASKS_MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  goal TEXT NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN (
      'SUBMITTED', 'PLANNING', 'AWAITING_APPROVAL', 'EXECUTING',
      'VERIFYING', 'RECOVERING', 'COMPLETED', 'FAILED',
      'CANCELLED', 'TIMED_OUT'
    )
  ),
  current_step_index INTEGER NOT NULL DEFAULT 0 CHECK (current_step_index >= 0),
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ,
  error_summary TEXT,
  metadata_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_pg_tasks_status_created
  ON tasks (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_pg_tasks_created_at
  ON tasks (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_pg_tasks_status_updated
  ON tasks (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS task_steps (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  step_order INTEGER NOT NULL,
  description TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  tool_arguments_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN ('PENDING', 'EXECUTING', 'VERIFIED', 'FAILED', 'SKIPPED')
  ),
  retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
  max_retries INTEGER NOT NULL DEFAULT 2 CHECK (max_retries >= 0),
  created_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_pg_task_steps_task_id
  ON task_steps (task_id, step_order ASC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_task_steps_order
  ON task_steps (task_id, step_order);

CREATE TABLE IF NOT EXISTS tool_executions (
  id TEXT PRIMARY KEY,
  step_id TEXT NOT NULL REFERENCES task_steps(id) ON DELETE CASCADE,
  tool_name TEXT NOT NULL,
  input_json TEXT NOT NULL,
  output_json TEXT NOT NULL,
  exit_code INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_tool_executions_step_id
  ON tool_executions (step_id, created_at ASC);

CREATE TABLE IF NOT EXISTS verifications (
  id TEXT PRIMARY KEY,
  step_id TEXT NOT NULL REFERENCES task_steps(id) ON DELETE CASCADE,
  check_type TEXT NOT NULL,
  passed BOOLEAN NOT NULL,
  expected_value TEXT NOT NULL,
  actual_value TEXT NOT NULL,
  evidence_data_json TEXT NOT NULL,
  verified_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_verifications_step_id
  ON verifications (step_id, verified_at ASC);

CREATE TABLE IF NOT EXISTS approval_requests (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  step_id TEXT NOT NULL REFERENCES task_steps(id) ON DELETE CASCADE,
  risk_tier TEXT NOT NULL CHECK (
    risk_tier IN ('TIER_0', 'TIER_1', 'TIER_2', 'TIER_3', 'TIER_4')
  ),
  action_summary TEXT NOT NULL,
  target_resource TEXT NOT NULL,
  parameter_diff_json TEXT NOT NULL,
  approval_token TEXT NOT NULL UNIQUE,
  decision TEXT NOT NULL CHECK (
    decision IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')
  ),
  decided_by TEXT,
  decided_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_approval_requests_task_id
  ON approval_requests (task_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_pg_approval_requests_decision_created
  ON approval_requests (decision, created_at DESC);
`;

export const POSTGRES_BACKGROUND_JOBS_MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS background_jobs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  job_kind TEXT NOT NULL CHECK (
    job_kind IN ('AGENT_TASK', 'MEMORY_MAINTENANCE', 'MEMORY_REMEDIATION', 'PROACTIVE_REMEDIATION_SCAN', 'REMEDIATION_MAINTENANCE')
  ),
  goal TEXT NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN ('PENDING', 'SCHEDULED', 'RUNNING', 'RETRYING', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELLED')
  ),
  priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
  schedule_id TEXT,
  occurrence_id TEXT,
  task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  owner_principal_id TEXT,
  caller_role TEXT NOT NULL DEFAULT 'AGENT' CHECK (caller_role IN ('ADMIN', 'MEMBER', 'VIEWER', 'SYSTEM', 'AGENT')),
  idempotency_key TEXT,
  timezone TEXT NOT NULL DEFAULT 'UTC',
  scheduled_for TIMESTAMPTZ NOT NULL,
  next_attempt_at TIMESTAMPTZ,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  paused_reason TEXT,
  requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
  approval_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED' CHECK (
    approval_status IN ('NOT_REQUIRED', 'PENDING', 'APPROVED', 'REJECTED')
  ),
  approved_by TEXT,
  approved_at TIMESTAMPTZ,
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_retries INTEGER NOT NULL DEFAULT 3 CHECK (max_retries >= 0),
  base_retry_delay_ms INTEGER NOT NULL DEFAULT 1000 CHECK (base_retry_delay_ms >= 100),
  max_retry_delay_ms INTEGER NOT NULL DEFAULT 60000 CHECK (max_retry_delay_ms >= 100),
  execution_timeout_ms INTEGER NOT NULL DEFAULT 300000 CHECK (execution_timeout_ms >= 100),
  failure_category TEXT CHECK (
    failure_category IS NULL OR failure_category IN (
      'TRANSIENT', 'TIMEOUT', 'RATE_LIMIT', 'CRASH_INTERRUPTED',
      'APPROVAL_REJECTED', 'AUTHORIZATION', 'VALIDATION',
      'LEASE_LOST', 'STALE_TARGET', 'STALE_EVIDENCE', 'PERMANENT'
    )
  ),
  last_error TEXT,
  dead_lettered BOOLEAN NOT NULL DEFAULT FALSE,
  dead_lettered_at TIMESTAMPTZ,
  worker_id TEXT,
  lease_token TEXT,
  fencing_token BIGINT NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
  lease_expires_at TIMESTAMPTZ,
  lease_renewed_at TIMESTAMPTZ,
  remediation_proposal_id TEXT,
  payload_json TEXT,
  result_json TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_bg_jobs_dispatch
  ON background_jobs (priority DESC, next_attempt_at ASC, created_at ASC, id ASC)
  WHERE status IN ('SCHEDULED', 'RETRYING');

CREATE INDEX IF NOT EXISTS idx_pg_bg_jobs_running_lease_exp
  ON background_jobs (lease_expires_at ASC, updated_at ASC)
  WHERE status = 'RUNNING';

CREATE INDEX IF NOT EXISTS idx_pg_bg_jobs_schedule_running
  ON background_jobs (schedule_id, id)
  WHERE status = 'RUNNING' AND schedule_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_pg_bg_jobs_scope_status
  ON background_jobs (scope_type, scope_id, status, priority DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_pg_bg_jobs_schedule
  ON background_jobs (schedule_id, created_at DESC)
  WHERE schedule_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_pg_bg_jobs_dead_letter
  ON background_jobs (scope_type, scope_id, dead_lettered, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_bg_jobs_idempotency
  ON background_jobs (scope_type, scope_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL AND status != 'CANCELLED';

CREATE TABLE IF NOT EXISTS background_job_executions (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES background_jobs(id) ON DELETE CASCADE,
  attempt_number INTEGER NOT NULL CHECK (attempt_number >= 1),
  worker_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN ('RUNNING', 'SUCCEEDED', 'FAILED', 'TIMED_OUT', 'CANCELLED', 'AWAITING_APPROVAL')
  ),
  task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
  failure_category TEXT,
  error_summary TEXT,
  result_summary_json TEXT,
  started_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ,
  duration_ms BIGINT,
  created_at TIMESTAMPTZ NOT NULL,
  UNIQUE (job_id, attempt_number)
);

CREATE INDEX IF NOT EXISTS idx_pg_bg_job_exec_job
  ON background_job_executions (job_id, attempt_number ASC);

CREATE TABLE IF NOT EXISTS memory_maintenance_reports (
  id TEXT PRIMARY KEY,
  job_id TEXT REFERENCES background_jobs(id) ON DELETE SET NULL,
  schedule_id TEXT,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  operations_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('COMPLETED', 'PARTIAL', 'AWAITING_APPROVAL', 'FAILED')),
  summary_json TEXT NOT NULL,
  findings_json TEXT NOT NULL,
  recommendations_json TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_mmr_scope_created
  ON memory_maintenance_reports (scope_type, scope_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_pg_mmr_job
  ON memory_maintenance_reports (job_id)
  WHERE job_id IS NOT NULL;
`;

export const POSTGRES_EVENT_JOURNAL_MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS runtime_event_journal (
  seq BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  schema_version INTEGER NOT NULL DEFAULT 1,
  event_type TEXT NOT NULL,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  task_id TEXT,
  schedule_id TEXT,
  payload_json TEXT NOT NULL,
  timestamp TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_rej_scope_seq
  ON runtime_event_journal (scope_type, scope_id, seq ASC);

CREATE INDEX IF NOT EXISTS idx_pg_rej_timestamp
  ON runtime_event_journal (timestamp ASC);

CREATE INDEX IF NOT EXISTS idx_pg_rej_task_seq
  ON runtime_event_journal (task_id, seq ASC)
  WHERE task_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_pg_rej_schedule_seq
  ON runtime_event_journal (schedule_id, seq ASC)
  WHERE schedule_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS runtime_event_journal_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);
`;

export const POSTGRES_MEMORY_AND_EVIDENCE_MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS memories (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL CHECK (
    category IN (
      'USER_PREFERENCE',
      'PROJECT_FACT',
      'WORKFLOW_RULE',
      'FAILURE_PATTERN',
      'TOOL_INSIGHT',
      'LEARNED_PROCEDURE'
    )
  ),
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  key TEXT NOT NULL,
  content TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (
    status IN ('ACTIVE', 'PENDING_APPROVAL', 'ARCHIVED', 'SUPERSEDED')
  ),
  priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
  tags_json TEXT NOT NULL DEFAULT '[]',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  supersedes_id TEXT REFERENCES memories(id) ON DELETE SET NULL,
  superseded_by TEXT REFERENCES memories(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  last_accessed_at TIMESTAMPTZ,
  access_count INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0)
);

CREATE INDEX IF NOT EXISTS idx_pg_memories_scope
  ON memories (scope_type, scope_id, status);

CREATE INDEX IF NOT EXISTS idx_pg_memories_category
  ON memories (category, status);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_memories_unique_active_key
  ON memories (scope_type, scope_id, key)
  WHERE status = 'ACTIVE';

CREATE INDEX IF NOT EXISTS idx_pg_memories_supersedes_id
  ON memories (supersedes_id)
  WHERE supersedes_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_pg_memories_superseded_by
  ON memories (superseded_by)
  WHERE superseded_by IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_pg_memories_history
  ON memories (scope_type, scope_id, key, version ASC);

CREATE TABLE IF NOT EXISTS memory_task_injections (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  memory_id TEXT REFERENCES memories(id) ON DELETE SET NULL,
  char_count INTEGER NOT NULL CHECK (char_count >= 0),
  estimated_tokens INTEGER NOT NULL CHECK (estimated_tokens >= 0),
  injected_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_memory_injections_task_id
  ON memory_task_injections (task_id, injected_at ASC);

CREATE INDEX IF NOT EXISTS idx_pg_memory_injections_memory_id
  ON memory_task_injections (memory_id, injected_at ASC)
  WHERE memory_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS memory_embeddings (
  id TEXT PRIMARY KEY,
  memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
  model_id TEXT NOT NULL,
  model_revision TEXT NOT NULL DEFAULT 'main',
  dimensions INTEGER NOT NULL CHECK (dimensions > 0),
  embedding BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  UNIQUE (memory_id, model_id, model_revision)
);

CREATE INDEX IF NOT EXISTS idx_pg_memory_embeddings_memory_id
  ON memory_embeddings (memory_id);

CREATE INDEX IF NOT EXISTS idx_pg_memory_embeddings_model
  ON memory_embeddings (model_id, model_revision);

CREATE TABLE IF NOT EXISTS embedding_jobs (
  id TEXT PRIMARY KEY,
  memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  model_id TEXT NOT NULL,
  model_revision TEXT NOT NULL DEFAULT 'main',
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (
    status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED')
  ),
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts > 0),
  scheduled_at TIMESTAMPTZ NOT NULL,
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_embedding_jobs_claim
  ON embedding_jobs (status, scheduled_at ASC, created_at ASC, id ASC)
  WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS idx_pg_embedding_jobs_memory
  ON embedding_jobs (memory_id, model_id, model_revision, status);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_embedding_jobs_pending_unique
  ON embedding_jobs (memory_id, model_id, model_revision)
  WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS idx_pg_embedding_jobs_retention
  ON embedding_jobs (status, updated_at ASC, id ASC)
  WHERE status IN ('COMPLETED', 'FAILED', 'CANCELLED');

CREATE TABLE IF NOT EXISTS memory_evidence (
  seq BIGINT GENERATED BY DEFAULT AS IDENTITY NOT NULL,
  id TEXT PRIMARY KEY,
  memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
  source_type TEXT NOT NULL CHECK (
    source_type IN (
      'WEB_RESEARCH',
      'CODE_VERIFICATION',
      'TOOL_EXECUTION',
      'DOCUMENTATION',
      'USER_ASSERTION'
    )
  ),
  source_url TEXT,
  source_domain TEXT,
  source_title TEXT,
  snippet TEXT,
  snippet_hash TEXT NOT NULL,
  relationship TEXT NOT NULL CHECK (relationship IN ('SUPPORTS', 'CONTRADICTS', 'LIMITATION')),
  task_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_memory_evidence_memory_id
  ON memory_evidence (memory_id);

CREATE INDEX IF NOT EXISTS idx_pg_memory_evidence_domain
  ON memory_evidence (source_domain);

CREATE INDEX IF NOT EXISTS idx_pg_memory_evidence_hash
  ON memory_evidence (snippet_hash);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_memory_evidence_dedup
  ON memory_evidence (memory_id, snippet_hash, relationship);

CREATE INDEX IF NOT EXISTS idx_pg_memory_evidence_order
  ON memory_evidence (memory_id, created_at ASC, seq ASC, id ASC);

CREATE TABLE IF NOT EXISTS memory_claims (
  id TEXT PRIMARY KEY,
  memory_id TEXT REFERENCES memories(id) ON DELETE SET NULL,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  original_text TEXT NOT NULL,
  canonical_text TEXT NOT NULL,
  claim_hash TEXT NOT NULL,
  subject TEXT,
  predicate TEXT,
  qualifier TEXT,
  task_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_memory_claims_scope
  ON memory_claims (scope_type, scope_id);

CREATE INDEX IF NOT EXISTS idx_pg_memory_claims_memory_id
  ON memory_claims (memory_id);

CREATE INDEX IF NOT EXISTS idx_pg_memory_claims_task_id
  ON memory_claims (task_id);

CREATE INDEX IF NOT EXISTS idx_pg_memory_claims_hash
  ON memory_claims (claim_hash);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_memory_claims_scope_hash
  ON memory_claims (scope_type, scope_id, claim_hash);

CREATE TABLE IF NOT EXISTS memory_claim_links (
  memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
  claim_id TEXT NOT NULL REFERENCES memory_claims(id) ON DELETE CASCADE,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INVALIDATED')),
  invalidated_at TIMESTAMPTZ,
  invalidation_reason TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (memory_id, claim_id)
);

CREATE INDEX IF NOT EXISTS idx_pg_mcl_claim_id
  ON memory_claim_links (claim_id);

CREATE INDEX IF NOT EXISTS idx_pg_mcl_scope
  ON memory_claim_links (scope_type, scope_id);

CREATE INDEX IF NOT EXISTS idx_pg_mcl_memory_status
  ON memory_claim_links (memory_id, status);

CREATE INDEX IF NOT EXISTS idx_pg_mcl_claim_scope_status
  ON memory_claim_links (claim_id, scope_type, scope_id, status);

CREATE TABLE IF NOT EXISTS claim_evidence_associations (
  id TEXT PRIMARY KEY,
  claim_id TEXT NOT NULL REFERENCES memory_claims(id) ON DELETE CASCADE,
  evidence_id TEXT NOT NULL REFERENCES memory_evidence(id) ON DELETE CASCADE,
  memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  relationship TEXT NOT NULL CHECK (relationship IN ('SUPPORTS', 'CONTRADICTS', 'LIMITATION')),
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INVALIDATED')),
  invalidated_at TIMESTAMPTZ,
  invalidation_reason TEXT,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_cea_claim_evidence_active
  ON claim_evidence_associations (claim_id, evidence_id)
  WHERE status = 'ACTIVE';

CREATE INDEX IF NOT EXISTS idx_pg_cea_memory_id
  ON claim_evidence_associations (memory_id);

CREATE INDEX IF NOT EXISTS idx_pg_cea_claim_id
  ON claim_evidence_associations (claim_id);

CREATE INDEX IF NOT EXISTS idx_pg_cea_evidence_id
  ON claim_evidence_associations (evidence_id);

CREATE INDEX IF NOT EXISTS idx_pg_cea_scope
  ON claim_evidence_associations (scope_type, scope_id);

CREATE INDEX IF NOT EXISTS idx_pg_cea_memory_status
  ON claim_evidence_associations (memory_id, status);

CREATE INDEX IF NOT EXISTS idx_pg_cea_claim_scope_status_rel
  ON claim_evidence_associations (claim_id, scope_type, scope_id, status, relationship);

CREATE INDEX IF NOT EXISTS idx_pg_cea_scope_rel_status
  ON claim_evidence_associations (scope_type, scope_id, relationship, status);

CREATE TABLE IF NOT EXISTS claim_evidence_verifications (
  seq BIGINT GENERATED BY DEFAULT AS IDENTITY NOT NULL,
  id TEXT PRIMARY KEY,
  claim_id TEXT NOT NULL REFERENCES memory_claims(id) ON DELETE CASCADE,
  evidence_id TEXT NOT NULL REFERENCES memory_evidence(id) ON DELETE CASCADE,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  proposed_relationship TEXT NOT NULL CHECK (
    proposed_relationship IN ('SUPPORTS', 'CONTRADICTS', 'LIMITATION', 'INSUFFICIENT', 'AMBIGUOUS')
  ),
  verification_outcome TEXT NOT NULL CHECK (
    verification_outcome IN ('PROPOSED', 'INSUFFICIENT', 'AMBIGUOUS')
  ),
  verifier_id TEXT NOT NULL,
  verifier_version TEXT NOT NULL,
  prompt_policy_version TEXT NOT NULL,
  prompt_policy_hash TEXT NOT NULL,
  assumptions_hash TEXT NOT NULL DEFAULT '',
  assumptions_json TEXT NOT NULL DEFAULT '[]',
  confidence DOUBLE PRECISION,
  explanation TEXT NOT NULL,
  review_recommended BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL DEFAULT 'CURRENT' CHECK (status IN ('CURRENT', 'STALE')),
  stale_at TIMESTAMPTZ,
  stale_reason TEXT,
  task_id TEXT,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_cev_claim_id
  ON claim_evidence_verifications (claim_id);

CREATE INDEX IF NOT EXISTS idx_pg_cev_evidence_id
  ON claim_evidence_verifications (evidence_id);

CREATE INDEX IF NOT EXISTS idx_pg_cev_scope
  ON claim_evidence_verifications (scope_type, scope_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_cev_dedup_current
  ON claim_evidence_verifications (
    claim_id,
    evidence_id,
    verifier_id,
    verifier_version,
    prompt_policy_hash,
    assumptions_hash
  )
  WHERE status = 'CURRENT';

CREATE INDEX IF NOT EXISTS idx_pg_cev_status
  ON claim_evidence_verifications (claim_id, evidence_id, status);

CREATE INDEX IF NOT EXISTS idx_pg_cev_claim_scope_status
  ON claim_evidence_verifications (claim_id, scope_type, scope_id, status, created_at ASC, seq ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_pg_cev_claim_ev_scope_status
  ON claim_evidence_verifications (
    claim_id,
    evidence_id,
    scope_type,
    scope_id,
    status,
    proposed_relationship,
    verification_outcome
  );
`;

export const POSTGRES_MIGRATIONS: readonly PostgresMigrationDefinition[] = [
  {
    version: '001_worker_leases',
    description: 'Worker lease counters and leased ownership table',
    sql: POSTGRES_LEASE_MIGRATION_SQL
  },
  {
    version: '002_tasks',
    description: 'Workflow tasks, steps, tool executions, verifications, and approvals',
    sql: POSTGRES_TASKS_MIGRATION_SQL
  },
  {
    version: '003_background_jobs',
    description: 'Background jobs, execution attempts, and maintenance reports',
    sql: POSTGRES_BACKGROUND_JOBS_MIGRATION_SQL
  },
  {
    version: '004_event_journal',
    description: 'Persistent runtime event journal and replay watermark metadata',
    sql: POSTGRES_EVENT_JOURNAL_MIGRATION_SQL
  },
  {
    version: '005_memory_and_evidence',
    description: 'Memories, injections, embeddings, embedding jobs, evidence, claims, links, associations, and verifications',
    sql: POSTGRES_MEMORY_AND_EVIDENCE_MIGRATION_SQL
  }
];
