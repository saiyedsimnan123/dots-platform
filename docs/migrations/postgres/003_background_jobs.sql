-- Dots Platform PostgreSQL Background Jobs & Executions Schema (Phase 5E.1)
-- Version: 003_background_jobs
-- Supports multi-process/multi-host background job claiming (FOR UPDATE SKIP LOCKED),
-- atomic lease/fencing validation, bounded retries, dead-letter tracking,
-- idempotency keys, and memory maintenance report storage.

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
