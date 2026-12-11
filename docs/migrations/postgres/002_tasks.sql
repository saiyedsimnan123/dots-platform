-- Dots Platform PostgreSQL Task Persistence Schema (Phase 5E.1)
-- Version: 002_tasks
-- Preserves SQLite workflow task state machine, optimistic locking, step ordering,
-- tool execution audit logs, verification records, and HITL approval requests.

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
