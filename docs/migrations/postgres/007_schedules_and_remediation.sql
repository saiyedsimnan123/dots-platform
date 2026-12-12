-- DOTS Platform - Phase 5E.4 Wave 2 Shared PostgreSQL Schedules & Memory Remediation Migration

CREATE TABLE IF NOT EXISTS schedules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  goal TEXT NOT NULL,
  schedule_type TEXT NOT NULL CHECK (schedule_type IN ('ONE_TIME', 'INTERVAL', 'CRON')),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'PAUSED', 'COMPLETED', 'CANCELLED')),
  run_at TIMESTAMPTZ,
  interval_ms INTEGER CHECK (interval_ms IS NULL OR interval_ms >= 1000),
  cron_expression TEXT,
  timezone TEXT NOT NULL DEFAULT 'UTC',
  priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
  job_kind TEXT NOT NULL DEFAULT 'AGENT_TASK' CHECK (
    job_kind IN (
      'AGENT_TASK',
      'MEMORY_MAINTENANCE',
      'MEMORY_REMEDIATION',
      'PROACTIVE_REMEDIATION_SCAN',
      'REMEDIATION_MAINTENANCE'
    )
  ),
  maintenance_config_json TEXT,
  max_retries INTEGER NOT NULL DEFAULT 0 CHECK (max_retries >= 0),
  retry_backoff_ms INTEGER NOT NULL DEFAULT 5000 CHECK (retry_backoff_ms >= 100),
  execution_timeout_ms INTEGER NOT NULL DEFAULT 300000 CHECK (execution_timeout_ms >= 100),
  require_approval BOOLEAN NOT NULL DEFAULT FALSE,
  owner_principal_id TEXT,
  missed_run_policy TEXT NOT NULL DEFAULT 'SKIP' CHECK (missed_run_policy IN ('SKIP', 'RUN_ONCE')),
  overlap_policy TEXT NOT NULL DEFAULT 'SKIP' CHECK (overlap_policy IN ('SKIP')),
  max_consecutive_failures INTEGER NOT NULL DEFAULT 3 CHECK (max_consecutive_failures >= 1),
  consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  metadata_json TEXT,
  next_run_at TIMESTAMPTZ,
  last_run_at TIMESTAMPTZ,
  last_task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
  paused_reason TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_schedules_status_next_run
  ON schedules (status, next_run_at);

CREATE INDEX IF NOT EXISTS idx_pg_schedules_due_priority
  ON schedules (status, next_run_at, priority DESC, id ASC);

CREATE INDEX IF NOT EXISTS idx_pg_schedules_scope
  ON schedules (scope_type, scope_id, status);

CREATE TABLE IF NOT EXISTS schedule_occurrences (
  id TEXT PRIMARY KEY,
  schedule_id TEXT NOT NULL REFERENCES schedules(id) ON DELETE CASCADE,
  occurrence_key TEXT NOT NULL,
  scheduled_for TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN (
      'CLAIMED',
      'TASK_CREATED',
      'RUNNING',
      'AWAITING_APPROVAL',
      'SUCCEEDED',
      'FAILED',
      'CANCELLED',
      'SKIPPED_OVERLAP',
      'SKIPPED_MISSED'
    )
  ),
  task_id TEXT UNIQUE REFERENCES tasks(id) ON DELETE SET NULL,
  claimed_at TIMESTAMPTZ NOT NULL,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  error_summary TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  UNIQUE (schedule_id, occurrence_key)
);

CREATE INDEX IF NOT EXISTS idx_pg_schedule_occ_schedule_status
  ON schedule_occurrences (schedule_id, status);

CREATE INDEX IF NOT EXISTS idx_pg_schedule_occ_status
  ON schedule_occurrences (status);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_schedule_occ_one_active
  ON schedule_occurrences (schedule_id)
  WHERE status IN ('CLAIMED', 'TASK_CREATED', 'RUNNING', 'AWAITING_APPROVAL');

CREATE TABLE IF NOT EXISTS proactive_scan_runs (
  id TEXT PRIMARY KEY,
  schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
  occurrence_id TEXT REFERENCES schedule_occurrences(id) ON DELETE SET NULL,
  background_job_id TEXT REFERENCES background_jobs(id) ON DELETE SET NULL,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  trigger TEXT NOT NULL CHECK (trigger IN ('MANUAL', 'SCHEDULED')),
  status TEXT NOT NULL CHECK (status IN ('RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED')),
  requested_by TEXT NOT NULL,
  worker_id TEXT,
  fencing_token INTEGER,
  scanned_memories_count INTEGER NOT NULL DEFAULT 0 CHECK (scanned_memories_count >= 0),
  findings_count INTEGER NOT NULL DEFAULT 0 CHECK (findings_count >= 0),
  findings_by_category_json TEXT NOT NULL DEFAULT '{}',
  proposals_created_count INTEGER NOT NULL DEFAULT 0 CHECK (proposals_created_count >= 0),
  proposals_deduplicated_count INTEGER NOT NULL DEFAULT 0 CHECK (proposals_deduplicated_count >= 0),
  partial_failure_count INTEGER NOT NULL DEFAULT 0 CHECK (partial_failure_count >= 0),
  errors_json TEXT NOT NULL DEFAULT '[]',
  findings_json TEXT NOT NULL DEFAULT '[]',
  report_id TEXT REFERENCES memory_maintenance_reports(id) ON DELETE SET NULL,
  started_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ,
  duration_ms INTEGER,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_scan_runs_schedule
  ON proactive_scan_runs (schedule_id, created_at DESC);

CREATE TABLE IF NOT EXISTS memory_remediation_proposals (
  id TEXT PRIMARY KEY,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  finding_type TEXT NOT NULL CHECK (
    finding_type IN (
      'STALE_MEMORY',
      'CONFLICTING_CLAIMS',
      'EVIDENCE_UNSUPPORTED',
      'INVALIDATED_VERIFICATION',
      'REPEATED_VERIFICATION_FAILURES',
      'LOW_CONFIDENCE',
      'REVERIFICATION_REQUIRED'
    )
  ),
  action_type TEXT NOT NULL CHECK (
    action_type IN (
      'REVERIFY_MEMORY',
      'MARK_POTENTIALLY_STALE',
      'PROPOSE_CORRECTION',
      'PROPOSE_SUPERSEDE',
      'PROPOSE_ARCHIVE',
      'REQUEST_HUMAN_REVIEW'
    )
  ),
  status TEXT NOT NULL CHECK (
    status IN (
      'DETECTED',
      'PROPOSED',
      'AWAITING_APPROVAL',
      'APPROVED',
      'EXECUTING',
      'RETRYING',
      'COMPLETED',
      'REJECTED',
      'EXPIRED',
      'CANCELLED',
      'FAILED'
    )
  ),
  target_memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
  target_key TEXT NOT NULL,
  target_status_at_proposal TEXT NOT NULL,
  target_version INTEGER NOT NULL,
  target_content_hash TEXT NOT NULL,
  claim_id TEXT,
  evidence_id TEXT,
  report_id TEXT REFERENCES memory_maintenance_reports(id) ON DELETE SET NULL,
  schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
  background_job_id TEXT REFERENCES background_jobs(id) ON DELETE SET NULL,
  scan_run_id TEXT REFERENCES proactive_scan_runs(id) ON DELETE SET NULL,
  dedup_key TEXT NOT NULL,
  reason TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH')),
  action_payload_json TEXT NOT NULL DEFAULT '{}',
  evidence_snapshot_json TEXT NOT NULL,
  evidence_snapshot_hash TEXT NOT NULL,
  proposal_digest TEXT NOT NULL,
  requires_approval BOOLEAN NOT NULL DEFAULT TRUE,
  created_by TEXT NOT NULL,
  owner_principal_id TEXT,
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_retries INTEGER NOT NULL DEFAULT 2 CHECK (max_retries >= 0),
  next_retry_at TIMESTAMPTZ,
  last_error TEXT,
  failure_category TEXT,
  result_json TEXT,
  detected_at TIMESTAMPTZ NOT NULL,
  proposed_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_remediation_active_dedup
  ON memory_remediation_proposals (scope_type, scope_id, target_memory_id, action_type, dedup_key)
  WHERE status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED', 'EXECUTING', 'RETRYING');

CREATE INDEX IF NOT EXISTS idx_pg_remediation_scope_status
  ON memory_remediation_proposals (scope_type, scope_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_pg_remediation_target
  ON memory_remediation_proposals (target_memory_id, status);

CREATE INDEX IF NOT EXISTS idx_pg_remediation_scan_run
  ON memory_remediation_proposals (scan_run_id);

CREATE TABLE IF NOT EXISTS remediation_approvals (
  id TEXT PRIMARY KEY,
  proposal_id TEXT NOT NULL UNIQUE REFERENCES memory_remediation_proposals(id) ON DELETE CASCADE,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('APPROVED', 'REJECTED')),
  decided_by TEXT NOT NULL,
  decided_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  bound_proposal_digest TEXT NOT NULL,
  bound_action_type TEXT NOT NULL,
  bound_target_memory_id TEXT NOT NULL,
  bound_target_version INTEGER NOT NULL,
  bound_target_content_hash TEXT NOT NULL,
  bound_evidence_snapshot_hash TEXT NOT NULL,
  approval_signature TEXT NOT NULL,
  reason TEXT,
  consumed_at TIMESTAMPTZ,
  consumed_by_job_id TEXT,
  expired_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS memory_remediation_events (
  id TEXT PRIMARY KEY,
  proposal_id TEXT NOT NULL REFERENCES memory_remediation_proposals(id) ON DELETE CASCADE,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  from_status TEXT,
  to_status TEXT NOT NULL,
  actor TEXT NOT NULL,
  reason TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_remediation_events_proposal
  ON memory_remediation_events (proposal_id, created_at ASC);

CREATE TABLE IF NOT EXISTS remediation_approval_policies (
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  approval_expiration_ms INTEGER NOT NULL CHECK (approval_expiration_ms >= 100),
  authorized_approver_roles_json TEXT NOT NULL,
  require_reason_on_approve BOOLEAN NOT NULL DEFAULT FALSE,
  require_reason_on_reject BOOLEAN NOT NULL DEFAULT FALSE,
  max_pending_proposals INTEGER NOT NULL DEFAULT 200 CHECK (max_pending_proposals >= 1),
  max_proposals_per_scan INTEGER NOT NULL DEFAULT 50 CHECK (max_proposals_per_scan >= 1),
  max_findings_per_scan INTEGER NOT NULL DEFAULT 100 CHECK (max_findings_per_scan >= 1),
  max_batch_approve_size INTEGER NOT NULL DEFAULT 25 CHECK (max_batch_approve_size >= 1),
  lease_cleanup_retention_ms INTEGER NOT NULL DEFAULT 86400000 CHECK (lease_cleanup_retention_ms >= 100),
  updated_by TEXT NOT NULL,
  reason TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (scope_type, scope_id)
);

CREATE TABLE IF NOT EXISTS remediation_policy_events (
  id TEXT PRIMARY KEY,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  changed_by TEXT NOT NULL,
  reason TEXT,
  previous_policy_json TEXT,
  new_policy_json TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS remediation_maintenance_runs (
  id TEXT PRIMARY KEY,
  schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
  background_job_id TEXT REFERENCES background_jobs(id) ON DELETE SET NULL,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
  scope_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('COMPLETED', 'PARTIAL', 'FAILED')),
  worker_id TEXT,
  fencing_token INTEGER,
  expired_proposals_count INTEGER NOT NULL DEFAULT 0,
  expired_approvals_count INTEGER NOT NULL DEFAULT 0,
  abandoned_executions_recovered_count INTEGER NOT NULL DEFAULT 0,
  retried_jobs_count INTEGER NOT NULL DEFAULT 0,
  permanently_failed_jobs_count INTEGER NOT NULL DEFAULT 0,
  cleaned_leases_count INTEGER NOT NULL DEFAULT 0,
  errors_json TEXT NOT NULL DEFAULT '[]',
  started_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ NOT NULL,
  duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
  created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_remed_maint_schedule
  ON remediation_maintenance_runs (schedule_id, created_at DESC);
