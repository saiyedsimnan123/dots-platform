-- Dots Platform PostgreSQL Distributed Worker Lease Schema (Phase 5D)
-- Version: 001_worker_leases
-- Guarantees multi-node mutual exclusion via partial unique index, row-level locking
-- (SELECT ... FOR UPDATE), UTC TIMESTAMPTZ comparison, and monotonic per-resource fencing tokens.

CREATE TABLE IF NOT EXISTS worker_lease_counters (
  resource_type TEXT NOT NULL CHECK (resource_type IN ('BACKGROUND_JOB', 'REMEDIATION', 'MAINTENANCE_SWEEP', 'CUSTOM')),
  resource_id TEXT NOT NULL,
  last_fencing_token BIGINT NOT NULL DEFAULT 0 CHECK (last_fencing_token >= 0),
  PRIMARY KEY (resource_type, resource_id)
);

CREATE TABLE IF NOT EXISTS worker_leases (
  id TEXT PRIMARY KEY,
  resource_type TEXT NOT NULL CHECK (resource_type IN ('BACKGROUND_JOB', 'REMEDIATION', 'MAINTENANCE_SWEEP', 'CUSTOM')),
  resource_id TEXT NOT NULL,
  worker_id TEXT NOT NULL,
  lease_token TEXT NOT NULL UNIQUE,
  fencing_token BIGINT NOT NULL CHECK (fencing_token >= 1),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'EXPIRED', 'RELEASED')),
  lease_duration_ms INTEGER NOT NULL CHECK (lease_duration_ms >= 50),
  acquired_at TIMESTAMPTZ NOT NULL,
  renewed_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  released_at TIMESTAMPTZ,
  metadata_json TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_worker_leases_active_resource
  ON worker_leases (resource_type, resource_id)
  WHERE status = 'ACTIVE';

CREATE INDEX IF NOT EXISTS idx_pg_worker_leases_status_expires
  ON worker_leases (status, expires_at);

CREATE INDEX IF NOT EXISTS idx_pg_worker_leases_fencing
  ON worker_leases (resource_type, resource_id, fencing_token DESC);
