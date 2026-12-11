# Phase 5E.1 — Shared PostgreSQL Persistence Foundation Audit & Architecture Record

**Repository:** DOTS Platform  
**Branch:** `main`  
**Starting Baseline Commit:** `18274ad6eddd6d2fcd60e594dbb4c8f38e2bcd55`  
**Target Environment Validated:** Node.js `v24.22.3`, PostgreSQL `17.12` (`pg` Pool client), SQLite (`node:sqlite`)  
**Remote Predecessor CI Status:** GitHub Actions run `48750199682` on commit `18274ad6eddd6d2fcd60e594dbb4c8f38e2bcd55` completed with `conclusion: success` for both `Typecheck, Unit & SQLite Integration Tests` and `PostgreSQL 17 Distributed Lease Integration Tests`.

---

## 1. Executive Summary & Readiness Boundary

Phase 5E.1 establishes Stage 1 of the shared PostgreSQL persistence architecture for multi-host DOTS deployments without breaking SQLite local development or existing single-node deployments.

### What IS Ready for Shared PostgreSQL Multi-Host Persistence (Stage 1)
- **Shared PostgreSQL Database Foundation:** `PostgresDatabaseManager` (`src/storage/postgres-database.ts`) provides pooled connections (`pg` Pool), transaction boundary helpers (`withTransaction`), advisory-locked idempotent migrations (`pg_schema_migrations`), credential redaction (`sanitizePostgresUrl` & error scrubbers), bounded `LIMIT`/`OFFSET` guards, UTC `TIMESTAMPTZ` normalization, and live `checkHealth()` diagnostics.
- **Versioned PostgreSQL Migrations:**
  - `docs/migrations/postgres/001_worker_leases.sql` (`worker_lease_counters`, `worker_leases`)
  - `docs/migrations/postgres/002_tasks.sql` (`tasks`, `task_steps`, `tool_executions`, `verifications`, `approval_requests`)
  - `docs/migrations/postgres/003_background_jobs.sql` (`background_jobs`, `background_job_executions`, `memory_maintenance_reports`)
  - Bundled in `src/storage/postgres-migrations.ts` (`POSTGRES_MIGRATIONS`).
- **Task Persistence (`TaskRepository` + `PostgresTaskStore`):** Supports SQLite and PostgreSQL via shared async APIs (`*Async`), preserves `TaskStateMachine` validation, optimistic concurrency checks (`ConcurrencyConflictError`), batch step insertion, tool executions, verifications, and HITL approval token lifecycle.
- **Background Job Persistence (`BackgroundJobRepository` + `PostgresBackgroundJobStore`):** Supports PostgreSQL atomic claiming via `FOR UPDATE SKIP LOCKED`, cross-process `maxConcurrentForType` enforcement through `PostgresLeaseAdapter`, monotonic fencing token rejection (`LeaseFencingError`), idempotency key deduplication, exponential backoff retries, dead-letter tracking, crash reclamation, and maintenance report storage.
- **Fail-Closed Guarantees:**
  - `storageBackend='postgres'` rejects `leaseBackend='sqlite'` (`ValidationError`).
  - Missing `DOTS_POSTGRES_URL` / `DATABASE_URL` / `postgresExecutor` or unreachable PostgreSQL fails closed (`PersistenceInitializationError`) and never falls back to SQLite.
  - Calling `.db`, `.leaseRepo`, or synchronous SQLite repository methods in PostgreSQL mode throws explicit `ValidationError` messages.

### What Is NOT Multi-Host Ready Yet (Deferred to Later Phase 5E Stages)
The DOTS platform as a whole is **NOT** fully multi-host ready after Stage 1. The following repositories remain local SQLite-backed in Phase 5E.1:
1. `MemoryRepository`, `MemoryEmbeddingRepository`, `EmbeddingJobRepository` (memories, claims, evidence, claim-evidence associations, claim verifications, vectors)
2. `EventJournalRepository` & live SSE cross-node pub/sub fanout (`RuntimeEventBus`)
3. `ScheduleRepository` (`schedules`, `schedule_occurrences`)
4. `RemediationRepository` (`memory_remediation_proposals`, approvals, history, policies, scan/maintenance runs)
5. `AuditRepository` (`audit_events`) and `TokenBudgetTracker` (`token_usages`)
6. `ConversationRepository` (`conversations`, `conversation_messages`)

### Hybrid Stage-1 SQLite Foreign-Key Bridge
In SQLite `src/storage/db.ts`, `audit_events`, `token_usages`, `memory_task_injections`, `schedules`, `schedule_occurrences`, and `proactive_scan_runs` contain SQLite foreign keys referencing `tasks(id)` and/or `memory_maintenance_reports(id)`. When `storageBackend='postgres'`, `tasks` and `background_jobs` reside exclusively in PostgreSQL (zero SQLite mirroring). After SQLite migrations finish with `PRAGMA foreign_keys = ON`, `DotsRuntime` calls `this.db.setForeignKeysEnabled(false)` **only** when `storageBackend='postgres'`. Normal `sqlite` mode keeps `PRAGMA foreign_keys = ON`. Once audit, budget, schedule, and memory tables migrate to PostgreSQL in Stage 2/3, this temporary hybrid bridge will be removed.

---

## 2. Configuration & Runtime Lifecycle

New configuration fields in `src/runtime/config.ts`:
- `DOTS_STORAGE_BACKEND` (`storageBackend`): `'sqlite'` (default) or `'postgres'`
- `DOTS_POSTGRES_URL` (`postgresUrl`, falls back to `DATABASE_URL` when `storageBackend='postgres'`)
- `DOTS_POSTGRES_POOL_MAX` (`postgresPoolMax`, default `10`)
- `DOTS_POSTGRES_IDLE_TIMEOUT_MS` (`postgresIdleTimeoutMs`, default `30000`)
- `DOTS_POSTGRES_CONNECTION_TIMEOUT_MS` (`postgresConnectionTimeoutMs`, default `10000`)
- `DOTS_POSTGRES_SSL` (`postgresSsl`, default `false`)

Coherence rules:
- When `storageBackend === 'postgres'` and `leaseBackend` is omitted, `leaseBackend` defaults to `'postgres'`.
- Combining `storageBackend === 'postgres'` with explicit `leaseBackend === 'sqlite'` fails closed with `ValidationError`.
- `DotsRuntime.start()` runs `await this.postgresDb.initialize()` before starting scheduler, background orchestrator, or embedding lifecycle workers.
- `DotsRuntime.stop()` drains `scheduler` and `backgroundOrchestrator`, closes `leaseAdapter`, closes the `postgresDb` pool cleanly, and closes SQLite.
- `DotsRuntime.getHealth()` and `checkHealthAsync()` expose `storageBackend`, `leaseBackend`, `postgresConfigured`, `connected`, `initialized`, `appliedMigrations`, and `sanitizedTarget` with passwords, usernames, and sensitive query keys masked (`***`).

---

## 3. Non-Destructive SQLite-to-PostgreSQL Migration & Rollback Plan

Implemented in `src/storage/sqlite-to-postgres-migrator.ts` (`migrateSqliteTasksAndJobsToPostgres`):
- **Opt-In Only:** Never executed automatically during runtime startup.
- **Dry-Run Preflight:** `migrateSqliteTasksAndJobsToPostgres(sqliteDb, pgDb, { dryRun: true })` inspects row counts across all 8 tables without modifying PostgreSQL.
- **FK-Ordered Transactional Copy:** Migrates `tasks` -> `task_steps` -> `tool_executions` -> `verifications` -> `approval_requests` -> `background_jobs` -> `background_job_executions` -> `memory_maintenance_reports` inside a single PostgreSQL transaction using `ON CONFLICT (id) DO NOTHING`, recording warnings if historical SQLite rows had dangling optional task/job references.
- **Post-Copy Verification:** Computes pre/post PostgreSQL row counts and verifies `targetCountAfter >= sourceCount` across every migrated table.
- **Non-Destructive Rollback:** The source SQLite file is never modified or truncated. If rollback before cutover or post-cutover reversion is needed before PostgreSQL-only writes must be retained, stopping writers and restoring `DOTS_STORAGE_BACKEND=sqlite` points runtime services back to the intact SQLite database (optionally running the migrator tool again or reconciling newly created PostgreSQL rows separately).

---

## 4. Architecture & Async Safety Updates Across Runtime Subsystems

Updated to support asynchronous PostgreSQL calls when `isPostgres === true` while keeping all synchronous SQLite paths intact:
- `src/security/memory-authorizer.ts` (`authorizeUserAsync`, `authorizeAgentAsync`, delegating to sync methods when `!taskRepo?.isPostgres` so existing harnesses stay compatible)
- `src/security/host-authority.ts` (`createTaskAsync`)
- `src/security/approval-broker.ts` (`requestApprovalAsync`, `submitDecisionAsync`, `isApprovedAsync`)
- `src/verification/verifier.ts` (`verifyAsync`)
- `src/orchestrator/compensation.ts` (`compensate` via async step/execution reads)
- `src/storage/recovery.ts` (`reconcileInterruptedTasksAsync`)
- `src/memory/memory-service.ts` (`recordTaskInjectionAsync`, `recordTaskInjectionsBatchAsync`, PostgreSQL-safe `buildTaskMemoryContextAsync`, constructor SQLite equality guard updated for `!taskRepo.isPostgres`)
- `src/memory/evidence-verifier.ts` (constructor SQLite equality guard updated for `!taskRepo.isPostgres`)
- `src/orchestrator/coordinator.ts` (async step/execution/verification/approval/replan persistence + PG `createStepsBatchAsync`)
- `src/tasks/task-workflow-service.ts` (`cancelTaskAsync`, `getTaskAsync`, `getTaskResultAsync`, `listTasksAsync`)
- `src/scheduler/background-orchestrator.ts` (`submitJobAsync`, `getJobAsync`, `listJobsAsync`, `listExecutionsAsync`, `pauseJobAsync`, `resumeJobAsync`, `cancelJobAsync`, `approveJobAsync`, `ensureSystemTaskAsync`, async tick/recovery paths)
- `src/scheduler/task-scheduler.ts` (`cancelScheduleAsync`, async occurrence-to-task creation, approval gates, recovery)
- `src/memory/memory-maintenance-service.ts` (`getReportAsync`, `listReportsAsync`, async maintenance report save)
- `src/memory/memory-remediation-service.ts` (`runProactiveMonitorAsync`, `approveProposalAsync`, `approveProposalsBatchAsync`, `cancelProposalAsync`, `enqueueExecutionJobAsync`, async dead-letter count & recovery helpers)
- `src/api/http-server.ts` & `src/cli/main.ts` (routed async task, approval, schedule cancel, background job, maintenance report, and remediation handlers + HTTP `503` mapping for persistence errors + `/api/health` async DB diagnostics)

---

## 5. Verification Coverage

- **Unit Guarantees (`tests/unit/phase_5e1_persistence_architecture.test.ts`):**
  - Config coherence (`postgres` storage + `sqlite` leases rejected; default `postgres` lease pairing).
  - URL credential redaction and error/health sanitization (`sanitizePostgresUrl` & driver error parameter redaction).
  - Fail-closed startup in `DotsRuntime` when missing credentials or unreachable PostgreSQL (no silent fallback to SQLite).
  - Fail-closed guards on synchronous SQLite methods and `.db` / `.leaseRepo` getters when `backend='postgres'`.
  - Query limit/offset bounds, UTC timestamp validation, transaction rollback propagation.
- **Real PostgreSQL 17 Integration (`tests/postgres/phase_5e1_shared_postgres_persistence.integration.test.ts` & `pg_job_claim_child.ts`):**
  1. Advisory-locked migrations across concurrent managers, on-disk SQL parity, and redacted health checks.
  2. `TaskRepository` optimistic concurrency (`ConcurrencyConflictError`), batch steps, tool executions, verifications, approval token lifecycle, and transaction rollback.
  3. Multi-process `FOR UPDATE SKIP LOCKED` job claiming across 4 OS child processes (`maxGlobalConcurrent = 6`, 12 total jobs, zero duplicates, strict cap enforcement).
  4. Stale worker fencing rejection (`LeaseFencingError`) after lease expiration/reclamation, idempotent job submission, retry exhaustion, and dead-lettering.
  5. Two independent `DotsRuntime` + `DotsHttpServer` instances connected to shared PostgreSQL executing cross-host background jobs & tasks, enforcing workspace isolation (`403` cross-tenant), zero rows written to SQLite `tasks`/`background_jobs`, and startup crash recovery on a third instance.
  6. Non-destructive SQLite-to-PostgreSQL migrator (`dryRun`, transactional transfer, idempotent re-run, source preservation).
