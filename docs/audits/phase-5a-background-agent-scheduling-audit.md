# Phase 5A — Intelligent Background Agent & Scheduling Architecture

- **Repository:** `dots-platform`
- **Branch:** `main`
- **Baseline Commit:** `9ea43b1f43a830a13fc7f274abafc4cb10934242`
- **Scope:** Foundation for persistent timezone-aware scheduling, concurrent background agent orchestration with retry/dead-letter recovery, intelligent memory maintenance integration, human approval gating, and HTTP/CLI parity.

---

## 1. Architecture Discovered & Reused

Before implementing Phase 5A, the existing codebase already provided:
- **`TaskScheduler` & `ScheduleRepository` (Phase 8B):** Persistent SQLite-backed `ONE_TIME` and `INTERVAL` schedules (`schedules`, `schedule_occurrences`), DB-enforced uniqueness (`UNIQUE(schedule_id, occurrence_key)`, partial active-occurrence index), 5-point crash recovery, overlap prevention (`SKIP`), missed-run policies (`SKIP | RUN_ONCE`), and auto-pause after `maxConsecutiveFailures`.
- **`CrashRecoveryEngine`:** Boot-time reconciliation of interrupted `PLANNING | EXECUTING | VERIFYING | RECOVERING` tasks into bounded retries or `FAILED`.
- **`MemoryService`, `MemoryRepository`, & `EvidenceVerificationEngine`:** Scope-isolated memory CRUD/versioning/supersession, structured claim-evidence verification, lifecycle invalidation, and `listClaimConflicts` conflict surfacing.
- **`HostMemoryAuthority` & `MemoryAuthorizer`:** HMAC-SHA256 sealed `CallerContext`, host-attested task scopes, and separation of `ADMIN`/`MEMBER`/`VIEWER`/`AGENT` capabilities (`AGENT` strictly locked to `READ` + `WRITE`, never `APPROVE` or `DELETE`).
- **`ApprovalBroker` & `AuditRepository`:** Human-in-the-loop approval tokens and SHA-256 hash-chained `audit_events`.

Phase 5A extends this architecture without duplicating any existing storage, scheduler, or security primitive.

---

## 2. Database Changes (Migration `015_phase5a_background_scheduling`)

Added in [`src/storage/db.ts`](file:///workspaces/dots-platform/src/storage/db.ts#L710-L875):

1. **`schedules` table upgrade (preserving existing rows & FK integrity):**
   - Expanded `schedule_type` constraint to `'ONE_TIME' | 'INTERVAL' | 'CRON'`.
   - Added columns: `cron_expression`, `timezone` (`DEFAULT 'UTC'`), `priority` (`0..100`, `DEFAULT 50`), `job_kind` (`'AGENT_TASK' | 'MEMORY_MAINTENANCE'`), `maintenance_config_json`, `max_retries`, `retry_backoff_ms`, `execution_timeout_ms`, `require_approval`, `owner_principal_id`.
   - Added composite index `idx_schedules_due_priority ON schedules(status, next_run_at, priority DESC, id ASC)`.
2. **`background_jobs` table:**
   - Enforces full lifecycle state set: `'PENDING' | 'SCHEDULED' | 'RUNNING' | 'RETRYING' | 'PAUSED' | 'COMPLETED' | 'FAILED' | 'CANCELLED'`.
   - Stores priority, schedule/occurrence/task links, `scope_type`/`scope_id`, `owner_principal_id`, `caller_role`, `idempotency_key`, `timezone`, `scheduled_for`, `next_attempt_at`, approval state (`requires_approval`, `approval_status`, `approved_by`, `approved_at`), bounded retry & timeout budgets (`attempt_count`, `max_retries`, `base_retry_delay_ms`, `max_retry_delay_ms`, `execution_timeout_ms`), categorized failures (`failure_category`), and dead-letter state (`dead_lettered`, `dead_lettered_at`).
   - Enforces scope-bounded active idempotency via partial unique index `idx_bg_jobs_idempotency ON background_jobs(scope_type, scope_id, idempotency_key) WHERE idempotency_key IS NOT NULL AND status != 'CANCELLED'`.
   - Indexed for priority dispatch (`idx_bg_jobs_dispatch`), scope filtering (`idx_bg_jobs_scope_status`), schedule lookup (`idx_bg_jobs_schedule`), and dead-letter inspection (`idx_bg_jobs_dead_letter`).
3. **`background_job_executions` table:**
   - Persistent per-attempt execution log (`attempt_number`, `worker_id`, `status`, `task_id`, `failure_category`, `error_summary`, `result_summary_json`, `started_at`, `completed_at`, `duration_ms`) with `UNIQUE(job_id, attempt_number)`.
4. **`memory_maintenance_reports` table:**
   - Persistent scoped maintenance telemetry (`job_id`, `schedule_id`, `scope_type`, `scope_id`, `requested_by`, `operations_json`, `status`, `summary_json`, `findings_json`, `recommendations_json`, `created_at`) indexed by `(scope_type, scope_id, created_at DESC)` and `job_id`.

---

## 3. Scheduling Engine & Background Task Lifecycle

### Cron & Timezone Support ([`src/scheduler/cron.ts`](file:///workspaces/dots-platform/src/scheduler/cron.ts))
- Supports 5-field standard cron expressions (`minute hour dom month dow`) plus presets (`@hourly`, `@daily`, `@midnight`, `@weekly`, `@monthly`, `@yearly`, `@annually`) and named months/weekdays.
- Uses `Intl.DateTimeFormat` IANA timezone validation and wall-clock evaluation:
  - Correctly handles UTC offsets, seasonal standard/daylight shifts (e.g., `America/New_York` EST `UTC-5` vs EDT `UTC-4`), and spring-forward DST gaps without fabricating invalid local wall times.
  - Supports CRON missed-run policies (`SKIP` and `RUN_ONCE`) via `evaluateCronWindow`.

### Task Lifecycle & State Machine ([`src/domain/state-machine.ts`](file:///workspaces/dots-platform/src/domain/state-machine.ts), [`src/scheduler/background-orchestrator.ts`](file:///workspaces/dots-platform/src/scheduler/background-orchestrator.ts))
- **Standard Path:** `PENDING` → `SCHEDULED` → `RUNNING` → `COMPLETED`
- **Exception / Governance Paths:**
  - Approval Gate: `PAUSED` (`approvalStatus='PENDING'`) → (`APPROVED`) `SCHEDULED` or (`REJECTED`) `FAILED` (`failureCategory='APPROVAL_REJECTED'`)
  - Transient Failure / Timeout: `RUNNING` → `RETRYING` (exponential backoff `min(maxRetryDelayMs, baseRetryDelayMs * 2^(attempt - 1))`) → `RUNNING`
  - Exhausted Retries / Non-Retryable Error (`AUTHORIZATION`, `VALIDATION`, `PERMANENT`): `FAILED` with `deadLettered = true`
  - Manual Activation Control / Cancellation: `PAUSED` ↔ `SCHEDULED`/`PENDING`, any non-terminal → `CANCELLED`
- **Concurrency & Duplicate Prevention:**
  - `BackgroundAgentOrchestrator` supports configurable `maxConcurrentWorkers` (`DOTS_BACKGROUND_WORKER_CONCURRENCY`, default `3`) claiming jobs atomically inside SQLite `BEGIN IMMEDIATE` transactions (`tryClaimNextJob`), preventing duplicate claims or overlapping per-schedule execution.
  - `TaskScheduler` supports `maxConcurrentSchedules` (`DOTS_SCHEDULER_MAX_CONCURRENT`, default `2` in runtime config; default `1` when constructed standalone) across distinct schedules while preserving strict overlap=SKIP per schedule.
- **Shutdown & Restart Recovery:**
  - `BackgroundAgentOrchestrator.stop(timeoutMs)` stops timers and awaits in-flight workers up to the drain timeout.
  - On restart, `recoverInterruptedJobs(now)` reconciles jobs stuck in `RUNNING` with `failureCategory = 'CRASH_INTERRUPTED'`, scheduling bounded retry if attempts remain or dead-lettering if exhausted.

---

## 4. Intelligent Memory Maintenance ([`src/memory/memory-maintenance-service.ts`](file:///workspaces/dots-platform/src/memory/memory-maintenance-service.ts))

Supports scheduled (`jobKind: 'MEMORY_MAINTENANCE'`) and on-demand background operations strictly scoped to `(scopeType, scopeId)`:
- `VERIFY_MEMORIES`: Verifies active claim-evidence pairs lacking `CURRENT` verification via `EvidenceVerificationEngine`.
- `DETECT_STALE`: Flags `ACTIVE` memories exceeding `staleAfterDays` or holding `STALE` verification records without mutating/archiving/deleting them (`autoMutatedCount = 0`; human approval explicitly required).
- `CONSISTENCY_CHECK`: Surfaces inactive (`ARCHIVED`/`SUPERSEDED`) memories retaining `CURRENT` verifications or `ACTIVE` memories left with invalidated-only associations.
- `MONITOR_CONFLICTS`: Aggregates active conflicts from `MemoryService.listClaimConflicts` by `ClaimConflictType` and emits audit + `maintenance.conflict_detected` events.
- `RETRY_VERIFICATIONS`: Retries `STALE` or unverified active claim-evidence pairs within configured `retryLimit`, propagating transient provider/rate-limit errors when job retry budgets are enabled.
- Persists all outcomes, findings, and recommendations into `MemoryMaintenanceReport`.

---

## 5. Security, Ownership, & Approval Non-Bypass

- **Caller & Scope Enforcement:** Creation, listing, pause, resume, activate, deactivate, cancellation, and manual ticks validate HMAC-sealed `CallerContext` and enforce exact `(scopeType, scopeId)` isolation. `VIEWER` callers (`READ` only) are denied all mutating operations.
- **Task Ownership:** Only the originating principal (`ownerPrincipalId`) or a same-scope `ADMIN` (`APPROVE` + `DELETE`) can pause, resume, or cancel a schedule or background job.
- **No Privilege Escalation:** Background worker execution creates a host-attested scoped `Task` via `HostMemoryAuthority` and authorizes execution exclusively via `authorizer.authorizeAgent(...)` (`READ` + `WRITE` only — never `APPROVE` or `DELETE`).
- **Human Approval Non-Bypass:** Jobs with `requiresApproval: true` (or schedules with `requireApproval: true`) hold before execution; neither `resume`, `tick`, nor process restarts bypass `PENDING` approval. Only same-scope callers with `APPROVE` permission (`ADMIN`) may approve or reject.
- **Auditability:** Appends SHA-256 hash-chained `audit_events` for creation, scheduling, execution start/retry/recovery/completion/failure/dead-letter, approval requests/decisions, and maintenance conflict detection without leaking raw memory text.

---

## 6. API & CLI Compatibility

- **HTTP REST Endpoints ([`src/api/http-server.ts`](file:///workspaces/dots-platform/src/api/http-server.ts)):**
  - Extended `/api/schedules` and `/api/schedules/:id/{activate,deactivate,pause,resume,cancel,occurrences}` (preserving existing Phase 8B contracts while supporting `CRON`, `timezone`, `priority`, `jobKind`, `maintenanceConfig`, `requireApproval`, `active`).
  - Added `/api/background/jobs`, `/api/background/jobs/:id`, `/api/background/jobs/:id/executions`, `/api/background/jobs/:id/{pause,resume,cancel,approve}`, `/api/background/tick`, `/api/memory/maintenance/reports`, `/api/memory/maintenance/reports/:id`.
- **CLI Commands ([`src/cli/main.ts`](file:///workspaces/dots-platform/src/cli/main.ts)):**
  - Extended `schedule create` (`--cron`, `--timezone`, `--priority`, `--job-kind`, `--operations`, `--max-retries`, `--timeout-ms`, `--require-approval`, `--paused`), plus `schedule activate` / `schedule deactivate`.
  - Added `background {create,list,get,history,pause,resume,cancel,approve,reports,report}` supporting both local mode and `--server` remote HTTP mode.

---

## 7. Verification Summary

- **`npm run typecheck` (`tsc --noEmit`):** Passed (`0` errors).
- **`git diff --check`:** Passed cleanly.
- **Focused Phase 5A & Baseline Tests:** `28/28` passed across:
  - [`tests/unit/phase_5a_cron_and_orchestrator.test.ts`](file:///workspaces/dots-platform/tests/unit/phase_5a_cron_and_orchestrator.test.ts) (`7/7` passed)
  - [`tests/integration/phase_5a_background_scheduling.test.ts`](file:///workspaces/dots-platform/tests/integration/phase_5a_background_scheduling.test.ts) (`3/3` passed)
  - [`tests/integration/phase_8b_scheduler.test.ts`](file:///workspaces/dots-platform/tests/integration/phase_8b_scheduler.test.ts) (`4/4` passed)
  - [`tests/unit/db.test.ts`](file:///workspaces/dots-platform/tests/unit/db.test.ts) (`14/14` passed)
- **Standalone Conflict Surfacing Regression Suite (`tests/unit/conflict-surfacing.test.ts`):** `32/32` passed (`0` failures).
- **Full `npm test` Run:** `901/906` passed, `4` pre-existing skipped (optional local embedding tests), `1` pre-existing intermittent same-millisecond UUID tie-breaker failure in [`tests/unit/conflict-surfacing.test.ts#L3456`](file:///workspaces/dots-platform/tests/unit/conflict-surfacing.test.ts#L3456) (`ORDER BY claim_id ASC, created_at ASC, id ASC` in unmodified `MemoryRepository` when two sequential `verifyClaimAgainstEvidence` calls share an identical millisecond timestamp).

---

## 8. Performance & Remaining Risks

- **Performance:** All dispatcher queries (`listDueSchedules`, `promoteDuePendingJobs`, `tryClaimNextJob`, `listExecutionsByJobId`, `listMaintenanceReports`) use selective composite indexes; batch queries are bounded by worker concurrency and `maxItems` caps (default `100`, max `500`).
- **Remaining Risks / Follow-Ups:**
  1. **Cross-Process Multi-Instance Locking:** Single-node SQLite `BEGIN IMMEDIATE` safely serializes concurrent workers within one runtime process (and WAL contention across local processes), while true multi-host distributed leases (heartbeat TTL / lease renewal across crashed remote nodes) remain a future clustering concern.
  2. **Automatic Archive Execution Workflow:** `DETECT_STALE` intentionally creates read-only recommendations/pending approval indicators and does not auto-create memory archival proposals directly unless paired with an explicit human approval workflow step in a future milestone.
  3. **Pre-existing Sub-Millisecond Tie in Conflict Surfacing Test:** Unmodified `tests/unit/conflict-surfacing.test.ts#L3456` can occasionally reverse `assumptions` array ordering under heavy parallel test suite CPU load because two consecutive verifications share the same millisecond `created_at` and sort by random `id`.
