# Phase 5C — Scheduled Proactive Remediation Automation & Approval Policy Controls Audit

- **Repository:** Dots Platform
- **Branch:** `main`
- **Starting Baseline Commit:** `f79816c4f7a5b9d01e135bb0abdd9297c581a5a6`
- **Audit Date:** 2026-12-10

---

## 1. Existing Architecture Reused

Phase 5C extends existing Phase 5A scheduling and Phase 5B remediation/worker-lease primitives without introducing any parallel scheduler or approval engine:

- **Persistent Scheduler:** Extended [TaskScheduler](file:///workspaces/dots-platform/src/scheduler/task-scheduler.ts) and [ScheduleRepository](file:///workspaces/dots-platform/src/storage/schedule-repository.ts) to support `updateSchedule` configuration mutations with `nextRunAt` recalculation, plus scheduled execution of `'PROACTIVE_REMEDIATION_SCAN'` and `'REMEDIATION_MAINTENANCE'` under distributed worker leases.
- **Background Orchestrator & Worker Leases:** Extended [BackgroundAgentOrchestrator](file:///workspaces/dots-platform/src/scheduler/background-orchestrator.ts) and [WorkerLeaseRepository](file:///workspaces/dots-platform/src/storage/worker-lease-repository.ts) to execute `'PROACTIVE_REMEDIATION_SCAN'` and `'REMEDIATION_MAINTENANCE'` background jobs, emit `'worker.lease_lost'` SSE events, include caller scope on lease-loss audit records, and safely reclaim/clean expired or released leases without affecting active sibling leases or monotonic fencing counters.
- **Proactive Monitoring, Proposals & Approval Grants:** Extended [MemoryRemediationService](file:///workspaces/dots-platform/src/memory/memory-remediation-service.ts) and [RemediationRepository](file:///workspaces/dots-platform/src/storage/remediation-repository.ts) with persistent scan run tracking (`proactive_scan_runs`), scope-level approval policies (`remediation_approval_policies`), independent per-item batch approval/rejection (`approveProposalsBatch`), and idempotent maintenance sweeps (`runRemediationMaintenance`).
- **Event Bus, Runtime, HTTP API & CLI:** Extended [RuntimeEventBus](file:///workspaces/dots-platform/src/runtime/event-bus.ts), [DotsRuntime](file:///workspaces/dots-platform/src/runtime/app.ts), [DotsHttpServer](file:///workspaces/dots-platform/src/api/http-server.ts), and [CLI](file:///workspaces/dots-platform/src/cli/main.ts).

---

## 2. Scheduling Workflow

1. Authorized callers (`USER` with `WRITE` permission in target scope) create `ONE_TIME`, `INTERVAL`, or timezone-aware `CRON` schedules with `jobKind: 'PROACTIVE_REMEDIATION_SCAN'` or `'REMEDIATION_MAINTENANCE'`, pause/resume/cancel them, or update schedule frequency, timezone, priority, missed-run policy, and scan/maintenance config via `updateSchedule` (`PATCH /api/schedules/:id`, `schedule update`).
2. Due occurrences use DB-enforced `(schedule_id, occurrence_key)` uniqueness, `SKIP` / `RUN_ONCE` missed-run handling, and `MAINTENANCE_SWEEP` worker lease acquisition (`resourceId = 'schedule:' + schedule.id`) so concurrent workers racing on the same slot cannot run duplicate scans.
3. Scheduled occurrences execute with an attested, strictly non-escalating `AGENT` caller (`READ + WRITE` only; zero `APPROVE` or `DELETE` privileges), ensuring scheduled scans can detect and propose remediations but never approve or silently modify sensitive memory content.
4. Before finalizing an occurrence, `TaskScheduler` asserts the worker lease is still valid and releases it cleanly in a `finally` block.

---

## 3. Automated Proposal Generation & Deduplication

- Every `runProactiveMonitor` call (manual or scheduled) persists a `proactive_scan_runs` record (`RUNNING` -> `COMPLETED` / `PARTIAL` / `FAILED`) capturing `scheduleId`, `occurrenceId`, `backgroundJobId`, `workerId`, `fencingToken`, category breakdown, finding records, `durationMs`, and errors.
- Per-memory evaluation and proposal creation run inside error-isolated blocks so a partial failure (e.g., hitting `maxPendingProposals`) persists earlier findings/proposals cleanly and finalizes the scan as `'PARTIAL'` without losing partial results.
- Configurable caps apply cleanly across policy defaults (`maxFindingsPerScan`, `maxProposalsPerScan`) and per-scan options; active proposals deduplicate via `idx_remediation_active_dedup` even across restarts/retries, and `scan_run_id` links each created proposal back to its originating scan.
- Stale memory age alone only emits review recommendations (`MARK_POTENTIALLY_STALE`) and never automatically falsifies, supersedes, or archives memories.

---

## 4. Approval Policy Controls & Batch Approval

- Each scope maintains an independent policy row in `remediation_approval_policies` (with safe defaults when unset):
  - `approvalExpirationMs`
  - `authorizedApproverRoles` (`['ADMIN']` by default; `MEMBER` only if both policy and RBAC permit `'APPROVE'`)
  - `requireReasonOnApprove`, `requireReasonOnReject`
  - `maxPendingProposals`, `maxProposalsPerScan`, `maxFindingsPerScan`, `maxBatchApproveSize`, `leaseCleanupRetentionMs`
- Only human `USER` callers with `ADMIN` (`APPROVE` + `DELETE`) privileges may modify policies (`updateApprovalPolicy`); `MEMBER`, `VIEWER`, `AGENT`, and `SYSTEM` callers are rejected with `SecurityViolationError`. All policy edits append immutable records to `remediation_policy_events` and `audit_events` (`REMEDIATION_POLICY_UPDATED`).
- `approveProposalsBatch` validates batch size against `policy.maxBatchApproveSize`, then runs each proposal independently through `approveProposal` (checking scope, role/permission, reason requirement, non-expiration, proposal digest integrity, and signing an individual per-proposal HMAC grant). Failures on expired/tampered/cross-scope items report per-item errors without bypassing checks for any item.

---

## 5. Maintenance Jobs & Crash Recovery

`MemoryRemediationService.runRemediationMaintenance` runs idempotently under a `MAINTENANCE_SWEEP` worker lease (`fencingToken`-verified before state changes and completion):
1. Transitions elapsed proposals in `'DETECTED' | 'PROPOSED' | 'AWAITING_APPROVAL' | 'APPROVED' | 'RETRYING'` to `'EXPIRED'` within caller scope ONLY (never expiring `'COMPLETED'`, `'REJECTED'`, `'CANCELLED'`, or `'FAILED'`), and expires unused `'APPROVED'` grants (`remediation_approvals.expired_at = nowIso`) without altering historical `'REJECTED'` decisions or deleting audit logs.
2. Reclaims elapsed expired job leases via `BackgroundJobRepository.reclaimExpiredJobLeases` (preserving healthy live peer leases) and recovers abandoned `'EXECUTING'` remediation proposals into `'RETRYING'` (enqueuing retry jobs) or `'FAILED'` if retry budget is exhausted.
3. Records permanently failed / dead-lettered job counts in `remediation_maintenance_runs`.
4. Cleans historical `'EXPIRED' | 'RELEASED'` leases older than retention (`cleanupExpiredOrReleasedLeases`), leaving `'ACTIVE'` leases and `worker_lease_counters` untouched.
5. Never mutates `memories` content.

---

## 6. SSE, REST API, CLI & Observability Changes

- **SSE (`RuntimeEventBus` & `/api/events`):** Added scoped, secret-scrubbed notifications for `scan.started`, `scan.completed`, `scan.failed`, `remediation.proposed`, `remediation.awaiting_approval`, `remediation.approved`, `remediation.rejected`, `remediation.expired`, `remediation.completed`, `remediation.failed`, `remediation.maintenance_completed`, `remediation.policy_updated`, and `worker.lease_lost`. `RuntimeEventBus` strips `approvalToken`, `leaseToken`, `approvalSignature`, `_scopeAttestation`, and `_proof`.
- **REST Endpoints:** Added `PATCH /api/schedules/:id`, `GET /api/memory/remediations/scans`, `GET /api/memory/remediations/scans/:id`, `GET /api/memory/remediations/pending`, `GET|PUT|PATCH /api/memory/remediations/policy`, `GET /api/memory/remediations/policy/history`, `POST /api/memory/remediations/batch-approve`, `GET /api/memory/remediations/maintenance`, `POST /api/memory/remediations/maintenance/run`, and `GET /api/memory/remediations/metrics`.
- **CLI Commands:** Added matching local (`--db`) and remote (`--server`) commands: `schedule update`, `remediation scans`, `remediation scan-get`, `remediation pending`, `remediation batch-approve`, `remediation policy get|set|history`, `remediation maintenance-run`, `remediation maintenance-list`, and `remediation metrics`.
- **Observability:** `getRemediationMetrics` aggregates total/successful/partial/failed scans, average scan duration, findings by category, proposals created/deduplicated, pending approvals, expired proposals, completed/failed remediations, retry count, lease losses, and maintenance run counts.

---

## 7. Database Migrations

Added migration `017_phase5c_scheduled_remediation_and_policies` in [db.ts](file:///workspaces/dots-platform/src/storage/db.ts):
- Rebuilt `schedules` and `background_jobs` to include `'PROACTIVE_REMEDIATION_SCAN'` and `'REMEDIATION_MAINTENANCE'` in `job_kind CHECK`.
- Added `scan_run_id` (+ `idx_remediation_scan_run`) on `memory_remediation_proposals`.
- Added `expired_at` on `remediation_approvals`.
- Created tables `proactive_scan_runs`, `remediation_approval_policies`, `remediation_policy_events`, and `remediation_maintenance_runs` with composite scope/created/schedule indexes.

---

## 8. Security & Tenant Isolation

- All schedules, scans, scan findings, proposals, policies, maintenance runs, metrics, and SSE streams filter strictly by verified caller scope (`scopeType`, `scopeId`); cross-scope queries fail closed with `SecurityViolationError` (`403`).
- Lease tokens, approval signatures, and raw evidence snapshots are never exposed over SSE notifications; `scrubPublicData` and `scrubPayload` redact secret fields consistently.
- Workers run under task-attested `AGENT` credentials lacking `APPROVE`/`DELETE`, preventing self-approval or unapproved memory edits.

---

## 9. Test Results

- **Focused Suites (96 passed, 0 failed):**
  - `tests/unit/phase_5c_scheduled_scans_and_policies.test.ts` (`3/3` pass)
  - `tests/integration/phase_5c_automation_sse_api_cli.test.ts` (`2/2` pass)
  - `tests/unit/phase_5b_worker_leases_and_monitoring.test.ts` (`3/3` pass)
  - `tests/integration/phase_5b_remediation_lifecycle_and_api.test.ts` (`4/4` pass)
  - `tests/unit/phase_5a_cron_and_orchestrator.test.ts` (`7/7` pass)
  - `tests/integration/phase_5a_background_scheduling.test.ts` (`3/3` pass)
  - `tests/integration/phase_8b_scheduler.test.ts` (`4/4` pass)
  - `tests/unit/conflict-surfacing.test.ts` (`25/25` pass)
  - `tests/unit/evidence-verifier.test.ts` (`15/15` pass)
  - `tests/unit/verification-lifecycle-integrity.test.ts` (`8/8` pass)
  - `tests/unit/db.test.ts` (`22/22` pass)
- **Full Test Suite (`npm test`):** `915 passed, 0 failed, 4 skipped` (`919` cases across `14` suites; the 4 skipped cases are pre-existing conditional skips in unrelated suites).
- **Typecheck (`npm run typecheck`):** `tsc --noEmit` exited `0` with 0 errors.
- **Diff Check (`git diff --check`):** exited `0`.

---

## 10. Known Limitations

1. Reconnecting SSE clients recover missed historical state via existing REST endpoints (`GET /api/memory/remediations/scans`, `GET /api/memory/remediations/pending`, `GET /api/memory/remediations/:id/history`) rather than an unbounded in-memory SSE replay buffer (`Last-Event-ID` event buffer could be added later if desired).
2. Like Phase 5A/5B, distributed coordination targets single-host multi-process deployments sharing SQLite WAL storage; multi-host clustering requires an external shared database and synchronized monotonic clock source.
