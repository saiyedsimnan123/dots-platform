# Phase 5B — Proactive Memory Remediation & Distributed Worker Leases Audit & Implementation Record

- **Repository:** Dots Platform
- **Branch:** `main`
- **Starting Baseline Commit:** `434bee1be0f446209691de62205a088fac107f96`
- **Audit Date:** 2026-12-10

---

## 1. Existing Architecture Reused

Phase 5B extends Phase 5A and earlier Dots Platform subsystems directly without duplicating scheduling, authorization, memory lifecycle, or audit primitives:

- **Background Scheduling & Worker Execution:** Extended [BackgroundAgentOrchestrator](file:///workspaces/dots-platform/src/scheduler/background-orchestrator.ts) and [BackgroundJobRepository](file:///workspaces/dots-platform/src/storage/background-job-repository.ts) to enforce persistent worker leases, monotonic fencing tokens, periodic renewal, and cross-process concurrency bounds, and added the `'MEMORY_REMEDIATION'` job kind.
- **Memory & Conflict Engine:** Reused [MemoryService](file:///workspaces/dots-platform/src/memory/memory-service.ts), [MemoryRepository](file:///workspaces/dots-platform/src/storage/memory-repository.ts), [EvidenceVerificationEngine](file:///workspaces/dots-platform/src/memory/evidence-verifier.ts), and `listClaimConflicts` inside [MemoryRemediationService](file:///workspaces/dots-platform/src/memory/memory-remediation-service.ts) for monitoring, evidence snapshotting, live revalidation, supersession (`supersedeMemory`), metadata update, and archival (`archiveMemory`).
- **Host Authorization & Audit:** Reused [HostMemoryAuthority](file:///workspaces/dots-platform/src/security/host-authority.ts), [MemoryAuthorizer](file:///workspaces/dots-platform/src/security/memory-authorizer.ts), [AuditRepository](file:///workspaces/dots-platform/src/storage/audit-repository.ts), and [secret-scrubber](file:///workspaces/dots-platform/src/model/secret-scrubber.ts) (`scrubPublicData` in [app.ts](file:///workspaces/dots-platform/src/runtime/app.ts)).

---

## 2. New Architecture & Remediation Lifecycle

### 2.1 Components Implemented
- [WorkerLeaseRepository](file:///workspaces/dots-platform/src/storage/worker-lease-repository.ts): SQLite-backed distributed lease acquisition, atomic TTL reclamation, monotonic per-resource `fencingToken` counter (`worker_lease_counters`), lease renewal, fencing verification, release, and listing.
- [RemediationRepository](file:///workspaces/dots-platform/src/storage/remediation-repository.ts): Transactional persistence for `memory_remediation_proposals`, cryptographically bound `remediation_approvals` (HMAC-SHA256), and immutable `memory_remediation_events`.
- [MemoryRemediationService](file:///workspaces/dots-platform/src/memory/memory-remediation-service.ts): Proactive monitoring across 7 memory health conditions, deduplicated proposal generation, human `USER` `APPROVE` gating, execution job scheduling, live target + evidence revalidation, and fail-closed remediation execution.
- [RemediationStateMachine](file:///workspaces/dots-platform/src/domain/state-machine.ts): Enforces valid state transitions across all 11 lifecycle states.

### 2.2 State Lifecycle & Actions
Proposals follow:

`DETECTED` → `PROPOSED` → `AWAITING_APPROVAL` → `APPROVED` → `EXECUTING` → `COMPLETED`

Supported non-happy-path and terminal states:
- `RETRYING` (transient execution/verification failures with attempt budget remaining)
- `REJECTED` (explicit human rejection)
- `EXPIRED` (proposal or approval TTL elapsed prior to decision/execution)
- `CANCELLED` (authorized owner/admin cancellation prior to terminal completion)
- `FAILED` (`STALE_TARGET`, `STALE_EVIDENCE`, `PERMANENT`, or retry budget exhausted)

Supported remediation actions:
- `REVERIFY_MEMORY`
- `MARK_POTENTIALLY_STALE`
- `PROPOSE_CORRECTION`
- `PROPOSE_SUPERSEDE`
- `PROPOSE_ARCHIVE`
- `REQUEST_HUMAN_REVIEW`

---

## 3. Distributed Worker Lease & Concurrency Guarantees

Implemented in `worker_leases`, `worker_lease_counters`, and `background_jobs`:
1. **Atomic Mutual Exclusion:** Partial unique index `idx_worker_leases_active_resource` on `(resource_type, resource_id) WHERE status = 'ACTIVE'` plus `BEGIN IMMEDIATE` transaction semantics guarantee at most one active lease per resource across OS processes sharing the SQLite DB.
2. **TTL Expiration & Crash Recovery:** `acquireLease` and `reclaimExpiredJobLeases` reclaim only leases where `expires_at <= nowIso`, preventing permanent locks after worker crashes while preserving live unexpired leases held by healthy peers.
3. **Monotonic Fencing Tokens:** Each resource maintains a persistent `worker_lease_counters.last_fencing_token` row incremented monotonically (`1, 2, 3, ...`) on every acquisition. Every job completion, retry scheduling, failure transition, and remediation commit verifies both `leaseToken` and `fencingToken` via `assertValidLease`, throwing `LeaseFencingError` on mismatch/expiry.
4. **In-Flight Lease Loss Abort:** `BackgroundAgentOrchestrator` renews leases periodically (`workerLeaseRenewIntervalMs`, default `10_000 ms`, for `workerLeaseDurationMs`, default `30_000 ms`). On renewal failure or loss, `AbortController` aborts the worker race (`LeaseLostError`), audits `WORKER_LEASE_FENCING_REJECTED`, and refrains from mutating job or remediation state.
5. **Cross-Process Global Concurrency Ceiling:** `tryClaimNextJob` enforces `maxGlobalConcurrent` against active unexpired leases in SQLite rather than in-process memory alone.

### Lease Limitations
- Lease expiration uses UTC ISO-8601 timestamps across processes on the same host (or synchronized clocks). Significant clock skew across hosts is out of scope for SQLite local-first deployments.
- Fencing on external non-transactional side effects relies on `AbortSignal` responsiveness; database mutations inside Dots remain strictly fenced in SQLite transactions.

---

## 4. Proactive Memory Monitoring

`MemoryRemediationService.runProactiveMonitor` identifies seven structured condition categories with scope, timestamps, reasons, evidence snapshot digests, and deduplicated proposals:
1. `STALE_MEMORY` → `MARK_POTENTIALLY_STALE` (age alone only flags for human review; never marks memories false or auto-archives/supersedes).
2. `CONFLICTING_CLAIMS` → `REQUEST_HUMAN_REVIEW` (active `listClaimConflicts` summaries).
3. `EVIDENCE_UNSUPPORTED` → `REQUEST_HUMAN_REVIEW` (active `SUPPORTS` associations contradicted/downgraded by current verification, or unsupported `CONTRADICTS` verifications).
4. `INVALIDATED_VERIFICATION` → `REVERIFY_MEMORY` (`STALE` verifications or invalidated associations).
5. `REPEATED_VERIFICATION_FAILURES` → `REQUEST_HUMAN_REVIEW` (recurring verification failures / unresolved `AMBIGUOUS` or `INSUFFICIENT` outcomes).
6. `LOW_CONFIDENCE` → `REVERIFY_MEMORY` (verifications below confidence threshold or `INSUFFICIENT`).
7. `REVERIFICATION_REQUIRED` → `REVERIFY_MEMORY` (unverified active claim-evidence pairs).

Active deduplication index `idx_remediation_active_dedup` prevents duplicate active proposals per `(scope_type, scope_id, target_memory_id, action_type, dedup_key)`.

---

## 5. Approval & Cryptographic Security Model

- **Human-Only `APPROVE` Gate:** `approveProposal` rejects `AGENT`, `SYSTEM`, `VIEWER`, and `MEMBER` callers with `SecurityViolationError` (`403` over HTTP). Workers run under attested non-escalating `AGENT` callers and cannot self-approve sensitive remediations.
- **Cryptographic Grant Binding:** `remediation_approvals` stores an HMAC-SHA256 `approval_signature` over canonical JSON containing `approvalId`, `proposalId`, `scopeType`, `scopeId`, `decision`, `decidedBy`, `decidedAt`, `expiresAt`, `boundProposalDigest`, `boundActionType`, `boundTargetMemoryId`, `boundTargetVersion`, `boundTargetContentHash`, and `boundEvidenceSnapshotHash`.
- **Single-Use & Tamper Resistance:** `verifyAndBeginExecution` and `completeExecution` verify HMAC validity, recomputed `proposalDigest`, non-expiration (`expiresAt`), and single-use `consumed_at IS NULL`. Post-proposal DB modification (`action_type`, payload, target fields, etc.) triggers `PROPOSAL_TAMPERED` (`SecurityViolationError`).
- **Pre-Execution Live Revalidation (Fail-Closed):** Immediately prior to applying any mutation, `executeApprovedRemediation` re-fetches live target memory status/version/content hash (`STALE_TARGET`) and recomputes the live evidence/claim/verification snapshot (`STALE_EVIDENCE`). Any drift fails closed without mutating the memory or consuming the grant for a different action.
- **Tenant/Scope Isolation & Secret Scrubbing:** Cross-scope reads/approvals/cancellations fail with `SecurityViolationError` (`403`). `scrubPublicData` strips `leaseToken` and `approvalSignature` from HTTP/CLI JSON views while preserving numeric `fencingToken`.

---

## 6. Database Changes & Migration

Migration `016_phase5b_worker_leases_and_remediation` in [db.ts](file:///workspaces/dots-platform/src/storage/db.ts):
1. Rebuilds `background_jobs` to add `'MEMORY_REMEDIATION'` to `job_kind`, `'LEASE_LOST' | 'STALE_TARGET' | 'STALE_EVIDENCE'` to `failure_category`, and columns `lease_token`, `fencing_token`, `lease_expires_at`, `lease_renewed_at`, `remediation_proposal_id`, plus `idx_bg_jobs_lease`.
2. Creates `worker_lease_counters` (`PRIMARY KEY (resource_type, resource_id)`).
3. Creates `worker_leases` with `idx_worker_leases_active_resource` partial unique index, `idx_worker_leases_status_expires`, and `idx_worker_leases_fencing`.
4. Creates `memory_remediation_proposals` with `idx_remediation_active_dedup`, `idx_remediation_scope_status`, and `idx_remediation_target`.
5. Creates `remediation_approvals` with single-use `consumed_at` tracking and unique `proposal_id`.
6. Creates `memory_remediation_events` with `idx_remediation_events_proposal` for immutable transition history.

---

## 7. API & CLI Integration

- HTTP routes in [http-server.ts](file:///workspaces/dots-platform/src/api/http-server.ts):
  - `GET /api/background/leases`
  - `GET /api/memory/remediations`
  - `POST /api/memory/remediations`
  - `POST /api/memory/remediations/scan`
  - `GET /api/memory/remediations/:id`
  - `GET /api/memory/remediations/:id/history`
  - `POST /api/memory/remediations/:id/approve`
  - `POST /api/memory/remediations/:id/cancel`
- CLI commands (local `--db` and remote `--server`) in [main.ts](file:///workspaces/dots-platform/src/cli/main.ts):
  - `background leases`
  - `remediation scan|list|get|history|approve|cancel`

---

## 8. Test & Verification Results

- **Focused Suites (91 passed, 0 failed):**
  - `tests/unit/phase_5b_worker_leases_and_monitoring.test.ts` (3/3 pass)
  - `tests/integration/phase_5b_remediation_lifecycle_and_api.test.ts` (4/4 pass)
  - `tests/unit/phase_5a_cron_and_orchestrator.test.ts` (7/7 pass)
  - `tests/integration/phase_5a_background_scheduling.test.ts` (3/3 pass)
  - `tests/integration/phase_8b_scheduler.test.ts` (4/4 pass)
  - `tests/unit/conflict-surfacing.test.ts` (25/25 pass)
  - `tests/unit/evidence-verifier.test.ts` (15/15 pass)
  - `tests/unit/verification-lifecycle-integrity.test.ts` (8/8 pass)
  - `tests/unit/db.test.ts` (22/22 pass — schema migration assertion updated from 15 to 16)
- **Full Test Suite (`npm test`):** `910 passed, 0 failed, 4 skipped` across `12 suites` (`914` total cases; 4 pre-existing conditional skips in unrelated suites).
- **Typecheck (`npm run typecheck`):** `tsc --noEmit` exited `0` with 0 errors.
- **Whitespace / Patch Check (`git diff --check`):** exited `0`.

---

## 9. Remaining Limitations

1. **Simulated-Clock Consistency:** Lease duration and renewal intervals align relative to the reference clock passed into `orchestrator.tick(now)` plus real elapsed execution time; multi-node distributed deployments using external databases (beyond single-host SQLite) would require a shared monotonic/DB clock source.
2. **Synchronous Transaction Fencing:** SQLite write serialization (`BEGIN IMMEDIATE`) provides strict local multi-process ACID isolation, while external side effects (e.g., model provider calls) cannot be rolled back automatically after lease loss—Dots prevents stale commits to SQLite and marks interrupted attempts cleanly.
