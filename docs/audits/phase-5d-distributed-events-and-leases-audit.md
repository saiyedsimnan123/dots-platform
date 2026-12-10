# DOTS Platform — Phase 5D Audit & Implementation Report
## Resumable SSE Event Replay & Multi-Node Distributed Lease Adapter

**Baseline Commit:** `b80a7eb319cba7708159b3bfea943a02a0cb63ba` (`main`)  
**Migration Added:** `018_phase5d_sse_event_journal` (`src/storage/db.ts`)  
**PostgreSQL DDL Reference:** `docs/migrations/postgres/001_worker_leases.sql`  

---

## 1. Executive Summary & Verification Honesty

Phase 5D delivers:
1. **Durable, Scope-Isolated SSE Event Journal (`EventJournalRepository`)**: Every runtime event is scrubbed of secrets/tokens and durably persisted to SQLite (`runtime_event_journal`) **before** being broadcast to live SSE subscribers, assigned a strictly monotonic integer sequence ID (`seq`), and bounded by configurable retention policies (`eventJournalRetentionMs`, `eventJournalMaxRows`, `eventJournalPruneIntervalMs`). Persistence failures throw `EventPersistenceError`, increment observable failure metrics on `RuntimeEventBus`, and do **not** emit unpersisted events to live clients.
2. **Resumable `Last-Event-ID` SSE Replay & Backpressure Safety (`DotsHttpServer`)**: Reconnecting clients resume from `Last-Event-ID` (or `?lastEventId=`) with race-free, duplicate-free buffered handoff between persisted replay and live publication, explicit HTTP handling for malformed (`400`), unknown future (`404`), and expired pruned cursors (`410 Gone` by default with `resetRecommended: true`, or `event: stream.reset` under `?onExpired=reset`), REST recovery endpoints (`GET /api/events/replay`, `GET /api/events/journal/stats`), strict scope isolation/auth enforcement, and slow/stalled TCP socket termination when buffered output exceeds `sseMaxClientBufferBytes`.
3. **Pluggable Distributed Lease Storage (`DistributedLeaseAdapter`)**: Separates orchestration and remediation coordination from storage via `DistributedLeaseAdapter` (`src/storage/lease-adapter.ts`), preserving `SqliteLeaseAdapter` (`WorkerLeaseRepository`) as the synchronous single-host default while integrating async external adapter support (`PostgresLeaseAdapter` + `createNodePgExecutor` + atomic `maxConcurrentForType` enforcement) into `BackgroundJobRepository`, `BackgroundAgentOrchestrator`, `TaskScheduler`, `MemoryRemediationService`, and `DotsRuntime`.

> [!WARNING]
> **Live Multi-Node PostgreSQL Concurrency Remains UNVERIFIED in This Environment:**
> No PostgreSQL binary (`psql`, `postgres`, `pg_ctl`, `pg_isready`), Docker runtime, or external `pg` npm package is installed in this workspace. Consequently, live multi-node PostgreSQL network serialization, `SELECT ... FOR UPDATE` row locking under real concurrent server sessions, and `pg_advisory_xact_lock` contention across separate OS processes connected to an external PostgreSQL database **could not be executed and remain UNVERIFIED**. `PostgresLeaseAdapter` SQL parameterization, transaction handling (`BEGIN`/`COMMIT`/`ROLLBACK`), SQLSTATE `23505` fallback, UTC `TIMESTAMPTZ` expiry, monotonic fencing counter logic, and async adapter orchestrator wiring were verified against a local `InMemoryPostgresPoolMock` SQL test double and a separate-DB async external SQLite test harness. Real PostgreSQL integration testing must be executed in an environment with a live PostgreSQL server before claiming multi-node production readiness.

---

## 2. Database & Migration Architecture

### 2.1 SQLite Migration `018_phase5d_sse_event_journal`
Added in `src/storage/db.ts`:
- `runtime_event_journal`:
  - `seq INTEGER PRIMARY KEY AUTOINCREMENT` (strictly monotonic, never reused across restarts or row pruning via `sqlite_sequence`)
  - `schema_version INTEGER NOT NULL DEFAULT 1`
  - `event_type TEXT NOT NULL`
  - `scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE'))`
  - `scope_id TEXT NOT NULL`
  - `task_id TEXT`
  - `schedule_id TEXT`
  - `payload_json TEXT NOT NULL`
  - `timestamp TEXT NOT NULL`
  - Composite indexes: `idx_runtime_event_journal_scope_seq (scope_type, scope_id, seq ASC)`, `idx_runtime_event_journal_timestamp (timestamp ASC)`, `idx_runtime_event_journal_scope_task_seq (scope_type, scope_id, task_id, seq ASC)`, `idx_runtime_event_journal_scope_sched_seq (scope_type, scope_id, schedule_id, seq ASC)`.
- `runtime_event_journal_meta`:
  - Key/value store tracking `highest_pruned_seq` atomically inside `EventJournalRepository.prune(...)` so expired cursors are explicitly detected even if the table is pruned empty.

Upgrade compatibility from pre-018 populated databases was verified in `tests/integration/phase_5d_event_journal_sse_replay.test.ts` (`017 -> 018` preserves existing tasks and applies schema migration cleanly).

### 2.2 Standalone PostgreSQL Schema
Provided in `docs/migrations/postgres/001_worker_leases.sql` and `POSTGRES_LEASE_MIGRATION_SQL` (`src/storage/postgres-lease-adapter.ts`):
- `worker_lease_counters` (`PRIMARY KEY (resource_type, resource_id)`, `last_fencing_token BIGINT >= 0`)
- `worker_leases` (`TIMESTAMPTZ` columns for `acquired_at`, `renewed_at`, `expires_at`, `released_at`, partial unique index `idx_pg_worker_leases_active_resource ON worker_leases (resource_type, resource_id) WHERE status = 'ACTIVE'`).

---

## 3. Event Journal & Resumable SSE Semantics

### 3.1 Publish Pipeline (`src/runtime/event-bus.ts`)
1. `emit()` scrubs payload recursively **prior to disk persistence** (`defaultSecretScrubber`, omitting `approvalToken`, `leaseToken`, `approvalSignature`, `_scopeAttestation`, `_proof`, and redacting keys matching `SENSITIVE_KEY_PATTERN` while preserving non-secret numeric `fencingToken`).
2. When `EventJournalRepository` is attached, `append()` inserts the sanitized row into `runtime_event_journal` and obtains `seq`.
3. On journal persistence failure, `publishFailureCount` increments, `lastPublishError` / `lastPublishFailureAt` are recorded, `EventPersistenceError` is thrown, and live subscribers are **not** notified (preventing silent claim of durable publication).
4. `id` is populated as `String(seq)` alongside `seq` and `schemaVersion = 1`, maintaining wire compatibility with existing SSE consumers.

### 3.2 SSE Resume, Handoff & HTTP REST Endpoints (`src/api/http-server.ts`)
- **`GET /api/events` & `GET /api/tasks/:id/events`**:
  - Validates caller `READ` permission + scope via `DotsRuntime.validateEventStreamCursor(...)` before sending HTTP `200` headers.
  - Accepts `Last-Event-ID` header (preferred) or `?lastEventId=`.
  - Cursor handling:
    - Malformed (`<= 0`, non-integer, empty string, invalid `?onExpired=`): HTTP `400 VALIDATION_ERROR`.
    - Ahead of `highWaterSeq`: HTTP `404 EVENT_CURSOR_UNKNOWN`.
    - Strictly below `highestPrunedSeq` (or truncated window): HTTP `410 EVENT_CURSOR_EXPIRED` with `details: { requestedCursor, resetRecommended: true, earliestAvailableSeq, latestAvailableSeq, highWaterSeq, highestPrunedSeq }`.
    - Explicit `?onExpired=reset`: sends SSE `event: stream.reset` diagnostic frame and streams currently retained tail after `highestPrunedSeq`.
  - **Race-Free Handoff**: Subscribes live listener in `replaying = true` buffering mode **before** querying `EventJournalRepository.listEventsAfter(...)`, tracks `lastDeliveredSeq`, drains journal pages, then drains `pendingLive` deduplicating `seq <= lastDeliveredSeq`, eliminating replay-to-live event loss and duplicate delivery under concurrent publishers.
  - **Slow-Client Backpressure Protection**: Monitors `Math.max(res.writableLength, res.socket?.writableLength ?? 0)` against `sseMaxClientBufferBytes` and `pendingLive` queue depth; tears down stalled client sockets via `closeSseClient(client, true)` (`res.destroy()` / `socket.destroy()`).
- **REST Recovery & Health**:
  - `GET /api/events/replay`: Scope-isolated paginated JSON catch-up (`lastEventId`, `afterSeq`, `taskId`, `scheduleId`, `type`, `limit`, `onExpired`).
  - `GET /api/events/journal/stats`: Returns journal bounds (`retainedCount`, `earliestAvailableSeq`, `latestAvailableSeq`, `highWaterSeq`, `highestPrunedSeq`) and bus counters (`publishedCount`, `publishFailureCount`, `lastPublishError`, `lastPublishFailureAt`).

---

## 4. Distributed Lease Adapter & Orchestration Integration

- **Contract (`src/storage/lease-adapter.ts`)**: Defines async `acquireLease` (including optional atomic `maxConcurrentForType`), `renewLease`, `assertValidLease`, `releaseLease`, `reclaimExpiredLeases`, `cleanupExpiredOrReleasedLeases`, `countActiveLeases`, `getActiveLeaseForResource`, `getLeaseById`, and `listLeases`.
- **SQLite Default (`SqliteLeaseAdapter`)**: Preserves zero-overhead single-host `BEGIN IMMEDIATE` synchronous `db.transaction` coupling when `isLocalSqlite === true`.
- **PostgreSQL Adapter (`PostgresLeaseAdapter`)**:
  - Uses explicit `withTransaction`, `SELECT ... FOR UPDATE`, atomic `INSERT ... ON CONFLICT DO UPDATE RETURNING` fencing counter, `pg_advisory_xact_lock(hashtext(...))` when `maxConcurrentForType` is bounded, UTC `TIMESTAMPTZ` comparisons, and SQLSTATE `23505` conflict capture on fresh-resource concurrent insert races.
- **Runtime Configuration (`src/runtime/config.ts`, `src/runtime/app.ts`)**:
  - Added `DOTS_LEASE_BACKEND` (`sqlite` | `postgres`), `DOTS_POSTGRES_LEASE_URL`, `DOTS_EVENT_JOURNAL_RETENTION_MS`, `DOTS_EVENT_JOURNAL_MAX_ROWS`, `DOTS_EVENT_JOURNAL_PRUNE_INTERVAL_MS`, `DOTS_SSE_MAX_CLIENT_BUFFER_BYTES`.
  - `leaseBackend: 'postgres'` fails closed with `ValidationError` unless an explicit `leaseAdapter` or `postgresExecutor` is supplied (no silent fallback to SQLite).
- **Consumer Wiring**:
  - `BackgroundJobRepository`: Added `*WithAdapter` async paths used by `BackgroundAgentOrchestrator` when claiming, renewing, completing, retrying, failing, pausing, and reclaiming leases across external adapters.
  - `TaskScheduler`: Uses `leaseAdapter` for `MAINTENANCE_SWEEP` acquisition, post-execution fencing validation, and cleanup release on `PROACTIVE_REMEDIATION_SCAN` and `REMEDIATION_MAINTENANCE`.
  - `MemoryRemediationService`: Uses async `leaseAdapter.assertValidLease` in `executeApprovedRemediation` and full async `runRemediationMaintenanceAsync` via `leaseAdapter`.

> [!NOTE]
> **Hybrid Job + External Lease Split Design Note:**
> When using a non-SQLite `leaseAdapter` (`PostgresLeaseAdapter`), background jobs themselves (`background_jobs`, `memory_remediation_proposals`) remain stored in the node's SQLite database while mutual-exclusion leases reside in the external lease store. If an orchestrator claims a lease externally and the node crashes right before committing `background_jobs.status = 'RUNNING'`, the lease expires cleanly and can be reclaimed; however, true multi-node shared-queue execution (where nodes also share `background_jobs` state across machines) requires migrating `background_jobs`, `tasks`, and `memory_*` repositories to PostgreSQL in a future milestone.

---

## 5. Verification Summary

- **`npm run typecheck`**: Passed (0 errors).
- **`git diff --check`**: Passed (0 whitespace/conflict issues).
- **Phase 5D Unit & Integration Suites** (`tests/unit/phase_5d_lease_adapter_and_postgres.test.ts`, `tests/integration/phase_5d_event_journal_sse_replay.test.ts`): **9 / 9 passed** (0 failed, 0 skipped).
- **Full Repository Suite (`npm test`)**: **924 / 928 passed, 0 failed, 4 skipped** (`16` suites). The 4 skipped tests (`6A`–`6D`) are pre-existing optional real ONNX model tests skipped when `DOTS_RUN_REAL_MODEL_TESTS != 1`.

---

## 6. Remaining Risks & Recommendations

1. **Live PostgreSQL Integration Suite**: Run an automated CI job or staging suite against a real PostgreSQL 15+ instance using `pg.Pool` + `createNodePgExecutor(pool)` to verify multi-process concurrent `acquireLease`, `23505` handling, `pg_advisory_xact_lock`, and `TIMESTAMPTZ` behavior under real network contention.
2. **Full Multi-Node Storage**: Event journal persistence and job/task repositories remain SQLite-backed in Phase 5D; running multiple stateless API replicas behind a load balancer requires placing events/jobs/memories on shared storage (PostgreSQL) in a subsequent milestone.
3. **Retention Sizing**: Operators should size `DOTS_EVENT_JOURNAL_RETENTION_MS` (default 24h) and `DOTS_EVENT_JOURNAL_MAX_ROWS` (default 50,000) according to peak event rates and acceptable client reconnect windows.
