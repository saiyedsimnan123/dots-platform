# DOTS Platform — Phase 5D.1 Audit & Validation Report
## Real PostgreSQL Distributed Lease Integration Validation

**Baseline Commit:** `1e91ae1eb027bf9dd246a0fc3837e444ade3928b` (`main`)  
**PostgreSQL Server Tested:** PostgreSQL `17.12` (`Debian 17.12-0+deb13u1`, x86_64)  
**Node.js Driver:** `pg@^8.23.1` (`@types/pg@^8.23.1`) via `createNodePgExecutor(pool)`  
**Node.js Runtime:** `v24.22.3`  

---

## 1. Validation Verdict

Multi-process and multi-connection distributed worker lease mutual exclusion, concurrency capping (`maxConcurrentForType`), monotonic fencing tokens, UTC `TIMESTAMPTZ` expiration/recovery, safe release idempotency, transaction rollback, and `DotsRuntime` integration with `leaseBackend: 'postgres'` are now **VERIFIED against a real PostgreSQL 17.12 server**.

---

## 2. Environment, Driver & Configuration

### 2.1 Database & Driver Setup
- **PostgreSQL 17.12** running locally on `127.0.0.1:5433` (`dots_test` database, `Etc/UTC` default cluster timezone).
- Added **`pg` (`^8.23.1`)** and **`@types/pg` (`^8.23.1`)** intentionally to `package.json` `devDependencies` (`src/` remains dependency-free via `PostgresPoolLike` structural typing in `src/storage/postgres-lease-adapter.ts`).
- Pre-existing unrelated `package-lock.json` changes in the working tree were preserved intact (`npm install --package-lock=false`).
- PostgreSQL integration tests live in `tests/postgres/postgres_lease_adapter.integration.test.ts` with child worker `tests/postgres/pg_contention_child.ts`, invoked separately via:
  ```bash
  DATABASE_URL=postgres://dots:dots_test_pw@127.0.0.1:5433/dots_test npm run test:postgres
  ```
- Default `npm test` runs `tests/unit/**/*.test.ts`, `tests/integration/**/*.test.ts`, and `tests/e2e/**/*.test.ts` so normal local test runs do **not** require a running PostgreSQL server.
- Added GitHub Actions workflow `.github/workflows/ci.yml` with two jobs:
  1. `unit-and-integration`: `npm run typecheck` and `npm test`
  2. `postgres-integration`: spins up a `postgres:17` service container with `pg_isready` health checks and executes `DATABASE_URL=... npm run test:postgres`.

---

## 3. SQL & Transaction Correctness Findings and Fixes (`src/storage/postgres-lease-adapter.ts`)

Reviewing `PostgresLeaseAdapter` against real PostgreSQL concurrency semantics identified and resolved four hardening improvements:

1. **Deterministic Deadlock-Free Lock Hierarchy + 64-Bit Advisory Keys (`acquireLease`):**
   - Previous single-key `pg_advisory_xact_lock(hashtext($1))` had a 32-bit hash space AND acquired type-level advisory locks *after* `SELECT ... FOR UPDATE`, creating lock-order inversion risk under concurrent `maxConcurrentForType` contention.
   - **Fix:** Enforced fixed lock acquisition order — type-cap lock `pg_advisory_xact_lock(hashtext('dots_lease_cap'), hashtext(resourceType))` (when `maxConcurrentForType !== undefined`), then resource lock `pg_advisory_xact_lock(hashtext('dots_lease_res:' || resourceType), hashtext(resourceId))`, then `SELECT ... FOR UPDATE`. Two-argument `pg_advisory_xact_lock(int4, int4)` expands keys to 64 bits and eliminates wasted counter-increment rollbacks on contested fresh inserts (retaining partial unique index + SQLSTATE `23505` handling as defense-in-depth).
2. **Concurrent Cold-Boot Migration Safety (`initialize`):**
   - Wrapped `POSTGRES_LEASE_MIGRATION_SQL` in `withTransaction` guarded by `pg_advisory_xact_lock(hashtext('dots_pg_migration'), hashtext('001_worker_leases'))` so parallel nodes booting simultaneously never collide on `CREATE TABLE IF NOT EXISTS` catalog entries.
3. **Pool Connection Hygiene on `ROLLBACK` Failure (`createNodePgExecutor`):**
   - If `ROLLBACK` throws after a failed query or broken socket, `client.release(true)` now destroys the client rather than returning a dirty connection to `pg.Pool`; normal rollbacks and commits still call `client.release(undefined)`.
4. **Canonical UTC Normalization & `maxConcurrentForType` Validation:**
   - Added `normalizeUtcIso(...)` to convert offset timestamps (e.g., `-05:00`, `+09:00`) cleanly to canonical UTC ISO strings and epoch-ms comparisons (`getTime()`) rather than relying on unnormalized lexical string comparison. Added `ValidationError` guard for negative/non-integer `maxConcurrentForType`.

---

## 4. Concurrency Test Design & Verified Behaviors

All tests ran against PostgreSQL 17.12 (`tests/postgres/postgres_lease_adapter.integration.test.ts`):
- **Schema & Constraints:** Executed `docs/migrations/postgres/001_worker_leases.sql` and concurrent `adapterA.initialize()` / `adapterB.initialize()`; verified `idx_pg_worker_leases_active_resource` rejects duplicate `ACTIVE` rows directly with SQLSTATE `23505`.
- **Synchronized In-Process Barrier Contention:** 12 parallel acquisitions across two independent `pg.Pool` instances (`poolA`, `poolB`) released simultaneously via a Promise barrier -> strictly `1` winner (`fencingToken = 1`), `11` losers with `ALREADY_LEASED`.
- **Type-Scoped Concurrency Cap (`maxConcurrentForType`):** 8 concurrent resource acquisitions with `maxConcurrentForType: 3` -> strictly `3` acquired, `5` `MAX_CONCURRENCY_REACHED`; verified isolated resource types (`REMEDIATION` vs `BACKGROUND_JOB`) and expired-lease slot reclamation.
- **Fencing, Renewal, Expiry, Recovery & Release Idempotency:** Verified renewal extension, `STALE_TOKEN` rejection on worker mismatch, `LeaseFencingError` on stale fencing credentials, expired reclaim bumping fencing `1 -> 2 -> 3 -> 4` even after `cleanupExpiredOrReleasedLeases`, idempotent double release, and scoped `reclaimExpiredLeases`.
- **Transaction Rollback, Pool Release & SQL Injection:** Verified mid-transaction exception rolls back `worker_lease_counters`, returns clients cleanly (`waitingCount === 0`), and bound parameters prevent injection (`"; DROP TABLE ...`).
- **Session Timezone Isolation:** Configured `America/New_York` and `Asia/Tokyo` session `TIME ZONE` settings on separate PostgreSQL connections while passing `-05:00` and `+09:00` timestamps; verified accurate UTC `TIMESTAMPTZ` boundary expiry.
- **Real OS Multi-Process Contention (`pg_contention_child.ts`):** Spawned 6 independent Node child processes via `child_process.fork` synchronized with an IPC ready-barrier racing PostgreSQL simultaneously -> strictly `1` winner on a shared resource (`fencingToken = 1`) and strictly `2` winners across `maxConcurrentForType = 2`.
- **Runtime E2E:** Executed `DotsRuntime({ leaseBackend: 'postgres', postgresExecutor: createNodePgExecutor(pool) })`, ran queued background jobs to `COMPLETED`, and verified `RELEASED` rows in PostgreSQL `worker_leases`.

---

## 5. Exact Test & Check Results

- **`DATABASE_URL=postgres://dots:dots_test_pw@127.0.0.1:5433/dots_test npm run test:postgres`:** **9 / 9 passed**, 0 failed, 0 skipped (`tests/postgres/postgres_lease_adapter.integration.test.ts`, 2 suites).
- **Phase 5A–5D Focused Regression Suites** (`tests/unit/phase_5*.test.ts`, `tests/integration/phase_5*.test.ts`): **31 / 31 passed**, 0 failed, 0 skipped (`8` suites).
- **Full Default Suite (`npm test`):** **923 / 928 passed**, 0 failed, **5 skipped** (`16` suites). Skipped tests are exclusively pre-existing environment-gated tests: 4 real ONNX model tests (`6A`–`6D`, skipped when `DOTS_RUN_REAL_MODEL_TESTS != 1`) and 1 `LocalEmbeddingProvider` missing-package negative test (skipped because optional `@huggingface/transformers` is installed in `node_modules`).
- **`npm run typecheck`:** Passed (`tsc --noEmit`, 0 errors).
- **`git diff --check`:** Passed (0 issues).

---

## 6. Remaining Limitations

1. **Multi-Node Storage Scope Boundary:** Phase 5D + 5D.1 validate distributed **worker leases** across PostgreSQL connections and OS processes. As noted in Phase 5D, `background_jobs`, `tasks`, `runtime_event_journal`, and `memory_*` tables remain SQLite-backed per host node; deploying stateless horizontal API nodes sharing a single persistent job/event/memory store across separate hosts still requires migrating those remaining repositories to PostgreSQL in a future milestone.
2. **CI Workflow Execution:** `.github/workflows/ci.yml` was authored and validated locally against equivalent PostgreSQL 17.12 commands, and will execute on GitHub Actions upon push.
