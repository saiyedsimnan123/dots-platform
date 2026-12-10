# Phase 4D.3D.4C.4L — Conflict Engine Architecture & Production Readiness Review

- **Repository:** `dots-platform`
- **Branch:** `main`
- **Reviewed Baseline Commit:** `0c7c98063e230da8e29cc6b169c12ab635c62fd7`
- **Production-Readiness Verdict:** **PRODUCTION READY** (all identified critical, high, and safely scoped medium issues fixed and verified; zero failing tests across `896` total checks)

---

## 1. Architecture Overview

The Dots Platform memory and conflict engine forms a four-layer local-first architecture built on SQLite (`node:sqlite`, WAL mode, `busy_timeout = 5000`, `PRAGMA foreign_keys = ON`, `BEGIN IMMEDIATE` transactional boundaries):

1. **Authorization & Scope Boundary (`HostMemoryAuthority`, `MemoryAuthorizer`):**
   - Cryptographically seals `CallerContext` (`#hostSecret` HMAC + `WeakSet` registration in ECMAScript `#private` fields) and task scope attestations (`TASK_SCOPE`).
   - Enforces actor separation (`USER` roles `ADMIN`/`MEMBER`/`VIEWER`, restricted `AGENT` `READ`/`WRITE`, privileged `SYSTEM`) and strict `(scopeType, scopeId)` isolation.
2. **Domain & Lifecycle Service (`MemoryService`, `MemoryRepository`):**
   - Enforces fail-closed transactional state mutations (`createMemory`, `updateMemory`, `archiveMemory`, `deleteMemory`, `decideProposal`, `supersedeMemory`) paired with mandatory atomic audit logging.
   - Tracks atomic claims (`memory_claims`), content links (`memory_claim_links`), explicit evidence-to-claim associations (`claim_evidence_associations`), and version lineage (`supersedes_id`, `superseded_by`, `version`, immutable `SUPERSEDED` records, stale-target validation).
   - Atomically invalidates active links/associations (`INVALIDATED`) and marks affected verifications `STALE` upon content edits, archival, proposal rejection, or supersession.
3. **Bounded Verification Plane (`EvidenceVerificationEngine`):**
   - Executes untrusted model inference strictly **outside** SQLite transactions under bounded concurrency (`maxConcurrency <= 5`), batch limits (`maxBatchSize <= 25`), timeouts, prompt-injection/control-key rejection, ID binding, closed-enum validation, and in-flight/persistent deduplication.
4. **Conflict Surfacing & Transport (`listClaimConflicts`, `DotsHttpServer`, CLI):**
   - Evaluates a deterministic 5-tier total classification order (`OPPOSING_VERIFICATIONS` > `VERIFIED_CONTRADICTION` > `EXPLICIT_CONTRADICTION` > `VERIFIER_DISAGREEMENT` > `INCOMPARABLE_CONDITIONS`) via a seeded single-CTE query (`4` SQL queries on non-empty pages, `1` on empty/out-of-range offsets), mutually exclusive 5-bucket hydration, and secret-scrubbed HTTP REST & CLI interfaces.

---

## 2. Components Reviewed

- [`src/storage/db.ts`](file:///workspaces/dots-platform/src/storage/db.ts): Connection pragmas, migrations `001–014`, composite indexes, `BEGIN IMMEDIATE` / `SAVEPOINT` transactions, connection poisoning recovery.
- [`src/storage/memory-repository.ts`](file:///workspaces/dots-platform/src/storage/memory-repository.ts): Memory CRUD/versioning/supersession/archival/deletion, claim/evidence/association/verification persistence, seeded CTE `listClaimConflicts`, pagination/bounds validation.
- [`src/memory/memory-service.ts`](file:///workspaces/dots-platform/src/memory/memory-service.ts): Access control, agent proposal gating, stale-target `UPDATE` proposal validation, lifecycle invalidation, `GLOBAL` inheritance/principal eligibility, conflict & verification read services.
- [`src/memory/evidence-verifier.ts`](file:///workspaces/dots-platform/src/memory/evidence-verifier.ts): Provider adapters, prompt neutralization, candidate validation, concurrency/batch bounds, deduplication, transactional persistence.
- [`src/security/host-authority.ts`](file:///workspaces/dots-platform/src/security/host-authority.ts) & [`src/security/memory-authorizer.ts`](file:///workspaces/dots-platform/src/security/memory-authorizer.ts): Credential verification, task attestation, HMAC context verification.
- [`src/api/http-server.ts`](file:///workspaces/dots-platform/src/api/http-server.ts), [`src/cli/main.ts`](file:///workspaces/dots-platform/src/cli/main.ts), & [`src/runtime/app.ts`](file:///workspaces/dots-platform/src/runtime/app.ts): HTTP routing/error mapping/SSE, CLI local/remote flags & help, recursive secret scrubbing (`scrubPublicData`).

---

## 3. Findings by Severity, Root Causes & Fixes Implemented

No CRITICAL or HIGH defects were discovered. Three newly identified MEDIUM issues were fixed and verified with regression tests, and three LOW architectural/optimization observations are documented.

### Fixed MEDIUM Issues

1. **`[MEDIUM-01]` Concurrent Lifecycle Race & Unchecked Target Status in `EvidenceVerificationEngine`**
   - **Locations:** [`src/memory/evidence-verifier.ts#L1024-L1044`](file:///workspaces/dots-platform/src/memory/evidence-verifier.ts#L1024-L1044), [`src/memory/evidence-verifier.ts#L1519-L1598`](file:///workspaces/dots-platform/src/memory/evidence-verifier.ts#L1519-L1598), [`src/storage/memory-repository.ts#L1625-L1669`](file:///workspaces/dots-platform/src/storage/memory-repository.ts#L1625-L1669)
   - **Root Cause:** `verifyClaimAgainstEvidence` and `executeSingleVerification` checked only that `claim` and `evidence` rows existed (`getClaimById` / `getEvidenceById`). Because `verifier.evaluate()` executes asynchronously outside SQLite transactions, a concurrent `updateMemory({ content })`, `archiveMemory`, `decideProposal(REJECT)`, or `APPROVE_AND_SUPERSEDE` occurring while inference was in flight invalidated associations (`INVALIDATED`) and existing verifications (`STALE`), after which `executeSingleVerification` persisted a new `status = 'CURRENT'` verification against the archived/superseded/edited memory. Pre-flight verification on an already archived memory similarly persisted `'CURRENT'` records.
   - **Fix:** Added `MemoryRepository.checkVerificationTargetState(claimId, evidenceId, scope)` (rejecting `ARCHIVED`/`SUPERSEDED` backing memories and associations that exist only as `INVALIDATED`), added `'TARGET_INVALIDATED'` to `VerificationFailureCode`, and enforced the check both pre-flight and atomically inside `executeSingleVerification`'s `BEGIN IMMEDIATE` transaction. Refuses `'CURRENT'` persistence fail-closed (`ok: false, persisted: false, outcome: 'FAILED', errorCode: 'TARGET_INVALIDATED'`).
   - **Regression Test:** `tests/unit/verification-lifecycle-integrity.test.ts` Test `8` (covers pre-flight archived refusal, mid-flight concurrent `updateMemory` edit race, and mid-flight concurrent `archiveMemory` race).

2. **`[MEDIUM-02]` Non-Integer / `NaN` `limit` Bypass and Silent `offset` Ignoring in `listMemories` and `listClaims`**
   - **Location:** [`src/storage/memory-repository.ts#L455-L476`](file:///workspaces/dots-platform/src/storage/memory-repository.ts#L455-L476), [`src/storage/memory-repository.ts#L1388-L1409`](file:///workspaces/dots-platform/src/storage/memory-repository.ts#L1388-L1409)
   - **Root Cause:** `filter.limit < 1` and `filter.offset < 0` did not verify `Number.isInteger(...)`, allowing `NaN`, `Infinity`, and fractional numbers (`1.5`) past validation (`LIMIT NaN` binds `NULL` in SQLite, bypassing pagination completely), and `offset` supplied without `limit` was silently ignored without validation.
   - **Fix:** Enforced `!Number.isInteger(...)` on both `limit` and `offset`, always validated `offset` even when `limit` is omitted, and emitted `LIMIT -1 OFFSET ?` cleanly when `offset` is used alone.
   - **Regression Test:** `tests/unit/conflict-surfacing.test.ts` Test `32`.

3. **`[MEDIUM-03]` Uncaught `URIError` (`500 INTERNAL_ERROR`) on Malformed HTTP Path Segments**
   - **Location:** [`src/api/http-server.ts#L123-L129`](file:///workspaces/dots-platform/src/api/http-server.ts#L123-L129), [`src/api/http-server.ts`](file:///workspaces/dots-platform/src/api/http-server.ts) (route `decodePathParam(match[1]!)` calls)
   - **Root Cause:** Raw `decodeURIComponent(match[1]!)` on `/api/memories/:id`, `/api/memories/:id/conflicts`, and sibling ID routes threw `URIError` on malformed percent-encodings (e.g. `%ZZ`, `%E0%A4%A`), causing `handleError` to log an unhandled error and respond with HTTP `500` instead of `400 VALIDATION_ERROR`.
   - **Fix:** Introduced `decodePathParam(encoded)` converting `URIError` into `ValidationError('Malformed URL path parameter.')` (`400 VALIDATION_ERROR`) across all matched route parameters.
   - **Regression Test:** `tests/unit/conflict-surfacing.test.ts` Test `32` (`/api/memories/%ZZ/conflicts` and `/api/memories/%E0%A4%A`).

---

## 4. Domain Audit Findings Summary

### Conflict Engine (`listClaimConflicts`)
- **Classification & Parity:** All five `ClaimConflictType` classifications (`OPPOSING_VERIFICATIONS`, `VERIFIED_CONTRADICTION`, `EXPLICIT_CONTRADICTION`, `VERIFIER_DISAGREEMENT`, `INCOMPARABLE_CONDITIONS`), multi-hash ties (`M1`/`M2`/`M9`), `SUPPORTS` + `AMBIGUOUS` ties, `LIMITATION` + incomparable `SUPPORTS` (`LOW-02`), and mixed explicit + unresolved + incomparable combinations match across SQL `WHERE` filters, SQL counts, and hydrated JS results (`conflict-surfacing.test.ts` `32/32`).
- **Bucket Exclusivity:** Every deduplicated `ConflictEvidenceReference` is assigned to at most one of `supportingEvidence`, `contradictingEvidence`, `limitationEvidence`, `disputedEvidence`, and `incomparableEvidence`.
- **Pagination:** Deterministically ordered (`detected_at DESC, c.id ASC`), capped at `1 <= limit <= 200`, `offset >= 0`, with accurate `total` across out-of-range offsets and deduplicated shared claims.

### Security & Reliability Findings
- **SQL Injection:** All SQL queries use bound parameters (`?`) or static verified enum/identifier clauses; zero string interpolation of caller data.
- **Authorization & Scope Isolation:** Signed `CallerContext` (`#hostSecret` + `WeakSet`) prevents forged contexts; `assertScopeMatch` enforces strict tenant isolation and audits denied cross-scope attempts (`MEMORY_ACCESS_DENIED`); agents cannot approve, supersede, mutate, or directly activate memories; HTTP routes strip reserved proposal metadata keys and scrub output via `scrubPublicData`.
- **Transactions & Failures:** `BEGIN IMMEDIATE` + nested `SAVEPOINT` + connection-poisoning guards maintain strict ACID rollback on partial failures (`Test 6` in lifecycle suite); LLM inference stays out of DB locks; verification limits concurrency (`<= 5`), batch size (`<= 25`), response length, and explanation length fail-closed.

### Performance & Scalability Findings
- **Seeded CTE (`listClaimConflicts`):** Skips benign unverified `memory_claims` using `seeded_claim_ids` (`idx_cea_scope_rel_status` / `claim_evidence_verifications` / `memory_claim_links`) + `CROSS JOIN memory_claims c` (`sqlite_autoindex_memory_claims_1`), executing **`4` SQL queries** per non-empty page (`1` query when empty/out-of-range). Measured speedup on `1,000` benign + `25` conflict claims: `2618.64 ms -> 1024.79 ms` across 20 iterations (**~2.55x faster**), zero schema migrations needed.

---

## 5. Verification Results

- **Focused Suite (`npm run typecheck` + `node --test` across `conflict-surfacing.test.ts`, `evidence-verifier.test.ts`, `claim-evidence-association.test.ts`, `verification-lifecycle-integrity.test.ts`, `runtime-evidence-verification.test.ts`, `phase_8a_cli_api.test.ts`):**
  - **75 passed, 0 failed, 0 skipped**.
- **Full Test Suite (`npm test`):**
  - **892 passed, 4 skipped, 0 failed** (out of **896** tests, `duration_ms: 55941.29`).
- **TypeScript (`npm run typecheck` / `tsc --noEmit`):** passed (`exit code 0`).
- **Whitespace / Diff Check (`git diff --check`):** passed (`exit code 0`).

---

## 6. Remaining Risks & Recommendations (LOW / Deferred)

1. **`[LOW-01]` Shared `GLOBAL:default` Conflict Surface Semantics:** `listClaimConflicts` isolates strictly by `(scopeType, scopeId)`. Deployments requiring per-user tenant isolation should continue issuing isolated `WORKSPACE:<id>` scopes rather than sharing `GLOBAL:default` across principals.
2. **`[LOW-02]` Covering Verification Index Under Dense Verification Workloads:** No migration was added in this hardening milestone. If workspaces accumulate large numbers of verified non-conflicting `PROPOSED SUPPORTS` records, adding `CREATE INDEX idx_cev_scope_status_claim ON claim_evidence_verifications(scope_type, scope_id, status, claim_id)` in a future schema migration will turn `cev_seed` into a covering scope index scan.
3. **`[LOW-03]` Unbounded Default on `listMemories` / `listClaims` When `limit` Omitted:** Retained intentionally for backwards compatibility with internal export/candidate callers (`exportMemories`, `getEligibleCandidateMemories`); public callers (`HTTP /api/memories/conflicts`) default to `limit = 50, max = 200`, while `HTTP GET /api/memories` can safely add an optional server-side cap in an API hardening milestone if needed.

---

## 7. Verdict & Readiness

- **Verdict:** **PASS — PRODUCTION READY**
- All conflict classifications, SQL/JS parity guarantees, five-bucket mutual exclusivity, verification concurrency/lifecycle guards, HTTP/CLI validation, and bounded query performance hold under full regression testing. Ready to proceed to the next architectural milestone.
