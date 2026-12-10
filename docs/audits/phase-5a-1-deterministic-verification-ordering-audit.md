# Phase 5A.1 — Deterministic Verification Ordering Audit

- **Repository:** `dots-platform`
- **Branch:** `main`
- **Baseline Commit:** `97cbda18707f72d6737ae989ea5a8f0e137a9e7c`
- **Verdict:** **PASS** (`903/907` passed, `0` failed, `4` pre-existing skipped)

---

## 1. Root Cause Analysis

Under concurrent `npm test` execution, [`tests/unit/conflict-surfacing.test.ts#L3456`](file:///workspaces/dots-platform/tests/unit/conflict-surfacing.test.ts#L3456) failed intermittently when comparing `pSummary.assumptions` against `['Cold scale-out', 'Steady warm pool']`:

1. `MemoryService.createMemory` inserted both evidence items (`pLim` then `pSup`) sequentially within the same millisecond (`ev.created_at` equal). Evidence IDs (`ev.id`) are content/memory-UUID SHA-256 hashes whose lexical sort order does not match insertion order.
2. In [`src/storage/memory-repository.ts`](file:///workspaces/dots-platform/src/storage/memory-repository.ts), the conflict-hydration evidence query (`assocRows` at `L2773`) ordered by `cea.claim_id ASC, ev.created_at ASC, ev.id ASC`, and all `claim_evidence_verifications` queries (`L1995`, `L2003`, `L2034`, `L2042`, `L2092`, and `verifRows` at `L2801`) ordered by `created_at ASC, id ASC` (`id` is `randomUUID()`).
3. Whenever two rows shared an identical millisecond timestamp, SQLite broke ties by lexical hash/UUID `id ASC` rather than insertion order, occasionally reversing `evidenceRefs` (and therefore `assumptions`) and verification list ordering.

---

## 2. Exact Code Correction

Updated [`src/storage/memory-repository.ts`](file:///workspaces/dots-platform/src/storage/memory-repository.ts) to insert SQLite's monotonic `rowid ASC` ahead of `id ASC` while preserving primary timestamp ordering (`created_at ASC`):

- `getEvidenceByMemoryId` (scoped `L1099` and unscoped `L1109`): `ORDER BY e.created_at ASC, e.rowid ASC, e.id ASC` / `ORDER BY created_at ASC, rowid ASC, id ASC`
- `getVerificationsByClaimId` (scoped `L1995` and unscoped `L2003`): `ORDER BY created_at ASC, rowid ASC, id ASC`
- `getVerificationsByEvidenceId` (scoped `L2034` and unscoped `L2042`): `ORDER BY created_at ASC, rowid ASC, id ASC`
- `listClaimVerifications` (`L2092`): `ORDER BY created_at ASC, rowid ASC, id ASC`
- `listClaimConflicts` hydration queries:
  - `assocRows` (`L2773`): `ORDER BY cea.claim_id ASC, ev.created_at ASC, ev.rowid ASC, ev.id ASC`
  - `verifRows` (`L2801`): `ORDER BY claim_id ASC, created_at ASC, rowid ASC, id ASC`

Claim-level pagination (`ORDER BY detected_at DESC, c.id ASC`), conflict classification precedence, bucket assignment, and lifecycle rules were left completely unchanged.

---

## 3. Regression Coverage

Added Test `33` in [`tests/unit/conflict-surfacing.test.ts`](file:///workspaces/dots-platform/tests/unit/conflict-surfacing.test.ts#L3780-L3945):
- Creates same-timestamp `memory_evidence` and `claim_evidence_verifications` rows whose explicit IDs sort opposite to insertion order (`'ev-z-first'` before `'ev-a-second'`, `'ver-z-same-1'` before `'ver-a-same-3'`), plus an earlier-timestamp verification (`'ver-y-earliest'`) inserted afterward.
- Asserts across repeated calls that `getVerificationsByClaimId`, `listClaimVerifications`, `getVerificationsByEvidenceId`, and `listClaimConflicts` preserve `createdAt ASC` first and deterministic insertion order (`rowid ASC`) for equal timestamps without altering conflict classification or bucket semantics.

---

## 4. Verification Results

- **Focused Suites (`conflict-surfacing.test.ts`, `evidence-verifier.test.ts`, `verification-lifecycle-integrity.test.ts`, `claim-evidence-association.test.ts`):** `64/64` passed (`0` failed).
- **Full `npm test` Suite:** `903/907` passed, `0` failed, `4` skipped (pre-existing optional local embedding checks).
- **`npm run typecheck` (`tsc --noEmit`):** Passed (`0` errors).
- **`git diff --check`:** Passed cleanly.

---

## 5. Remaining Risks

- In SQLite databases where `VACUUM` is executed on tables without an `INTEGER PRIMARY KEY`, non-primary `rowid` values are reassigned monotonically in existing table order, preserving relative row order. Application-level timestamps with sub-millisecond collisions continue to tie-break deterministically by `rowid ASC, id ASC`.
