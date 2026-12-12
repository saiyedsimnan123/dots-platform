/**
 * Next-Generation Dots AI Platform - Shared Claim Conflict Classification & Hydration Engine
 *
 * Architectural Mandate:
 * Single source of truth for claim conflict classification precedence, evidence bucket
 * mutual exclusivity, same-evidence verifier disagreement grouping, conservative condition
 * comparability rules, and provenance assembly across SQLite and PostgreSQL stores.
 */

import { createHash } from 'node:crypto';
import type {
  ClaimAssociationStatus,
  ClaimConflictSummary,
  ClaimConflictType,
  ClaimEvidenceVerification,
  ConflictEvidenceReference,
  ConflictMemoryOrigin,
  ConflictVerifierDisagreement,
  ConflictVerifierPosition,
  EvidenceRelationship,
  EvidenceSourceType,
  MemoryClaim,
  MemoryScopeType
} from '../domain/types.ts';
import { normalizeVerificationAssumptions } from '../memory/claim-normalizer.ts';

export type ConflictSqlDialect = 'sqlite' | 'postgres';

export interface ConflictSqlPlan {
  readonly mainSql: string;
  readonly mainParams: readonly unknown[];
  readonly memCond: (alias: string) => string;
  readonly linkCond: (alias: string) => string;
  readonly assocCond: (alias: string) => string;
  readonly verifCond: (alias: string) => string;
}

export function buildConflictQueryPlan(params: {
  readonly dialect: ConflictSqlDialect;
  readonly scopeType: MemoryScopeType;
  readonly scopeId: string;
  readonly includeHistorical: boolean;
  readonly targetClaimId?: string;
  readonly targetMemoryId?: string;
  readonly conflictType?: ClaimConflictType;
  readonly limit: number;
  readonly offset: number;
}): ConflictSqlPlan {
  const {
    dialect,
    scopeType,
    scopeId,
    includeHistorical,
    targetClaimId,
    targetMemoryId,
    conflictType,
    limit,
    offset
  } = params;

  const args: unknown[] = [];
  const bind = (val: unknown): string => {
    args.push(val);
    return dialect === 'postgres' ? `$${args.length}` : '?';
  };

  const memCond = (alias: string): string =>
    includeHistorical ? '' : ` AND ${alias}.status IN ('ACTIVE', 'PENDING_APPROVAL')`;
  const linkCond = (alias: string): string =>
    includeHistorical ? '' : ` AND ${alias}.status = 'ACTIVE'`;
  const assocCond = (alias: string): string =>
    includeHistorical ? '' : ` AND ${alias}.status = 'ACTIVE'`;
  const verifCond = (alias: string): string =>
    includeHistorical ? '' : ` AND ${alias}.status = 'CURRENT'`;

  const hasOpposingExpr = `
    EXISTS (
      SELECT 1
      FROM claim_evidence_verifications cev_s
      INNER JOIN claim_evidence_associations cea_s
        ON cea_s.claim_id = cev_s.claim_id
       AND cea_s.evidence_id = cev_s.evidence_id
       AND cea_s.scope_type = cev_s.scope_type
       AND cea_s.scope_id = cev_s.scope_id${assocCond('cea_s')}
      INNER JOIN memory_claim_links mcl_s
        ON mcl_s.claim_id = cea_s.claim_id
       AND mcl_s.memory_id = cea_s.memory_id
       AND mcl_s.scope_type = cea_s.scope_type
       AND mcl_s.scope_id = cea_s.scope_id${linkCond('mcl_s')}
      INNER JOIN memories m_s
        ON m_s.id = cea_s.memory_id
       AND m_s.scope_type = cea_s.scope_type
       AND m_s.scope_id = cea_s.scope_id${memCond('m_s')}
      INNER JOIN claim_evidence_verifications cev_c
        ON cev_c.claim_id = cev_s.claim_id
       AND cev_c.scope_type = cev_s.scope_type
       AND cev_c.scope_id = cev_s.scope_id
       AND cev_c.evidence_id <> cev_s.evidence_id
       AND cev_c.assumptions_hash = cev_s.assumptions_hash
       AND cev_c.assumptions_hash <> ''
       AND cev_c.proposed_relationship = 'CONTRADICTS'
       AND cev_c.verification_outcome = 'PROPOSED'${verifCond('cev_c')}
      INNER JOIN claim_evidence_associations cea_c
        ON cea_c.claim_id = cev_c.claim_id
       AND cea_c.evidence_id = cev_c.evidence_id
       AND cea_c.scope_type = cev_c.scope_type
       AND cea_c.scope_id = cev_c.scope_id${assocCond('cea_c')}
      INNER JOIN memory_claim_links mcl_c
        ON mcl_c.claim_id = cea_c.claim_id
       AND mcl_c.memory_id = cea_c.memory_id
       AND mcl_c.scope_type = cea_c.scope_type
       AND mcl_c.scope_id = cea_c.scope_id${linkCond('mcl_c')}
      INNER JOIN memories m_c
        ON m_c.id = cea_c.memory_id
       AND m_c.scope_type = cea_c.scope_type
       AND m_c.scope_id = cea_c.scope_id${memCond('m_c')}
      WHERE cev_s.claim_id = c.id
        AND cev_s.scope_type = c.scope_type
        AND cev_s.scope_id = c.scope_id
        AND cev_s.assumptions_hash <> ''
        AND cev_s.proposed_relationship = 'SUPPORTS'
        AND cev_s.verification_outcome = 'PROPOSED'${verifCond('cev_s')}
        AND NOT EXISTS (
          SELECT 1
          FROM claim_evidence_verifications cev_s_tie
          WHERE cev_s_tie.claim_id = cev_s.claim_id
            AND cev_s_tie.evidence_id = cev_s.evidence_id
            AND cev_s_tie.scope_type = cev_s.scope_type
            AND cev_s_tie.scope_id = cev_s.scope_id
            AND cev_s_tie.assumptions_hash = cev_s.assumptions_hash
            AND cev_s_tie.proposed_relationship = 'CONTRADICTS'
            AND cev_s_tie.verification_outcome = 'PROPOSED'${verifCond('cev_s_tie')}
        )
        AND NOT EXISTS (
          SELECT 1
          FROM claim_evidence_verifications cev_c_tie
          WHERE cev_c_tie.claim_id = cev_c.claim_id
            AND cev_c_tie.evidence_id = cev_c.evidence_id
            AND cev_c_tie.scope_type = cev_c.scope_type
            AND cev_c_tie.scope_id = cev_c.scope_id
            AND cev_c_tie.assumptions_hash = cev_c.assumptions_hash
            AND cev_c_tie.proposed_relationship = 'SUPPORTS'
            AND cev_c_tie.verification_outcome = 'PROPOSED'${verifCond('cev_c_tie')}
        )
    )
  `;

  const hasVerifiedContradictExpr = `
    EXISTS (
      SELECT 1
      FROM claim_evidence_verifications cev_vc
      INNER JOIN claim_evidence_associations cea_vc
        ON cea_vc.claim_id = cev_vc.claim_id
       AND cea_vc.evidence_id = cev_vc.evidence_id
       AND cea_vc.scope_type = cev_vc.scope_type
       AND cea_vc.scope_id = cev_vc.scope_id${assocCond('cea_vc')}
      INNER JOIN memory_claim_links mcl_vc
        ON mcl_vc.claim_id = cea_vc.claim_id
       AND mcl_vc.memory_id = cea_vc.memory_id
       AND mcl_vc.scope_type = cea_vc.scope_type
       AND mcl_vc.scope_id = cea_vc.scope_id${linkCond('mcl_vc')}
      INNER JOIN memories m_vc
        ON m_vc.id = cea_vc.memory_id
       AND m_vc.scope_type = cea_vc.scope_type
       AND m_vc.scope_id = cea_vc.scope_id${memCond('m_vc')}
      INNER JOIN memory_evidence ev_vc
        ON ev_vc.id = cea_vc.evidence_id
       AND ev_vc.memory_id = cea_vc.memory_id
      WHERE cev_vc.claim_id = c.id
        AND cev_vc.scope_type = c.scope_type
        AND cev_vc.scope_id = c.scope_id
        AND cev_vc.proposed_relationship = 'CONTRADICTS'
        AND cev_vc.verification_outcome = 'PROPOSED'${verifCond('cev_vc')}
        AND ev_vc.relationship <> 'LIMITATION'
        AND NOT EXISTS (
          SELECT 1
          FROM claim_evidence_verifications cev_peer
          WHERE cev_peer.claim_id = cev_vc.claim_id
            AND cev_peer.evidence_id = cev_vc.evidence_id
            AND cev_peer.scope_type = cev_vc.scope_type
            AND cev_peer.scope_id = cev_vc.scope_id
            AND cev_peer.assumptions_hash = cev_vc.assumptions_hash
            AND cev_peer.proposed_relationship = 'SUPPORTS'
            AND cev_peer.verification_outcome = 'PROPOSED'${verifCond('cev_peer')}
        )
        AND NOT EXISTS (
          SELECT 1
          FROM claim_evidence_verifications cev_sup
          INNER JOIN claim_evidence_associations cea_sup
            ON cea_sup.claim_id = cev_sup.claim_id
           AND cea_sup.evidence_id = cev_sup.evidence_id
           AND cea_sup.scope_type = cev_sup.scope_type
           AND cea_sup.scope_id = cev_sup.scope_id${assocCond('cea_sup')}
          INNER JOIN memory_claim_links mcl_sup
            ON mcl_sup.claim_id = cea_sup.claim_id
           AND mcl_sup.memory_id = cea_sup.memory_id
           AND mcl_sup.scope_type = cea_sup.scope_type
           AND mcl_sup.scope_id = cea_sup.scope_id${linkCond('mcl_sup')}
          INNER JOIN memories m_sup
            ON m_sup.id = cea_sup.memory_id
           AND m_sup.scope_type = cea_sup.scope_type
           AND m_sup.scope_id = cea_sup.scope_id${memCond('m_sup')}
          WHERE cev_sup.claim_id = c.id
            AND cev_sup.scope_type = c.scope_type
            AND cev_sup.scope_id = c.scope_id
            AND cev_sup.proposed_relationship = 'SUPPORTS'
            AND cev_sup.verification_outcome = 'PROPOSED'${verifCond('cev_sup')}
            AND NOT EXISTS (
              SELECT 1
              FROM claim_evidence_verifications cev_sup_tie
              WHERE cev_sup_tie.claim_id = cev_sup.claim_id
                AND cev_sup_tie.evidence_id = cev_sup.evidence_id
                AND cev_sup_tie.scope_type = cev_sup.scope_type
                AND cev_sup_tie.scope_id = cev_sup.scope_id
                AND cev_sup_tie.assumptions_hash = cev_sup.assumptions_hash
                AND cev_sup_tie.proposed_relationship = 'CONTRADICTS'
                AND cev_sup_tie.verification_outcome = 'PROPOSED'${verifCond('cev_sup_tie')}
            )
        )
    )
  `;

  const hasExplicitContradictExpr = `
    EXISTS (
      SELECT 1
      FROM claim_evidence_associations cea_ec
      INNER JOIN memory_claim_links mcl_ec
        ON mcl_ec.claim_id = cea_ec.claim_id
       AND mcl_ec.memory_id = cea_ec.memory_id
       AND mcl_ec.scope_type = cea_ec.scope_type
       AND mcl_ec.scope_id = cea_ec.scope_id${linkCond('mcl_ec')}
      INNER JOIN memories m_ec
        ON m_ec.id = cea_ec.memory_id
       AND m_ec.scope_type = cea_ec.scope_type
       AND m_ec.scope_id = cea_ec.scope_id${memCond('m_ec')}
      WHERE cea_ec.claim_id = c.id
        AND cea_ec.scope_type = c.scope_type
        AND cea_ec.scope_id = c.scope_id
        AND cea_ec.relationship = 'CONTRADICTS'${assocCond('cea_ec')}
        AND NOT EXISTS (
          SELECT 1
          FROM claim_evidence_verifications cev_t1
          INNER JOIN claim_evidence_verifications cev_t2
            ON cev_t2.claim_id = cev_t1.claim_id
           AND cev_t2.evidence_id = cev_t1.evidence_id
           AND cev_t2.scope_type = cev_t1.scope_type
           AND cev_t2.scope_id = cev_t1.scope_id
           AND cev_t2.assumptions_hash = cev_t1.assumptions_hash
           AND cev_t2.proposed_relationship = 'CONTRADICTS'
           AND cev_t2.verification_outcome = 'PROPOSED'${verifCond('cev_t2')}
          WHERE cev_t1.claim_id = cea_ec.claim_id
            AND cev_t1.evidence_id = cea_ec.evidence_id
            AND cev_t1.scope_type = cea_ec.scope_type
            AND cev_t1.scope_id = cea_ec.scope_id
            AND cev_t1.proposed_relationship = 'SUPPORTS'
            AND cev_t1.verification_outcome = 'PROPOSED'${verifCond('cev_t1')}
        )
        AND (
          NOT EXISTS (
            SELECT 1
            FROM claim_evidence_verifications cev_any
            WHERE cev_any.claim_id = cea_ec.claim_id
              AND cev_any.evidence_id = cea_ec.evidence_id
              AND cev_any.scope_type = cea_ec.scope_type
              AND cev_any.scope_id = cea_ec.scope_id${verifCond('cev_any')}
          )
          OR (
            EXISTS (
              SELECT 1
              FROM claim_evidence_verifications cev_unres
              WHERE cev_unres.claim_id = cea_ec.claim_id
                AND cev_unres.evidence_id = cea_ec.evidence_id
                AND cev_unres.scope_type = cea_ec.scope_type
                AND cev_unres.scope_id = cea_ec.scope_id${verifCond('cev_unres')}
                AND cev_unres.verification_outcome IN ('INSUFFICIENT', 'AMBIGUOUS')
            )
            AND NOT EXISTS (
              SELECT 1
              FROM claim_evidence_verifications cev_pc
              WHERE cev_pc.claim_id = cea_ec.claim_id
                AND cev_pc.evidence_id = cea_ec.evidence_id
                AND cev_pc.scope_type = cea_ec.scope_type
                AND cev_pc.scope_id = cea_ec.scope_id${verifCond('cev_pc')}
                AND cev_pc.proposed_relationship = 'CONTRADICTS'
                AND cev_pc.verification_outcome = 'PROPOSED'
            )
          )
        )
    )
  `;

  const hasVerifierDisagreementExpr = `
    EXISTS (
      SELECT 1
      FROM claim_evidence_verifications cev_d1
      INNER JOIN claim_evidence_associations cea_vd
        ON cea_vd.claim_id = cev_d1.claim_id
       AND cea_vd.evidence_id = cev_d1.evidence_id
       AND cea_vd.scope_type = cev_d1.scope_type
       AND cea_vd.scope_id = cev_d1.scope_id${assocCond('cea_vd')}
      INNER JOIN memory_claim_links mcl_vd
        ON mcl_vd.claim_id = cea_vd.claim_id
       AND mcl_vd.memory_id = cea_vd.memory_id
       AND mcl_vd.scope_type = cea_vd.scope_type
       AND mcl_vd.scope_id = cea_vd.scope_id${linkCond('mcl_vd')}
      INNER JOIN memories m_vd
        ON m_vd.id = cea_vd.memory_id
       AND m_vd.scope_type = cea_vd.scope_type
       AND m_vd.scope_id = cea_vd.scope_id${memCond('m_vd')}
      INNER JOIN claim_evidence_verifications cev_d2
        ON cev_d2.claim_id = cev_d1.claim_id
       AND cev_d2.evidence_id = cev_d1.evidence_id
       AND cev_d2.scope_type = cev_d1.scope_type
       AND cev_d2.scope_id = cev_d1.scope_id
       AND cev_d2.assumptions_hash = cev_d1.assumptions_hash
       AND (
         cev_d2.verification_outcome <> cev_d1.verification_outcome
         OR cev_d2.proposed_relationship <> cev_d1.proposed_relationship
       )${verifCond('cev_d2')}
      WHERE cev_d1.claim_id = c.id
        AND cev_d1.scope_type = c.scope_type
        AND cev_d1.scope_id = c.scope_id${verifCond('cev_d1')}
    )
  `;

  const hasIncomparableExpr = `
    EXISTS (
      SELECT 1
      FROM claim_evidence_verifications cev_is
      INNER JOIN claim_evidence_associations cea_is
        ON cea_is.claim_id = cev_is.claim_id
       AND cea_is.evidence_id = cev_is.evidence_id
       AND cea_is.scope_type = cev_is.scope_type
       AND cea_is.scope_id = cev_is.scope_id${assocCond('cea_is')}
      INNER JOIN memory_claim_links mcl_is
        ON mcl_is.claim_id = cea_is.claim_id
       AND mcl_is.memory_id = cea_is.memory_id
       AND mcl_is.scope_type = cea_is.scope_type
       AND mcl_is.scope_id = cea_is.scope_id${linkCond('mcl_is')}
      INNER JOIN memories m_is
        ON m_is.id = cea_is.memory_id
       AND m_is.scope_type = cea_is.scope_type
       AND m_is.scope_id = cea_is.scope_id${memCond('m_is')}
      INNER JOIN claim_evidence_verifications cev_ic
        ON cev_ic.claim_id = cev_is.claim_id
       AND cev_ic.scope_type = cev_is.scope_type
       AND cev_ic.scope_id = cev_is.scope_id
       AND cev_ic.proposed_relationship = 'CONTRADICTS'
       AND cev_ic.verification_outcome = 'PROPOSED'${verifCond('cev_ic')}
      INNER JOIN claim_evidence_associations cea_ic
        ON cea_ic.claim_id = cev_ic.claim_id
       AND cea_ic.evidence_id = cev_ic.evidence_id
       AND cea_ic.scope_type = cev_ic.scope_type
       AND cea_ic.scope_id = cev_ic.scope_id${assocCond('cea_ic')}
      INNER JOIN memory_claim_links mcl_ic
        ON mcl_ic.claim_id = cea_ic.claim_id
       AND mcl_ic.memory_id = cea_ic.memory_id
       AND mcl_ic.scope_type = cea_ic.scope_type
       AND mcl_ic.scope_id = cea_ic.scope_id${linkCond('mcl_ic')}
      INNER JOIN memories m_ic
        ON m_ic.id = cea_ic.memory_id
       AND m_ic.scope_type = cea_ic.scope_type
       AND m_ic.scope_id = cea_ic.scope_id${memCond('m_ic')}
      WHERE cev_is.claim_id = c.id
        AND cev_is.scope_type = c.scope_type
        AND cev_is.scope_id = c.scope_id
        AND cev_is.proposed_relationship = 'SUPPORTS'
        AND cev_is.verification_outcome = 'PROPOSED'${verifCond('cev_is')}
        AND NOT EXISTS (
          SELECT 1
          FROM claim_evidence_verifications cev_is_tie
          WHERE cev_is_tie.claim_id = cev_is.claim_id
            AND cev_is_tie.evidence_id = cev_is.evidence_id
            AND cev_is_tie.scope_type = cev_is.scope_type
            AND cev_is_tie.scope_id = cev_is.scope_id
            AND cev_is_tie.assumptions_hash = cev_is.assumptions_hash
            AND cev_is_tie.proposed_relationship = 'CONTRADICTS'
            AND cev_is_tie.verification_outcome = 'PROPOSED'${verifCond('cev_is_tie')}
        )
        AND NOT EXISTS (
          SELECT 1
          FROM claim_evidence_verifications cev_ic_tie
          WHERE cev_ic_tie.claim_id = cev_ic.claim_id
            AND cev_ic_tie.evidence_id = cev_ic.evidence_id
            AND cev_ic_tie.scope_type = cev_ic.scope_type
            AND cev_ic_tie.scope_id = cev_ic.scope_id
            AND cev_ic_tie.assumptions_hash = cev_ic.assumptions_hash
            AND cev_ic_tie.proposed_relationship = 'SUPPORTS'
            AND cev_ic_tie.verification_outcome = 'PROPOSED'${verifCond('cev_ic_tie')}
        )
        AND (
          cev_ic.assumptions_hash <> cev_is.assumptions_hash
          OR cev_is.assumptions_hash = ''
        )
    )
  `;

  const evMaxSubquery = `
    SELECT MAX(ev_d.created_at)
    FROM claim_evidence_associations cea_d
    INNER JOIN memory_claim_links mcl_d
      ON mcl_d.claim_id = cea_d.claim_id
     AND mcl_d.memory_id = cea_d.memory_id
     AND mcl_d.scope_type = cea_d.scope_type
     AND mcl_d.scope_id = cea_d.scope_id${linkCond('mcl_d')}
    INNER JOIN memories m_d
      ON m_d.id = cea_d.memory_id
     AND m_d.scope_type = cea_d.scope_type
     AND m_d.scope_id = cea_d.scope_id${memCond('m_d')}
    INNER JOIN memory_evidence ev_d
      ON ev_d.id = cea_d.evidence_id
     AND ev_d.memory_id = cea_d.memory_id
    WHERE cea_d.claim_id = c.id
      AND cea_d.scope_type = c.scope_type
      AND cea_d.scope_id = c.scope_id${assocCond('cea_d')}
  `;

  const cevMaxSubquery = `
    SELECT MAX(cev_d.created_at)
    FROM claim_evidence_verifications cev_d
    INNER JOIN claim_evidence_associations cea_dv
      ON cea_dv.claim_id = cev_d.claim_id
     AND cea_dv.evidence_id = cev_d.evidence_id
     AND cea_dv.scope_type = cev_d.scope_type
     AND cea_dv.scope_id = cev_d.scope_id${assocCond('cea_dv')}
    INNER JOIN memory_claim_links mcl_dv
      ON mcl_dv.claim_id = cea_dv.claim_id
     AND mcl_dv.memory_id = cea_dv.memory_id
     AND mcl_dv.scope_type = cea_dv.scope_type
     AND mcl_dv.scope_id = cea_dv.scope_id${linkCond('mcl_dv')}
    INNER JOIN memories m_dv
      ON m_dv.id = cea_dv.memory_id
     AND m_dv.scope_type = cea_dv.scope_type
     AND m_dv.scope_id = cea_dv.scope_id${memCond('m_dv')}
    WHERE cev_d.claim_id = c.id
      AND cev_d.scope_type = c.scope_type
      AND cev_d.scope_id = c.scope_id${verifCond('cev_d')}
  `;

  const detectedAtExpr = dialect === 'postgres'
    ? `GREATEST(c.created_at, COALESCE((${evMaxSubquery}), c.created_at), COALESCE((${cevMaxSubquery}), c.created_at))`
    : `MAX(c.created_at, COALESCE((${evMaxSubquery}), ''), COALESCE((${cevMaxSubquery}), ''))`;

  // IMPORTANT: Parameter binding order MUST match placeholder appearance order in SQL (`seeded_claim_ids` first, then `claimConditions`, then `LIMIT/OFFSET`).
  let seedSql: string;
  if (targetClaimId) {
    const pClaim = bind(targetClaimId);
    const pSt = bind(scopeType);
    const pSi = bind(scopeId);
    seedSql = `SELECT c.id AS claim_id FROM memory_claims c WHERE c.id = ${pClaim} AND c.scope_type = ${pSt} AND c.scope_id = ${pSi}`;
  } else if (targetMemoryId) {
    const pMem = bind(targetMemoryId);
    const pSt = bind(scopeType);
    const pSi = bind(scopeId);
    seedSql = `
      SELECT DISTINCT mcl_seed.claim_id AS claim_id
      FROM memory_claim_links mcl_seed
      INNER JOIN memories m_seed
        ON m_seed.id = mcl_seed.memory_id
       AND m_seed.scope_type = mcl_seed.scope_type
       AND m_seed.scope_id = mcl_seed.scope_id${memCond('m_seed')}
      WHERE mcl_seed.memory_id = ${pMem}
        AND mcl_seed.scope_type = ${pSt}
        AND mcl_seed.scope_id = ${pSi}${linkCond('mcl_seed')}
    `;
  } else if (conflictType === 'EXPLICIT_CONTRADICTION') {
    const pSt = bind(scopeType);
    const pSi = bind(scopeId);
    seedSql = `
      SELECT DISTINCT cea_seed.claim_id AS claim_id
      FROM claim_evidence_associations cea_seed
      WHERE cea_seed.scope_type = ${pSt}
        AND cea_seed.scope_id = ${pSi}
        AND cea_seed.relationship = 'CONTRADICTS'${assocCond('cea_seed')}
    `;
  } else if (conflictType !== undefined) {
    const pSt = bind(scopeType);
    const pSi = bind(scopeId);
    seedSql = `
      SELECT DISTINCT cev_seed.claim_id AS claim_id
      FROM claim_evidence_verifications cev_seed
      WHERE cev_seed.scope_type = ${pSt}
        AND cev_seed.scope_id = ${pSi}${verifCond('cev_seed')}
    `;
  } else {
    const pSt1 = bind(scopeType);
    const pSi1 = bind(scopeId);
    const pSt2 = bind(scopeType);
    const pSi2 = bind(scopeId);
    seedSql = `
      SELECT cea_seed.claim_id AS claim_id
      FROM claim_evidence_associations cea_seed
      WHERE cea_seed.scope_type = ${pSt1}
        AND cea_seed.scope_id = ${pSi1}
        AND cea_seed.relationship = 'CONTRADICTS'${assocCond('cea_seed')}
      UNION
      SELECT cev_seed.claim_id AS claim_id
      FROM claim_evidence_verifications cev_seed
      WHERE cev_seed.scope_type = ${pSt2}
        AND cev_seed.scope_id = ${pSi2}${verifCond('cev_seed')}
    `;
  }

  const pMainSt = bind(scopeType);
  const pMainSi = bind(scopeId);
  const claimConditions: string[] = [`c.scope_type = ${pMainSt}`, `c.scope_id = ${pMainSi}`];

  if (targetClaimId) {
    claimConditions.push(`c.id = ${bind(targetClaimId)}`);
  }

  if (targetMemoryId) {
    const pTm = bind(targetMemoryId);
    claimConditions.push(`
      EXISTS (
        SELECT 1
        FROM memory_claim_links mcl_t
        INNER JOIN memories m_t
          ON m_t.id = mcl_t.memory_id
         AND m_t.scope_type = mcl_t.scope_type
         AND m_t.scope_id = mcl_t.scope_id${memCond('m_t')}
        WHERE mcl_t.claim_id = c.id
          AND mcl_t.memory_id = ${pTm}
          AND mcl_t.scope_type = c.scope_type
          AND mcl_t.scope_id = c.scope_id${linkCond('mcl_t')}
      )
    `);
  }

  if (conflictType === 'OPPOSING_VERIFICATIONS') {
    claimConditions.push(hasOpposingExpr);
  } else if (conflictType === 'VERIFIED_CONTRADICTION') {
    claimConditions.push(`(NOT (${hasOpposingExpr})) AND (${hasVerifiedContradictExpr})`);
  } else if (conflictType === 'EXPLICIT_CONTRADICTION') {
    claimConditions.push(
      `(NOT (${hasOpposingExpr})) AND (NOT (${hasVerifiedContradictExpr})) AND (${hasExplicitContradictExpr})`
    );
  } else if (conflictType === 'VERIFIER_DISAGREEMENT') {
    claimConditions.push(
      `(NOT (${hasOpposingExpr})) AND (NOT (${hasVerifiedContradictExpr})) AND (NOT (${hasExplicitContradictExpr})) AND (${hasVerifierDisagreementExpr})`
    );
  } else if (conflictType === 'INCOMPARABLE_CONDITIONS') {
    claimConditions.push(
      `(NOT (${hasOpposingExpr})) AND (NOT (${hasVerifiedContradictExpr})) AND (NOT (${hasExplicitContradictExpr})) AND (NOT (${hasVerifierDisagreementExpr})) AND (${hasIncomparableExpr})`
    );
  } else {
    claimConditions.push(
      `(${hasOpposingExpr} OR ${hasVerifiedContradictExpr} OR ${hasExplicitContradictExpr} OR ${hasVerifierDisagreementExpr} OR ${hasIncomparableExpr})`
    );
  }

  const whereClause = claimConditions.join(' AND ');
  const pLimit = bind(limit);
  const pOffset = bind(offset);

  const mainSql = `
    WITH seeded_claim_ids AS (
      ${seedSql}
    ),
    filtered_claims AS MATERIALIZED (
      SELECT c.*
      FROM seeded_claim_ids s
      CROSS JOIN memory_claims c
      WHERE c.id = s.claim_id
        AND ${whereClause}
    ),
    total_cte AS (
      SELECT COUNT(*) AS total FROM filtered_claims
    ),
    page_cte AS (
      SELECT
        c.*,
        ${detectedAtExpr} AS detected_at
      FROM filtered_claims c
      ORDER BY detected_at DESC, c.id ASC
      LIMIT ${pLimit} OFFSET ${pOffset}
    )
    SELECT
      t.total AS _total,
      p.*
    FROM total_cte t
    LEFT JOIN page_cte p ON 1 = 1
    ORDER BY p.detected_at DESC, p.id ASC
  `;

  return {
    mainSql,
    mainParams: args,
    memCond,
    linkCond,
    assocCond,
    verifCond
  };
}

export interface ConflictAssocHydrationRow {
  readonly claimId: string;
  readonly evidenceId: string;
  readonly memoryId: string;
  readonly associationId: string;
  readonly associationStatus: string;
  readonly invalidatedAt: string | null;
  readonly invalidationReason: string | null;
  readonly sourceType: string;
  readonly sourceUrl: string | null;
  readonly sourceDomain: string | null;
  readonly sourceTitle: string | null;
  readonly snippet: string | null;
  readonly snippetHash: string;
  readonly evidenceRelationship: string;
  readonly taskId: string;
  readonly agentId: string;
  readonly evidenceCreatedAt: string;
}

export interface ConflictHydrationCandidate {
  readonly claim: MemoryClaim;
  readonly detectedAt: string;
}

/**
 * Parses `verificationAssumptions` safely from caller-editable memory metadata WITHOUT
 * promoting them to verifier-recorded assumptions.
 */
export function parseContextualMemoryAssumptions(metadataJson: string): string[] {
  if (!metadataJson) {
    return [];
  }
  try {
    const parsed = JSON.parse(metadataJson) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.verificationAssumptions)) {
      return [];
    }
    return normalizeVerificationAssumptions(
      parsed.verificationAssumptions.filter((item): item is string => typeof item === 'string')
    );
  } catch {
    return [];
  }
}

/**
 * Hydrates and classifies selected conflict claims into mutually-exclusive evidence
 * buckets (`supportingEvidence`, `contradictingEvidence`, `limitationEvidence`,
 * `disputedEvidence`, `incomparableEvidence`) matching SQL precedence rules.
 */
export function hydrateClaimConflicts(params: {
  readonly candidates: readonly ConflictHydrationCandidate[];
  readonly linksByClaimId: ReadonlyMap<string, ReadonlyMap<string, ConflictMemoryOrigin>>;
  readonly assocsByClaimId: ReadonlyMap<string, readonly ConflictAssocHydrationRow[]>;
  readonly verifsByClaimAndEvidenceId: ReadonlyMap<string, ReadonlyMap<string, readonly ClaimEvidenceVerification[]>>;
  readonly includeHistorical: boolean;
}): ClaimConflictSummary[] {
  const conflicts: ClaimConflictSummary[] = [];

  for (const candidate of params.candidates) {
    const { claim, detectedAt } = candidate;
    const memoryOriginsById = params.linksByClaimId.get(claim.id);
    if (!memoryOriginsById || memoryOriginsById.size === 0) {
      continue;
    }

    const rawAssocs = params.assocsByClaimId.get(claim.id) ?? [];
    const claimVerifMap =
      params.verifsByClaimAndEvidenceId.get(claim.id) ??
      new Map<string, readonly ClaimEvidenceVerification[]>();

    const rawEvidenceById = new Map<string, Omit<ConflictEvidenceReference, 'hasVerifierDisagreement'>>();
    for (const ar of rawAssocs) {
      const origin = memoryOriginsById.get(ar.memoryId);
      if (!origin) {
        continue;
      }
      const existingRef = rawEvidenceById.get(ar.evidenceId);
      if (existingRef && (existingRef.associationStatus === 'ACTIVE' || ar.associationStatus !== 'ACTIVE')) {
        continue;
      }
      const verifications = [...(claimVerifMap.get(ar.evidenceId) ?? [])];
      rawEvidenceById.set(ar.evidenceId, {
        evidenceId: ar.evidenceId,
        memoryId: ar.memoryId,
        memoryKey: origin.key,
        memoryStatus: origin.status,
        memoryVersion: origin.version,
        sourceType: ar.sourceType as EvidenceSourceType,
        sourceUrl: ar.sourceUrl,
        sourceDomain: ar.sourceDomain,
        sourceTitle: ar.sourceTitle,
        snippet: ar.snippet,
        snippetHash: ar.snippetHash,
        relationship: ar.evidenceRelationship as EvidenceRelationship,
        associationId: ar.associationId,
        associationStatus: (ar.associationStatus as ClaimAssociationStatus) ?? 'ACTIVE',
        invalidatedAt: ar.invalidatedAt ?? null,
        invalidationReason: ar.invalidationReason ?? null,
        taskId: ar.taskId,
        agentId: ar.agentId,
        createdAt: ar.evidenceCreatedAt,
        verifications
      });
    }

    const rawEvidenceRefs = Array.from(rawEvidenceById.values());
    if (rawEvidenceRefs.length === 0) {
      continue;
    }

    const verifierDisagreements: ConflictVerifierDisagreement[] = [];
    const evidenceIdsWithDisagreement = new Set<string>();
    const opposingDisagreementHashesByEvidenceId = new Map<string, Set<string>>();
    const undisputedSupportsEntries: Array<{ readonly evidenceId: string; readonly assumptionsHash: string }> = [];
    const undisputedContradictsEntries: Array<{
      readonly evidenceId: string;
      readonly assumptionsHash: string;
      readonly evidenceRelationship: EvidenceRelationship;
    }> = [];

    for (const evRef of rawEvidenceRefs) {
      const verifsByHash = new Map<string, ClaimEvidenceVerification[]>();
      for (const v of evRef.verifications) {
        const group = verifsByHash.get(v.assumptionsHash) ?? [];
        group.push(v);
        verifsByHash.set(v.assumptionsHash, group);
      }

      for (const [assumptionsHash, group] of verifsByHash.entries()) {
        const hasPeerSupports = group.some(
          (v) => v.proposedRelationship === 'SUPPORTS' && v.verificationOutcome === 'PROPOSED'
        );
        const hasPeerContradicts = group.some(
          (v) => v.proposedRelationship === 'CONTRADICTS' && v.verificationOutcome === 'PROPOSED'
        );
        if (hasPeerSupports && hasPeerContradicts) {
          const tieHashes = opposingDisagreementHashesByEvidenceId.get(evRef.evidenceId) ?? new Set<string>();
          tieHashes.add(assumptionsHash);
          opposingDisagreementHashesByEvidenceId.set(evRef.evidenceId, tieHashes);
        } else if (hasPeerSupports) {
          undisputedSupportsEntries.push({ evidenceId: evRef.evidenceId, assumptionsHash });
        } else if (hasPeerContradicts) {
          undisputedContradictsEntries.push({
            evidenceId: evRef.evidenceId,
            assumptionsHash,
            evidenceRelationship: evRef.relationship
          });
        }

        if (group.length < 2) {
          continue;
        }
        const distinctOutcomes = new Set(group.map((v) => `${v.verificationOutcome}:${v.proposedRelationship}`));
        if (distinctOutcomes.size > 1) {
          evidenceIdsWithDisagreement.add(evRef.evidenceId);
          verifierDisagreements.push({
            evidenceId: evRef.evidenceId,
            assumptionsHash,
            assumptions: normalizeVerificationAssumptions(group.flatMap((v) => v.assumptions)),
            positions: group.map((v): ConflictVerifierPosition => ({
              verificationId: v.id,
              verifierId: v.verifierId,
              verifierVersion: v.verifierVersion,
              promptPolicyVersion: v.promptPolicyVersion,
              promptPolicyHash: v.promptPolicyHash,
              proposedRelationship: v.proposedRelationship,
              verificationOutcome: v.verificationOutcome,
              confidence: v.confidence,
              status: v.status,
              createdAt: v.createdAt
            }))
          });
        }
      }
    }

    const evidenceRefs: ConflictEvidenceReference[] = rawEvidenceRefs.map((evRef) => ({
      ...evRef,
      hasVerifierDisagreement: evidenceIdsWithDisagreement.has(evRef.evidenceId)
    }));

    const comparableContradictsIds = new Set<string>();
    const comparableSupportsIds = new Set<string>();
    const comparableOpposingIds = new Set<string>();
    const incomparablePairIds = new Set<string>();
    let hasOpposingDistinctEvidenceVerifications = false;
    let hasIncomparableConditions = false;

    for (const cEntry of undisputedContradictsEntries) {
      for (const sEntry of undisputedSupportsEntries) {
        if (
          cEntry.evidenceId !== sEntry.evidenceId &&
          sEntry.assumptionsHash !== '' &&
          cEntry.assumptionsHash === sEntry.assumptionsHash
        ) {
          hasOpposingDistinctEvidenceVerifications = true;
          comparableContradictsIds.add(cEntry.evidenceId);
          comparableSupportsIds.add(sEntry.evidenceId);
          comparableOpposingIds.add(cEntry.evidenceId);
          comparableOpposingIds.add(sEntry.evidenceId);
        } else {
          hasIncomparableConditions = true;
          incomparablePairIds.add(cEntry.evidenceId);
          incomparablePairIds.add(sEntry.evidenceId);
        }
      }
    }

    const hasAnyUndisputedSupports = undisputedSupportsEntries.length > 0;
    const supportingEvidence: ConflictEvidenceReference[] = [];
    const contradictingEvidence: ConflictEvidenceReference[] = [];
    const limitationEvidence: ConflictEvidenceReference[] = [];
    const disputedEvidence: ConflictEvidenceReference[] = [];
    const incomparableEvidence: ConflictEvidenceReference[] = [];

    let hasExplicitContradiction = false;
    let hasVerifiedContradiction = false;
    const hasSameEvidenceVerifierDisagreement = verifierDisagreements.length > 0;

    for (const evRef of evidenceRefs) {
      const tieHashes = opposingDisagreementHashesByEvidenceId.get(evRef.evidenceId);
      const hasSameEvidenceOpposingTie = tieHashes !== undefined && tieHashes.size > 0;
      const hasAnySameHashDisagreement = evidenceIdsWithDisagreement.has(evRef.evidenceId);

      const proposesContradicts = evRef.verifications.some(
        (v) => v.proposedRelationship === 'CONTRADICTS' && v.verificationOutcome === 'PROPOSED'
      );
      const proposesSupports = evRef.verifications.some(
        (v) => v.proposedRelationship === 'SUPPORTS' && v.verificationOutcome === 'PROPOSED'
      );
      const hasUnresolvedVerif = evRef.verifications.some(
        (v) => v.verificationOutcome === 'INSUFFICIENT' || v.verificationOutcome === 'AMBIGUOUS'
      );
      const isUncontestedContradiction = evRef.verifications.some(
        (v) =>
          v.proposedRelationship === 'CONTRADICTS' &&
          v.verificationOutcome === 'PROPOSED' &&
          !tieHashes?.has(v.assumptionsHash)
      );
      const isUnresolvedExplicitContradiction =
        evRef.relationship === 'CONTRADICTS' &&
        !hasSameEvidenceOpposingTie &&
        (evRef.verifications.length === 0 || (hasUnresolvedVerif && !proposesContradicts));

      if (comparableContradictsIds.has(evRef.evidenceId)) {
        contradictingEvidence.push(evRef);
      } else if (comparableSupportsIds.has(evRef.evidenceId)) {
        supportingEvidence.push(evRef);
      } else if (
        isUncontestedContradiction &&
        evRef.relationship !== 'LIMITATION' &&
        !hasAnyUndisputedSupports
      ) {
        hasVerifiedContradiction = true;
        contradictingEvidence.push(evRef);
      } else if (isUnresolvedExplicitContradiction) {
        hasExplicitContradiction = true;
        contradictingEvidence.push(evRef);
      } else if (hasAnySameHashDisagreement) {
        disputedEvidence.push(evRef);
      } else if (
        incomparablePairIds.has(evRef.evidenceId) &&
        !comparableOpposingIds.has(evRef.evidenceId)
      ) {
        incomparableEvidence.push(evRef);
      } else if (proposesContradicts) {
        limitationEvidence.push(evRef);
      } else if (evRef.verifications.length === 0) {
        if (evRef.relationship === 'SUPPORTS') {
          supportingEvidence.push(evRef);
        } else {
          limitationEvidence.push(evRef);
        }
      } else if (evRef.relationship === 'CONTRADICTS') {
        if (proposesSupports) {
          supportingEvidence.push(evRef);
        } else {
          limitationEvidence.push(evRef);
        }
      } else if (proposesSupports && !hasUnresolvedVerif) {
        supportingEvidence.push(evRef);
      } else {
        limitationEvidence.push(evRef);
      }
    }

    let conflictType: ClaimConflictType | null = null;
    if (hasOpposingDistinctEvidenceVerifications) {
      conflictType = 'OPPOSING_VERIFICATIONS';
    } else if (hasVerifiedContradiction) {
      conflictType = 'VERIFIED_CONTRADICTION';
    } else if (hasExplicitContradiction) {
      conflictType = 'EXPLICIT_CONTRADICTION';
    } else if (hasSameEvidenceVerifierDisagreement) {
      conflictType = 'VERIFIER_DISAGREEMENT';
    } else if (hasIncomparableConditions) {
      conflictType = 'INCOMPARABLE_CONDITIONS';
    }

    if (
      !conflictType ||
      ((conflictType === 'OPPOSING_VERIFICATIONS' ||
        conflictType === 'VERIFIED_CONTRADICTION' ||
        conflictType === 'EXPLICIT_CONTRADICTION') &&
        contradictingEvidence.length === 0) ||
      (conflictType === 'VERIFIER_DISAGREEMENT' && disputedEvidence.length === 0) ||
      (conflictType === 'INCOMPARABLE_CONDITIONS' && incomparableEvidence.length === 0)
    ) {
      continue;
    }

    const memories = Array.from(memoryOriginsById.values());
    const isHistorical =
      memories.some(
        (m) =>
          m.linkStatus === 'INVALIDATED' ||
          m.status === 'ARCHIVED' ||
          m.status === 'SUPERSEDED'
      ) ||
      evidenceRefs.some(
        (e) =>
          e.associationStatus === 'INVALIDATED' ||
          e.verifications.some((v) => v.status === 'STALE')
      );

    const verifierAssumptions: string[] = [];
    for (const e of evidenceRefs) {
      for (const v of e.verifications) {
        verifierAssumptions.push(...v.assumptions);
      }
    }
    const contextualMemoryAssumptions: string[] = [];
    for (const m of memories) {
      contextualMemoryAssumptions.push(...m.verificationAssumptions);
    }

    const conflictId = createHash('sha256')
      .update(`conflict:${claim.id}:${params.includeHistorical ? 'historical' : 'current'}`, 'utf8')
      .digest('hex');

    conflicts.push({
      conflictId,
      scopeType: claim.scopeType,
      scopeId: claim.scopeId,
      conflictType,
      isHistorical,
      claim,
      memories,
      supportingEvidence,
      contradictingEvidence,
      limitationEvidence,
      disputedEvidence,
      incomparableEvidence,
      verifierDisagreements,
      assumptions: normalizeVerificationAssumptions(verifierAssumptions),
      contextualAssumptions: normalizeVerificationAssumptions(contextualMemoryAssumptions),
      detectedAt
    });
  }

  return conflicts;
}
