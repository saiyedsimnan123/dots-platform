/**
 * Next-Generation Dots AI Platform - Phase 5B Integration & Adversarial Tests
 * Approval-Backed Memory Remediation Lifecycle, Cryptographic Grant Binding,
 * Revalidation Fail-Closed Guarantees, HTTP API & CLI
 */

import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  DotsRuntime,
  DotsHttpServer,
  EvidenceVerificationEngine,
  MockModelProvider,
  RemediationConflictError,
  RemediationNotFoundError,
  SecurityViolationError,
  runCli,
  type AuthenticatedPrincipal,
  type CallerContext,
  type CliIo,
  type IEvidenceVerifier
} from '../../src/index.ts';

const ADMIN_TOKEN = 'p5b-admin-token-123456';
const MEMBER_TOKEN = 'p5b-member-token-123456';
const VIEWER_TOKEN = 'p5b-viewer-token-123456';
const WS2_TOKEN = 'p5b-ws2-admin-token-1234';

const TOKENS = [
  {
    token: ADMIN_TOKEN,
    principalId: 'alice-admin',
    role: 'ADMIN' as const,
    permittedScopes: [
      { scopeType: 'WORKSPACE' as const, scopeId: 'ws-alpha' },
      { scopeType: 'GLOBAL' as const, scopeId: 'default' }
    ]
  },
  {
    token: MEMBER_TOKEN,
    principalId: 'bob-member',
    role: 'MEMBER' as const,
    permittedScopes: [{ scopeType: 'WORKSPACE' as const, scopeId: 'ws-alpha' }]
  },
  {
    token: VIEWER_TOKEN,
    principalId: 'carol-viewer',
    role: 'VIEWER' as const,
    permittedScopes: [{ scopeType: 'WORKSPACE' as const, scopeId: 'ws-alpha' }]
  },
  {
    token: WS2_TOKEN,
    principalId: 'eve-ws2',
    role: 'ADMIN' as const,
    permittedScopes: [{ scopeType: 'WORKSPACE' as const, scopeId: 'ws-beta' }]
  }
];

function createFakeEngine(verifier: IEvidenceVerifier): EvidenceVerificationEngine {
  return {
    getOperationalStatus: () => ({
      configured: true,
      available: true,
      liveCheckPerformed: false as const,
      providerName: verifier.verifierId
    }),
    verifyProposalClaims: async () => [],
    verifyClaimAgainstEvidence: async (
      _caller: CallerContext,
      input: { readonly claimId: string; readonly evidenceId: string; readonly assumptions?: readonly string[] }
    ) => {
      const evalRes = await verifier.evaluate({
        claim: {
          id: input.claimId,
          canonicalText: 'claim',
          originalText: 'claim'
        },
        evidence: {
          id: input.evidenceId,
          memoryId: 'mem',
          sourceType: 'DOCUMENTATION',
          snippet: 'Docs'
        },
        qualifiersAndAssumptions: [...(input.assumptions ?? [])],
        context: {
          requestId: 'remed-reverify-req',
          scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
          promptPolicyVersion: verifier.promptPolicyVersion,
          promptPolicyHash: verifier.promptPolicyHash,
          timeoutMs: 5000,
          maxOutputChars: 4000
        }
      });
      return {
        ok: true,
        outcome: evalRes.outcome,
        proposedRelationship: evalRes.proposedRelationship,
        verification: null
      };
    }
  } as unknown as EvidenceVerificationEngine;
}

function createRuntimeHarness(options: {
  dir: string;
  dbPath?: string;
  verifier?: IEvidenceVerifier;
}) {
  const mockProvider = new MockModelProvider();
  const runtime = new DotsRuntime({
    dbPath: options.dbPath ?? join(options.dir, 'dots.db'),
    workspaceRoot: options.dir,
    host: '127.0.0.1',
    port: 0,
    silentLogs: true,
    enableScheduler: false,
    enableEvidenceVerification: options.verifier !== undefined,
    evidenceVerifier: options.verifier ? createFakeEngine(options.verifier) : undefined,
    backgroundWorkerConcurrency: 2,
    modelProvider: mockProvider,
    tokens: TOKENS
  });

  const adminSession = runtime.authenticateUser(ADMIN_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' });
  const memberSession = runtime.authenticateUser(MEMBER_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' });
  const viewerSession = runtime.authenticateUser(VIEWER_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' });
  const ws2Session = runtime.authenticateUser(WS2_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-beta' });

  return {
    runtime,
    adminCaller: adminSession.caller,
    adminPrincipal: adminSession.principal as AuthenticatedPrincipal,
    memberCaller: memberSession.caller,
    memberPrincipal: memberSession.principal as AuthenticatedPrincipal,
    viewerCaller: viewerSession.caller,
    viewerPrincipal: viewerSession.principal as AuthenticatedPrincipal,
    ws2Caller: ws2Session.caller,
    ws2Principal: ws2Session.principal as AuthenticatedPrincipal
  };
}

async function execCli(argv: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const io: CliIo = {
    stdout: (t) => { stdout += t; },
    stderr: (t) => { stderr += t; }
  };
  const code = await runCli(argv, io);
  return { code, stdout, stderr };
}

describe('Phase 5B Integration: Approval-Backed Remediation Lifecycle, Security & API/CLI', () => {
  const tempDirs: string[] = [];

  function mkDir(): string {
    const dir = mkdtempSync(join(tmpdir(), 'dots-p5b-i-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('executes full DETECTED->PROPOSED->AWAITING_APPROVAL->APPROVED->EXECUTING->COMPLETED lifecycle across action types', async () => {
    const dir = mkDir();
    const fakeVerifier: IEvidenceVerifier = {
      verifierId: 'remed-verifier',
      verifierVersion: 'v1',
      promptPolicyVersion: 'v1',
      promptPolicyHash: 'h1',
      isConfigured: () => true,
      isAvailable: async () => true,
      evaluate: async ({ claim, evidence }) => ({
        claimId: claim.id,
        evidenceId: evidence.id,
        proposedRelationship: 'SUPPORTS',
        outcome: 'PROPOSED',
        confidence: 0.91,
        explanation: 'Re-verified cleanly.',
        verifierId: 'remed-verifier',
        verifierVersion: 'v1'
      })
    };

    const h = createRuntimeHarness({ dir, verifier: fakeVerifier });
    try {
      const mStale = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'flag.stale',
        content: 'Old staging URL is staging.old.local.',
        priority: 70
      });
      const mCorrect = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'timeout.val',
        content: 'Timeout is 30s.',
        priority: 80
      });
      const mSupersede = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'port.val',
        content: 'Port is 8080.',
        priority: 85
      });
      const mArchive = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'deprecated.flag',
        content: 'Legacy flag enabled.',
        priority: 60
      });
      const mReverify = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'reverify.fact',
        content: 'TLS minimum is 1.2.',
        priority: 75
      });
      const seedTask = await h.runtime.submitTask(h.adminCaller, {
        goal: 'Seed claim'
      });
      const claim = h.runtime.memoryRepo.addClaim({
        memoryId: mReverify.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        originalText: 'TLS minimum is 1.2.',
        taskId: seedTask.id
      });
      const ev = h.runtime.memoryRepo.addEvidence({
        memoryId: mReverify.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'TLS 1.2+',
        relationship: 'SUPPORTS',
        taskId: seedTask.id,
        agentId: 'seed'
      });
      h.runtime.memoryRepo.addClaimEvidenceAssociation({
        claimId: claim.id,
        evidenceId: ev.id,
        memoryId: mReverify.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        relationship: 'SUPPORTS'
      });

      const pStale = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mStale.id,
        reason: 'Old staging reference'
      });
      const pCorrect = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'CONFLICTING_CLAIMS',
        actionType: 'PROPOSE_CORRECTION',
        targetMemoryId: mCorrect.id,
        reason: 'Observed code default sets timeout to 15s',
        actionPayload: { proposedContent: 'Timeout is 15s.' }
      });
      const pSupersede = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'EVIDENCE_UNSUPPORTED',
        actionType: 'PROPOSE_SUPERSEDE',
        targetMemoryId: mSupersede.id,
        reason: 'Port moved to 8443',
        actionPayload: { proposedContent: 'Port is 8443.' }
      });
      const pArchive = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'STALE_MEMORY',
        actionType: 'PROPOSE_ARCHIVE',
        targetMemoryId: mArchive.id,
        reason: 'Deprecated feature removed'
      });
      const pReverify = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'REVERIFICATION_REQUIRED',
        actionType: 'REVERIFY_MEMORY',
        targetMemoryId: mReverify.id,
        reason: 'Periodic re-verification'
      });

      for (const p of [pStale.proposal, pCorrect.proposal, pSupersede.proposal, pArchive.proposal, pReverify.proposal]) {
        assert.equal(p.status, 'AWAITING_APPROVAL');
      }

      // Active memories remain unmodified BEFORE approval
      assert.equal(h.runtime.memoryRepo.getMemoryById(mArchive.id, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })?.status, 'ACTIVE');
      assert.equal(h.runtime.memoryRepo.getMemoryById(mSupersede.id, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })?.status, 'ACTIVE');

      // Approve all 5 proposals and enqueue worker execution
      const dStale = h.runtime.memoryRemediation.approveProposal(
        h.adminCaller,
        h.adminPrincipal,
        pStale.proposal.id,
        'APPROVED',
        { reason: 'Confirmed stale' }
      );
      const dCorrect = h.runtime.memoryRemediation.approveProposal(
        h.adminCaller,
        h.adminPrincipal,
        pCorrect.proposal.id,
        'APPROVED',
        { reason: 'Generate update proposal' }
      );
      const dSupersede = h.runtime.memoryRemediation.approveProposal(
        h.adminCaller,
        h.adminPrincipal,
        pSupersede.proposal.id,
        'APPROVED',
        { reason: 'Supersede with v2' }
      );
      const dArchive = h.runtime.memoryRemediation.approveProposal(
        h.adminCaller,
        h.adminPrincipal,
        pArchive.proposal.id,
        'APPROVED',
        { reason: 'Archive now' }
      );
      const dReverify = h.runtime.memoryRemediation.approveProposal(
        h.adminCaller,
        h.adminPrincipal,
        pReverify.proposal.id,
        'APPROVED',
        { reason: 'Run re-verification' }
      );

      assert.equal(dStale.proposal.status, 'APPROVED');
      assert.ok(dStale.job && dCorrect.job && dSupersede.job && dArchive.job && dReverify.job);

      // Run background ticks until all 5 remediation jobs complete
      await h.runtime.backgroundOrchestrator.tick();
      await h.runtime.backgroundOrchestrator.tick();
      await h.runtime.backgroundOrchestrator.tick();

      // Verify outcomes
      const doneStale = h.runtime.memoryRemediation.getProposal(h.adminCaller, pStale.proposal.id);
      assert.equal(doneStale.proposal.status, 'COMPLETED');
      const staleMemUpdated = h.runtime.memoryRepo.getMemoryById(mStale.id, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })!;
      assert.equal(JSON.parse(staleMemUpdated.metadataJson).remediationFlags.potentiallyStale, true);

      const doneCorrect = h.runtime.memoryRemediation.getProposal(h.adminCaller, pCorrect.proposal.id);
      assert.equal(doneCorrect.proposal.status, 'COMPLETED');
      const correctedMem = h.runtime.memoryRepo.getMemoryById(mCorrect.id, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })!;
      assert.equal(correctedMem.content, 'Timeout is 15s.');
      assert.equal(JSON.parse(correctedMem.metadataJson).lastRemediationCorrection.proposalId, pCorrect.proposal.id);

      const doneSupersede = h.runtime.memoryRemediation.getProposal(h.adminCaller, pSupersede.proposal.id);
      assert.equal(doneSupersede.proposal.status, 'COMPLETED');
      const supersededOld = h.runtime.memoryRepo.getMemoryById(mSupersede.id, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })!;
      assert.equal(supersededOld.status, 'SUPERSEDED');
      assert.ok(supersededOld.supersededBy);
      const supersededNew = h.runtime.memoryRepo.getMemoryById(supersededOld.supersededBy!, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })!;
      assert.equal(supersededNew.status, 'ACTIVE');
      assert.equal(supersededNew.content, 'Port is 8443.');
      assert.equal(supersededNew.version, 2);

      const doneArchive = h.runtime.memoryRemediation.getProposal(h.adminCaller, pArchive.proposal.id);
      assert.equal(doneArchive.proposal.status, 'COMPLETED');
      assert.equal(h.runtime.memoryRepo.getMemoryById(mArchive.id, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })?.status, 'ARCHIVED');

      const doneReverify = h.runtime.memoryRemediation.getProposal(h.adminCaller, pReverify.proposal.id);
      assert.equal(doneReverify.proposal.status, 'COMPLETED');

      const history = h.runtime.memoryRemediation.listHistory(h.adminCaller, pArchive.proposal.id);
      assert.deepEqual(
        history.map((e) => e.toStatus),
        ['DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED', 'EXECUTING', 'COMPLETED']
      );

      // Verify REJECTED & CANCELLED transitions + invalid re-approval rejection
      const mExtra = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'extra.cancel',
        content: 'Cancel test'
      });
      const pRej = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'LOW_CONFIDENCE',
        actionType: 'REQUEST_HUMAN_REVIEW',
        targetMemoryId: mExtra.id,
        reason: 'Low confidence'
      });
      const rej = h.runtime.memoryRemediation.approveProposal(
        h.adminCaller,
        h.adminPrincipal,
        pRej.proposal.id,
        'REJECTED',
        { reason: 'Not needed' }
      );
      assert.equal(rej.proposal.status, 'REJECTED');
      assert.throws(
        () => h.runtime.memoryRemediation.approveProposal(h.adminCaller, h.adminPrincipal, pRej.proposal.id, 'APPROVED'),
        (err: unknown) => err instanceof RemediationConflictError
      );

      const pCan = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mExtra.id,
        reason: 'Cancel me'
      });
      const cancelled = h.runtime.memoryRemediation.cancelProposal(h.adminCaller, pCan.proposal.id, 'Operator cancelled');
      assert.equal(cancelled.status, 'CANCELLED');
    } finally {
      await h.runtime.stop();
    }
  });

  it('enforces cryptographic approval binding, fail-closed revalidation, cross-tenant isolation, and privilege bounds', async () => {
    const dir = mkDir();
    const h = createRuntimeHarness({ dir });
    try {
      const mTarget = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'auth.rule',
        content: 'JWT expires in 15m.'
      });

      // 1. Authorization & no privilege escalation: AGENT, VIEWER, and MEMBER cannot approve sensitive remediation
      const { proposal: sensitive } = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'STALE_MEMORY',
        actionType: 'PROPOSE_ARCHIVE',
        targetMemoryId: mTarget.id,
        reason: 'Sensitive archive'
      });

      assert.throws(
        () => h.runtime.memoryRemediation.approveProposal(h.viewerCaller, h.viewerPrincipal, sensitive.id, 'APPROVED'),
        (err: unknown) => err instanceof SecurityViolationError
      );
      assert.throws(
        () => h.runtime.memoryRemediation.approveProposal(h.memberCaller, h.memberPrincipal, sensitive.id, 'APPROVED'),
        (err: unknown) => err instanceof SecurityViolationError
      );

      // An AGENT caller cannot approve its own or any remediation
      const agentTask = await h.runtime.submitTask(h.adminCaller, {
        goal: 'Agent worker task'
      });
      const agentCaller = h.runtime.authorizer.authorizeAgent({
        taskId: agentTask.id,
        agentId: 'rogue-agent'
      });
      assert.throws(
        () => h.runtime.memoryRemediation.approveProposal(agentCaller, 'rogue-agent', sensitive.id, 'APPROVED'),
        (err: unknown) => err instanceof SecurityViolationError
      );

      // 2. Cross-tenant / cross-scope isolation
      assert.throws(
        () => h.runtime.memoryRemediation.getProposal(h.ws2Caller, sensitive.id),
        (err: unknown) => err instanceof SecurityViolationError
      );
      assert.throws(
        () => h.runtime.memoryRemediation.approveProposal(h.ws2Caller, h.ws2Principal, sensitive.id, 'APPROVED'),
        (err: unknown) => err instanceof SecurityViolationError
      );
      assert.throws(
        () => h.runtime.memoryRemediation.getProposal(h.adminCaller, 'nonexistent-prop'),
        (err: unknown) => err instanceof RemediationNotFoundError
      );
      assert.equal(h.runtime.memoryRemediation.listProposals(h.ws2Caller).length, 0);

      // 3. Duplicate approval attempt fails cleanly
      const dec1 = h.runtime.memoryRemediation.approveProposal(
        h.adminCaller,
        h.adminPrincipal,
        sensitive.id,
        'APPROVED',
        { enqueueExecution: false }
      );
      assert.equal(dec1.proposal.status, 'APPROVED');
      assert.throws(
        () => h.runtime.memoryRemediation.approveProposal(h.adminCaller, h.adminPrincipal, sensitive.id, 'APPROVED'),
        (err: unknown) => err instanceof RemediationConflictError
      );

      // 4. Concurrent execution race & approval replay fail closed
      const mConcurrent = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'race.key',
        content: 'Concurrent execution target'
      });
      const { proposal: pRace } = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mConcurrent.id,
        reason: 'Race test'
      });
      h.runtime.memoryRemediation.approveProposal(h.adminCaller, h.adminPrincipal, pRace.id, 'APPROVED', {
        enqueueExecution: false
      });
      const raceResults = await Promise.allSettled([
        h.runtime.memoryRemediation.executeApprovedRemediation(pRace.id, { workerId: 'race-w1' }),
        h.runtime.memoryRemediation.executeApprovedRemediation(pRace.id, { workerId: 'race-w2' })
      ]);
      assert.equal(raceResults.filter((r) => r.status === 'fulfilled').length, 1);
      assert.equal(raceResults.filter((r) => r.status === 'rejected').length, 1);

      await h.runtime.memoryRemediation.executeApprovedRemediation(sensitive.id, {
        workerId: 'manual-worker-1'
      });
      assert.equal(h.runtime.memoryRepo.getMemoryById(mTarget.id, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })?.status, 'ARCHIVED');

      await assert.rejects(
        () => h.runtime.memoryRemediation.executeApprovedRemediation(sensitive.id, { workerId: 'replay-worker' }),
        (err: unknown) => err instanceof RemediationConflictError
      );

      // 5. Post-proposal / post-approval digest tampering fails HMAC / digest verification before executing
      const mTamper = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'tamper.key',
        content: 'Initial safe value.'
      });
      const { proposal: pTamper } = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mTamper.id,
        reason: 'Check tamper'
      });
      h.runtime.memoryRemediation.approveProposal(h.adminCaller, h.adminPrincipal, pTamper.id, 'APPROVED', {
        enqueueExecution: false
      });
      h.runtime.db.prepare(`UPDATE memory_remediation_proposals SET action_type = 'PROPOSE_ARCHIVE' WHERE id = ?`).run(pTamper.id);

      await assert.rejects(
        () => h.runtime.memoryRemediation.executeApprovedRemediation(pTamper.id, { workerId: 'tamper-check-worker' }),
        (err: unknown) => err instanceof SecurityViolationError || err instanceof RemediationConflictError
      );
      assert.equal(h.runtime.memoryRepo.getMemoryById(mTamper.id, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })?.status, 'ACTIVE');

      // 6. Expired approval transitions proposal to EXPIRED and prevents execution
      const mExp = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'exp.key',
        content: 'Expiry check'
      });
      const { proposal: pExp } = h.runtime.memoryRemediation.createProposal(
        h.adminCaller,
        {
          findingType: 'STALE_MEMORY',
          actionType: 'MARK_POTENTIALLY_STALE',
          targetMemoryId: mExp.id,
          reason: 'Short TTL',
          expiresInMs: 100
        },
        new Date('2026-12-01T10:00:00.000Z')
      );
      assert.throws(
        () =>
          h.runtime.memoryRemediation.approveProposal(h.adminCaller, h.adminPrincipal, pExp.id, 'APPROVED', {
            now: new Date('2026-12-01T10:05:00.000Z')
          }),
        (err: unknown) => err instanceof RemediationConflictError
      );
      assert.equal(h.runtime.memoryRemediation.getProposal(h.adminCaller, pExp.id).proposal.status, 'EXPIRED');

      // 7. Target memory edited between proposal/approval and execution -> fail closed STALE_TARGET
      const mMutated = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'mutated.key',
        content: 'Version 1 content'
      });
      const { proposal: pMut } = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'STALE_MEMORY',
        actionType: 'PROPOSE_ARCHIVE',
        targetMemoryId: mMutated.id,
        reason: 'Archive v1'
      });
      h.runtime.memoryRemediation.approveProposal(h.adminCaller, h.adminPrincipal, pMut.id, 'APPROVED', {
        enqueueExecution: false
      });
      h.runtime.memoryService.updateMemory(h.adminCaller, mMutated.id, { content: 'Version 2 updated manually' });

      await assert.rejects(
        () => h.runtime.memoryRemediation.executeApprovedRemediation(pMut.id, { workerId: 'w-stale-target' }),
        /STALE_TARGET|changed since proposal creation/i
      );
      const pMutAfter = h.runtime.memoryRemediation.getProposal(h.adminCaller, pMut.id);
      assert.equal(pMutAfter.proposal.status, 'FAILED');
      assert.equal(pMutAfter.proposal.failureCategory, 'STALE_TARGET');
      assert.equal(h.runtime.memoryRepo.getMemoryById(mMutated.id, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })?.status, 'ACTIVE');

      // 8. Live evidence changed between proposal/approval and execution -> fail closed STALE_EVIDENCE
      const mEvChange = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'evchange.key',
        content: 'Evidence change test'
      });
      const { proposal: pEv } = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'STALE_MEMORY',
        actionType: 'MARK_POTENTIALLY_STALE',
        targetMemoryId: mEvChange.id,
        reason: 'Evidence snapshot bound'
      });
      h.runtime.memoryRemediation.approveProposal(h.adminCaller, h.adminPrincipal, pEv.id, 'APPROVED', {
        enqueueExecution: false
      });
      const evTask = await h.runtime.submitTask(h.adminCaller, {
        goal: 'Mutate evidence'
      });
      const c2 = h.runtime.memoryRepo.addClaim({
        memoryId: mEvChange.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        originalText: 'New claim',
        taskId: evTask.id
      });
      const e2 = h.runtime.memoryRepo.addEvidence({
        memoryId: mEvChange.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'New corroborating doc',
        relationship: 'SUPPORTS',
        taskId: evTask.id,
        agentId: 'seed'
      });
      h.runtime.memoryRepo.addClaimEvidenceAssociation({
        claimId: c2.id,
        evidenceId: e2.id,
        memoryId: mEvChange.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        relationship: 'SUPPORTS'
      });

      await assert.rejects(
        () => h.runtime.memoryRemediation.executeApprovedRemediation(pEv.id, { workerId: 'w-stale-ev' }),
        /STALE_EVIDENCE|changed between proposal\/approval/i
      );
      const pEvAfter = h.runtime.memoryRemediation.getProposal(h.adminCaller, pEv.id);
      assert.equal(pEvAfter.proposal.status, 'FAILED');
      assert.equal(pEvAfter.proposal.failureCategory, 'STALE_EVIDENCE');

      // Audit events recorded approval and failure trail cleanly
      const approvalsRecorded = h.runtime.db
        .prepare(`SELECT COUNT(*) AS cnt FROM audit_events WHERE event_type = 'MEMORY_REMEDIATION_APPROVED'`)
        .get() as { cnt: number };
      assert.ok(approvalsRecorded.cnt >= 2);
    } finally {
      await h.runtime.stop();
    }
  });

  it('handles RETRYING -> COMPLETED transitions on transient verifier errors', async () => {
    const dir = mkDir();
    let calls = 0;
    const flakyVerifier: IEvidenceVerifier = {
      verifierId: 'flaky-v',
      verifierVersion: 'v1',
      promptPolicyVersion: 'v1',
      promptPolicyHash: 'h1',
      isConfigured: () => true,
      isAvailable: async () => true,
      evaluate: async ({ claim, evidence }) => {
        calls += 1;
        if (calls === 1) {
          throw new Error('PROVIDER_UNAVAILABLE: upstream 503');
        }
        return {
          claimId: claim.id,
          evidenceId: evidence.id,
          proposedRelationship: 'SUPPORTS',
          outcome: 'PROPOSED',
          confidence: 0.88,
          explanation: 'Succeeded on retry.',
          verifierId: 'flaky-v',
          verifierVersion: 'v1'
        };
      }
    };

    const h = createRuntimeHarness({ dir, verifier: flakyVerifier });
    try {
      const m = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'retry.fact',
        content: 'Retry test claim'
      });
      const t = await h.runtime.submitTask(h.adminCaller, {
        goal: 'Seed retry claim'
      });
      const c = h.runtime.memoryRepo.addClaim({
        memoryId: m.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        originalText: 'Retry test claim',
        taskId: t.id
      });
      const e = h.runtime.memoryRepo.addEvidence({
        memoryId: m.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'Docs',
        relationship: 'SUPPORTS',
        taskId: t.id,
        agentId: 'seed'
      });
      h.runtime.memoryRepo.addClaimEvidenceAssociation({
        claimId: c.id,
        evidenceId: e.id,
        memoryId: m.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        relationship: 'SUPPORTS'
      });

      const { proposal } = h.runtime.memoryRemediation.createProposal(h.adminCaller, {
        findingType: 'REVERIFICATION_REQUIRED',
        actionType: 'REVERIFY_MEMORY',
        targetMemoryId: m.id,
        reason: 'Flaky retry test',
        maxRetries: 2
      });
      h.runtime.memoryRemediation.approveProposal(h.adminCaller, h.adminPrincipal, proposal.id, 'APPROVED', {
        enqueueExecution: false
      });

      // Attempt 1 fails transiently -> status moves to RETRYING
      await assert.rejects(
        () => h.runtime.memoryRemediation.executeApprovedRemediation(proposal.id, { workerId: 'w-try-1' }),
        /503|PROVIDER_UNAVAILABLE/
      );
      const afterRetry = h.runtime.memoryRemediation.getProposal(h.adminCaller, proposal.id);
      assert.equal(afterRetry.proposal.status, 'RETRYING');
      assert.equal(afterRetry.proposal.attemptCount, 1);

      // Attempt 2 succeeds -> COMPLETED
      const completed = await h.runtime.memoryRemediation.executeApprovedRemediation(proposal.id, { workerId: 'w-try-2' });
      assert.equal(completed.status, 'COMPLETED');
      assert.equal(completed.attemptCount, 2);
    } finally {
      await h.runtime.stop();
    }
  });

  it('exposes HTTP REST endpoints and local/remote CLI commands while scrubbing secret tokens/signatures', async () => {
    const dir = mkDir();
    const dbPath = join(dir, 'api-cli.db');
    const h = createRuntimeHarness({ dir, dbPath });
    const server = new DotsHttpServer(h.runtime);
    const info = await server.start();

    try {
      const mOld = h.runtime.memoryService.createMemory(h.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'http.stale',
        content: 'Old API doc'
      });
      h.runtime.db.prepare(`UPDATE memories SET updated_at = '2025-01-01T00:00:00.000Z' WHERE id = ?`).run(mOld.id);

      // 1. Remote HTTP CLI scan
      const scanCli = await execCli([
        'remediation', 'scan',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--stale-days', '30',
        '--json'
      ]);
      assert.equal(scanCli.code, 0, scanCli.stderr);
      const scanJson = JSON.parse(scanCli.stdout) as { createdProposals: Array<{ id: string; status: string }> };
      assert.ok(scanJson.createdProposals.length >= 1);
      const proposalId = scanJson.createdProposals[0]!.id;

      // 2. HTTP GET list + detail verify cross-scope 404 & scrubbed responses
      const listRes = await fetch(`${info.url}/api/memory/remediations`, {
        headers: {
          Authorization: `Bearer ${ADMIN_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-alpha'
        }
      });
      assert.equal(listRes.status, 200);
      const listBody = (await listRes.json()) as { remediations: Array<{ id: string }> };
      assert.ok(listBody.remediations.some((p) => p.id === proposalId));

      const crossRes = await fetch(`${info.url}/api/memory/remediations/${proposalId}`, {
        headers: {
          Authorization: `Bearer ${WS2_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-beta'
        }
      });
      assert.equal(crossRes.status, 403);

      // VIEWER cannot approve over HTTP -> 403
      const forbiddenRes = await fetch(`${info.url}/api/memory/remediations/${proposalId}/approve`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${VIEWER_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-alpha',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ decision: 'APPROVED' })
      });
      assert.equal(forbiddenRes.status, 403);

      // 3. Remote CLI approve -> strips approvalSignature, returns proposal + background job
      const approveCli = await execCli([
        'remediation', 'approve', proposalId,
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--reason', 'Approved over CLI',
        '--json'
      ]);
      assert.equal(approveCli.code, 0, approveCli.stderr);
      const approveJson = JSON.parse(approveCli.stdout) as {
        proposal: { id: string; status: string };
        approval: Record<string, unknown>;
        job: { id: string };
      };
      assert.equal(approveJson.proposal.status, 'APPROVED');
      assert.equal('approvalSignature' in approveJson.approval, false);

      // Run orchestrator tick & inspect remote CLI get, history, and background leases (leaseToken scrubbed!)
      await h.runtime.backgroundOrchestrator.tick();

      const getCli = await execCli([
        'remediation', 'get', proposalId,
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(getCli.code, 0, getCli.stderr);
      const getJson = JSON.parse(getCli.stdout) as { proposal: { status: string } };
      assert.equal(getJson.proposal.status, 'COMPLETED');

      const histCli = await execCli([
        'remediation', 'history', proposalId,
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(histCli.code, 0, histCli.stderr);
      const histJson = JSON.parse(histCli.stdout) as { history: Array<{ toStatus: string }> };
      assert.ok(histJson.history.some((e) => e.toStatus === 'COMPLETED'));

      const leasesCli = await execCli([
        'background', 'leases',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(leasesCli.code, 0, leasesCli.stderr);
      const leasesJson = JSON.parse(leasesCli.stdout) as { leases: Array<Record<string, unknown>> };
      assert.ok(leasesJson.leases.length >= 1);
      for (const l of leasesJson.leases) {
        assert.equal('leaseToken' in l, false);
        assert.equal(typeof l.fencingToken, 'number');
      }

      // Close HTTP server & runtime before local CLI opens same SQLite file cleanly
      await server.stop();
      await h.runtime.stop();

      // 4. Local CLI remediation list + background leases against --db
      const prevTokensJson = process.env.DOTS_TOKENS_JSON;
      process.env.DOTS_TOKENS_JSON = JSON.stringify(TOKENS);
      try {
        const localList = await execCli([
          'remediation', 'list',
          '--db', dbPath,
          '--workspace', dir,
          '--token', ADMIN_TOKEN,
          '--scope', 'WORKSPACE:ws-alpha',
          '--json'
        ]);
        assert.equal(localList.code, 0, localList.stderr);
        const localListJson = JSON.parse(localList.stdout) as { remediations: Array<{ id: string }> };
        assert.ok(localListJson.remediations.some((p) => p.id === proposalId));

        const localLeases = await execCli([
          'background', 'leases',
          '--db', dbPath,
          '--workspace', dir,
          '--token', ADMIN_TOKEN,
          '--scope', 'WORKSPACE:ws-alpha',
          '--json'
        ]);
        assert.equal(localLeases.code, 0, localLeases.stderr);
        const localLeasesJson = JSON.parse(localLeases.stdout) as { leases: Array<Record<string, unknown>> };
        assert.ok(localLeasesJson.leases.length >= 1);
      } finally {
        if (prevTokensJson === undefined) {
          delete process.env.DOTS_TOKENS_JSON;
        } else {
          process.env.DOTS_TOKENS_JSON = prevTokensJson;
        }
      }
    } finally {
      await server.stop().catch(() => {});
      await h.runtime.stop().catch(() => {});
    }
  });
});
