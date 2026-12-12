import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import {
  AuditRepository,
  BackgroundJobRepository,
  DatabaseManager,
  DeterministicMockEmbeddingProvider,
  DotsHttpServer,
  DotsRuntime,
  EmbeddingJobRepository,
  EmbeddingLifecycleManager,
  EventJournalRepository,
  EvidenceVerificationEngine,
  MemoryConflictError,
  MemoryEmbeddingRepository,
  MemoryRemediationService,
  MemoryRepository,
  MemoryScopeViolationError,
  MemoryService,
  MockModelProvider,
  POSTGRES_MIGRATIONS,
  PostgresDatabaseManager,
  PostgresLeaseAdapter,
  RemediationRepository,
  TaskRepository,
  createNodePgExecutor,
  migrateSqliteToPostgres,
  runCli,
  type CallerContext
} from '../../src/index.ts';
import { HostMemoryAuthority } from '../../src/security/host-authority.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));
const MIGRATION_005_PATH = join(__dirname, '..', '..', 'docs', 'migrations', 'postgres', '005_memory_and_evidence.sql');

const DATABASE_URL = process.env.DATABASE_URL ?? process.env.DOTS_TEST_POSTGRES_URL;
if (!DATABASE_URL || DATABASE_URL.trim() === '') {
  throw new Error(
    'DATABASE_URL (or DOTS_TEST_POSTGRES_URL) must be set to a live PostgreSQL instance to run tests/postgres/.'
  );
}

const WS_ALPHA_TOKEN = 'ws-alpha-admin-pg-5e3-token';

function createCallers(taskRepo?: TaskRepository) {
  const scopeAlpha = { scopeType: 'WORKSPACE' as const, scopeId: 'ws-alpha' };
  const scopeBeta = { scopeType: 'WORKSPACE' as const, scopeId: 'ws-beta' };
  const identityProvider = {
    authenticate(credentials: unknown) {
      if (credentials === 'token-alice') {
        return {
          principalId: 'alice-admin',
          role: 'ADMIN' as const,
          permittedScopes: [scopeAlpha]
        };
      }
      if (credentials === 'token-bob') {
        return {
          principalId: 'bob-admin',
          role: 'ADMIN' as const,
          permittedScopes: [scopeBeta]
        };
      }
      return null;
    }
  };
  const hostAuthority = new HostMemoryAuthority({
    ...(taskRepo ? { taskRepo } : {}),
    identityProvider
  });
  const alphaCaller: CallerContext = hostAuthority.authorizer.authorizeUser({
    credentials: 'token-alice',
    requestedScope: scopeAlpha
  });
  const betaCaller: CallerContext = hostAuthority.authorizer.authorizeUser({
    credentials: 'token-bob',
    requestedScope: scopeBeta
  });
  return { hostAuthority, authorizer: hostAuthority.authorizer, alphaCaller, betaCaller };
}

describe('Phase 5E.3: Shared PostgreSQL Memory, Embeddings, Evidence, Verification & Conflict Engine (Real PostgreSQL 17)', () => {
  let adminPool: pg.Pool;
  let pgDb: PostgresDatabaseManager;
  const tempDirs: string[] = [];

  async function truncateAllTables(): Promise<void> {
    await adminPool.query(`
      TRUNCATE TABLE
        remediation_maintenance_runs,
        remediation_policy_events,
        remediation_approval_policies,
        memory_remediation_events,
        remediation_approvals,
        memory_remediation_proposals,
        proactive_scan_runs,
        schedule_occurrences,
        schedules,
        conversation_messages,
        conversations,
        token_usages,
        audit_events,
        claim_evidence_verifications,
        claim_evidence_associations,
        memory_claim_links,
        memory_claims,
        memory_evidence,
        embedding_jobs,
        memory_embeddings,
        memory_task_injections,
        memories,
        runtime_event_journal_meta,
        runtime_event_journal,
        memory_maintenance_reports,
        background_job_executions,
        background_jobs,
        approval_requests,
        verifications,
        tool_executions,
        task_steps,
        tasks,
        worker_leases,
        worker_lease_counters
      RESTART IDENTITY CASCADE
    `);
  }

  before(async () => {
    adminPool = new pg.Pool({ connectionString: DATABASE_URL });
    pgDb = new PostgresDatabaseManager({ connectionString: DATABASE_URL });
    await pgDb.initialize();
  });

  afterEach(async () => {
    await truncateAllTables();
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  after(async () => {
    await pgDb.close();
    await adminPool.end();
  });

  it('1. verifies 005_memory_and_evidence migration, native FKs, memory CRUD/supersession concurrency, and scope isolation', async () => {
    assert.ok(POSTGRES_MIGRATIONS.some((m) => m.version === '005_memory_and_evidence'));
    const ddl005 = readFileSync(MIGRATION_005_PATH, 'utf8');
    assert.ok(ddl005.includes('CREATE TABLE IF NOT EXISTS memories'));
    assert.ok(ddl005.includes('task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE'));

    const sqliteAux = new DatabaseManager(':memory:');
    sqliteAux.setForeignKeysEnabled(false);
    try {
      const taskRepo = new TaskRepository(null, pgDb);
      const memRepo = new MemoryRepository(null, pgDb);
      const embRepo = new MemoryEmbeddingRepository(null, pgDb);
      const jobRepo = new EmbeddingJobRepository(null, pgDb);
      const auditRepo = new AuditRepository(null, pgDb);
      const { hostAuthority, authorizer, alphaCaller, betaCaller } = createCallers(taskRepo);
      const memService = new MemoryService({
        memoryRepo: memRepo,
        auditRepo,
        taskRepo,
        embeddingRepo: embRepo,
        embeddingJobRepo: jobRepo,
        authorizer,
        hostAuthority
      });

      const createdMem = await memService.createMemoryAsync(alphaCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'deploy-target',
        content: 'Primary region is us-central1',
        priority: 80
      });
      await assert.rejects(
        () =>
          memRepo.recordInjectionAsync({
            taskId: 'nonexistent-task-id',
            memoryId: createdMem.id,
            charCount: 30,
            estimatedTokens: 8
          }),
        (err: unknown) => err instanceof Error
      );

      const task = await taskRepo.createTaskAsync({ goal: 'Test FK injection' });
      const inj = await memRepo.recordInjectionAsync({
        taskId: task.id,
        memoryId: createdMem.id,
        charCount: 30,
        estimatedTokens: 8
      });
      assert.equal(inj.taskId, task.id);

      await assert.rejects(
        () =>
          memService.createMemoryAsync(alphaCaller, {
            category: 'PROJECT_FACT',
            scopeType: 'WORKSPACE',
            scopeId: 'ws-alpha',
            key: 'deploy-target',
            content: 'Duplicate key attempt'
          }),
        MemoryConflictError
      );

      const betaMem = await memService.createMemoryAsync(betaCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-beta',
        key: 'deploy-target',
        content: 'Beta region is europe-west1'
      });
      assert.equal(betaMem.scopeId, 'ws-beta');
      await assert.rejects(
        () => memService.getMemoryByIdAsync(betaCaller, createdMem.id),
        MemoryScopeViolationError
      );

      const proposal = await memService.createMemoryAsync(alphaCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'deploy-target',
        content: 'Updated primary region is us-east1',
        status: 'PENDING_APPROVAL'
      });
      const r1 = memRepo.supersedeMemoryAsync({
        previousId: createdMem.id,
        replacementId: proposal.id,
        scope: alphaCaller.scope
      });
      const p2 = await memRepo.createMemoryAsync({
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'deploy-target',
        content: 'Competing supersession',
        status: 'PENDING_APPROVAL'
      });
      const r2 = memRepo.supersedeMemoryAsync({
        previousId: createdMem.id,
        replacementId: p2.id,
        scope: alphaCaller.scope
      });
      const settled = await Promise.allSettled([r1, r2]);
      assert.equal(settled.filter((s) => s.status === 'fulfilled').length, 1);
      assert.equal(settled.filter((s) => s.status === 'rejected').length, 1);
    } finally {
      sqliteAux.close();
    }
  });

  it('2. shares Float32Array BYTEA embeddings, semantic similarity search, and advisory-locked embedding job claims across two managers', async () => {
    const sqliteAux = new DatabaseManager(':memory:');
    sqliteAux.setForeignKeysEnabled(false);
    try {
      const taskRepo = new TaskRepository(null, pgDb);
      const memRepo = new MemoryRepository(null, pgDb);
      const embRepoA = new MemoryEmbeddingRepository(null, pgDb);
      const embRepoB = new MemoryEmbeddingRepository(null, pgDb);
      const jobRepoA = new EmbeddingJobRepository(null, pgDb);
      const jobRepoB = new EmbeddingJobRepository(null, pgDb);
      const auditRepo = new AuditRepository(null, pgDb);
      const provider = new DeterministicMockEmbeddingProvider({ dimensions: 8 });
      const { hostAuthority, authorizer, alphaCaller } = createCallers(taskRepo);

      const memService = new MemoryService({
        memoryRepo: memRepo,
        auditRepo,
        taskRepo,
        embeddingRepo: embRepoA,
        embeddingJobRepo: jobRepoA,
        embeddingProvider: provider,
        authorizer,
        hostAuthority
      });

      const memories = [];
      for (let i = 0; i < 6; i++) {
        const m = await memService.createMemoryAsync(alphaCaller, {
          category: 'PROJECT_FACT',
          scopeType: 'WORKSPACE',
          scopeId: 'ws-alpha',
          key: `fact-${i}`,
          content: i === 2 ? 'PostgreSQL advisory locks coordinate multi-host workers safely' : `Unrelated fact ${i}`
        });
        memories.push(m);
        await jobRepoA.enqueueJobAsync({
          memoryId: m.id,
          scopeType: 'WORKSPACE',
          scopeId: 'ws-alpha',
          modelId: provider.modelId,
          modelRevision: provider.modelRevision
        });
      }

      const claimedA: string[] = [];
      const claimedB: string[] = [];
      async function drain(repo: EmbeddingJobRepository, bucket: string[]): Promise<void> {
        while (true) {
          const job = await repo.claimNextJobAsync();
          if (!job) break;
          bucket.push(job.memoryId);
          await repo.markJobCompletedAsync(job.id);
        }
      }
      await Promise.all([drain(jobRepoA, claimedA), drain(jobRepoB, claimedB)]);
      assert.equal(claimedA.length + claimedB.length, 6);
      assert.equal(new Set([...claimedA, ...claimedB]).size, 6, 'Zero duplicate job claims across competing managers');

      const pgB = new PostgresDatabaseManager({ connectionString: DATABASE_URL });
      await pgB.initialize();
      try {
        const memRepoB = new MemoryRepository(null, pgB);
        const managerB = new EmbeddingLifecycleManager({
          postgresDb: pgB,
          memoryRepo: memRepoB,
          embeddingRepo: embRepoB,
          jobRepo: new EmbeddingJobRepository(null, pgB),
          provider
        });
        for (const m of memories) {
          await memService.generateMemoryEmbedding(alphaCaller, m.id, provider);
        }
        const storedVec = await embRepoB.getEmbeddingAsync(memories[2]!.id, provider.modelId, provider.modelRevision);
        assert.ok(storedVec);
        assert.equal(storedVec.dimensions, 8);
        assert.equal(storedVec.embedding.length, 8);
        assert.ok(managerB);

        const hits = await memService.searchMemoriesAsync(alphaCaller, {
          query: 'fact-2: PostgreSQL advisory locks coordinate multi-host workers safely',
          limit: 3
        });
        assert.equal(hits[0]?.memory.id, memories[2]!.id);
        assert.ok((hits[0]?.semanticScore ?? 0) > 0.99);
      } finally {
        await pgB.close();
      }
    } finally {
      sqliteAux.close();
    }
  });

  it('3. preserves conflict-engine SQLite/PG parity across all 5 ClaimConflictTypes, 5 exclusive buckets, and pagination totals', async () => {
    const memRepo = new MemoryRepository(null, pgDb);
    const scope = { scopeType: 'WORKSPACE' as const, scopeId: 'ws-alpha' };

    const addVerif = (params: {
      claimId: string;
      evidenceId: string;
      rel: 'SUPPORTS' | 'CONTRADICTS' | 'LIMITATION' | 'AMBIGUOUS' | 'INSUFFICIENT';
      outcome: 'PROPOSED' | 'AMBIGUOUS' | 'INSUFFICIENT';
      verifierId: string;
      assumptionsHash?: string;
      assumptions?: string[];
    }) =>
      memRepo.addClaimVerificationAsync({
        claimId: params.claimId,
        evidenceId: params.evidenceId,
        scopeType: scope.scopeType,
        scopeId: scope.scopeId,
        proposedRelationship: params.rel,
        verificationOutcome: params.outcome,
        verifierId: params.verifierId,
        verifierVersion: '1.0',
        promptPolicyVersion: '1.0',
        promptPolicyHash: 'policy-1',
        assumptionsHash: params.assumptionsHash ?? 'hash-a',
        assumptions: params.assumptions ?? ['env=linux'],
        confidence: 0.9,
        explanation: `${params.verifierId} -> ${params.rel}`
      });

    // 1) EXPLICIT_CONTRADICTION
    const m1 = await memRepo.createMemoryAsync({
      category: 'PROJECT_FACT',
      scopeType: 'WORKSPACE',
      scopeId: 'ws-alpha',
      key: 'c1',
      content: 'Cache TTL is 60s'
    });
    const ev1 = await memRepo.addEvidenceAsync({
      memoryId: m1.id,
      sourceType: 'DOCUMENTATION',
      snippet: 'Docs say cache TTL is 10s',
      relationship: 'CONTRADICTS',
      taskId: 't-1',
      agentId: 'a-1'
    });
    const c1 = await memRepo.addClaimAsync({
      memoryId: m1.id,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      originalText: 'Cache TTL is 60s',
      canonicalText: 'cache ttl is 60s',
      claimHash: 'hash-c1',
      taskId: 't-1'
    });
    await memRepo.addClaimEvidenceAssociationAsync({
      claimId: c1.id,
      evidenceId: ev1.id,
      memoryId: m1.id,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      relationship: 'CONTRADICTS'
    });

    // 2) VERIFIED_CONTRADICTION (verified PROPOSED CONTRADICTS without opposing verified SUPPORTS)
    const m2 = await memRepo.createMemoryAsync({
      category: 'PROJECT_FACT',
      scopeType: 'WORKSPACE',
      scopeId: 'ws-alpha',
      key: 'c2',
      content: 'Pool size is 20'
    });
    const ev2a = await memRepo.addEvidenceAsync({
      memoryId: m2.id,
      sourceType: 'CODE_VERIFICATION',
      snippet: 'Config sets pool=20',
      relationship: 'SUPPORTS',
      taskId: 't-2',
      agentId: 'a-1'
    });
    const ev2b = await memRepo.addEvidenceAsync({
      memoryId: m2.id,
      sourceType: 'TOOL_EXECUTION',
      snippet: 'Runtime pool=5 contradicts 20',
      relationship: 'CONTRADICTS',
      taskId: 't-2',
      agentId: 'a-1'
    });
    const c2 = await memRepo.addClaimAsync({
      memoryId: m2.id,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      originalText: 'Pool size is 20',
      canonicalText: 'pool size is 20',
      claimHash: 'hash-c2',
      taskId: 't-2'
    });
    await memRepo.addClaimEvidenceAssociationAsync({ claimId: c2.id, evidenceId: ev2a.id, memoryId: m2.id, scopeType: scope.scopeType, scopeId: scope.scopeId, relationship: 'SUPPORTS' });
    await memRepo.addClaimEvidenceAssociationAsync({ claimId: c2.id, evidenceId: ev2b.id, memoryId: m2.id, scopeType: scope.scopeType, scopeId: scope.scopeId, relationship: 'CONTRADICTS' });
    await addVerif({ claimId: c2.id, evidenceId: ev2b.id, rel: 'CONTRADICTS', outcome: 'PROPOSED', verifierId: 'v1' });

    // 3) OPPOSING_VERIFICATIONS
    const m3 = await memRepo.createMemoryAsync({
      category: 'PROJECT_FACT',
      scopeType: 'WORKSPACE',
      scopeId: 'ws-alpha',
      key: 'c3',
      content: 'Strict TLS enabled'
    });
    const ev3a = await memRepo.addEvidenceAsync({
      memoryId: m3.id,
      sourceType: 'DOCUMENTATION',
      snippet: 'Spec mandates strict TLS',
      relationship: 'SUPPORTS',
      taskId: 't-3',
      agentId: 'a-1'
    });
    const ev3b = await memRepo.addEvidenceAsync({
      memoryId: m3.id,
      sourceType: 'CODE_VERIFICATION',
      snippet: 'Dev config disables verify',
      relationship: 'SUPPORTS',
      taskId: 't-3',
      agentId: 'a-1'
    });
    const c3 = await memRepo.addClaimAsync({
      memoryId: m3.id,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      originalText: 'Strict TLS enabled',
      canonicalText: 'strict tls enabled',
      claimHash: 'hash-c3',
      taskId: 't-3'
    });
    await memRepo.addClaimEvidenceAssociationAsync({ claimId: c3.id, evidenceId: ev3a.id, memoryId: m3.id, scopeType: scope.scopeType, scopeId: scope.scopeId, relationship: 'SUPPORTS' });
    await memRepo.addClaimEvidenceAssociationAsync({ claimId: c3.id, evidenceId: ev3b.id, memoryId: m3.id, scopeType: scope.scopeType, scopeId: scope.scopeId, relationship: 'SUPPORTS' });
    await addVerif({ claimId: c3.id, evidenceId: ev3a.id, rel: 'SUPPORTS', outcome: 'PROPOSED', verifierId: 'v1' });
    await addVerif({ claimId: c3.id, evidenceId: ev3b.id, rel: 'CONTRADICTS', outcome: 'PROPOSED', verifierId: 'v1' });

    // 4) VERIFIER_DISAGREEMENT
    const m4 = await memRepo.createMemoryAsync({
      category: 'PROJECT_FACT',
      scopeType: 'WORKSPACE',
      scopeId: 'ws-alpha',
      key: 'c4',
      content: 'Query latency under 10ms'
    });
    const ev4 = await memRepo.addEvidenceAsync({
      memoryId: m4.id,
      sourceType: 'TOOL_EXECUTION',
      snippet: 'p95=11ms, p50=4ms',
      relationship: 'SUPPORTS',
      taskId: 't-4',
      agentId: 'a-1'
    });
    const c4 = await memRepo.addClaimAsync({
      memoryId: m4.id,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      originalText: 'Query latency under 10ms',
      canonicalText: 'query latency under 10ms',
      claimHash: 'hash-c4',
      taskId: 't-4'
    });
    await memRepo.addClaimEvidenceAssociationAsync({ claimId: c4.id, evidenceId: ev4.id, memoryId: m4.id, scopeType: scope.scopeType, scopeId: scope.scopeId, relationship: 'SUPPORTS' });
    await addVerif({ claimId: c4.id, evidenceId: ev4.id, rel: 'SUPPORTS', outcome: 'PROPOSED', verifierId: 'verifier-A' });
    await addVerif({ claimId: c4.id, evidenceId: ev4.id, rel: 'CONTRADICTS', outcome: 'PROPOSED', verifierId: 'verifier-B' });

    // 5) INCOMPARABLE_CONDITIONS
    const m5 = await memRepo.createMemoryAsync({
      category: 'PROJECT_FACT',
      scopeType: 'WORKSPACE',
      scopeId: 'ws-alpha',
      key: 'c5',
      content: 'Workers scale linearly'
    });
    const ev5a = await memRepo.addEvidenceAsync({
      memoryId: m5.id,
      sourceType: 'TOOL_EXECUTION',
      snippet: 'Linux benchmark scales linearly',
      relationship: 'SUPPORTS',
      taskId: 't-5',
      agentId: 'a-1'
    });
    const ev5b = await memRepo.addEvidenceAsync({
      memoryId: m5.id,
      sourceType: 'TOOL_EXECUTION',
      snippet: 'Windows benchmark plateaus',
      relationship: 'SUPPORTS',
      taskId: 't-5',
      agentId: 'a-1'
    });
    const c5 = await memRepo.addClaimAsync({
      memoryId: m5.id,
      scopeType: scope.scopeType,
      scopeId: scope.scopeId,
      originalText: 'Workers scale linearly',
      canonicalText: 'workers scale linearly',
      claimHash: 'hash-c5',
      taskId: 't-5'
    });
    await memRepo.addClaimEvidenceAssociationAsync({ claimId: c5.id, evidenceId: ev5a.id, memoryId: m5.id, scopeType: scope.scopeType, scopeId: scope.scopeId, relationship: 'SUPPORTS' });
    await memRepo.addClaimEvidenceAssociationAsync({ claimId: c5.id, evidenceId: ev5b.id, memoryId: m5.id, scopeType: scope.scopeType, scopeId: scope.scopeId, relationship: 'SUPPORTS' });
    await addVerif({ claimId: c5.id, evidenceId: ev5a.id, rel: 'SUPPORTS', outcome: 'PROPOSED', verifierId: 'v1', assumptionsHash: 'h-linux', assumptions: ['os=linux'] });
    await addVerif({ claimId: c5.id, evidenceId: ev5b.id, rel: 'CONTRADICTS', outcome: 'PROPOSED', verifierId: 'v1', assumptionsHash: 'h-win', assumptions: ['os=windows'] });

    const all = await memRepo.listClaimConflictsAsync({ scopeType: 'WORKSPACE', scopeId: 'ws-alpha', limit: 20, offset: 0 });
    assert.equal(all.total, 5);

    const expectedTypes = [
      'EXPLICIT_CONTRADICTION',
      'VERIFIED_CONTRADICTION',
      'OPPOSING_VERIFICATIONS',
      'VERIFIER_DISAGREEMENT',
      'INCOMPARABLE_CONDITIONS'
    ] as const;

    for (const ct of expectedTypes) {
      const filtered = await memRepo.listClaimConflictsAsync({
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        conflictType: ct,
        limit: 10,
        offset: 0
      });
      assert.equal(filtered.total, 1, `Expected total=1 for ${ct}`);
      assert.equal(filtered.conflicts[0]?.conflictType, ct);

      const summary = filtered.conflicts[0]!;
      const allRefs = [
        ...summary.supportingEvidence,
        ...summary.contradictingEvidence,
        ...summary.limitationEvidence,
        ...summary.disputedEvidence,
        ...summary.incomparableEvidence
      ].map((r) => r.evidenceId);
      assert.equal(new Set(allRefs).size, allRefs.length, `Duplicate evidence across buckets for ${ct}`);
    }

    const page1 = await memRepo.listClaimConflictsAsync({ scopeType: 'WORKSPACE', scopeId: 'ws-alpha', limit: 2, offset: 0 });
    const page2 = await memRepo.listClaimConflictsAsync({ scopeType: 'WORKSPACE', scopeId: 'ws-alpha', limit: 2, offset: 2 });
    assert.equal(page1.total, 5);
    assert.equal(page1.conflicts.length, 2);
    assert.equal(page2.conflicts.length, 2);
    const pagedIds = [...page1.conflicts, ...page2.conflicts].map((c) => c.claim.id);
    assert.equal(new Set(pagedIds).size, 4);
  });

  it('4. enforces cross-repository PG transaction rollback and EvidenceVerificationEngine stale invalidation', async () => {
    const sqliteAux = new DatabaseManager(':memory:');
    sqliteAux.setForeignKeysEnabled(false);
    try {
      const taskRepo = new TaskRepository(null, pgDb);
      const memRepo = new MemoryRepository(null, pgDb);
      const jobRepo = new EmbeddingJobRepository(null, pgDb);
      const auditRepo = new AuditRepository(null, pgDb);
      const { hostAuthority, authorizer, alphaCaller } = createCallers(taskRepo);

      await assert.rejects(
        () =>
          memRepo.transactionAsync(async () => {
            const t = await taskRepo.createTaskAsync({ goal: 'Tx rollback task' });
            const m = await memRepo.createMemoryAsync({
              category: 'PROJECT_FACT',
              scopeType: 'WORKSPACE',
              scopeId: 'ws-alpha',
              key: 'rollback-key',
              content: 'Should not survive rollback'
            });
            await memRepo.addClaimAsync({
              memoryId: m.id,
              scopeType: 'WORKSPACE',
              scopeId: 'ws-alpha',
              originalText: 'Rollback claim',
              canonicalText: 'rollback claim',
              claimHash: 'rollback-claim-hash',
              taskId: t.id
            });
            await jobRepo.enqueueJobAsync({
              memoryId: m.id,
              scopeType: 'WORKSPACE',
              scopeId: 'ws-alpha',
              modelId: 'mock',
              modelRevision: 'v1'
            });
            throw new Error('Injected cross-repo PG failure');
          }),
        /Injected cross-repo PG failure/
      );

      assert.equal((await memRepo.listMemoriesAsync({ scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })).length, 0);
      assert.equal((await memRepo.listClaimsAsync({ scopeType: 'WORKSPACE', scopeId: 'ws-alpha' })).length, 0);
      assert.equal((await taskRepo.listTasksAsync()).length, 0);
      assert.equal((await adminPool.query('SELECT COUNT(*)::int AS c FROM embedding_jobs')).rows[0]?.c, 0);

      const memService = new MemoryService({ memoryRepo: memRepo, auditRepo, taskRepo, authorizer, hostAuthority });
      const engine = new EvidenceVerificationEngine({
        memoryRepo: memRepo,
        authorizer,
        auditRepo,
        taskRepo,
        verifier: {
          verifierId: 'pg-verifier',
          verifierVersion: '1.0',
          promptPolicyVersion: '1.0',
          promptPolicyHash: 'policy-pg',
          evaluate: async ({ claim, evidence }) => ({
            claimId: claim.id,
            evidenceId: evidence.id,
            proposedRelationship: 'SUPPORTS',
            outcome: 'PROPOSED',
            confidence: 0.92,
            explanation: 'Verified on PG',
            verifierId: 'pg-verifier',
            verifierVersion: '1.0'
          })
        }
      });

      const mem = await memService.createMemoryAsync(alphaCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'verif-key',
        content: 'PG MVCC handles concurrent readers cleanly'
      });
      const ev = await memRepo.addEvidenceAsync({
        memoryId: mem.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'PostgreSQL MVCC docs',
        relationship: 'SUPPORTS',
        taskId: 't-v1',
        agentId: 'a-v1'
      });
      const claim = await memRepo.addClaimAsync({
        memoryId: mem.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        originalText: 'PG MVCC handles concurrent readers',
        canonicalText: 'pg mvcc handles concurrent readers',
        claimHash: 'pg-mvcc-hash',
        taskId: 't-v1'
      });
      await memRepo.addClaimEvidenceAssociationAsync({
        claimId: claim.id,
        evidenceId: ev.id,
        memoryId: mem.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        relationship: 'SUPPORTS'
      });

      const outcome = await engine.verifyClaimAgainstEvidence(alphaCaller, {
        claimId: claim.id,
        evidenceId: ev.id
      });
      assert.equal(outcome.record?.status, 'CURRENT');
      assert.equal(outcome.record?.proposedRelationship, 'SUPPORTS');

      await memService.updateMemoryAsync(alphaCaller, mem.id, {
        content: 'PG MVCC updated description'
      });
      const currentAfterEdit = await memRepo.getVerificationsByClaimIdAsync(claim.id, alphaCaller.scope, {
        includeStale: false
      });
      const historicalAfterEdit = await memRepo.getVerificationsByClaimIdAsync(claim.id, alphaCaller.scope, {
        includeStale: true
      });
      assert.equal(currentAfterEdit.length, 0);
      assert.equal(historicalAfterEdit[0]?.status, 'STALE');

      const leaseAdapter = new PostgresLeaseAdapter(pgDb);
      const bgJobRepo = new BackgroundJobRepository(null, null, leaseAdapter, pgDb);
      const remRepo = new RemediationRepository(null, undefined, pgDb);
      const remService = new MemoryRemediationService({
        memoryRepo: memRepo,
        memoryService: memService,
        remediationRepo: remRepo,
        backgroundJobRepo: bgJobRepo,
        auditRepo,
        taskRepo,
        authorizer,
        hostAuthority,
        leaseAdapter
      });
      const scanRes = await remService.runProactiveMonitorAsync(alphaCaller);
      assert.equal(typeof scanRes.findingsCount, 'number');
    } finally {
      sqliteAux.close();
    }
  });

  it('5. boots DotsRuntime in storageBackend=postgres mode with HTTP & CLI conflict/memory/health endpoints', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dots-5e3-rt-'));
    tempDirs.push(dir);
    const pool = new pg.Pool({ connectionString: DATABASE_URL });
    const runtime = new DotsRuntime({
      dbPath: join(dir, 'rt.db'),
      workspaceRoot: dir,
      storageBackend: 'postgres',
      leaseBackend: 'postgres',
      postgresUrl: DATABASE_URL,
      postgresExecutor: createNodePgExecutor(pool),
      host: '127.0.0.1',
      port: 0,
      silentLogs: true,
      enableScheduler: false,
      modelProvider: new MockModelProvider(),
      tokens: [
        { token: WS_ALPHA_TOKEN, principalId: 'alice', role: 'ADMIN', permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-alpha' }] }
      ]
    });
    const server = new DotsHttpServer(runtime, { host: '127.0.0.1', port: 0 });

    try {
      await runtime.start();
      assert.equal(runtime.memoryRepo.isPostgres, true);
      assert.equal(runtime.eventJournalRepo.isPostgres, true);

      const health = await runtime.checkHealthAsync();
      assert.equal(health.storageBackend, 'postgres');
      const pgHealth = health.postgres as { connected: boolean; appliedMigrations: string[] };
      assert.equal(pgHealth.connected, true);
      assert.ok(pgHealth.appliedMigrations.length >= 7);

      const started = await server.start();
      const baseUrl = `http://127.0.0.1:${started.port}`;

      const createRes = await fetch(`${baseUrl}/api/memories`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${WS_ALPHA_TOKEN}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          category: 'PROJECT_FACT',
          key: 'http-pg-fact',
          content: 'Shared PG memory via HTTP'
        })
      });
      assert.equal(createRes.status, 201);
      const createdJson = (await createRes.json()) as { memory: { id: string } };

      const ev = await runtime.memoryRepo.addEvidenceAsync({
        memoryId: createdJson.memory.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'Contradicting snippet',
        relationship: 'CONTRADICTS',
        taskId: 't-http',
        agentId: 'a-http'
      });
      const claim = await runtime.memoryRepo.addClaimAsync({
        memoryId: createdJson.memory.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        originalText: 'Shared PG memory',
        canonicalText: 'shared pg memory',
        claimHash: 'shared-pg-hash',
        taskId: 't-http'
      });
      await runtime.memoryRepo.addClaimEvidenceAssociationAsync({
        claimId: claim.id,
        evidenceId: ev.id,
        memoryId: createdJson.memory.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        relationship: 'CONTRADICTS'
      });

      const conflictsRes = await fetch(`${baseUrl}/api/memories/conflicts`, {
        headers: { Authorization: `Bearer ${WS_ALPHA_TOKEN}` }
      });
      assert.equal(conflictsRes.status, 200);
      const conflictsJson = (await conflictsRes.json()) as { total: number; conflicts: Array<{ conflictType: string }> };
      assert.equal(conflictsJson.total, 1);
      assert.equal(conflictsJson.conflicts[0]?.conflictType, 'EXPLICIT_CONTRADICTION');

      const outLines: string[] = [];
      const errLines: string[] = [];
      const cliExit = await runCli(
        ['--server', baseUrl, '--token', WS_ALPHA_TOKEN, '--json', 'memory', 'conflicts'],
        {
          stdout: (s) => outLines.push(s),
          stderr: (s) => errLines.push(s)
        }
      );
      assert.equal(cliExit, 0, errLines.join('\n'));
      const cliData = JSON.parse(outLines.join('')) as { total: number; conflicts: Array<{ conflictType: string }> };
      assert.equal(cliData.total, 1);
      assert.equal(cliData.conflicts[0]?.conflictType, 'EXPLICIT_CONTRADICTION');
    } finally {
      await server.stop();
      await runtime.stop();
    }
  });

  it('6. migrates full SQLite event journal + memory/embedding/claim/evidence/verification graph to PG preserving sequence parity, self-FK lineage, and reporting conflicts without silent overwrite', async () => {
    const sqliteDb = new DatabaseManager(':memory:');
    try {
      const sqlTaskRepo = new TaskRepository(sqliteDb);
      const sqlEventRepo = new EventJournalRepository(sqliteDb);
      const sqlMemRepo = new MemoryRepository(sqliteDb);
      const sqlEmbRepo = new MemoryEmbeddingRepository(sqliteDb);
      const sqlJobRepo = new EmbeddingJobRepository(sqliteDb);

      const scope = { scopeType: 'WORKSPACE' as const, scopeId: 'ws-alpha' };
      const task = sqlTaskRepo.createTask({ goal: 'Migrated Full Task' });

      const ev1 = sqlEventRepo.append({
        type: 'task.created',
        scope,
        taskId: task.id,
        sanitizedData: { seq: 1 },
        timestamp: new Date(Date.now() - 5000).toISOString()
      });
      const ev2 = sqlEventRepo.append({
        type: 'task.started',
        scope,
        taskId: task.id,
        sanitizedData: { seq: 2 },
        timestamp: new Date().toISOString()
      });
      sqlEventRepo.prune({ maxRetainedRows: 1, nowIso: new Date().toISOString() });
      assert.equal(ev1.seq, 1);
      assert.equal(ev2.seq, 2);

      const m1 = sqlMemRepo.createMemory({
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'lineage-key',
        content: 'Version 1'
      });
      const m2Pending = sqlMemRepo.createMemory({
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'lineage-key',
        content: 'Version 2',
        status: 'PENDING_APPROVAL'
      });
      sqlMemRepo.supersedeMemory({
        previousId: m1.id,
        replacementId: m2Pending.id,
        scope
      });

      const provider = new DeterministicMockEmbeddingProvider({ dimensions: 8 });
      const vec = await provider.embed('Version 2');
      sqlEmbRepo.upsertEmbedding({
        memoryId: m2Pending.id,
        modelId: provider.modelId,
        modelRevision: provider.modelRevision,
        dimensions: vec.length,
        embedding: vec
      });
      sqlJobRepo.enqueueJob({
        memoryId: m2Pending.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        modelId: provider.modelId,
        modelRevision: provider.modelRevision
      });
      sqlMemRepo.recordInjection({
        taskId: task.id,
        memoryId: m2Pending.id,
        charCount: 9,
        estimatedTokens: 3
      });
      const sqlEv = sqlMemRepo.addEvidence({
        memoryId: m2Pending.id,
        sourceType: 'DOCUMENTATION',
        snippet: 'Supporting doc snippet',
        relationship: 'SUPPORTS',
        taskId: task.id,
        agentId: 'a-1'
      });
      const sqlClaim = sqlMemRepo.addClaim({
        memoryId: m2Pending.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        originalText: 'Version 2 is current',
        canonicalText: 'version 2 is current',
        claimHash: 'mig-claim-hash',
        taskId: task.id
      });
      sqlMemRepo.addClaimEvidenceAssociation({
        claimId: sqlClaim.id,
        evidenceId: sqlEv.id,
        memoryId: m2Pending.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        relationship: 'SUPPORTS'
      });
      sqlMemRepo.addClaimVerification({
        claimId: sqlClaim.id,
        evidenceId: sqlEv.id,
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        proposedRelationship: 'SUPPORTS',
        verificationOutcome: 'PROPOSED',
        verifierId: 'mig-verifier',
        verifierVersion: '1.0',
        promptPolicyVersion: '1.0',
        promptPolicyHash: 'p-1',
        assumptionsHash: 'h-1',
        assumptions: ['env=prod'],
        explanation: 'Verified before migration'
      });

      const dry = await migrateSqliteToPostgres(sqliteDb, pgDb, { dryRun: true });
      assert.equal(dry.dryRun, true);
      assert.equal((dry.conflicts ?? []).length, 0);
      assert.equal(await new MemoryRepository(null, pgDb).getMemoryByIdAsync(m2Pending.id, scope), null);

      const mig = await migrateSqliteToPostgres(sqliteDb, pgDb);
      assert.equal(mig.allCountsMatched, true);
      assert.equal(mig.integrityVerified, true);
      assert.equal((mig.conflicts ?? []).length, 0);

      const pgMemRepo = new MemoryRepository(null, pgDb);
      const pgM1 = await pgMemRepo.getMemoryByIdAsync(m1.id, scope);
      const pgM2 = await pgMemRepo.getMemoryByIdAsync(m2Pending.id, scope);
      assert.equal(pgM1?.supersededBy, m2Pending.id);
      assert.equal(pgM2?.supersedesId, m1.id);
      const pgVec = await new MemoryEmbeddingRepository(null, pgDb).getEmbeddingAsync(
        m2Pending.id,
        provider.modelId,
        provider.modelRevision
      );
      assert.ok(pgVec);
      assert.equal(pgVec.dimensions, 8);

      const pgNextEv = await new EventJournalRepository(null, pgDb).appendAsync({
        type: 'task.created',
        scope,
        taskId: task.id,
        sanitizedData: { afterMigration: true },
        timestamp: new Date().toISOString()
      });
      assert.equal(pgNextEv.seq, 3);

      const rerun = await migrateSqliteToPostgres(sqliteDb, pgDb);
      assert.equal((rerun.conflicts ?? []).length, 0);
      assert.equal(rerun.tables.find((t) => t.table === 'memories')?.insertedCount, 0);

      await adminPool.query("UPDATE memories SET content = 'PG Authoritative Content' WHERE id = $1", [m2Pending.id]);
      const conflictRun = await migrateSqliteToPostgres(sqliteDb, pgDb);
      assert.ok((conflictRun.conflicts ?? []).some((c) => c.table === 'memories' && c.keyOrId === m2Pending.id && c.reason === 'PK_CONTENT_MISMATCH'));
      const preserved = await pgMemRepo.getMemoryByIdAsync(m2Pending.id, scope);
      assert.equal(preserved?.content, 'PG Authoritative Content');
    } finally {
      sqliteDb.close();
    }
  });
});
