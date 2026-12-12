import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AgentRegistry,
  ApprovalBroker,
  AuditRepository,
  BackgroundAgentOrchestrator,
  BackgroundJobRepository,
  BudgetExceededError,
  ConversationRepository,
  CrashRecoveryEngine,
  DatabaseManager,
  DotsRuntime,
  EvidenceVerificationEngine,
  MemoryAuthorizer,
  MemoryEmbeddingRepository,
  MemoryRemediationService,
  MemoryRepository,
  MemoryService,
  MockModelProvider,
  POSTGRES_MIGRATIONS,
  PolicyEngine,
  PostgresAuditStore,
  PostgresBudgetStore,
  PostgresConversationStore,
  PostgresDatabaseManager,
  PostgresLeaseAdapter,
  PostgresRemediationStore,
  PostgresScheduleStore,
  RemediationRepository,
  ScheduleRepository,
  TaskCoordinator,
  TaskRepository,
  TaskScheduler,
  TaskWorkflowService,
  TokenBudgetTracker,
  ToolRegistry,
  ValidationError,
  VerificationEngine
} from '../../src/index.ts';
import { HostMemoryAuthority } from '../../src/security/host-authority.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));
const MIGRATION_006_PATH = join(__dirname, '..', '..', 'docs', 'migrations', 'postgres', '006_audit_budget_conversations.sql');
const MIGRATION_007_PATH = join(__dirname, '..', '..', 'docs', 'migrations', 'postgres', '007_schedules_and_remediation.sql');

describe('Phase 5E.4 Unit: Fail-Closed Dual-Backend Guards, Store Exports & Migration DDL', () => {
  it('1. enforces fail-closed sync guards on Audit, Budget, Conversation, Schedule & Remediation repos in PG mode', () => {
    const pgDb = new PostgresDatabaseManager({
      connectionString: 'postgres://dots:secret_pw@db.internal:5432/dots'
    });

    const auditRepo = new AuditRepository(null, pgDb);
    assert.equal(auditRepo.isPostgres, true);
    assert.equal(auditRepo.backend, 'postgres');
    assert.throws(() => auditRepo.db, ValidationError);
    assert.throws(
      () => auditRepo.appendEvent({ taskId: 't-1', eventType: 'TASK_CREATED', actor: 'SYSTEM', details: {} }),
      ValidationError
    );
    assert.throws(() => auditRepo.getEventsByTaskId('t-1'), ValidationError);

    const budget = new TokenBudgetTracker({ postgresDb: pgDb, maxCostPerTaskUsd: 0.5 });
    assert.equal(budget.isPostgres, true);
    assert.equal(budget.backend, 'postgres');
    assert.throws(() => budget.getUsageForTask('t-1'), ValidationError);
    assert.throws(
      () =>
        budget.recordUsage('t-1', 'mock', 'mock-v1', {
          promptTokens: 10,
          completionTokens: 5,
          totalTokens: 15,
          estimatedCostUsd: 0.01
        }),
      ValidationError
    );

    const convRepo = new ConversationRepository(null, pgDb);
    assert.equal(convRepo.isPostgres, true);
    assert.equal(convRepo.backend, 'postgres');
    assert.throws(() => convRepo.db, ValidationError);
    assert.throws(
      () =>
        convRepo.createConversation({
          title: 'Test',
          scopeType: 'GLOBAL',
          scopeId: 'default',
          createdBy: 'USER'
        }),
      ValidationError
    );
    assert.throws(
      () => convRepo.listConversations({ scope: { scopeType: 'GLOBAL', scopeId: 'default' } }),
      ValidationError
    );
    assert.throws(
      () => convRepo.addMessage({ conversationId: 'c-1', role: 'user', content: 'hi' }),
      ValidationError
    );
    assert.throws(() => convRepo.listMessages('c-1'), ValidationError);

    const scheduleRepo = new ScheduleRepository(null, pgDb);
    assert.equal(scheduleRepo.isPostgres, true);
    assert.equal(scheduleRepo.backend, 'postgres');
    assert.throws(() => scheduleRepo.db, ValidationError);
    assert.throws(() => scheduleRepo.listSchedules({}), ValidationError);
    assert.throws(() => scheduleRepo.listDueSchedules(new Date().toISOString()), ValidationError);
    assert.throws(() => scheduleRepo.listIncompleteOccurrences(), ValidationError);

    const remediationRepo = new RemediationRepository(null, 'host-secret', pgDb);
    assert.equal(remediationRepo.isPostgres, true);
    assert.equal(remediationRepo.backend, 'postgres');
    assert.throws(() => remediationRepo.db, ValidationError);
    assert.throws(() => remediationRepo.getProposalById('rem-1'), ValidationError);
    assert.throws(() => remediationRepo.listProposals({}), ValidationError);
    assert.throws(() => remediationRepo.getApprovalPolicy('GLOBAL', 'default'), ValidationError);
    assert.throws(() => remediationRepo.getMetrics('GLOBAL', 'default'), ValidationError);
  });

  it('2. rejects initializing dual-backend repositories with both SQLite and PostgreSQL managers', () => {
    const sqliteDb = new DatabaseManager(':memory:');
    try {
      const pgDb = new PostgresDatabaseManager({
        connectionString: 'postgres://dots:secret_pw@db.internal:5432/dots'
      });

      assert.throws(() => new AuditRepository(sqliteDb, pgDb), ValidationError);
      assert.throws(() => new TokenBudgetTracker({ db: sqliteDb, postgresDb: pgDb }), ValidationError);
      assert.throws(() => new ConversationRepository(sqliteDb, pgDb), ValidationError);
      assert.throws(() => new ScheduleRepository(sqliteDb, pgDb), ValidationError);
      assert.throws(() => new RemediationRepository(sqliteDb, 'secret', pgDb), ValidationError);
      assert.throws(() => new AuditRepository(null), ValidationError);
      assert.throws(() => new ConversationRepository(null), ValidationError);
      assert.throws(() => new ScheduleRepository(null), ValidationError);
      assert.throws(() => new RemediationRepository(null), ValidationError);
    } finally {
      sqliteDb.close();
    }
  });

  it('3. rejects mixed SQLite/PostgreSQL service wiring fail-closed across services and orchestrators', () => {
    const sqliteDb = new DatabaseManager(':memory:');
    try {
      const pgDb = new PostgresDatabaseManager({
        connectionString: 'postgres://dots:secret_pw@db.internal:5432/dots'
      });
      const leaseAdapter = new PostgresLeaseAdapter(pgDb);

      const sqlTaskRepo = new TaskRepository(sqliteDb);
      const sqlAuditRepo = new AuditRepository(sqliteDb);
      const sqlMemRepo = new MemoryRepository(sqliteDb);
      const sqlEmbRepo = new MemoryEmbeddingRepository(sqliteDb);
      const sqlScheduleRepo = new ScheduleRepository(sqliteDb);
      const sqlRemRepo = new RemediationRepository(sqliteDb);
      const sqlBgJobRepo = new BackgroundJobRepository(sqliteDb);
      const sqlBudget = new TokenBudgetTracker({ db: sqliteDb });

      const pgTaskRepo = new TaskRepository(null, pgDb);
      const pgAuditRepo = new AuditRepository(null, pgDb);
      const pgMemRepo = new MemoryRepository(null, pgDb);
      const pgScheduleRepo = new ScheduleRepository(null, pgDb);
      const pgRemRepo = new RemediationRepository(null, 'secret', pgDb);
      const pgBgJobRepo = new BackgroundJobRepository(null, null, leaseAdapter, pgDb);
      const pgBudget = new TokenBudgetTracker({ postgresDb: pgDb });

      const hostAuthority = new HostMemoryAuthority({ taskRepo: sqlTaskRepo });
      const authorizer = hostAuthority.authorizer;
      const modelProvider = new MockModelProvider();
      const toolRegistry = new ToolRegistry();
      const policyEngine = new PolicyEngine({ workspaceRoot: process.cwd() });
      const approvalBroker = new ApprovalBroker(sqlTaskRepo, sqlAuditRepo);
      const verifier = new VerificationEngine();
      const agentRegistry = new AgentRegistry();
      const coordinator = new TaskCoordinator({
        taskRepo: sqlTaskRepo,
        auditRepo: sqlAuditRepo,
        modelProvider,
        toolRegistry,
        policyEngine,
        approvalBroker,
        verifier,
        budgetTracker: sqlBudget,
        workspaceRoot: process.cwd(),
        hostAuthority,
        authorizer,
        agentRegistry
      });

      assert.throws(() => new CrashRecoveryEngine(pgTaskRepo, sqlAuditRepo), ValidationError);
      assert.throws(() => new ApprovalBroker(pgTaskRepo, sqlAuditRepo), ValidationError);
      assert.throws(
        () =>
          new TaskWorkflowService({
            taskRepo: pgTaskRepo,
            auditRepo: sqlAuditRepo,
            coordinator,
            agentRegistry
          }),
        ValidationError
      );
      assert.throws(
        () =>
          new TaskWorkflowService({
            taskRepo: sqlTaskRepo,
            auditRepo: sqlAuditRepo,
            coordinator,
            agentRegistry,
            budgetTracker: pgBudget
          }),
        ValidationError
      );
      assert.throws(
        () =>
          new TaskCoordinator({
            taskRepo: sqlTaskRepo,
            auditRepo: pgAuditRepo,
            modelProvider,
            toolRegistry,
            policyEngine,
            approvalBroker,
            verifier,
            budgetTracker: sqlBudget,
            workspaceRoot: process.cwd(),
            hostAuthority,
            authorizer
          }),
        ValidationError
      );
      assert.throws(
        () =>
          new TaskCoordinator({
            taskRepo: sqlTaskRepo,
            auditRepo: sqlAuditRepo,
            modelProvider,
            toolRegistry,
            policyEngine,
            approvalBroker,
            verifier,
            budgetTracker: pgBudget,
            workspaceRoot: process.cwd(),
            hostAuthority,
            authorizer
          }),
        ValidationError
      );
      assert.throws(
        () =>
          new BackgroundAgentOrchestrator({
            backgroundJobRepo: pgBgJobRepo,
            taskRepo: sqlTaskRepo,
            auditRepo: sqlAuditRepo,
            coordinator,
            authorizer,
            hostAuthority
          }),
        ValidationError
      );
      assert.throws(
        () =>
          new TaskScheduler({
            scheduleRepo: pgScheduleRepo,
            taskRepo: sqlTaskRepo,
            auditRepo: sqlAuditRepo,
            coordinator,
            authorizer,
            hostAuthority
          }),
        ValidationError
      );
      assert.throws(
        () =>
          new TaskScheduler({
            scheduleRepo: sqlScheduleRepo,
            taskRepo: pgTaskRepo,
            auditRepo: sqlAuditRepo,
            coordinator,
            authorizer,
            hostAuthority
          }),
        ValidationError
      );

      const memService = new MemoryService({
        memoryRepo: sqlMemRepo,
        auditRepo: sqlAuditRepo,
        taskRepo: sqlTaskRepo,
        embeddingRepo: sqlEmbRepo,
        authorizer,
        hostAuthority
      });
      assert.throws(
        () =>
          new MemoryRemediationService({
            memoryService: memService,
            memoryRepo: sqlMemRepo,
            remediationRepo: pgRemRepo,
            backgroundJobRepo: sqlBgJobRepo,
            auditRepo: sqlAuditRepo,
            taskRepo: sqlTaskRepo,
            authorizer,
            hostAuthority
          }),
        ValidationError
      );
      assert.throws(
        () =>
          new EvidenceVerificationEngine({
            modelProvider,
            memoryRepo: pgMemRepo,
            authorizer,
            auditRepo: sqlAuditRepo,
            taskRepo: pgTaskRepo
          }),
        ValidationError
      );
      void pgTaskRepo;
      void sqlRemRepo;
    } finally {
      sqliteDb.close();
    }
  });

  it('4. registers migrations 006 and 007 with PostgreSQL-native DDL and exports Phase 5E.4 stores', () => {
    const versions = POSTGRES_MIGRATIONS.map((m) => m.version);
    assert.ok(versions.includes('006_audit_budget_conversations'));
    assert.ok(versions.includes('007_schedules_and_remediation'));
    assert.equal(POSTGRES_MIGRATIONS.length, 7);

    const ddl006 = readFileSync(MIGRATION_006_PATH, 'utf8');
    const ddl007 = readFileSync(MIGRATION_007_PATH, 'utf8');
    for (const tbl of ['audit_events', 'token_usages', 'conversations', 'conversation_messages']) {
      assert.ok(ddl006.includes(`CREATE TABLE IF NOT EXISTS ${tbl}`), `missing ${tbl} in 006`);
    }
    assert.ok(ddl006.includes('DOUBLE PRECISION'));
    assert.ok(ddl006.includes('BIGINT GENERATED BY DEFAULT AS IDENTITY NOT NULL'));

    for (const tbl of [
      'schedules',
      'schedule_occurrences',
      'proactive_scan_runs',
      'memory_remediation_proposals',
      'remediation_approvals',
      'memory_remediation_events',
      'remediation_approval_policies',
      'remediation_policy_events',
      'remediation_maintenance_runs'
    ]) {
      assert.ok(ddl007.includes(`CREATE TABLE IF NOT EXISTS ${tbl}`), `missing ${tbl} in 007`);
    }
    assert.ok(ddl007.includes('BOOLEAN NOT NULL DEFAULT FALSE'));
    assert.ok(ddl007.includes('PRIMARY KEY (scope_type, scope_id)'));

    assert.equal(typeof PostgresAuditStore, 'function');
    assert.equal(typeof PostgresBudgetStore, 'function');
    assert.equal(typeof PostgresConversationStore, 'function');
    assert.equal(typeof PostgresScheduleStore, 'function');
    assert.equal(typeof PostgresRemediationStore, 'function');
  });

  it('5. wires all Phase 5E.4 PG repositories in DotsRuntime without calling setForeignKeysEnabled(false)', () => {
    const runtime = new DotsRuntime({
      dbPath: ':memory:',
      storageBackend: 'postgres',
      leaseBackend: 'postgres',
      postgresUrl: 'postgres://dots:pw@127.0.0.1:5432/dots',
      silentLogs: true,
      enableScheduler: false,
      tokens: [
        {
          token: 'test-token-pg-5e4',
          principalId: 'alice',
          role: 'ADMIN',
          permittedScopes: [{ scopeType: 'GLOBAL', scopeId: 'default' }]
        }
      ]
    });
    try {
      assert.equal(runtime.auditRepo.isPostgres, true);
      assert.equal(runtime.budgetTracker.isPostgres, true);
      assert.equal(runtime.conversationRepo.isPostgres, true);
      assert.equal(runtime.scheduleRepo.isPostgres, true);
      assert.equal(runtime.remediationRepo.isPostgres, true);
      assert.equal(runtime.taskRepo.isPostgres, true);
      assert.equal(runtime.memoryRepo.isPostgres, true);
      assert.equal(runtime.eventJournalRepo.isPostgres, true);
      assert.equal(runtime.backgroundJobRepo.isPostgres, true);

      const fkRow = runtime.db.prepare('PRAGMA foreign_keys').get() as { foreign_keys: number } | undefined;
      assert.equal(fkRow?.foreign_keys, 1);
    } finally {
      void runtime.stop();
    }
  });

  it('6. verifies SQLite TokenBudgetTracker ceiling enforcement baseline', async () => {
    const db = new DatabaseManager(':memory:');
    try {
      const taskRepo = new TaskRepository(db);
      const task = taskRepo.createTask({ goal: 'Budget check' });
      const tracker = new TokenBudgetTracker({ db, maxCostPerTaskUsd: 0.05, maxTokensPerTask: 100 });

      const first = await tracker.recordUsageAsync(task.id, 'mock', 'mock-v1', {
        promptTokens: 30,
        completionTokens: 20,
        totalTokens: 50,
        estimatedCostUsd: 0.03
      });
      assert.equal(first.totalTokens, 50);

      await assert.rejects(
        () =>
          tracker.recordUsageAsync(task.id, 'mock', 'mock-v1', {
            promptTokens: 20,
            completionTokens: 10,
            totalTokens: 30,
            estimatedCostUsd: 0.03
          }),
        BudgetExceededError
      );
      assert.equal(tracker.getUsageForTask(task.id).totalCostUsd, 0.03);
    } finally {
      db.close();
    }
  });
});
