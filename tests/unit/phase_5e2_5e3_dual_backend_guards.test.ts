import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  AuditRepository,
  DatabaseManager,
  EmbeddingJobRepository,
  EventJournalRepository,
  EvidenceVerificationEngine,
  MemoryAuthorizer,
  MemoryEmbeddingRepository,
  MemoryRepository,
  MemoryService,
  PostgresDatabaseManager,
  TaskRepository,
  ValidationError,
  buildConflictQueryPlan,
  sanitizeDatabaseErrorMessage
} from '../../src/index.ts';

describe('Phase 5E.2 + 5E.3 Unit: Dual-Backend Fail-Closed Guards & Shared Conflict SQL Plan', () => {
  it('1. enforces fail-closed guards on EventJournal, Memory, Embedding, and EmbeddingJob sync calls in postgres mode', () => {
    const pgDb = new PostgresDatabaseManager({
      connectionString: 'postgres://dots:secret_pw@db.internal:5432/dots'
    });

    const eventRepo = new EventJournalRepository(null, pgDb);
    assert.equal(eventRepo.isPostgres, true);
    assert.throws(() => eventRepo.db, ValidationError);
    assert.throws(
      () =>
        eventRepo.append({
          type: 'task.created',
          scope: { scopeType: 'GLOBAL', scopeId: 'default' },
          sanitizedData: {},
          timestamp: new Date().toISOString()
        }),
      ValidationError
    );
    assert.throws(() => eventRepo.getStats(), ValidationError);
    assert.throws(() => eventRepo.checkReplayCursor(1), ValidationError);

    const memRepo = new MemoryRepository(null, pgDb);
    assert.equal(memRepo.isPostgres, true);
    assert.throws(() => memRepo.db, ValidationError);
    assert.throws(() => memRepo.getMemoryById('mem-1', { scopeType: 'GLOBAL', scopeId: 'default' }), ValidationError);
    assert.throws(
      () => memRepo.listMemories({ scopeType: 'GLOBAL', scopeId: 'default' }),
      ValidationError
    );

    const embRepo = new MemoryEmbeddingRepository(null, pgDb);
    assert.equal(embRepo.isPostgres, true);
    assert.throws(() => embRepo.db, ValidationError);
    assert.throws(() => embRepo.getEmbedding('mem-1', 'mock', 'v1'), ValidationError);

    const jobRepo = new EmbeddingJobRepository(null, pgDb);
    assert.equal(jobRepo.isPostgres, true);
    assert.throws(() => jobRepo.db, ValidationError);
    assert.throws(() => jobRepo.claimNextJob(), ValidationError);
  });

  it('2. rejects mixed SQLite/PostgreSQL repository wiring in MemoryService and EvidenceVerificationEngine', () => {
    const sqliteDb = new DatabaseManager(':memory:');
    try {
      const pgDb = new PostgresDatabaseManager({
        connectionString: 'postgres://dots:secret_pw@db.internal:5432/dots'
      });

      const pgMemRepo = new MemoryRepository(null, pgDb);
      const pgEmbRepo = new MemoryEmbeddingRepository(null, pgDb);
      const pgJobRepo = new EmbeddingJobRepository(null, pgDb);
      const sqlTaskRepo = new TaskRepository(sqliteDb);
      const sqlEmbRepo = new MemoryEmbeddingRepository(sqliteDb);
      const sqlJobRepo = new EmbeddingJobRepository(sqliteDb);
      const sqlAuditRepo = new AuditRepository(sqliteDb);
      const authorizer = new MemoryAuthorizer({ taskRepo: sqlTaskRepo });

      assert.throws(
        () =>
          new MemoryService({
            memoryRepo: pgMemRepo,
            auditRepo: sqlAuditRepo,
            taskRepo: sqlTaskRepo
          }),
        ValidationError
      );

      assert.throws(
        () =>
          new MemoryService({
            memoryRepo: pgMemRepo,
            auditRepo: sqlAuditRepo,
            embeddingRepo: sqlEmbRepo
          }),
        ValidationError
      );

      assert.throws(
        () =>
          new MemoryService({
            memoryRepo: pgMemRepo,
            auditRepo: sqlAuditRepo,
            embeddingJobRepo: sqlJobRepo
          }),
        ValidationError
      );

      assert.throws(
        () =>
          new EvidenceVerificationEngine({
            memoryRepo: pgMemRepo,
            authorizer,
            auditRepo: sqlAuditRepo,
            taskRepo: sqlTaskRepo
          }),
        ValidationError
      );

      // Phase 5E.4 migrated AuditRepository to PostgreSQL, so hybrid SQLite auditRepo with PG MemoryRepository is rejected;
      // matching PG auditRepo + PG taskRepo succeeds cleanly.
      const pgTaskRepo = new TaskRepository(null, pgDb);
      const pgAuditRepo = new AuditRepository(null, pgDb);
      assert.throws(
        () =>
          new MemoryService({
            memoryRepo: pgMemRepo,
            auditRepo: sqlAuditRepo,
            taskRepo: pgTaskRepo,
            embeddingRepo: pgEmbRepo,
            embeddingJobRepo: pgJobRepo
          }),
        ValidationError
      );
      const svc = new MemoryService({
        memoryRepo: pgMemRepo,
        auditRepo: pgAuditRepo,
        taskRepo: pgTaskRepo,
        embeddingRepo: pgEmbRepo,
        embeddingJobRepo: pgJobRepo
      });
      assert.ok(svc);
    } finally {
      sqliteDb.close();
    }
  });

  it('3. buildConflictQueryPlan emits dialect-specific parameterized SQL and scrubs PG URLs cleanly', () => {
    const pgPlan = buildConflictQueryPlan({
      dialect: 'postgres',
      scopeType: 'WORKSPACE',
      scopeId: 'ws-alpha',
      includeHistorical: false,
      conflictType: 'VERIFIED_CONTRADICTION',
      limit: 25,
      offset: 10
    });
    assert.ok(pgPlan.mainSql.includes('$1'));
    assert.ok(!pgPlan.mainSql.includes('?'));
    assert.equal(pgPlan.mainParams.includes('WORKSPACE'), true);
    assert.equal(pgPlan.mainParams.includes('ws-alpha'), true);
    assert.equal(pgPlan.mainParams.at(-2), 25);
    assert.equal(pgPlan.mainParams.at(-1), 10);

    const sqlPlan = buildConflictQueryPlan({
      dialect: 'sqlite',
      scopeType: 'WORKSPACE',
      scopeId: 'ws-alpha',
      includeHistorical: false,
      limit: 25,
      offset: 10
    });
    assert.ok(sqlPlan.mainSql.includes('?'));
    assert.ok(!sqlPlan.mainSql.includes('$1'));

    const scrubbed = sanitizeDatabaseErrorMessage(
      'connect ECONNREFUSED postgres://admin_user:top_secret_pw@10.0.1.5:5432/dots_prod?sslmode=require'
    );
    assert.ok(!scrubbed.includes('top_secret_pw'));
    assert.ok(!scrubbed.includes('admin_user'));
  });
});
