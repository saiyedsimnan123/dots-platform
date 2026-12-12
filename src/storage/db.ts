/**
 * Next-Generation Dots AI Platform - SQLite Database Manager
 * 
 * Architectural Mandate:
 * Uses Node.js 24's built-in `node:sqlite` API (zero external database libraries).
 * Enforces foreign keys, WAL mode for concurrency, parameterized queries, and
 * transactional migrations.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { DatabaseSync, StatementSync } from 'node:sqlite';
import { DatabaseError } from '../domain/errors.ts';

export interface Migration {
  readonly version: string;
  readonly up: (db: DatabaseSync) => void;
  readonly disableForeignKeys?: boolean;
}

export class DatabaseManager {
  public readonly dbPath: string;
  private readonly db: DatabaseSync;
  private isClosed: boolean = false;
  private isPoisoned: boolean = false;
  private transactionDepth: number = 0;
  private fatalError: DatabaseError | null = null;
  private readonly asyncTxStorage = new AsyncLocalStorage<boolean>();
  private asyncTxQueue: Promise<void> = Promise.resolve();

  constructor(dbPath: string = ':memory:') {
    this.dbPath = dbPath;
    try {
      this.db = new DatabaseSync(dbPath);
      this.configurePragmas();
      this.runMigrations();
    } catch (err) {
      throw new DatabaseError(
        `Failed to initialize database at '${dbPath}': ${err instanceof Error ? err.message : String(err)}`,
        { dbPath }
      );
    }
  }

  /**
   * Configures essential safety and concurrency pragmas.
   */
  private configurePragmas(): void {
    // Enforce foreign key constraints
    this.db.exec('PRAGMA foreign_keys = ON;');

    // Avoid lock contention with a 5-second wait
    this.db.exec('PRAGMA busy_timeout = 5000;');

    // Optimize synchronous commits
    this.db.exec('PRAGMA synchronous = NORMAL;');

    // Enable WAL mode for disk files (in-memory databases default to memory journal)
    if (this.dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
    }
  }

  /**
   * Applies schema migrations transactionally.
   */
  private runMigrations(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        version TEXT NOT NULL UNIQUE,
        applied_at TEXT NOT NULL
      );
    `);

    const migrations: Migration[] = [
      {
        version: '001_initial_schema',
        up: (db) => {
          db.exec(`
            -- Tasks table: primary workflow state entity
            CREATE TABLE IF NOT EXISTS tasks (
              id TEXT PRIMARY KEY,
              goal TEXT NOT NULL,
              status TEXT NOT NULL CHECK (
                status IN (
                  'SUBMITTED', 'PLANNING', 'AWAITING_APPROVAL', 'EXECUTING',
                  'VERIFYING', 'RECOVERING', 'COMPLETED', 'FAILED',
                  'CANCELLED', 'TIMED_OUT'
                )
              ),
              current_step_index INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              completed_at TEXT,
              error_summary TEXT,
              metadata_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
            CREATE INDEX IF NOT EXISTS idx_tasks_created_at ON tasks(created_at);

            -- Task steps table: bounded execution plan items
            CREATE TABLE IF NOT EXISTS task_steps (
              id TEXT PRIMARY KEY,
              task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
              step_order INTEGER NOT NULL,
              description TEXT NOT NULL,
              tool_name TEXT NOT NULL,
              tool_arguments_json TEXT NOT NULL,
              status TEXT NOT NULL CHECK (
                status IN ('PENDING', 'EXECUTING', 'VERIFIED', 'FAILED', 'SKIPPED')
              ),
              retry_count INTEGER NOT NULL DEFAULT 0,
              max_retries INTEGER NOT NULL DEFAULT 2,
              created_at TEXT NOT NULL,
              completed_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_task_steps_task_id ON task_steps(task_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_task_steps_order ON task_steps(task_id, step_order);

            -- Tool executions table: raw execution logs from the sandbox
            CREATE TABLE IF NOT EXISTS tool_executions (
              id TEXT PRIMARY KEY,
              step_id TEXT NOT NULL REFERENCES task_steps(id) ON DELETE CASCADE,
              tool_name TEXT NOT NULL,
              input_json TEXT NOT NULL,
              output_json TEXT NOT NULL,
              exit_code INTEGER NOT NULL,
              duration_ms INTEGER NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_tool_executions_step_id ON tool_executions(step_id);

            -- Verifications table: tangible evidence records
            CREATE TABLE IF NOT EXISTS verifications (
              id TEXT PRIMARY KEY,
              step_id TEXT NOT NULL REFERENCES task_steps(id) ON DELETE CASCADE,
              check_type TEXT NOT NULL,
              passed INTEGER NOT NULL CHECK (passed IN (0, 1)),
              expected_value TEXT NOT NULL,
              actual_value TEXT NOT NULL,
              evidence_data_json TEXT NOT NULL,
              verified_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_verifications_step_id ON verifications(step_id);

            -- Human approval requests: permission gates for Tier 3/4 operations
            CREATE TABLE IF NOT EXISTS approval_requests (
              id TEXT PRIMARY KEY,
              task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
              step_id TEXT NOT NULL REFERENCES task_steps(id) ON DELETE CASCADE,
              risk_tier TEXT NOT NULL CHECK (
                risk_tier IN ('TIER_0', 'TIER_1', 'TIER_2', 'TIER_3', 'TIER_4')
              ),
              action_summary TEXT NOT NULL,
              target_resource TEXT NOT NULL,
              parameter_diff_json TEXT NOT NULL,
              approval_token TEXT NOT NULL UNIQUE,
              decision TEXT NOT NULL CHECK (
                decision IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')
              ),
              decided_by TEXT,
              decided_at TEXT,
              expires_at TEXT NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_approval_requests_task_id ON approval_requests(task_id);
            CREATE INDEX IF NOT EXISTS idx_approval_requests_token ON approval_requests(approval_token);

            -- Audit events table: immutable append-only event store
            CREATE TABLE IF NOT EXISTS audit_events (
              id TEXT PRIMARY KEY,
              task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
              event_type TEXT NOT NULL,
              actor TEXT NOT NULL CHECK (actor IN ('USER', 'AGENT', 'POLICY_ENGINE', 'SYSTEM')),
              details_json TEXT NOT NULL,
              payload_hash TEXT NOT NULL,
              timestamp TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_events_task_id ON audit_events(task_id);
            CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON audit_events(timestamp);

            -- Token usages table: token cost and spending metrics
            CREATE TABLE IF NOT EXISTS token_usages (
              id TEXT PRIMARY KEY,
              task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
              provider TEXT NOT NULL,
              model TEXT NOT NULL,
              prompt_tokens INTEGER NOT NULL,
              completion_tokens INTEGER NOT NULL,
              estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
              timestamp TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_token_usages_task_id ON token_usages(task_id);
          `);
        }
      },
      {
        version: '002_memory_subsystem',
        up: (db) => {
          db.exec(`
            -- Memories table: user-controlled long-term memory records
            CREATE TABLE IF NOT EXISTS memories (
              id TEXT PRIMARY KEY,
              category TEXT NOT NULL CHECK (
                category IN ('USER_PREFERENCE', 'PROJECT_FACT', 'LEARNED_PROCEDURE')
              ),
              scope_type TEXT NOT NULL CHECK (
                scope_type IN ('GLOBAL', 'WORKSPACE')
              ),
              scope_id TEXT NOT NULL,
              key TEXT NOT NULL,
              content TEXT NOT NULL,
              status TEXT NOT NULL CHECK (
                status IN ('ACTIVE', 'PENDING_APPROVAL', 'ARCHIVED')
              ),
              priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
              tags_json TEXT NOT NULL DEFAULT '[]',
              metadata_json TEXT NOT NULL DEFAULT '{}',
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              last_accessed_at TEXT,
              access_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_memories_scope ON memories(scope_type, scope_id, status);
            CREATE INDEX IF NOT EXISTS idx_memories_category ON memories(category, status);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_unique_active_key 
              ON memories(scope_type, scope_id, key) 
              WHERE status = 'ACTIVE';

            -- Memory task injections table: provenance tracking
            CREATE TABLE IF NOT EXISTS memory_task_injections (
              id TEXT PRIMARY KEY,
              task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
              memory_id TEXT REFERENCES memories(id) ON DELETE SET NULL,
              char_count INTEGER NOT NULL,
              estimated_tokens INTEGER NOT NULL,
              injected_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_memory_injections_task_id ON memory_task_injections(task_id);
            CREATE INDEX IF NOT EXISTS idx_memory_injections_memory_id ON memory_task_injections(memory_id);
          `);
        }
      },
      {
        version: '003_persistent_scheduler',
        up: (db) => {
          db.exec(`
            -- Schedules table: persistent one-time and recurring interval schedules
            CREATE TABLE IF NOT EXISTS schedules (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              goal TEXT NOT NULL,
              schedule_type TEXT NOT NULL CHECK (schedule_type IN ('ONE_TIME', 'INTERVAL')),
              status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'PAUSED', 'COMPLETED', 'CANCELLED')),
              run_at TEXT,
              interval_ms INTEGER CHECK (interval_ms IS NULL OR interval_ms >= 1000),
              missed_run_policy TEXT NOT NULL DEFAULT 'SKIP' CHECK (missed_run_policy IN ('SKIP', 'RUN_ONCE')),
              overlap_policy TEXT NOT NULL DEFAULT 'SKIP' CHECK (overlap_policy IN ('SKIP')),
              max_consecutive_failures INTEGER NOT NULL DEFAULT 3 CHECK (max_consecutive_failures >= 1),
              consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              created_by TEXT NOT NULL,
              metadata_json TEXT,
              next_run_at TEXT,
              last_run_at TEXT,
              last_task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
              paused_reason TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_schedules_status_next_run ON schedules(status, next_run_at);
            CREATE INDEX IF NOT EXISTS idx_schedules_scope ON schedules(scope_type, scope_id, status);

            -- Schedule occurrences table: durable occurrence identity & DB-enforced duplicate prevention
            CREATE TABLE IF NOT EXISTS schedule_occurrences (
              id TEXT PRIMARY KEY,
              schedule_id TEXT NOT NULL REFERENCES schedules(id) ON DELETE CASCADE,
              occurrence_key TEXT NOT NULL,
              scheduled_for TEXT NOT NULL,
              status TEXT NOT NULL CHECK (
                status IN (
                  'CLAIMED', 'TASK_CREATED', 'RUNNING', 'AWAITING_APPROVAL',
                  'SUCCEEDED', 'FAILED', 'CANCELLED', 'SKIPPED_OVERLAP', 'SKIPPED_MISSED'
                )
              ),
              task_id TEXT UNIQUE REFERENCES tasks(id) ON DELETE SET NULL,
              claimed_at TEXT NOT NULL,
              started_at TEXT,
              completed_at TEXT,
              error_summary TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              UNIQUE (schedule_id, occurrence_key)
            );

            CREATE INDEX IF NOT EXISTS idx_schedule_occurrences_schedule_status
              ON schedule_occurrences(schedule_id, status);
            CREATE INDEX IF NOT EXISTS idx_schedule_occurrences_status
              ON schedule_occurrences(status);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_schedule_occurrences_one_active
              ON schedule_occurrences(schedule_id)
              WHERE status IN ('CLAIMED', 'TASK_CREATED', 'RUNNING', 'AWAITING_APPROVAL');
          `);
        }
      },
      {
        version: '004_conversation_system',
        up: (db) => {
          db.exec(`
            -- Conversations table: persistent conversation sessions
            CREATE TABLE IF NOT EXISTS conversations (
              id TEXT PRIMARY KEY,
              title TEXT NOT NULL,
              status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'ARCHIVED')),
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              created_by TEXT NOT NULL,
              agent_id TEXT,
              metadata_json TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_conversations_scope ON conversations(scope_type, scope_id, status);
            CREATE INDEX IF NOT EXISTS idx_conversations_created_at ON conversations(created_at);
            CREATE INDEX IF NOT EXISTS idx_conversations_agent_id ON conversations(agent_id);

            -- Conversation messages table: chronological message store
            CREATE TABLE IF NOT EXISTS conversation_messages (
              id TEXT PRIMARY KEY,
              conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
              role TEXT NOT NULL CHECK (role IN ('system', 'user', 'assistant', 'tool')),
              content TEXT NOT NULL,
              name TEXT,
              tool_call_id TEXT,
              tool_calls_json TEXT,
              client_message_id TEXT,
              metadata_json TEXT,
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_conversation_messages_conv_created ON conversation_messages(conversation_id, created_at ASC);
            CREATE INDEX IF NOT EXISTS idx_conversation_messages_created_at ON conversation_messages(created_at);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_conversation_messages_client_id 
              ON conversation_messages(conversation_id, client_message_id) 
              WHERE client_message_id IS NOT NULL;
          `);
        }
      },
      {
        version: '005_memory_embeddings',
        up: (db) => {
          db.exec(`
            -- Memory embeddings table: persistent Float32 vector embeddings for memories
            CREATE TABLE IF NOT EXISTS memory_embeddings (
              id TEXT PRIMARY KEY,
              memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
              model_id TEXT NOT NULL,
              model_revision TEXT NOT NULL DEFAULT 'main',
              dimensions INTEGER NOT NULL CHECK (dimensions > 0),
              embedding BLOB NOT NULL,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              UNIQUE (memory_id, model_id, model_revision)
            );

            CREATE INDEX IF NOT EXISTS idx_memory_embeddings_memory_id ON memory_embeddings(memory_id);
            CREATE INDEX IF NOT EXISTS idx_memory_embeddings_model ON memory_embeddings(model_id, model_revision);
          `);
        }
      },
      {
        version: '006_embedding_jobs',
        up: (db) => {
          db.exec(`
            -- Embedding jobs queue: durable SQLite-backed queue for asynchronous embedding generation
            CREATE TABLE IF NOT EXISTS embedding_jobs (
              id TEXT PRIMARY KEY,
              memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              model_id TEXT NOT NULL,
              model_revision TEXT NOT NULL DEFAULT 'main',
              status TEXT NOT NULL CHECK (status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED')),
              attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
              max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
              scheduled_at TEXT NOT NULL,
              last_error TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_embedding_jobs_claim 
              ON embedding_jobs(status, scheduled_at, created_at);

            CREATE INDEX IF NOT EXISTS idx_embedding_jobs_memory 
              ON embedding_jobs(memory_id);

            CREATE UNIQUE INDEX IF NOT EXISTS idx_embedding_jobs_pending_unique 
              ON embedding_jobs(memory_id, model_id, model_revision) 
              WHERE status = 'PENDING';
          `);
        }
      },
      {
        version: '007_embedding_jobs_retention_index',
        up: (db) => {
          db.exec(`
            -- Retention maintenance index: partial index for fast, bounded terminal job pruning
            CREATE INDEX IF NOT EXISTS idx_embedding_jobs_retention 
              ON embedding_jobs (updated_at ASC, id ASC) 
              WHERE status IN ('COMPLETED', 'FAILED', 'CANCELLED');
          `);
        }
      },
      {
        version: '008_memory_supersession',
        disableForeignKeys: true,
        up: (db) => {
          db.exec(`
            -- Rebuild memories table to support supersession, version history, and lineage
            DROP TABLE IF EXISTS new_memories;

            CREATE TABLE new_memories (
              id TEXT PRIMARY KEY,
              category TEXT NOT NULL CHECK (
                category IN ('USER_PREFERENCE', 'PROJECT_FACT', 'LEARNED_PROCEDURE')
              ),
              scope_type TEXT NOT NULL CHECK (
                scope_type IN ('GLOBAL', 'WORKSPACE')
              ),
              scope_id TEXT NOT NULL,
              key TEXT NOT NULL,
              content TEXT NOT NULL,
              status TEXT NOT NULL CHECK (
                status IN ('ACTIVE', 'PENDING_APPROVAL', 'ARCHIVED', 'SUPERSEDED')
              ),
              priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
              tags_json TEXT NOT NULL DEFAULT '[]',
              metadata_json TEXT NOT NULL DEFAULT '{}',
              version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
              supersedes_id TEXT REFERENCES memories(id) ON DELETE SET NULL,
              superseded_by TEXT REFERENCES memories(id) ON DELETE SET NULL,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              last_accessed_at TEXT,
              access_count INTEGER NOT NULL DEFAULT 0
            );

            INSERT INTO new_memories (
              id, category, scope_type, scope_id, key, content, status,
              priority, tags_json, metadata_json, version, supersedes_id, superseded_by,
              created_at, updated_at, last_accessed_at, access_count
            )
            SELECT
              id, category, scope_type, scope_id, key, content, status,
              priority, tags_json, metadata_json, 1, NULL, NULL,
              created_at, updated_at, last_accessed_at, access_count
            FROM memories;

            DROP TABLE memories;
            ALTER TABLE new_memories RENAME TO memories;

            CREATE INDEX IF NOT EXISTS idx_memories_scope ON memories(scope_type, scope_id, status);
            CREATE INDEX IF NOT EXISTS idx_memories_category ON memories(category, status);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_unique_active_key
              ON memories(scope_type, scope_id, key)
              WHERE status = 'ACTIVE';
            CREATE INDEX IF NOT EXISTS idx_memories_supersedes_id ON memories(supersedes_id);
            CREATE INDEX IF NOT EXISTS idx_memories_superseded_by ON memories(superseded_by);
            CREATE INDEX IF NOT EXISTS idx_memories_history ON memories(scope_type, scope_id, key, version ASC);
          `);
        }
      },
      {
        version: '009_memory_evidence',
        up: (db) => {
          db.exec(`
            CREATE TABLE IF NOT EXISTS memory_evidence (
              id TEXT PRIMARY KEY,
              memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
              source_type TEXT NOT NULL CHECK (
                source_type IN ('WEB_RESEARCH', 'CODE_VERIFICATION', 'TOOL_EXECUTION', 'DOCUMENTATION', 'USER_ASSERTION')
              ),
              source_url TEXT,
              source_domain TEXT,
              source_title TEXT,
              snippet TEXT,
              snippet_hash TEXT NOT NULL,
              relationship TEXT NOT NULL CHECK (
                relationship IN ('SUPPORTS', 'CONTRADICTS', 'LIMITATION')
              ),
              task_id TEXT NOT NULL,
              agent_id TEXT NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_memory_evidence_memory_id ON memory_evidence(memory_id);
            CREATE INDEX IF NOT EXISTS idx_memory_evidence_domain ON memory_evidence(source_domain);
            CREATE INDEX IF NOT EXISTS idx_memory_evidence_hash ON memory_evidence(snippet_hash);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_evidence_dedup
              ON memory_evidence(memory_id, snippet_hash, relationship);
          `);
        }
      },
      {
        version: '010_memory_claims',
        up: (db) => {
          db.exec(`
            CREATE TABLE IF NOT EXISTS memory_claims (
              id TEXT PRIMARY KEY,
              memory_id TEXT REFERENCES memories(id) ON DELETE SET NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              original_text TEXT NOT NULL,
              canonical_text TEXT NOT NULL,
              claim_hash TEXT NOT NULL,
              subject TEXT,
              predicate TEXT,
              qualifier TEXT,
              task_id TEXT NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_memory_claims_scope ON memory_claims(scope_type, scope_id);
            CREATE INDEX IF NOT EXISTS idx_memory_claims_memory_id ON memory_claims(memory_id);
            CREATE INDEX IF NOT EXISTS idx_memory_claims_task_id ON memory_claims(task_id);
            CREATE INDEX IF NOT EXISTS idx_memory_claims_hash ON memory_claims(claim_hash);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_claims_scope_hash
              ON memory_claims(scope_type, scope_id, claim_hash);
          `);
        }
      },
      {
        version: '011_claim_evidence_verifications',
        up: (db) => {
          db.exec(`
            CREATE TABLE IF NOT EXISTS claim_evidence_verifications (
              id TEXT PRIMARY KEY,
              claim_id TEXT NOT NULL REFERENCES memory_claims(id) ON DELETE CASCADE,
              evidence_id TEXT NOT NULL REFERENCES memory_evidence(id) ON DELETE CASCADE,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              proposed_relationship TEXT NOT NULL CHECK (
                proposed_relationship IN ('SUPPORTS', 'CONTRADICTS', 'LIMITATION', 'INSUFFICIENT', 'AMBIGUOUS')
              ),
              verification_outcome TEXT NOT NULL CHECK (
                verification_outcome IN ('PROPOSED', 'INSUFFICIENT', 'AMBIGUOUS')
              ),
              verifier_id TEXT NOT NULL,
              verifier_version TEXT NOT NULL,
              prompt_policy_version TEXT NOT NULL,
              prompt_policy_hash TEXT NOT NULL,
              confidence REAL CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
              explanation TEXT NOT NULL,
              review_recommended INTEGER NOT NULL DEFAULT 0 CHECK (review_recommended IN (0, 1)),
              task_id TEXT,
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_cev_claim_id ON claim_evidence_verifications(claim_id);
            CREATE INDEX IF NOT EXISTS idx_cev_evidence_id ON claim_evidence_verifications(evidence_id);
            CREATE INDEX IF NOT EXISTS idx_cev_scope ON claim_evidence_verifications(scope_type, scope_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_cev_dedup
              ON claim_evidence_verifications(
                claim_id, evidence_id, verifier_id, verifier_version, prompt_policy_hash
              );
          `);
        }
      },
      {
        version: '012_claim_evidence_associations',
        up(database: DatabaseSync): void {
          database.exec(`
            CREATE TABLE IF NOT EXISTS memory_claim_links (
              memory_id TEXT NOT NULL,
              claim_id TEXT NOT NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              created_at TEXT NOT NULL,
              PRIMARY KEY (memory_id, claim_id),
              FOREIGN KEY (memory_id) REFERENCES memories(id) ON DELETE CASCADE,
              FOREIGN KEY (claim_id) REFERENCES memory_claims(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_mcl_claim_id ON memory_claim_links(claim_id);
            CREATE INDEX IF NOT EXISTS idx_mcl_scope ON memory_claim_links(scope_type, scope_id);

            INSERT OR IGNORE INTO memory_claim_links (memory_id, claim_id, scope_type, scope_id, created_at)
            SELECT c.memory_id, c.id, c.scope_type, c.scope_id, c.created_at
            FROM memory_claims c
            INNER JOIN memories m ON c.memory_id = m.id
            WHERE c.memory_id IS NOT NULL
              AND m.scope_type = c.scope_type
              AND m.scope_id = c.scope_id;

            CREATE TABLE IF NOT EXISTS claim_evidence_associations (
              id TEXT PRIMARY KEY,
              claim_id TEXT NOT NULL,
              evidence_id TEXT NOT NULL,
              memory_id TEXT NOT NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              relationship TEXT NOT NULL CHECK (relationship IN ('SUPPORTS', 'CONTRADICTS', 'LIMITATION')),
              created_at TEXT NOT NULL,
              FOREIGN KEY (claim_id) REFERENCES memory_claims(id) ON DELETE CASCADE,
              FOREIGN KEY (evidence_id) REFERENCES memory_evidence(id) ON DELETE CASCADE,
              FOREIGN KEY (memory_id) REFERENCES memories(id) ON DELETE CASCADE
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_cea_claim_evidence
              ON claim_evidence_associations(claim_id, evidence_id);
            CREATE INDEX IF NOT EXISTS idx_cea_memory_id ON claim_evidence_associations(memory_id);
            CREATE INDEX IF NOT EXISTS idx_cea_claim_id ON claim_evidence_associations(claim_id);
            CREATE INDEX IF NOT EXISTS idx_cea_evidence_id ON claim_evidence_associations(evidence_id);
            CREATE INDEX IF NOT EXISTS idx_cea_scope ON claim_evidence_associations(scope_type, scope_id);
          `);
        }
      },
      {
        version: '013_verification_lifecycle_integrity',
        up(database: DatabaseSync): void {
          database.exec(`
            ALTER TABLE memory_claim_links
              ADD COLUMN status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INVALIDATED'));
            ALTER TABLE memory_claim_links
              ADD COLUMN invalidated_at TEXT;
            ALTER TABLE memory_claim_links
              ADD COLUMN invalidation_reason TEXT;

            CREATE INDEX IF NOT EXISTS idx_mcl_memory_status
              ON memory_claim_links(memory_id, status);

            ALTER TABLE claim_evidence_associations
              ADD COLUMN status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INVALIDATED'));
            ALTER TABLE claim_evidence_associations
              ADD COLUMN invalidated_at TEXT;
            ALTER TABLE claim_evidence_associations
              ADD COLUMN invalidation_reason TEXT;

            DROP INDEX IF EXISTS idx_cea_claim_evidence;
            CREATE UNIQUE INDEX IF NOT EXISTS idx_cea_claim_evidence_active
              ON claim_evidence_associations(claim_id, evidence_id)
              WHERE status = 'ACTIVE';
            CREATE INDEX IF NOT EXISTS idx_cea_memory_status
              ON claim_evidence_associations(memory_id, status);

            ALTER TABLE claim_evidence_verifications
              ADD COLUMN status TEXT NOT NULL DEFAULT 'CURRENT' CHECK (status IN ('CURRENT', 'STALE'));
            ALTER TABLE claim_evidence_verifications
              ADD COLUMN stale_at TEXT;
            ALTER TABLE claim_evidence_verifications
              ADD COLUMN stale_reason TEXT;
            ALTER TABLE claim_evidence_verifications
              ADD COLUMN assumptions_hash TEXT NOT NULL DEFAULT '';
            ALTER TABLE claim_evidence_verifications
              ADD COLUMN assumptions_json TEXT NOT NULL DEFAULT '[]';

            DROP INDEX IF EXISTS idx_cev_dedup;
            CREATE UNIQUE INDEX IF NOT EXISTS idx_cev_dedup_current
              ON claim_evidence_verifications(
                claim_id,
                evidence_id,
                verifier_id,
                verifier_version,
                prompt_policy_hash,
                assumptions_hash
              )
              WHERE status = 'CURRENT';
            CREATE INDEX IF NOT EXISTS idx_cev_status
              ON claim_evidence_verifications(status);
          `);
        }
      },
      {
        version: '014_conflict_surfacing_indexes',
        up(database: DatabaseSync): void {
          database.exec(`
            CREATE INDEX IF NOT EXISTS idx_mcl_claim_scope_status
              ON memory_claim_links(claim_id, scope_type, scope_id, status, memory_id);
            CREATE INDEX IF NOT EXISTS idx_cea_claim_scope_status_rel
              ON claim_evidence_associations(claim_id, scope_type, scope_id, status, relationship, evidence_id, memory_id);
            CREATE INDEX IF NOT EXISTS idx_cea_scope_rel_status
              ON claim_evidence_associations(scope_type, scope_id, relationship, status, claim_id);
            CREATE INDEX IF NOT EXISTS idx_cev_claim_scope_status
              ON claim_evidence_verifications(
                claim_id,
                scope_type,
                scope_id,
                status,
                proposed_relationship,
                verification_outcome,
                assumptions_hash,
                evidence_id
              );
            CREATE INDEX IF NOT EXISTS idx_cev_claim_ev_scope_status
              ON claim_evidence_verifications(claim_id, evidence_id, scope_type, scope_id, status);
          `);
        }
      },
      {
        version: '015_phase5a_background_scheduling',
        disableForeignKeys: true,
        up(database: DatabaseSync): void {
          database.exec(`
            CREATE TABLE IF NOT EXISTS schedules_new (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              goal TEXT NOT NULL,
              schedule_type TEXT NOT NULL CHECK (schedule_type IN ('ONE_TIME', 'INTERVAL', 'CRON')),
              status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'PAUSED', 'COMPLETED', 'CANCELLED')),
              run_at TEXT,
              interval_ms INTEGER CHECK (interval_ms IS NULL OR interval_ms >= 1000),
              cron_expression TEXT,
              timezone TEXT NOT NULL DEFAULT 'UTC',
              priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
              job_kind TEXT NOT NULL DEFAULT 'AGENT_TASK' CHECK (job_kind IN ('AGENT_TASK', 'MEMORY_MAINTENANCE')),
              maintenance_config_json TEXT,
              max_retries INTEGER NOT NULL DEFAULT 0 CHECK (max_retries >= 0),
              retry_backoff_ms INTEGER NOT NULL DEFAULT 5000 CHECK (retry_backoff_ms >= 100),
              execution_timeout_ms INTEGER NOT NULL DEFAULT 300000 CHECK (execution_timeout_ms >= 100),
              require_approval INTEGER NOT NULL DEFAULT 0 CHECK (require_approval IN (0, 1)),
              owner_principal_id TEXT,
              missed_run_policy TEXT NOT NULL DEFAULT 'SKIP' CHECK (missed_run_policy IN ('SKIP', 'RUN_ONCE')),
              overlap_policy TEXT NOT NULL DEFAULT 'SKIP' CHECK (overlap_policy IN ('SKIP')),
              max_consecutive_failures INTEGER NOT NULL DEFAULT 3 CHECK (max_consecutive_failures >= 1),
              consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              created_by TEXT NOT NULL,
              metadata_json TEXT,
              next_run_at TEXT,
              last_run_at TEXT,
              last_task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
              paused_reason TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            INSERT INTO schedules_new (
              id, name, goal, schedule_type, status, run_at, interval_ms,
              missed_run_policy, overlap_policy, max_consecutive_failures, consecutive_failures,
              scope_type, scope_id, created_by, metadata_json, next_run_at, last_run_at,
              last_task_id, paused_reason, created_at, updated_at
            )
            SELECT
              id, name, goal, schedule_type, status, run_at, interval_ms,
              missed_run_policy, overlap_policy, max_consecutive_failures, consecutive_failures,
              scope_type, scope_id, created_by, metadata_json, next_run_at, last_run_at,
              last_task_id, paused_reason, created_at, updated_at
            FROM schedules;

            DROP TABLE schedules;
            ALTER TABLE schedules_new RENAME TO schedules;

            CREATE INDEX IF NOT EXISTS idx_schedules_status_next_run ON schedules(status, next_run_at);
            CREATE INDEX IF NOT EXISTS idx_schedules_due_priority ON schedules(status, next_run_at, priority DESC, id ASC);
            CREATE INDEX IF NOT EXISTS idx_schedules_scope ON schedules(scope_type, scope_id, status);

            CREATE TABLE IF NOT EXISTS background_jobs (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              job_kind TEXT NOT NULL CHECK (job_kind IN ('AGENT_TASK', 'MEMORY_MAINTENANCE')),
              goal TEXT NOT NULL,
              status TEXT NOT NULL CHECK (
                status IN ('PENDING', 'SCHEDULED', 'RUNNING', 'RETRYING', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELLED')
              ),
              priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
              schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
              occurrence_id TEXT REFERENCES schedule_occurrences(id) ON DELETE SET NULL,
              task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              created_by TEXT NOT NULL,
              owner_principal_id TEXT,
              caller_role TEXT NOT NULL DEFAULT 'AGENT' CHECK (caller_role IN ('ADMIN', 'MEMBER', 'VIEWER', 'SYSTEM', 'AGENT')),
              idempotency_key TEXT,
              timezone TEXT NOT NULL DEFAULT 'UTC',
              scheduled_for TEXT NOT NULL,
              next_attempt_at TEXT,
              started_at TEXT,
              completed_at TEXT,
              paused_reason TEXT,
              requires_approval INTEGER NOT NULL DEFAULT 0 CHECK (requires_approval IN (0, 1)),
              approval_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED' CHECK (
                approval_status IN ('NOT_REQUIRED', 'PENDING', 'APPROVED', 'REJECTED')
              ),
              approved_by TEXT,
              approved_at TEXT,
              attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
              max_retries INTEGER NOT NULL DEFAULT 3 CHECK (max_retries >= 0),
              base_retry_delay_ms INTEGER NOT NULL DEFAULT 1000 CHECK (base_retry_delay_ms >= 100),
              max_retry_delay_ms INTEGER NOT NULL DEFAULT 60000 CHECK (max_retry_delay_ms >= 100),
              execution_timeout_ms INTEGER NOT NULL DEFAULT 300000 CHECK (execution_timeout_ms >= 100),
              failure_category TEXT CHECK (
                failure_category IS NULL OR failure_category IN (
                  'TRANSIENT', 'TIMEOUT', 'RATE_LIMIT', 'CRASH_INTERRUPTED',
                  'APPROVAL_REJECTED', 'AUTHORIZATION', 'VALIDATION', 'PERMANENT'
                )
              ),
              last_error TEXT,
              dead_lettered INTEGER NOT NULL DEFAULT 0 CHECK (dead_lettered IN (0, 1)),
              dead_lettered_at TEXT,
              worker_id TEXT,
              payload_json TEXT,
              result_json TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_bg_jobs_dispatch
              ON background_jobs(status, next_attempt_at, priority DESC, created_at ASC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_scope_status
              ON background_jobs(scope_type, scope_id, status, priority DESC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_schedule
              ON background_jobs(schedule_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_dead_letter
              ON background_jobs(scope_type, scope_id, dead_lettered, created_at DESC);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_bg_jobs_idempotency
              ON background_jobs(scope_type, scope_id, idempotency_key)
              WHERE idempotency_key IS NOT NULL AND status != 'CANCELLED';

            CREATE TABLE IF NOT EXISTS background_job_executions (
              id TEXT PRIMARY KEY,
              job_id TEXT NOT NULL REFERENCES background_jobs(id) ON DELETE CASCADE,
              attempt_number INTEGER NOT NULL CHECK (attempt_number >= 1),
              worker_id TEXT NOT NULL,
              status TEXT NOT NULL CHECK (
                status IN ('RUNNING', 'SUCCEEDED', 'FAILED', 'TIMED_OUT', 'CANCELLED', 'AWAITING_APPROVAL')
              ),
              task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
              failure_category TEXT,
              error_summary TEXT,
              result_summary_json TEXT,
              started_at TEXT NOT NULL,
              completed_at TEXT,
              duration_ms INTEGER,
              created_at TEXT NOT NULL,
              UNIQUE (job_id, attempt_number)
            );

            CREATE INDEX IF NOT EXISTS idx_bg_job_exec_job
              ON background_job_executions(job_id, attempt_number ASC);

            CREATE TABLE IF NOT EXISTS memory_maintenance_reports (
              id TEXT PRIMARY KEY,
              job_id TEXT REFERENCES background_jobs(id) ON DELETE SET NULL,
              schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              requested_by TEXT NOT NULL,
              operations_json TEXT NOT NULL,
              status TEXT NOT NULL CHECK (status IN ('COMPLETED', 'PARTIAL', 'AWAITING_APPROVAL', 'FAILED')),
              summary_json TEXT NOT NULL,
              findings_json TEXT NOT NULL,
              recommendations_json TEXT NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_mmr_scope_created
              ON memory_maintenance_reports(scope_type, scope_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_mmr_job
              ON memory_maintenance_reports(job_id);
          `);
        }
      },
      {
        version: '016_phase5b_worker_leases_and_remediation',
        disableForeignKeys: true,
        up(database: DatabaseSync): void {
          database.exec(`
            CREATE TABLE IF NOT EXISTS background_jobs_new (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              job_kind TEXT NOT NULL CHECK (job_kind IN ('AGENT_TASK', 'MEMORY_MAINTENANCE', 'MEMORY_REMEDIATION')),
              goal TEXT NOT NULL,
              status TEXT NOT NULL CHECK (
                status IN ('PENDING', 'SCHEDULED', 'RUNNING', 'RETRYING', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELLED')
              ),
              priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
              schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
              occurrence_id TEXT REFERENCES schedule_occurrences(id) ON DELETE SET NULL,
              task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              created_by TEXT NOT NULL,
              owner_principal_id TEXT,
              caller_role TEXT NOT NULL DEFAULT 'AGENT' CHECK (caller_role IN ('ADMIN', 'MEMBER', 'VIEWER', 'SYSTEM', 'AGENT')),
              idempotency_key TEXT,
              timezone TEXT NOT NULL DEFAULT 'UTC',
              scheduled_for TEXT NOT NULL,
              next_attempt_at TEXT,
              started_at TEXT,
              completed_at TEXT,
              paused_reason TEXT,
              requires_approval INTEGER NOT NULL DEFAULT 0 CHECK (requires_approval IN (0, 1)),
              approval_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED' CHECK (
                approval_status IN ('NOT_REQUIRED', 'PENDING', 'APPROVED', 'REJECTED')
              ),
              approved_by TEXT,
              approved_at TEXT,
              attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
              max_retries INTEGER NOT NULL DEFAULT 3 CHECK (max_retries >= 0),
              base_retry_delay_ms INTEGER NOT NULL DEFAULT 1000 CHECK (base_retry_delay_ms >= 100),
              max_retry_delay_ms INTEGER NOT NULL DEFAULT 60000 CHECK (max_retry_delay_ms >= 100),
              execution_timeout_ms INTEGER NOT NULL DEFAULT 300000 CHECK (execution_timeout_ms >= 100),
              failure_category TEXT CHECK (
                failure_category IS NULL OR failure_category IN (
                  'TRANSIENT', 'TIMEOUT', 'RATE_LIMIT', 'CRASH_INTERRUPTED',
                  'APPROVAL_REJECTED', 'AUTHORIZATION', 'VALIDATION',
                  'LEASE_LOST', 'STALE_TARGET', 'STALE_EVIDENCE', 'PERMANENT'
                )
              ),
              last_error TEXT,
              dead_lettered INTEGER NOT NULL DEFAULT 0 CHECK (dead_lettered IN (0, 1)),
              dead_lettered_at TEXT,
              worker_id TEXT,
              lease_token TEXT,
              fencing_token INTEGER NOT NULL DEFAULT 0,
              lease_expires_at TEXT,
              lease_renewed_at TEXT,
              remediation_proposal_id TEXT,
              payload_json TEXT,
              result_json TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            INSERT INTO background_jobs_new (
              id, name, job_kind, goal, status, priority,
              schedule_id, occurrence_id, task_id,
              scope_type, scope_id, created_by, owner_principal_id, caller_role,
              idempotency_key, timezone, scheduled_for, next_attempt_at,
              started_at, completed_at, paused_reason,
              requires_approval, approval_status, approved_by, approved_at,
              attempt_count, max_retries, base_retry_delay_ms, max_retry_delay_ms, execution_timeout_ms,
              failure_category, last_error, dead_lettered, dead_lettered_at,
              worker_id, payload_json, result_json, created_at, updated_at
            )
            SELECT
              id, name, job_kind, goal, status, priority,
              schedule_id, occurrence_id, task_id,
              scope_type, scope_id, created_by, owner_principal_id, caller_role,
              idempotency_key, timezone, scheduled_for, next_attempt_at,
              started_at, completed_at, paused_reason,
              requires_approval, approval_status, approved_by, approved_at,
              attempt_count, max_retries, base_retry_delay_ms, max_retry_delay_ms, execution_timeout_ms,
              failure_category, last_error, dead_lettered, dead_lettered_at,
              worker_id, payload_json, result_json, created_at, updated_at
            FROM background_jobs;

            DROP TABLE background_jobs;
            ALTER TABLE background_jobs_new RENAME TO background_jobs;

            CREATE INDEX IF NOT EXISTS idx_bg_jobs_dispatch
              ON background_jobs(status, next_attempt_at, priority DESC, created_at ASC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_scope_status
              ON background_jobs(scope_type, scope_id, status, priority DESC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_schedule
              ON background_jobs(schedule_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_dead_letter
              ON background_jobs(scope_type, scope_id, dead_lettered, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_lease
              ON background_jobs(lease_token, lease_expires_at);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_bg_jobs_idempotency
              ON background_jobs(scope_type, scope_id, idempotency_key)
              WHERE idempotency_key IS NOT NULL AND status != 'CANCELLED';

            CREATE TABLE IF NOT EXISTS worker_lease_counters (
              resource_type TEXT NOT NULL CHECK (resource_type IN ('BACKGROUND_JOB', 'REMEDIATION', 'MAINTENANCE_SWEEP', 'CUSTOM')),
              resource_id TEXT NOT NULL,
              last_fencing_token INTEGER NOT NULL DEFAULT 0 CHECK (last_fencing_token >= 0),
              PRIMARY KEY (resource_type, resource_id)
            );

            CREATE TABLE IF NOT EXISTS worker_leases (
              id TEXT PRIMARY KEY,
              resource_type TEXT NOT NULL CHECK (resource_type IN ('BACKGROUND_JOB', 'REMEDIATION', 'MAINTENANCE_SWEEP', 'CUSTOM')),
              resource_id TEXT NOT NULL,
              worker_id TEXT NOT NULL,
              lease_token TEXT NOT NULL UNIQUE,
              fencing_token INTEGER NOT NULL CHECK (fencing_token >= 1),
              status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'EXPIRED', 'RELEASED')),
              lease_duration_ms INTEGER NOT NULL CHECK (lease_duration_ms >= 50),
              acquired_at TEXT NOT NULL,
              renewed_at TEXT NOT NULL,
              expires_at TEXT NOT NULL,
              released_at TEXT,
              metadata_json TEXT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_worker_leases_active_resource
              ON worker_leases(resource_type, resource_id)
              WHERE status = 'ACTIVE';
            CREATE INDEX IF NOT EXISTS idx_worker_leases_status_expires
              ON worker_leases(status, expires_at);
            CREATE INDEX IF NOT EXISTS idx_worker_leases_fencing
              ON worker_leases(resource_type, resource_id, fencing_token DESC);

            CREATE TABLE IF NOT EXISTS memory_remediation_proposals (
              id TEXT PRIMARY KEY,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              finding_type TEXT NOT NULL CHECK (
                finding_type IN (
                  'STALE_MEMORY', 'CONFLICTING_CLAIMS', 'EVIDENCE_UNSUPPORTED',
                  'INVALIDATED_VERIFICATION', 'REPEATED_VERIFICATION_FAILURES',
                  'LOW_CONFIDENCE', 'REVERIFICATION_REQUIRED'
                )
              ),
              action_type TEXT NOT NULL CHECK (
                action_type IN (
                  'REVERIFY_MEMORY', 'MARK_POTENTIALLY_STALE', 'PROPOSE_CORRECTION',
                  'PROPOSE_SUPERSEDE', 'PROPOSE_ARCHIVE', 'REQUEST_HUMAN_REVIEW'
                )
              ),
              status TEXT NOT NULL CHECK (
                status IN (
                  'DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED',
                  'EXECUTING', 'RETRYING', 'COMPLETED', 'REJECTED', 'EXPIRED', 'CANCELLED', 'FAILED'
                )
              ),
              target_memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
              target_key TEXT NOT NULL,
              target_status_at_proposal TEXT NOT NULL,
              target_version INTEGER NOT NULL,
              target_content_hash TEXT NOT NULL,
              claim_id TEXT,
              evidence_id TEXT,
              report_id TEXT REFERENCES memory_maintenance_reports(id) ON DELETE SET NULL,
              schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
              background_job_id TEXT REFERENCES background_jobs(id) ON DELETE SET NULL,
              dedup_key TEXT NOT NULL,
              reason TEXT NOT NULL,
              severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH')),
              action_payload_json TEXT NOT NULL DEFAULT '{}',
              evidence_snapshot_json TEXT NOT NULL,
              evidence_snapshot_hash TEXT NOT NULL,
              proposal_digest TEXT NOT NULL,
              requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (requires_approval IN (0, 1)),
              created_by TEXT NOT NULL,
              owner_principal_id TEXT,
              attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
              max_retries INTEGER NOT NULL DEFAULT 2 CHECK (max_retries >= 0),
              next_retry_at TEXT,
              last_error TEXT,
              failure_category TEXT,
              result_json TEXT,
              detected_at TEXT NOT NULL,
              proposed_at TEXT,
              expires_at TEXT NOT NULL,
              completed_at TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_remediation_active_dedup
              ON memory_remediation_proposals(scope_type, scope_id, target_memory_id, action_type, dedup_key)
              WHERE status IN ('DETECTED', 'PROPOSED', 'AWAITING_APPROVAL', 'APPROVED', 'EXECUTING', 'RETRYING');
            CREATE INDEX IF NOT EXISTS idx_remediation_scope_status
              ON memory_remediation_proposals(scope_type, scope_id, status, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_remediation_target
              ON memory_remediation_proposals(target_memory_id, status);

            CREATE TABLE IF NOT EXISTS remediation_approvals (
              id TEXT PRIMARY KEY,
              proposal_id TEXT NOT NULL UNIQUE REFERENCES memory_remediation_proposals(id) ON DELETE CASCADE,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              decision TEXT NOT NULL CHECK (decision IN ('APPROVED', 'REJECTED')),
              decided_by TEXT NOT NULL,
              decided_at TEXT NOT NULL,
              expires_at TEXT NOT NULL,
              bound_proposal_digest TEXT NOT NULL,
              bound_action_type TEXT NOT NULL,
              bound_target_memory_id TEXT NOT NULL,
              bound_target_version INTEGER NOT NULL,
              bound_target_content_hash TEXT NOT NULL,
              bound_evidence_snapshot_hash TEXT NOT NULL,
              approval_signature TEXT NOT NULL,
              reason TEXT,
              consumed_at TEXT,
              consumed_by_job_id TEXT
            );

            CREATE TABLE IF NOT EXISTS memory_remediation_events (
              id TEXT PRIMARY KEY,
              proposal_id TEXT NOT NULL REFERENCES memory_remediation_proposals(id) ON DELETE CASCADE,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              from_status TEXT,
              to_status TEXT NOT NULL,
              actor TEXT NOT NULL,
              reason TEXT,
              details_json TEXT NOT NULL DEFAULT '{}',
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_remediation_events_proposal
              ON memory_remediation_events(proposal_id, created_at ASC);
          `);
        }
      },
      {
        version: '017_phase5c_scheduled_remediation_and_policies',
        disableForeignKeys: true,
        up(database: DatabaseSync): void {
          database.exec(`
            CREATE TABLE IF NOT EXISTS schedules_p5c (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              goal TEXT NOT NULL,
              schedule_type TEXT NOT NULL CHECK (schedule_type IN ('ONE_TIME', 'INTERVAL', 'CRON')),
              status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'PAUSED', 'COMPLETED', 'CANCELLED')),
              run_at TEXT,
              interval_ms INTEGER CHECK (interval_ms IS NULL OR interval_ms >= 1000),
              cron_expression TEXT,
              timezone TEXT NOT NULL DEFAULT 'UTC',
              priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
              job_kind TEXT NOT NULL DEFAULT 'AGENT_TASK' CHECK (
                job_kind IN ('AGENT_TASK', 'MEMORY_MAINTENANCE', 'MEMORY_REMEDIATION', 'PROACTIVE_REMEDIATION_SCAN', 'REMEDIATION_MAINTENANCE')
              ),
              maintenance_config_json TEXT,
              max_retries INTEGER NOT NULL DEFAULT 0 CHECK (max_retries >= 0),
              retry_backoff_ms INTEGER NOT NULL DEFAULT 5000 CHECK (retry_backoff_ms >= 100),
              execution_timeout_ms INTEGER NOT NULL DEFAULT 300000 CHECK (execution_timeout_ms >= 100),
              require_approval INTEGER NOT NULL DEFAULT 0 CHECK (require_approval IN (0, 1)),
              owner_principal_id TEXT,
              missed_run_policy TEXT NOT NULL DEFAULT 'SKIP' CHECK (missed_run_policy IN ('SKIP', 'RUN_ONCE')),
              overlap_policy TEXT NOT NULL DEFAULT 'SKIP' CHECK (overlap_policy IN ('SKIP')),
              max_consecutive_failures INTEGER NOT NULL DEFAULT 3 CHECK (max_consecutive_failures >= 1),
              consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              created_by TEXT NOT NULL,
              metadata_json TEXT,
              next_run_at TEXT,
              last_run_at TEXT,
              last_task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
              paused_reason TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            INSERT INTO schedules_p5c (
              id, name, goal, schedule_type, status, run_at, interval_ms,
              cron_expression, timezone, priority, job_kind, maintenance_config_json,
              max_retries, retry_backoff_ms, execution_timeout_ms, require_approval, owner_principal_id,
              missed_run_policy, overlap_policy, max_consecutive_failures, consecutive_failures,
              scope_type, scope_id, created_by, metadata_json, next_run_at, last_run_at,
              last_task_id, paused_reason, created_at, updated_at
            )
            SELECT
              id, name, goal, schedule_type, status, run_at, interval_ms,
              cron_expression, timezone, priority, job_kind, maintenance_config_json,
              max_retries, retry_backoff_ms, execution_timeout_ms, require_approval, owner_principal_id,
              missed_run_policy, overlap_policy, max_consecutive_failures, consecutive_failures,
              scope_type, scope_id, created_by, metadata_json, next_run_at, last_run_at,
              last_task_id, paused_reason, created_at, updated_at
            FROM schedules;

            DROP TABLE schedules;
            ALTER TABLE schedules_p5c RENAME TO schedules;

            CREATE INDEX IF NOT EXISTS idx_schedules_status_next_run ON schedules(status, next_run_at);
            CREATE INDEX IF NOT EXISTS idx_schedules_due_priority ON schedules(status, next_run_at, priority DESC, id ASC);
            CREATE INDEX IF NOT EXISTS idx_schedules_scope ON schedules(scope_type, scope_id, status);

            CREATE TABLE IF NOT EXISTS background_jobs_p5c (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              job_kind TEXT NOT NULL CHECK (
                job_kind IN ('AGENT_TASK', 'MEMORY_MAINTENANCE', 'MEMORY_REMEDIATION', 'PROACTIVE_REMEDIATION_SCAN', 'REMEDIATION_MAINTENANCE')
              ),
              goal TEXT NOT NULL,
              status TEXT NOT NULL CHECK (
                status IN ('PENDING', 'SCHEDULED', 'RUNNING', 'RETRYING', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELLED')
              ),
              priority INTEGER NOT NULL DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
              schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
              occurrence_id TEXT REFERENCES schedule_occurrences(id) ON DELETE SET NULL,
              task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              created_by TEXT NOT NULL,
              owner_principal_id TEXT,
              caller_role TEXT NOT NULL DEFAULT 'AGENT' CHECK (caller_role IN ('ADMIN', 'MEMBER', 'VIEWER', 'SYSTEM', 'AGENT')),
              idempotency_key TEXT,
              timezone TEXT NOT NULL DEFAULT 'UTC',
              scheduled_for TEXT NOT NULL,
              next_attempt_at TEXT,
              started_at TEXT,
              completed_at TEXT,
              paused_reason TEXT,
              requires_approval INTEGER NOT NULL DEFAULT 0 CHECK (requires_approval IN (0, 1)),
              approval_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED' CHECK (
                approval_status IN ('NOT_REQUIRED', 'PENDING', 'APPROVED', 'REJECTED')
              ),
              approved_by TEXT,
              approved_at TEXT,
              attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
              max_retries INTEGER NOT NULL DEFAULT 3 CHECK (max_retries >= 0),
              base_retry_delay_ms INTEGER NOT NULL DEFAULT 1000 CHECK (base_retry_delay_ms >= 100),
              max_retry_delay_ms INTEGER NOT NULL DEFAULT 60000 CHECK (max_retry_delay_ms >= 100),
              execution_timeout_ms INTEGER NOT NULL DEFAULT 300000 CHECK (execution_timeout_ms >= 100),
              failure_category TEXT CHECK (
                failure_category IS NULL OR failure_category IN (
                  'TRANSIENT', 'TIMEOUT', 'RATE_LIMIT', 'CRASH_INTERRUPTED',
                  'APPROVAL_REJECTED', 'AUTHORIZATION', 'VALIDATION',
                  'LEASE_LOST', 'STALE_TARGET', 'STALE_EVIDENCE', 'PERMANENT'
                )
              ),
              last_error TEXT,
              dead_lettered INTEGER NOT NULL DEFAULT 0 CHECK (dead_lettered IN (0, 1)),
              dead_lettered_at TEXT,
              worker_id TEXT,
              lease_token TEXT,
              fencing_token INTEGER NOT NULL DEFAULT 0,
              lease_expires_at TEXT,
              lease_renewed_at TEXT,
              remediation_proposal_id TEXT,
              payload_json TEXT,
              result_json TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            INSERT INTO background_jobs_p5c (
              id, name, job_kind, goal, status, priority,
              schedule_id, occurrence_id, task_id,
              scope_type, scope_id, created_by, owner_principal_id, caller_role,
              idempotency_key, timezone, scheduled_for, next_attempt_at,
              started_at, completed_at, paused_reason,
              requires_approval, approval_status, approved_by, approved_at,
              attempt_count, max_retries, base_retry_delay_ms, max_retry_delay_ms, execution_timeout_ms,
              failure_category, last_error, dead_lettered, dead_lettered_at,
              worker_id, lease_token, fencing_token, lease_expires_at, lease_renewed_at,
              remediation_proposal_id, payload_json, result_json, created_at, updated_at
            )
            SELECT
              id, name, job_kind, goal, status, priority,
              schedule_id, occurrence_id, task_id,
              scope_type, scope_id, created_by, owner_principal_id, caller_role,
              idempotency_key, timezone, scheduled_for, next_attempt_at,
              started_at, completed_at, paused_reason,
              requires_approval, approval_status, approved_by, approved_at,
              attempt_count, max_retries, base_retry_delay_ms, max_retry_delay_ms, execution_timeout_ms,
              failure_category, last_error, dead_lettered, dead_lettered_at,
              worker_id, lease_token, fencing_token, lease_expires_at, lease_renewed_at,
              remediation_proposal_id, payload_json, result_json, created_at, updated_at
            FROM background_jobs;

            DROP TABLE background_jobs;
            ALTER TABLE background_jobs_p5c RENAME TO background_jobs;

            CREATE INDEX IF NOT EXISTS idx_bg_jobs_dispatch
              ON background_jobs(status, next_attempt_at, priority DESC, created_at ASC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_scope_status
              ON background_jobs(scope_type, scope_id, status, priority DESC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_schedule
              ON background_jobs(schedule_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_dead_letter
              ON background_jobs(scope_type, scope_id, dead_lettered, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_bg_jobs_lease
              ON background_jobs(lease_token, lease_expires_at);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_bg_jobs_idempotency
              ON background_jobs(scope_type, scope_id, idempotency_key)
              WHERE idempotency_key IS NOT NULL AND status != 'CANCELLED';

            CREATE TABLE IF NOT EXISTS proactive_scan_runs (
              id TEXT PRIMARY KEY,
              schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
              occurrence_id TEXT REFERENCES schedule_occurrences(id) ON DELETE SET NULL,
              background_job_id TEXT REFERENCES background_jobs(id) ON DELETE SET NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              trigger TEXT NOT NULL CHECK (trigger IN ('MANUAL', 'SCHEDULED')),
              status TEXT NOT NULL CHECK (status IN ('RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED')),
              requested_by TEXT NOT NULL,
              worker_id TEXT,
              fencing_token INTEGER,
              scanned_memories_count INTEGER NOT NULL DEFAULT 0 CHECK (scanned_memories_count >= 0),
              findings_count INTEGER NOT NULL DEFAULT 0 CHECK (findings_count >= 0),
              findings_by_category_json TEXT NOT NULL DEFAULT '{}',
              proposals_created_count INTEGER NOT NULL DEFAULT 0 CHECK (proposals_created_count >= 0),
              proposals_deduplicated_count INTEGER NOT NULL DEFAULT 0 CHECK (proposals_deduplicated_count >= 0),
              partial_failure_count INTEGER NOT NULL DEFAULT 0 CHECK (partial_failure_count >= 0),
              errors_json TEXT NOT NULL DEFAULT '[]',
              findings_json TEXT NOT NULL DEFAULT '[]',
              report_id TEXT REFERENCES memory_maintenance_reports(id) ON DELETE SET NULL,
              started_at TEXT NOT NULL,
              completed_at TEXT,
              duration_ms INTEGER,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scan_runs_scope_created
              ON proactive_scan_runs(scope_type, scope_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_scan_runs_schedule
              ON proactive_scan_runs(schedule_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_scan_runs_status
              ON proactive_scan_runs(scope_type, scope_id, status);

            ALTER TABLE memory_remediation_proposals
              ADD COLUMN scan_run_id TEXT REFERENCES proactive_scan_runs(id) ON DELETE SET NULL;

            CREATE INDEX IF NOT EXISTS idx_remediation_scan_run
              ON memory_remediation_proposals(scan_run_id);

            ALTER TABLE remediation_approvals
              ADD COLUMN expired_at TEXT;

            CREATE TABLE IF NOT EXISTS remediation_approval_policies (
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              approval_expiration_ms INTEGER NOT NULL CHECK (approval_expiration_ms >= 100),
              authorized_approver_roles_json TEXT NOT NULL,
              require_reason_on_approve INTEGER NOT NULL DEFAULT 0 CHECK (require_reason_on_approve IN (0, 1)),
              require_reason_on_reject INTEGER NOT NULL DEFAULT 0 CHECK (require_reason_on_reject IN (0, 1)),
              max_pending_proposals INTEGER NOT NULL DEFAULT 200 CHECK (max_pending_proposals >= 1),
              max_proposals_per_scan INTEGER NOT NULL DEFAULT 50 CHECK (max_proposals_per_scan >= 1),
              max_findings_per_scan INTEGER NOT NULL DEFAULT 100 CHECK (max_findings_per_scan >= 1),
              max_batch_approve_size INTEGER NOT NULL DEFAULT 25 CHECK (max_batch_approve_size >= 1),
              lease_cleanup_retention_ms INTEGER NOT NULL DEFAULT 86400000 CHECK (lease_cleanup_retention_ms >= 100),
              updated_by TEXT NOT NULL,
              reason TEXT,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              PRIMARY KEY (scope_type, scope_id)
            );

            CREATE TABLE IF NOT EXISTS remediation_policy_events (
              id TEXT PRIMARY KEY,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              changed_by TEXT NOT NULL,
              reason TEXT,
              previous_policy_json TEXT,
              new_policy_json TEXT NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_remed_policy_events_scope
              ON remediation_policy_events(scope_type, scope_id, created_at DESC);

            CREATE TABLE IF NOT EXISTS remediation_maintenance_runs (
              id TEXT PRIMARY KEY,
              schedule_id TEXT REFERENCES schedules(id) ON DELETE SET NULL,
              background_job_id TEXT REFERENCES background_jobs(id) ON DELETE SET NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              status TEXT NOT NULL CHECK (status IN ('COMPLETED', 'PARTIAL', 'FAILED')),
              worker_id TEXT,
              fencing_token INTEGER,
              expired_proposals_count INTEGER NOT NULL DEFAULT 0,
              expired_approvals_count INTEGER NOT NULL DEFAULT 0,
              abandoned_executions_recovered_count INTEGER NOT NULL DEFAULT 0,
              retried_jobs_count INTEGER NOT NULL DEFAULT 0,
              permanently_failed_jobs_count INTEGER NOT NULL DEFAULT 0,
              cleaned_leases_count INTEGER NOT NULL DEFAULT 0,
              errors_json TEXT NOT NULL DEFAULT '[]',
              started_at TEXT NOT NULL,
              completed_at TEXT NOT NULL,
              duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
              created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_remed_maint_scope_created
              ON remediation_maintenance_runs(scope_type, scope_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_remed_maint_schedule
              ON remediation_maintenance_runs(schedule_id, created_at DESC);
          `);
        }
      },
      {
        version: '018_phase5d_sse_event_journal',
        up(database: DatabaseSync): void {
          database.exec(`
            CREATE TABLE IF NOT EXISTS runtime_event_journal (
              seq INTEGER PRIMARY KEY AUTOINCREMENT,
              schema_version INTEGER NOT NULL DEFAULT 1,
              event_type TEXT NOT NULL,
              scope_type TEXT NOT NULL CHECK (scope_type IN ('GLOBAL', 'WORKSPACE')),
              scope_id TEXT NOT NULL,
              task_id TEXT,
              schedule_id TEXT,
              payload_json TEXT NOT NULL,
              timestamp TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_rej_scope_seq
              ON runtime_event_journal(scope_type, scope_id, seq ASC);
            CREATE INDEX IF NOT EXISTS idx_rej_timestamp
              ON runtime_event_journal(timestamp ASC);
            CREATE INDEX IF NOT EXISTS idx_rej_task_seq
              ON runtime_event_journal(task_id, seq ASC);
            CREATE INDEX IF NOT EXISTS idx_rej_schedule_seq
              ON runtime_event_journal(schedule_id, seq ASC);

            CREATE TABLE IF NOT EXISTS runtime_event_journal_meta (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );
          `);
        }
      }
    ];

    const checkStmt = this.db.prepare('SELECT version FROM schema_migrations WHERE version = ?');
    const recordStmt = this.db.prepare('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)');

    try {
      for (const migration of migrations) {
        const existing = checkStmt.get(migration.version);
        if (!existing) {
          const needsFkDisabled = Boolean(migration.disableForeignKeys);
          if (needsFkDisabled) {
            this.db.exec('PRAGMA foreign_keys = OFF;');
          }
          try {
            this.transaction(() => {
              migration.up(this.db);
              const violations = this.db.prepare('PRAGMA foreign_key_check;').all();
              if (violations.length > 0) {
                throw new DatabaseError(
                  `Foreign key check failed after migration ${migration.version}: ${JSON.stringify(violations)}`,
                  { version: migration.version, violations }
                );
              }
              recordStmt.run(migration.version, new Date().toISOString());
            });
          } finally {
            if (needsFkDisabled) {
              this.db.exec('PRAGMA foreign_keys = ON;');
            }
          }
        }
      }
    } finally {
      this.db.exec('PRAGMA foreign_keys = ON;');
    }
  }

  /**
   * Executes a callback within a transaction.
   * Supports nested transactions using SQLite savepoints.
   * Commits/releases on success, rolls back on error.
   * If rollback or savepoint cleanup fails, the connection is poisoned to prevent corrupt state.
   */
  public transaction<T>(callback: () => T): T {
    this.assertOpen();
    const depth = this.transactionDepth;
    const isTopLevel = depth === 0;
    const savepointName = `sp_${depth}`;

    if (isTopLevel) {
      this.db.exec('BEGIN IMMEDIATE;');
    } else {
      this.db.exec(`SAVEPOINT ${savepointName};`);
    }
    this.transactionDepth = depth + 1;

    try {
      const result = callback();
      if (this.isPoisoned) {
        throw this.fatalError ?? new DatabaseError('Cannot commit transaction: database connection is poisoned due to a fatal transaction failure.');
      }
      if (this.isClosed) {
        throw new DatabaseError('Cannot commit transaction on closed database connection.');
      }
      if (isTopLevel) {
        this.db.exec('COMMIT;');
      } else {
        this.db.exec(`RELEASE SAVEPOINT ${savepointName};`);
      }
      return result;
    } catch (callbackErr) {
      if (this.isPoisoned) {
        throw this.fatalError ?? callbackErr;
      }
      if (this.isClosed) {
        throw callbackErr;
      }
      try {
        if (isTopLevel) {
          this.db.exec('ROLLBACK;');
        } else {
          this.db.exec(`ROLLBACK TO SAVEPOINT ${savepointName};`);
          this.db.exec(`RELEASE SAVEPOINT ${savepointName};`);
        }
      } catch (cleanupErr) {
        const fatalError = new DatabaseError(
          `Fatal database rollback failure: ${cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr)}`,
          {
            cleanupError: cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr),
            originalError: callbackErr instanceof Error ? callbackErr.message : String(callbackErr)
          }
        );
        this.fatalError = fatalError;
        this.isPoisoned = true;
        try {
          this.db.close();
        } catch {
          // Ignore secondary close error during emergency close
        }
        this.isClosed = true;
        throw fatalError;
      }
      throw callbackErr;
    } finally {
      this.transactionDepth = depth;
    }
  }

  /**
   * Executes an async callback inside a SQLite transaction, supporting nested reentrant
   * AsyncLocalStorage savepoints while serializing concurrent top-level async transactions.
   */
  public async transactionAsync<T>(callback: () => Promise<T>): Promise<T> {
    if (this.asyncTxStorage.getStore()) {
      return this.runAsyncTxInternal(callback);
    }

    let release!: () => void;
    const prev = this.asyncTxQueue;
    this.asyncTxQueue = new Promise<void>((resolve) => {
      release = resolve;
    });

    await prev;
    try {
      return await this.asyncTxStorage.run(true, () => this.runAsyncTxInternal(callback));
    } finally {
      release();
    }
  }

  private async runAsyncTxInternal<T>(callback: () => Promise<T>): Promise<T> {
    this.assertOpen();
    const depth = this.transactionDepth;
    const isTopLevel = depth === 0;
    const savepointName = `sp_${depth}`;

    if (isTopLevel) {
      this.db.exec('BEGIN IMMEDIATE;');
    } else {
      this.db.exec(`SAVEPOINT ${savepointName};`);
    }
    this.transactionDepth = depth + 1;

    try {
      const result = await callback();
      if (this.isPoisoned) {
        throw this.fatalError ?? new DatabaseError('Cannot commit transaction: database connection is poisoned due to a fatal transaction failure.');
      }
      if (this.isClosed) {
        throw new DatabaseError('Cannot commit transaction on closed database connection.');
      }
      if (isTopLevel) {
        this.db.exec('COMMIT;');
      } else {
        this.db.exec(`RELEASE SAVEPOINT ${savepointName};`);
      }
      return result;
    } catch (callbackErr) {
      if (this.isPoisoned) {
        throw this.fatalError ?? callbackErr;
      }
      if (this.isClosed) {
        throw callbackErr;
      }
      try {
        if (isTopLevel) {
          this.db.exec('ROLLBACK;');
        } else {
          this.db.exec(`ROLLBACK TO SAVEPOINT ${savepointName};`);
          this.db.exec(`RELEASE SAVEPOINT ${savepointName};`);
        }
      } catch (cleanupErr) {
        const fatalError = new DatabaseError(
          `Fatal database rollback failure: ${cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr)}`,
          {
            cleanupError: cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr),
            originalError: callbackErr instanceof Error ? callbackErr.message : String(callbackErr)
          }
        );
        this.fatalError = fatalError;
        this.isPoisoned = true;
        try {
          this.db.close();
        } catch {
          // Ignore secondary close error
        }
        this.isClosed = true;
        throw fatalError;
      }
      throw callbackErr;
    } finally {
      this.transactionDepth = depth;
    }
  }

  /**
   * Executes raw SQL commands (DDL or multi-statements).
   */
  public exec(sql: string): void {
    this.assertOpen();
    this.db.exec(sql);
  }

  /**
   * Prepares a parameterized SQL statement.
   */
  public prepare(sql: string): StatementSync {
    this.assertOpen();
    return this.db.prepare(sql);
  }

  /**
   * Closes the database connection cleanly.
   */
  public close(): void {
    if (!this.isClosed) {
      try {
        this.db.close();
      } finally {
        this.isClosed = true;
      }
    }
  }

  public get isOpen(): boolean {
    return !this.isClosed && !this.isPoisoned;
  }

  public get poisoned(): boolean {
    return this.isPoisoned;
  }

  public get currentTransactionDepth(): number {
    return this.transactionDepth;
  }

  /**
   * Enables or disables SQLite foreign_keys enforcement on this connection.
   * Used exclusively in Stage-1 hybrid PostgreSQL mode after SQLite migrations complete
   * because tasks/steps live in PostgreSQL while legacy SQLite tables retain FK clauses.
   */
  public setForeignKeysEnabled(enabled: boolean): void {
    this.assertOpen();
    this.db.exec(`PRAGMA foreign_keys = ${enabled ? 'ON' : 'OFF'};`);
  }

  private assertOpen(): void {
    if (this.isPoisoned) {
      throw new DatabaseError('Cannot execute operation: database connection is poisoned due to a fatal transaction failure.');
    }
    if (this.isClosed) {
      throw new DatabaseError('Cannot execute operation on closed database connection.');
    }
  }
}
