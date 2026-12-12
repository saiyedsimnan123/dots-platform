/**
 * Next-Generation Dots AI Platform - Operational Application Runtime (Phase 8C)
 *
 * Architectural Mandate:
 * Single composition root wiring storage, security, model gateway, tool sandbox,
 * coordinator, memory, scheduler, event bus, and structured logging into an
 * operational local backend with strict scope isolation and role enforcement.
 */

import type {
  ApprovalDecision,
  ApprovalRequest,
  AuditEvent,
  BackgroundJob,
  BackgroundJobApprovalStatus,
  BackgroundJobExecution,
  BackgroundJobKind,
  BackgroundJobStatus,
  BatchApproveRemediationInput,
  BatchApproveRemediationResult,
  BusinessTaskResultView,
  CallerContext,
  Conversation,
  ConversationMessage,
  ConversationMessageRole,
  ConversationResponse,
  ConversationStatus,
  CreateBackgroundJobInput,
  CreateConversationInput,
  CreateRemediationProposalInput,
  CreateScheduleInput,
  ListBackgroundJobsFilter,
  ListBusinessTasksFilter,
  ListConversationsFilter,
  ListMaintenanceReportsFilter,
  ListMessagesFilter,
  ListProactiveScanRunsFilter,
  ListRemediationMaintenanceRunsFilter,
  ListRemediationsFilter,
  ListSchedulesFilter,
  ListWorkerLeasesFilter,
  MemoryMaintenanceReport,
  ProactiveMonitorOptions,
  ProactiveMonitorResult,
  ProactiveScanRun,
  PublicApprovalView,
  PublicTaskView,
  RemediationApprovalPolicy,
  RemediationApprovalRecord,
  RemediationHistoryEvent,
  RemediationMaintenanceConfig,
  RemediationMaintenanceRun,
  RemediationMetricsSummary,
  RemediationPolicyEvent,
  RemediationProposal,
  Schedule,
  ScheduleOccurrence,
  ScopeIdentifier,
  SendConversationMessageInput,
  SubmitBusinessTaskInput,
  Task,
  TaskDetailsView,
  TaskStatus,
  TaskStep,
  UpdateConversationInput,
  UpdateRemediationPolicyInput,
  UpdateScheduleInput,
  WorkerLease
} from '../domain/types.ts';
import {
  EventCursorExpiredError,
  EventCursorUnknownError,
  SecurityViolationError,
  TaskNotFoundError,
  ValidationError
} from '../domain/errors.ts';
import { TaskStateMachine } from '../domain/state-machine.ts';
import { DatabaseManager } from '../storage/db.ts';
import { PostgresDatabaseManager } from '../storage/postgres-database.ts';
import { TaskRepository } from '../storage/task-repository.ts';
import { AuditRepository } from '../storage/audit-repository.ts';
import { MemoryRepository } from '../storage/memory-repository.ts';
import { ScheduleRepository } from '../storage/schedule-repository.ts';
import { SqliteLeaseAdapter, WorkerLeaseRepository } from '../storage/worker-lease-repository.ts';
import type { DistributedLeaseAdapter } from '../storage/lease-adapter.ts';
import {
  PostgresLeaseAdapter,
  type PostgresQueryExecutor
} from '../storage/postgres-lease-adapter.ts';
import {
  EventJournalRepository,
  parseEventCursor,
  type EventJournalStats,
  type PersistedJournalEvent,
  type ReplayCursorCheck
} from '../storage/event-journal-repository.ts';
import { BackgroundJobRepository } from '../storage/background-job-repository.ts';
import { RemediationRepository } from '../storage/remediation-repository.ts';
import { MemoryMaintenanceService } from '../memory/memory-maintenance-service.ts';
import { MemoryRemediationService } from '../memory/memory-remediation-service.ts';
import { BackgroundAgentOrchestrator } from '../scheduler/background-orchestrator.ts';
import { ConversationRepository } from '../storage/conversation-repository.ts';
import { ConversationService } from '../conversation/conversation-service.ts';
import { TaskWorkflowService } from '../tasks/task-workflow-service.ts';
import { CrashRecoveryEngine } from '../storage/recovery.ts';
import type { IModelProvider } from '../model/types.ts';
import { MockModelProvider } from '../model/mock-provider.ts';
import { GeminiProvider } from '../model/gemini-provider.ts';
import { TokenBudgetTracker, type TaskUsageSummary } from '../model/budget-tracker.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';
import { ToolRegistry } from '../tools/registry.ts';
import { standardTools } from '../tools/sandbox-tools.ts';
import type { RegisteredTool } from '../tools/types.ts';
import {
  createConfiguredWebSearchProvider,
  setWebSearchProvider,
  type IWebSearchProvider
} from '../tools/web-tools.ts';
import { PolicyEngine } from '../security/policy-engine.ts';
import { ApprovalBroker } from '../security/approval-broker.ts';
import { HostMemoryAuthority } from '../security/host-authority.ts';
import type { AuthenticatedPrincipal, MemoryAuthorizer } from '../security/memory-authorizer.ts';
import { TokenIdentityProvider } from '../security/token-identity-provider.ts';
import { VerificationEngine } from '../verification/verifier.ts';
import { MemoryService } from '../memory/memory-service.ts';
import {
  EvidenceVerificationEngine,
  checkModelProviderVerificationReadiness,
  sanitizeVerificationHealthMessage
} from '../memory/evidence-verifier.ts';
import { TaskCoordinator } from '../orchestrator/coordinator.ts';
import { AgentRegistry, ResearchAgent, AnalyticsAgent, DeveloperAgent, type AgentMetadata } from '../agents/index.ts';
import { TaskScheduler } from '../scheduler/task-scheduler.ts';
import { RuntimeEventBus } from './event-bus.ts';
import { OperationalLogger } from './logger.ts';
import { MemoryEmbeddingRepository } from '../storage/memory-embedding-repository.ts';
import { EmbeddingJobRepository } from '../storage/embedding-job-repository.ts';
import type { IEmbeddingProvider } from '../memory/embedding-types.ts';
import { EmbeddingLifecycleManager } from '../memory/embedding-lifecycle-manager.ts';
import { LocalEmbeddingProvider } from '../memory/local-embedding-provider.ts';
import { DeterministicMockEmbeddingProvider } from '../memory/mock-embedding-provider.ts';
import {
  loadRuntimeConfig,
  type ConfiguredWebSearchProviderMode,
  type ConfiguredEmbeddingProviderMode,
  type DotsRuntimeConfig,
  type LoadRuntimeConfigOverrides
} from './config.ts';

const SYSTEM_SCHEDULER_TASK_ID = '__system_scheduler__';
const SENSITIVE_KEY_PATTERN = /(?:token|secret|password|passphrase|passwd|apikey|api_key|privatekey|authorization|credential|_scopeAttestation|_proof)/i;

export type {
  PublicApprovalView,
  PublicTaskView,
  TaskDetailsView
} from '../domain/types.ts';

export interface AuthenticatedSession {
  readonly caller: CallerContext;
  readonly principal: AuthenticatedPrincipal;
}

export interface PublicConversationView {
  readonly id: string;
  readonly title: string;
  readonly status: ConversationStatus;
  readonly scope: ScopeIdentifier;
  readonly createdBy: string;
  readonly agentId: string | null;
  readonly metadata: Record<string, unknown>;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface PublicMessageView {
  readonly id: string;
  readonly conversationId: string;
  readonly role: ConversationMessageRole;
  readonly content: string;
  readonly name?: string | null;
  readonly clientMessageId?: string | null;
  readonly metadata?: Record<string, unknown>;
  readonly createdAt: string;
}

export function toPublicConversationView(c: Conversation): PublicConversationView {
  return {
    id: c.id,
    title: defaultSecretScrubber.scrub(c.title),
    status: c.status,
    scope: { scopeType: c.scopeType, scopeId: c.scopeId },
    createdBy: c.createdBy,
    agentId: c.agentId,
    metadata: scrubPublicData(safeJsonParse(c.metadataJson)) as Record<string, unknown>,
    createdAt: c.createdAt,
    updatedAt: c.updatedAt
  };
}

export function toPublicMessageView(m: ConversationMessage): PublicMessageView {
  return {
    id: m.id,
    conversationId: m.conversationId,
    role: m.role,
    content: defaultSecretScrubber.scrub(m.content),
    ...(m.name ? { name: defaultSecretScrubber.scrub(m.name) } : {}),
    ...(m.clientMessageId ? { clientMessageId: m.clientMessageId } : {}),
    metadata: scrubPublicData(safeJsonParse(m.metadataJson ?? null)) as Record<string, unknown>,
    createdAt: m.createdAt
  };
}

export interface EvidenceVerificationRuntimeStatus {
  readonly enabled: boolean;
  readonly status: 'disabled' | 'configured' | 'unavailable';
  readonly configured: boolean;
  readonly liveCheckPerformed: false;
  readonly provider?: string;
  readonly modelId?: string;
  readonly reason?: string;
}

export interface DotsRuntimeOptions extends Omit<LoadRuntimeConfigOverrides, 'webSearchProvider' | 'embeddingProvider'> {
  readonly modelProvider?: IModelProvider;
  readonly evidenceVerifier?: EvidenceVerificationEngine;
  readonly webSearchProvider?: IWebSearchProvider | ConfiguredWebSearchProviderMode;
  readonly embeddingProvider?: IEmbeddingProvider | ConfiguredEmbeddingProviderMode;
  readonly lifecycleManager?: EmbeddingLifecycleManager;
  readonly logger?: OperationalLogger;
  readonly eventBus?: RuntimeEventBus;
  readonly agentRegistry?: AgentRegistry;
  readonly leaseAdapter?: DistributedLeaseAdapter;
  readonly postgresExecutor?: PostgresQueryExecutor;
}

export function scrubPublicData(value: unknown, depth: number = 0): unknown {
  if (depth > 8) {
    return '[TRUNCATED]';
  }
  if (typeof value === 'string') {
    return defaultSecretScrubber.scrub(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubPublicData(item, depth + 1));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (
        k === '_scopeAttestation' ||
        k === '_proof' ||
        k === 'approvalToken' ||
        k === 'leaseToken' ||
        k === 'approvalSignature'
      ) {
        continue;
      }
      if (k === 'fencingToken') {
        out[k] = v;
      } else if (SENSITIVE_KEY_PATTERN.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = scrubPublicData(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

function safeJsonParse(raw: string | null): Record<string, unknown> {
  if (!raw) {
    return {};
  }
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

export class DotsRuntime {
  public readonly config: DotsRuntimeConfig;
  public readonly logger: OperationalLogger;
  public readonly eventBus: RuntimeEventBus;
  public readonly db: DatabaseManager;
  public readonly postgresDb: PostgresDatabaseManager | null;
  public readonly taskRepo: TaskRepository;
  public readonly auditRepo: AuditRepository;
  public readonly memoryRepo: MemoryRepository;
  public readonly scheduleRepo: ScheduleRepository;
  public readonly workerLeaseRepo: WorkerLeaseRepository;
  public readonly leaseAdapter: DistributedLeaseAdapter;
  public readonly eventJournalRepo: EventJournalRepository;
  public readonly backgroundJobRepo: BackgroundJobRepository;
  public readonly remediationRepo: RemediationRepository;
  public readonly memoryMaintenance: MemoryMaintenanceService;
  public readonly memoryRemediation: MemoryRemediationService;
  public readonly backgroundOrchestrator: BackgroundAgentOrchestrator;
  public readonly embeddingRepo: MemoryEmbeddingRepository;
  public readonly embeddingJobRepo: EmbeddingJobRepository;
  public readonly embeddingProvider: IEmbeddingProvider | null;
  public readonly lifecycleManager: EmbeddingLifecycleManager | null;
  public readonly identityProvider: TokenIdentityProvider;
  public readonly authorizer: MemoryAuthorizer;
  public readonly memoryService: MemoryService;
  public readonly evidenceVerifier: EvidenceVerificationEngine | null;
  public readonly toolRegistry: ToolRegistry;
  public readonly policyEngine: PolicyEngine;
  public readonly approvalBroker: ApprovalBroker;
  public readonly verifier: VerificationEngine;
  public readonly budgetTracker: TokenBudgetTracker;
  public readonly modelProvider: IModelProvider;
  public readonly agentRegistry: AgentRegistry;
  public readonly coordinator: TaskCoordinator;
  public readonly crashRecovery: CrashRecoveryEngine;
  public readonly scheduler: TaskScheduler;
  public readonly conversationRepo: ConversationRepository;
  public readonly conversationService: ConversationService;
  public readonly taskWorkflow: TaskWorkflowService;
  public readonly webSearchProvider: IWebSearchProvider | null;

  private readonly hostAuthority: HostMemoryAuthority;
  private readonly initialEvidenceVerificationStatus: EvidenceVerificationRuntimeStatus;
  private readonly startedAtMs: number = Date.now();
  private eventPruneTimer: ReturnType<typeof setInterval> | null = null;
  private started: boolean = false;
  private stopped: boolean = false;

  constructor(options: DotsRuntimeOptions = {}) {
    const {
      webSearchProvider: searchOverride,
      embeddingProvider: embeddingOverride,
      lifecycleManager: customLifecycleManager,
      leaseAdapter: customLeaseAdapter,
      postgresExecutor: customPostgresExecutor,
      ...configOverrides
    } = options;
    const searchMode =
      typeof searchOverride === 'string'
        ? (searchOverride as ConfiguredWebSearchProviderMode)
        : undefined;
    const embeddingMode =
      typeof embeddingOverride === 'string'
        ? (embeddingOverride as ConfiguredEmbeddingProviderMode)
        : undefined;
    this.config = loadRuntimeConfig({
      ...configOverrides,
      ...(searchMode ? { webSearchProvider: searchMode } : {}),
      ...(embeddingMode ? { embeddingProvider: embeddingMode } : {})
    });
    this.logger =
      options.logger ??
      new OperationalLogger({
        minLevel: this.config.logLevel,
        silent: this.config.silentLogs
      });
    this.eventBus = options.eventBus ?? new RuntimeEventBus();

    this.db = new DatabaseManager(this.config.dbPath);
    this.workerLeaseRepo = new WorkerLeaseRepository(this.db);

    if (this.config.storageBackend === 'postgres') {
      if (this.config.leaseBackend !== 'postgres') {
        throw new ValidationError(
          "Incompatible backend configuration: storageBackend='postgres' requires leaseBackend='postgres'."
        );
      }
      this.postgresDb = new PostgresDatabaseManager({
        connectionString: this.config.postgresUrl,
        executor: customPostgresExecutor,
        poolMax: this.config.postgresPoolMax,
        idleTimeoutMs: this.config.postgresIdleTimeoutMs,
        connectionTimeoutMs: this.config.postgresConnectionTimeoutMs,
        ssl: this.config.postgresSsl
      });
      this.leaseAdapter = customLeaseAdapter ?? new PostgresLeaseAdapter(this.postgresDb);
      this.auditRepo = new AuditRepository(null, this.postgresDb);
      this.eventJournalRepo = new EventJournalRepository(null, this.postgresDb);
      this.taskRepo = new TaskRepository(null, this.postgresDb);
      this.backgroundJobRepo = new BackgroundJobRepository(
        null,
        null,
        this.leaseAdapter,
        this.postgresDb
      );
      this.scheduleRepo = new ScheduleRepository(null, this.postgresDb);
      this.memoryRepo = new MemoryRepository(null, this.postgresDb);
      this.embeddingRepo = new MemoryEmbeddingRepository(null, this.postgresDb);
      this.embeddingJobRepo = new EmbeddingJobRepository(null, this.postgresDb);
      this.remediationRepo = new RemediationRepository(null, this.config.hostSecret, this.postgresDb);
      this.budgetTracker = new TokenBudgetTracker({
        postgresDb: this.postgresDb,
        maxCostPerTaskUsd: this.config.maxTaskBudgetUsd
      });
      this.conversationRepo = new ConversationRepository(null, this.postgresDb);
    } else {
      this.postgresDb = null;
      this.auditRepo = new AuditRepository(this.db);
      this.eventJournalRepo = new EventJournalRepository(this.db);
      this.taskRepo = new TaskRepository(this.db);
      if (customLeaseAdapter) {
        this.leaseAdapter = customLeaseAdapter;
      } else if (this.config.leaseBackend === 'postgres') {
        if (!customPostgresExecutor) {
          throw new ValidationError(
            "Configured leaseBackend='postgres' requires options.leaseAdapter or options.postgresExecutor because no built-in PostgreSQL client driver is bundled."
          );
        }
        this.leaseAdapter = new PostgresLeaseAdapter(customPostgresExecutor);
      } else {
        this.leaseAdapter = new SqliteLeaseAdapter(this.workerLeaseRepo);
      }
      this.backgroundJobRepo = new BackgroundJobRepository(
        this.db,
        this.workerLeaseRepo,
        this.leaseAdapter
      );
      this.scheduleRepo = new ScheduleRepository(this.db);
      this.memoryRepo = new MemoryRepository(this.db);
      this.embeddingRepo = new MemoryEmbeddingRepository(this.db);
      this.embeddingJobRepo = new EmbeddingJobRepository(this.db);
      this.remediationRepo = new RemediationRepository(this.db, this.config.hostSecret);
      this.budgetTracker = new TokenBudgetTracker({
        db: this.db,
        maxCostPerTaskUsd: this.config.maxTaskBudgetUsd
      });
      this.conversationRepo = new ConversationRepository(this.db);
    }
    this.eventBus.attachJournal(this.eventJournalRepo, this.logger);

    if (embeddingOverride && typeof embeddingOverride === 'object') {
      this.embeddingProvider = embeddingOverride;
    } else if (this.config.embeddingProvider === 'local') {
      this.embeddingProvider = new LocalEmbeddingProvider({
        modelId: this.config.embeddingModelId,
        modelRevision: this.config.embeddingModelRevision,
        dimensions: this.config.embeddingDimensions,
        localModelPath: this.config.embeddingLocalModelPath,
        allowRemoteModels: false
      });
    } else if (this.config.embeddingProvider === 'mock') {
      this.embeddingProvider = new DeterministicMockEmbeddingProvider({
        modelId: this.config.embeddingModelId,
        modelRevision: this.config.embeddingModelRevision,
        dimensions: this.config.embeddingDimensions
      });
    } else {
      this.embeddingProvider = null;
    }

    if (customLifecycleManager) {
      this.lifecycleManager = customLifecycleManager;
    } else if (this.embeddingProvider) {
      this.lifecycleManager = new EmbeddingLifecycleManager({
        ...(this.postgresDb ? { postgresDb: this.postgresDb } : { db: this.db }),
        jobRepo: this.embeddingJobRepo,
        memoryRepo: this.memoryRepo,
        embeddingRepo: this.embeddingRepo,
        provider: this.embeddingProvider,
        auditRepo: this.auditRepo,
        pollIntervalMs: this.config.embeddingPollIntervalMs,
        retentionMs: this.config.embeddingJobRetentionMs,
        maintenanceIntervalMs: this.config.embeddingJobMaintenanceIntervalMs,
        maxPruneBatchSize: this.config.embeddingJobPruneBatchSize,
        logger: this.logger,
        autoStart: false
      });
    } else {
      this.lifecycleManager = null;
    }

    this.identityProvider = new TokenIdentityProvider(this.config.tokens);
    this.hostAuthority = new HostMemoryAuthority({
      hostSecret: this.config.hostSecret,
      taskRepo: this.taskRepo,
      identityProvider: this.identityProvider
    });
    this.authorizer = this.hostAuthority.authorizer;

    this.memoryService = new MemoryService({
      memoryRepo: this.memoryRepo,
      auditRepo: this.auditRepo,
      taskRepo: this.taskRepo,
      authorizer: this.authorizer,
      hostAuthority: this.hostAuthority,
      embeddingRepo: this.embeddingRepo,
      embeddingJobRepo: this.embeddingJobRepo,
      embeddingProvider: this.embeddingProvider ?? undefined,
      lifecycleManager: this.lifecycleManager ?? undefined,
      minSemanticConfidence: this.config.embeddingMinSemanticConfidence
    });

    this.toolRegistry = new ToolRegistry();
    for (const tool of standardTools) {
      this.toolRegistry.register(tool);
    }

    this.policyEngine = new PolicyEngine({
      workspaceRoot: this.config.workspaceRoot,
      autoApproveTier2: this.config.autoApproveTier2,
      autoApproveTier3: this.config.autoApproveTier3
    });
    this.approvalBroker = new ApprovalBroker(this.taskRepo, this.auditRepo);
    this.verifier = new VerificationEngine();

    this.modelProvider =
      options.modelProvider ??
      (this.config.provider === 'gemini'
        ? new GeminiProvider({
            apiKey: this.config.geminiApiKey,
            modelId: this.config.geminiModelId
          })
        : new MockModelProvider());

    if (!this.config.enableEvidenceVerification) {
      this.evidenceVerifier = null;
      this.initialEvidenceVerificationStatus = {
        enabled: false,
        status: 'disabled',
        configured: false,
        liveCheckPerformed: false
      };
    } else if (options.evidenceVerifier !== undefined) {
      let initializedVerifier: EvidenceVerificationEngine | null = null;
      let initStatus: EvidenceVerificationRuntimeStatus;
      try {
        if (
          !options.evidenceVerifier ||
          typeof options.evidenceVerifier !== 'object' ||
          typeof options.evidenceVerifier.verifyProposalClaims !== 'function'
        ) {
          throw new ValidationError('Configured evidenceVerifier does not implement the required verification engine interface.');
        }
        const opStatus =
          typeof options.evidenceVerifier.getOperationalStatus === 'function'
            ? options.evidenceVerifier.getOperationalStatus()
            : { configured: true, available: true, liveCheckPerformed: false as const };
        if (!opStatus.configured || !opStatus.available) {
          initStatus = {
            enabled: true,
            status: 'unavailable',
            configured: opStatus.configured,
            liveCheckPerformed: false,
            ...(opStatus.providerName ? { provider: opStatus.providerName } : {}),
            ...(opStatus.modelId ? { modelId: opStatus.modelId } : {}),
            reason: sanitizeVerificationHealthMessage(
              opStatus.reason,
              'Evidence verification provider is unavailable or misconfigured.'
            )
          };
        } else {
          initializedVerifier = options.evidenceVerifier;
          initStatus = {
            enabled: true,
            status: 'configured',
            configured: true,
            liveCheckPerformed: false,
            ...(opStatus.providerName ? { provider: opStatus.providerName } : {}),
            ...(opStatus.modelId ? { modelId: opStatus.modelId } : {})
          };
        }
      } catch (err) {
        initStatus = {
          enabled: true,
          status: 'unavailable',
          configured: false,
          liveCheckPerformed: false,
          reason: sanitizeVerificationHealthMessage(err, 'Failed to initialize evidence verification engine.')
        };
      }
      this.evidenceVerifier = initializedVerifier;
      this.initialEvidenceVerificationStatus = initStatus;
      if (initStatus.status === 'unavailable') {
        this.logger.warn('runtime', 'evidence_verification_unavailable', {
          provider: initStatus.provider,
          reason: initStatus.reason
        });
      }
    } else {
      const readiness = checkModelProviderVerificationReadiness(this.modelProvider);
      if (!readiness.ready) {
        this.evidenceVerifier = null;
        this.initialEvidenceVerificationStatus = {
          enabled: true,
          status: 'unavailable',
          configured: false,
          liveCheckPerformed: false,
          ...(readiness.providerName ? { provider: readiness.providerName } : {}),
          ...(readiness.modelId ? { modelId: readiness.modelId } : {}),
          reason: sanitizeVerificationHealthMessage(
            readiness.reason,
            'Evidence verification provider is unavailable or misconfigured.'
          )
        };
        this.logger.warn('runtime', 'evidence_verification_unavailable', {
          provider: this.initialEvidenceVerificationStatus.provider,
          reason: this.initialEvidenceVerificationStatus.reason
        });
      } else {
        let initializedVerifier: EvidenceVerificationEngine | null = null;
        let initStatus: EvidenceVerificationRuntimeStatus;
        try {
          initializedVerifier = new EvidenceVerificationEngine({
            modelProvider: this.modelProvider,
            memoryRepo: this.memoryRepo,
            authorizer: this.authorizer,
            auditRepo: this.auditRepo,
            taskRepo: this.taskRepo
          });
          initStatus = {
            enabled: true,
            status: 'configured',
            configured: true,
            liveCheckPerformed: false,
            ...(readiness.providerName ? { provider: readiness.providerName } : {}),
            ...(readiness.modelId ? { modelId: readiness.modelId } : {})
          };
        } catch (err) {
          initStatus = {
            enabled: true,
            status: 'unavailable',
            configured: false,
            liveCheckPerformed: false,
            ...(readiness.providerName ? { provider: readiness.providerName } : {}),
            ...(readiness.modelId ? { modelId: readiness.modelId } : {}),
            reason: sanitizeVerificationHealthMessage(err, 'Failed to initialize evidence verification engine.')
          };
          this.logger.warn('runtime', 'evidence_verification_init_failed', {
            provider: initStatus.provider,
            reason: initStatus.reason
          });
        }
        this.evidenceVerifier = initializedVerifier;
        this.initialEvidenceVerificationStatus = initStatus;
      }
    }

    this.agentRegistry = options.agentRegistry ?? new AgentRegistry();
    if (!this.agentRegistry.has('research-agent')) {
      this.agentRegistry.register(new ResearchAgent({ id: 'research-agent' }));
    }
    if (!this.agentRegistry.has('research')) {
      this.agentRegistry.register(new ResearchAgent({ id: 'research' }));
    }
    if (!this.agentRegistry.has('analytics-agent')) {
      this.agentRegistry.register(new AnalyticsAgent({ id: 'analytics-agent' }));
    }
    if (!this.agentRegistry.has('analytics')) {
      this.agentRegistry.register(new AnalyticsAgent({ id: 'analytics' }));
    }
    if (!this.agentRegistry.has('developer-agent')) {
      this.agentRegistry.register(new DeveloperAgent({ id: 'developer-agent' }));
    }
    if (!this.agentRegistry.has('developer')) {
      this.agentRegistry.register(new DeveloperAgent({ id: 'developer' }));
    }

    this.coordinator = new TaskCoordinator({
      taskRepo: this.taskRepo,
      auditRepo: this.auditRepo,
      modelProvider: this.modelProvider,
      toolRegistry: this.toolRegistry,
      policyEngine: this.policyEngine,
      approvalBroker: this.approvalBroker,
      verifier: this.verifier,
      budgetTracker: this.budgetTracker,
      workspaceRoot: this.config.workspaceRoot,
      memoryService: this.memoryService,
      hostAuthority: this.hostAuthority,
      authorizer: this.authorizer,
      enableDynamicReplan: this.config.enableDynamicReplan,
      enableCompensation: this.config.enableCompensation,
      agentRegistry: this.agentRegistry,
      enableEvidenceVerification: this.config.enableEvidenceVerification,
      ...(this.config.enableEvidenceVerification && this.evidenceVerifier
        ? { evidenceVerifier: this.evidenceVerifier }
        : {})
    });

    this.crashRecovery = new CrashRecoveryEngine(this.taskRepo, this.auditRepo);
    this.memoryMaintenance = new MemoryMaintenanceService({
      memoryService: this.memoryService,
      ...(this.config.enableEvidenceVerification && this.evidenceVerifier
        ? { evidenceVerifier: this.evidenceVerifier }
        : {}),
      backgroundJobRepo: this.backgroundJobRepo,
      auditRepo: this.auditRepo,
      taskRepo: this.taskRepo,
      authorizer: this.authorizer,
      hostAuthority: this.hostAuthority,
      eventBus: this.eventBus
    });
    this.memoryRemediation = new MemoryRemediationService({
      memoryService: this.memoryService,
      memoryRepo: this.memoryRepo,
      ...(this.config.enableEvidenceVerification && this.evidenceVerifier
        ? { evidenceVerifier: this.evidenceVerifier }
        : {}),
      remediationRepo: this.remediationRepo,
      backgroundJobRepo: this.backgroundJobRepo,
      auditRepo: this.auditRepo,
      taskRepo: this.taskRepo,
      authorizer: this.authorizer,
      hostAuthority: this.hostAuthority,
      leaseAdapter: this.leaseAdapter,
      eventBus: this.eventBus
    });
    this.backgroundOrchestrator = new BackgroundAgentOrchestrator({
      backgroundJobRepo: this.backgroundJobRepo,
      taskRepo: this.taskRepo,
      auditRepo: this.auditRepo,
      coordinator: this.coordinator,
      authorizer: this.authorizer,
      hostAuthority: this.hostAuthority,
      leaseAdapter: this.leaseAdapter,
      maintenanceService: this.memoryMaintenance,
      remediationService: this.memoryRemediation,
      logger: this.logger,
      eventBus: this.eventBus,
      maxConcurrentWorkers: this.config.backgroundWorkerConcurrency,
      pollIntervalMs: this.config.backgroundPollIntervalMs,
      leaseDurationMs: this.config.workerLeaseDurationMs,
      leaseRenewIntervalMs: this.config.workerLeaseRenewIntervalMs
    });
    this.scheduler = new TaskScheduler({
      scheduleRepo: this.scheduleRepo,
      taskRepo: this.taskRepo,
      auditRepo: this.auditRepo,
      coordinator: this.coordinator,
      authorizer: this.authorizer,
      hostAuthority: this.hostAuthority,
      maintenanceService: this.memoryMaintenance,
      remediationService: this.memoryRemediation,
      workerLeaseRepo: this.workerLeaseRepo,
      leaseAdapter: this.leaseAdapter,
      logger: this.logger,
      eventBus: this.eventBus,
      pollIntervalMs: this.config.schedulerPollIntervalMs,
      maxConcurrentSchedules: this.config.schedulerMaxConcurrent
    });

    this.conversationService = new ConversationService({
      conversationRepo: this.conversationRepo,
      modelProvider: this.modelProvider,
      agentRegistry: this.agentRegistry,
      coordinator: this.coordinator,
      authorizer: this.authorizer,
      hostAuthority: this.hostAuthority,
      maxHistoryMessages: this.config.maxConversationHistory
    });

    this.taskWorkflow = new TaskWorkflowService({
      taskRepo: this.taskRepo,
      auditRepo: this.auditRepo,
      coordinator: this.coordinator,
      agentRegistry: this.agentRegistry,
      authorizer: this.authorizer,
      hostAuthority: this.hostAuthority,
      eventBus: this.eventBus,
      budgetTracker: this.budgetTracker
    });

    this.webSearchProvider =
      typeof searchOverride === 'object' && searchOverride !== null
        ? searchOverride
        : createConfiguredWebSearchProvider(this.config.webSearchProvider, {
            searxngUrl: this.config.searxngUrl
          });
    setWebSearchProvider(this.webSearchProvider);
  }

  // --- Lifecycle ---

  public async start(): Promise<void> {
    if (this.started || this.stopped) {
      return;
    }
    if (this.postgresDb) {
      await this.postgresDb.initialize();
      await this.eventBus.startRemoteRelay();
    }
    this.started = true;

    await this.leaseAdapter.initialize?.();

    const pruneIntervalMs = Math.max(1000, this.config.eventJournalPruneIntervalMs);
    this.eventPruneTimer = setInterval(() => {
      void this.pruneEventJournalAsync().catch((err) => {
        this.logger.warn('runtime', 'event_journal_prune_failed', {
          error: err instanceof Error ? err.message : String(err)
        });
      });
    }, pruneIntervalMs);
    this.eventPruneTimer.unref?.();

    const recovery = await this.crashRecovery.reconcileInterruptedTasksAsync();
    if (recovery.scannedCount > 0) {
      this.logger.info('runtime', 'boot_crash_recovery', {
        scannedCount: recovery.scannedCount,
        reconciledCount: recovery.reconciledTasks.length
      });
    }

    if (this.config.enableScheduler) {
      await this.scheduler.start();
      await this.backgroundOrchestrator.start();
    }

    if (this.lifecycleManager) {
      try {
        await this.lifecycleManager.start();
        this.logger.info('runtime', 'embedding_worker_started', {
          provider: this.embeddingProvider?.name,
          modelId: this.embeddingProvider?.modelId,
          modelRevision: (this.embeddingProvider as any)?.modelRevision,
          pollIntervalMs: this.config.embeddingPollIntervalMs
        });
      } catch (err) {
        this.logger.error('runtime', 'embedding_worker_start_failed', {
          error: err instanceof Error ? err.message : String(err)
        });
        if (this.config.enableScheduler) {
          try {
            await this.scheduler.stop();
          } catch {
            // best-effort cleanup
          }
        }
        this.started = false;
        throw err;
      }
    }

    const verificationStatus = this.getEvidenceVerificationStatus();
    this.logger.info('runtime', 'started', {
      provider: this.modelProvider.name,
      schedulerEnabled: this.config.enableScheduler,
      embeddingProvider: this.embeddingProvider ? this.embeddingProvider.name : 'none',
      evidenceVerificationEnabled: verificationStatus.enabled,
      evidenceVerificationStatus: verificationStatus.status,
      workspaceRoot: this.config.workspaceRoot
    });
  }

  public async stop(): Promise<void> {
    if (this.stopped) {
      return;
    }
    this.stopped = true;
    this.started = false;

    if (this.eventPruneTimer) {
      clearInterval(this.eventPruneTimer);
      this.eventPruneTimer = null;
    }

    // 1. Stop persistent scheduler & background orchestrator loops
    await this.scheduler.stop();
    await this.backgroundOrchestrator.stop(5000);
    await this.eventBus.flushPending();
    await this.eventBus.stopRemoteRelay();

    // 2. Close distributed lease adapter & shared PostgreSQL pool (if configured)
    await this.leaseAdapter.close?.();
    if (this.postgresDb) {
      await this.postgresDb.close();
    }

    // 2. Stop embedding lifecycle manager worker and drain in-flight operations
    if (this.lifecycleManager) {
      const drained = await this.lifecycleManager.stop(5000);
      if (!drained) {
        this.logger.warn('runtime', 'embedding_worker_drain_timeout', {
          message: 'In-flight embedding operation exceeded stop timeout. Awaiting completion before closing database.'
        });
        await this.lifecycleManager.waitForInFlight();
      }
    }

    // 3. Close database connection
    this.db.close();

    this.logger.info('runtime', 'stopped');
  }

  public getEvidenceVerificationStatus(): EvidenceVerificationRuntimeStatus {
    if (!this.config.enableEvidenceVerification) {
      return {
        enabled: false,
        status: 'disabled',
        configured: false,
        liveCheckPerformed: false
      };
    }

    if (!this.evidenceVerifier) {
      return this.initialEvidenceVerificationStatus;
    }

    if (typeof this.evidenceVerifier.getOperationalStatus === 'function') {
      const opStatus = this.evidenceVerifier.getOperationalStatus();
      if (!opStatus.configured || !opStatus.available) {
        return {
          enabled: true,
          status: 'unavailable',
          configured: opStatus.configured,
          liveCheckPerformed: false,
          ...(opStatus.providerName ? { provider: opStatus.providerName } : {}),
          ...(opStatus.modelId ? { modelId: opStatus.modelId } : {}),
          reason: sanitizeVerificationHealthMessage(
            opStatus.reason,
            'Evidence verification provider is currently unavailable.'
          )
        };
      }
      return {
        enabled: true,
        status: 'configured',
        configured: true,
        liveCheckPerformed: false,
        ...(opStatus.providerName ? { provider: opStatus.providerName } : {}),
        ...(opStatus.modelId ? { modelId: opStatus.modelId } : {})
      };
    }

    return this.initialEvidenceVerificationStatus;
  }

  public getHealth(): Record<string, unknown> {
    const verificationStatus = this.getEvidenceVerificationStatus();
    return {
      status: this.stopped ? 'stopped' : 'ok',
      uptimeMs: Date.now() - this.startedAtMs,
      schedulerEnabled: this.config.enableScheduler,
      provider: this.modelProvider.name,
      modelId: this.modelProvider.modelId,
      embeddingProvider: this.embeddingProvider ? this.embeddingProvider.name : 'none',
      embeddingEnabled: Boolean(this.embeddingProvider),
      embeddingWorkerActive: Boolean(this.lifecycleManager?.active),
      evidenceVerificationEnabled: verificationStatus.enabled,
      evidenceVerificationStatus: verificationStatus.status,
      evidenceVerification: verificationStatus,
      storageBackend: this.config.storageBackend,
      leaseBackend: this.leaseAdapter.backend,
      postgresConfigured: Boolean(this.postgresDb),
      eventJournal: this.eventJournalRepo.isPostgres
        ? { backend: 'postgres', note: 'Use checkHealthAsync() or getEventJournalStatsAsync().' }
        : this.eventJournalRepo.getStats(),
      eventBus: this.eventBus.getJournalHealth()
    };
  }

  public async checkHealthAsync(): Promise<Record<string, unknown>> {
    const base = this.getHealth();
    const journalStats = await this.eventJournalRepo.getStatsAsync();
    if (!this.postgresDb) {
      return {
        ...base,
        eventJournal: journalStats
      };
    }
    const pgHealth = await this.postgresDb.checkHealth();
    return {
      ...base,
      status: !this.stopped && pgHealth.connected ? 'ok' : this.stopped ? 'stopped' : 'degraded',
      eventJournal: journalStats,
      eventBus: this.eventBus.getJournalHealth(),
      postgres: pgHealth
    };
  }

  // --- Durable Event Journal & Replay (Phase 5D / 5E.2) ---

  public pruneEventJournal(nowMs: number = Date.now()): {
    readonly deletedCount: number;
    readonly highestPrunedSeq: number;
  } {
    const olderThanIso = new Date(nowMs - this.config.eventJournalRetentionMs).toISOString();
    return this.eventJournalRepo.prune({
      olderThanIso,
      maxRetainedRows: this.config.eventJournalMaxRows,
      nowIso: new Date(nowMs).toISOString()
    });
  }

  public async pruneEventJournalAsync(nowMs: number = Date.now()): Promise<{
    readonly deletedCount: number;
    readonly highestPrunedSeq: number;
  }> {
    const olderThanIso = new Date(nowMs - this.config.eventJournalRetentionMs).toISOString();
    return this.eventJournalRepo.pruneAsync({
      olderThanIso,
      maxRetainedRows: this.config.eventJournalMaxRows,
      nowIso: new Date(nowMs).toISOString()
    });
  }

  public getEventJournalStats(caller: CallerContext): {
    readonly journal: EventJournalStats;
    readonly bus: ReturnType<RuntimeEventBus['getJournalHealth']>;
  } {
    this.requirePermission(caller, 'READ');
    return {
      journal: this.eventJournalRepo.getStats(),
      bus: this.eventBus.getJournalHealth()
    };
  }

  public async getEventJournalStatsAsync(caller: CallerContext): Promise<{
    readonly journal: EventJournalStats;
    readonly bus: ReturnType<RuntimeEventBus['getJournalHealth']>;
  }> {
    this.requirePermission(caller, 'READ');
    return {
      journal: await this.eventJournalRepo.getStatsAsync(),
      bus: this.eventBus.getJournalHealth()
    };
  }

  public validateEventStreamCursor(
    caller: CallerContext,
    rawLastEventId?: string,
    onExpiredMode: 'error' | 'reset' = 'error'
  ): {
    readonly requestedCursor: number | null;
    readonly cursorCheck: ReplayCursorCheck | null;
    readonly catchUpAfterSeq: number;
  } {
    this.requirePermission(caller, 'READ');
    if (rawLastEventId === undefined) {
      return {
        requestedCursor: null,
        cursorCheck: null,
        catchUpAfterSeq: 0
      };
    }

    const requestedCursor = parseEventCursor(rawLastEventId);
    const cursorCheck = this.eventJournalRepo.checkReplayCursor(requestedCursor);
    return this.applyReplayCursorDecision(requestedCursor, cursorCheck, onExpiredMode);
  }

  public async validateEventStreamCursorAsync(
    caller: CallerContext,
    rawLastEventId?: string,
    onExpiredMode: 'error' | 'reset' = 'error'
  ): Promise<{
    readonly requestedCursor: number | null;
    readonly cursorCheck: ReplayCursorCheck | null;
    readonly catchUpAfterSeq: number;
  }> {
    this.requirePermission(caller, 'READ');
    if (rawLastEventId === undefined) {
      return {
        requestedCursor: null,
        cursorCheck: null,
        catchUpAfterSeq: 0
      };
    }

    const requestedCursor = parseEventCursor(rawLastEventId);
    const cursorCheck = await this.eventJournalRepo.checkReplayCursorAsync(requestedCursor);
    return this.applyReplayCursorDecision(requestedCursor, cursorCheck, onExpiredMode);
  }

  private applyReplayCursorDecision(
    requestedCursor: number,
    cursorCheck: ReplayCursorCheck,
    onExpiredMode: 'error' | 'reset'
  ): {
    readonly requestedCursor: number | null;
    readonly cursorCheck: ReplayCursorCheck | null;
    readonly catchUpAfterSeq: number;
  } {
    if (cursorCheck.status === 'UNKNOWN') {
      throw new EventCursorUnknownError(requestedCursor, { ...cursorCheck });
    }
    if (cursorCheck.status === 'EXPIRED') {
      if (onExpiredMode !== 'reset') {
        throw new EventCursorExpiredError(requestedCursor, { ...cursorCheck });
      }
      return {
        requestedCursor,
        cursorCheck,
        catchUpAfterSeq: cursorCheck.highestPrunedSeq
      };
    }
    return {
      requestedCursor,
      cursorCheck,
      catchUpAfterSeq: requestedCursor
    };
  }

  public replayEventJournal(
    caller: CallerContext,
    params: {
      readonly lastEventIdRaw?: string | null;
      readonly afterSeq?: number;
      readonly taskId?: string;
      readonly scheduleId?: string;
      readonly types?: ReadonlySet<string> | null;
      readonly limit?: number;
      readonly onExpired?: 'error' | 'reset';
    } = {}
  ): {
    readonly replayStatus: 'OK' | 'RESET';
    readonly afterSeq: number;
    readonly cursorCheck: ReplayCursorCheck | null;
    readonly events: PersistedJournalEvent[];
    readonly stats: EventJournalStats;
  } {
    const verified = this.requirePermission(caller, 'READ');
    let afterSeq = params.afterSeq ?? 0;
    let cursorCheck: ReplayCursorCheck | null = null;
    let replayStatus: 'OK' | 'RESET' = 'OK';

    const cursorToValidate =
      params.lastEventIdRaw !== undefined && params.lastEventIdRaw !== null
        ? parseEventCursor(params.lastEventIdRaw)
        : params.afterSeq !== undefined && params.afterSeq > 0
          ? params.afterSeq
          : null;

    if (cursorToValidate !== null) {
      cursorCheck = this.eventJournalRepo.checkReplayCursor(cursorToValidate);
      if (cursorCheck.status === 'UNKNOWN') {
        throw new EventCursorUnknownError(cursorToValidate, { ...cursorCheck });
      }
      if (cursorCheck.status === 'EXPIRED') {
        if ((params.onExpired ?? 'error') !== 'reset') {
          throw new EventCursorExpiredError(cursorToValidate, { ...cursorCheck });
        }
        replayStatus = 'RESET';
        afterSeq = cursorCheck.highestPrunedSeq;
      } else {
        afterSeq = cursorToValidate;
      }
    }

    const events = this.eventJournalRepo
      .listEventsAfter({
        scope: verified.scope,
        afterSeq,
        taskId: params.taskId,
        scheduleId: params.scheduleId,
        types: params.types,
        limit: params.limit
      })
      .map((ev) => ({
        ...ev,
        data: scrubPublicData(ev.data) as Record<string, unknown>
      }));

    return {
      replayStatus,
      afterSeq,
      cursorCheck,
      events,
      stats: this.eventJournalRepo.getStats()
    };
  }

  public async replayEventJournalAsync(
    caller: CallerContext,
    params: {
      readonly lastEventIdRaw?: string | null;
      readonly afterSeq?: number;
      readonly taskId?: string;
      readonly scheduleId?: string;
      readonly types?: ReadonlySet<string> | null;
      readonly limit?: number;
      readonly onExpired?: 'error' | 'reset';
    } = {}
  ): Promise<{
    readonly replayStatus: 'OK' | 'RESET';
    readonly afterSeq: number;
    readonly cursorCheck: ReplayCursorCheck | null;
    readonly events: PersistedJournalEvent[];
    readonly stats: EventJournalStats;
  }> {
    const verified = this.requirePermission(caller, 'READ');
    let afterSeq = params.afterSeq ?? 0;
    let cursorCheck: ReplayCursorCheck | null = null;
    let replayStatus: 'OK' | 'RESET' = 'OK';

    const cursorToValidate =
      params.lastEventIdRaw !== undefined && params.lastEventIdRaw !== null
        ? parseEventCursor(params.lastEventIdRaw)
        : params.afterSeq !== undefined && params.afterSeq > 0
          ? params.afterSeq
          : null;

    if (cursorToValidate !== null) {
      cursorCheck = await this.eventJournalRepo.checkReplayCursorAsync(cursorToValidate);
      if (cursorCheck.status === 'UNKNOWN') {
        throw new EventCursorUnknownError(cursorToValidate, { ...cursorCheck });
      }
      if (cursorCheck.status === 'EXPIRED') {
        if ((params.onExpired ?? 'error') !== 'reset') {
          throw new EventCursorExpiredError(cursorToValidate, { ...cursorCheck });
        }
        replayStatus = 'RESET';
        afterSeq = cursorCheck.highestPrunedSeq;
      } else {
        afterSeq = cursorToValidate;
      }
    }

    const events = (
      await this.eventJournalRepo.listEventsAfterAsync({
        scope: verified.scope,
        afterSeq,
        taskId: params.taskId,
        scheduleId: params.scheduleId,
        types: params.types,
        limit: params.limit
      })
    ).map((ev) => ({
      ...ev,
      data: scrubPublicData(ev.data) as Record<string, unknown>
    }));

    return {
      replayStatus,
      afterSeq,
      cursorCheck,
      events,
      stats: await this.eventJournalRepo.getStatsAsync()
    };
  }

  // --- Authentication ---

  public authenticateUser(
    credentials: unknown,
    requestedScope?: ScopeIdentifier
  ): AuthenticatedSession {
    const caller = this.authorizer.authorizeUser({ credentials, requestedScope });
    const principal = this.identityProvider.authenticate(credentials);
    if (!principal) {
      throw new SecurityViolationError('Invalid or unverified authentication credentials.', 'UNAUTHENTICATED');
    }
    return { caller, principal };
  }

  // --- Tools ---

  public listTools(): readonly RegisteredTool[] {
    return this.toolRegistry.listRegistered();
  }

  // --- Agents ---

  public listAgents(): readonly AgentMetadata[] {
    return this.agentRegistry.listDefinitions();
  }

  // --- Tasks ---

  public async submitTask(
    caller: CallerContext,
    input: SubmitBusinessTaskInput
  ): Promise<PublicTaskView> {
    return this.taskWorkflow.submitTask(caller, input);
  }

  public async runTask(caller: CallerContext, taskId: string): Promise<PublicTaskView> {
    return this.taskWorkflow.runTask(caller, taskId);
  }

  public cancelTask(caller: CallerContext, taskId: string, reason?: string): PublicTaskView {
    return this.taskWorkflow.cancelTask(caller, taskId, reason);
  }

  public async cancelTaskAsync(caller: CallerContext, taskId: string, reason?: string): Promise<PublicTaskView> {
    return await this.taskWorkflow.cancelTaskAsync(caller, taskId, reason);
  }

  public listTasks(
    caller: CallerContext,
    filter: ListBusinessTasksFilter = {}
  ): PublicTaskView[] {
    return this.taskWorkflow.listTasks(caller, filter).tasks;
  }

  public async listTasksAsync(
    caller: CallerContext,
    filter: ListBusinessTasksFilter = {}
  ): Promise<PublicTaskView[]> {
    return (await this.taskWorkflow.listTasksAsync(caller, filter)).tasks;
  }

  public listTasksWithTotal(
    caller: CallerContext,
    filter: ListBusinessTasksFilter = {}
  ): { tasks: PublicTaskView[]; total: number } {
    return this.taskWorkflow.listTasks(caller, filter);
  }

  public async listTasksWithTotalAsync(
    caller: CallerContext,
    filter: ListBusinessTasksFilter = {}
  ): Promise<{ tasks: PublicTaskView[]; total: number }> {
    return await this.taskWorkflow.listTasksAsync(caller, filter);
  }

  public getTaskDetails(caller: CallerContext, taskId: string): TaskDetailsView {
    return this.taskWorkflow.getTask(caller, taskId);
  }

  public async getTaskDetailsAsync(caller: CallerContext, taskId: string): Promise<TaskDetailsView> {
    return await this.taskWorkflow.getTaskAsync(caller, taskId);
  }

  public getTaskResult(caller: CallerContext, taskId: string): BusinessTaskResultView {
    return this.taskWorkflow.getTaskResult(caller, taskId);
  }

  public async getTaskResultAsync(caller: CallerContext, taskId: string): Promise<BusinessTaskResultView> {
    return await this.taskWorkflow.getTaskResultAsync(caller, taskId);
  }

  // --- Approvals ---

  public listApprovals(
    caller: CallerContext,
    filter: { readonly decision?: ApprovalDecision; readonly limit?: number } = {}
  ): PublicApprovalView[] {
    const verified = this.requirePermission(caller, 'READ');
    const limit = Math.min(200, Math.max(1, filter.limit ?? 100));
    const raw = this.taskRepo.listApprovalRequests({
      decision: filter.decision,
      limit: 500
    });

    const out: PublicApprovalView[] = [];
    for (const req of raw) {
      const task = this.taskRepo.getTaskById(req.taskId);
      if (!task) {
        continue;
      }
      const taskScope = this.tryVerifyTaskScope(task);
      if (
        taskScope &&
        taskScope.scopeType === verified.scope.scopeType &&
        taskScope.scopeId === verified.scope.scopeId
      ) {
        out.push(this.toPublicApproval(req));
        if (out.length >= limit) {
          break;
        }
      }
    }
    return out;
  }

  public async listApprovalsAsync(
    caller: CallerContext,
    filter: { readonly decision?: ApprovalDecision; readonly limit?: number } = {}
  ): Promise<PublicApprovalView[]> {
    const verified = this.requirePermission(caller, 'READ');
    const limit = Math.min(200, Math.max(1, filter.limit ?? 100));
    const raw = await this.taskRepo.listApprovalRequestsAsync({
      decision: filter.decision,
      limit: 500
    });

    const out: PublicApprovalView[] = [];
    for (const req of raw) {
      const task = await this.taskRepo.getTaskByIdAsync(req.taskId);
      if (!task) {
        continue;
      }
      const taskScope = this.tryVerifyTaskScope(task);
      if (
        taskScope &&
        taskScope.scopeType === verified.scope.scopeType &&
        taskScope.scopeId === verified.scope.scopeId
      ) {
        out.push(this.toPublicApproval(req));
        if (out.length >= limit) {
          break;
        }
      }
    }
    return out;
  }

  public async decideApproval(
    caller: CallerContext,
    principal: AuthenticatedPrincipal,
    approvalIdOrToken: string,
    decision: 'APPROVED' | 'REJECTED',
    options: { readonly resume?: boolean } = {}
  ): Promise<{ readonly approval: PublicApprovalView; readonly task: PublicTaskView }> {
    const verified = this.requirePermission(caller, 'APPROVE');

    if (decision !== 'APPROVED' && decision !== 'REJECTED') {
      throw new ValidationError("Approval decision must be 'APPROVED' or 'REJECTED'.");
    }

    const existing =
      (await this.taskRepo.getApprovalRequestByIdAsync(approvalIdOrToken)) ??
      (await this.taskRepo.getApprovalRequestByTokenAsync(approvalIdOrToken));
    if (!existing) {
      throw new ValidationError(`Approval request '${approvalIdOrToken}' was not found.`);
    }

    const { task, scope } = await this.loadScopedTaskAsync(existing.taskId, verified);
    const updatedApproval = await this.approvalBroker.submitDecisionAsync(
      existing.approvalToken,
      decision,
      principal.principalId
    );
    const publicApproval = this.toPublicApproval(updatedApproval);

    await this.eventBus.emitAsync({
      type: 'approval.decided',
      scope,
      taskId: task.id,
      data: { approval: publicApproval }
    });

    const shouldResume = options.resume ?? true;
    const taskMeta = task.metadataJson
      ? (JSON.parse(task.metadataJson) as Record<string, unknown>)
      : {};
    let updatedTask: PublicTaskView;
    if (shouldResume && typeof taskMeta.scheduleId === 'string') {
      await this.scheduler.recoverInterruptedOccurrences();
      updatedTask = this.toPublicTask((await this.taskRepo.getTaskByIdAsync(task.id))!, scope);
    } else if (shouldResume) {
      updatedTask = await this.runTask(verified, task.id);
    } else {
      updatedTask = this.toPublicTask((await this.taskRepo.getTaskByIdAsync(task.id))!, scope);
    }

    return {
      approval: publicApproval,
      task: updatedTask
    };
  }

  // --- Schedules ---

  public createSchedule(caller: CallerContext, input: CreateScheduleInput): Schedule {
    return this.scheduler.createSchedule(caller, input);
  }

  public async createScheduleAsync(caller: CallerContext, input: CreateScheduleInput): Promise<Schedule> {
    return await this.scheduler.createScheduleAsync(caller, input);
  }

  public listSchedules(caller: CallerContext, filter: ListSchedulesFilter = {}): Schedule[] {
    return this.scheduler.listSchedules(caller, filter);
  }

  public async listSchedulesAsync(caller: CallerContext, filter: ListSchedulesFilter = {}): Promise<Schedule[]> {
    return await this.scheduler.listSchedulesAsync(caller, filter);
  }

  public getSchedule(caller: CallerContext, scheduleId: string): Schedule {
    return this.scheduler.getSchedule(caller, scheduleId);
  }

  public async getScheduleAsync(caller: CallerContext, scheduleId: string): Promise<Schedule> {
    return await this.scheduler.getScheduleAsync(caller, scheduleId);
  }

  public listScheduleOccurrences(
    caller: CallerContext,
    scheduleId: string,
    limit: number = 50,
    offset: number = 0
  ): ScheduleOccurrence[] {
    return this.scheduler.listOccurrences(caller, scheduleId, limit, offset);
  }

  public async listScheduleOccurrencesAsync(
    caller: CallerContext,
    scheduleId: string,
    limit: number = 50,
    offset: number = 0
  ): Promise<ScheduleOccurrence[]> {
    return await this.scheduler.listOccurrencesAsync(caller, scheduleId, limit, offset);
  }

  public pauseSchedule(caller: CallerContext, scheduleId: string, reason?: string): Schedule {
    return this.scheduler.pauseSchedule(caller, scheduleId, reason);
  }

  public async pauseScheduleAsync(caller: CallerContext, scheduleId: string, reason?: string): Promise<Schedule> {
    return await this.scheduler.pauseScheduleAsync(caller, scheduleId, reason);
  }

  public resumeSchedule(caller: CallerContext, scheduleId: string): Schedule {
    return this.scheduler.resumeSchedule(caller, scheduleId);
  }

  public async resumeScheduleAsync(caller: CallerContext, scheduleId: string): Promise<Schedule> {
    return await this.scheduler.resumeScheduleAsync(caller, scheduleId);
  }

  public activateSchedule(caller: CallerContext, scheduleId: string): Schedule {
    return this.scheduler.activateSchedule(caller, scheduleId);
  }

  public async activateScheduleAsync(caller: CallerContext, scheduleId: string): Promise<Schedule> {
    return await this.scheduler.activateScheduleAsync(caller, scheduleId);
  }

  public deactivateSchedule(caller: CallerContext, scheduleId: string, reason?: string): Schedule {
    return this.scheduler.deactivateSchedule(caller, scheduleId, reason);
  }

  public async deactivateScheduleAsync(caller: CallerContext, scheduleId: string, reason?: string): Promise<Schedule> {
    return await this.scheduler.deactivateScheduleAsync(caller, scheduleId, reason);
  }

  public cancelSchedule(caller: CallerContext, scheduleId: string): Schedule {
    return this.scheduler.cancelSchedule(caller, scheduleId);
  }

  public async cancelScheduleAsync(caller: CallerContext, scheduleId: string): Promise<Schedule> {
    return await this.scheduler.cancelScheduleAsync(caller, scheduleId);
  }

  public updateSchedule(
    caller: CallerContext,
    scheduleId: string,
    input: UpdateScheduleInput,
    now?: Date
  ): Schedule {
    return this.scheduler.updateSchedule(caller, scheduleId, input, now);
  }

  public async updateScheduleAsync(
    caller: CallerContext,
    scheduleId: string,
    input: UpdateScheduleInput,
    now?: Date
  ): Promise<Schedule> {
    return await this.scheduler.updateScheduleAsync(caller, scheduleId, input, now);
  }

  public async triggerSchedulerTick(caller: CallerContext, now?: Date): Promise<void> {
    this.requirePermission(caller, 'WRITE');
    await this.scheduler.tick(now);
  }

  // --- Background Jobs & Intelligent Memory Maintenance ---

  public submitBackgroundJob(caller: CallerContext, input: CreateBackgroundJobInput): BackgroundJob {
    return this.backgroundOrchestrator.submitJob(caller, input);
  }

  public async submitBackgroundJobAsync(caller: CallerContext, input: CreateBackgroundJobInput): Promise<BackgroundJob> {
    return await this.backgroundOrchestrator.submitJobAsync(caller, input);
  }

  public getBackgroundJob(caller: CallerContext, jobId: string): BackgroundJob {
    return this.backgroundOrchestrator.getJob(caller, jobId);
  }

  public async getBackgroundJobAsync(caller: CallerContext, jobId: string): Promise<BackgroundJob> {
    return await this.backgroundOrchestrator.getJobAsync(caller, jobId);
  }

  public listBackgroundJobs(caller: CallerContext, filter: ListBackgroundJobsFilter = {}): BackgroundJob[] {
    return this.backgroundOrchestrator.listJobs(caller, filter);
  }

  public async listBackgroundJobsAsync(caller: CallerContext, filter: ListBackgroundJobsFilter = {}): Promise<BackgroundJob[]> {
    return await this.backgroundOrchestrator.listJobsAsync(caller, filter);
  }

  public listBackgroundJobExecutions(
    caller: CallerContext,
    jobId: string,
    limit: number = 50,
    offset: number = 0
  ): BackgroundJobExecution[] {
    return this.backgroundOrchestrator.listExecutions(caller, jobId, limit, offset);
  }

  public async listBackgroundJobExecutionsAsync(
    caller: CallerContext,
    jobId: string,
    limit: number = 50,
    offset: number = 0
  ): Promise<BackgroundJobExecution[]> {
    return await this.backgroundOrchestrator.listExecutionsAsync(caller, jobId, limit, offset);
  }

  public pauseBackgroundJob(caller: CallerContext, jobId: string, reason?: string): BackgroundJob {
    return this.backgroundOrchestrator.pauseJob(caller, jobId, reason);
  }

  public async pauseBackgroundJobAsync(caller: CallerContext, jobId: string, reason?: string): Promise<BackgroundJob> {
    return await this.backgroundOrchestrator.pauseJobAsync(caller, jobId, reason);
  }

  public resumeBackgroundJob(caller: CallerContext, jobId: string): BackgroundJob {
    return this.backgroundOrchestrator.resumeJob(caller, jobId);
  }

  public async resumeBackgroundJobAsync(caller: CallerContext, jobId: string): Promise<BackgroundJob> {
    return await this.backgroundOrchestrator.resumeJobAsync(caller, jobId);
  }

  public cancelBackgroundJob(caller: CallerContext, jobId: string, reason?: string): BackgroundJob {
    return this.backgroundOrchestrator.cancelJob(caller, jobId, reason);
  }

  public async cancelBackgroundJobAsync(caller: CallerContext, jobId: string, reason?: string): Promise<BackgroundJob> {
    return await this.backgroundOrchestrator.cancelJobAsync(caller, jobId, reason);
  }

  public approveBackgroundJob(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    jobId: string,
    decision: 'APPROVED' | 'REJECTED'
  ): BackgroundJob {
    return this.backgroundOrchestrator.approveJob(caller, principal, jobId, decision);
  }

  public async approveBackgroundJobAsync(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    jobId: string,
    decision: 'APPROVED' | 'REJECTED'
  ): Promise<BackgroundJob> {
    return await this.backgroundOrchestrator.approveJobAsync(caller, principal, jobId, decision);
  }

  public async triggerBackgroundTick(caller: CallerContext, now?: Date): Promise<void> {
    this.requirePermission(caller, 'WRITE');
    await this.backgroundOrchestrator.tick(now);
  }

  public listMaintenanceReports(
    caller: CallerContext,
    filter: Omit<ListMaintenanceReportsFilter, 'scopeType' | 'scopeId'> = {}
  ): MemoryMaintenanceReport[] {
    return this.memoryMaintenance.listReports(caller, filter);
  }

  public async listMaintenanceReportsAsync(
    caller: CallerContext,
    filter: Omit<ListMaintenanceReportsFilter, 'scopeType' | 'scopeId'> = {}
  ): Promise<MemoryMaintenanceReport[]> {
    return await this.memoryMaintenance.listReportsAsync(caller, filter);
  }

  public getMaintenanceReport(caller: CallerContext, reportId: string): MemoryMaintenanceReport | null {
    return this.memoryMaintenance.getReport(caller, reportId);
  }

  public async getMaintenanceReportAsync(caller: CallerContext, reportId: string): Promise<MemoryMaintenanceReport | null> {
    return await this.memoryMaintenance.getReportAsync(caller, reportId);
  }

  public listWorkerLeases(caller: CallerContext, filter: ListWorkerLeasesFilter = {}): WorkerLease[] {
    return this.backgroundOrchestrator.listLeases(caller, filter);
  }

  public async listWorkerLeasesAsync(
    caller: CallerContext,
    filter: ListWorkerLeasesFilter = {}
  ): Promise<WorkerLease[]> {
    return await this.backgroundOrchestrator.listLeasesAsync(caller, filter);
  }

  // --- Proactive Memory Monitoring & Approval-Backed Remediation (Phase 5B) ---

  public runProactiveMemoryMonitor(
    caller: CallerContext,
    options: ProactiveMonitorOptions = {}
  ): ProactiveMonitorResult {
    return this.memoryRemediation.runProactiveMonitor(caller, options);
  }

  public async runProactiveMemoryMonitorAsync(
    caller: CallerContext,
    options: ProactiveMonitorOptions = {}
  ): Promise<ProactiveMonitorResult> {
    return await this.memoryRemediation.runProactiveMonitorAsync(caller, options);
  }

  public createRemediationProposal(
    caller: CallerContext,
    input: CreateRemediationProposalInput
  ): { readonly proposal: RemediationProposal; readonly deduplicated: boolean } {
    return this.memoryRemediation.createProposal(caller, input);
  }

  public async createRemediationProposalAsync(
    caller: CallerContext,
    input: CreateRemediationProposalInput
  ): Promise<{ readonly proposal: RemediationProposal; readonly deduplicated: boolean }> {
    return await this.memoryRemediation.createProposalAsync(caller, input);
  }

  public getRemediationProposal(
    caller: CallerContext,
    proposalId: string
  ): {
    readonly proposal: RemediationProposal;
    readonly approval: RemediationApprovalRecord | null;
    readonly history: readonly RemediationHistoryEvent[];
  } {
    return this.memoryRemediation.getProposal(caller, proposalId);
  }

  public async getRemediationProposalAsync(
    caller: CallerContext,
    proposalId: string
  ): Promise<{
    readonly proposal: RemediationProposal;
    readonly approval: RemediationApprovalRecord | null;
    readonly history: readonly RemediationHistoryEvent[];
  }> {
    return await this.memoryRemediation.getProposalAsync(caller, proposalId);
  }

  public listRemediations(
    caller: CallerContext,
    filter: Omit<ListRemediationsFilter, 'scopeType' | 'scopeId'> = {}
  ): RemediationProposal[] {
    return this.memoryRemediation.listProposals(caller, filter);
  }

  public async listRemediationsAsync(
    caller: CallerContext,
    filter: Omit<ListRemediationsFilter, 'scopeType' | 'scopeId'> = {}
  ): Promise<RemediationProposal[]> {
    return await this.memoryRemediation.listProposalsAsync(caller, filter);
  }

  public listRemediationHistory(caller: CallerContext, proposalId: string): RemediationHistoryEvent[] {
    return this.memoryRemediation.listHistory(caller, proposalId);
  }

  public async listRemediationHistoryAsync(caller: CallerContext, proposalId: string): Promise<RemediationHistoryEvent[]> {
    return await this.memoryRemediation.listHistoryAsync(caller, proposalId);
  }

  public approveRemediationProposal(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    proposalId: string,
    decision: 'APPROVED' | 'REJECTED',
    options: { readonly reason?: string; readonly enqueueExecution?: boolean } = {}
  ): {
    readonly proposal: RemediationProposal;
    readonly approval: RemediationApprovalRecord;
    readonly job: BackgroundJob | null;
  } {
    return this.memoryRemediation.approveProposal(caller, principal, proposalId, decision, options);
  }

  public async approveRemediationProposalAsync(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    proposalId: string,
    decision: 'APPROVED' | 'REJECTED',
    options: { readonly reason?: string; readonly enqueueExecution?: boolean } = {}
  ): Promise<{
    readonly proposal: RemediationProposal;
    readonly approval: RemediationApprovalRecord;
    readonly job: BackgroundJob | null;
  }> {
    return await this.memoryRemediation.approveProposalAsync(caller, principal, proposalId, decision, options);
  }

  public cancelRemediationProposal(
    caller: CallerContext,
    proposalId: string,
    reason?: string
  ): RemediationProposal {
    return this.memoryRemediation.cancelProposal(caller, proposalId, reason);
  }

  public async cancelRemediationProposalAsync(
    caller: CallerContext,
    proposalId: string,
    reason?: string
  ): Promise<RemediationProposal> {
    return await this.memoryRemediation.cancelProposalAsync(caller, proposalId, reason);
  }

  public approveRemediationBatch(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    input: BatchApproveRemediationInput
  ): BatchApproveRemediationResult {
    return this.memoryRemediation.approveProposalsBatch(caller, principal, input);
  }

  public async approveRemediationBatchAsync(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    input: BatchApproveRemediationInput
  ): Promise<BatchApproveRemediationResult> {
    return await this.memoryRemediation.approveProposalsBatchAsync(caller, principal, input);
  }

  public listPendingRemediations(
    caller: CallerContext,
    limit?: number,
    offset?: number
  ): RemediationProposal[] {
    return this.memoryRemediation.listPendingApprovals(caller, limit, offset);
  }

  public async listPendingRemediationsAsync(
    caller: CallerContext,
    limit?: number,
    offset?: number
  ): Promise<RemediationProposal[]> {
    return await this.memoryRemediation.listPendingApprovalsAsync(caller, limit, offset);
  }

  public listProactiveScanRuns(
    caller: CallerContext,
    filter: Omit<ListProactiveScanRunsFilter, 'scopeType' | 'scopeId'> = {}
  ): ProactiveScanRun[] {
    return this.memoryRemediation.listScanRuns(caller, filter);
  }

  public async listProactiveScanRunsAsync(
    caller: CallerContext,
    filter: Omit<ListProactiveScanRunsFilter, 'scopeType' | 'scopeId'> = {}
  ): Promise<ProactiveScanRun[]> {
    return await this.memoryRemediation.listScanRunsAsync(caller, filter);
  }

  public getProactiveScanRun(caller: CallerContext, scanRunId: string): ProactiveScanRun {
    return this.memoryRemediation.getScanRun(caller, scanRunId);
  }

  public async getProactiveScanRunAsync(caller: CallerContext, scanRunId: string): Promise<ProactiveScanRun> {
    return await this.memoryRemediation.getScanRunAsync(caller, scanRunId);
  }

  public getRemediationPolicy(caller: CallerContext): RemediationApprovalPolicy {
    return this.memoryRemediation.getApprovalPolicy(caller);
  }

  public async getRemediationPolicyAsync(caller: CallerContext): Promise<RemediationApprovalPolicy> {
    return await this.memoryRemediation.getApprovalPolicyAsync(caller);
  }

  public updateRemediationPolicy(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    updates: UpdateRemediationPolicyInput
  ): { readonly policy: RemediationApprovalPolicy; readonly event: RemediationPolicyEvent } {
    return this.memoryRemediation.updateApprovalPolicy(caller, principal, updates);
  }

  public async updateRemediationPolicyAsync(
    caller: CallerContext,
    principal: AuthenticatedPrincipal | string,
    updates: UpdateRemediationPolicyInput
  ): Promise<{ readonly policy: RemediationApprovalPolicy; readonly event: RemediationPolicyEvent }> {
    return await this.memoryRemediation.updateApprovalPolicyAsync(caller, principal, updates);
  }

  public listRemediationPolicyHistory(
    caller: CallerContext,
    limit?: number,
    offset?: number
  ): RemediationPolicyEvent[] {
    return this.memoryRemediation.listApprovalPolicyHistory(caller, limit, offset);
  }

  public async listRemediationPolicyHistoryAsync(
    caller: CallerContext,
    limit?: number,
    offset?: number
  ): Promise<RemediationPolicyEvent[]> {
    return await this.memoryRemediation.listApprovalPolicyHistoryAsync(caller, limit, offset);
  }

  public runRemediationMaintenance(
    caller: CallerContext,
    options: { readonly config?: RemediationMaintenanceConfig; readonly now?: Date } = {}
  ): RemediationMaintenanceRun {
    return this.memoryRemediation.runRemediationMaintenance(caller, options);
  }

  public async runRemediationMaintenanceAsync(
    caller: CallerContext,
    options: { readonly config?: RemediationMaintenanceConfig; readonly now?: Date } = {}
  ): Promise<RemediationMaintenanceRun> {
    return await this.memoryRemediation.runRemediationMaintenanceAsync(caller, options);
  }

  public listRemediationMaintenanceRuns(
    caller: CallerContext,
    filter: Omit<ListRemediationMaintenanceRunsFilter, 'scopeType' | 'scopeId'> = {}
  ): RemediationMaintenanceRun[] {
    return this.memoryRemediation.listMaintenanceRuns(caller, filter);
  }

  public async listRemediationMaintenanceRunsAsync(
    caller: CallerContext,
    filter: Omit<ListRemediationMaintenanceRunsFilter, 'scopeType' | 'scopeId'> = {}
  ): Promise<RemediationMaintenanceRun[]> {
    return await this.memoryRemediation.listMaintenanceRunsAsync(caller, filter);
  }

  public getRemediationMetrics(caller: CallerContext): RemediationMetricsSummary {
    return this.memoryRemediation.getMetrics(caller);
  }

  public async getRemediationMetricsAsync(caller: CallerContext): Promise<RemediationMetricsSummary> {
    return await this.memoryRemediation.getMetricsAsync(caller);
  }

  // --- Conversations ---

  public createConversation(caller: CallerContext, input: CreateConversationInput): Conversation {
    return this.conversationService.createConversation(caller, input);
  }

  public async createConversationAsync(caller: CallerContext, input: CreateConversationInput): Promise<Conversation> {
    return await this.conversationService.createConversationAsync(caller, input);
  }

  public getConversation(caller: CallerContext, conversationId: string): Conversation {
    return this.conversationService.getConversation(caller, conversationId);
  }

  public async getConversationAsync(caller: CallerContext, conversationId: string): Promise<Conversation> {
    return await this.conversationService.getConversationAsync(caller, conversationId);
  }

  public listConversations(
    caller: CallerContext,
    filter: ListConversationsFilter = {}
  ): { conversations: Conversation[]; total: number } {
    return this.conversationService.listConversations(caller, filter);
  }

  public async listConversationsAsync(
    caller: CallerContext,
    filter: ListConversationsFilter = {}
  ): Promise<{ conversations: Conversation[]; total: number }> {
    return await this.conversationService.listConversationsAsync(caller, filter);
  }

  public updateConversation(
    caller: CallerContext,
    conversationId: string,
    input: UpdateConversationInput
  ): Conversation {
    return this.conversationService.updateConversation(caller, conversationId, input);
  }

  public async updateConversationAsync(
    caller: CallerContext,
    conversationId: string,
    input: UpdateConversationInput
  ): Promise<Conversation> {
    return await this.conversationService.updateConversationAsync(caller, conversationId, input);
  }

  public archiveConversation(caller: CallerContext, conversationId: string): Conversation {
    return this.conversationService.archiveConversation(caller, conversationId);
  }

  public async archiveConversationAsync(caller: CallerContext, conversationId: string): Promise<Conversation> {
    return await this.conversationService.archiveConversationAsync(caller, conversationId);
  }

  public deleteConversation(caller: CallerContext, conversationId: string): boolean {
    return this.conversationService.deleteConversation(caller, conversationId);
  }

  public async deleteConversationAsync(caller: CallerContext, conversationId: string): Promise<boolean> {
    return await this.conversationService.deleteConversationAsync(caller, conversationId);
  }

  public getConversationMessages(
    caller: CallerContext,
    conversationId: string,
    filter: ListMessagesFilter = {}
  ): { messages: ConversationMessage[]; total: number } {
    return this.conversationService.getMessages(caller, conversationId, filter);
  }

  public async getConversationMessagesAsync(
    caller: CallerContext,
    conversationId: string,
    filter: ListMessagesFilter = {}
  ): Promise<{ messages: ConversationMessage[]; total: number }> {
    return await this.conversationService.getMessagesAsync(caller, conversationId, filter);
  }

  public async sendConversationMessage(
    caller: CallerContext,
    conversationId: string,
    input: SendConversationMessageInput
  ): Promise<ConversationResponse> {
    return await this.conversationService.sendMessage(caller, conversationId, input);
  }

  // --- Internal Helpers ---

  private requirePermission(
    caller: CallerContext,
    permission: 'READ' | 'WRITE' | 'DELETE' | 'APPROVE'
  ): CallerContext {
    const verified = this.authorizer.verify(caller);
    const perms =
      verified.permissions instanceof Set ? verified.permissions : new Set(verified.permissions);

    if (!perms.has(permission)) {
      throw new SecurityViolationError(
        `Caller '${verified.actor}' lacks '${permission}' permission.`,
        'PERMISSION_DENIED'
      );
    }
    return verified;
  }

  private tryVerifyTaskScope(task: Task): ScopeIdentifier | null {
    try {
      return this.coordinator.verifyTaskScope(task);
    } catch {
      return null;
    }
  }

  private loadScopedTask(
    taskId: string,
    verifiedCaller: CallerContext
  ): { readonly task: Task; readonly scope: ScopeIdentifier } {
    if (!taskId || taskId === SYSTEM_SCHEDULER_TASK_ID) {
      throw new TaskNotFoundError(taskId || '');
    }

    const task = this.taskRepo.getTaskById(taskId);
    return this.verifyLoadedTaskAccess(taskId, task, verifiedCaller);
  }

  private async loadScopedTaskAsync(
    taskId: string,
    verifiedCaller: CallerContext
  ): Promise<{ readonly task: Task; readonly scope: ScopeIdentifier }> {
    if (!taskId || taskId === SYSTEM_SCHEDULER_TASK_ID) {
      throw new TaskNotFoundError(taskId || '');
    }

    const task = await this.taskRepo.getTaskByIdAsync(taskId);
    return this.verifyLoadedTaskAccess(taskId, task, verifiedCaller);
  }

  private verifyLoadedTaskAccess(
    taskId: string,
    task: Task | null,
    verifiedCaller: CallerContext
  ): { readonly task: Task; readonly scope: ScopeIdentifier } {
    if (!task) {
      throw new TaskNotFoundError(taskId);
    }

    const taskScope = this.tryVerifyTaskScope(task);
    if (
      !taskScope ||
      taskScope.scopeType !== verifiedCaller.scope.scopeType ||
      taskScope.scopeId !== verifiedCaller.scope.scopeId
    ) {
      throw new SecurityViolationError(
        `Task '${taskId}' is not accessible within caller scope '${verifiedCaller.scope.scopeType}:${verifiedCaller.scope.scopeId}'.`,
        'TASK_CALLER_SCOPE_MISMATCH'
      );
    }

    return { task, scope: taskScope };
  }

  private toPublicTask(task: Task, scope: ScopeIdentifier): PublicTaskView {
    const rawMeta = safeJsonParse(task.metadataJson);
    const safeMeta = scrubPublicData(rawMeta) as Record<string, unknown>;
    return {
      id: task.id,
      goal: defaultSecretScrubber.scrub(task.goal),
      status: task.status,
      currentStepIndex: task.currentStepIndex,
      scope,
      metadata: safeMeta,
      createdAt: task.createdAt,
      updatedAt: task.updatedAt,
      completedAt: task.completedAt,
      errorSummary: task.errorSummary ? defaultSecretScrubber.scrub(task.errorSummary) : null
    };
  }

  private toPublicApproval(req: ApprovalRequest): PublicApprovalView {
    return {
      id: req.id,
      taskId: req.taskId,
      stepId: req.stepId,
      riskTier: req.riskTier,
      actionSummary: defaultSecretScrubber.scrub(req.actionSummary),
      targetResource: defaultSecretScrubber.scrub(req.targetResource),
      parameterDiff: scrubPublicData(safeJsonParse(req.parameterDiffJson)) as Record<string, unknown>,
      decision: req.decision,
      decidedBy: req.decidedBy,
      decidedAt: req.decidedAt,
      expiresAt: req.expiresAt,
      createdAt: req.createdAt
    };
  }

  private toPublicStep(step: TaskStep): Record<string, unknown> {
    return {
      id: step.id,
      taskId: step.taskId,
      stepOrder: step.stepOrder,
      description: defaultSecretScrubber.scrub(step.description),
      toolName: step.toolName,
      toolArguments: scrubPublicData(safeJsonParse(step.toolArgumentsJson)),
      status: step.status,
      retryCount: step.retryCount,
      maxRetries: step.maxRetries,
      createdAt: step.createdAt,
      completedAt: step.completedAt
    };
  }

  private toPublicAuditEvent(event: AuditEvent): Record<string, unknown> {
    return {
      id: event.id,
      taskId: event.taskId,
      eventType: event.eventType,
      actor: event.actor,
      details: scrubPublicData(safeJsonParse(event.detailsJson)),
      payloadHash: event.payloadHash,
      timestamp: event.timestamp
    };
  }
}

/**
 * Backward and alias compatibility: DotsApp is the operational application runtime.
 */
export const DotsApp = DotsRuntime;
export type DotsApp = DotsRuntime;
