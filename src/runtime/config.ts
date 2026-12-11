/**
 * Next-Generation Dots AI Platform - Runtime Configuration (Phase 8C)
 *
 * Architectural Mandate:
 * Loads operational configuration from environment variables and explicit overrides
 * with safe local defaults, strict validation, and zero external config dependencies.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import type { ScopeIdentifier } from '../domain/types.ts';
import type { UserRole } from '../security/memory-authorizer.ts';
import { validateScope } from '../security/memory-authorizer.ts';
import type { TokenPrincipalConfig } from '../security/token-identity-provider.ts';
import type { LogLevel } from './logger.ts';
import { ValidationError } from '../domain/errors.ts';
import {
  DEFAULT_LOCAL_EMBEDDING_MODEL,
  DEFAULT_LOCAL_EMBEDDING_REVISION,
  DEFAULT_LOCAL_EMBEDDING_DIMENSIONS
} from '../memory/local-embedding-provider.ts';

export type ConfiguredProviderMode = 'mock' | 'gemini';
export type ConfiguredWebSearchProviderMode = 'duckduckgo' | 'searxng' | 'mock' | 'none';
export type ConfiguredEmbeddingProviderMode = 'none' | 'local' | 'mock';
export type ConfiguredLeaseBackendMode = 'sqlite' | 'postgres';
export type ConfiguredStorageBackendMode = 'sqlite' | 'postgres';

export interface DotsRuntimeConfig {
  readonly dbPath: string;
  readonly workspaceRoot: string;
  readonly host: string;
  readonly port: number;
  readonly hostSecret: string;
  readonly tokens: readonly TokenPrincipalConfig[];
  readonly provider: ConfiguredProviderMode;
  readonly geminiApiKey?: string;
  readonly geminiModelId: string;
  readonly logLevel: LogLevel;
  readonly silentLogs: boolean;
  readonly maxBodyBytes: number;
  readonly schedulerPollIntervalMs: number;
  readonly schedulerMaxConcurrent: number;
  readonly backgroundWorkerConcurrency: number;
  readonly backgroundPollIntervalMs: number;
  readonly workerLeaseDurationMs: number;
  readonly workerLeaseRenewIntervalMs: number;
  readonly maxTaskBudgetUsd: number;
  readonly autoApproveTier2: boolean;
  readonly autoApproveTier3: boolean;
  readonly enableDynamicReplan: boolean;
  readonly enableCompensation: boolean;
  readonly enableScheduler: boolean;
  readonly enableEvidenceVerification: boolean;
  readonly maxConversationHistory: number;
  readonly webSearchProvider: ConfiguredWebSearchProviderMode;
  readonly searxngUrl?: string;
  readonly embeddingProvider: ConfiguredEmbeddingProviderMode;
  readonly embeddingModelId: string;
  readonly embeddingModelRevision: string;
  readonly embeddingPollIntervalMs: number;
  readonly embeddingDimensions: number;
  readonly embeddingLocalModelPath?: string;
  readonly embeddingMinSemanticConfidence: number;
  readonly embeddingJobRetentionMs: number;
  readonly embeddingJobMaintenanceIntervalMs: number;
  readonly embeddingJobPruneBatchSize: number;
  readonly eventJournalRetentionMs: number;
  readonly eventJournalMaxRows: number;
  readonly eventJournalPruneIntervalMs: number;
  readonly sseMaxClientBufferBytes: number;
  readonly leaseBackend: ConfiguredLeaseBackendMode;
  readonly postgresLeaseUrl?: string;
  readonly storageBackend: ConfiguredStorageBackendMode;
  readonly postgresUrl?: string;
  readonly postgresPoolMax: number;
  readonly postgresIdleTimeoutMs: number;
  readonly postgresConnectionTimeoutMs: number;
  readonly postgresSsl: boolean;
}

export interface LoadRuntimeConfigOverrides {
  readonly dbPath?: string;
  readonly workspaceRoot?: string;
  readonly host?: string;
  readonly port?: number;
  readonly hostSecret?: string;
  readonly tokens?: readonly TokenPrincipalConfig[];
  readonly provider?: ConfiguredProviderMode;
  readonly geminiApiKey?: string;
  readonly geminiModelId?: string;
  readonly logLevel?: LogLevel;
  readonly silentLogs?: boolean;
  readonly maxBodyBytes?: number;
  readonly schedulerPollIntervalMs?: number;
  readonly schedulerMaxConcurrent?: number;
  readonly backgroundWorkerConcurrency?: number;
  readonly backgroundPollIntervalMs?: number;
  readonly workerLeaseDurationMs?: number;
  readonly workerLeaseRenewIntervalMs?: number;
  readonly maxTaskBudgetUsd?: number;
  readonly autoApproveTier2?: boolean;
  readonly autoApproveTier3?: boolean;
  readonly enableDynamicReplan?: boolean;
  readonly enableCompensation?: boolean;
  readonly enableScheduler?: boolean;
  readonly enableEvidenceVerification?: boolean;
  readonly maxConversationHistory?: number;
  readonly webSearchProvider?: ConfiguredWebSearchProviderMode;
  readonly searxngUrl?: string;
  readonly embeddingProvider?: ConfiguredEmbeddingProviderMode;
  readonly embeddingModelId?: string;
  readonly embeddingModelRevision?: string;
  readonly embeddingPollIntervalMs?: number;
  readonly embeddingDimensions?: number;
  readonly embeddingLocalModelPath?: string;
  readonly embeddingMinSemanticConfidence?: number;
  readonly embeddingJobRetentionMs?: number;
  readonly embeddingJobMaintenanceIntervalMs?: number;
  readonly embeddingJobPruneBatchSize?: number;
  readonly eventJournalRetentionMs?: number;
  readonly eventJournalMaxRows?: number;
  readonly eventJournalPruneIntervalMs?: number;
  readonly sseMaxClientBufferBytes?: number;
  readonly leaseBackend?: ConfiguredLeaseBackendMode;
  readonly postgresLeaseUrl?: string;
  readonly storageBackend?: ConfiguredStorageBackendMode;
  readonly postgresUrl?: string;
  readonly postgresPoolMax?: number;
  readonly postgresIdleTimeoutMs?: number;
  readonly postgresConnectionTimeoutMs?: number;
  readonly postgresSsl?: boolean;
  readonly requireTokens?: boolean;
  readonly env?: Record<string, string | undefined>;
}

const VALID_LOG_LEVELS: ReadonlySet<string> = new Set(['debug', 'info', 'warn', 'error']);
const VALID_ROLES: ReadonlySet<string> = new Set(['ADMIN', 'MEMBER', 'VIEWER']);

function parsePositiveInt(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const num = Number(raw);
  if (!Number.isInteger(num) || num <= 0) {
    throw new ValidationError(`Configuration '${name}' must be a positive integer. Received '${raw}'.`);
  }
  return num;
}

function parsePositiveFloat(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) {
    throw new ValidationError(`Configuration '${name}' must be a positive number. Received '${raw}'.`);
  }
  return num;
}

function parseBoolean(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const lower = raw.trim().toLowerCase();
  if (lower === 'true' || lower === '1' || lower === 'yes') {
    return true;
  }
  if (lower === 'false' || lower === '0' || lower === 'no') {
    return false;
  }
  throw new ValidationError(`Boolean configuration value expected, received '${raw}'.`);
}

export function parseScopeSpec(spec: string): ScopeIdentifier {
  const trimmed = spec.trim();
  const idx = trimmed.indexOf(':');
  if (idx === -1) {
    throw new ValidationError(`Invalid scope '${spec}'. Expected 'GLOBAL:default' or 'WORKSPACE:<id>'.`);
  }
  const scopeType = trimmed.slice(0, idx) as ScopeIdentifier['scopeType'];
  const scopeId = trimmed.slice(idx + 1);
  validateScope(scopeType, scopeId);
  return { scopeType, scopeId };
}

export function parseTokenConfigsFromEnv(
  env: Record<string, string | undefined>
): TokenPrincipalConfig[] {
  const tokensJson = env.DOTS_TOKENS_JSON;
  if (tokensJson && tokensJson.trim() !== '') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(tokensJson);
    } catch (err) {
      throw new ValidationError(
        `DOTS_TOKENS_JSON is not valid JSON: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (!Array.isArray(parsed)) {
      throw new ValidationError('DOTS_TOKENS_JSON must be a JSON array of token configurations.');
    }
    return parsed as TokenPrincipalConfig[];
  }

  const singleToken = env.DOTS_API_TOKEN;
  if (singleToken && singleToken.trim() !== '') {
    const roleRaw = (env.DOTS_TOKEN_ROLE ?? 'ADMIN').trim().toUpperCase();
    if (!VALID_ROLES.has(roleRaw)) {
      throw new ValidationError(`Invalid DOTS_TOKEN_ROLE '${roleRaw}'. Must be ADMIN, MEMBER, or VIEWER.`);
    }

    const scopesRaw = env.DOTS_TOKEN_SCOPES;
    const permittedScopes: ScopeIdentifier[] =
      scopesRaw && scopesRaw.trim() !== ''
        ? scopesRaw.split(',').map((s) => parseScopeSpec(s))
        : [{ scopeType: 'GLOBAL', scopeId: 'default' }];

    return [
      {
        token: singleToken.trim(),
        principalId: (env.DOTS_TOKEN_PRINCIPAL ?? 'local-admin').trim() || 'local-admin',
        role: roleRaw as UserRole,
        permittedScopes
      }
    ];
  }

  return [];
}

export function resolveOrCreateHostSecret(dbPath: string, configuredSecret?: string): string {
  if (configuredSecret && configuredSecret.trim() !== '') {
    const trimmed = configuredSecret.trim();
    if (!/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      throw new ValidationError('DOTS_HOST_SECRET must be a 64-character hexadecimal string (32 bytes).');
    }
    return trimmed;
  }

  if (dbPath === ':memory:') {
    return randomBytes(32).toString('hex');
  }

  const resolvedDb = resolve(dbPath);
  const dataDir = dirname(resolvedDb);
  mkdirSync(dataDir, { recursive: true });

  const secretPath = resolve(dataDir, '.dots-host-secret');
  if (existsSync(secretPath)) {
    const existing = readFileSync(secretPath, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(existing)) {
      return existing;
    }
  }

  const generated = randomBytes(32).toString('hex');
  writeFileSync(secretPath, `${generated}\n`, { encoding: 'utf8', mode: 0o600 });
  return generated;
}

export function loadRuntimeConfig(overrides: LoadRuntimeConfigOverrides = {}): DotsRuntimeConfig {
  const env = overrides.env ?? process.env;

  const dbPath = overrides.dbPath ?? (env.DOTS_DB_PATH?.trim() || resolve(process.cwd(), 'data', 'dots.db'));
  const workspaceRoot = resolve(overrides.workspaceRoot ?? (env.DOTS_WORKSPACE_ROOT?.trim() || process.cwd()));
  const host = overrides.host ?? (env.DOTS_HOST?.trim() || '127.0.0.1');
  const port = overrides.port ?? parsePositiveInt(env.DOTS_PORT, 3847, 'DOTS_PORT');

  const logLevelRaw = (overrides.logLevel ?? env.DOTS_LOG_LEVEL?.trim() ?? 'info').toLowerCase();
  if (!VALID_LOG_LEVELS.has(logLevelRaw)) {
    throw new ValidationError(`Invalid log level '${logLevelRaw}'. Must be debug, info, warn, or error.`);
  }

  const geminiApiKey = overrides.geminiApiKey ?? (env.GEMINI_API_KEY?.trim() || undefined);
  const providerRaw = (
    overrides.provider ??
    env.DOTS_PROVIDER?.trim() ??
    (geminiApiKey ? 'gemini' : 'mock')
  ).toLowerCase();

  if (providerRaw !== 'mock' && providerRaw !== 'gemini') {
    throw new ValidationError(`Invalid provider '${providerRaw}'. Must be 'mock' or 'gemini'.`);
  }
  if (providerRaw === 'gemini' && !geminiApiKey) {
    throw new ValidationError("Provider 'gemini' selected but GEMINI_API_KEY is not configured.");
  }

  const tokens = overrides.tokens ? [...overrides.tokens] : parseTokenConfigsFromEnv(env);
  if ((overrides.requireTokens ?? true) && tokens.length === 0) {
    throw new ValidationError(
      'No API tokens configured. Set DOTS_API_TOKEN (min 8 chars) or DOTS_TOKENS_JSON.'
    );
  }

  if (dbPath !== ':memory:') {
    mkdirSync(dirname(resolve(dbPath)), { recursive: true });
  }

  const hostSecret = resolveOrCreateHostSecret(dbPath, overrides.hostSecret ?? env.DOTS_HOST_SECRET);

  const webSearchProviderRaw = (
    overrides.webSearchProvider ??
    env.DOTS_WEB_SEARCH_PROVIDER?.trim() ??
    (env.DOTS_SEARXNG_URL ? 'searxng' : 'none')
  ).toLowerCase();

  const VALID_WEB_SEARCH_PROVIDERS: ReadonlySet<string> = new Set(['duckduckgo', 'searxng', 'mock', 'none']);
  if (!VALID_WEB_SEARCH_PROVIDERS.has(webSearchProviderRaw)) {
    throw new ValidationError(
      `Invalid web search provider '${webSearchProviderRaw}'. Must be 'duckduckgo', 'searxng', 'mock', or 'none'.`
    );
  }

  const searxngUrl = overrides.searxngUrl ?? (env.DOTS_SEARXNG_URL?.trim() || undefined);
  if (webSearchProviderRaw === 'searxng' && (!searxngUrl || searxngUrl.trim() === '')) {
    throw new ValidationError("Web search provider 'searxng' selected but DOTS_SEARXNG_URL is not configured.");
  }

  const embeddingProviderRaw = (
    overrides.embeddingProvider ??
    env.DOTS_EMBEDDING_PROVIDER?.trim() ??
    'none'
  ).toLowerCase();

  const VALID_EMBEDDING_PROVIDERS: ReadonlySet<string> = new Set(['none', 'local', 'mock']);
  if (!VALID_EMBEDDING_PROVIDERS.has(embeddingProviderRaw)) {
    throw new ValidationError(
      `Invalid embedding provider '${embeddingProviderRaw}'. Must be 'none', 'local', or 'mock'.`
    );
  }

  const embeddingPollIntervalMs =
    overrides.embeddingPollIntervalMs ??
    parsePositiveInt(env.DOTS_EMBEDDING_POLL_INTERVAL_MS, 1000, 'DOTS_EMBEDDING_POLL_INTERVAL_MS');

  const rawModelId = overrides.embeddingModelId ?? env.DOTS_EMBEDDING_MODEL_ID?.trim();
  if (rawModelId !== undefined && rawModelId.trim() === '') {
    throw new ValidationError("Configuration 'DOTS_EMBEDDING_MODEL_ID' must be a non-empty string.");
  }
  const defaultModelId = embeddingProviderRaw === 'mock'
    ? 'mock-deterministic-v1'
    : DEFAULT_LOCAL_EMBEDDING_MODEL;
  const embeddingModelId = rawModelId || defaultModelId;

  const rawRevision = overrides.embeddingModelRevision ?? env.DOTS_EMBEDDING_MODEL_REVISION?.trim();
  if (rawRevision !== undefined && rawRevision.trim() === '') {
    throw new ValidationError("Configuration 'DOTS_EMBEDDING_MODEL_REVISION' must be a non-empty string.");
  }
  const embeddingModelRevision = rawRevision || DEFAULT_LOCAL_EMBEDDING_REVISION;

  if (overrides.embeddingDimensions !== undefined) {
    if (!Number.isInteger(overrides.embeddingDimensions) || overrides.embeddingDimensions <= 0) {
      throw new ValidationError(
        `Configuration 'embeddingDimensions' must be a positive integer. Received '${overrides.embeddingDimensions}'.`
      );
    }
  }
  const embeddingDimensions = overrides.embeddingDimensions ?? DEFAULT_LOCAL_EMBEDDING_DIMENSIONS;

  const defaultLocalModelPath =
    env.DOTS_EMBEDDING_LOCAL_MODEL_PATH?.trim() ||
    (existsSync(resolve(homedir(), '.cache', 'dots-models'))
      ? resolve(homedir(), '.cache', 'dots-models')
      : undefined);
  const embeddingLocalModelPath = overrides.embeddingLocalModelPath ?? defaultLocalModelPath;

  let embeddingMinSemanticConfidence = 0.20;
  if (overrides.embeddingMinSemanticConfidence !== undefined) {
    if (
      typeof overrides.embeddingMinSemanticConfidence !== 'number' ||
      !Number.isFinite(overrides.embeddingMinSemanticConfidence) ||
      overrides.embeddingMinSemanticConfidence < 0 ||
      overrides.embeddingMinSemanticConfidence > 1
    ) {
      throw new ValidationError(
        `Configuration 'embeddingMinSemanticConfidence' must be a number between 0.0 and 1.0. Received '${overrides.embeddingMinSemanticConfidence}'.`
      );
    }
    embeddingMinSemanticConfidence = overrides.embeddingMinSemanticConfidence;
  } else if (
    env.DOTS_EMBEDDING_MIN_SEMANTIC_CONFIDENCE !== undefined &&
    env.DOTS_EMBEDDING_MIN_SEMANTIC_CONFIDENCE.trim() !== ''
  ) {
    const parsed = Number(env.DOTS_EMBEDDING_MIN_SEMANTIC_CONFIDENCE);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1) {
      throw new ValidationError(
        `Configuration 'DOTS_EMBEDDING_MIN_SEMANTIC_CONFIDENCE' must be a number between 0.0 and 1.0. Received '${env.DOTS_EMBEDDING_MIN_SEMANTIC_CONFIDENCE}'.`
      );
    }
    embeddingMinSemanticConfidence = parsed;
  }

  let embeddingJobRetentionMs = 14 * 24 * 60 * 60 * 1000;
  if (overrides.embeddingJobRetentionMs !== undefined) {
    if (typeof overrides.embeddingJobRetentionMs !== 'number' || !Number.isFinite(overrides.embeddingJobRetentionMs) || overrides.embeddingJobRetentionMs < 0) {
      throw new ValidationError(
        `Configuration 'embeddingJobRetentionMs' must be a non-negative number. Received '${overrides.embeddingJobRetentionMs}'.`
      );
    }
    embeddingJobRetentionMs = overrides.embeddingJobRetentionMs;
  } else if (env.DOTS_EMBEDDING_JOB_RETENTION_MS !== undefined && env.DOTS_EMBEDDING_JOB_RETENTION_MS.trim() !== '') {
    const parsed = Number(env.DOTS_EMBEDDING_JOB_RETENTION_MS);
    if (!Number.isFinite(parsed) || parsed < 0) {
      throw new ValidationError(
        `Configuration 'DOTS_EMBEDDING_JOB_RETENTION_MS' must be a non-negative number. Received '${env.DOTS_EMBEDDING_JOB_RETENTION_MS}'.`
      );
    }
    embeddingJobRetentionMs = parsed;
  } else if (env.DOTS_EMBEDDING_JOB_RETENTION_DAYS !== undefined && env.DOTS_EMBEDDING_JOB_RETENTION_DAYS.trim() !== '') {
    const parsedDays = Number(env.DOTS_EMBEDDING_JOB_RETENTION_DAYS);
    if (!Number.isFinite(parsedDays) || parsedDays < 0) {
      throw new ValidationError(
        `Configuration 'DOTS_EMBEDDING_JOB_RETENTION_DAYS' must be a non-negative number. Received '${env.DOTS_EMBEDDING_JOB_RETENTION_DAYS}'.`
      );
    }
    embeddingJobRetentionMs = Math.round(parsedDays * 24 * 60 * 60 * 1000);
  }

  let embeddingJobMaintenanceIntervalMs = 60 * 60 * 1000;
  if (overrides.embeddingJobMaintenanceIntervalMs !== undefined) {
    if (typeof overrides.embeddingJobMaintenanceIntervalMs !== 'number' || !Number.isInteger(overrides.embeddingJobMaintenanceIntervalMs) || overrides.embeddingJobMaintenanceIntervalMs < 1000) {
      throw new ValidationError(
        `Configuration 'embeddingJobMaintenanceIntervalMs' must be an integer >= 1000 ms. Received '${overrides.embeddingJobMaintenanceIntervalMs}'.`
      );
    }
    embeddingJobMaintenanceIntervalMs = overrides.embeddingJobMaintenanceIntervalMs;
  } else if (env.DOTS_EMBEDDING_JOB_MAINTENANCE_INTERVAL_MS !== undefined && env.DOTS_EMBEDDING_JOB_MAINTENANCE_INTERVAL_MS.trim() !== '') {
    const parsed = Number(env.DOTS_EMBEDDING_JOB_MAINTENANCE_INTERVAL_MS);
    if (!Number.isInteger(parsed) || parsed < 1000) {
      throw new ValidationError(
        `Configuration 'DOTS_EMBEDDING_JOB_MAINTENANCE_INTERVAL_MS' must be an integer >= 1000 ms. Received '${env.DOTS_EMBEDDING_JOB_MAINTENANCE_INTERVAL_MS}'.`
      );
    }
    embeddingJobMaintenanceIntervalMs = parsed;
  }

  let embeddingJobPruneBatchSize = 500;
  if (overrides.embeddingJobPruneBatchSize !== undefined) {
    if (typeof overrides.embeddingJobPruneBatchSize !== 'number' || !Number.isInteger(overrides.embeddingJobPruneBatchSize) || overrides.embeddingJobPruneBatchSize <= 0) {
      throw new ValidationError(
        `Configuration 'embeddingJobPruneBatchSize' must be a positive integer. Received '${overrides.embeddingJobPruneBatchSize}'.`
      );
    }
    embeddingJobPruneBatchSize = overrides.embeddingJobPruneBatchSize;
  } else if (env.DOTS_EMBEDDING_JOB_PRUNE_BATCH_SIZE !== undefined && env.DOTS_EMBEDDING_JOB_PRUNE_BATCH_SIZE.trim() !== '') {
    const parsed = Number(env.DOTS_EMBEDDING_JOB_PRUNE_BATCH_SIZE);
    if (!Number.isInteger(parsed) || parsed <= 0) {
      throw new ValidationError(
        `Configuration 'DOTS_EMBEDDING_JOB_PRUNE_BATCH_SIZE' must be a positive integer. Received '${env.DOTS_EMBEDDING_JOB_PRUNE_BATCH_SIZE}'.`
      );
    }
    embeddingJobPruneBatchSize = parsed;
  }

  let enableEvidenceVerification = false;
  if (overrides.enableEvidenceVerification !== undefined) {
    if (typeof overrides.enableEvidenceVerification !== 'boolean') {
      throw new ValidationError(
        `Configuration 'enableEvidenceVerification' must be a boolean. Received '${String(overrides.enableEvidenceVerification)}'.`
      );
    }
    enableEvidenceVerification = overrides.enableEvidenceVerification;
  } else {
    enableEvidenceVerification = parseBoolean(env.DOTS_ENABLE_EVIDENCE_VERIFICATION, false);
  }

  const storageBackendRaw = (
    overrides.storageBackend ??
    env.DOTS_STORAGE_BACKEND?.trim() ??
    'sqlite'
  ).toLowerCase();
  if (storageBackendRaw !== 'sqlite' && storageBackendRaw !== 'postgres') {
    throw new ValidationError(`Invalid storageBackend '${storageBackendRaw}'. Must be 'sqlite' or 'postgres'.`);
  }

  const explicitLeaseBackend =
    overrides.leaseBackend ??
    (env.DOTS_LEASE_BACKEND?.trim() ? env.DOTS_LEASE_BACKEND.trim().toLowerCase() : undefined);
  if (explicitLeaseBackend !== undefined && explicitLeaseBackend !== 'sqlite' && explicitLeaseBackend !== 'postgres') {
    throw new ValidationError(`Invalid leaseBackend '${explicitLeaseBackend}'. Must be 'sqlite' or 'postgres'.`);
  }
  if (storageBackendRaw === 'postgres' && explicitLeaseBackend === 'sqlite') {
    throw new ValidationError(
      "Incompatible backend configuration: storageBackend='postgres' cannot be combined with leaseBackend='sqlite'."
    );
  }
  const leaseBackendRaw = explicitLeaseBackend ?? (storageBackendRaw === 'postgres' ? 'postgres' : 'sqlite');

  const postgresUrl =
    overrides.postgresUrl ??
    (env.DOTS_POSTGRES_URL?.trim() ||
      (storageBackendRaw === 'postgres' ? env.DATABASE_URL?.trim() : undefined) ||
      undefined);
  const postgresLeaseUrl =
    overrides.postgresLeaseUrl ??
    (env.DOTS_POSTGRES_LEASE_URL?.trim() || env.DATABASE_URL?.trim() || postgresUrl || undefined);

  const postgresPoolMax =
    overrides.postgresPoolMax ?? parsePositiveInt(env.DOTS_POSTGRES_POOL_MAX, 10, 'DOTS_POSTGRES_POOL_MAX');
  const postgresIdleTimeoutMs =
    overrides.postgresIdleTimeoutMs ??
    parsePositiveInt(env.DOTS_POSTGRES_IDLE_TIMEOUT_MS, 30_000, 'DOTS_POSTGRES_IDLE_TIMEOUT_MS');
  const postgresConnectionTimeoutMs =
    overrides.postgresConnectionTimeoutMs ??
    parsePositiveInt(env.DOTS_POSTGRES_CONNECTION_TIMEOUT_MS, 10_000, 'DOTS_POSTGRES_CONNECTION_TIMEOUT_MS');
  const postgresSsl = overrides.postgresSsl ?? parseBoolean(env.DOTS_POSTGRES_SSL, false);

  return {
    dbPath,
    workspaceRoot,
    host,
    port,
    hostSecret,
    tokens,
    provider: providerRaw as ConfiguredProviderMode,
    geminiApiKey,
    geminiModelId: overrides.geminiModelId ?? (env.GEMINI_MODEL_ID?.trim() || 'gemini-2.5-flash'),
    logLevel: logLevelRaw as LogLevel,
    silentLogs: overrides.silentLogs ?? false,
    maxBodyBytes: overrides.maxBodyBytes ?? parsePositiveInt(env.DOTS_MAX_BODY_BYTES, 1_048_576, 'DOTS_MAX_BODY_BYTES'),
    schedulerPollIntervalMs:
      overrides.schedulerPollIntervalMs ?? parsePositiveInt(env.DOTS_SCHEDULER_POLL_MS, 1000, 'DOTS_SCHEDULER_POLL_MS'),
    schedulerMaxConcurrent:
      overrides.schedulerMaxConcurrent ?? parsePositiveInt(env.DOTS_SCHEDULER_MAX_CONCURRENT, 2, 'DOTS_SCHEDULER_MAX_CONCURRENT'),
    backgroundWorkerConcurrency:
      overrides.backgroundWorkerConcurrency ?? parsePositiveInt(env.DOTS_BACKGROUND_WORKER_CONCURRENCY, 3, 'DOTS_BACKGROUND_WORKER_CONCURRENCY'),
    backgroundPollIntervalMs:
      overrides.backgroundPollIntervalMs ?? parsePositiveInt(env.DOTS_BACKGROUND_POLL_MS, 500, 'DOTS_BACKGROUND_POLL_MS'),
    workerLeaseDurationMs:
      overrides.workerLeaseDurationMs ?? parsePositiveInt(env.DOTS_WORKER_LEASE_MS, 30_000, 'DOTS_WORKER_LEASE_MS'),
    workerLeaseRenewIntervalMs:
      overrides.workerLeaseRenewIntervalMs ?? parsePositiveInt(env.DOTS_WORKER_LEASE_RENEW_MS, 10_000, 'DOTS_WORKER_LEASE_RENEW_MS'),
    maxTaskBudgetUsd:
      overrides.maxTaskBudgetUsd ?? parsePositiveFloat(env.DOTS_MAX_TASK_BUDGET_USD, 0.5, 'DOTS_MAX_TASK_BUDGET_USD'),
    autoApproveTier2: overrides.autoApproveTier2 ?? parseBoolean(env.DOTS_AUTO_APPROVE_TIER2, true),
    autoApproveTier3: overrides.autoApproveTier3 ?? parseBoolean(env.DOTS_AUTO_APPROVE_TIER3, false),
    enableDynamicReplan: overrides.enableDynamicReplan ?? parseBoolean(env.DOTS_ENABLE_DYNAMIC_REPLAN, false),
    enableCompensation: overrides.enableCompensation ?? parseBoolean(env.DOTS_ENABLE_COMPENSATION, true),
    enableScheduler: overrides.enableScheduler ?? parseBoolean(env.DOTS_ENABLE_SCHEDULER, true),
    enableEvidenceVerification,
    maxConversationHistory:
      overrides.maxConversationHistory ??
      parsePositiveInt(env.DOTS_MAX_CONVERSATION_HISTORY, 50, 'DOTS_MAX_CONVERSATION_HISTORY'),
    webSearchProvider: webSearchProviderRaw as ConfiguredWebSearchProviderMode,
    searxngUrl,
    embeddingProvider: embeddingProviderRaw as ConfiguredEmbeddingProviderMode,
    embeddingModelId,
    embeddingModelRevision,
    embeddingPollIntervalMs,
    embeddingDimensions,
    embeddingLocalModelPath,
    embeddingMinSemanticConfidence,
    embeddingJobRetentionMs,
    embeddingJobMaintenanceIntervalMs,
    embeddingJobPruneBatchSize,
    eventJournalRetentionMs:
      overrides.eventJournalRetentionMs ??
      parsePositiveInt(env.DOTS_EVENT_JOURNAL_RETENTION_MS, 7 * 24 * 60 * 60_000, 'DOTS_EVENT_JOURNAL_RETENTION_MS'),
    eventJournalMaxRows:
      overrides.eventJournalMaxRows ??
      parsePositiveInt(env.DOTS_EVENT_JOURNAL_MAX_ROWS, 50_000, 'DOTS_EVENT_JOURNAL_MAX_ROWS'),
    eventJournalPruneIntervalMs:
      overrides.eventJournalPruneIntervalMs ??
      parsePositiveInt(env.DOTS_EVENT_JOURNAL_PRUNE_INTERVAL_MS, 60_000, 'DOTS_EVENT_JOURNAL_PRUNE_INTERVAL_MS'),
    sseMaxClientBufferBytes:
      overrides.sseMaxClientBufferBytes ??
      parsePositiveInt(env.DOTS_SSE_MAX_BUFFER_BYTES, 524_288, 'DOTS_SSE_MAX_BUFFER_BYTES'),
    leaseBackend: leaseBackendRaw as ConfiguredLeaseBackendMode,
    postgresLeaseUrl,
    storageBackend: storageBackendRaw as ConfiguredStorageBackendMode,
    postgresUrl,
    postgresPoolMax,
    postgresIdleTimeoutMs,
    postgresConnectionTimeoutMs,
    postgresSsl
  };
}
