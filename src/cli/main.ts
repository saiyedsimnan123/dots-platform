#!/usr/bin/env node
/**
 * Next-Generation Dots AI Platform - CLI Entrypoint (Phase 8A)
 *
 * Architectural Mandate:
 * Provides an ergonomic, local-first terminal interface for task execution,
 * status inspection, human-in-the-loop approvals, memory governance,
 * persistent schedules, and launching the HTTP REST/SSE server.
 */

import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import type {
  ApprovalDecision,
  BackgroundJobApprovalStatus,
  BackgroundJobKind,
  BackgroundJobStatus,
  ClaimConflictType,
  ConversationMessageRole,
  ConversationStatus,
  CreateBackgroundJobInput,
  CreateScheduleInput,
  ImportConflictStrategy,
  MemoryCategory,
  MemoryExportBundle,
  MemoryMaintenanceConfig,
  MemoryMaintenanceOperation,
  MemoryStatus,
  MissedRunPolicy,
  ProposalDecision,
  ProactiveScanRunStatus,
  RemediationActionType,
  RemediationApproverRole,
  RemediationFindingType,
  RemediationStatus,
  ScheduleStatus,
  ScopeIdentifier,
  TaskStatus,
  UpdateScheduleInput,
  WorkerLeaseResourceType,
  WorkerLeaseStatus
} from '../domain/types.ts';
import { ValidationError } from '../domain/errors.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';
import { parseScopeSpec } from '../runtime/config.ts';
import {
  DotsRuntime,
  scrubPublicData,
  toPublicConversationView,
  toPublicMessageView,
  type DotsRuntimeOptions
} from '../runtime/app.ts';
import { DotsHttpServer } from '../api/http-server.ts';

export interface CliIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
}

interface ParsedArgs {
  readonly positionals: string[];
  readonly flags: Map<string, string | boolean>;
}

const BOOLEAN_FLAGS: ReadonlySet<string> = new Set([
  'json',
  'help',
  'no-wait',
  'no-resume',
  'reject',
  'include-archived',
  'include-historical',
  'dry-run',
  'hard',
  'require-approval',
  'paused',
  'dead-lettered',
  'propose',
  'no-enqueue'
]);

function parseArgv(argv: readonly string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        flags.set(arg.slice(2, eqIdx), arg.slice(eqIdx + 1));
      } else {
        const key = arg.slice(2);
        if (BOOLEAN_FLAGS.has(key)) {
          flags.set(key, true);
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith('--')) {
            flags.set(key, next);
            i++;
          } else {
            flags.set(key, true);
          }
        }
      }
    } else if (arg === '-h') {
      flags.set('help', true);
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, flags };
}

function getStringFlag(flags: Map<string, string | boolean>, key: string): string | undefined {
  const val = flags.get(key);
  return typeof val === 'string' ? val : undefined;
}

function getOptionalRequiredStringFlag(flags: Map<string, string | boolean>, key: string): string | undefined {
  if (!flags.has(key)) {
    return undefined;
  }
  const val = flags.get(key);
  if (typeof val !== 'string' || val.trim() === '') {
    throw new ValidationError(`Flag '--${key}' requires a non-empty value.`);
  }
  return val.trim();
}

function getIntFlag(flags: Map<string, string | boolean>, key: string): number | undefined {
  if (!flags.has(key)) {
    return undefined;
  }
  const val = flags.get(key);
  if (typeof val !== 'string' || val.trim() === '') {
    throw new ValidationError(`Flag '--${key}' must be a non-negative integer.`);
  }
  const n = Number(val);
  if (!Number.isInteger(n) || n < 0) {
    throw new ValidationError(`Flag '--${key}' must be a non-negative integer.`);
  }
  return n;
}

function getBoolFlag(flags: Map<string, string | boolean>, key: string): boolean {
  return flags.get(key) === true;
}

function parseConflictFlags(flags: Map<string, string | boolean>): {
  readonly memoryId?: string;
  readonly claimId?: string;
  readonly conflictType?: ClaimConflictType;
  readonly includeHistorical: boolean;
  readonly limit?: number;
  readonly offset?: number;
} {
  return {
    memoryId: getOptionalRequiredStringFlag(flags, 'memory-id'),
    claimId: getOptionalRequiredStringFlag(flags, 'claim-id'),
    conflictType: getOptionalRequiredStringFlag(flags, 'conflict-type') as ClaimConflictType | undefined,
    includeHistorical: flags.get('include-historical') === true,
    limit: getIntFlag(flags, 'limit'),
    offset: getIntFlag(flags, 'offset')
  };
}

function requireArg(val: string | undefined, label: string): string {
  if (!val || val.trim() === '') {
    throw new ValidationError(`Missing required argument: ${label}.`);
  }
  return val;
}

function parseOptionalJson(raw: string | undefined, flagName: string): Record<string, unknown> | undefined {
  if (!raw || raw.trim() === '') {
    return undefined;
  }
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new ValidationError(`Flag '--${flagName}' must be a valid JSON object.`);
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof ValidationError) throw err;
    throw new ValidationError(`Flag '--${flagName}' contains invalid JSON: ${err instanceof Error ? err.message : String(err)}.`);
  }
}

function renderHelp(): string {
  return [
    'Dots AI Platform CLI',
    '',
    'Usage:',
    '  dots <command> [options]',
    '',
    'Global Options:',
    '  --token <token>         API bearer token (or DOTS_API_TOKEN env)',
    '  --scope <scope>         Scope (GLOBAL:default or WORKSPACE:<id>)',
    '  --server <url>          Remote Dots HTTP server URL (or DOTS_SERVER_URL env)',
    '  --db <path>             SQLite database path (local mode, or DOTS_DB_PATH)',
    '  --workspace <path>      Sandboxed workspace root (local mode)',
    '  --json                  Print scrubbed JSON output',
    '  --help, -h              Show this help message',
    '',
    'Commands:',
    '  serve [--host <host>] [--port <port>]',
    '  run <goal> [--description <desc>] [--agent <agentId>] [--params <json>] [--no-wait]',
    '  status [taskId] [--status <status>] [--limit <n>]',
    '  cancel <taskId> [--reason <text>]',
    '  task submit <objective> [--description <desc>] [--agent <agentId>] [--params <json>] [--no-wait]',
    '  task list [--status <status>] [--agent <agentId>] [--limit <n>] [--offset <n>]',
    '  task get <id>',
    '  task status <id>',
    '  task result <id>',
    '  task run <id>',
    '  task cancel <id> [--reason <text>]',
    '  tools list',
    '  agents list',
    '  approvals [--decision <PENDING|APPROVED|REJECTED|EXPIRED>] [--limit <n>]',
    '  approve <approvalId> [--reject] [--no-resume]',
    '  memory list [--category <cat>] [--status <status>] [--limit <n>]',
    '  memory get <id>',
    '  memory create --category <cat> --key <key> --content <text> [--tags a,b] [--priority <n>]',
    '  memory update <id> [--content <text>] [--category <cat>] [--tags a,b] [--priority <n>]',
    '  memory archive <id>',
    '  memory delete <id>',
    '  memory approve <id> [--reason <text>]',
    '  memory reject <id> [--reason <text>]',
    '  memory conflicts [--memory-id <id>] [--claim-id <id>] [--conflict-type <EXPLICIT_CONTRADICTION|VERIFIED_CONTRADICTION|OPPOSING_VERIFICATIONS|VERIFIER_DISAGREEMENT|INCOMPARABLE_CONDITIONS>] [--include-historical] [--limit <n>] [--offset <n>]',
    '  memory export [--category <cat>] [--include-archived] [--out <file>]',
    '  memory import <file> [--strategy <FAIL|SKIP|OVERWRITE>]',
    '  memory purge [--ids a,b | --older-than <iso>] [--dry-run] [--max-batch <n>]',
    '  schedule create --name <name> --goal <goal> (--run-at <iso> | --interval-ms <ms> | --cron <expr>) [--timezone <tz>] [--priority <0-100>] [--job-kind <AGENT_TASK|MEMORY_MAINTENANCE|PROACTIVE_REMEDIATION_SCAN|REMEDIATION_MAINTENANCE>] [--operations <ops>] [--max-retries <n>] [--timeout-ms <ms>] [--require-approval] [--paused] [--start-at <iso>] [--missed <SKIP|RUN_ONCE>]',
    '  schedule update <id> [--name <name>] [--goal <goal>] [--cron <expr> | --interval-ms <ms> | --run-at <iso>] [--timezone <tz>] [--priority <0-100>] [--missed <SKIP|RUN_ONCE>]',
    '  schedule list [--status <ACTIVE|PAUSED|COMPLETED|CANCELLED>] [--job-kind <kind>]',
    '  schedule get <id>',
    '  schedule occurrences <id> [--limit <n>]',
    '  schedule pause <id> [--reason <text>]',
    '  schedule resume <id>',
    '  schedule activate <id>',
    '  schedule deactivate <id> [--reason <text>]',
    '  schedule cancel <id>',
    '  background create --name <name> --goal <goal> [--job-kind <AGENT_TASK|MEMORY_MAINTENANCE|PROACTIVE_REMEDIATION_SCAN|REMEDIATION_MAINTENANCE>] [--operations <ops>] [--scheduled-for <iso>] [--timezone <tz>] [--priority <0-100>] [--idempotency-key <key>] [--max-retries <n>] [--timeout-ms <ms>] [--require-approval]',
    '  background list [--status <status>] [--job-kind <kind>] [--dead-lettered] [--limit <n>] [--offset <n>]',
    '  background get <id>',
    '  background history <id> [--limit <n>] [--offset <n>]',
    '  background pause <id> [--reason <text>]',
    '  background resume <id>',
    '  background cancel <id> [--reason <text>]',
    '  background approve <id> [--reject]',
    '  background reports [--job-id <id>] [--schedule-id <id>] [--limit <n>] [--offset <n>]',
    '  background report <id>',
    '  background leases [--status <ACTIVE|EXPIRED|RELEASED>] [--resource-type <type>] [--resource-id <id>] [--worker-id <id>] [--limit <n>] [--offset <n>]',
    '  remediation list [--status <status>] [--finding-type <type>] [--action-type <action>] [--memory-id <id>] [--limit <n>] [--offset <n>]',
    '  remediation pending [--limit <n>] [--offset <n>]',
    '  remediation get <id>',
    '  remediation history <id>',
    '  remediation scan [--stale-days <n>] [--max-findings <n>] [--max-proposals <n>] [--propose]',
    '  remediation scans [--schedule-id <id>] [--status <status>] [--trigger <MANUAL|SCHEDULED>] [--limit <n>] [--offset <n>]',
    '  remediation scan-get <scanId>',
    '  remediation approve <id> [--reject] [--reason <text>] [--no-enqueue]',
    '  remediation batch-approve <id1,id2,...> [--reject] [--reason <text>] [--no-enqueue]',
    '  remediation cancel <id> [--reason <text>]',
    '  remediation policy <get|set|history> [--expiration-ms <ms>] [--approver-roles a,b] [--max-pending <n>] [--max-proposals-per-scan <n>] [--max-findings-per-scan <n>] [--max-batch <n>] [--require-reason-approve] [--require-reason-reject] [--reason <text>]',
    '  remediation maintenance-run',
    '  remediation maintenance-list [--schedule-id <id>] [--limit <n>] [--offset <n>]',
    '  remediation metrics',
    '  conversation create [--title <title>] [--agent <agentId>]',
    '  conversation list [--status <ACTIVE|ARCHIVED>] [--agent <agentId>] [--limit <n>]',
    '  conversation get <id> [--limit <n>]',
    '  conversation send <id> <message> [--client-id <id>]',
    '  conversation update <id> [--title <title>] [--agent <agentId>]',
    '  conversation archive <id>',
    '  conversation delete <id> [--hard]',
    '  conversation messages <id> [--limit <n>] [--offset <n>] [--order <ASC|DESC>]'
  ].join('\n');
}

function parseMaintenanceConfigFlags(flags: Map<string, string | boolean>): MemoryMaintenanceConfig | undefined {
  const opsRaw = getStringFlag(flags, 'operations');
  const staleDays = getIntFlag(flags, 'stale-days');
  const memoryIdsRaw = getStringFlag(flags, 'memory-ids');
  const maxItems = getIntFlag(flags, 'max-items');
  if (!opsRaw && staleDays === undefined && !memoryIdsRaw && maxItems === undefined) {
    return undefined;
  }
  const operations = opsRaw
    ? opsRaw.split(',').map((s) => s.trim()).filter(Boolean) as MemoryMaintenanceOperation[]
    : undefined;
  const memoryIds = memoryIdsRaw
    ? memoryIdsRaw.split(',').map((s) => s.trim()).filter(Boolean)
    : undefined;
  return {
    ...(operations ? { operations } : {}),
    ...(memoryIds ? { memoryIds } : {}),
    ...(staleDays !== undefined ? { staleAfterDays: staleDays } : {}),
    ...(maxItems !== undefined ? { maxItems } : {})
  };
}

function parseScheduleCreateFlags(flags: Map<string, string | boolean>): CreateScheduleInput {
  const name = requireArg(getStringFlag(flags, 'name'), '--name');
  const goal = requireArg(getStringFlag(flags, 'goal'), '--goal');
  const runAt = getStringFlag(flags, 'run-at');
  const intervalMs = getIntFlag(flags, 'interval-ms');
  const cronExpression = getStringFlag(flags, 'cron');
  const startAt = getStringFlag(flags, 'start-at');
  const timezone = getStringFlag(flags, 'timezone');
  const priority = getIntFlag(flags, 'priority');
  const jobKind = getStringFlag(flags, 'job-kind') as BackgroundJobKind | undefined;
  const maxRetries = getIntFlag(flags, 'max-retries');
  const executionTimeoutMs = getIntFlag(flags, 'timeout-ms');
  const requireApproval = getBoolFlag(flags, 'require-approval');
  const paused = getBoolFlag(flags, 'paused');
  const missedRunPolicy = getStringFlag(flags, 'missed') as MissedRunPolicy | undefined;
  const maxFindingsPerScan = getIntFlag(flags, 'max-findings');
  const maxProposalsPerScan = getIntFlag(flags, 'max-proposals');
  const staleAfterDays = getIntFlag(flags, 'stale-days');
  const maintenanceConfig = parseMaintenanceConfigFlags(flags);

  const scheduleType = cronExpression !== undefined
    ? 'CRON'
    : intervalMs !== undefined
      ? 'INTERVAL'
      : 'ONE_TIME';

  const proactiveScanConfig = jobKind === 'PROACTIVE_REMEDIATION_SCAN'
    ? {
        ...(staleAfterDays !== undefined ? { staleAfterDays } : {}),
        ...(maxFindingsPerScan !== undefined ? { maxFindingsPerScan } : {}),
        ...(maxProposalsPerScan !== undefined ? { maxProposalsPerScan } : {})
      }
    : undefined;

  return {
    name,
    goal,
    scheduleType,
    ...(runAt !== undefined ? { runAt } : {}),
    ...(intervalMs !== undefined ? { intervalMs } : {}),
    ...(cronExpression !== undefined ? { cronExpression } : {}),
    ...(startAt !== undefined ? { startAt } : {}),
    ...(timezone !== undefined ? { timezone } : {}),
    ...(priority !== undefined ? { priority } : {}),
    ...(jobKind !== undefined ? { jobKind } : {}),
    ...(jobKind === 'MEMORY_MAINTENANCE' && maintenanceConfig !== undefined ? { maintenanceConfig } : {}),
    ...(proactiveScanConfig !== undefined ? { proactiveScanConfig } : {}),
    ...(maxRetries !== undefined ? { maxRetries } : {}),
    ...(executionTimeoutMs !== undefined ? { executionTimeoutMs } : {}),
    ...(requireApproval ? { requireApproval: true } : {}),
    ...(paused ? { active: false } : {}),
    ...(missedRunPolicy !== undefined ? { missedRunPolicy } : {})
  };
}

function parseScheduleUpdateFlags(flags: Map<string, string | boolean>): UpdateScheduleInput {
  const name = getStringFlag(flags, 'name');
  const goal = getStringFlag(flags, 'goal');
  const runAt = getStringFlag(flags, 'run-at');
  const intervalMs = getIntFlag(flags, 'interval-ms');
  const cronExpression = getStringFlag(flags, 'cron');
  const startAt = getStringFlag(flags, 'start-at');
  const timezone = getStringFlag(flags, 'timezone');
  const priority = getIntFlag(flags, 'priority');
  const missedRunPolicy = getStringFlag(flags, 'missed') as MissedRunPolicy | undefined;
  const maxRetries = getIntFlag(flags, 'max-retries');
  const executionTimeoutMs = getIntFlag(flags, 'timeout-ms');

  return {
    ...(name !== undefined ? { name } : {}),
    ...(goal !== undefined ? { goal } : {}),
    ...(runAt !== undefined ? { runAt, scheduleType: 'ONE_TIME' as const } : {}),
    ...(intervalMs !== undefined ? { intervalMs, scheduleType: 'INTERVAL' as const } : {}),
    ...(cronExpression !== undefined ? { cronExpression, scheduleType: 'CRON' as const } : {}),
    ...(startAt !== undefined ? { startAt } : {}),
    ...(timezone !== undefined ? { timezone } : {}),
    ...(priority !== undefined ? { priority } : {}),
    ...(missedRunPolicy !== undefined ? { missedRunPolicy } : {}),
    ...(maxRetries !== undefined ? { maxRetries } : {}),
    ...(executionTimeoutMs !== undefined ? { executionTimeoutMs } : {})
  };
}

function parseBackgroundCreateFlags(flags: Map<string, string | boolean>): CreateBackgroundJobInput {
  const name = requireArg(getStringFlag(flags, 'name'), '--name');
  const goal = requireArg(getStringFlag(flags, 'goal'), '--goal');
  const jobKind = getStringFlag(flags, 'job-kind') as BackgroundJobKind | undefined;
  const scheduledFor = getStringFlag(flags, 'scheduled-for');
  const timezone = getStringFlag(flags, 'timezone');
  const priority = getIntFlag(flags, 'priority');
  const idempotencyKey = getStringFlag(flags, 'idempotency-key');
  const maxRetries = getIntFlag(flags, 'max-retries');
  const baseRetryDelayMs = getIntFlag(flags, 'base-delay-ms');
  const executionTimeoutMs = getIntFlag(flags, 'timeout-ms');
  const requireApproval = getBoolFlag(flags, 'require-approval');
  const maintenanceConfig = parseMaintenanceConfigFlags(flags);

  return {
    name,
    goal,
    ...(jobKind !== undefined ? { jobKind } : {}),
    ...(scheduledFor !== undefined ? { scheduledFor } : {}),
    ...(timezone !== undefined ? { timezone } : {}),
    ...(priority !== undefined ? { priority } : {}),
    ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
    ...(maxRetries !== undefined ? { maxRetries } : {}),
    ...(baseRetryDelayMs !== undefined ? { baseRetryDelayMs } : {}),
    ...(executionTimeoutMs !== undefined ? { executionTimeoutMs } : {}),
    ...(requireApproval ? { requiresApproval: true } : {}),
    ...(maintenanceConfig !== undefined ? { maintenanceConfig } : {})
  };
}

async function callHttpApi(
  baseUrl: string,
  method: string,
  path: string,
  token: string,
  scopeSpec: string | undefined,
  body?: unknown
): Promise<unknown> {
  const url = `${baseUrl.replace(/\/+$/, '')}${path}`;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`
  };
  if (scopeSpec) {
    headers['X-Dots-Scope'] = scopeSpec;
  }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const resp = await fetch(url, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });

  const text = await resp.text();
  let parsed: unknown = {};
  if (text.trim() !== '') {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: defaultSecretScrubber.scrub(text) };
    }
  }

  if (!resp.ok) {
    const errObj = (parsed as { error?: { message?: string; code?: string } })?.error;
    const msg = errObj?.message ?? `HTTP ${resp.status} ${resp.statusText}`;
    throw new Error(defaultSecretScrubber.scrub(msg));
  }

  return parsed;
}

export async function runCli(
  argv: readonly string[],
  io: CliIo = {
    stdout: (text) => process.stdout.write(`${text}\n`),
    stderr: (text) => process.stderr.write(`${text}\n`)
  },
  runtimeOverrides: DotsRuntimeOptions = {}
): Promise<number> {
  const { positionals, flags } = parseArgv(argv);
  const cmd = positionals[0];

  if (!cmd || cmd === 'help' || flags.get('help') === true) {
    io.stdout(renderHelp());
    return 0;
  }

  const asJson = flags.get('json') === true;
  const printResult = (data: unknown) => {
    const safe = scrubPublicData(data);
    io.stdout(JSON.stringify(safe, null, asJson ? 0 : 2));
  };

  try {
    if (cmd === 'serve') {
      const host = getStringFlag(flags, 'host');
      const port = getIntFlag(flags, 'port');
      const runtime = new DotsRuntime({
        ...runtimeOverrides,
        dbPath: getStringFlag(flags, 'db') ?? runtimeOverrides.dbPath,
        workspaceRoot: getStringFlag(flags, 'workspace') ?? runtimeOverrides.workspaceRoot,
        host: host ?? runtimeOverrides.host,
        port: port ?? runtimeOverrides.port
      });
      const server = new DotsHttpServer(runtime);
      const started = await server.start();
      io.stdout(`Dots server listening on ${started.url}`);

      await new Promise<void>((resolve) => {
        const shutdown = async () => {
          process.off('SIGINT', onSignal);
          process.off('SIGTERM', onSignal);
          await server.stop();
          resolve();
        };
        const onSignal = () => {
          void shutdown();
        };
        process.on('SIGINT', onSignal);
        process.on('SIGTERM', onSignal);
      });
      return 0;
    }

    const token = getStringFlag(flags, 'token') ?? process.env.DOTS_API_TOKEN;
    if (!token || token.trim() === '') {
      throw new ValidationError('Authentication token is required. Pass --token <token> or set DOTS_API_TOKEN.');
    }

    const scopeSpec = getStringFlag(flags, 'scope');
    const requestedScope: ScopeIdentifier | undefined = scopeSpec ? parseScopeSpec(scopeSpec) : undefined;
    const serverUrl = getStringFlag(flags, 'server') ?? process.env.DOTS_SERVER_URL;

    if (serverUrl && serverUrl.trim() !== '') {
      const result = await executeRemoteCommand(cmd, positionals, flags, serverUrl, token, scopeSpec);
      if (cmd === 'memory' && positionals[1] === 'export' && getStringFlag(flags, 'out')) {
        const outPath = getStringFlag(flags, 'out')!;
        const bundle = (result as { bundle: unknown }).bundle;
        writeFileSync(outPath, `${JSON.stringify(bundle, null, 2)}\n`, 'utf8');
        io.stdout(`Exported memory bundle to ${outPath}`);
      } else {
        printResult(result);
      }
      return 0;
    }

    // Local direct runtime mode (scheduler loop disabled for one-shot CLI commands)
    const runtime = new DotsRuntime({
      enableScheduler: false,
      silentLogs: true,
      ...runtimeOverrides,
      dbPath: getStringFlag(flags, 'db') ?? runtimeOverrides.dbPath,
      workspaceRoot: getStringFlag(flags, 'workspace') ?? runtimeOverrides.workspaceRoot
    });

    await runtime.start();
    try {
      const session = runtime.authenticateUser(token, requestedScope);
      const result = await executeLocalCommand(runtime, session, cmd, positionals, flags);
      if (cmd === 'memory' && positionals[1] === 'export' && getStringFlag(flags, 'out')) {
        const outPath = getStringFlag(flags, 'out')!;
        const bundle = (result as { bundle: unknown }).bundle;
        writeFileSync(outPath, `${JSON.stringify(bundle, null, 2)}\n`, 'utf8');
        io.stdout(`Exported memory bundle to ${outPath}`);
      } else {
        printResult(result);
      }
      return 0;
    } finally {
      await runtime.stop();
    }
  } catch (err) {
    const msg = defaultSecretScrubber.scrub(err instanceof Error ? err.message : String(err));
    io.stderr(`Error: ${msg}`);
    return 1;
  }
}

async function executeLocalCommand(
  runtime: DotsRuntime,
  session: ReturnType<DotsRuntime['authenticateUser']>,
  cmd: string,
  positionals: readonly string[],
  flags: Map<string, string | boolean>
): Promise<unknown> {
  const { caller, principal } = session;

  if (cmd === 'run') {
    const goal = requireArg(positionals.slice(1).join(' ').trim() || undefined, 'goal');
    const description = getStringFlag(flags, 'description');
    const agentId = getStringFlag(flags, 'agent');
    const params = parseOptionalJson(getStringFlag(flags, 'params'), 'params');
    const wait = flags.get('no-wait') !== true;
    const task = await runtime.submitTask(caller, {
      goal,
      objective: goal,
      description,
      agentId,
      parameters: params,
      run: wait
    });
    return { task };
  }

  if (cmd === 'task') {
    const sub = requireArg(positionals[1], 'task subcommand');
    if (sub === 'submit') {
      const objective = requireArg(positionals.slice(2).join(' ').trim() || undefined, 'objective');
      const description = getStringFlag(flags, 'description');
      const agentId = getStringFlag(flags, 'agent');
      const params = parseOptionalJson(getStringFlag(flags, 'params'), 'params');
      const wait = flags.get('no-wait') !== true;
      const task = await runtime.submitTask(caller, {
        objective,
        description,
        agentId,
        parameters: params,
        run: wait
      });
      return { task };
    }
    if (sub === 'list') {
      const status = getStringFlag(flags, 'status') as TaskStatus | undefined;
      const agentId = getStringFlag(flags, 'agent');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      const result = await runtime.listTasksWithTotalAsync(caller, { status, agentId, limit, offset });
      return { tasks: result.tasks, total: result.total };
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'taskId');
      return await runtime.getTaskDetailsAsync(caller, id);
    }
    if (sub === 'status') {
      const id = requireArg(positionals[2], 'taskId');
      const details = await runtime.getTaskDetailsAsync(caller, id);
      return {
        taskId: details.task.id,
        status: details.task.status,
        goal: details.task.goal,
        currentStepIndex: details.task.currentStepIndex,
        completedAt: details.task.completedAt,
        errorSummary: details.task.errorSummary
      };
    }
    if (sub === 'result') {
      const id = requireArg(positionals[2], 'taskId');
      const result = await runtime.getTaskResultAsync(caller, id);
      return { result };
    }
    if (sub === 'run') {
      const id = requireArg(positionals[2], 'taskId');
      const task = await runtime.runTask(caller, id);
      return { task };
    }
    if (sub === 'cancel') {
      const id = requireArg(positionals[2], 'taskId');
      const reason = getStringFlag(flags, 'reason');
      return { task: await runtime.cancelTaskAsync(caller, id, reason) };
    }
    throw new ValidationError(`Unknown task subcommand '${sub}'.`);
  }

  if (cmd === 'tools' || cmd === 'tool') {
    const sub = positionals[1] ?? 'list';
    if (sub === 'list') {
      const tools = runtime.listTools().map((t) => ({
        name: t.definition.name,
        description: t.definition.description,
        riskTier: t.riskTier,
        parameters: t.definition.parameters,
        required: t.definition.required ?? []
      }));
      return { tools, count: tools.length };
    }
    throw new ValidationError(`Unknown tool subcommand '${sub}'.`);
  }

  if (cmd === 'agents' || cmd === 'agent') {
    const sub = positionals[1] ?? 'list';
    if (sub === 'list') {
      const agents = runtime.listAgents();
      return { agents, count: agents.length };
    }
    throw new ValidationError(`Unknown agent subcommand '${sub}'.`);
  }

  if (cmd === 'status') {
    const taskId = positionals[1];
    if (taskId) {
      return await runtime.getTaskDetailsAsync(caller, taskId);
    }
    const status = getStringFlag(flags, 'status') as TaskStatus | undefined;
    const limit = getIntFlag(flags, 'limit');
    const tasks = await runtime.listTasksAsync(caller, { status, limit });
    return { tasks };
  }

  if (cmd === 'cancel') {
    const taskId = requireArg(positionals[1], 'taskId');
    const reason = getStringFlag(flags, 'reason');
    return { task: await runtime.cancelTaskAsync(caller, taskId, reason) };
  }

  if (cmd === 'approvals') {
    const decision = getStringFlag(flags, 'decision') as ApprovalDecision | undefined;
    const limit = getIntFlag(flags, 'limit');
    return { approvals: await runtime.listApprovalsAsync(caller, { decision, limit }) };
  }

  if (cmd === 'approve') {
    const approvalId = requireArg(positionals[1], 'approvalId');
    const decision = flags.get('reject') === true ? 'REJECTED' : 'APPROVED';
    const resume = flags.get('no-resume') !== true;
    return await runtime.decideApproval(caller, principal, approvalId, decision, { resume });
  }

  if (cmd === 'memory') {
    const sub = requireArg(positionals[1], 'memory subcommand');
    if (sub === 'list') {
      const category = getStringFlag(flags, 'category') as MemoryCategory | undefined;
      const status = getStringFlag(flags, 'status') as MemoryStatus | undefined;
      const limit = getIntFlag(flags, 'limit');
      return { memories: await runtime.memoryService.listMemoriesAsync(caller, { category, status, limit }) };
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'memoryId');
      return { memory: await runtime.memoryService.getMemoryByIdAsync(caller, id) };
    }
    if (sub === 'create') {
      const category = requireArg(getStringFlag(flags, 'category'), '--category') as MemoryCategory;
      const key = requireArg(getStringFlag(flags, 'key'), '--key');
      const content = requireArg(getStringFlag(flags, 'content'), '--content');
      const tagsRaw = getStringFlag(flags, 'tags');
      const priority = getIntFlag(flags, 'priority');
      return {
        memory: await runtime.memoryService.createMemoryAsync(caller, {
          category,
          key,
          content,
          tags: tagsRaw ? tagsRaw.split(',').map((t) => t.trim()).filter(Boolean) : undefined,
          priority,
          scopeType: caller.scope.scopeType,
          scopeId: caller.scope.scopeId
        })
      };
    }
    if (sub === 'update') {
      const id = requireArg(positionals[2], 'memoryId');
      const content = getStringFlag(flags, 'content');
      const category = getStringFlag(flags, 'category') as MemoryCategory | undefined;
      const tagsRaw = getStringFlag(flags, 'tags');
      const priority = getIntFlag(flags, 'priority');
      return {
        memory: await runtime.memoryService.updateMemoryAsync(caller, id, {
          ...(content !== undefined ? { content } : {}),
          ...(category !== undefined ? { category } : {}),
          ...(tagsRaw !== undefined ? { tags: tagsRaw.split(',').map((t) => t.trim()).filter(Boolean) } : {}),
          ...(priority !== undefined ? { priority } : {})
        })
      };
    }
    if (sub === 'archive') {
      const id = requireArg(positionals[2], 'memoryId');
      return { memory: await runtime.memoryService.archiveMemoryAsync(caller, id) };
    }
    if (sub === 'delete') {
      const id = requireArg(positionals[2], 'memoryId');
      return { deleted: await runtime.memoryService.deleteMemoryAsync(caller, id) };
    }
    if (sub === 'approve' || sub === 'reject') {
      const id = requireArg(positionals[2], 'memoryId');
      const reason = getStringFlag(flags, 'reason');
      const supersede = flags.get('supersede') === true;
      let decision: ProposalDecision;
      if (sub === 'reject') {
        decision = 'REJECT';
      } else if (supersede) {
        decision = 'APPROVE_AND_SUPERSEDE';
      } else {
        decision = 'APPROVE_NEW';
      }
      return {
        memory: await runtime.memoryService.decideProposalAsync(caller, {
          memoryId: id,
          decision,
          reason
        })
      };
    }
    if (sub === 'export') {
      const category = getStringFlag(flags, 'category') as MemoryCategory | undefined;
      const includeArchived = flags.get('include-archived') === true;
      return {
        bundle: await runtime.memoryService.exportMemoriesAsync(caller, { category, includeArchived })
      };
    }
    if (sub === 'import') {
      const file = requireArg(positionals[2], 'bundle file');
      const raw = readFileSync(file, 'utf8');
      const parsed = JSON.parse(raw) as { bundle?: MemoryExportBundle } | MemoryExportBundle;
      const bundle = ('bundle' in parsed && parsed.bundle ? parsed.bundle : parsed) as MemoryExportBundle;
      const conflictStrategy = getStringFlag(flags, 'strategy') as ImportConflictStrategy | undefined;
      return { result: await runtime.memoryService.importMemoriesAsync(caller, bundle, { conflictStrategy }) };
    }
    if (sub === 'purge') {
      const idsRaw = getStringFlag(flags, 'ids');
      const olderThan = getStringFlag(flags, 'older-than');
      const dryRun = flags.get('dry-run') === true;
      const maxBatchSize = getIntFlag(flags, 'max-batch');
      return {
        result: await runtime.memoryService.purgeArchivedMemoriesAsync(caller, {
          memoryIds: idsRaw ? idsRaw.split(',').map((s) => s.trim()).filter(Boolean) : undefined,
          olderThan,
          dryRun,
          maxBatchSize
        })
      };
    }
    if (sub === 'conflicts') {
      const parsed = parseConflictFlags(flags);
      if (parsed.memoryId !== undefined) {
        const result = await runtime.memoryService.getConflictsByMemoryIdAsync(caller, parsed.memoryId, {
          claimId: parsed.claimId,
          conflictType: parsed.conflictType,
          includeHistorical: parsed.includeHistorical,
          limit: parsed.limit,
          offset: parsed.offset
        });
        return { memoryId: parsed.memoryId, ...result };
      }
      return await runtime.memoryService.listClaimConflictsAsync(caller, {
        claimId: parsed.claimId,
        conflictType: parsed.conflictType,
        includeHistorical: parsed.includeHistorical,
        limit: parsed.limit,
        offset: parsed.offset
      });
    }
    throw new ValidationError(`Unknown memory subcommand '${sub}'.`);
  }

  if (cmd === 'schedule') {
    const sub = requireArg(positionals[1], 'schedule subcommand');
    if (sub === 'create') {
      const input = parseScheduleCreateFlags(flags);
      return { schedule: await runtime.createScheduleAsync(caller, input) };
    }
    if (sub === 'list') {
      const status = getStringFlag(flags, 'status') as ScheduleStatus | undefined;
      const jobKind = getStringFlag(flags, 'job-kind') as BackgroundJobKind | undefined;
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      return { schedules: await runtime.listSchedulesAsync(caller, { status, jobKind, limit, offset }) };
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'scheduleId');
      return { schedule: await runtime.getScheduleAsync(caller, id) };
    }
    if (sub === 'occurrences') {
      const id = requireArg(positionals[2], 'scheduleId');
      const limit = getIntFlag(flags, 'limit') ?? 50;
      const offset = getIntFlag(flags, 'offset') ?? 0;
      return { occurrences: await runtime.listScheduleOccurrencesAsync(caller, id, limit, offset) };
    }
    if (sub === 'pause' || sub === 'deactivate') {
      const id = requireArg(positionals[2], 'scheduleId');
      const reason = getStringFlag(flags, 'reason');
      return { schedule: await runtime.pauseScheduleAsync(caller, id, reason) };
    }
    if (sub === 'resume' || sub === 'activate') {
      const id = requireArg(positionals[2], 'scheduleId');
      return { schedule: await runtime.resumeScheduleAsync(caller, id) };
    }
    if (sub === 'cancel') {
      const id = requireArg(positionals[2], 'scheduleId');
      return { schedule: await runtime.cancelScheduleAsync(caller, id) };
    }
    if (sub === 'update') {
      const id = requireArg(positionals[2], 'scheduleId');
      const updates = parseScheduleUpdateFlags(flags);
      return { schedule: await runtime.updateScheduleAsync(caller, id, updates) };
    }
    throw new ValidationError(`Unknown schedule subcommand '${sub}'.`);
  }

  if (cmd === 'background') {
    const sub = requireArg(positionals[1], 'background subcommand');
    if (sub === 'create') {
      const input = parseBackgroundCreateFlags(flags);
      return { job: await runtime.submitBackgroundJobAsync(caller, input) };
    }
    if (sub === 'list') {
      const status = getStringFlag(flags, 'status') as BackgroundJobStatus | undefined;
      const jobKind = getStringFlag(flags, 'job-kind') as BackgroundJobKind | undefined;
      const scheduleId = getStringFlag(flags, 'schedule-id');
      const approvalStatus = getStringFlag(flags, 'approval-status') as BackgroundJobApprovalStatus | undefined;
      const deadLettered = getBoolFlag(flags, 'dead-lettered') ? true : undefined;
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      return {
        jobs: await runtime.listBackgroundJobsAsync(caller, {
          status,
          jobKind,
          scheduleId,
          approvalStatus,
          deadLettered,
          limit,
          offset
        })
      };
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'jobId');
      return { job: await runtime.getBackgroundJobAsync(caller, id) };
    }
    if (sub === 'history') {
      const id = requireArg(positionals[2], 'jobId');
      const limit = getIntFlag(flags, 'limit') ?? 50;
      const offset = getIntFlag(flags, 'offset') ?? 0;
      return { executions: await runtime.listBackgroundJobExecutionsAsync(caller, id, limit, offset) };
    }
    if (sub === 'pause') {
      const id = requireArg(positionals[2], 'jobId');
      const reason = getStringFlag(flags, 'reason');
      return { job: await runtime.pauseBackgroundJobAsync(caller, id, reason) };
    }
    if (sub === 'resume') {
      const id = requireArg(positionals[2], 'jobId');
      return { job: await runtime.resumeBackgroundJobAsync(caller, id) };
    }
    if (sub === 'cancel') {
      const id = requireArg(positionals[2], 'jobId');
      const reason = getStringFlag(flags, 'reason');
      return { job: await runtime.cancelBackgroundJobAsync(caller, id, reason) };
    }
    if (sub === 'approve') {
      const id = requireArg(positionals[2], 'jobId');
      const reject = getBoolFlag(flags, 'reject');
      const decision: 'APPROVED' | 'REJECTED' = reject ? 'REJECTED' : 'APPROVED';
      const principalId = caller.principalId ?? caller.actor;
      return { job: await runtime.approveBackgroundJobAsync(caller, principalId, id, decision) };
    }
    if (sub === 'reports') {
      const jobId = getStringFlag(flags, 'job-id');
      const scheduleId = getStringFlag(flags, 'schedule-id');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      return { reports: await runtime.listMaintenanceReportsAsync(caller, { jobId, scheduleId, limit, offset }) };
    }
    if (sub === 'report') {
      const id = requireArg(positionals[2], 'reportId');
      return { report: await runtime.getMaintenanceReportAsync(caller, id) };
    }
    if (sub === 'leases') {
      const status = getStringFlag(flags, 'status') as WorkerLeaseStatus | undefined;
      const resourceType = getStringFlag(flags, 'resource-type') as WorkerLeaseResourceType | undefined;
      const resourceId = getStringFlag(flags, 'resource-id');
      const workerId = getStringFlag(flags, 'worker-id');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      return {
        leases: await runtime.listWorkerLeasesAsync(caller, { status, resourceType, resourceId, workerId, limit, offset })
      };
    }
    throw new ValidationError(`Unknown background subcommand '${sub}'.`);
  }

  if (cmd === 'remediation') {
    const sub = requireArg(positionals[1], 'remediation subcommand');
    if (sub === 'list') {
      const status = getStringFlag(flags, 'status') as RemediationStatus | undefined;
      const findingType = getStringFlag(flags, 'finding-type') as RemediationFindingType | undefined;
      const actionType = getStringFlag(flags, 'action-type') as RemediationActionType | undefined;
      const targetMemoryId = getStringFlag(flags, 'memory-id');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      return {
        remediations: await runtime.listRemediationsAsync(caller, {
          status,
          findingType,
          actionType,
          targetMemoryId,
          limit,
          offset
        })
      };
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'proposalId');
      return await runtime.getRemediationProposalAsync(caller, id);
    }
    if (sub === 'history') {
      const id = requireArg(positionals[2], 'proposalId');
      return { history: await runtime.listRemediationHistoryAsync(caller, id) };
    }
    if (sub === 'scan') {
      const staleAfterDays = getIntFlag(flags, 'stale-days');
      const maxFindingsPerScan = getIntFlag(flags, 'max-findings');
      const maxProposalsPerScan = getIntFlag(flags, 'max-proposals');
      const proposeRemediations = flags.has('propose') ? true : true;
      return await runtime.runProactiveMemoryMonitorAsync(caller, {
        ...(staleAfterDays !== undefined ? { staleAfterDays } : {}),
        ...(maxFindingsPerScan !== undefined ? { maxFindingsPerScan } : {}),
        ...(maxProposalsPerScan !== undefined ? { maxProposalsPerScan } : {}),
        proposeRemediations
      });
    }
    if (sub === 'scans') {
      const scheduleId = getStringFlag(flags, 'schedule-id');
      const status = getStringFlag(flags, 'status') as ProactiveScanRunStatus | undefined;
      const triggerRaw = getStringFlag(flags, 'trigger');
      const trigger = triggerRaw === 'MANUAL' || triggerRaw === 'SCHEDULED' ? triggerRaw : undefined;
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      return { scans: await runtime.listProactiveScanRunsAsync(caller, { scheduleId, status, trigger, limit, offset }) };
    }
    if (sub === 'scan-get') {
      const id = requireArg(positionals[2], 'scanId');
      return { scan: await runtime.getProactiveScanRunAsync(caller, id) };
    }
    if (sub === 'pending') {
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      return { remediations: await runtime.listPendingRemediationsAsync(caller, limit, offset) };
    }
    if (sub === 'approve') {
      const id = requireArg(positionals[2], 'proposalId');
      const decision: 'APPROVED' | 'REJECTED' = getBoolFlag(flags, 'reject') ? 'REJECTED' : 'APPROVED';
      const reason = getStringFlag(flags, 'reason');
      const enqueueExecution = !getBoolFlag(flags, 'no-enqueue');
      const principalId = caller.principalId ?? caller.actor;
      return await runtime.approveRemediationProposalAsync(caller, principalId, id, decision, {
        reason,
        enqueueExecution
      });
    }
    if (sub === 'batch-approve') {
      const idsRaw = requireArg(positionals[2], 'proposalIds');
      const proposalIds = idsRaw.split(',').map((s) => s.trim()).filter(Boolean);
      const decision: 'APPROVED' | 'REJECTED' = getBoolFlag(flags, 'reject') ? 'REJECTED' : 'APPROVED';
      const reason = getStringFlag(flags, 'reason');
      const enqueueExecution = !getBoolFlag(flags, 'no-enqueue');
      const principalId = caller.principalId ?? caller.actor;
      return await runtime.approveRemediationBatchAsync(caller, principalId, {
        proposalIds,
        decision,
        reason,
        enqueueExecution
      });
    }
    if (sub === 'cancel') {
      const id = requireArg(positionals[2], 'proposalId');
      const reason = getStringFlag(flags, 'reason');
      return { proposal: await runtime.cancelRemediationProposalAsync(caller, id, reason) };
    }
    if (sub === 'policy') {
      const action = requireArg(positionals[2], 'policy subcommand (get|set|history)');
      if (action === 'get') {
        return { policy: await runtime.getRemediationPolicyAsync(caller) };
      }
      if (action === 'history') {
        const limit = getIntFlag(flags, 'limit');
        const offset = getIntFlag(flags, 'offset');
        return { events: await runtime.listRemediationPolicyHistoryAsync(caller, limit, offset) };
      }
      if (action === 'set') {
        const rolesRaw = getStringFlag(flags, 'approver-roles');
        const authorizedApproverRoles = rolesRaw
          ? (rolesRaw.split(',').map((s) => s.trim()).filter(Boolean) as RemediationApproverRole[])
          : undefined;
        const expirationMs = getIntFlag(flags, 'expiration-ms');
        const maxPending = getIntFlag(flags, 'max-pending');
        const maxPropsPerScan = getIntFlag(flags, 'max-proposals-per-scan');
        const maxFindingsPerScan = getIntFlag(flags, 'max-findings-per-scan');
        const maxBatch = getIntFlag(flags, 'max-batch');
        const reason = getStringFlag(flags, 'reason');
        const principalId = caller.principalId ?? caller.actor;
        return await runtime.updateRemediationPolicyAsync(caller, principalId, {
          ...(expirationMs !== undefined ? { approvalExpirationMs: expirationMs } : {}),
          ...(authorizedApproverRoles ? { authorizedApproverRoles } : {}),
          ...(maxPending !== undefined ? { maxPendingProposals: maxPending } : {}),
          ...(maxPropsPerScan !== undefined ? { maxProposalsPerScan: maxPropsPerScan } : {}),
          ...(maxFindingsPerScan !== undefined ? { maxFindingsPerScan: maxFindingsPerScan } : {}),
          ...(maxBatch !== undefined ? { maxBatchApproveSize: maxBatch } : {}),
          ...(flags.has('require-reason-approve') ? { requireReasonOnApprove: true } : {}),
          ...(flags.has('require-reason-reject') ? { requireReasonOnReject: true } : {}),
          ...(reason ? { reason } : {})
        });
      }
      throw new ValidationError(`Unknown remediation policy subcommand '${action}'.`);
    }
    if (sub === 'maintenance-run') {
      return { run: await runtime.runRemediationMaintenanceAsync(caller) };
    }
    if (sub === 'maintenance-list') {
      const scheduleId = getStringFlag(flags, 'schedule-id');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      return { runs: await runtime.listRemediationMaintenanceRunsAsync(caller, { scheduleId, limit, offset }) };
    }
    if (sub === 'metrics') {
      return { metrics: await runtime.getRemediationMetricsAsync(caller) };
    }
    throw new ValidationError(`Unknown remediation subcommand '${sub}'.`);
  }

  if (cmd === 'conversation') {
    const sub = requireArg(positionals[1], 'conversation subcommand');
    if (sub === 'create') {
      const title = getStringFlag(flags, 'title');
      const agentId = getStringFlag(flags, 'agent');
      const conversation = await runtime.createConversationAsync(caller, {
        title,
        agentId
      });
      return { conversation: toPublicConversationView(conversation) };
    }
    if (sub === 'list') {
      const status = getStringFlag(flags, 'status') as ConversationStatus | undefined;
      const agentId = getStringFlag(flags, 'agent');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      const result = await runtime.listConversationsAsync(caller, { status, agentId, limit, offset });
      return {
        conversations: result.conversations.map(toPublicConversationView),
        total: result.total
      };
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'conversationId');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      const conversation = await runtime.getConversationAsync(caller, id);
      const messagesResult = await runtime.getConversationMessagesAsync(caller, id, { limit, offset });
      return {
        conversation: toPublicConversationView(conversation),
        messages: messagesResult.messages.map(toPublicMessageView),
        totalMessages: messagesResult.total
      };
    }
    if (sub === 'send') {
      const id = requireArg(positionals[2], 'conversationId');
      const messageContent = requireArg(positionals.slice(3).join(' ').trim() || undefined, 'message content');
      const clientId = getStringFlag(flags, 'client-id');
      const result = await runtime.sendConversationMessage(caller, id, {
        content: messageContent,
        clientMessageId: clientId
      });
      return {
        conversation: toPublicConversationView(result.conversation),
        userMessage: toPublicMessageView(result.userMessage),
        ...(result.assistantMessage ? { assistantMessage: toPublicMessageView(result.assistantMessage) } : {}),
        ...(result.usage ? { usage: result.usage } : {})
      };
    }
    if (sub === 'update') {
      const id = requireArg(positionals[2], 'conversationId');
      const title = getStringFlag(flags, 'title');
      const agentId = getStringFlag(flags, 'agent');
      const conversation = await runtime.updateConversationAsync(caller, id, {
        title,
        ...(flags.has('agent') ? { agentId: agentId ?? null } : {})
      });
      return { conversation: toPublicConversationView(conversation) };
    }
    if (sub === 'archive') {
      const id = requireArg(positionals[2], 'conversationId');
      const conversation = await runtime.archiveConversationAsync(caller, id);
      return { conversation: toPublicConversationView(conversation) };
    }
    if (sub === 'delete') {
      const id = requireArg(positionals[2], 'conversationId');
      const hard = flags.get('hard') === true;
      if (hard) {
        const deleted = await runtime.deleteConversationAsync(caller, id);
        return { deleted };
      }
      const conversation = await runtime.archiveConversationAsync(caller, id);
      return { conversation: toPublicConversationView(conversation) };
    }
    if (sub === 'messages') {
      const id = requireArg(positionals[2], 'conversationId');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      const order = (getStringFlag(flags, 'order')?.toUpperCase() as 'ASC' | 'DESC') || 'ASC';
      const result = await runtime.getConversationMessagesAsync(caller, id, { limit, offset, order });
      return {
        messages: result.messages.map(toPublicMessageView),
        total: result.total
      };
    }
    throw new ValidationError(`Unknown conversation subcommand '${sub}'.`);
  }

  throw new ValidationError(`Unknown command '${cmd}'. Run 'dots --help' for usage.`);
}

async function executeRemoteCommand(
  cmd: string,
  positionals: readonly string[],
  flags: Map<string, string | boolean>,
  serverUrl: string,
  token: string,
  scopeSpec: string | undefined
): Promise<unknown> {
  if (cmd === 'run') {
    const goal = requireArg(positionals.slice(1).join(' ').trim() || undefined, 'goal');
    const description = getStringFlag(flags, 'description');
    const agentId = getStringFlag(flags, 'agent');
    const params = parseOptionalJson(getStringFlag(flags, 'params'), 'params');
    const run = flags.get('no-wait') !== true;
    return await callHttpApi(serverUrl, 'POST', '/api/tasks', token, scopeSpec, {
      goal,
      objective: goal,
      description,
      agentId,
      parameters: params,
      run
    });
  }

  if (cmd === 'task') {
    const sub = requireArg(positionals[1], 'task subcommand');
    if (sub === 'submit') {
      const objective = requireArg(positionals.slice(2).join(' ').trim() || undefined, 'objective');
      const description = getStringFlag(flags, 'description');
      const agentId = getStringFlag(flags, 'agent');
      const params = parseOptionalJson(getStringFlag(flags, 'params'), 'params');
      const run = flags.get('no-wait') !== true;
      return await callHttpApi(serverUrl, 'POST', '/api/tasks', token, scopeSpec, {
        objective,
        description,
        agentId,
        parameters: params,
        run
      });
    }
    if (sub === 'list') {
      const qs = new URLSearchParams();
      const status = getStringFlag(flags, 'status');
      const agentId = getStringFlag(flags, 'agent');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (status) qs.set('status', status);
      if (agentId) qs.set('agentId', agentId);
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/tasks${suffix}`, token, scopeSpec);
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'taskId');
      return await callHttpApi(serverUrl, 'GET', `/api/tasks/${encodeURIComponent(id)}`, token, scopeSpec);
    }
    if (sub === 'status') {
      const id = requireArg(positionals[2], 'taskId');
      return await callHttpApi(serverUrl, 'GET', `/api/tasks/${encodeURIComponent(id)}/status`, token, scopeSpec);
    }
    if (sub === 'result') {
      const id = requireArg(positionals[2], 'taskId');
      return await callHttpApi(serverUrl, 'GET', `/api/tasks/${encodeURIComponent(id)}/result`, token, scopeSpec);
    }
    if (sub === 'run') {
      const id = requireArg(positionals[2], 'taskId');
      return await callHttpApi(serverUrl, 'POST', `/api/tasks/${encodeURIComponent(id)}/run`, token, scopeSpec);
    }
    if (sub === 'cancel') {
      const id = requireArg(positionals[2], 'taskId');
      const reason = getStringFlag(flags, 'reason');
      return await callHttpApi(
        serverUrl,
        'POST',
        `/api/tasks/${encodeURIComponent(id)}/cancel`,
        token,
        scopeSpec,
        reason ? { reason } : {}
      );
    }
    throw new ValidationError(`Unknown task subcommand '${sub}'.`);
  }

  if (cmd === 'tools' || cmd === 'tool') {
    const sub = positionals[1] ?? 'list';
    if (sub === 'list') {
      return await callHttpApi(serverUrl, 'GET', '/api/tools', token, scopeSpec);
    }
    throw new ValidationError(`Unknown tool subcommand '${sub}'.`);
  }

  if (cmd === 'agents' || cmd === 'agent') {
    const sub = positionals[1] ?? 'list';
    if (sub === 'list') {
      return await callHttpApi(serverUrl, 'GET', '/api/agents', token, scopeSpec);
    }
    throw new ValidationError(`Unknown agent subcommand '${sub}'.`);
  }

  if (cmd === 'status') {
    const taskId = positionals[1];
    if (taskId) {
      return await callHttpApi(serverUrl, 'GET', `/api/tasks/${encodeURIComponent(taskId)}`, token, scopeSpec);
    }
    const qs = new URLSearchParams();
    const status = getStringFlag(flags, 'status');
    const limit = getIntFlag(flags, 'limit');
    if (status) qs.set('status', status);
    if (limit !== undefined) qs.set('limit', String(limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return await callHttpApi(serverUrl, 'GET', `/api/tasks${suffix}`, token, scopeSpec);
  }

  if (cmd === 'cancel') {
    const taskId = requireArg(positionals[1], 'taskId');
    const reason = getStringFlag(flags, 'reason');
    return await callHttpApi(
      serverUrl,
      'POST',
      `/api/tasks/${encodeURIComponent(taskId)}/cancel`,
      token,
      scopeSpec,
      reason ? { reason } : {}
    );
  }

  if (cmd === 'approvals') {
    const qs = new URLSearchParams();
    const decision = getStringFlag(flags, 'decision');
    const limit = getIntFlag(flags, 'limit');
    if (decision) qs.set('decision', decision);
    if (limit !== undefined) qs.set('limit', String(limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return await callHttpApi(serverUrl, 'GET', `/api/approvals${suffix}`, token, scopeSpec);
  }

  if (cmd === 'approve') {
    const approvalId = requireArg(positionals[1], 'approvalId');
    const decision = flags.get('reject') === true ? 'REJECTED' : 'APPROVED';
    const resume = flags.get('no-resume') !== true;
    return await callHttpApi(
      serverUrl,
      'POST',
      `/api/approvals/${encodeURIComponent(approvalId)}/decide`,
      token,
      scopeSpec,
      { decision, resume }
    );
  }

  if (cmd === 'memory') {
    const sub = requireArg(positionals[1], 'memory subcommand');
    if (sub === 'list') {
      const qs = new URLSearchParams();
      const category = getStringFlag(flags, 'category');
      const status = getStringFlag(flags, 'status');
      const limit = getIntFlag(flags, 'limit');
      if (category) qs.set('category', category);
      if (status) qs.set('status', status);
      if (limit !== undefined) qs.set('limit', String(limit));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/memories${suffix}`, token, scopeSpec);
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'memoryId');
      return await callHttpApi(serverUrl, 'GET', `/api/memories/${encodeURIComponent(id)}`, token, scopeSpec);
    }
    if (sub === 'create') {
      const category = requireArg(getStringFlag(flags, 'category'), '--category');
      const key = requireArg(getStringFlag(flags, 'key'), '--key');
      const content = requireArg(getStringFlag(flags, 'content'), '--content');
      const tagsRaw = getStringFlag(flags, 'tags');
      const priority = getIntFlag(flags, 'priority');
      return await callHttpApi(serverUrl, 'POST', '/api/memories', token, scopeSpec, {
        category,
        key,
        content,
        ...(tagsRaw ? { tags: tagsRaw.split(',').map((t) => t.trim()).filter(Boolean) } : {}),
        ...(priority !== undefined ? { priority } : {})
      });
    }
    if (sub === 'update') {
      const id = requireArg(positionals[2], 'memoryId');
      const content = getStringFlag(flags, 'content');
      const category = getStringFlag(flags, 'category');
      const tagsRaw = getStringFlag(flags, 'tags');
      const priority = getIntFlag(flags, 'priority');
      return await callHttpApi(serverUrl, 'PATCH', `/api/memories/${encodeURIComponent(id)}`, token, scopeSpec, {
        ...(content !== undefined ? { content } : {}),
        ...(category !== undefined ? { category } : {}),
        ...(tagsRaw !== undefined ? { tags: tagsRaw.split(',').map((t) => t.trim()).filter(Boolean) } : {}),
        ...(priority !== undefined ? { priority } : {})
      });
    }
    if (sub === 'archive') {
      const id = requireArg(positionals[2], 'memoryId');
      return await callHttpApi(serverUrl, 'POST', `/api/memories/${encodeURIComponent(id)}/archive`, token, scopeSpec, {});
    }
    if (sub === 'delete') {
      const id = requireArg(positionals[2], 'memoryId');
      return await callHttpApi(serverUrl, 'DELETE', `/api/memories/${encodeURIComponent(id)}`, token, scopeSpec);
    }
    if (sub === 'approve' || sub === 'reject') {
      const id = requireArg(positionals[2], 'memoryId');
      const reason = getStringFlag(flags, 'reason');
      const supersede = flags.get('supersede') === true;
      let decision: ProposalDecision;
      if (sub === 'reject') {
        decision = 'REJECT';
      } else if (supersede) {
        decision = 'APPROVE_AND_SUPERSEDE';
      } else {
        decision = 'APPROVE_NEW';
      }
      return await callHttpApi(serverUrl, 'POST', `/api/memories/${encodeURIComponent(id)}/decide`, token, scopeSpec, {
        decision,
        ...(reason ? { reason } : {})
      });
    }
    if (sub === 'export') {
      const qs = new URLSearchParams();
      const category = getStringFlag(flags, 'category');
      if (category) qs.set('category', category);
      if (flags.get('include-archived') === true) qs.set('includeArchived', 'true');
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/memories/export${suffix}`, token, scopeSpec);
    }
    if (sub === 'import') {
      const file = requireArg(positionals[2], 'bundle file');
      const raw = readFileSync(file, 'utf8');
      const parsed = JSON.parse(raw) as { bundle?: MemoryExportBundle } | MemoryExportBundle;
      const bundle = 'bundle' in parsed && parsed.bundle ? parsed.bundle : parsed;
      const conflictStrategy = getStringFlag(flags, 'strategy');
      return await callHttpApi(serverUrl, 'POST', '/api/memories/import', token, scopeSpec, {
        bundle,
        ...(conflictStrategy ? { conflictStrategy } : {})
      });
    }
    if (sub === 'purge') {
      const idsRaw = getStringFlag(flags, 'ids');
      const olderThan = getStringFlag(flags, 'older-than');
      const dryRun = flags.get('dry-run') === true;
      const maxBatchSize = getIntFlag(flags, 'max-batch');
      return await callHttpApi(serverUrl, 'POST', '/api/memories/purge', token, scopeSpec, {
        ...(idsRaw ? { memoryIds: idsRaw.split(',').map((s) => s.trim()).filter(Boolean) } : {}),
        ...(olderThan ? { olderThan } : {}),
        dryRun,
        ...(maxBatchSize !== undefined ? { maxBatchSize } : {})
      });
    }
    if (sub === 'conflicts') {
      const parsed = parseConflictFlags(flags);
      const qs = new URLSearchParams();
      if (parsed.claimId) qs.set('claimId', parsed.claimId);
      if (parsed.conflictType) qs.set('conflictType', parsed.conflictType);
      if (parsed.includeHistorical) qs.set('includeHistorical', 'true');
      if (parsed.limit !== undefined) qs.set('limit', String(parsed.limit));
      if (parsed.offset !== undefined) qs.set('offset', String(parsed.offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      if (parsed.memoryId !== undefined) {
        return await callHttpApi(
          serverUrl,
          'GET',
          `/api/memories/${encodeURIComponent(parsed.memoryId)}/conflicts${suffix}`,
          token,
          scopeSpec
        );
      }
      return await callHttpApi(serverUrl, 'GET', `/api/memories/conflicts${suffix}`, token, scopeSpec);
    }
    throw new ValidationError(`Unknown memory subcommand '${sub}'.`);
  }

  if (cmd === 'schedule') {
    const sub = requireArg(positionals[1], 'schedule subcommand');
    if (sub === 'create') {
      const input = parseScheduleCreateFlags(flags);
      return await callHttpApi(serverUrl, 'POST', '/api/schedules', token, scopeSpec, input);
    }
    if (sub === 'list') {
      const qs = new URLSearchParams();
      const status = getStringFlag(flags, 'status');
      const jobKind = getStringFlag(flags, 'job-kind');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (status) qs.set('status', status);
      if (jobKind) qs.set('jobKind', jobKind);
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/schedules${suffix}`, token, scopeSpec);
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'scheduleId');
      return await callHttpApi(serverUrl, 'GET', `/api/schedules/${encodeURIComponent(id)}`, token, scopeSpec);
    }
    if (sub === 'occurrences') {
      const id = requireArg(positionals[2], 'scheduleId');
      const limit = getIntFlag(flags, 'limit') ?? 50;
      const offset = getIntFlag(flags, 'offset') ?? 0;
      return await callHttpApi(
        serverUrl,
        'GET',
        `/api/schedules/${encodeURIComponent(id)}/occurrences?limit=${limit}&offset=${offset}`,
        token,
        scopeSpec
      );
    }
    if (sub === 'pause' || sub === 'deactivate') {
      const id = requireArg(positionals[2], 'scheduleId');
      const reason = getStringFlag(flags, 'reason');
      return await callHttpApi(
        serverUrl,
        'POST',
        `/api/schedules/${encodeURIComponent(id)}/${sub === 'deactivate' ? 'deactivate' : 'pause'}`,
        token,
        scopeSpec,
        reason ? { reason } : {}
      );
    }
    if (sub === 'resume' || sub === 'activate') {
      const id = requireArg(positionals[2], 'scheduleId');
      return await callHttpApi(
        serverUrl,
        'POST',
        `/api/schedules/${encodeURIComponent(id)}/${sub === 'activate' ? 'activate' : 'resume'}`,
        token,
        scopeSpec,
        {}
      );
    }
    if (sub === 'cancel') {
      const id = requireArg(positionals[2], 'scheduleId');
      return await callHttpApi(serverUrl, 'POST', `/api/schedules/${encodeURIComponent(id)}/cancel`, token, scopeSpec, {});
    }
    if (sub === 'update') {
      const id = requireArg(positionals[2], 'scheduleId');
      const updates = parseScheduleUpdateFlags(flags);
      return await callHttpApi(serverUrl, 'PATCH', `/api/schedules/${encodeURIComponent(id)}`, token, scopeSpec, updates);
    }
    throw new ValidationError(`Unknown schedule subcommand '${sub}'.`);
  }

  if (cmd === 'background') {
    const sub = requireArg(positionals[1], 'background subcommand');
    if (sub === 'create') {
      const input = parseBackgroundCreateFlags(flags);
      return await callHttpApi(serverUrl, 'POST', '/api/background/jobs', token, scopeSpec, input);
    }
    if (sub === 'list') {
      const qs = new URLSearchParams();
      const status = getStringFlag(flags, 'status');
      const jobKind = getStringFlag(flags, 'job-kind');
      const scheduleId = getStringFlag(flags, 'schedule-id');
      const approvalStatus = getStringFlag(flags, 'approval-status');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (status) qs.set('status', status);
      if (jobKind) qs.set('jobKind', jobKind);
      if (scheduleId) qs.set('scheduleId', scheduleId);
      if (approvalStatus) qs.set('approvalStatus', approvalStatus);
      if (getBoolFlag(flags, 'dead-lettered')) qs.set('deadLettered', 'true');
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/background/jobs${suffix}`, token, scopeSpec);
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'jobId');
      return await callHttpApi(serverUrl, 'GET', `/api/background/jobs/${encodeURIComponent(id)}`, token, scopeSpec);
    }
    if (sub === 'history') {
      const id = requireArg(positionals[2], 'jobId');
      const limit = getIntFlag(flags, 'limit') ?? 50;
      const offset = getIntFlag(flags, 'offset') ?? 0;
      return await callHttpApi(
        serverUrl,
        'GET',
        `/api/background/jobs/${encodeURIComponent(id)}/executions?limit=${limit}&offset=${offset}`,
        token,
        scopeSpec
      );
    }
    if (sub === 'pause') {
      const id = requireArg(positionals[2], 'jobId');
      const reason = getStringFlag(flags, 'reason');
      return await callHttpApi(
        serverUrl,
        'POST',
        `/api/background/jobs/${encodeURIComponent(id)}/pause`,
        token,
        scopeSpec,
        reason ? { reason } : {}
      );
    }
    if (sub === 'resume') {
      const id = requireArg(positionals[2], 'jobId');
      return await callHttpApi(serverUrl, 'POST', `/api/background/jobs/${encodeURIComponent(id)}/resume`, token, scopeSpec, {});
    }
    if (sub === 'cancel') {
      const id = requireArg(positionals[2], 'jobId');
      const reason = getStringFlag(flags, 'reason');
      return await callHttpApi(
        serverUrl,
        'POST',
        `/api/background/jobs/${encodeURIComponent(id)}/cancel`,
        token,
        scopeSpec,
        reason ? { reason } : {}
      );
    }
    if (sub === 'approve') {
      const id = requireArg(positionals[2], 'jobId');
      const decision = getBoolFlag(flags, 'reject') ? 'REJECTED' : 'APPROVED';
      return await callHttpApi(
        serverUrl,
        'POST',
        `/api/background/jobs/${encodeURIComponent(id)}/approve`,
        token,
        scopeSpec,
        { decision }
      );
    }
    if (sub === 'reports') {
      const qs = new URLSearchParams();
      const jobId = getStringFlag(flags, 'job-id');
      const scheduleId = getStringFlag(flags, 'schedule-id');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (jobId) qs.set('jobId', jobId);
      if (scheduleId) qs.set('scheduleId', scheduleId);
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/memory/maintenance/reports${suffix}`, token, scopeSpec);
    }
    if (sub === 'report') {
      const id = requireArg(positionals[2], 'reportId');
      return await callHttpApi(
        serverUrl,
        'GET',
        `/api/memory/maintenance/reports/${encodeURIComponent(id)}`,
        token,
        scopeSpec
      );
    }
    if (sub === 'leases') {
      const qs = new URLSearchParams();
      const status = getStringFlag(flags, 'status');
      const resourceType = getStringFlag(flags, 'resource-type');
      const resourceId = getStringFlag(flags, 'resource-id');
      const workerId = getStringFlag(flags, 'worker-id');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (status) qs.set('status', status);
      if (resourceType) qs.set('resourceType', resourceType);
      if (resourceId) qs.set('resourceId', resourceId);
      if (workerId) qs.set('workerId', workerId);
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/background/leases${suffix}`, token, scopeSpec);
    }
    throw new ValidationError(`Unknown background subcommand '${sub}'.`);
  }

  if (cmd === 'remediation') {
    const sub = requireArg(positionals[1], 'remediation subcommand');
    if (sub === 'list') {
      const qs = new URLSearchParams();
      const status = getStringFlag(flags, 'status');
      const findingType = getStringFlag(flags, 'finding-type');
      const actionType = getStringFlag(flags, 'action-type');
      const memoryId = getStringFlag(flags, 'memory-id');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (status) qs.set('status', status);
      if (findingType) qs.set('findingType', findingType);
      if (actionType) qs.set('actionType', actionType);
      if (memoryId) qs.set('targetMemoryId', memoryId);
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/memory/remediations${suffix}`, token, scopeSpec);
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'proposalId');
      return await callHttpApi(
        serverUrl,
        'GET',
        `/api/memory/remediations/${encodeURIComponent(id)}`,
        token,
        scopeSpec
      );
    }
    if (sub === 'history') {
      const id = requireArg(positionals[2], 'proposalId');
      return await callHttpApi(
        serverUrl,
        'GET',
        `/api/memory/remediations/${encodeURIComponent(id)}/history`,
        token,
        scopeSpec
      );
    }
    if (sub === 'scan') {
      const staleAfterDays = getIntFlag(flags, 'stale-days');
      const maxFindingsPerScan = getIntFlag(flags, 'max-findings');
      const maxProposalsPerScan = getIntFlag(flags, 'max-proposals');
      return await callHttpApi(serverUrl, 'POST', '/api/memory/remediations/scan', token, scopeSpec, {
        ...(staleAfterDays !== undefined ? { staleAfterDays } : {}),
        ...(maxFindingsPerScan !== undefined ? { maxFindingsPerScan } : {}),
        ...(maxProposalsPerScan !== undefined ? { maxProposalsPerScan } : {}),
        proposeRemediations: true
      });
    }
    if (sub === 'scans') {
      const qs = new URLSearchParams();
      const scheduleId = getStringFlag(flags, 'schedule-id');
      const status = getStringFlag(flags, 'status');
      const trigger = getStringFlag(flags, 'trigger');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (scheduleId) qs.set('scheduleId', scheduleId);
      if (status) qs.set('status', status);
      if (trigger) qs.set('trigger', trigger);
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/memory/remediations/scans${suffix}`, token, scopeSpec);
    }
    if (sub === 'scan-get') {
      const id = requireArg(positionals[2], 'scanId');
      return await callHttpApi(
        serverUrl,
        'GET',
        `/api/memory/remediations/scans/${encodeURIComponent(id)}`,
        token,
        scopeSpec
      );
    }
    if (sub === 'pending') {
      const qs = new URLSearchParams();
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/memory/remediations/pending${suffix}`, token, scopeSpec);
    }
    if (sub === 'approve') {
      const id = requireArg(positionals[2], 'proposalId');
      const decision = getBoolFlag(flags, 'reject') ? 'REJECTED' : 'APPROVED';
      const reason = getStringFlag(flags, 'reason');
      const enqueueExecution = !getBoolFlag(flags, 'no-enqueue');
      return await callHttpApi(
        serverUrl,
        'POST',
        `/api/memory/remediations/${encodeURIComponent(id)}/approve`,
        token,
        scopeSpec,
        { decision, ...(reason ? { reason } : {}), enqueueExecution }
      );
    }
    if (sub === 'batch-approve') {
      const idsRaw = requireArg(positionals[2], 'proposalIds');
      const proposalIds = idsRaw.split(',').map((s) => s.trim()).filter(Boolean);
      const decision = getBoolFlag(flags, 'reject') ? 'REJECTED' : 'APPROVED';
      const reason = getStringFlag(flags, 'reason');
      const enqueueExecution = !getBoolFlag(flags, 'no-enqueue');
      return await callHttpApi(
        serverUrl,
        'POST',
        '/api/memory/remediations/batch-approve',
        token,
        scopeSpec,
        { proposalIds, decision, ...(reason ? { reason } : {}), enqueueExecution }
      );
    }
    if (sub === 'cancel') {
      const id = requireArg(positionals[2], 'proposalId');
      const reason = getStringFlag(flags, 'reason');
      return await callHttpApi(
        serverUrl,
        'POST',
        `/api/memory/remediations/${encodeURIComponent(id)}/cancel`,
        token,
        scopeSpec,
        reason ? { reason } : {}
      );
    }
    if (sub === 'policy') {
      const action = requireArg(positionals[2], 'policy subcommand (get|set|history)');
      if (action === 'get') {
        return await callHttpApi(serverUrl, 'GET', '/api/memory/remediations/policy', token, scopeSpec);
      }
      if (action === 'history') {
        const qs = new URLSearchParams();
        const limit = getIntFlag(flags, 'limit');
        const offset = getIntFlag(flags, 'offset');
        if (limit !== undefined) qs.set('limit', String(limit));
        if (offset !== undefined) qs.set('offset', String(offset));
        const suffix = qs.toString() ? `?${qs.toString()}` : '';
        return await callHttpApi(serverUrl, 'GET', `/api/memory/remediations/policy/history${suffix}`, token, scopeSpec);
      }
      if (action === 'set') {
        const rolesRaw = getStringFlag(flags, 'approver-roles');
        const authorizedApproverRoles = rolesRaw
          ? rolesRaw.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined;
        const expirationMs = getIntFlag(flags, 'expiration-ms');
        const maxPending = getIntFlag(flags, 'max-pending');
        const maxPropsPerScan = getIntFlag(flags, 'max-proposals-per-scan');
        const maxFindingsPerScan = getIntFlag(flags, 'max-findings-per-scan');
        const maxBatch = getIntFlag(flags, 'max-batch');
        const reason = getStringFlag(flags, 'reason');
        return await callHttpApi(serverUrl, 'PUT', '/api/memory/remediations/policy', token, scopeSpec, {
          ...(expirationMs !== undefined ? { approvalExpirationMs: expirationMs } : {}),
          ...(authorizedApproverRoles ? { authorizedApproverRoles } : {}),
          ...(maxPending !== undefined ? { maxPendingProposals: maxPending } : {}),
          ...(maxPropsPerScan !== undefined ? { maxProposalsPerScan: maxPropsPerScan } : {}),
          ...(maxFindingsPerScan !== undefined ? { maxFindingsPerScan: maxFindingsPerScan } : {}),
          ...(maxBatch !== undefined ? { maxBatchApproveSize: maxBatch } : {}),
          ...(flags.has('require-reason-approve') ? { requireReasonOnApprove: true } : {}),
          ...(flags.has('require-reason-reject') ? { requireReasonOnReject: true } : {}),
          ...(reason ? { reason } : {})
        });
      }
      throw new ValidationError(`Unknown remediation policy subcommand '${action}'.`);
    }
    if (sub === 'maintenance-run') {
      return await callHttpApi(serverUrl, 'POST', '/api/memory/remediations/maintenance/run', token, scopeSpec, {});
    }
    if (sub === 'maintenance-list') {
      const qs = new URLSearchParams();
      const scheduleId = getStringFlag(flags, 'schedule-id');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (scheduleId) qs.set('scheduleId', scheduleId);
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/memory/remediations/maintenance${suffix}`, token, scopeSpec);
    }
    if (sub === 'metrics') {
      return await callHttpApi(serverUrl, 'GET', '/api/memory/remediations/metrics', token, scopeSpec);
    }
    throw new ValidationError(`Unknown remediation subcommand '${sub}'.`);
  }

  if (cmd === 'conversation') {
    const sub = requireArg(positionals[1], 'conversation subcommand');
    if (sub === 'create') {
      const title = getStringFlag(flags, 'title');
      const agentId = getStringFlag(flags, 'agent');
      return await callHttpApi(serverUrl, 'POST', '/api/conversations', token, scopeSpec, {
        title,
        agentId
      });
    }
    if (sub === 'list') {
      const qs = new URLSearchParams();
      const status = getStringFlag(flags, 'status');
      const agentId = getStringFlag(flags, 'agent');
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (status) qs.set('status', status);
      if (agentId) qs.set('agentId', agentId);
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/conversations${suffix}`, token, scopeSpec);
    }
    if (sub === 'get') {
      const id = requireArg(positionals[2], 'conversationId');
      const qs = new URLSearchParams();
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/conversations/${encodeURIComponent(id)}${suffix}`, token, scopeSpec);
    }
    if (sub === 'send') {
      const id = requireArg(positionals[2], 'conversationId');
      const content = requireArg(positionals.slice(3).join(' ').trim() || undefined, 'message content');
      const clientId = getStringFlag(flags, 'client-id');
      return await callHttpApi(serverUrl, 'POST', `/api/conversations/${encodeURIComponent(id)}/messages`, token, scopeSpec, {
        content,
        clientMessageId: clientId
      });
    }
    if (sub === 'update') {
      const id = requireArg(positionals[2], 'conversationId');
      const title = getStringFlag(flags, 'title');
      const agentId = getStringFlag(flags, 'agent');
      return await callHttpApi(serverUrl, 'PATCH', `/api/conversations/${encodeURIComponent(id)}`, token, scopeSpec, {
        ...(title !== undefined ? { title } : {}),
        ...(flags.has('agent') ? { agentId: agentId ?? null } : {})
      });
    }
    if (sub === 'archive') {
      const id = requireArg(positionals[2], 'conversationId');
      return await callHttpApi(serverUrl, 'POST', `/api/conversations/${encodeURIComponent(id)}/archive`, token, scopeSpec);
    }
    if (sub === 'delete') {
      const id = requireArg(positionals[2], 'conversationId');
      const hard = flags.get('hard') === true;
      return await callHttpApi(
        serverUrl,
        'DELETE',
        `/api/conversations/${encodeURIComponent(id)}${hard ? '?hard=true' : ''}`,
        token,
        scopeSpec
      );
    }
    if (sub === 'messages') {
      const id = requireArg(positionals[2], 'conversationId');
      const qs = new URLSearchParams();
      const limit = getIntFlag(flags, 'limit');
      const offset = getIntFlag(flags, 'offset');
      const order = getStringFlag(flags, 'order');
      if (limit !== undefined) qs.set('limit', String(limit));
      if (offset !== undefined) qs.set('offset', String(offset));
      if (order) qs.set('order', order);
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      return await callHttpApi(serverUrl, 'GET', `/api/conversations/${encodeURIComponent(id)}/messages${suffix}`, token, scopeSpec);
    }
    throw new ValidationError(`Unknown conversation subcommand '${sub}'.`);
  }

  throw new ValidationError(`Unknown command '${cmd}'. Run 'dots --help' for usage.`);
}

function isMainEntry(): boolean {
  const invoked = process.argv[1];
  if (!invoked) {
    return false;
  }
  try {
    return import.meta.url === pathToFileURL(realpathSync(invoked)).href;
  } catch {
    return import.meta.url === pathToFileURL(invoked).href;
  }
}

if (isMainEntry()) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
