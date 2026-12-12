/**
 * Next-Generation Dots AI Platform - HTTP REST & SSE Server (Phase 8A)
 *
 * Architectural Mandate:
 * Exposes a zero-dependency Node.js HTTP REST API and Server-Sent Events stream
 * backed by DotsRuntime, enforcing token authentication, role-based approval
 * restrictions, strict scope isolation, request-size limits, and secret scrubbing.
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type {
  ApprovalDecision,
  BackgroundJobApprovalStatus,
  BackgroundJobKind,
  BackgroundJobStatus,
  BatchApproveRemediationInput,
  ClaimConflictType,
  ConversationMessageRole,
  ConversationStatus,
  CreateBackgroundJobInput,
  CreateMemoryInput,
  CreateRemediationProposalInput,
  CreateScheduleInput,
  ImportConflictStrategy,
  MemoryCategory,
  MemoryExportBundle,
  MemoryStatus,
  ProactiveScanRunStatus,
  ProposalDecision,
  RemediationActionType,
  RemediationFindingType,
  RemediationMaintenanceConfig,
  RemediationStatus,
  ScheduleStatus,
  ScopeIdentifier,
  TaskStatus,
  UpdateMemoryInput,
  UpdateRemediationPolicyInput,
  UpdateScheduleInput,
  WorkerLeaseResourceType,
  WorkerLeaseStatus,
  WritableMemoryStatus
} from '../domain/types.ts';
import {
  AgentCapabilityError,
  AgentNotFoundError,
  BackgroundJobConflictError,
  BackgroundJobNotFoundError,
  ConcurrencyConflictError,
  ConversationNotFoundError,
  ConversationScopeViolationError,
  DomainError,
  EventCursorExpiredError,
  EventCursorUnknownError,
  EventPersistenceError,
  LeaseFencingError,
  MemoryConflictError,
  MemoryNotFoundError,
  MemoryScopeViolationError,
  PersistenceInitializationError,
  PersistenceQueryError,
  RemediationConflictError,
  RemediationNotFoundError,
  ScheduleConflictError,
  ScheduleNotFoundError,
  SecurityViolationError,
  TaskNotFoundError,
  ValidationError
} from '../domain/errors.ts';
import { CircuitBreakerError } from '../domain/errors.ts';
import { BudgetExceededError } from '../model/budget-tracker.ts';
import { defaultSecretScrubber } from '../model/secret-scrubber.ts';
import { sanitizeProposalMetadata } from '../tools/memory-tools.ts';
import type { RuntimeEvent } from '../runtime/event-bus.ts';
import type { ReplayCursorCheck } from '../storage/event-journal-repository.ts';
import { parseScopeSpec } from '../runtime/config.ts';
import {
  DotsRuntime,
  scrubPublicData,
  toPublicConversationView,
  toPublicMessageView,
  type AuthenticatedSession
} from '../runtime/app.ts';

class PayloadTooLargeError extends Error {
  public readonly maxBytes: number;

  constructor(maxBytes: number) {
    super(`Request body exceeds maximum allowed size of ${maxBytes} bytes.`);
    this.maxBytes = maxBytes;
  }
}

export interface DotsHttpServerOptions {
  readonly host?: string;
  readonly port?: number;
  readonly maxBodyBytes?: number;
  readonly sseHeartbeatMs?: number;
}

export interface StartedServerInfo {
  readonly host: string;
  readonly port: number;
  readonly url: string;
}

interface SseClient {
  readonly res: ServerResponse;
  readonly unsubscribe: () => void;
  readonly heartbeat: ReturnType<typeof setInterval>;
}

function getHeaderSingle(req: IncomingMessage, name: string): string | undefined {
  const val = req.headers[name.toLowerCase()];
  if (typeof val === 'string') {
    return val;
  }
  if (Array.isArray(val) && val.length > 0) {
    return val[0];
  }
  return undefined;
}

function parseOptionalInt(raw: string | null, name: string): number | undefined {
  if (raw === null || raw.trim() === '') {
    return undefined;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0) {
    throw new ValidationError(`Query parameter '${name}' must be a non-negative integer.`);
  }
  return n;
}

function parseOptionalBool(raw: string | null, name: string): boolean | undefined {
  if (raw === null || raw.trim() === '') {
    return undefined;
  }
  const lower = raw.trim().toLowerCase();
  if (lower === 'true' || lower === '1') {
    return true;
  }
  if (lower === 'false' || lower === '0') {
    return false;
  }
  throw new ValidationError(`Query parameter '${name}' must be a boolean.`);
}

function decodePathParam(encoded: string): string {
  try {
    return decodeURIComponent(encoded);
  } catch {
    throw new ValidationError('Malformed URL path parameter.');
  }
}

export class DotsHttpServer {
  private readonly runtime: DotsRuntime;
  private readonly host: string;
  private readonly port: number;
  private readonly maxBodyBytes: number;
  private readonly sseHeartbeatMs: number;
  private readonly sseClients: Set<SseClient> = new Set();
  private server: Server | null = null;

  constructor(runtime: DotsRuntime, options: DotsHttpServerOptions = {}) {
    this.runtime = runtime;
    this.host = options.host ?? runtime.config.host;
    this.port = options.port ?? runtime.config.port;
    this.maxBodyBytes = options.maxBodyBytes ?? runtime.config.maxBodyBytes;
    this.sseHeartbeatMs = Math.max(1000, options.sseHeartbeatMs ?? 15_000);
  }

  public async start(): Promise<StartedServerInfo> {
    if (this.server) {
      const addr = this.server.address();
      const boundPort = typeof addr === 'object' && addr ? addr.port : this.port;
      return {
        host: this.host,
        port: boundPort,
        url: `http://${this.host}:${boundPort}`
      };
    }

    await this.runtime.start();

    const server = createServer((req, res) => {
      void this.handleRequest(req, res);
    });
    this.server = server;

    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        server.off('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        server.off('error', onError);
        resolve();
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(this.port, this.host);
    });

    const addr = server.address();
    const boundPort = typeof addr === 'object' && addr ? addr.port : this.port;
    const url = `http://${this.host}:${boundPort}`;

    this.runtime.logger.info('http', 'listening', {
      host: this.host,
      port: boundPort,
      maxBodyBytes: this.maxBodyBytes
    });

    return { host: this.host, port: boundPort, url };
  }

  public async stop(): Promise<void> {
    for (const client of Array.from(this.sseClients)) {
      this.closeSseClient(client, true);
    }

    const server = this.server;
    this.server = null;
    if (server) {
      server.closeIdleConnections?.();
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    }

    await this.runtime.stop();
  }

  private closeSseClient(client: SseClient, destroySocket: boolean = false): void {
    if (!this.sseClients.has(client)) {
      return;
    }
    this.sseClients.delete(client);
    clearInterval(client.heartbeat);
    client.unsubscribe();
    if (destroySocket) {
      if (!client.res.destroyed) {
        client.res.destroy();
      }
      if (client.res.socket && !client.res.socket.destroyed) {
        client.res.socket.destroy();
      }
    } else if (!client.res.writableEnded) {
      client.res.end();
    }
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const rawUrl = req.url ?? '/';

    let url: URL;
    try {
      url = new URL(rawUrl, 'http://localhost');
    } catch {
      this.sendJson(res, 400, { error: { code: 'VALIDATION_ERROR', message: 'Malformed request URL.' } });
      return;
    }

    const pathname = url.pathname;

    try {
      if (method === 'GET' && (pathname === '/health' || pathname === '/api/health')) {
        this.sendJson(res, 200, await this.runtime.checkHealthAsync());
        return;
      }

      if (!pathname.startsWith('/api/')) {
        this.sendJson(res, 404, { error: { code: 'NOT_FOUND', message: 'Route not found.' } });
        return;
      }

      // Authenticate every /api/* request
      const session = this.authenticateRequest(req, url);

      if (method === 'GET' && pathname === '/api/events') {
        await this.handleSse(req, res, url, session);
        return;
      }

      const taskEventsMatch = /^\/api\/tasks\/([^/]+)\/events$/.exec(pathname);
      if (method === 'GET' && taskEventsMatch) {
        const taskId = decodeURIComponent(taskEventsMatch[1]!);
        await this.runtime.getTaskDetailsAsync(session.caller, taskId);
        await this.handleSse(req, res, url, session, taskId);
        return;
      }

      await this.routeApi(method, pathname, url, req, res, session);
    } catch (err) {
      this.handleError(res, err, pathname);
    }
  }

  private authenticateRequest(req: IncomingMessage, url: URL): AuthenticatedSession {
    const authHeader = getHeaderSingle(req, 'authorization');
    const tokenHeader = getHeaderSingle(req, 'x-dots-token');
    const credentials = authHeader ?? tokenHeader;

    const scopeHeader = getHeaderSingle(req, 'x-dots-scope');
    let requestedScope: ScopeIdentifier | undefined;
    if (scopeHeader) {
      requestedScope = parseScopeSpec(scopeHeader);
    } else {
      const scopeType = getHeaderSingle(req, 'x-scope-type') ?? url.searchParams.get('scopeType') ?? undefined;
      const scopeId = getHeaderSingle(req, 'x-scope-id') ?? url.searchParams.get('scopeId') ?? undefined;
      if (scopeType && scopeId) {
        requestedScope = parseScopeSpec(`${scopeType}:${scopeId}`);
      } else if (scopeType || scopeId) {
        throw new ValidationError('Both scopeType and scopeId must be provided when specifying scope.');
      }
    }

    return this.runtime.authenticateUser(credentials, requestedScope);
  }

  private async handleSse(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    session: AuthenticatedSession,
    forcedTaskId?: string
  ): Promise<void> {
    const filterTaskId = forcedTaskId ?? (url.searchParams.get('taskId')?.trim() || undefined);
    const filterScheduleId = url.searchParams.get('scheduleId')?.trim() || undefined;
    const typeParam = url.searchParams.get('type')?.trim();
    const filterTypes = typeParam
      ? new Set(typeParam.split(',').map((t) => t.trim()).filter(Boolean))
      : null;

    const headerLastEventId = getHeaderSingle(req, 'last-event-id');
    const queryLastEventId = url.searchParams.get('lastEventId');
    const rawLastEventId =
      headerLastEventId !== undefined
        ? headerLastEventId
        : queryLastEventId !== null
          ? queryLastEventId
          : undefined;

    const onExpiredRaw = url.searchParams.get('onExpired')?.trim().toLowerCase();
    if (onExpiredRaw !== undefined && onExpiredRaw !== '' && onExpiredRaw !== 'error' && onExpiredRaw !== 'reset') {
      throw new ValidationError("Query parameter 'onExpired' must be 'error' or 'reset'.");
    }
    const onExpiredMode = onExpiredRaw === 'reset' ? 'reset' : 'error';

    const {
      requestedCursor,
      cursorCheck,
      catchUpAfterSeq
    }: {
      readonly requestedCursor: number | null;
      readonly cursorCheck: ReplayCursorCheck | null;
      readonly catchUpAfterSeq: number;
    } = await this.runtime.validateEventStreamCursorAsync(session.caller, rawLastEventId, onExpiredMode);

    const scope = session.caller.scope;
    const maxBufferBytes = this.runtime.config.sseMaxClientBufferBytes;
    const maxPendingLive = 2048;

    let replaying = requestedCursor !== null;
    let lastDeliveredSeq = catchUpAfterSeq;
    const pendingLive: RuntimeEvent[] = [];
    let closed = false;

    const matchesFilters = (event: {
      readonly scope: ScopeIdentifier;
      readonly taskId?: string;
      readonly scheduleId?: string;
      readonly type: string;
    }): boolean => {
      // Strict scope isolation: never leak events from another scope
      if (event.scope.scopeType !== scope.scopeType || event.scope.scopeId !== scope.scopeId) {
        return false;
      }
      if (filterTaskId && event.taskId !== filterTaskId) {
        return false;
      }
      if (filterScheduleId && event.scheduleId !== filterScheduleId) {
        return false;
      }
      if (filterTypes && !filterTypes.has(event.type)) {
        return false;
      }
      return true;
    };

    const getBufferedBytes = (): number =>
      Math.max(res.writableLength, res.socket?.writableLength ?? 0);

    const writeChunk = (chunk: string): boolean => {
      if (closed || res.writableEnded || res.destroyed) {
        return false;
      }
      if (getBufferedBytes() > maxBufferBytes) {
        this.closeSseClient(client, true);
        return false;
      }
      const ok = res.write(chunk);
      if (getBufferedBytes() > maxBufferBytes || (!ok && getBufferedBytes() >= maxBufferBytes)) {
        this.closeSseClient(client, true);
        return false;
      }
      return true;
    };

    const emitSseEvent = (event: {
      readonly id: string;
      readonly seq?: number;
      readonly type: string;
      readonly timestamp: string;
      readonly scope: ScopeIdentifier;
      readonly taskId?: string;
      readonly scheduleId?: string;
      readonly schemaVersion?: number;
      readonly data: Record<string, unknown>;
    }): boolean => {
      const seqNum = typeof event.seq === 'number' ? event.seq : Number(event.id);
      if (Number.isSafeInteger(seqNum)) {
        if (seqNum <= lastDeliveredSeq) {
          return true;
        }
        lastDeliveredSeq = seqNum;
      }
      const safePayload = JSON.stringify(scrubPublicData(event));
      return writeChunk(`id: ${event.id}\nevent: ${event.type}\ndata: ${safePayload}\n\n`);
    };

    // Subscribe BEFORE running replay query so concurrent emissions never fall into a replay-to-live gap.
    const unsubscribe = this.runtime.eventBus.subscribe((event: RuntimeEvent) => {
      if (closed || !matchesFilters(event)) {
        return;
      }
      if (replaying) {
        if (pendingLive.length >= maxPendingLive) {
          this.closeSseClient(client, true);
          return;
        }
        pendingLive.push(event);
        return;
      }
      emitSseEvent(event);
    });

    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });

    const heartbeat = setInterval(() => {
      if (closed || res.writableEnded || res.destroyed) {
        this.closeSseClient(client);
        return;
      }
      if (getBufferedBytes() > maxBufferBytes) {
        this.closeSseClient(client, true);
        return;
      }
      res.write(': heartbeat\n\n');
    }, this.sseHeartbeatMs);
    heartbeat.unref?.();

    const client: SseClient = {
      res,
      unsubscribe: () => {
        closed = true;
        unsubscribe();
      },
      heartbeat
    };
    this.sseClients.add(client);

    req.on('close', () => this.closeSseClient(client));
    res.on('error', () => this.closeSseClient(client));

    writeChunk(': connected\n\n');

    if (cursorCheck?.status === 'EXPIRED' && onExpiredMode === 'reset') {
      const resetPayload = JSON.stringify(
        scrubPublicData({
          reason: 'CURSOR_EXPIRED',
          requestedCursor: cursorCheck.requestedCursor,
          earliestAvailableSeq: cursorCheck.earliestAvailableSeq,
          latestAvailableSeq: cursorCheck.latestAvailableSeq,
          highWaterSeq: cursorCheck.highWaterSeq,
          highestPrunedSeq: cursorCheck.highestPrunedSeq
        })
      );
      writeChunk(`event: stream.reset\ndata: ${resetPayload}\n\n`);
    }

    if (replaying) {
      let pageAfterSeq = catchUpAfterSeq;
      while (!closed) {
        const chunk = await this.runtime.eventJournalRepo.listEventsAfterAsync({
          scope,
          afterSeq: pageAfterSeq,
          taskId: filterTaskId,
          scheduleId: filterScheduleId,
          types: filterTypes,
          limit: 200
        });
        if (chunk.length === 0) {
          break;
        }
        for (const ev of chunk) {
          if (!emitSseEvent(ev)) {
            break;
          }
          pageAfterSeq = ev.seq;
        }
        if (chunk.length < 200) {
          break;
        }
      }

      while (!closed && pendingLive.length > 0) {
        const liveEv = pendingLive.shift()!;
        emitSseEvent(liveEv);
      }
      replaying = false;
    }
  }

  private async routeApi(
    method: string,
    pathname: string,
    url: URL,
    req: IncomingMessage,
    res: ServerResponse,
    session: AuthenticatedSession
  ): Promise<void> {
    const { caller, principal } = session;

    // --- Event Journal Replay & Stats (Phase 5D) ---
    if (method === 'GET' && pathname === '/api/events/replay') {
      const headerLastEventId = getHeaderSingle(req, 'last-event-id');
      const queryLastEventId = url.searchParams.get('lastEventId');
      const lastEventIdRaw =
        headerLastEventId !== undefined
          ? headerLastEventId
          : queryLastEventId !== null
            ? queryLastEventId
            : undefined;
      const afterSeq =
        lastEventIdRaw === undefined
          ? parseOptionalInt(url.searchParams.get('afterSeq'), 'afterSeq')
          : undefined;
      const onExpiredRaw = url.searchParams.get('onExpired')?.trim().toLowerCase();
      if (onExpiredRaw !== undefined && onExpiredRaw !== '' && onExpiredRaw !== 'error' && onExpiredRaw !== 'reset') {
        throw new ValidationError("Query parameter 'onExpired' must be 'error' or 'reset'.");
      }
      const typeParam = url.searchParams.get('type')?.trim();
      const types = typeParam
        ? new Set(typeParam.split(',').map((t) => t.trim()).filter(Boolean))
        : null;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const result = await this.runtime.replayEventJournalAsync(caller, {
        lastEventIdRaw,
        afterSeq,
        taskId: url.searchParams.get('taskId')?.trim() || undefined,
        scheduleId: url.searchParams.get('scheduleId')?.trim() || undefined,
        types,
        limit,
        onExpired: onExpiredRaw === 'reset' ? 'reset' : 'error'
      });
      this.sendJson(res, 200, {
        replayStatus: result.replayStatus,
        afterSeq: result.afterSeq,
        cursorCheck: result.cursorCheck,
        events: result.events,
        count: result.events.length,
        hasMore: limit !== undefined ? result.events.length >= Math.min(1000, Math.max(1, limit)) : false,
        stats: result.stats
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/events/journal/stats') {
      const stats = await this.runtime.getEventJournalStatsAsync(caller);
      this.sendJson(res, 200, stats);
      return;
    }

    // --- Tasks ---
    if (method === 'POST' && pathname === '/api/tasks') {
      const body = await this.readJsonObject(req);
      const task = await this.runtime.submitTask(caller, {
        objective: typeof body.objective === 'string' ? body.objective : undefined,
        goal: typeof body.goal === 'string' ? body.goal : undefined,
        description: typeof body.description === 'string' ? body.description : undefined,
        agentId: typeof body.agentId === 'string' ? body.agentId : undefined,
        parameters: body.parameters && typeof body.parameters === 'object' && !Array.isArray(body.parameters)
          ? (body.parameters as Record<string, unknown>)
          : (body.parameters as any),
        metadata: body.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata)
          ? (body.metadata as Record<string, unknown>)
          : undefined,
        run: body.run === true
      });
      this.sendJson(res, 201, { task });
      return;
    }

    if (method === 'GET' && pathname === '/api/tasks') {
      const status = (url.searchParams.get('status')?.trim() || undefined) as TaskStatus | undefined;
      const agentId = url.searchParams.get('agentId')?.trim() || undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const result = await this.runtime.listTasksWithTotalAsync(caller, { status, agentId, limit, offset });
      this.sendJson(res, 200, { tasks: result.tasks, total: result.total });
      return;
    }

    let match = /^\/api\/tasks\/([^/]+)$/.exec(pathname);
    if (match && method === 'GET') {
      const taskId = decodePathParam(match[1]!);
      const details = await this.runtime.getTaskDetailsAsync(caller, taskId);
      this.sendJson(res, 200, details);
      return;
    }

    match = /^\/api\/tasks\/([^/]+)\/status$/.exec(pathname);
    if (match && method === 'GET') {
      const taskId = decodePathParam(match[1]!);
      const details = await this.runtime.getTaskDetailsAsync(caller, taskId);
      this.sendJson(res, 200, {
        taskId: details.task.id,
        status: details.task.status,
        goal: details.task.goal,
        currentStepIndex: details.task.currentStepIndex,
        completedAt: details.task.completedAt,
        errorSummary: details.task.errorSummary
      });
      return;
    }

    match = /^\/api\/tasks\/([^/]+)\/result$/.exec(pathname);
    if (match && method === 'GET') {
      const taskId = decodePathParam(match[1]!);
      const result = await this.runtime.getTaskResultAsync(caller, taskId);
      this.sendJson(res, 200, { result });
      return;
    }

    match = /^\/api\/tasks\/([^/]+)\/audit$/.exec(pathname);
    if (match && method === 'GET') {
      const taskId = decodePathParam(match[1]!);
      const details = await this.runtime.getTaskDetailsAsync(caller, taskId);
      this.sendJson(res, 200, { taskId, events: details.auditEvents, count: details.auditEvents.length });
      return;
    }

    match = /^\/api\/tasks\/([^/]+)\/run$/.exec(pathname);
    if (match && method === 'POST') {
      await this.readOptionalJsonObject(req);
      const taskId = decodePathParam(match[1]!);
      const task = await this.runtime.runTask(caller, taskId);
      this.sendJson(res, 200, { task });
      return;
    }

    match = /^\/api\/tasks\/([^/]+)\/cancel$/.exec(pathname);
    if (match && method === 'POST') {
      const body = await this.readOptionalJsonObject(req);
      const taskId = decodePathParam(match[1]!);
      const reason = typeof body.reason === 'string' ? body.reason : undefined;
      const task = await this.runtime.cancelTaskAsync(caller, taskId, reason);
      this.sendJson(res, 200, { task });
      return;
    }

    // --- Tools ---
    if (method === 'GET' && pathname === '/api/tools') {
      const tools = this.runtime.listTools().map((t) => ({
        name: t.definition.name,
        description: t.definition.description,
        riskTier: t.riskTier,
        parameters: t.definition.parameters,
        required: t.definition.required ?? []
      }));
      this.sendJson(res, 200, { tools, count: tools.length });
      return;
    }

    // --- Agents ---
    if (method === 'GET' && pathname === '/api/agents') {
      const agents = this.runtime.listAgents();
      this.sendJson(res, 200, { agents, count: agents.length });
      return;
    }

    // --- Approvals ---
    if (method === 'GET' && pathname === '/api/approvals') {
      const decision = (url.searchParams.get('decision')?.trim() || undefined) as ApprovalDecision | undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const approvals = await this.runtime.listApprovalsAsync(caller, { decision, limit });
      this.sendJson(res, 200, { approvals });
      return;
    }

    match = /^\/api\/approvals\/([^/]+)\/decide$/.exec(pathname);
    if (match && method === 'POST') {
      const approvalId = decodePathParam(match[1]!);
      const body = await this.readJsonObject(req);
      const decision = body.decision as 'APPROVED' | 'REJECTED';
      const resume = body.resume === undefined ? true : Boolean(body.resume);
      const result = await this.runtime.decideApproval(caller, principal, approvalId, decision, { resume });
      this.sendJson(res, 200, result);
      return;
    }

    // --- Memories (static subroutes before :id) ---
    if (method === 'GET' && pathname === '/api/memories/conflicts') {
      const claimId = url.searchParams.get('claimId')?.trim() || undefined;
      const memoryId = url.searchParams.get('memoryId')?.trim() || undefined;
      const conflictType = (url.searchParams.get('conflictType')?.trim() || undefined) as ClaimConflictType | undefined;
      const includeHistorical = parseOptionalBool(url.searchParams.get('includeHistorical'), 'includeHistorical');
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const result = await this.runtime.memoryService.listClaimConflictsAsync(caller, {
        claimId,
        memoryId,
        conflictType,
        includeHistorical,
        limit,
        offset
      });
      this.sendJson(res, 200, result);
      return;
    }

    if (method === 'GET' && pathname === '/api/memories/export') {
      const category = (url.searchParams.get('category')?.trim() || undefined) as MemoryCategory | undefined;
      const includeArchived = parseOptionalBool(url.searchParams.get('includeArchived'), 'includeArchived');
      const bundle = await this.runtime.memoryService.exportMemoriesAsync(caller, {
        category,
        includeArchived
      });
      this.sendJson(res, 200, { bundle });
      return;
    }

    if (method === 'POST' && pathname === '/api/memories/import') {
      const body = await this.readJsonObject(req);
      const bundle = (body.bundle ?? body) as MemoryExportBundle;
      const conflictStrategy = body.conflictStrategy as ImportConflictStrategy | undefined;
      const result = await this.runtime.memoryService.importMemoriesAsync(caller, bundle, {
        conflictStrategy
      });
      this.sendJson(res, 200, { result });
      return;
    }

    if (method === 'POST' && pathname === '/api/memories/purge') {
      const body = await this.readJsonObject(req);
      const result = await this.runtime.memoryService.purgeArchivedMemoriesAsync(caller, {
        memoryIds: body.memoryIds as readonly string[] | undefined,
        olderThan: body.olderThan as string | undefined,
        dryRun: body.dryRun as boolean | undefined,
        maxBatchSize: body.maxBatchSize as number | undefined
      });
      this.sendJson(res, 200, { result });
      return;
    }

    if (method === 'GET' && pathname === '/api/memories') {
      const category = (url.searchParams.get('category')?.trim() || undefined) as MemoryCategory | undefined;
      const status = (url.searchParams.get('status')?.trim() || undefined) as MemoryStatus | undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const memories = await this.runtime.memoryService.listMemoriesAsync(caller, {
        category,
        status,
        limit,
        offset
      });
      this.sendJson(res, 200, { memories });
      return;
    }

    if (method === 'POST' && pathname === '/api/memories') {
      const body = await this.readJsonObject(req);
      if (body.status === 'SUPERSEDED') {
        throw new ValidationError("Direct creation of 'SUPERSEDED' memories is not permitted.");
      }
      if ('version' in body || 'supersedesId' in body || 'supersededBy' in body) {
        throw new ValidationError("Direct specification of lineage metadata ('version', 'supersedesId', 'supersededBy') is not permitted.");
      }
      let sanitizedMetadata: Record<string, unknown> | undefined;
      if (body.metadata !== undefined) {
        if (typeof body.metadata !== 'object' || body.metadata === null || Array.isArray(body.metadata)) {
          throw new ValidationError('Memory metadata must be an object.');
        }
        sanitizedMetadata = sanitizeProposalMetadata(body.metadata as Record<string, unknown>);
      }
      const input: CreateMemoryInput = {
        category: body.category as MemoryCategory,
        key: body.key as string,
        content: body.content as string,
        tags: body.tags as string[] | undefined,
        priority: body.priority as number | undefined,
        metadata: sanitizedMetadata,
        scopeType: caller.scope.scopeType,
        scopeId: caller.scope.scopeId,
        ...(body.status !== undefined ? { status: body.status as WritableMemoryStatus } : {})
      };
      const memory = await this.runtime.memoryService.createMemoryAsync(caller, input);
      this.sendJson(res, 201, { memory });
      return;
    }

    match = /^\/api\/memories\/([^/]+)$/.exec(pathname);
    if (match && method === 'GET') {
      const id = decodePathParam(match[1]!);
      const memory = await this.runtime.memoryService.getMemoryByIdAsync(caller, id);
      if (!memory) {
        throw new MemoryNotFoundError(id);
      }
      this.sendJson(res, 200, { memory });
      return;
    }

    if (match && method === 'PATCH') {
      const id = decodePathParam(match[1]!);
      const body = await this.readJsonObject(req);
      if (body.status === 'SUPERSEDED') {
        throw new ValidationError("Direct status transition to 'SUPERSEDED' is not permitted via update.");
      }
      if ('version' in body || 'supersedesId' in body || 'supersededBy' in body) {
        throw new ValidationError("Direct modification of lineage metadata ('version', 'supersedesId', 'supersededBy') is not permitted.");
      }
      let sanitizedPatchMetadata: Record<string, unknown> | undefined;
      if (body.metadata !== undefined) {
        if (typeof body.metadata !== 'object' || body.metadata === null || Array.isArray(body.metadata)) {
          throw new ValidationError('Memory metadata must be an object.');
        }
        sanitizedPatchMetadata = sanitizeProposalMetadata(body.metadata as Record<string, unknown>);
      }
      const input: UpdateMemoryInput = {
        ...(body.content !== undefined ? { content: body.content as string } : {}),
        ...(body.category !== undefined ? { category: body.category as MemoryCategory } : {}),
        ...(body.priority !== undefined ? { priority: body.priority as number } : {}),
        ...(body.tags !== undefined ? { tags: body.tags as string[] } : {}),
        ...(body.metadata !== undefined ? { metadata: sanitizedPatchMetadata } : {}),
        ...(body.status !== undefined ? { status: body.status as WritableMemoryStatus } : {})
      };
      const memory = await this.runtime.memoryService.updateMemoryAsync(caller, id, input);
      this.sendJson(res, 200, { memory });
      return;
    }

    if (match && method === 'DELETE') {
      const id = decodePathParam(match[1]!);
      const deleted = await this.runtime.memoryService.deleteMemoryAsync(caller, id);
      this.sendJson(res, 200, { deleted });
      return;
    }

    match = /^\/api\/memories\/([^/]+)\/archive$/.exec(pathname);
    if (match && method === 'POST') {
      await this.readOptionalJsonObject(req);
      const id = decodePathParam(match[1]!);
      const memory = await this.runtime.memoryService.archiveMemoryAsync(caller, id);
      this.sendJson(res, 200, { memory });
      return;
    }

    match = /^\/api\/memories\/([^/]+)\/decide$/.exec(pathname);
    if (match && method === 'POST') {
      const id = decodePathParam(match[1]!);
      const body = await this.readJsonObject(req);
      const memory = await this.runtime.memoryService.decideProposalAsync(caller, {
        memoryId: id,
        decision: body.decision as ProposalDecision,
        reason: typeof body.reason === 'string' ? body.reason : undefined
      });
      this.sendJson(res, 200, { memory });
      return;
    }

    match = /^\/api\/memories\/([^/]+)\/conflicts$/.exec(pathname);
    if (match && method === 'GET') {
      const memoryId = decodePathParam(match[1]!);
      const claimId = url.searchParams.get('claimId')?.trim() || undefined;
      const conflictType = (url.searchParams.get('conflictType')?.trim() || undefined) as ClaimConflictType | undefined;
      const includeHistorical = parseOptionalBool(url.searchParams.get('includeHistorical'), 'includeHistorical');
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const result = await this.runtime.memoryService.getConflictsByMemoryIdAsync(caller, memoryId, {
        claimId,
        conflictType,
        includeHistorical,
        limit,
        offset
      });
      this.sendJson(res, 200, { memoryId, ...result });
      return;
    }

    // --- Schedules ---
    if (method === 'POST' && pathname === '/api/schedules') {
      const body = await this.readJsonObject(req);
      const schedule = await this.runtime.createScheduleAsync(caller, body as unknown as CreateScheduleInput);
      this.sendJson(res, 201, { schedule });
      return;
    }

    if (method === 'GET' && pathname === '/api/schedules') {
      const status = (url.searchParams.get('status')?.trim() || undefined) as ScheduleStatus | undefined;
      const jobKind = (url.searchParams.get('jobKind')?.trim() || undefined) as BackgroundJobKind | undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const schedules = await this.runtime.listSchedulesAsync(caller, { status, jobKind, limit, offset });
      this.sendJson(res, 200, { schedules });
      return;
    }

    match = /^\/api\/schedules\/([^/]+)$/.exec(pathname);
    if (match && method === 'GET') {
      const scheduleId = decodePathParam(match[1]!);
      const schedule = await this.runtime.getScheduleAsync(caller, scheduleId);
      this.sendJson(res, 200, { schedule });
      return;
    }

    if (match && method === 'PATCH') {
      const scheduleId = decodePathParam(match[1]!);
      const body = await this.readJsonObject(req);
      const schedule = await this.runtime.updateScheduleAsync(caller, scheduleId, body as unknown as UpdateScheduleInput);
      this.sendJson(res, 200, { schedule });
      return;
    }

    match = /^\/api\/schedules\/([^/]+)\/occurrences$/.exec(pathname);
    if (match && method === 'GET') {
      const scheduleId = decodePathParam(match[1]!);
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit') ?? 50;
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset') ?? 0;
      const occurrences = await this.runtime.listScheduleOccurrencesAsync(caller, scheduleId, limit, offset);
      this.sendJson(res, 200, { occurrences });
      return;
    }

    match = /^\/api\/schedules\/([^/]+)\/pause$/.exec(pathname);
    if (match && method === 'POST') {
      const body = await this.readOptionalJsonObject(req);
      const scheduleId = decodePathParam(match[1]!);
      const reason = typeof body.reason === 'string' ? body.reason : undefined;
      const schedule = await this.runtime.pauseScheduleAsync(caller, scheduleId, reason);
      this.sendJson(res, 200, { schedule });
      return;
    }

    match = /^\/api\/schedules\/([^/]+)\/resume$/.exec(pathname);
    if (match && method === 'POST') {
      await this.readOptionalJsonObject(req);
      const scheduleId = decodePathParam(match[1]!);
      const schedule = await this.runtime.resumeScheduleAsync(caller, scheduleId);
      this.sendJson(res, 200, { schedule });
      return;
    }

    match = /^\/api\/schedules\/([^/]+)\/cancel$/.exec(pathname);
    if (match && method === 'POST') {
      await this.readOptionalJsonObject(req);
      const scheduleId = decodePathParam(match[1]!);
      const schedule = await this.runtime.cancelScheduleAsync(caller, scheduleId);
      this.sendJson(res, 200, { schedule });
      return;
    }

    match = /^\/api\/schedules\/([^/]+)\/activate$/.exec(pathname);
    if (match && method === 'POST') {
      await this.readOptionalJsonObject(req);
      const scheduleId = decodePathParam(match[1]!);
      const schedule = await this.runtime.activateScheduleAsync(caller, scheduleId);
      this.sendJson(res, 200, { schedule });
      return;
    }

    match = /^\/api\/schedules\/([^/]+)\/deactivate$/.exec(pathname);
    if (match && method === 'POST') {
      const body = await this.readOptionalJsonObject(req);
      const scheduleId = decodePathParam(match[1]!);
      const reason = typeof body.reason === 'string' ? body.reason : undefined;
      const schedule = await this.runtime.deactivateScheduleAsync(caller, scheduleId, reason);
      this.sendJson(res, 200, { schedule });
      return;
    }

    // --- Background Jobs & Intelligent Memory Maintenance (Phase 5A) ---
    if (method === 'POST' && pathname === '/api/background/jobs') {
      const body = await this.readJsonObject(req);
      const job = await this.runtime.submitBackgroundJobAsync(caller, body as unknown as CreateBackgroundJobInput);
      this.sendJson(res, 201, { job });
      return;
    }

    if (method === 'GET' && pathname === '/api/background/jobs') {
      const status = (url.searchParams.get('status')?.trim() || undefined) as BackgroundJobStatus | undefined;
      const jobKind = (url.searchParams.get('jobKind')?.trim() || undefined) as BackgroundJobKind | undefined;
      const scheduleId = url.searchParams.get('scheduleId')?.trim() || undefined;
      const deadLettered = parseOptionalBool(url.searchParams.get('deadLettered'), 'deadLettered');
      const approvalStatus = (url.searchParams.get('approvalStatus')?.trim() || undefined) as
        | BackgroundJobApprovalStatus
        | undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const jobs = await this.runtime.listBackgroundJobsAsync(caller, {
        status,
        jobKind,
        scheduleId,
        deadLettered,
        approvalStatus,
        limit,
        offset
      });
      this.sendJson(res, 200, { jobs });
      return;
    }

    if (method === 'POST' && pathname === '/api/background/tick') {
      const body = await this.readOptionalJsonObject(req);
      const now = typeof body.now === 'string' ? new Date(body.now) : undefined;
      if (now && isNaN(now.getTime())) {
        throw new ValidationError("Field 'now' must be a valid ISO timestamp.");
      }
      await this.runtime.triggerBackgroundTick(caller, now);
      this.sendJson(res, 200, { ok: true });
      return;
    }

    match = /^\/api\/background\/jobs\/([^/]+)$/.exec(pathname);
    if (match && method === 'GET') {
      const jobId = decodePathParam(match[1]!);
      const job = await this.runtime.getBackgroundJobAsync(caller, jobId);
      this.sendJson(res, 200, { job });
      return;
    }

    match = /^\/api\/background\/jobs\/([^/]+)\/executions$/.exec(pathname);
    if (match && method === 'GET') {
      const jobId = decodePathParam(match[1]!);
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit') ?? 50;
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset') ?? 0;
      const executions = await this.runtime.listBackgroundJobExecutionsAsync(caller, jobId, limit, offset);
      this.sendJson(res, 200, { executions });
      return;
    }

    match = /^\/api\/background\/jobs\/([^/]+)\/pause$/.exec(pathname);
    if (match && method === 'POST') {
      const body = await this.readOptionalJsonObject(req);
      const jobId = decodePathParam(match[1]!);
      const reason = typeof body.reason === 'string' ? body.reason : undefined;
      const job = await this.runtime.pauseBackgroundJobAsync(caller, jobId, reason);
      this.sendJson(res, 200, { job });
      return;
    }

    match = /^\/api\/background\/jobs\/([^/]+)\/resume$/.exec(pathname);
    if (match && method === 'POST') {
      await this.readOptionalJsonObject(req);
      const jobId = decodePathParam(match[1]!);
      const job = await this.runtime.resumeBackgroundJobAsync(caller, jobId);
      this.sendJson(res, 200, { job });
      return;
    }

    match = /^\/api\/background\/jobs\/([^/]+)\/cancel$/.exec(pathname);
    if (match && method === 'POST') {
      const body = await this.readOptionalJsonObject(req);
      const jobId = decodePathParam(match[1]!);
      const reason = typeof body.reason === 'string' ? body.reason : undefined;
      const job = await this.runtime.cancelBackgroundJobAsync(caller, jobId, reason);
      this.sendJson(res, 200, { job });
      return;
    }

    match = /^\/api\/background\/jobs\/([^/]+)\/approve$/.exec(pathname);
    if (match && method === 'POST') {
      const body = await this.readJsonObject(req);
      const jobId = decodePathParam(match[1]!);
      const decision = body.decision as 'APPROVED' | 'REJECTED';
      const job = await this.runtime.approveBackgroundJobAsync(caller, principal, jobId, decision);
      this.sendJson(res, 200, { job });
      return;
    }

    if (method === 'GET' && pathname === '/api/memory/maintenance/reports') {
      const jobId = url.searchParams.get('jobId')?.trim() || undefined;
      const scheduleId = url.searchParams.get('scheduleId')?.trim() || undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const reports = await this.runtime.listMaintenanceReportsAsync(caller, { jobId, scheduleId, limit, offset });
      this.sendJson(res, 200, { reports });
      return;
    }

    match = /^\/api\/memory\/maintenance\/reports\/([^/]+)$/.exec(pathname);
    if (match && method === 'GET') {
      const reportId = decodePathParam(match[1]!);
      const report = await this.runtime.getMaintenanceReportAsync(caller, reportId);
      if (!report) {
        this.sendJson(res, 404, { error: { code: 'NOT_FOUND', message: `Maintenance report '${reportId}' was not found.` } });
        return;
      }
      this.sendJson(res, 200, { report });
      return;
    }

    // --- Worker Leases & Memory Remediation (Phase 5B) ---
    if (method === 'GET' && pathname === '/api/background/leases') {
      const status = (url.searchParams.get('status')?.trim() || undefined) as WorkerLeaseStatus | undefined;
      const resourceType = (url.searchParams.get('resourceType')?.trim() || undefined) as
        | WorkerLeaseResourceType
        | undefined;
      const resourceId = url.searchParams.get('resourceId')?.trim() || undefined;
      const workerId = url.searchParams.get('workerId')?.trim() || undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const leases = await this.runtime.listWorkerLeasesAsync(caller, {
        status,
        resourceType,
        resourceId,
        workerId,
        limit,
        offset
      });
      this.sendJson(res, 200, { leases });
      return;
    }

    if (method === 'GET' && pathname === '/api/memory/remediations') {
      const status = (url.searchParams.get('status')?.trim() || undefined) as RemediationStatus | undefined;
      const findingType = (url.searchParams.get('findingType')?.trim() || undefined) as
        | RemediationFindingType
        | undefined;
      const actionType = (url.searchParams.get('actionType')?.trim() || undefined) as
        | RemediationActionType
        | undefined;
      const targetMemoryId = url.searchParams.get('targetMemoryId')?.trim() || undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const remediations = await this.runtime.listRemediationsAsync(caller, {
        status,
        findingType,
        actionType,
        targetMemoryId,
        limit,
        offset
      });
      this.sendJson(res, 200, { remediations });
      return;
    }

    if (method === 'POST' && pathname === '/api/memory/remediations') {
      const body = await this.readJsonObject(req);
      const created = await this.runtime.createRemediationProposalAsync(
        caller,
        body as unknown as CreateRemediationProposalInput
      );
      this.sendJson(res, created.deduplicated ? 200 : 201, {
        proposal: created.proposal,
        deduplicated: created.deduplicated
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/memory/remediations/scan') {
      const body = await this.readOptionalJsonObject(req);
      const result = await this.runtime.runProactiveMemoryMonitorAsync(caller, {
        ...(Array.isArray(body.memoryIds) ? { memoryIds: body.memoryIds as string[] } : {}),
        ...(typeof body.staleAfterDays === 'number' ? { staleAfterDays: body.staleAfterDays } : {}),
        ...(typeof body.minConfidence === 'number' ? { minConfidence: body.minConfidence } : {}),
        ...(typeof body.minRepeatedFailures === 'number' ? { minRepeatedFailures: body.minRepeatedFailures } : {}),
        ...(typeof body.maxItems === 'number' ? { maxItems: body.maxItems } : {}),
        ...(typeof body.maxFindingsPerScan === 'number' ? { maxFindingsPerScan: body.maxFindingsPerScan } : {}),
        ...(typeof body.maxProposalsPerScan === 'number' ? { maxProposalsPerScan: body.maxProposalsPerScan } : {}),
        ...(typeof body.proposeRemediations === 'boolean' ? { proposeRemediations: body.proposeRemediations } : {}),
        ...(typeof body.includeStale === 'boolean' ? { includeStale: body.includeStale } : {})
      });
      this.sendJson(res, 200, result);
      return;
    }

    if (method === 'GET' && pathname === '/api/memory/remediations/scans') {
      const scheduleId = url.searchParams.get('scheduleId')?.trim() || undefined;
      const status = (url.searchParams.get('status')?.trim() || undefined) as ProactiveScanRunStatus | undefined;
      const triggerRaw = url.searchParams.get('trigger')?.trim();
      const trigger = triggerRaw === 'MANUAL' || triggerRaw === 'SCHEDULED' ? triggerRaw : undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const scans = await this.runtime.listProactiveScanRunsAsync(caller, { scheduleId, status, trigger, limit, offset });
      this.sendJson(res, 200, { scans });
      return;
    }

    match = /^\/api\/memory\/remediations\/scans\/([^/]+)$/.exec(pathname);
    if (match && method === 'GET') {
      const scanId = decodePathParam(match[1]!);
      const scan = await this.runtime.getProactiveScanRunAsync(caller, scanId);
      this.sendJson(res, 200, { scan });
      return;
    }

    if (method === 'GET' && pathname === '/api/memory/remediations/pending') {
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const pending = await this.runtime.listPendingRemediationsAsync(caller, limit, offset);
      this.sendJson(res, 200, { remediations: pending });
      return;
    }

    if (method === 'GET' && pathname === '/api/memory/remediations/policy') {
      const policy = await this.runtime.getRemediationPolicyAsync(caller);
      this.sendJson(res, 200, { policy });
      return;
    }

    if ((method === 'PUT' || method === 'PATCH') && pathname === '/api/memory/remediations/policy') {
      const body = await this.readJsonObject(req);
      const resPolicy = await this.runtime.updateRemediationPolicyAsync(
        caller,
        principal,
        body as unknown as UpdateRemediationPolicyInput
      );
      this.sendJson(res, 200, resPolicy);
      return;
    }

    if (method === 'GET' && pathname === '/api/memory/remediations/policy/history') {
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const events = await this.runtime.listRemediationPolicyHistoryAsync(caller, limit, offset);
      this.sendJson(res, 200, { events });
      return;
    }

    if (method === 'POST' && pathname === '/api/memory/remediations/batch-approve') {
      const body = await this.readJsonObject(req);
      const result = await this.runtime.approveRemediationBatchAsync(
        caller,
        principal,
        body as unknown as BatchApproveRemediationInput
      );
      this.sendJson(res, 200, result);
      return;
    }

    if (method === 'GET' && pathname === '/api/memory/remediations/maintenance') {
      const scheduleId = url.searchParams.get('scheduleId')?.trim() || undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const runs = await this.runtime.listRemediationMaintenanceRunsAsync(caller, { scheduleId, limit, offset });
      this.sendJson(res, 200, { runs });
      return;
    }

    if (method === 'POST' && pathname === '/api/memory/remediations/maintenance/run') {
      const body = await this.readOptionalJsonObject(req);
      const run = await this.runtime.runRemediationMaintenanceAsync(caller, {
        config: body as unknown as RemediationMaintenanceConfig
      });
      this.sendJson(res, 200, { run });
      return;
    }

    if (method === 'GET' && pathname === '/api/memory/remediations/metrics') {
      const metrics = await this.runtime.getRemediationMetricsAsync(caller);
      this.sendJson(res, 200, { metrics });
      return;
    }

    match = /^\/api\/memory\/remediations\/([^/]+)$/.exec(pathname);
    if (match && method === 'GET') {
      const proposalId = decodePathParam(match[1]!);
      const details = await this.runtime.getRemediationProposalAsync(caller, proposalId);
      this.sendJson(res, 200, details);
      return;
    }

    match = /^\/api\/memory\/remediations\/([^/]+)\/history$/.exec(pathname);
    if (match && method === 'GET') {
      const proposalId = decodePathParam(match[1]!);
      const history = await this.runtime.listRemediationHistoryAsync(caller, proposalId);
      this.sendJson(res, 200, { history });
      return;
    }

    match = /^\/api\/memory\/remediations\/([^/]+)\/approve$/.exec(pathname);
    if (match && method === 'POST') {
      const body = await this.readJsonObject(req);
      const proposalId = decodePathParam(match[1]!);
      const decision = body.decision as 'APPROVED' | 'REJECTED';
      const reason = typeof body.reason === 'string' ? body.reason : undefined;
      const enqueueExecution = body.enqueueExecution === undefined ? true : Boolean(body.enqueueExecution);
      const result = await this.runtime.approveRemediationProposalAsync(caller, principal, proposalId, decision, {
        reason,
        enqueueExecution
      });
      this.sendJson(res, 200, result);
      return;
    }

    match = /^\/api\/memory\/remediations\/([^/]+)\/cancel$/.exec(pathname);
    if (match && method === 'POST') {
      const body = await this.readOptionalJsonObject(req);
      const proposalId = decodePathParam(match[1]!);
      const reason = typeof body.reason === 'string' ? body.reason : undefined;
      const proposal = await this.runtime.cancelRemediationProposalAsync(caller, proposalId, reason);
      this.sendJson(res, 200, { proposal });
      return;
    }

    // --- Conversations ---
    if (method === 'POST' && pathname === '/api/conversations') {
      const body = await this.readOptionalJsonObject(req);
      const conversation = await this.runtime.createConversationAsync(caller, {
        title: typeof body.title === 'string' ? body.title : undefined,
        agentId: typeof body.agentId === 'string' ? body.agentId : undefined,
        metadata:
          body.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata)
            ? (body.metadata as Record<string, unknown>)
            : undefined
      });
      this.sendJson(res, 201, { conversation: toPublicConversationView(conversation) });
      return;
    }

    if (method === 'GET' && pathname === '/api/conversations') {
      const status = (url.searchParams.get('status')?.trim() || undefined) as ConversationStatus | undefined;
      const agentId = url.searchParams.get('agentId')?.trim() || undefined;
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const result = await this.runtime.listConversationsAsync(caller, { status, agentId, limit, offset });
      this.sendJson(res, 200, {
        conversations: result.conversations.map(toPublicConversationView),
        total: result.total
      });
      return;
    }

    match = /^\/api\/conversations\/([^/]+)\/archive$/.exec(pathname);
    if (match && method === 'POST') {
      await this.readOptionalJsonObject(req);
      const conversationId = decodePathParam(match[1]!);
      const conversation = await this.runtime.archiveConversationAsync(caller, conversationId);
      this.sendJson(res, 200, { conversation: toPublicConversationView(conversation) });
      return;
    }

    match = /^\/api\/conversations\/([^/]+)\/messages$/.exec(pathname);
    if (match && method === 'POST') {
      const conversationId = decodePathParam(match[1]!);
      const body = await this.readJsonObject(req);
      if (!body.content || typeof body.content !== 'string' || (body.content as string).trim() === '') {
        throw new ValidationError("Field 'content' must be a non-empty string.");
      }
      const result = await this.runtime.sendConversationMessage(caller, conversationId, {
        content: body.content as string,
        role: typeof body.role === 'string' ? (body.role as ConversationMessageRole) : undefined,
        name: typeof body.name === 'string' ? (body.name as string) : undefined,
        clientMessageId: typeof body.clientMessageId === 'string' ? (body.clientMessageId as string) : undefined,
        metadata:
          body.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata)
            ? (body.metadata as Record<string, unknown>)
            : undefined
      });
      this.sendJson(res, 200, {
        conversation: toPublicConversationView(result.conversation),
        userMessage: toPublicMessageView(result.userMessage),
        ...(result.assistantMessage ? { assistantMessage: toPublicMessageView(result.assistantMessage) } : {}),
        ...(result.usage ? { usage: result.usage } : {})
      });
      return;
    }

    match = /^\/api\/conversations\/([^/]+)\/messages$/.exec(pathname);
    if (match && method === 'GET') {
      const conversationId = decodePathParam(match[1]!);
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const orderParam = url.searchParams.get('order')?.trim().toUpperCase();
      const order = orderParam === 'DESC' ? 'DESC' : 'ASC';
      const result = await this.runtime.getConversationMessagesAsync(caller, conversationId, { limit, offset, order });
      this.sendJson(res, 200, {
        messages: result.messages.map(toPublicMessageView),
        total: result.total
      });
      return;
    }

    match = /^\/api\/conversations\/([^/]+)$/.exec(pathname);
    if (match && method === 'GET') {
      const conversationId = decodePathParam(match[1]!);
      const limit = parseOptionalInt(url.searchParams.get('limit'), 'limit');
      const offset = parseOptionalInt(url.searchParams.get('offset'), 'offset');
      const conversation = await this.runtime.getConversationAsync(caller, conversationId);
      const messagesResult = await this.runtime.getConversationMessagesAsync(caller, conversationId, { limit, offset });
      this.sendJson(res, 200, {
        conversation: toPublicConversationView(conversation),
        messages: messagesResult.messages.map(toPublicMessageView),
        totalMessages: messagesResult.total
      });
      return;
    }

    match = /^\/api\/conversations\/([^/]+)$/.exec(pathname);
    if (match && method === 'PATCH') {
      const conversationId = decodePathParam(match[1]!);
      const body = await this.readJsonObject(req);
      const conversation = await this.runtime.updateConversationAsync(caller, conversationId, {
        title: typeof body.title === 'string' ? body.title : undefined,
        agentId: body.agentId === null ? null : (typeof body.agentId === 'string' ? body.agentId : undefined),
        metadata:
          body.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata)
            ? (body.metadata as Record<string, unknown>)
            : undefined
      });
      this.sendJson(res, 200, { conversation: toPublicConversationView(conversation) });
      return;
    }

    match = /^\/api\/conversations\/([^/]+)$/.exec(pathname);
    if (match && method === 'DELETE') {
      const conversationId = decodePathParam(match[1]!);
      const hard = parseOptionalBool(url.searchParams.get('hard'), 'hard') === true;
      if (hard) {
        const deleted = await this.runtime.deleteConversationAsync(caller, conversationId);
        this.sendJson(res, 200, { deleted });
      } else {
        const conversation = await this.runtime.archiveConversationAsync(caller, conversationId);
        this.sendJson(res, 200, { conversation: toPublicConversationView(conversation) });
      }
      return;
    }

    this.sendJson(res, 404, { error: { code: 'NOT_FOUND', message: 'API endpoint not found.' } });
  }

  private async readJsonObject(req: IncomingMessage): Promise<Record<string, unknown>> {
    const raw = await this.readRawBody(req);
    if (raw.trim() === '') {
      throw new ValidationError('Request body must be a valid JSON object.');
    }
    return this.parseJsonObject(raw, req);
  }

  private async readOptionalJsonObject(req: IncomingMessage): Promise<Record<string, unknown>> {
    const raw = await this.readRawBody(req);
    if (raw.trim() === '') {
      return {};
    }
    return this.parseJsonObject(raw, req);
  }

  private parseJsonObject(raw: string, req: IncomingMessage): Record<string, unknown> {
    const contentType = getHeaderSingle(req, 'content-type');
    if (contentType && !contentType.toLowerCase().includes('application/json')) {
      throw new ValidationError("Content-Type must be 'application/json'.");
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new ValidationError('Malformed JSON request body.');
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new ValidationError('Request body must be a JSON object.');
    }
    return parsed as Record<string, unknown>;
  }

  private readRawBody(req: IncomingMessage): Promise<string> {
    const contentLengthRaw = getHeaderSingle(req, 'content-length');
    if (contentLengthRaw !== undefined) {
      const contentLength = Number(contentLengthRaw);
      if (Number.isFinite(contentLength) && contentLength > this.maxBodyBytes) {
        req.resume();
        return Promise.reject(new PayloadTooLargeError(this.maxBodyBytes));
      }
    }

    return new Promise<string>((resolve, reject) => {
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let settled = false;

      req.on('data', (chunk: Buffer | string) => {
        if (settled) {
          return;
        }
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
        totalBytes += buf.length;
        if (totalBytes > this.maxBodyBytes) {
          settled = true;
          req.pause();
          reject(new PayloadTooLargeError(this.maxBodyBytes));
          return;
        }
        chunks.push(buf);
      });

      req.on('end', () => {
        if (settled) {
          return;
        }
        settled = true;
        resolve(Buffer.concat(chunks).toString('utf8'));
      });

      req.on('error', (err) => {
        if (settled) {
          return;
        }
        settled = true;
        reject(err);
      });
    });
  }

  private handleError(res: ServerResponse, err: unknown, pathname: string): void {
    if (err instanceof PayloadTooLargeError) {
      this.sendJson(res, 413, {
        error: {
          code: 'PAYLOAD_TOO_LARGE',
          message: err.message,
          maxBodyBytes: err.maxBytes
        }
      });
      return;
    }

    if (err instanceof SecurityViolationError) {
      const isAuth =
        err.violationType === 'UNAUTHENTICATED' ||
        err.violationType === 'MISSING_IDENTITY_INTEGRATION';
      const status = isAuth ? 401 : 403;
      this.sendJson(res, status, {
        error: {
          code: err.code,
          violationType: err.violationType,
          message: defaultSecretScrubber.scrub(err.message)
        }
      });
      return;
    }

    if (err instanceof MemoryScopeViolationError || err instanceof ConversationScopeViolationError) {
      this.sendJson(res, 403, {
        error: {
          code: err.code,
          message: defaultSecretScrubber.scrub(err.message)
        }
      });
      return;
    }

    if (
      err instanceof TaskNotFoundError ||
      err instanceof MemoryNotFoundError ||
      err instanceof ScheduleNotFoundError ||
      err instanceof BackgroundJobNotFoundError ||
      err instanceof RemediationNotFoundError ||
      err instanceof ConversationNotFoundError ||
      err instanceof AgentNotFoundError ||
      err instanceof EventCursorUnknownError
    ) {
      this.sendJson(res, 404, {
        error: {
          code: err.code,
          message: defaultSecretScrubber.scrub(err.message),
          ...(err instanceof EventCursorUnknownError ? { details: err.details } : {})
        }
      });
      return;
    }

    if (err instanceof EventCursorExpiredError) {
      this.sendJson(res, 410, {
        error: {
          code: err.code,
          message: defaultSecretScrubber.scrub(err.message),
          details: err.details
        }
      });
      return;
    }

    if (err instanceof PersistenceInitializationError || err instanceof PersistenceQueryError) {
      this.sendJson(res, 503, {
        error: {
          code: err.code,
          message: defaultSecretScrubber.scrub(err.message)
        }
      });
      return;
    }

    if (err instanceof EventPersistenceError) {
      this.sendJson(res, 500, {
        error: {
          code: err.code,
          message: defaultSecretScrubber.scrub(err.message)
        }
      });
      return;
    }

    if (
      err instanceof ConcurrencyConflictError ||
      err instanceof MemoryConflictError ||
      err instanceof ScheduleConflictError ||
      err instanceof BackgroundJobConflictError ||
      err instanceof RemediationConflictError ||
      err instanceof LeaseFencingError
    ) {
      this.sendJson(res, 409, {
        error: {
          code: err.code,
          message: defaultSecretScrubber.scrub(err.message)
        }
      });
      return;
    }

    if (err instanceof BudgetExceededError || err instanceof CircuitBreakerError) {
      this.sendJson(res, 429, {
        error: {
          code: err.code,
          message: defaultSecretScrubber.scrub(err.message)
        }
      });
      return;
    }

    if (err instanceof ValidationError || err instanceof DomainError) {
      this.sendJson(res, 400, {
        error: {
          code: err.code,
          message: defaultSecretScrubber.scrub(err.message)
        }
      });
      return;
    }

    const message = err instanceof Error ? err.message : String(err);
    this.runtime.logger.error('http', 'unhandled_error', {
      pathname,
      message
    });

    this.sendJson(res, 500, {
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error.'
      }
    });
  }

  private sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
    if (res.writableEnded) {
      return;
    }
    const safeBody = JSON.stringify(scrubPublicData(payload));
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    });
    res.end(safeBody);
  }
}
