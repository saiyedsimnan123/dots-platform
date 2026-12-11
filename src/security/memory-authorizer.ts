/**
 * Next-Generation Dots AI Platform - Memory Authorization Boundary
 * Phase 7.3: Security Hardening & Runtime Secret Protection
 * 
 * Architectural Mandate:
 * Implements a host-controlled authorization boundary for memory operations.
 * Permissions, identities, and scopes are derived strictly from trusted identity providers
 * and process-private host policies, NOT accepted from untrusted caller claims.
 * 
 * In-Heap Security Model & Threat Boundary:
 * In a JavaScript runtime (Node.js/V8), code executing in the same heap with unrestricted
 * module resolution cannot be isolated solely by TypeScript visibility modifiers (private/protected)
 * or naming conventions. If untrusted code could execute arbitrary JavaScript within the host heap,
 * it could import internal modules or inspect process memory.
 * 
 * Consequently:
 * 1. Untrusted agent content, task instructions, and user-supplied prompts MUST NEVER be
 *    evaluated as executable JavaScript in the host heap. They are treated strictly as DATA:
 *    passive text or structured JSON validated against rigid schemas.
 * 2. Any tool execution or code execution requested by agents must occur in sandboxed,
 *    isolated environments (e.g. separate processes, Docker/WASM sandboxes) outside the host Node.js runtime.
 * 3. Privileged host authority construction (HostMemoryAuthority) is encapsulated entirely
 *    within the internal host bootstrap module (src/security/host-authority.ts) and is NOT exported
 *    from the public package entry point (src/index.ts).
 * 4. All sensitive host secrets (#hostSecret) and context-registration registries (#issuedContexts)
 *    are held strictly in ECMAScript #private fields. They cannot be read, mutated, or discovered
 *    through runtime property access (e.g., Object.getOwnPropertyNames, Reflect.ownKeys, or indexed property lookup)
 *    on authorizer instances.
 * 
 * Core Security Guarantees:
 * 1. Trusted Identity Provider Resolution:
 *    - Human user authorization requires a configured TrustedIdentityProvider.
 *    - If authentication is not implemented or configured on the host authorizer,
 *      it explicitly fails closed with MISSING_IDENTITY_INTEGRATION.
 *    - Untrusted callers cannot pass self-assigned userId, role, or unauthorized scopes.
 *      The principal, role, and permitted scopes are resolved strictly by the IdentityProvider
 *      from authenticated credentials.
 * 2. Privileged Host Capability Boundary:
 *    - Privileged host operations (authorizeSystem, createTask, attestTaskScope) are encapsulated
 *      strictly within HostMemoryAuthority in src/security/host-authority.ts.
 *    - Untrusted callers, agents, and task payloads cannot mint system authority or create
 *      arbitrary tasks in unauthorized workspaces. Privileged methods do not exist on authorizer instances.
 * 3. Automated Agent Scope & Permission Binding:
 *    - Agents must present an authoritative taskId. An agent's scope is derived strictly from
 *      the task's verified host cryptographic scope attestation.
 *    - Agent permissions are permanently locked by host policy to READ and WRITE (never APPROVE or DELETE).
 * 4. Cryptographic Context & Task Attestation Sealing:
 *    - Each issued CallerContext and task scope is stamped with an HMAC-SHA256 signature computed
 *      using a process-private host secret. Verified via private WeakSet containment and constant-time HMAC.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type {
  CallerContext,
  MemoryActor,
  MemoryPermission,
  MemoryScopeType,
  ScopeIdentifier,
  Task
} from '../domain/types.ts';
import { SecurityViolationError, ValidationError, TaskNotFoundError } from '../domain/errors.ts';
import type { TaskRepository } from '../storage/task-repository.ts';
import { HOST_INIT_CAPABILITY, type HostInitHandle } from './host-bridge.ts';

export type UserRole = 'ADMIN' | 'MEMBER' | 'VIEWER';

const ROLE_PERMISSIONS_USER: Record<UserRole, ReadonlySet<MemoryPermission>> = {
  ADMIN: new Set(['READ', 'WRITE', 'DELETE', 'APPROVE']),
  MEMBER: new Set(['READ', 'WRITE']),
  VIEWER: new Set(['READ'])
};

const AGENT_PERMISSIONS: ReadonlySet<MemoryPermission> = new Set(['READ', 'WRITE']);

const VALID_SCOPES: ReadonlySet<MemoryScopeType> = new Set(['GLOBAL', 'WORKSPACE']);

/**
 * Represents an authenticated principal verified by the trusted identity provider.
 */
export interface AuthenticatedPrincipal {
  readonly principalId: string;
  readonly role: UserRole;
  readonly permittedScopes: readonly ScopeIdentifier[];
}

/**
 * Trusted Identity Provider contract.
 * Resolves an authenticated principal, assigned role, and permitted workspaces from caller credentials.
 */
export interface TrustedIdentityProvider {
  authenticate(credentials: unknown): AuthenticatedPrincipal | null;
}

export interface AuthorizeUserInput {
  /**
   * Authentication credentials (e.g. session token, bearer token, API credential)
   * passed to the trusted identity provider to resolve identity and role.
   */
  readonly credentials?: unknown;
  /**
   * Requested scope for the operation. Must match one of the principal's permitted scopes.
   * If omitted and the principal has exactly one permitted scope, defaults to that scope.
   */
  readonly requestedScope?: ScopeIdentifier;
  /**
   * Optional associated task ID. If supplied, the task's verified scope must match the authorized scope.
   */
  readonly taskId?: string;
}

export interface AuthorizeAgentInput {
  readonly taskId: string;
  readonly agentId?: string;
}

export interface AuthorizeSystemInput {
  readonly scope: ScopeIdentifier;
  readonly taskId?: string;
  readonly principalId?: string;
  readonly agentId?: string;
  readonly permittedScopes?: readonly ScopeIdentifier[];
}

export interface CreateTaskWithScopeInput {
  readonly id?: string;
  readonly goal: string;
  readonly scope: ScopeIdentifier;
  readonly principalId?: string;
  readonly permittedScopes?: readonly ScopeIdentifier[];
  readonly metadata?: Record<string, unknown>;
}

export interface TaskScopeAttestation {
  readonly scopeType: MemoryScopeType;
  readonly scopeId: string;
  readonly signature: string;
  readonly timestamp: string;
}

export interface MemoryAuthorizerOptions {
  readonly hostSecret?: Buffer | string;
  readonly taskRepo?: TaskRepository;
  readonly identityProvider?: TrustedIdentityProvider;
}

/**
 * Validates memory scope type and scopeId consistency.
 */
export function validateScope(scopeType: MemoryScopeType, scopeId: string): void {
  if (!VALID_SCOPES.has(scopeType)) {
    throw new ValidationError(
      `Invalid scopeType '${String(scopeType)}'. Must be 'GLOBAL' or 'WORKSPACE'.`
    );
  }
  if (typeof scopeId !== 'string' || scopeId.trim() === '') {
    throw new ValidationError('scopeId must be a non-empty string.');
  }
  if (scopeType === 'GLOBAL' && scopeId !== 'default') {
    throw new ValidationError(`Global scope must have scopeId 'default', received '${scopeId}'.`);
  }
}

/**
 * Unprivileged Memory Authorizer.
 * 
 * Safe for distribution to callers, services, and context verifiers.
 * Contains only unprivileged methods for user authorization, agent authorization,
 * context verification, and task scope verification.
 * 
 * Encapsulation Guarantees:
 * - #hostSecret: Stored in an ECMAScript #private field; never accessible via runtime property lookup.
 * - #issuedContexts: Stored in an ECMAScript #private field; cannot be inspected or tampered with.
 * - Privileged operations (authorizeSystem, createTask, attestTaskScope) DO NOT EXIST on this class.
 */
export class MemoryAuthorizer {
  readonly #hostSecret: Buffer;
  readonly #taskRepo?: TaskRepository;
  readonly #identityProvider?: TrustedIdentityProvider;
  readonly #issuedContexts: WeakSet<object> = new WeakSet();

  constructor(
    options: MemoryAuthorizerOptions = {},
    hostHandle?: HostInitHandle
  ) {
    if (options.hostSecret) {
      this.#hostSecret = typeof options.hostSecret === 'string'
        ? Buffer.from(options.hostSecret, 'hex')
        : options.hostSecret;
    } else {
      this.#hostSecret = randomBytes(32);
    }
    this.#taskRepo = options.taskRepo;
    this.#identityProvider = options.identityProvider;

    // Connect context registrar exclusively when created with a valid host bootstrap handle
    if (hostHandle && hostHandle.capability === HOST_INIT_CAPABILITY) {
      hostHandle.setRegistrar((context: CallerContext) => {
        this.#issuedContexts.add(context);
      });
    }
  }

  // --- Trusted Identity & Policy Resolution ---

  /**
   * Authorizes a human user.
   * Resolves the authoritative principal, role, and permitted scope via the trusted IdentityProvider.
   * Callers cannot supply their own userId, role, or arbitrary scope.
   * Fails closed if the identity provider is missing or if credentials are invalid.
   */
  public authorizeUser(input: AuthorizeUserInput): CallerContext {
    const { principal, scope } = this.resolveUserPrincipalAndScope(input);

    // If a taskId is associated, verify the task exists and scope matches
    if (input.taskId && this.#taskRepo) {
      const task = this.#taskRepo.getTaskById(input.taskId);
      if (!task) {
        throw new TaskNotFoundError(input.taskId);
      }
      this.assertUserTaskScope(task, scope);
    }

    return this.buildUserCallerContext(principal, scope, input.taskId);
  }

  public async authorizeUserAsync(input: AuthorizeUserInput): Promise<CallerContext> {
    if (!this.#taskRepo?.isPostgres) {
      return this.authorizeUser(input);
    }
    const { principal, scope } = this.resolveUserPrincipalAndScope(input);

    if (input.taskId && this.#taskRepo) {
      const task = await this.#taskRepo.getTaskByIdAsync(input.taskId);
      if (!task) {
        throw new TaskNotFoundError(input.taskId);
      }
      this.assertUserTaskScope(task, scope);
    }

    return this.buildUserCallerContext(principal, scope, input.taskId);
  }

  private resolveUserPrincipalAndScope(input: AuthorizeUserInput): {
    readonly principal: AuthenticatedPrincipal;
    readonly scope: ScopeIdentifier;
  } {
    if (!input || typeof input !== 'object') {
      throw new ValidationError('AuthorizeUserInput must be an object.');
    }

    if (!this.#identityProvider) {
      throw new SecurityViolationError(
        'Authentication integration is not implemented or not configured on host authorizer. Trusted identity cannot be verified.',
        'MISSING_IDENTITY_INTEGRATION'
      );
    }

    if (input.credentials === undefined || input.credentials === null) {
      throw new SecurityViolationError(
        'Authentication credentials are required to authorize a user.',
        'UNAUTHENTICATED'
      );
    }

    const principal = this.#identityProvider.authenticate(input.credentials);
    if (!principal) {
      throw new SecurityViolationError(
        'Invalid or unverified authentication credentials.',
        'UNAUTHENTICATED'
      );
    }

    if (!principal.principalId || typeof principal.principalId !== 'string' || principal.principalId.trim() === '') {
      throw new SecurityViolationError(
        'Identity provider returned principal with invalid principalId.',
        'INVALID_PRINCIPAL'
      );
    }

    if (!principal.role || !ROLE_PERMISSIONS_USER[principal.role]) {
      throw new SecurityViolationError(
        `Identity provider returned principal '${principal.principalId}' with invalid role: ${String(principal.role)}.`,
        'INVALID_ROLE'
      );
    }

    let scope: ScopeIdentifier;
    if (input.requestedScope) {
      validateScope(input.requestedScope.scopeType, input.requestedScope.scopeId);
      const isAllowed = principal.permittedScopes?.some(
        (s) => s.scopeType === input.requestedScope!.scopeType && s.scopeId === input.requestedScope!.scopeId
      );
      if (!isAllowed) {
        throw new SecurityViolationError(
          `Principal '${principal.principalId}' is not authorized to access scope '${input.requestedScope.scopeType}:${input.requestedScope.scopeId}'.`,
          'UNAUTHORIZED_WORKSPACE'
        );
      }
      scope = input.requestedScope;
    } else {
      if (!principal.permittedScopes || principal.permittedScopes.length === 0) {
        throw new SecurityViolationError(
          `Principal '${principal.principalId}' has no permitted scopes assigned.`,
          'UNAUTHORIZED_WORKSPACE'
        );
      }
      if (principal.permittedScopes.length === 1) {
        scope = principal.permittedScopes[0]!;
      } else {
        throw new ValidationError(
          'Principal has multiple permitted scopes; requestedScope must be explicitly specified.'
        );
      }
    }

    return { principal, scope };
  }

  private assertUserTaskScope(task: Task, scope: ScopeIdentifier): void {
    const taskScope = this.verifyTaskScope(task);
    if (taskScope.scopeType !== scope.scopeType || taskScope.scopeId !== scope.scopeId) {
      throw new SecurityViolationError(
        `User scope '${scope.scopeType}:${scope.scopeId}' does not match task scope '${taskScope.scopeType}:${taskScope.scopeId}'.`,
        'TASK_CALLER_SCOPE_MISMATCH'
      );
    }
  }

  private buildUserCallerContext(
    principal: AuthenticatedPrincipal,
    scope: ScopeIdentifier,
    taskId?: string
  ): CallerContext {
    const permissions = ROLE_PERMISSIONS_USER[principal.role];
    return this.#sealContext({
      actor: 'USER',
      scope,
      permissions,
      taskId,
      principalId: principal.principalId,
      permittedScopes: principal.permittedScopes
    });
  }

  /**
   * Authorizes an automated agent.
   * 
   * Strict Constraints:
   * 1. Requires an authoritative task ID.
   * 2. The agent's scope is derived strictly from the task's verified host scope attestation.
   * 3. Permissions are permanently locked to READ and WRITE by policy (never APPROVE or DELETE).
   */
  public authorizeAgent(input: AuthorizeAgentInput): CallerContext {
    const { taskId, agentId, taskRepo } = this.validateAuthorizeAgentInput(input);
    const task = taskRepo.getTaskById(taskId);
    if (!task) {
      throw new TaskNotFoundError(taskId);
    }
    return this.buildAgentCallerContext(task, taskId, agentId);
  }

  public async authorizeAgentAsync(input: AuthorizeAgentInput): Promise<CallerContext> {
    if (!this.#taskRepo?.isPostgres) {
      return this.authorizeAgent(input);
    }
    const { taskId, agentId, taskRepo } = this.validateAuthorizeAgentInput(input);
    const task = await taskRepo.getTaskByIdAsync(taskId);
    if (!task) {
      throw new TaskNotFoundError(taskId);
    }
    return this.buildAgentCallerContext(task, taskId, agentId);
  }

  private validateAuthorizeAgentInput(input: AuthorizeAgentInput): {
    readonly taskId: string;
    readonly agentId?: string;
    readonly taskRepo: TaskRepository;
  } {
    if (!input || typeof input !== 'object') {
      throw new ValidationError('AuthorizeAgentInput must be an object.');
    }
    if (!input.taskId || typeof input.taskId !== 'string' || input.taskId.trim() === '') {
      throw new ValidationError('Task ID must be provided to authorize an agent.');
    }
    if (!this.#taskRepo) {
      throw new ValidationError('TaskRepository is required to authorize an agent.');
    }

    let agentId: string | undefined;
    if (input.agentId !== undefined) {
      if (typeof input.agentId !== 'string' || input.agentId.trim() === '') {
        throw new ValidationError('agentId must be a non-empty string.');
      }
      agentId = input.agentId.trim();
    }

    return {
      taskId: input.taskId,
      agentId,
      taskRepo: this.#taskRepo
    };
  }

  private buildAgentCallerContext(
    task: Task,
    taskId: string,
    agentId?: string
  ): CallerContext {
    // Authoritative scope derived strictly from verified host attestation
    const scope = this.verifyTaskScope(task);

    let principalId: string | undefined;
    let permittedScopes: readonly ScopeIdentifier[] | undefined;

    if (task.metadataJson) {
      try {
        const meta = JSON.parse(task.metadataJson);
        if (meta && typeof meta === 'object') {
          if (typeof meta._principalId === 'string' && meta._principalId.trim() !== '') {
            principalId = meta._principalId.trim();
          } else if (typeof meta.principalId === 'string' && meta.principalId.trim() !== '') {
            principalId = meta.principalId.trim();
          } else if (typeof meta.ownerId === 'string' && meta.ownerId.trim() !== '') {
            principalId = meta.ownerId.trim();
          }

          if (Array.isArray(meta._permittedScopes)) {
            permittedScopes = meta._permittedScopes;
          } else if (Array.isArray(meta.permittedScopes)) {
            permittedScopes = meta.permittedScopes;
          }
        }
      } catch {
        // metadata json error handled in verifyTaskScope
      }
    }

    return this.#sealContext({
      actor: 'AGENT',
      scope,
      permissions: AGENT_PERMISSIONS,
      taskId,
      principalId,
      agentId,
      permittedScopes
    });
  }

  // --- Task Scope Attestation Verification ---

  /**
   * Verifies the cryptographic host scope attestation on a task.
   * Rejects caller-supplied metadata lacking valid host attestation.
   */
  public verifyTaskScope(task: Task): ScopeIdentifier {
    if (!task.metadataJson) {
      throw new ValidationError(
        `Task '${task.id}' lacks metadata required to establish authoritative scope.`
      );
    }

    let meta: Record<string, unknown>;
    try {
      meta = JSON.parse(task.metadataJson);
    } catch {
      throw new ValidationError(
        `Task '${task.id}' metadata is malformed JSON; cannot establish authoritative scope.`
      );
    }

    const attestation = meta._scopeAttestation as TaskScopeAttestation | undefined;
    if (!attestation || typeof attestation !== 'object') {
      throw new ValidationError(
        `Task '${task.id}' lacks a trusted host scope attestation.`
      );
    }

    validateScope(attestation.scopeType, attestation.scopeId);

    const payload = `TASK_SCOPE|${task.id}|${attestation.scopeType}|${attestation.scopeId}|${attestation.timestamp}`;
    const expectedSig = createHmac('sha256', this.#hostSecret).update(payload, 'utf8').digest('hex');
    const expectedBuf = Buffer.from(expectedSig, 'hex');

    let actualBuf: Buffer;
    try {
      actualBuf = Buffer.from(attestation.signature, 'hex');
    } catch {
      throw new ValidationError(
        `Task '${task.id}' scope attestation has invalid signature format.`
      );
    }

    if (expectedBuf.length !== actualBuf.length || !timingSafeEqual(expectedBuf, actualBuf)) {
      throw new SecurityViolationError(
        `Task '${task.id}' scope attestation failed cryptographic verification (spoofed or untrusted scope).`,
        'FORGED_TASK_SCOPE'
      );
    }

    return {
      scopeType: attestation.scopeType,
      scopeId: attestation.scopeId
    };
  }

  // --- Context Verification ---

  /**
   * Verifies that a CallerContext was legitimately issued by this host authorizer
   * and that its actor, scope, permissions, and taskId have not been modified.
   */
  public verify(caller: unknown): CallerContext {
    if (!caller || typeof caller !== 'object') {
      throw new ValidationError('CallerContext must be provided.');
    }

    // 1. WeakSet reference identity check (stored in ECMAScript #private field)
    if (!this.#issuedContexts.has(caller as object)) {
      throw new SecurityViolationError(
        'Untrusted caller context: context was not issued by trusted host authorization boundary.',
        'FORGED_CALLER_CONTEXT'
      );
    }

    const c = caller as CallerContext & { _proof?: { signature: string; nonce: string } };

    if (!c._proof || typeof c._proof.signature !== 'string' || typeof c._proof.nonce !== 'string') {
      throw new SecurityViolationError(
        'Untrusted caller context: missing cryptographic proof of host issuance.',
        'FORGED_CALLER_CONTEXT'
      );
    }

    // 2. Cryptographic HMAC verification using ECMAScript #private hostSecret
    const expectedSig = this.#computeHmac(
      c.actor,
      c.scope,
      c.permissions,
      c.taskId,
      c.agentId,
      c._proof.nonce
    );

    const expectedBuf = Buffer.from(expectedSig, 'hex');
    let actualBuf: Buffer;
    try {
      actualBuf = Buffer.from(c._proof.signature, 'hex');
    } catch {
      throw new SecurityViolationError(
        'Untrusted caller context: invalid signature encoding.',
        'FORGED_CALLER_CONTEXT'
      );
    }

    if (expectedBuf.length !== actualBuf.length || !timingSafeEqual(expectedBuf, actualBuf)) {
      throw new SecurityViolationError(
        'Untrusted caller context: cryptographic signature verification failed (context tampered or spoofed).',
        'FORGED_CALLER_CONTEXT'
      );
    }

    return c;
  }

  // --- Private Helpers ---

  #sealContext(params: {
    readonly actor: MemoryActor;
    readonly scope: ScopeIdentifier;
    readonly permissions: ReadonlySet<MemoryPermission>;
    readonly taskId?: string;
    readonly principalId?: string;
    readonly agentId?: string;
    readonly permittedScopes?: readonly ScopeIdentifier[];
  }): CallerContext {
    const nonce = randomBytes(16).toString('hex');
    const signature = this.#computeHmac(
      params.actor,
      params.scope,
      params.permissions,
      params.taskId,
      params.agentId,
      nonce
    );

    const context: CallerContext = Object.freeze({
      actor: params.actor,
      scope: Object.freeze({
        scopeType: params.scope.scopeType,
        scopeId: params.scope.scopeId
      }),
      permissions: Object.freeze(new Set(params.permissions)),
      taskId: params.taskId,
      ...(params.principalId !== undefined ? { principalId: params.principalId } : {}),
      ...(params.agentId !== undefined ? { agentId: params.agentId } : {}),
      ...(params.permittedScopes !== undefined
        ? {
            permittedScopes: Object.freeze(
              params.permittedScopes.map((s) => Object.freeze({ scopeType: s.scopeType, scopeId: s.scopeId }))
            )
          }
        : {}),
      _proof: Object.freeze({
        signature,
        nonce
      })
    });

    this.#issuedContexts.add(context);
    return context;
  }

  #computeHmac(
    actor: MemoryActor,
    scope: ScopeIdentifier,
    permissions: ReadonlySet<MemoryPermission> | readonly MemoryPermission[],
    taskId: string | undefined,
    agentId: string | undefined,
    nonce: string
  ): string {
    const sortedPerms = Array.from(permissions).sort().join(',');
    const payload = `${actor}|${scope.scopeType}|${scope.scopeId}|${sortedPerms}|${taskId ?? ''}|${agentId ?? ''}|${nonce}`;
    return createHmac('sha256', this.#hostSecret).update(payload, 'utf8').digest('hex');
  }
}
