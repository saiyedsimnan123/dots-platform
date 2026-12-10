/**
 * Next-Generation Dots AI Platform - Phase 5A Integration Tests
 * Intelligent Background Agent, Cron Timezone Scheduling, Memory Maintenance, HTTP API & CLI
 */

import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  DotsRuntime,
  DotsHttpServer,
  MockModelProvider,
  runCli,
  type CliIo
} from '../../src/index.ts';

const ADMIN_TOKEN = 'p5a-admin-token-123456';
const MEMBER_TOKEN = 'p5a-member-token-123456';
const VIEWER_TOKEN = 'p5a-viewer-token-123456';
const WS2_TOKEN = 'p5a-ws2-admin-token-1234';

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

function createRuntimeHarness(options: {
  dir: string;
  dbPath?: string;
  schedulerMaxConcurrent?: number;
  backgroundWorkerConcurrency?: number;
}) {
  const mockProvider = new MockModelProvider();
  const runtime = new DotsRuntime({
    dbPath: options.dbPath ?? join(options.dir, 'dots.db'),
    workspaceRoot: options.dir,
    host: '127.0.0.1',
    port: 0,
    silentLogs: true,
    enableScheduler: false,
    schedulerMaxConcurrent: options.schedulerMaxConcurrent ?? 2,
    backgroundWorkerConcurrency: options.backgroundWorkerConcurrency ?? 2,
    modelProvider: mockProvider,
    tokens: TOKENS
  });

  const adminCaller = runtime.authenticateUser(ADMIN_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' }).caller;
  const adminPrincipal = runtime.authenticateUser(ADMIN_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' }).principal;
  const memberCaller = runtime.authenticateUser(MEMBER_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' }).caller;
  const viewerCaller = runtime.authenticateUser(VIEWER_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' }).caller;
  const ws2Caller = runtime.authenticateUser(WS2_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-beta' }).caller;

  return {
    runtime,
    mockProvider,
    adminCaller,
    adminPrincipal,
    memberCaller,
    viewerCaller,
    ws2Caller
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

describe('Phase 5A Integration: Cron Scheduling, Maintenance, HTTP API & CLI', () => {
  const dirs: string[] = [];

  afterEach(() => {
    while (dirs.length > 0) {
      rmSync(dirs.pop()!, { recursive: true, force: true });
    }
  });

  function mkDir(): string {
    const d = mkdtempSync(join(tmpdir(), 'dots-p5a-i-'));
    dirs.push(d);
    return d;
  }

  it('executes timezone-aware CRON schedules with priority ordering, missed-run policies, and concurrent schedules', async () => {
    const dir = mkDir();
    const h = createRuntimeHarness({ dir, schedulerMaxConcurrent: 2 });

    try {
      // Inactive schedule created paused -> activate later
      const inactive = h.runtime.createSchedule(h.adminCaller, {
        name: 'initially-paused',
        goal: 'Compute 1 + 1',
        scheduleType: 'CRON',
        cronExpression: '0 9 * * *',
        timezone: 'Asia/Tokyo',
        startAt: '2026-10-01T00:00:00.000Z', // 09:00 JST = 00:00 UTC
        active: false,
        priority: 30
      });
      assert.equal(inactive.status, 'PAUSED');
      assert.equal(inactive.timezone, 'Asia/Tokyo');
      assert.equal(inactive.nextRunAt, '2026-10-01T00:00:00.000Z');

      // High-priority CRON schedule in America/New_York
      const nyCron = h.runtime.createSchedule(h.adminCaller, {
        name: 'ny-morning-cron',
        goal: 'Compute 6 * 7',
        scheduleType: 'CRON',
        cronExpression: '30 9 * * *',
        timezone: 'America/New_York', // EDT in Oct: 09:30 EDT = 13:30 UTC
        startAt: '2026-10-01T13:00:00.000Z',
        priority: 90,
        missedRunPolicy: 'RUN_ONCE'
      });
      assert.equal(nyCron.nextRunAt, '2026-10-01T13:30:00.000Z');
      assert.equal(nyCron.priority, 90);

      // Low-priority CRON schedule with SKIP missed policy
      const skipCron = h.runtime.createSchedule(h.adminCaller, {
        name: 'hourly-skip',
        goal: 'Compute 2 + 2',
        scheduleType: 'CRON',
        cronExpression: '0 * * * *',
        timezone: 'UTC',
        startAt: '2026-10-01T10:00:00.000Z',
        priority: 20,
        missedRunPolicy: 'SKIP'
      });

      h.mockProvider.enqueuePlan([
        {
          stepOrder: 1,
          description: 'Compute 42',
          toolName: 'calculate',
          arguments: { expression: '6 * 7' },
          expectedOutcome: '42'
        }
      ]);

      // Tick at 14:40 UTC -> skipCron missed 11:00..14:00 (SKIPPED_MISSED -> nextRunAt 15:00),
      // nyCron missed 13:30 once -> fires RUN_ONCE and advances to 2026-10-02T13:30:00.000Z
      await h.runtime.scheduler.tick(new Date('2026-10-01T14:40:00.000Z'));

      const nyAfter = h.runtime.getSchedule(h.adminCaller, nyCron.id);
      assert.equal(nyAfter.nextRunAt, '2026-10-02T13:30:00.000Z');
      const nyOccs = h.runtime.listScheduleOccurrences(h.adminCaller, nyCron.id);
      assert.equal(nyOccs.length, 1);
      assert.equal(nyOccs[0]!.status, 'SUCCEEDED');

      const skipAfter = h.runtime.getSchedule(h.adminCaller, skipCron.id);
      assert.equal(skipAfter.nextRunAt, '2026-10-01T15:00:00.000Z');
      const skipOccs = h.runtime.listScheduleOccurrences(h.adminCaller, skipCron.id);
      assert.equal(skipOccs[0]!.status, 'SKIPPED_MISSED');

      // Inactive schedule did not fire, even though nextRunAt was 00:00Z
      assert.equal(h.runtime.listScheduleOccurrences(h.adminCaller, inactive.id).length, 0);

      // Deactivate / Activate cycle works cleanly
      const activated = h.runtime.activateSchedule(h.adminCaller, inactive.id);
      assert.equal(activated.status, 'ACTIVE');
      const deactivated = h.runtime.deactivateSchedule(h.adminCaller, inactive.id, 'Paused via API');
      assert.equal(deactivated.status, 'PAUSED');
      assert.equal(deactivated.pausedReason, 'Paused via API');
    } finally {
      await h.runtime.stop();
    }
  });

  it('runs approval-gated MEMORY_MAINTENANCE schedule and persists across restarts without mutating active memories', async () => {
    const dir = mkDir();
    const dbPath = join(dir, 'maint.db');
    const h1 = createRuntimeHarness({ dir, dbPath });
    let schedId: string;
    let memId: string;

    try {
      const mem = h1.runtime.memoryService.createMemory(h1.adminCaller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'release.freeze',
        content: 'Do not overwrite release branch during freeze.'
      });
      memId = mem.id;
      h1.runtime.db.prepare(`UPDATE memories SET updated_at = '2025-01-01T00:00:00.000Z' WHERE id = ?`).run(mem.id);

      const sched = h1.runtime.createSchedule(h1.adminCaller, {
        name: 'weekly-maint',
        goal: 'Inspect stale memories and active conflicts',
        scheduleType: 'CRON',
        cronExpression: '@daily',
        timezone: 'UTC',
        startAt: '2026-10-02T00:00:00.000Z',
        jobKind: 'MEMORY_MAINTENANCE',
        requireApproval: true,
        maintenanceConfig: {
          operations: ['DETECT_STALE', 'CONSISTENCY_CHECK', 'MONITOR_CONFLICTS'],
          staleAfterDays: 30
        }
      });
      schedId = sched.id;

      // Tick when due -> creates approval request and holds in AWAITING_APPROVAL
      await h1.runtime.scheduler.tick(new Date('2026-10-02T00:05:00.000Z'));

      const occsBefore = h1.runtime.listScheduleOccurrences(h1.adminCaller, schedId);
      assert.equal(occsBefore.length, 1);
      assert.equal(occsBefore[0]!.status, 'AWAITING_APPROVAL');
      assert.equal(h1.runtime.listMaintenanceReports(h1.adminCaller).length, 0);

      // MEMBER cannot approve
      const pendingApprovals = h1.runtime.listApprovals(h1.adminCaller, { decision: 'PENDING' });
      assert.equal(pendingApprovals.length, 1);
      assert.throws(
        () => h1.runtime.approveBackgroundJob(h1.memberCaller, 'bob-member', 'nonexistent', 'APPROVED'),
        /lacks 'APPROVE' permission/
      );
    } finally {
      await h1.runtime.stop();
    }

    // Simulate process restart against same DB
    const h2 = createRuntimeHarness({ dir, dbPath });
    try {
      await h2.runtime.scheduler.recoverInterruptedOccurrences(new Date('2026-10-02T00:06:00.000Z'));

      // Still AWAITING_APPROVAL across restart (never auto-approved)
      const pending = h2.runtime.listApprovals(h2.adminCaller, { decision: 'PENDING' });
      assert.equal(pending.length, 1);

      // Cross-scope ws2 caller cannot approve ws-alpha task
      await assert.rejects(
        () => h2.runtime.decideApproval(h2.ws2Caller, {
          principalId: 'eve-ws2',
          role: 'ADMIN',
          permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-beta' }]
        }, pending[0]!.id, 'APPROVED'),
        /SCOPE|mismatch/i
      );

      // Authorized ws-alpha ADMIN approves -> resumes and executes MEMORY_MAINTENANCE!
      await h2.runtime.decideApproval(
        h2.adminCaller,
        h2.adminPrincipal,
        pending[0]!.id,
        'APPROVED',
        { resume: true }
      );

      const occsAfter = h2.runtime.listScheduleOccurrences(h2.adminCaller, schedId);
      assert.equal(occsAfter[0]!.status, 'SUCCEEDED');

      const reports = h2.runtime.listMaintenanceReports(h2.adminCaller, { scheduleId: schedId });
      assert.equal(reports.length, 1);
      assert.equal(reports[0]!.summary.staleMemoriesDetected, 1);
      assert.equal(reports[0]!.summary.autoMutatedCount, 0);

      // Important memory remained untouched
      assert.equal(h2.runtime.memoryService.getMemoryById(h2.adminCaller, memId)!.status, 'ACTIVE');
    } finally {
      await h2.runtime.stop();
    }
  });

  it('exposes full HTTP REST API and local + remote CLI compatibility for schedules and background jobs', async () => {
    const dir = mkDir();
    const dbPath = join(dir, 'api-cli.db');
    const mockProvider = new MockModelProvider();

    const runtime = new DotsRuntime({
      dbPath,
      workspaceRoot: dir,
      host: '127.0.0.1',
      port: 0,
      silentLogs: true,
      enableScheduler: false,
      modelProvider: mockProvider,
      tokens: TOKENS
    });

    const server = new DotsHttpServer(runtime);
    const info = await server.start();

    try {
      // 1. Remote CLI: create cron schedule with timezone & priority
      const schedCreate = await execCli([
        'schedule', 'create',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--name', 'cli-cron-maint',
        '--goal', 'Run daily memory health report',
        '--cron', '0 6 * * *',
        '--timezone', 'America/New_York',
        '--priority', '85',
        '--job-kind', 'MEMORY_MAINTENANCE',
        '--operations', 'DETECT_STALE,MONITOR_CONFLICTS',
        '--json'
      ]);
      assert.equal(schedCreate.code, 0, schedCreate.stderr);
      const createdSched = JSON.parse(schedCreate.stdout).schedule;
      assert.equal(createdSched.scheduleType, 'CRON');
      assert.equal(createdSched.timezone, 'America/New_York');
      assert.equal(createdSched.priority, 85);
      assert.equal(createdSched.jobKind, 'MEMORY_MAINTENANCE');

      // Remote CLI: deactivate & activate schedule
      const deact = await execCli([
        'schedule', 'deactivate', createdSched.id,
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--reason', 'CLI pause',
        '--json'
      ]);
      assert.equal(deact.code, 0, deact.stderr);
      assert.equal(JSON.parse(deact.stdout).schedule.status, 'PAUSED');

      const act = await execCli([
        'schedule', 'activate', createdSched.id,
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(act.code, 0, act.stderr);
      assert.equal(JSON.parse(act.stdout).schedule.status, 'ACTIVE');

      // 2. Remote CLI: create approval-gated background maintenance job & test approval via CLI
      const bgCreate = await execCli([
        'background', 'create',
        '--server', info.url,
        '--token', MEMBER_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--name', 'remote-bg-maint',
        '--goal', 'Maintenance sweep via CLI',
        '--job-kind', 'MEMORY_MAINTENANCE',
        '--operations', 'DETECT_STALE,CONSISTENCY_CHECK,MONITOR_CONFLICTS',
        '--priority', '90',
        '--idempotency-key', 'cli-maint-1',
        '--require-approval',
        '--json'
      ]);
      assert.equal(bgCreate.code, 0, bgCreate.stderr);
      const createdJob = JSON.parse(bgCreate.stdout).job;
      assert.equal(createdJob.status, 'PAUSED');
      assert.equal(createdJob.approvalStatus, 'PENDING');

      // MEMBER cannot approve via CLI -> exits non-zero cleanly
      const memberApprove = await execCli([
        'background', 'approve', createdJob.id,
        '--server', info.url,
        '--token', MEMBER_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.notEqual(memberApprove.code, 0);

      // ADMIN approves via CLI -> moves to SCHEDULED
      const adminApprove = await execCli([
        'background', 'approve', createdJob.id,
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(adminApprove.code, 0, adminApprove.stderr);
      assert.equal(JSON.parse(adminApprove.stdout).job.status, 'SCHEDULED');

      // Trigger background tick via HTTP API
      const tickResp = await fetch(`${info.url}/api/background/tick`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ADMIN_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-alpha',
          'Content-Type': 'application/json'
        },
        body: '{}'
      });
      assert.equal(tickResp.status, 200);

      // Check execution history & maintenance reports via Remote CLI
      const histCli = await execCli([
        'background', 'history', createdJob.id,
        '--server', info.url,
        '--token', VIEWER_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(histCli.code, 0, histCli.stderr);
      const executions = JSON.parse(histCli.stdout).executions;
      assert.equal(executions.length, 1);
      assert.equal(executions[0]!.status, 'SUCCEEDED');

      const reportsCli = await execCli([
        'background', 'reports',
        '--server', info.url,
        '--token', VIEWER_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--job-id', createdJob.id,
        '--json'
      ]);
      assert.equal(reportsCli.code, 0, reportsCli.stderr);
      const reports = JSON.parse(reportsCli.stdout).reports;
      assert.equal(reports.length, 1);

      const singleReportCli = await execCli([
        'background', 'report', reports[0]!.id,
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(singleReportCli.code, 0, singleReportCli.stderr);
      assert.equal(JSON.parse(singleReportCli.stdout).report.id, reports[0]!.id);

      // Cross-scope HTTP GET returns 403
      const crossScope = await fetch(`${info.url}/api/background/jobs/${encodeURIComponent(createdJob.id)}`, {
        headers: {
          Authorization: `Bearer ${WS2_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-beta'
        }
      });
      assert.equal(crossScope.status, 403);

      // VIEWER cannot POST /api/background/jobs (403)
      const viewerPost = await fetch(`${info.url}/api/background/jobs`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${VIEWER_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-alpha',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ name: 'v', goal: 'forbidden' })
      });
      assert.equal(viewerPost.status, 403);

      // Help command works and documents background + cron
      const help = await execCli(['--help']);
      assert.equal(help.code, 0);
      assert.ok(help.stdout.includes('background create'));
      assert.ok(help.stdout.includes('--cron <expr>'));
    } finally {
      await server.stop();
    }

    // 3. Local CLI mode check against another DB
    const localDb = join(dir, 'local-cli.db');
    const prevTokensJson = process.env.DOTS_TOKENS_JSON;
    process.env.DOTS_TOKENS_JSON = JSON.stringify(TOKENS);
    try {
      const localCreate = await execCli([
        'background', 'create',
        '--db', localDb,
        '--workspace', dir,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--name', 'local-job',
        '--goal', 'Local CLI smoke test',
        '--job-kind', 'MEMORY_MAINTENANCE',
        '--json'
      ]);
      assert.equal(localCreate.code, 0, localCreate.stderr);
      const localJob = JSON.parse(localCreate.stdout).job;
      assert.equal(localJob.status, 'SCHEDULED');

      const localCancel = await execCli([
        'background', 'cancel', localJob.id,
        '--db', localDb,
        '--workspace', dir,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--reason', 'Local cleanup',
        '--json'
      ]);
      assert.equal(localCancel.code, 0, localCancel.stderr);
      assert.equal(JSON.parse(localCancel.stdout).job.status, 'CANCELLED');
    } finally {
      if (prevTokensJson === undefined) {
        delete process.env.DOTS_TOKENS_JSON;
      } else {
        process.env.DOTS_TOKENS_JSON = prevTokensJson;
      }
    }
  });
});
