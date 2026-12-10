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

const ADMIN_TOKEN = 'p5c-admin-token-123456';
const MEMBER_TOKEN = 'p5c-member-token-123456';
const VIEWER_TOKEN = 'p5c-viewer-token-123456';
const WS2_TOKEN = 'p5c-ws2-admin-token-1234';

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

async function openSseReader(url: string, headers: Record<string, string>) {
  const controller = new AbortController();
  const res = await fetch(url, { headers, signal: controller.signal });
  assert.equal(res.status, 200);
  const reader = res.body!.getReader();
  const decoder = new TextDecoder();
  const events: Array<{ event: string; data: Record<string, unknown> }> = [];
  let buffer = '';

  const pumpPromise = (async () => {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx = buffer.indexOf('\n\n');
        while (idx !== -1) {
          const frame = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          let evName = '';
          let evData = '';
          for (const line of frame.split('\n')) {
            if (line.startsWith('event:')) evName = line.slice(6).trim();
            if (line.startsWith('data:')) evData += line.slice(5).trim();
          }
          if (evName && evData) {
            events.push({ event: evName, data: JSON.parse(evData) as Record<string, unknown> });
          }
          idx = buffer.indexOf('\n\n');
        }
      }
    } catch {
      // Aborted on teardown
    }
  })();

  return {
    events,
    close: async () => {
      controller.abort();
      await pumpPromise;
    }
  };
}

describe('Phase 5C Integration: Scheduled Remediation, Policies, SSE Notifications, API & CLI', () => {
  const tempDirs: string[] = [];

  function mkDir(): string {
    const dir = mkdtempSync(join(tmpdir(), 'dots-p5c-i-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it('streams scope-isolated, secret-scrubbed SSE notifications across scan, proposal, approval, execution, policy & maintenance', async () => {
    const dir = mkDir();
    const dbPath = join(dir, 'sse-api.db');
    const runtime = new DotsRuntime({
      dbPath,
      workspaceRoot: dir,
      host: '127.0.0.1',
      port: 0,
      silentLogs: true,
      enableScheduler: false,
      modelProvider: new MockModelProvider(),
      tokens: TOKENS
    });
    const server = new DotsHttpServer(runtime);
    const info = await server.start();

    const adminSession = runtime.authenticateUser(ADMIN_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' });
    const adminSse = await openSseReader(`${info.url}/api/events`, {
      Authorization: `Bearer ${ADMIN_TOKEN}`,
      'X-Dots-Scope': 'WORKSPACE:ws-alpha'
    });
    const ws2Sse = await openSseReader(`${info.url}/api/events`, {
      Authorization: `Bearer ${WS2_TOKEN}`,
      'X-Dots-Scope': 'WORKSPACE:ws-beta'
    });

    try {
      // Unauthenticated SSE must be rejected (401)
      const unauthSse = await fetch(`${info.url}/api/events`);
      assert.equal(unauthSse.status, 401);

      const m1 = runtime.memoryService.createMemory(adminSession.caller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'sse.mem1',
        content: 'Old API token header hint: token=secret_should_be_scrubbed'
      });
      const m2 = runtime.memoryService.createMemory(adminSession.caller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'sse.mem2',
        content: 'Legacy endpoint /v0'
      });
      runtime.db.prepare(`UPDATE memories SET updated_at = '2025-01-01T00:00:00.000Z' WHERE id IN (?, ?)`).run(m1.id, m2.id);

      // 1. Update policy via HTTP PUT
      const putPol = await fetch(`${info.url}/api/memory/remediations/policy`, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${ADMIN_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-alpha',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          maxProposalsPerScan: 10,
          maxBatchApproveSize: 10,
          reason: 'Set scan cap for integration test'
        })
      });
      assert.equal(putPol.status, 200);

      // 2. Manual scan via HTTP -> creates proposals & emits SSE events
      const scanRes = await fetch(`${info.url}/api/memory/remediations/scan`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ADMIN_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-alpha',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ staleAfterDays: 30, maxFindingsPerScan: 10, maxProposalsPerScan: 10 })
      });
      assert.equal(scanRes.status, 200);
      const scanBody = (await scanRes.json()) as {
        scanRun: { id: string };
        createdProposals: Array<{ id: string }>;
      };
      assert.equal(scanBody.createdProposals.length, 2);

      // 3. Pending approvals & scan history endpoints
      const pendingRes = await fetch(`${info.url}/api/memory/remediations/pending`, {
        headers: {
          Authorization: `Bearer ${ADMIN_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-alpha'
        }
      });
      assert.equal(pendingRes.status, 200);
      const pendingBody = (await pendingRes.json()) as { remediations: Array<{ id: string }> };
      assert.equal(pendingBody.remediations.length, 2);

      // Cross-scope scan detail blocked (403)
      const crossScan = await fetch(`${info.url}/api/memory/remediations/scans/${scanBody.scanRun.id}`, {
        headers: {
          Authorization: `Bearer ${WS2_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-beta'
        }
      });
      assert.equal(crossScan.status, 403);

      // 4. Batch approve via HTTP -> runs background tick to completion
      const batchRes = await fetch(`${info.url}/api/memory/remediations/batch-approve`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ADMIN_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-alpha',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          proposalIds: scanBody.createdProposals.map((p) => p.id),
          decision: 'APPROVED',
          reason: 'Batch approved over HTTP'
        })
      });
      assert.equal(batchRes.status, 200);
      const batchBody = (await batchRes.json()) as { succeededCount: number; failedCount: number };
      assert.equal(batchBody.succeededCount, 2);
      assert.equal(batchBody.failedCount, 0);

      await runtime.backgroundOrchestrator.tick();

      // 5. Trigger maintenance run over HTTP
      const maintRes = await fetch(`${info.url}/api/memory/remediations/maintenance/run`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ADMIN_TOKEN}`,
          'X-Dots-Scope': 'WORKSPACE:ws-alpha',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({})
      });
      assert.equal(maintRes.status, 200);

      // Allow SSE frames to flush over loopback
      await new Promise((r) => setTimeout(r, 40));

      const eventNames = new Set(adminSse.events.map((e) => e.event));
      assert.equal(eventNames.has('remediation.policy_updated'), true);
      assert.equal(eventNames.has('scan.started'), true);
      assert.equal(eventNames.has('scan.completed'), true);
      assert.equal(eventNames.has('remediation.proposed'), true);
      assert.equal(eventNames.has('remediation.awaiting_approval'), true);
      assert.equal(eventNames.has('remediation.approved'), true);
      assert.equal(eventNames.has('remediation.completed'), true);
      assert.equal(eventNames.has('remediation.maintenance_completed'), true);

      // Verify zero secret leakage & strict workspace isolation on SSE
      const serialized = JSON.stringify(adminSse.events);
      assert.equal(serialized.includes('approvalSignature'), false);
      assert.equal(serialized.includes('leaseToken'), false);
      assert.equal(ws2Sse.events.length, 0);
    } finally {
      await adminSse.close();
      await ws2Sse.close();
      await server.stop();
    }
  });

  it('exposes Phase 5C remote and local CLI commands for schedule update, scans, pending, batch-approve, policy, maintenance & metrics', async () => {
    const dir = mkDir();
    const dbPath = join(dir, 'cli-5c.db');
    const runtime = new DotsRuntime({
      dbPath,
      workspaceRoot: dir,
      host: '127.0.0.1',
      port: 0,
      silentLogs: true,
      enableScheduler: false,
      modelProvider: new MockModelProvider(),
      tokens: TOKENS
    });
    const server = new DotsHttpServer(runtime);
    const info = await server.start();

    try {
      const adminSession = runtime.authenticateUser(ADMIN_TOKEN, { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' });
      const mOld = runtime.memoryService.createMemory(adminSession.caller, {
        category: 'PROJECT_FACT',
        scopeType: 'WORKSPACE',
        scopeId: 'ws-alpha',
        key: 'cli.stale',
        content: 'Old CLI fact'
      });
      runtime.db.prepare(`UPDATE memories SET updated_at = '2025-01-01T00:00:00.000Z' WHERE id = ?`).run(mOld.id);

      // 1. Remote CLI: create & update PROACTIVE_REMEDIATION_SCAN schedule
      const createSched = await execCli([
        'schedule', 'create',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--name', 'cli-proactive-scan',
        '--goal', 'Automated nightly scan',
        '--cron', '0 3 * * *',
        '--timezone', 'UTC',
        '--job-kind', 'PROACTIVE_REMEDIATION_SCAN',
        '--stale-days', '30',
        '--max-findings', '20',
        '--max-proposals', '10',
        '--json'
      ]);
      assert.equal(createSched.code, 0, createSched.stderr);
      const schedId = JSON.parse(createSched.stdout).schedule.id as string;

      const updSched = await execCli([
        'schedule', 'update', schedId,
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--priority', '90',
        '--timezone', 'America/Los_Angeles',
        '--json'
      ]);
      assert.equal(updSched.code, 0, updSched.stderr);
      assert.equal(JSON.parse(updSched.stdout).schedule.priority, 90);
      assert.equal(JSON.parse(updSched.stdout).schedule.timezone, 'America/Los_Angeles');

      // 2. Remote CLI: policy set/get/history (MEMBER rejected)
      const memberPol = await execCli([
        'remediation', 'policy', 'set',
        '--server', info.url,
        '--token', MEMBER_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--max-batch', '50',
        '--json'
      ]);
      assert.notEqual(memberPol.code, 0);

      const adminPol = await execCli([
        'remediation', 'policy', 'set',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--expiration-ms', '86400000',
        '--approver-roles', 'ADMIN',
        '--max-batch', '15',
        '--reason', 'CLI policy update',
        '--json'
      ]);
      assert.equal(adminPol.code, 0, adminPol.stderr);
      assert.equal(JSON.parse(adminPol.stdout).policy.maxBatchApproveSize, 15);

      const polHist = await execCli([
        'remediation', 'policy', 'history',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(polHist.code, 0, polHist.stderr);
      assert.equal(JSON.parse(polHist.stdout).events.length, 1);

      // 3. Remote CLI: manual scan, list scans, pending, batch-approve, maintenance-run, metrics
      const scanCli = await execCli([
        'remediation', 'scan',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--stale-days', '30',
        '--json'
      ]);
      assert.equal(scanCli.code, 0, scanCli.stderr);
      const scanRunId = JSON.parse(scanCli.stdout).scanRun.id as string;

      const scansCli = await execCli([
        'remediation', 'scans',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--trigger', 'MANUAL',
        '--json'
      ]);
      assert.equal(scansCli.code, 0, scansCli.stderr);
      assert.ok(JSON.parse(scansCli.stdout).scans.some((s: { id: string }) => s.id === scanRunId));

      const pendingCli = await execCli([
        'remediation', 'pending',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(pendingCli.code, 0, pendingCli.stderr);
      const pendingIds = (JSON.parse(pendingCli.stdout).remediations as Array<{ id: string }>).map((p) => p.id);
      assert.equal(pendingIds.length, 1);

      const batchCli = await execCli([
        'remediation', 'batch-approve', pendingIds.join(','),
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--reason', 'Approved via batch CLI',
        '--json'
      ]);
      assert.equal(batchCli.code, 0, batchCli.stderr);
      assert.equal(JSON.parse(batchCli.stdout).succeededCount, 1);

      await runtime.backgroundOrchestrator.tick();

      const maintCli = await execCli([
        'remediation', 'maintenance-run',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(maintCli.code, 0, maintCli.stderr);

      const metricsCli = await execCli([
        'remediation', 'metrics',
        '--server', info.url,
        '--token', ADMIN_TOKEN,
        '--scope', 'WORKSPACE:ws-alpha',
        '--json'
      ]);
      assert.equal(metricsCli.code, 0, metricsCli.stderr);
      const metrics = JSON.parse(metricsCli.stdout).metrics;
      assert.equal(metrics.totalScansExecuted, 1);
      assert.equal(metrics.completedRemediations, 1);
      assert.equal(metrics.maintenanceRuns, 1);

      const help = await execCli(['--help']);
      assert.equal(help.code, 0);
      assert.ok(help.stdout.includes('schedule update'));
      assert.ok(help.stdout.includes('remediation batch-approve'));
      assert.ok(help.stdout.includes('remediation policy'));
      assert.ok(help.stdout.includes('remediation metrics'));

      await server.stop();

      // 4. Local CLI parity against --db
      const prevTokensJson = process.env.DOTS_TOKENS_JSON;
      process.env.DOTS_TOKENS_JSON = JSON.stringify(TOKENS);
      try {
        const localMetrics = await execCli([
          'remediation', 'metrics',
          '--db', dbPath,
          '--workspace', dir,
          '--token', ADMIN_TOKEN,
          '--scope', 'WORKSPACE:ws-alpha',
          '--json'
        ]);
        assert.equal(localMetrics.code, 0, localMetrics.stderr);
        assert.equal(JSON.parse(localMetrics.stdout).metrics.totalScansExecuted, 1);

        const localScans = await execCli([
          'remediation', 'scan-get', scanRunId,
          '--db', dbPath,
          '--workspace', dir,
          '--token', ADMIN_TOKEN,
          '--scope', 'WORKSPACE:ws-alpha',
          '--json'
        ]);
        assert.equal(localScans.code, 0, localScans.stderr);
        assert.equal(JSON.parse(localScans.stdout).scan.id, scanRunId);
      } finally {
        if (prevTokensJson === undefined) {
          delete process.env.DOTS_TOKENS_JSON;
        } else {
          process.env.DOTS_TOKENS_JSON = prevTokensJson;
        }
      }
    } finally {
      await server.stop().catch(() => {});
    }
  });
});
