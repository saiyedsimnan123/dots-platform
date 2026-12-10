import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import net from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import {
  DatabaseManager,
  DotsRuntime,
  DotsHttpServer,
  MockModelProvider,
  EventPersistenceError
} from '../../src/index.ts';

const WS1_ADMIN_TOKEN = 'ws1-admin-token-phase5d-1111';
const WS1_VIEWER_TOKEN = 'ws1-viewer-token-phase5d-2222';
const WS2_ADMIN_TOKEN = 'ws2-admin-token-phase5d-3333';

interface ParsedSseEvent {
  readonly id?: string;
  readonly event?: string;
  readonly data: string;
}

function createTempDir(): string {
  return mkdtempSync(join(tmpdir(), 'dots-p5d-sse-'));
}

async function readSseEventsUntil(
  response: Response,
  predicate: (events: ParsedSseEvent[]) => boolean,
  timeoutMs: number = 3000
): Promise<ParsedSseEvent[]> {
  const reader = response.body!.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  const events: ParsedSseEvent[] = [];
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    const remaining = Math.max(10, deadline - Date.now());
    const readResult = await Promise.race([
      reader.read(),
      new Promise<{ done: true; value: undefined }>((resolve) => {
        const t = setTimeout(() => resolve({ done: true, value: undefined }), remaining);
        t.unref?.();
      })
    ]);

    if (readResult.done || !readResult.value) {
      break;
    }

    buffer += decoder.decode(readResult.value, { stream: true });
    let splitIdx: number;
    while ((splitIdx = buffer.indexOf('\n\n')) !== -1) {
      const block = buffer.slice(0, splitIdx);
      buffer = buffer.slice(splitIdx + 2);
      const lines = block.split('\n');
      let id: string | undefined;
      let event: string | undefined;
      const dataLines: string[] = [];
      for (const line of lines) {
        if (!line || line.startsWith(':')) {
          continue;
        }
        if (line.startsWith('id:')) {
          id = line.slice(3).trim();
        } else if (line.startsWith('event:')) {
          event = line.slice(6).trim();
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trim());
        }
      }
      if (dataLines.length > 0) {
        events.push({ id, event, data: dataLines.join('\n') });
      }
    }

    if (predicate(events)) {
      break;
    }
  }

  try {
    await reader.cancel();
  } catch {
    // ignore close errors on abort
  }
  return events;
}

function buildTestRuntime(dir: string, overrides: Record<string, unknown> = {}) {
  const dbPath = join(dir, 'dots.db');
  const mockProvider = new MockModelProvider();
  const runtime = new DotsRuntime({
    dbPath,
    workspaceRoot: dir,
    host: '127.0.0.1',
    port: 0,
    silentLogs: true,
    enableScheduler: false,
    autoApproveTier2: true,
    modelProvider: mockProvider,
    tokens: [
      {
        token: WS1_ADMIN_TOKEN,
        principalId: 'alice-admin',
        role: 'ADMIN',
        permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-alpha' }]
      },
      {
        token: WS1_VIEWER_TOKEN,
        principalId: 'bob-viewer',
        role: 'VIEWER',
        permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-alpha' }]
      },
      {
        token: WS2_ADMIN_TOKEN,
        principalId: 'carol-admin',
        role: 'ADMIN',
        permittedScopes: [{ scopeType: 'WORKSPACE', scopeId: 'ws-beta' }]
      }
    ],
    ...overrides
  });
  return { runtime, mockProvider, dbPath };
}

describe('Phase 5D Integration: Persistent Event Journal & Resumable SSE Replay', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it('persists events BEFORE publishing, assigns monotonic sequence IDs across process restarts, redacts secrets, and makes persistence failures observable', async () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const { runtime: rt1, dbPath } = buildTestRuntime(dir);

    let liveSeenDuringFailure = 0;
    try {
      await rt1.start();

      // Emit with sensitive keys/secrets in payload
      const e1 = rt1.eventBus.emit({
        type: 'task.created',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
        taskId: 't-sec-1',
        data: {
          goal: 'Safe task',
          approvalToken: 'super-secret-approval-token',
          leaseToken: 'super-secret-lease-token',
          approvalSignature: 'hmac-sig-123',
          apiKey: 'AIzaSyTestSecretKey1234567890',
          nested: { password: 'raw-password-value', fencingToken: 42 }
        }
      });
      assert.equal(e1.id, '1');
      assert.equal(e1.seq, 1);
      assert.equal(e1.schemaVersion, 1);

      // Verify raw persisted SQLite row NEVER contains unredacted secrets while preserving benign fencingToken
      const rawRow = rt1.db.prepare('SELECT payload_json FROM runtime_event_journal WHERE seq = 1').get() as { payload_json: string };
      assert.ok(!rawRow.payload_json.includes('super-secret-approval-token'));
      assert.ok(!rawRow.payload_json.includes('super-secret-lease-token'));
      assert.ok(!rawRow.payload_json.includes('hmac-sig-123'));
      assert.ok(!rawRow.payload_json.includes('raw-password-value'));
      assert.ok(rawRow.payload_json.includes('42'));

      const e2 = rt1.eventBus.emit({
        type: 'task.updated',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
        taskId: 't-sec-1',
        data: { status: 'COMPLETED' }
      });
      assert.equal(e2.id, '2');
      assert.equal(e2.seq, 2);

      // Simulate durable persistence failure by making sqlite_sequence/table write fail cleanly
      const unsub = rt1.eventBus.subscribe(() => {
        liveSeenDuringFailure += 1;
      });
      rt1.db.exec('DROP TABLE runtime_event_journal');

      assert.throws(
        () =>
          rt1.eventBus.emit({
            type: 'task.updated',
            scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
            data: { status: 'SHOULD_FAIL' }
          }),
        EventPersistenceError
      );
      unsub();
      assert.equal(liveSeenDuringFailure, 0, 'SSE listeners MUST NOT receive events whose durable persistence failed');

      const health = rt1.eventBus.getJournalHealth();
      assert.equal(health.journalAttached, true);
      assert.equal(health.publishedCount, 2);
      assert.equal(health.publishFailureCount, 1);
      assert.ok(health.lastPublishError);
      assert.ok(health.lastPublishFailureAt);
    } finally {
      await rt1.stop();
    }

    // Re-test restart monotonic seq preservation on a fresh runtime DB instance
    const dirRestart = createTempDir();
    tempDirs.push(dirRestart);
    const rA = buildTestRuntime(dirRestart);
    await rA.runtime.start();
    const pre1 = rA.runtime.eventBus.emit({
      type: 'schedule.created',
      scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
      scheduleId: 's1',
      data: { name: 'sched-a' }
    });
    const pre2 = rA.runtime.eventBus.emit({
      type: 'schedule.updated',
      scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
      scheduleId: 's1',
      data: { name: 'sched-a-2' }
    });
    // Prune both events so the table is empty across restart
    const prunedBeforeRestart = rA.runtime.eventJournalRepo.prune({ maxRetainedRows: 0 });
    assert.equal(prunedBeforeRestart.deletedCount, 2);
    assert.equal(prunedBeforeRestart.highestPrunedSeq, 2);
    await rA.runtime.stop();

    // Restart process on exact same SQLite file -> seq MUST continue from 3, never reusing 1 or 2!
    const rB = buildTestRuntime(dirRestart);
    await rB.runtime.start();
    try {
      assert.equal(pre1.seq, 1);
      assert.equal(pre2.seq, 2);
      const postRestart = rB.runtime.eventBus.emit({
        type: 'schedule.updated',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
        scheduleId: 's1',
        data: { afterRestart: true }
      });
      assert.ok((postRestart.seq ?? 0) >= 3, `Expected monotonic seq >= 3 after restart, got ${postRestart.seq}`);

      const caller = rB.runtime.authenticateUser(`Bearer ${WS1_ADMIN_TOKEN}`).caller;
      const stats = rB.runtime.getEventJournalStats(caller);
      assert.equal(stats.journal.highestPrunedSeq, 2);
      assert.equal(stats.journal.earliestAvailableSeq, 3);
    } finally {
      await rB.runtime.stop();
    }
    void dbPath;
  });

  it('supports Last-Event-ID SSE resume, race-free & duplicate-free replay-to-live handoff under concurrent publication, and REST replay with strict scope isolation', async () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const { runtime } = buildTestRuntime(dir);
    const server = new DotsHttpServer(runtime, { host: '127.0.0.1', port: 0, sseHeartbeatMs: 5000 });
    const started = await server.start();

    try {
      // Emit historical events across ws-alpha and ws-beta BEFORE client connects
      const alpha1 = runtime.eventBus.emit({
        type: 'task.created',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
        taskId: 't-a1',
        data: { seqMarker: 'a1' }
      });
      const beta1 = runtime.eventBus.emit({
        type: 'task.created',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-beta' },
        taskId: 't-b1',
        data: { seqMarker: 'b1' }
      });
      const alpha2 = runtime.eventBus.emit({
        type: 'task.updated',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
        taskId: 't-a1',
        data: { seqMarker: 'a2' }
      });
      const alpha3 = runtime.eventBus.emit({
        type: 'remediation.proposed',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
        data: { seqMarker: 'a3' }
      });

      // Unauthorized request rejected (401)
      const unauthSse = await fetch(`${started.url}/api/events`, {
        headers: { 'Last-Event-ID': alpha1.id }
      });
      assert.equal(unauthSse.status, 401);

      const unauthReplay = await fetch(`${started.url}/api/events/replay?lastEventId=${alpha1.id}`);
      assert.equal(unauthReplay.status, 401);

      // Reconnect with Last-Event-ID = alpha1.id while publishing alpha4 concurrently during connect
      const ac = new AbortController();
      const ssePromise = fetch(`${started.url}/api/events`, {
        headers: {
          Authorization: `Bearer ${WS1_VIEWER_TOKEN}`,
          'Last-Event-ID': alpha1.id
        },
        signal: ac.signal
      });
      // Emit live event concurrently
      const alpha4 = runtime.eventBus.emit({
        type: 'remediation.completed',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
        data: { seqMarker: 'a4' }
      });
      const beta2 = runtime.eventBus.emit({
        type: 'task.updated',
        scope: { scopeType: 'WORKSPACE', scopeId: 'ws-beta' },
        data: { seqMarker: 'b2-secret-other-scope' }
      });

      const sseRes = await ssePromise;
      assert.equal(sseRes.status, 200);

      // Also emit alpha5 shortly after connection establishes
      const emitTimer = setTimeout(() => {
        runtime.eventBus.emit({
          type: 'scan.completed',
          scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
          data: { seqMarker: 'a5' }
        });
      }, 40);
      emitTimer.unref?.();

      const received = await readSseEventsUntil(
        sseRes,
        (evs) => evs.some((e) => e.data.includes('"a5"')),
        4000
      );
      ac.abort();

      const ids = received.map((e) => e.id);
      const markers = received.map((e) => (JSON.parse(e.data) as { data: { seqMarker: string } }).data.seqMarker);

      // Must contain a2, a3, a4, a5 in order with ZERO duplicates and ZERO ws-beta leakage!
      assert.deepEqual(ids, [alpha2.id, alpha3.id, alpha4.id, String(Number(alpha4.id) + 2)]);
      assert.deepEqual(markers, ['a2', 'a3', 'a4', 'a5']);
      assert.ok(!markers.includes('a1'));
      assert.ok(!received.some((e) => e.data.includes('ws-beta')));

      // REST replay in ws-beta sees ONLY b1 and b2
      const betaReplayRes = await fetch(`${started.url}/api/events/replay?afterSeq=0`, {
        headers: { Authorization: `Bearer ${WS2_ADMIN_TOKEN}` }
      });
      assert.equal(betaReplayRes.status, 200);
      const betaReplayJson = (await betaReplayRes.json()) as {
        replayStatus: string;
        events: Array<{ id: string; scope: { scopeId: string } }>;
      };
      assert.equal(betaReplayJson.replayStatus, 'OK');
      assert.deepEqual(
        betaReplayJson.events.map((e) => e.id),
        [beta1.id, beta2.id]
      );
      assert.ok(betaReplayJson.events.every((e) => e.scope.scopeId === 'ws-beta'));
    } finally {
      await server.stop();
    }
  });

  it('handles malformed, unknown future, and expired pruned cursors explicitly (400 / 404 / 410 and ?onExpired=reset)', async () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const { runtime } = buildTestRuntime(dir, { eventJournalMaxRows: 2 });
    const server = new DotsHttpServer(runtime, { host: '127.0.0.1', port: 0 });
    const started = await server.start();

    try {
      for (let i = 1; i <= 5; i++) {
        runtime.eventBus.emit({
          type: 'task.updated',
          scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
          data: { n: i }
        });
      }

      // Prune down to maxRetainedRows = 2 (seqs 4 and 5 retained, highestPrunedSeq = 3)
      const pruned = runtime.pruneEventJournal();
      assert.equal(pruned.deletedCount, 3);
      assert.equal(pruned.highestPrunedSeq, 3);

      // 1. Malformed Last-Event-ID -> 400
      for (const bad of ['abc', '0', '-3', '1.5', '']) {
        const res = await fetch(`${started.url}/api/events`, {
          headers: {
            Authorization: `Bearer ${WS1_ADMIN_TOKEN}`,
            'Last-Event-ID': bad
          }
        });
        assert.equal(res.status, 400, `Expected 400 for malformed Last-Event-ID '${bad}'`);
      }

      // 2. Unknown future cursor -> 404 EVENT_CURSOR_UNKNOWN
      const futureRes = await fetch(`${started.url}/api/events`, {
        headers: {
          Authorization: `Bearer ${WS1_ADMIN_TOKEN}`,
          'Last-Event-ID': '9999'
        }
      });
      assert.equal(futureRes.status, 404);
      const futureJson = (await futureRes.json()) as { error: { code: string } };
      assert.equal(futureJson.error.code, 'EVENT_CURSOR_UNKNOWN');

      // 3. Expired cursor -> 410 Gone with resetRecommended: true
      const expiredRes = await fetch(`${started.url}/api/events`, {
        headers: {
          Authorization: `Bearer ${WS1_ADMIN_TOKEN}`,
          'Last-Event-ID': '1'
        }
      });
      assert.equal(expiredRes.status, 410);
      const expiredJson = (await expiredRes.json()) as {
        error: { code: string; details: { resetRecommended: boolean; highestPrunedSeq: number } };
      };
      assert.equal(expiredJson.error.code, 'EVENT_CURSOR_EXPIRED');
      assert.equal(expiredJson.error.details.resetRecommended, true);
      assert.equal(expiredJson.error.details.highestPrunedSeq, 3);

      // 4. REST /api/events/replay with expired cursor -> 410; with ?onExpired=reset -> 200 RESET
      const restExpired = await fetch(`${started.url}/api/events/replay?lastEventId=1`, {
        headers: { Authorization: `Bearer ${WS1_ADMIN_TOKEN}` }
      });
      assert.equal(restExpired.status, 410);

      const restReset = await fetch(`${started.url}/api/events/replay?lastEventId=1&onExpired=reset`, {
        headers: { Authorization: `Bearer ${WS1_ADMIN_TOKEN}` }
      });
      assert.equal(restReset.status, 200);
      const restResetJson = (await restReset.json()) as {
        replayStatus: string;
        events: Array<{ id: string }>;
      };
      assert.equal(restResetJson.replayStatus, 'RESET');
      assert.deepEqual(restResetJson.events.map((e) => e.id), ['4', '5']);

      // 5. SSE ?onExpired=reset emits stream.reset followed by retained events ['4', '5']
      const ac = new AbortController();
      const sseResetRes = await fetch(`${started.url}/api/events?lastEventId=1&onExpired=reset`, {
        headers: { Authorization: `Bearer ${WS1_ADMIN_TOKEN}` },
        signal: ac.signal
      });
      assert.equal(sseResetRes.status, 200);
      const evs = await readSseEventsUntil(
        sseResetRes,
        (items) => items.some((x) => x.id === '5'),
        3000
      );
      ac.abort();
      assert.equal(evs[0]?.event, 'stream.reset');
      assert.ok(evs[0]?.data.includes('"CURSOR_EXPIRED"'));
      assert.deepEqual(
        evs.slice(1).map((e) => e.id),
        ['4', '5']
      );

      // 6. Stats endpoint works cleanly
      const statsRes = await fetch(`${started.url}/api/events/journal/stats`, {
        headers: { Authorization: `Bearer ${WS1_ADMIN_TOKEN}` }
      });
      assert.equal(statsRes.status, 200);
      const statsJson = (await statsRes.json()) as { journal: { retainedCount: number; highWaterSeq: number } };
      assert.equal(statsJson.journal.retainedCount, 2);
      assert.equal(statsJson.journal.highWaterSeq, 5);
    } finally {
      await server.stop();
    }
  });

  it('closes slow/stalled SSE clients exceeding sseMaxClientBufferBytes without unbounded memory growth', async () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const { runtime } = buildTestRuntime(dir, { sseMaxClientBufferBytes: 256 });
    const server = new DotsHttpServer(runtime, { host: '127.0.0.1', port: 0, sseHeartbeatMs: 5000 });
    const started = await server.start();

    try {
      const parsed = new URL(started.url);
      const port = Number(parsed.port);

      // Open raw TCP client, send SSE GET request, read headers, then PAUSE socket so kernel/server buffer backs up
      const closedPromise = new Promise<boolean>((resolve) => {
        const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
          socket.write(
            `GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${WS1_ADMIN_TOKEN}\r\n\r\n`
          );
        });

        let headersRead = false;
        let stopped = false;
        const finish = (ok: boolean) => {
          if (stopped) return;
          stopped = true;
          resolve(ok);
        };

        socket.on('data', () => {
          if (!headersRead) {
            headersRead = true;
            socket.pause(); // stop draining TCP receive window so kernel/server write buffer backs up

            // Stream large payloads across ticks until server detects backpressure and disconnects client
            const pump = (i: number) => {
              if (stopped || i >= 500 || runtime.eventBus.subscriberCount === 0) {
                return;
              }
              for (let j = 0; j < 20 && !stopped; j++) {
                runtime.eventBus.emit({
                  type: 'task.updated',
                  scope: { scopeType: 'WORKSPACE', scopeId: 'ws-alpha' },
                  data: { idx: i * 20 + j, padding: 'x'.repeat(32_768) }
                });
              }
              setImmediate(() => pump(i + 1));
            };
            pump(0);
          }
        });
        socket.on('end', () => finish(true));
        socket.on('close', () => finish(true));
        setTimeout(() => {
          socket.destroy();
          finish(false);
        }, 4000).unref?.();
      });

      const endedCleanly = await closedPromise;
      assert.equal(endedCleanly, true, 'Slow SSE client exceeding buffer limit must be closed by server');
    } finally {
      await server.stop();
    }
  });

  it('safely upgrades a populated pre-018 SQLite database to migration 018 without data loss', () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const dbPath = join(dir, 'upgrade.db');

    // 1. Initialize full schema then simulate pre-018 state with existing task row
    const initialDb = new DatabaseManager(dbPath);
    const ts = '2026-06-01T00:00:00.000Z';
    initialDb.prepare(`
      INSERT INTO tasks (id, goal, status, current_step_index, metadata_json, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run('legacy-task-1', 'Existing pre-5D task', 'COMPLETED', 0, '{}', ts, ts);
    initialDb.close();

    // 2. Roll back 018 manually in sqlite to simulate a live 017 Phase 5C database on disk
    const raw = new DatabaseSync(dbPath);
    raw.exec(`
      DROP TABLE IF EXISTS runtime_event_journal;
      DROP TABLE IF EXISTS runtime_event_journal_meta;
      DELETE FROM schema_migrations WHERE version = '018_phase5d_sse_event_journal';
    `);
    raw.close();

    // 3. Re-open with DatabaseManager -> applies 018 cleanly while preserving all Phase 5C rows
    const upgraded = new DatabaseManager(dbPath);
    try {
      const legacyTask = upgraded.prepare('SELECT id, goal FROM tasks WHERE id = ?').get('legacy-task-1') as
        | { id: string; goal: string }
        | undefined;
      assert.equal(legacyTask?.id, 'legacy-task-1');
      assert.equal(legacyTask?.goal, 'Existing pre-5D task');

      const m18 = upgraded.prepare(
        `SELECT version FROM schema_migrations WHERE version = '018_phase5d_sse_event_journal'`
      ).get() as { version: string } | undefined;
      assert.equal(m18?.version, '018_phase5d_sse_event_journal');
    } finally {
      upgraded.close();
    }
  });
});
