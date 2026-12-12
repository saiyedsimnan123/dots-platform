/**
 * Next-Generation Dots AI Platform - PostgreSQL Cross-Instance Event Notification Relay
 * Phase 5E.2: LISTEN/NOTIFY Wakeups + Bounded Durable Journal Catch-Up
 *
 * Guarantees:
 * - Dedicated `pg.Client` maintains `LISTEN dots_runtime_events` outside the query pool.
 * - `NOTIFY` acts purely as an ordering/wakeup hint; authoritative event payloads are always
 *   queried from `runtime_event_journal` (`seq > lastDispatchedSeq ORDER BY seq ASC`).
 * - Backoff reconnection + safety catch-up polling recover missed signals across transient disconnects.
 * - Clean shutdown closes the dedicated listener client and timers without leaking handles.
 */

import type { OperationalLogger } from './logger.ts';
import type { EventJournalRepository, PersistedJournalEvent } from '../storage/event-journal-repository.ts';
import {
  sanitizeDatabaseErrorMessage,
  type PostgresDatabaseManager
} from '../storage/postgres-database.ts';
import { POSTGRES_EVENT_NOTIFY_CHANNEL } from '../storage/postgres-event-journal-store.ts';

interface PgListenClientLike {
  connect(): Promise<void>;
  query(sql: string): Promise<unknown>;
  end(): Promise<void>;
  on(event: string, listener: (...args: unknown[]) => void): void;
  removeAllListeners?(): void;
}

export interface PostgresEventRelayOptions {
  readonly journalRepo: EventJournalRepository;
  readonly pgDb: PostgresDatabaseManager;
  readonly onEvent: (event: PersistedJournalEvent) => void;
  readonly logger?: OperationalLogger;
  readonly pollIntervalMs?: number;
}

export interface PostgresEventRelayStatus {
  readonly active: boolean;
  readonly listenConnected: boolean;
  readonly lastDispatchedSeq: number;
  readonly notificationsReceived: number;
  readonly lastError: string | null;
}

export class PostgresEventNotificationRelay {
  private readonly journalRepo: EventJournalRepository;
  private readonly pgDb: PostgresDatabaseManager;
  private readonly onEvent: (event: PersistedJournalEvent) => void;
  private readonly logger?: OperationalLogger;
  private readonly pollIntervalMs: number;

  private client: PgListenClientLike | null = null;
  private started = false;
  private closed = false;
  private listenConnected = false;
  private lastDispatchedSeq = 0;
  private notificationsReceived = 0;
  private lastError: string | null = null;

  private pumping = false;
  private pumpAgain = false;
  private reconnectDelayMs = 150;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private pollTimer: NodeJS.Timeout | null = null;

  constructor(options: PostgresEventRelayOptions) {
    this.journalRepo = options.journalRepo;
    this.pgDb = options.pgDb;
    this.onEvent = options.onEvent;
    this.logger = options.logger;
    this.pollIntervalMs = Math.max(50, options.pollIntervalMs ?? 250);
  }

  public async start(): Promise<void> {
    if (this.closed || this.started) {
      return;
    }
    this.started = true;

    try {
      const stats = await this.journalRepo.getStatsAsync();
      this.lastDispatchedSeq = Math.max(0, stats.highWaterSeq);
    } catch (err) {
      this.lastError = sanitizeDatabaseErrorMessage(err, this.pgDb.getConnectionString());
    }

    await this.connectListenClient();

    this.pollTimer = setInterval(() => {
      void this.triggerCatchUp();
    }, this.pollIntervalMs);
    this.pollTimer.unref?.();
  }

  public advanceLocalWatermark(seq: number): void {
    if (Number.isInteger(seq) && seq > this.lastDispatchedSeq) {
      // Do not blindly jump past unseen events written by other hosts: trigger catch-up instead
      // if there might be a gap, or advance only if contiguous.
      if (seq === this.lastDispatchedSeq + 1) {
        this.lastDispatchedSeq = seq;
      }
    }
  }

  public triggerCatchUp(): Promise<void> {
    if (this.closed) {
      return Promise.resolve();
    }
    if (this.pumping) {
      this.pumpAgain = true;
      return Promise.resolve();
    }
    return this.runPumpLoop();
  }

  public getStatus(): PostgresEventRelayStatus {
    return {
      active: this.started && !this.closed,
      listenConnected: this.listenConnected,
      lastDispatchedSeq: this.lastDispatchedSeq,
      notificationsReceived: this.notificationsReceived,
      lastError: this.lastError
    };
  }

  public async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.listenConnected = false;

    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }

    const client = this.client;
    this.client = null;
    if (client) {
      try {
        client.removeAllListeners?.();
      } catch {
        // Ignore cleanup failure.
      }
      try {
        await client.end();
      } catch {
        // Ignore socket teardown failure on close.
      }
    }
  }

  private async runPumpLoop(): Promise<void> {
    if (this.pumping || this.closed || this.pgDb.isClosed) {
      return;
    }
    this.pumping = true;
    try {
      do {
        this.pumpAgain = false;
        while (!this.closed && !this.pgDb.isClosed) {
          const rows = await this.journalRepo.listEventsAfterGlobalAsync(this.lastDispatchedSeq, 500);
          if (rows.length === 0) {
            break;
          }
          for (const ev of rows) {
            if (this.closed) {
              break;
            }
            if (ev.seq > this.lastDispatchedSeq) {
              this.lastDispatchedSeq = ev.seq;
            }
            this.onEvent(ev);
          }
          if (rows.length < 500) {
            break;
          }
        }
      } while (this.pumpAgain && !this.closed && !this.pgDb.isClosed);
    } catch (err) {
      this.lastError = sanitizeDatabaseErrorMessage(err, this.pgDb.getConnectionString());
    } finally {
      this.pumping = false;
    }
  }

  private async connectListenClient(): Promise<void> {
    if (this.closed || this.pgDb.isClosed) {
      return;
    }
    const connStr = this.pgDb.getConnectionString();
    if (!connStr || connStr.trim() === '') {
      // Executor-only tests without connection string fall back strictly to bounded durable polling.
      return;
    }

    let client: PgListenClientLike | null = null;
    try {
      const pgMod = (await import('pg')) as unknown as {
        default?: { Client: new (cfg: Record<string, unknown>) => PgListenClientLike };
        Client?: new (cfg: Record<string, unknown>) => PgListenClientLike;
      };
      const ClientCtor = pgMod.Client ?? pgMod.default?.Client;
      if (!ClientCtor) {
        throw new Error('pg.Client export was not found.');
      }

      const ssl = this.pgDb.getSslOption();
      client = new ClientCtor({
        connectionString: connStr,
        ...(ssl !== undefined ? { ssl } : {})
      });
      this.client = client;

      client.on('notification', (msg: unknown) => {
        const payload = msg as { channel?: string } | undefined;
        if (payload?.channel === POSTGRES_EVENT_NOTIFY_CHANNEL) {
          this.notificationsReceived += 1;
          void this.triggerCatchUp();
        }
      });

      client.on('error', (err: unknown) => {
        this.listenConnected = false;
        this.lastError = sanitizeDatabaseErrorMessage(err, connStr);
        this.logger?.warn('pg_event_relay', 'pg_event_listener_error', {
          error: this.lastError
        });
        void this.teardownClientAndScheduleReconnect();
      });

      client.on('end', () => {
        if (!this.closed) {
          this.listenConnected = false;
          this.scheduleReconnect();
        }
      });

      await client.connect();
      await client.query(`LISTEN ${POSTGRES_EVENT_NOTIFY_CHANNEL}`);
      this.listenConnected = true;
      this.lastError = null;
      this.reconnectDelayMs = 150;
      await this.triggerCatchUp();
    } catch (err) {
      this.listenConnected = false;
      this.lastError = sanitizeDatabaseErrorMessage(err, connStr);
      this.logger?.warn('pg_event_relay', 'pg_event_listener_connect_failed', {
        error: this.lastError
      });
      if (client) {
        try {
          await client.end();
        } catch {
          // Ignore close error.
        }
      }
      if (this.client === client) {
        this.client = null;
      }
      this.scheduleReconnect();
    }
  }

  private async teardownClientAndScheduleReconnect(): Promise<void> {
    const client = this.client;
    this.client = null;
    if (client) {
      try {
        client.removeAllListeners?.();
      } catch {
        // Ignore cleanup failure.
      }
      try {
        await client.end();
      } catch {
        // Ignore close error.
      }
    }
    this.scheduleReconnect();
  }

  private scheduleReconnect(): void {
    if (this.closed || this.pgDb.isClosed || this.reconnectTimer) {
      return;
    }
    const delay = this.reconnectDelayMs;
    this.reconnectDelayMs = Math.min(5000, Math.round(this.reconnectDelayMs * 1.8));
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      void this.connectListenClient();
    }, delay);
    this.reconnectTimer.unref?.();
  }
}
