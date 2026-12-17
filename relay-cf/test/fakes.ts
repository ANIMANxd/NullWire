/**
 * Test doubles for the Workers runtime surface the relay uses:
 * WebSocketPair / WebSocket (hibernation), DurableObjectState storage
 * (SQLite via node:sqlite), alarms, and getWebSockets().
 */
import { createRequire } from 'node:module';

interface SqliteStatement {
  all(...params: unknown[]): Record<string, unknown>[];
  run(...params: unknown[]): unknown;
}
interface SqliteDatabase {
  prepare(sql: string): SqliteStatement;
  close(): void;
}
const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as {
  DatabaseSync: new (path: string) => SqliteDatabase;
};

export class FakeWebSocket {
  readonly sent: Uint8Array[] = [];
  closedWith: { code: number; reason: string } | null = null;
  readyState = 1; // OPEN
  tags: string[] = [];
  private attachment: unknown = null;

  send(data: Uint8Array | ArrayBuffer | string): void {
    if (this.closedWith !== null) throw new Error('websocket closed');
    if (typeof data === 'string') {
      this.sent.push(new TextEncoder().encode(data));
    } else if (data instanceof Uint8Array) {
      this.sent.push(data.slice());
    } else {
      this.sent.push(new Uint8Array(data).slice());
    }
  }

  close(code = 1000, reason = ''): void {
    if (this.closedWith !== null) return;
    this.closedWith = { code, reason };
    this.readyState = 3; // CLOSED
  }

  serializeAttachment(value: unknown): void {
    this.attachment = value;
  }

  deserializeAttachment(): unknown {
    return this.attachment;
  }

  /** All frames sent so far, decoded. */
  sentFrames(): Uint8Array[] {
    return [...this.sent];
  }

  clearSent(): void {
    this.sent.length = 0;
  }
}

export class FakeWebSocketPair {
  readonly 0: FakeWebSocket;
  readonly 1: FakeWebSocket;

  constructor() {
    this[0] = new FakeWebSocket();
    this[1] = new FakeWebSocket();
  }
}

function normalizeParams(params: unknown[]): unknown[] {
  return params.map((p) => {
    if (p instanceof Uint8Array) return Buffer.from(p.buffer, p.byteOffset, p.byteLength);
    if (p instanceof ArrayBuffer) return Buffer.from(new Uint8Array(p));
    return p;
  });
}

export class FakeSql {
  private readonly db: SqliteDatabase;
  readonly queries: string[] = [];

  constructor() {
    this.db = new DatabaseSync(':memory:');
  }

  exec(sql: string, ...params: unknown[]): { toArray(): Record<string, unknown>[] } {
    this.queries.push(sql);
    const stmt = this.db.prepare(sql);
    const normalized = normalizeParams(params);
    if (/^\s*(SELECT|WITH|PRAGMA|EXPLAIN)\b/i.test(sql)) {
      const rows = stmt.all(...normalized);
      return { toArray: () => rows };
    }
    stmt.run(...normalized);
    return { toArray: () => [] };
  }
}

export class FakeStorage {
  readonly sql = new FakeSql();
  alarmAt: number | null = null;

  transactionSync<T>(closure: () => T): T {
    this.sql.exec('BEGIN');
    try {
      const result = closure();
      this.sql.exec('COMMIT');
      return result;
    } catch (error) {
      try {
        this.sql.exec('ROLLBACK');
      } catch {
        // transaction already rolled back
      }
      throw error;
    }
  }

  async getAlarm(): Promise<number | null> {
    return this.alarmAt;
  }

  async setAlarm(time: number): Promise<void> {
    this.alarmAt = time;
  }

  async deleteAlarm(): Promise<void> {
    this.alarmAt = null;
  }
}

export class FakeCtx {
  readonly storage = new FakeStorage();
  readonly sockets = new Set<FakeWebSocket>();

  acceptWebSocket(ws: FakeWebSocket, tags: string[] = []): void {
    ws.tags = [...tags];
    this.sockets.add(ws);
  }

  getWebSockets(): FakeWebSocket[] {
    return [...this.sockets].filter((ws) => ws.closedWith === null);
  }

  /** Simulate a client disconnect (hibernation close removes the socket). */
  disconnect(ws: FakeWebSocket): void {
    this.sockets.delete(ws);
  }
}
