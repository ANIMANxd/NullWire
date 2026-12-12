/**
 * Raw record backends for the vault database (db.ts).
 *
 * Backends persist only JSON-safe records (`RawRecord`: strings, numbers,
 * booleans, null) keyed by (table, key). All encryption happens in db.ts
 * above this layer, so raw storage — whichever backend is active — never
 * contains plaintext message/contact content.
 *
 * Selection order (see `resolveBackend` in db.ts):
 *  1. SQLite-WASM with the `opfs-sahpool` VFS (OPFS-backed `.db` file,
 *     no COOP/COEP headers required) — browsers/workers with OPFS.
 *  2. IndexedDB object stores — browsers without usable OPFS/SQLite.
 *  3. In-memory — Node/Vitest and last-resort environments. Data lives
 *     for the lifetime of the backend instance (reopening with the same
 *     instance simulates an app restart in tests).
 */

export type RawValue = string | number | boolean | null;
export type RawRecord = Record<string, RawValue>;

export interface RawBackend {
  readonly kind: 'sqlite-opfs' | 'indexeddb' | 'memory';
  init(tables: readonly string[], schemaSql?: string): Promise<void>;
  get(table: string, key: string): Promise<RawRecord | null>;
  put(table: string, key: string, record: RawRecord): Promise<void>;
  delete(table: string, key: string): Promise<void>;
  scan(table: string): Promise<Array<{ key: string; record: RawRecord }>>;
  /** Full textual dump of persisted bytes (plaintext-leak audits/tests). */
  rawDump(): Promise<string>;
  close(): Promise<void>;
}

function cloneRecord(record: RawRecord): RawRecord {
  return JSON.parse(JSON.stringify(record)) as RawRecord;
}

const TABLE_NAME = /^[a-z_][a-z0-9_]*$/;

function assertTableName(table: string): void {
  if (!TABLE_NAME.test(table)) {
    throw new Error('invalid storage table name');
  }
}

// --- in-memory backend -------------------------------------------------------

export class MemoryBackend implements RawBackend {
  readonly kind = 'memory' as const;
  private tables = new Map<string, Map<string, RawRecord>>();

  async init(tables: readonly string[]): Promise<void> {
    for (const table of tables) {
      assertTableName(table);
      if (!this.tables.has(table)) {
        this.tables.set(table, new Map());
      }
    }
  }

  private table(name: string): Map<string, RawRecord> {
    assertTableName(name);
    let found = this.tables.get(name);
    if (found === undefined) {
      found = new Map();
      this.tables.set(name, found);
    }
    return found;
  }

  async get(table: string, key: string): Promise<RawRecord | null> {
    const record = this.table(table).get(key);
    return record === undefined ? null : cloneRecord(record);
  }

  async put(table: string, key: string, record: RawRecord): Promise<void> {
    this.table(table).set(key, cloneRecord(record));
  }

  async delete(table: string, key: string): Promise<void> {
    this.table(table).delete(key);
  }

  async scan(table: string): Promise<Array<{ key: string; record: RawRecord }>> {
    return Array.from(this.table(table).entries()).map(([key, record]) => ({
      key,
      record: cloneRecord(record),
    }));
  }

  async rawDump(): Promise<string> {
    const parts: string[] = [];
    for (const [table, rows] of this.tables) {
      for (const [key, record] of rows) {
        parts.push(`${table}\u0000${key}\u0000${JSON.stringify(record)}`);
      }
    }
    return parts.join('\n');
  }

  async close(): Promise<void> {
    // In-memory data intentionally survives close() so tests can model
    // restart persistence by reopening with the same backend instance.
  }
}

// --- IndexedDB backend -----------------------------------------------------------

function idbRequest<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(new Error('indexeddb: request failed'));
  });
}

function idbTransactionDone(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(new Error('indexeddb: transaction failed'));
    transaction.onabort = () => reject(new Error('indexeddb: transaction aborted'));
  });
}

export class IdbBackend implements RawBackend {
  readonly kind = 'indexeddb' as const;
  private dbName: string;
  private dbPromise: Promise<IDBDatabase> | null = null;
  private tables: readonly string[] = [];

  constructor(dbName = 'nullwire-vault-db') {
    this.dbName = dbName;
  }

  private open(tables: readonly string[]): Promise<IDBDatabase> {
    if (this.dbPromise === null) {
      this.tables = tables;
      const dbName = this.dbName;
      this.dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
        const request = indexedDB.open(dbName, 1);
        request.onupgradeneeded = () => {
          const db = request.result;
          for (const table of tables) {
            assertTableName(table);
            if (!db.objectStoreNames.contains(table)) {
              db.createObjectStore(table, { keyPath: 'key' });
            }
          }
        };
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(new Error('indexeddb: open failed'));
      });
    }
    return this.dbPromise;
  }

  async init(tables: readonly string[]): Promise<void> {
    await this.open(tables);
  }

  private async store(table: string, mode: IDBTransactionMode): Promise<{ db: IDBDatabase; store: IDBObjectStore; tx: IDBTransaction }> {
    assertTableName(table);
    const db = await this.open(this.tables.length > 0 ? this.tables : [table]);
    const tx = db.transaction(table, mode);
    return { db, store: tx.objectStore(table), tx };
  }

  async get(table: string, key: string): Promise<RawRecord | null> {
    const { store } = await this.store(table, 'readonly');
    const value = (await idbRequest(store.get(key))) as { key: string; record: RawRecord } | undefined;
    return value === undefined ? null : cloneRecord(value.record);
  }

  async put(table: string, key: string, record: RawRecord): Promise<void> {
    const { store, tx } = await this.store(table, 'readwrite');
    store.put({ key, record: cloneRecord(record) });
    await idbTransactionDone(tx);
  }

  async delete(table: string, key: string): Promise<void> {
    const { store, tx } = await this.store(table, 'readwrite');
    store.delete(key);
    await idbTransactionDone(tx);
  }

  async scan(table: string): Promise<Array<{ key: string; record: RawRecord }>> {
    const { store } = await this.store(table, 'readonly');
    const values = (await idbRequest(store.getAll())) as Array<{ key: string; record: RawRecord }>;
    return values.map((value) => ({ key: value.key, record: cloneRecord(value.record) }));
  }

  async rawDump(): Promise<string> {
    const db = await this.open(this.tables);
    const parts: string[] = [];
    for (const table of this.tables) {
      const tx = db.transaction(table, 'readonly');
      const values = (await idbRequest(tx.objectStore(table).getAll())) as Array<{ key: string; record: RawRecord }>;
      for (const value of values) {
        parts.push(`${table}\u0000${value.key}\u0000${JSON.stringify(value.record)}`);
      }
    }
    return parts.join('\n');
  }

  async close(): Promise<void> {
    if (this.dbPromise !== null) {
      const db = await this.dbPromise;
      db.close();
      this.dbPromise = null;
    }
  }
}

// --- SQLite-WASM (opfs-sahpool) backend -------------------------------------------

interface SqliteExecRow {
  record?: unknown;
  key?: unknown;
  tablename?: unknown;
}

interface SqliteDbHandle {
  exec: (opts: unknown) => unknown;
  close: () => unknown;
}

/**
 * SQLite-WASM backend persisted through the `opfs-sahpool` VFS (no
 * COOP/COEP requirement, Safari 16.4+ compatible), per AGENTS.md §1.5.
 * Records live in a generic `kv_store` table; the domain schema DDL from
 * db.ts is executed on init so the database file carries the full named
 * schema + indexes alongside. Only attempted where OPFS + a worker
 * context make SAHPool available — db.ts catches any failure and falls
 * back to IndexedDB.
 */
export class SqliteOpfsBackend implements RawBackend {
  readonly kind = 'sqlite-opfs' as const;
  private db: SqliteDbHandle | null = null;
  private filename: string;

  constructor(filename = '/nullwire.db') {
    this.filename = filename;
  }

  async init(_tables: readonly string[], schemaSql?: string): Promise<void> {
    if (this.db !== null) {
      return;
    }
    const mod = await import('@sqlite.org/sqlite-wasm');
    const initSqlite3 = mod.default;
    const sqlite3 = await initSqlite3();
    if (typeof sqlite3.installOpfsSAHPoolVfs !== 'function') {
      throw new Error('sqlite: opfs-sahpool VFS unavailable');
    }
    const sahPool = await sqlite3.installOpfsSAHPoolVfs({
      name: 'opfs-sahpool',
      directory: 'nullwire-sahpool',
    });
    const DbClass = sahPool.OpfsSAHPoolDb;
    const db = new DbClass(this.filename) as unknown as SqliteDbHandle;
    this.db = db;
    db.exec(
      'CREATE TABLE IF NOT EXISTS kv_store (table_name TEXT NOT NULL, key TEXT NOT NULL, record TEXT NOT NULL, PRIMARY KEY (table_name, key))',
    );
    if (schemaSql !== undefined && schemaSql.trim() !== '') {
      db.exec(schemaSql);
    }
  }

  private requireDb(): NonNullable<SqliteOpfsBackend['db']> {
    if (this.db === null) {
      throw new Error('sqlite: backend not initialized');
    }
    return this.db;
  }

  async get(table: string, key: string): Promise<RawRecord | null> {
    assertTableName(table);
    const db = this.requireDb();
    const rows: SqliteExecRow[] = [];
    db.exec({
      sql: 'SELECT record AS record FROM kv_store WHERE table_name = ? AND key = ?',
      bind: [table, key],
      rowMode: 'object',
      resultRows: rows,
      returnValue: 'resultRows',
    });
    const first = rows[0];
    if (first === undefined || typeof first.record !== 'string') {
      return null;
    }
    return JSON.parse(first.record) as RawRecord;
  }

  async put(table: string, key: string, record: RawRecord): Promise<void> {
    assertTableName(table);
    this.requireDb().exec({
      sql: 'INSERT OR REPLACE INTO kv_store (table_name, key, record) VALUES (?, ?, ?)',
      bind: [table, key, JSON.stringify(record)],
    });
  }

  async delete(table: string, key: string): Promise<void> {
    assertTableName(table);
    this.requireDb().exec({
      sql: 'DELETE FROM kv_store WHERE table_name = ? AND key = ?',
      bind: [table, key],
    });
  }

  async scan(table: string): Promise<Array<{ key: string; record: RawRecord }>> {
    assertTableName(table);
    const rows: SqliteExecRow[] = [];
    this.requireDb().exec({
      sql: 'SELECT key AS key, record AS record FROM kv_store WHERE table_name = ? ORDER BY key',
      bind: [table],
      rowMode: 'object',
      resultRows: rows,
      returnValue: 'resultRows',
    });
    return rows.map((row) => ({
      key: String(row.key),
      record: JSON.parse(String(row.record)) as RawRecord,
    }));
  }

  async rawDump(): Promise<string> {
    const rows: SqliteExecRow[] = [];
    this.requireDb().exec({
      sql: 'SELECT table_name AS tablename, key AS key, record AS record FROM kv_store ORDER BY table_name, key',
      rowMode: 'object',
      resultRows: rows,
      returnValue: 'resultRows',
    });
    return rows
      .map((row) => `${String(row.tablename)}\u0000${String(row.key)}\u0000${String(row.record)}`)
      .join('\n');
  }

  async close(): Promise<void> {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }
}
