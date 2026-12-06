import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, linkSync, mkdirSync, statSync, unlinkSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  parsePersistedGateState,
  type GatePersistedState,
  type GateStateStore,
} from '../core';

const INITIAL_EMPTY_STATE_JSON = JSON.stringify({
  schemaVersion: '1.0.0',
  lifecycle: {},
  reservedInvoices: {},
});

function isSqliteBusyError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /database is locked|SQLITE_BUSY/i.test(msg);
}

function tightenPermissions(dbPath: string): void {
  chmodSync(dbPath, 0o600);
  for (const sidecar of [`${dbPath}-wal`, `${dbPath}-shm`]) {
    try {
      chmodSync(sidecar, 0o600);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }
  }
}

/**
 * OS-kernel-locked persistent state store backed by Node's built-in `node:sqlite`
 * (`DatabaseSync`, WAL mode, `busy_timeout = 5000`, `BEGIN IMMEDIATE`).
 *
 * - Atomically initializes a brand-new DB via a short temp file + `linkSync` so concurrent
 *   cold-starts never expose a 0-byte or schema-less file on disk and never overwrite existing state.
 * - Fails closed on zero-byte truncated DB files, existing DBs missing `gate_state` / row `id = 1`,
 *   or permission tightening failures (`chmod 0600`).
 * - Always closes the SQLite handle and cleans up temp init files on error.
 * - Retries transient `SQLITE_BUSY` during concurrent WAL promotion up to 5s.
 */
export class FileGateStateStore implements GateStateStore {
  private readonly dbPath: string;

  constructor(filePath: string) {
    this.dbPath = filePath;
  }

  private bootstrapIfMissing(): void {
    const dir = dirname(this.dbPath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (existsSync(this.dbPath)) {
      return;
    }

    const tmpPath = join(dir, `.oz-init-${process.pid}-${randomBytes(4).toString('hex')}.db`);
    try {
      const tmpDb = new DatabaseSync(tmpPath);
      try {
        tmpDb.exec(`
          CREATE TABLE gate_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            payload TEXT NOT NULL
          );
        `);
        tmpDb.prepare('INSERT INTO gate_state (id, payload) VALUES (1, ?)').run(INITIAL_EMPTY_STATE_JSON);
      } finally {
        tmpDb.close();
      }

      chmodSync(tmpPath, 0o600);
      try {
        linkSync(tmpPath, this.dbPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST') {
          throw err;
        }
      }
    } finally {
      for (const cleanupPath of [tmpPath, `${tmpPath}-journal`, `${tmpPath}-wal`, `${tmpPath}-shm`]) {
        try {
          unlinkSync(cleanupPath);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
            // Best-effort temp cleanup; do not mask original error
          }
        }
      }
    }
  }

  private openDb(): DatabaseSync {
    this.bootstrapIfMissing();
    const size = statSync(this.dbPath).size;
    if (size === 0) {
      throw new Error(`Corrupt gate state (${this.dbPath}): zero-byte SQLite file.`);
    }

    const deadline = Date.now() + 5_000;
    while (true) {
      const db = new DatabaseSync(this.dbPath);
      try {
        db.exec('PRAGMA busy_timeout = 5000;');
        db.exec('PRAGMA journal_mode = WAL;');
        tightenPermissions(this.dbPath);
        return db;
      } catch (err) {
        try {
          db.close();
        } catch {
          // ignore close error
        }
        if (isSqliteBusyError(err) && Date.now() < deadline) {
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
          continue;
        }
        throw err;
      }
    }
  }

  private readExistingRow(db: DatabaseSync): GatePersistedState {
    const row = db.prepare('SELECT payload FROM gate_state WHERE id = 1').get() as
      | { payload?: unknown }
      | undefined;
    if (!row || typeof row.payload !== 'string') {
      throw new Error(`Corrupt gate state (${this.dbPath}): missing required singleton state row (id=1).`);
    }
    return parsePersistedGateState(JSON.parse(row.payload) as unknown, this.dbPath);
  }

  public load(): GatePersistedState {
    const db = this.openDb();
    try {
      const state = this.readExistingRow(db);
      tightenPermissions(this.dbPath);
      return state;
    } finally {
      db.close();
    }
  }

  public mutate<T>(fn: (disk: GatePersistedState) => { nextState?: GatePersistedState; result: T }): T {
    const db = this.openDb();
    try {
      db.exec('BEGIN IMMEDIATE;');
      try {
        const disk = this.readExistingRow(db);
        const { nextState, result } = fn(disk);
        if (nextState) {
          const validated = parsePersistedGateState(nextState, this.dbPath);
          db.prepare('UPDATE gate_state SET payload = ? WHERE id = 1').run(JSON.stringify(validated));
        }
        db.exec('COMMIT;');
        tightenPermissions(this.dbPath);
        return result;
      } catch (err) {
        try {
          db.exec('ROLLBACK;');
        } catch {
          // ignore if transaction already rolled back
        }
        throw err;
      }
    } finally {
      db.close();
    }
  }
}
