import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  parsePersistedGateState,
  type GatePersistedState,
  type GateStateStore,
} from '../core';

/**
 * OS-kernel-locked persistent state store backed by Node's built-in `node:sqlite`
 * (`DatabaseSync`, WAL mode, `busy_timeout = 5000`, `BEGIN IMMEDIATE`).
 *
 * Eliminates userspace lockfile TOCTOU races, stale `.lock` recovery after SIGKILL,
 * and `ENAMETOOLONG` candidate filenames: the OS kernel enforces strict cross-process
 * mutual exclusion and automatically releases locks on process termination.
 */
export class FileGateStateStore implements GateStateStore {
  private readonly dbPath: string;

  constructor(filePath: string) {
    this.dbPath = filePath;
  }

  private openDb(): DatabaseSync {
    mkdirSync(dirname(this.dbPath), { recursive: true });
    const db = new DatabaseSync(this.dbPath);
    db.exec('PRAGMA busy_timeout = 5000;');
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec(`
      CREATE TABLE IF NOT EXISTS gate_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        payload TEXT NOT NULL
      );
    `);
    return db;
  }

  private readRow(db: DatabaseSync): GatePersistedState {
    const row = db.prepare('SELECT payload FROM gate_state WHERE id = 1').get() as
      | { payload?: unknown }
      | undefined;
    if (!row) {
      return parsePersistedGateState(
        { schemaVersion: '1.0.0', lifecycle: {}, reservedInvoices: {} },
        this.dbPath,
      );
    }
    if (typeof row.payload !== 'string') {
      throw new Error(`Corrupt gate state (${this.dbPath}): payload column must be text.`);
    }
    return parsePersistedGateState(JSON.parse(row.payload) as unknown, this.dbPath);
  }

  public load(): GatePersistedState {
    const db = this.openDb();
    try {
      return this.readRow(db);
    } finally {
      db.close();
    }
  }

  public mutate<T>(fn: (disk: GatePersistedState) => { nextState?: GatePersistedState; result: T }): T {
    const db = this.openDb();
    try {
      db.exec('BEGIN IMMEDIATE;');
      try {
        const disk = this.readRow(db);
        const { nextState, result } = fn(disk);
        if (nextState) {
          const validated = parsePersistedGateState(nextState, this.dbPath);
          db.prepare(
            `INSERT INTO gate_state (id, payload) VALUES (1, ?)
             ON CONFLICT(id) DO UPDATE SET payload = excluded.payload`,
          ).run(JSON.stringify(validated));
        }
        db.exec('COMMIT;');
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
