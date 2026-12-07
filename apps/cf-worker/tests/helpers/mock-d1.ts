import { Database } from 'bun:sqlite';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const MIGRATION_SQL_PATH = fileURLToPath(
  new URL('../../migrations/0001_init.sql', import.meta.url),
);
const MIGRATION_SQL = readFileSync(MIGRATION_SQL_PATH, 'utf8');

class MockD1PreparedStatement {
  readonly sql: string;
  readonly bindings: unknown[];
  private readonly sqlite: Database;

  constructor(sqlite: Database, sql: string, bindings: unknown[] = []) {
    this.sqlite = sqlite;
    this.sql = sql;
    this.bindings = bindings;
  }

  bind(...values: unknown[]): MockD1PreparedStatement {
    return new MockD1PreparedStatement(this.sqlite, this.sql, values);
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const stmt = this.sqlite.query(this.sql);
    const row = stmt.get(...(this.bindings as never[])) as Record<string, unknown> | null;
    if (!row) {
      return null;
    }
    if (colName !== undefined) {
      return (row[colName] as T) ?? null;
    }
    return row as T;
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    return this.read<T>();
  }

  private read<T>(): D1Result<T> {
    const stmt = this.sqlite.query(this.sql);
    const rows = stmt.all(...(this.bindings as never[])) as T[];
    return {
      results: rows,
      success: true,
      meta: {
        duration: 0,
        size_after: 0,
        rows_read: rows.length,
        rows_written: 0,
        last_row_id: 0,
        changed_db: false,
        changes: 0,
      },
    };
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    return this.execute<T>();
  }

  execute<T>(): D1Result<T> {
    const normalized = this.sql.trim().toUpperCase();
    if (normalized.startsWith('SELECT') || normalized.startsWith('WITH')) {
      return this.read<T>();
    }
    const stmt = this.sqlite.query(this.sql);
    if (normalized.includes(' RETURNING ')) {
      const rows = stmt.all(...(this.bindings as never[])) as T[];
      return {
        results: rows,
        success: true,
        meta: { duration: 0, size_after: 0, rows_read: 0, rows_written: rows.length,
          last_row_id: 0, changed_db: rows.length > 0, changes: rows.length },
      };
    }
    const info = stmt.run(...(this.bindings as never[]));
    return {
      results: [] as T[],
      success: true,
      meta: {
        duration: 0,
        size_after: 0,
        rows_read: 0,
        rows_written: info.changes,
        last_row_id: Number(info.lastInsertRowid ?? 0),
        changed_db: info.changes > 0,
        changes: info.changes,
      },
    };
  }

  async raw<T = unknown[]>(): Promise<T[]> {
    const stmt = this.sqlite.query(this.sql);
    return stmt.values(...(this.bindings as never[])) as unknown as T[];
  }
}

/**
 * 基于真实 SQLite (`bun:sqlite`) 的高保真 Cloudflare D1 内存适配器：
 * - 执行仓库真实 `migrations/0001_init.sql` 建表并开启外键约束
 * - 完整支持 `batch([...])` 单事务原子执行与失败自动回滚
 */
export class MockD1Database {
  readonly sqlite: Database;

  constructor() {
    this.sqlite = new Database(':memory:');
    this.sqlite.exec('PRAGMA foreign_keys = ON;');
    this.sqlite.exec(MIGRATION_SQL);
  }

  prepare(query: string): MockD1PreparedStatement {
    return new MockD1PreparedStatement(this.sqlite, query);
  }

  async batch<T = unknown>(statements: MockD1PreparedStatement[]): Promise<D1Result<T>[]> {
    const results: D1Result<T>[] = [];
    this.sqlite.exec('BEGIN IMMEDIATE;');
    try {
      for (const statement of statements) results.push(statement.execute<T>());
      this.sqlite.exec('COMMIT;');
      return results;
    } catch (err) {
      this.sqlite.exec('ROLLBACK;');
      throw err;
    }
  }

  async exec(query: string): Promise<D1ExecResult> {
    this.sqlite.exec(query);
    return { count: 1, duration: 0 };
  }

  async dump(): Promise<ArrayBuffer> {
    return new ArrayBuffer(0);
  }

  close(): void {
    this.sqlite.close();
  }
}

export function createMockD1(): { db: D1Database; raw: MockD1Database } {
  const raw = new MockD1Database();
  return {
    db: raw as unknown as D1Database,
    raw,
  };
}
