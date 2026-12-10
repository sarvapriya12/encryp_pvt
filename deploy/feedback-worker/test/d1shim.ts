// A small stand-in for Cloudflare's D1 binding, backed by node:sqlite (D1 is
// SQLite). It lets the real SQL in src/store.ts and schema.sql run under plain
// Node. It is not D1: transaction and error behaviour follow the documented
// batch() contract (all statements commit together or none do), nothing more.

import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import type { D1Like, D1PreparedStatement, D1Result } from "../src/types.ts";

type Bind = Array<string | number | null>;

class Stmt implements D1PreparedStatement {
  readonly db: DatabaseSync;
  readonly sql: string;
  values: Bind = [];

  constructor(db: DatabaseSync, sql: string) {
    this.db = db;
    this.sql = sql;
  }

  bind(...values: unknown[]): D1PreparedStatement {
    const s = new Stmt(this.db, this.sql);
    s.values = values as Bind;
    return s;
  }

  async run(): Promise<D1Result> {
    const r = this.db.prepare(this.sql).run(...this.values);
    return { success: true, meta: { changes: Number(r.changes) } };
  }

  async first<T = unknown>(): Promise<T | null> {
    return (this.db.prepare(this.sql).get(...this.values) as T | undefined) ?? null;
  }

  async all<T = unknown>(): Promise<D1Result & { results: T[] }> {
    const results = this.db.prepare(this.sql).all(...this.values) as T[];
    return { success: true, meta: {}, results };
  }
}

export interface TestDb extends D1Like {
  raw: DatabaseSync;
  /** Every row of every table, as one JSON string, for "does it contain X" checks. */
  dump(): string;
}

export function makeDb(): TestDb {
  const raw = new DatabaseSync(":memory:");
  raw.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
  return {
    raw,
    prepare: (q: string) => new Stmt(raw, q),
    async batch(statements: D1PreparedStatement[]): Promise<D1Result[]> {
      raw.exec("BEGIN");
      try {
        const out: D1Result[] = [];
        for (const s of statements) out.push(await s.run());
        raw.exec("COMMIT");
        return out;
      } catch (e) {
        raw.exec("ROLLBACK");
        throw e;
      }
    },
    dump(): string {
      const tables = raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[];
      const all: Record<string, unknown[]> = {};
      for (const t of tables) all[t.name] = raw.prepare(`SELECT * FROM ${t.name}`).all();
      return JSON.stringify(all);
    },
  };
}
