// Minimal structural types for the parts of the Workers runtime we use.
// Keeping them local lets the pure logic run (and be tested) under plain Node
// without @cloudflare/workers-types. The real D1Database satisfies D1Like.

export interface D1Result {
  success: boolean;
  meta: { changes?: number };
  results?: unknown[];
}

export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  run(): Promise<D1Result>;
  first<T = unknown>(): Promise<T | null>;
  all<T = unknown>(): Promise<D1Result & { results: T[] }>;
}

export interface D1Like {
  prepare(query: string): D1PreparedStatement;
  batch(statements: D1PreparedStatement[]): Promise<D1Result[]>;
}

export interface Env {
  DB: D1Like;
  /** Secret. Key material for the hourly source hash. Set with `wrangler secret put RATE_SECRET`. */
  RATE_SECRET: string;
  /** Optional, plain variables from wrangler.toml. */
  DAILY_CAP?: string;
  RATE_LIMIT_PER_HOUR?: string;
  MIN_POW_BITS?: string;
}
