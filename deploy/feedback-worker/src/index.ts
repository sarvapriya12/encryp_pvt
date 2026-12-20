// encrypp-inv feedback Worker.
//
//   POST   /v1/feedback            {"rating":"good|okay|bad","comment":"..."}  -> 201 {"receipt":"<32 hex>"}
//   DELETE /v1/feedback/<receipt>                                              -> 200 {"deleted":true} | 404
//
// There is no endpoint that reads reviews. The maintainer reads them with
// `wrangler d1 execute` or the Cloudflare dashboard, behind their own
// (two-factor) account.
//
// Privacy rules enforced here and by test/privacy.test.ts:
//   * no console.* anywhere (Workers Logs are also disabled in wrangler.toml);
//   * the connecting address is read once, turned into a one-hour HMAC and
//     dropped; it is never stored, logged or returned;
//   * request.cf, user agent and other headers are never read.

import type { Env } from "./types.ts";
import {
  MAX_BODY_BYTES,
  hourWindow,
  isJsonContentType,
  isReceipt,
  newReceipt,
  parseIntVar,
  parseReview,
  receiptHash,
  sourceBucket,
  utcDay,
  verifyPow,
} from "./logic.ts";
import { D1Store } from "./store.ts";
import type { Store } from "./store.ts";

const JSON_HEADERS = {
  "content-type": "application/json",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
};

function reply(status: number, body: Record<string, unknown>, extra?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...JSON_HEADERS, ...extra } });
}

const err = (status: number, code: string, extra?: Record<string, unknown>, headers?: Record<string, string>) =>
  reply(status, { error: code, ...extra }, headers);

/** Reads at most max bytes of the body; returns null if it is larger. */
async function readCapped(request: Request, max: number): Promise<Uint8Array | null> {
  const declared = request.headers.get("content-length");
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > max) return null;
  if (request.body === null) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export interface Limits {
  dailyCap: number;
  perHour: number;
  minPowBits: number;
}

export function limitsFrom(env: Env): Limits {
  return {
    dailyCap: parseIntVar(env.DAILY_CAP, 300, 1, 5000),
    perHour: parseIntVar(env.RATE_LIMIT_PER_HOUR, 5, 1, 100),
    minPowBits: parseIntVar(env.MIN_POW_BITS, 20, 8, 26),
  };
}

/** Handles one request. Pure with respect to its arguments: store and clock are injected. */
export async function handle(request: Request, env: Env, store: Store, nowSeconds: number): Promise<Response> {
  const url = new URL(request.url);
  const limits = limitsFrom(env);

  if (url.pathname === "/v1/feedback") {
    if (request.method !== "POST") return err(405, "method_not_allowed", undefined, { allow: "POST" });
    return submit(request, env, store, nowSeconds, limits);
  }
  const m = /^\/v1\/feedback\/([^/]+)$/.exec(url.pathname);
  if (m !== null) {
    if (request.method !== "DELETE") return err(405, "method_not_allowed", undefined, { allow: "DELETE" });
    if (!isReceipt(m[1])) return err(400, "invalid_receipt");
    const removed = await store.deleteByReceiptHash(await receiptHash(m[1]));
    return removed ? reply(200, { deleted: true }) : err(404, "not_found");
  }
  return err(404, "not_found");
}

async function submit(request: Request, env: Env, store: Store, now: number, limits: Limits): Promise<Response> {
  if (!isJsonContentType(request.headers.get("content-type"))) return err(415, "unsupported_media_type");

  const body = await readCapped(request, MAX_BODY_BYTES);
  if (body === null) return err(413, "body_too_large");

  const pow = await verifyPow(request.headers.get("x-encryp-pow"), body, now, limits.minPowBits);
  if (!pow.ok) {
    return pow.error === "pow_too_easy"
      ? err(400, "pow_too_easy", { min_bits: pow.minBits })
      : err(400, pow.error);
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return err(400, "invalid_json");
  }
  const parsed = parseReview(text);
  if (!parsed.ok) return err(400, parsed.error);

  // The address exists only in this expression: it is hashed with an hourly key
  // and not kept. A missing header (never the case behind Cloudflare) shares
  // one bucket, which is the strictest outcome.
  const bucket = await sourceBucket(env.RATE_SECRET, hourWindow(now), request.headers.get("cf-connecting-ip") ?? "unknown");
  if (!(await store.bumpSource(bucket, hourWindow(now), limits.perHour))) {
    return err(429, "rate_limited", undefined, { "retry-after": "3600" });
  }
  const day = utcDay(now);
  if (!(await store.bumpDaily(day, limits.dailyCap))) {
    return err(503, "daily_cap_reached", undefined, { "retry-after": "3600" });
  }

  const receipt = newReceipt();
  await store.insertReview({
    receiptHash: await receiptHash(receipt),
    day,
    rating: parsed.review.rating,
    comment: parsed.review.comment,
  });
  return reply(201, { receipt });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await handle(request, env, new D1Store(env.DB), Math.floor(Date.now() / 1000));
    } catch {
      // No details, no logging: a failure must not echo or record request data.
      return err(500, "internal");
    }
  },

  /** Daily cron: delete reviews past 12 months and the short-lived rate rows. */
  async scheduled(_controller: unknown, env: Env): Promise<void> {
    await new D1Store(env.DB).purge(Math.floor(Date.now() / 1000));
  },
};
