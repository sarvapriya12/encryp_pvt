// Pure functions of the feedback Worker: validation, proof of work, receipts,
// the hourly source hash and date arithmetic. No I/O, no global state, no
// logging. Everything here is covered by test/logic.test.ts under plain Node.
//
// Keep MAX_COMMENT_CHARS, MAX_BODY_BYTES and the proof-of-work format in step
// with internal/feedback (payload.go, pow.go); a shared test vector enforces it.

export const MAX_BODY_BYTES = 8 * 1024;
export const MAX_COMMENT_CHARS = 1000;
export const RATINGS = ["good", "okay", "bad"] as const;
export type Rating = (typeof RATINGS)[number];

export interface Review {
  rating: Rating;
  comment: string | null;
}

export type Parsed = { ok: true; review: Review } | { ok: false; error: string };

const encoder = new TextEncoder();

export function toHex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  return toHex(await sha256(data));
}

/** application/json with an optional charset=utf-8 parameter, nothing else. */
export function isJsonContentType(value: string | null): boolean {
  if (value === null) return false;
  const m = /^\s*application\/json\s*(?:;\s*charset\s*=\s*"?utf-8"?\s*)?$/i.exec(value);
  return m !== null;
}

/** Number of Unicode code points (not UTF-16 units, not bytes). */
export function codePointLength(s: string): number {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

function isWellFormed(s: string): boolean {
  const f = (s as unknown as { isWellFormed?: () => boolean }).isWellFormed;
  if (typeof f === "function") return f.call(s);
  // Fallback: a lone surrogate makes encodeURIComponent throw.
  try {
    encodeURIComponent(s);
    return true;
  } catch {
    return false;
  }
}

/**
 * Parse and validate a request body. Accepts exactly {"rating": ..., "comment"?: ...}.
 * Unknown fields are rejected so nothing else can ever be stored.
 */
export function parseReview(text: string): Parsed {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return { ok: false, error: "invalid_json" };
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) return { ok: false, error: "invalid_json" };
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) {
    if (k !== "rating" && k !== "comment") return { ok: false, error: "unknown_field" };
  }
  if (typeof o.rating !== "string" || !(RATINGS as readonly string[]).includes(o.rating)) {
    return { ok: false, error: "invalid_rating" };
  }
  let comment: string | null = null;
  if (o.comment !== undefined) {
    if (typeof o.comment !== "string") return { ok: false, error: "invalid_comment" };
    if (!isWellFormed(o.comment)) return { ok: false, error: "invalid_comment" };
    if (codePointLength(o.comment) > MAX_COMMENT_CHARS) return { ok: false, error: "comment_too_long" };
    // Control characters other than newline and tab are refused (as in the CLI).
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(o.comment)) return { ok: false, error: "invalid_comment" };
    comment = o.comment.trim() === "" ? null : o.comment;
  }
  return { ok: true, review: { rating: o.rating as Rating, comment } };
}

// ---- proof of work --------------------------------------------------------
// X-Encryp-PoW: 1:<bits>:<unix-seconds>:<nonce>
// valid when SHA-256("encryp-feedback-pow-v1\n" + ts + "\n" + hex(sha256(body)) + "\n" + nonce)
// has at least <bits> leading zero bits, <bits> >= the server minimum, and ts is
// within the allowed clock skew. Mirrors internal/feedback/pow.go.

export const POW_DOMAIN = "encryp-feedback-pow-v1\n";
export const POW_SKEW_SECONDS = 600;

export function leadingZeroBits(bytes: Uint8Array): number {
  let n = 0;
  for (const b of bytes) {
    if (b === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(b) - 24;
  }
  return n;
}

export type PowResult =
  | { ok: true }
  | { ok: false; error: "pow_missing" | "pow_malformed" | "pow_stale" | "pow_invalid" }
  | { ok: false; error: "pow_too_easy"; minBits: number };

export async function verifyPow(
  header: string | null,
  body: Uint8Array,
  nowSeconds: number,
  minBits: number,
  skewSeconds: number = POW_SKEW_SECONDS,
): Promise<PowResult> {
  if (header === null || header === "") return { ok: false, error: "pow_missing" };
  const m = /^1:(\d{1,2}):(\d{1,12}):(\d{1,20})$/.exec(header);
  if (m === null) return { ok: false, error: "pow_malformed" };
  const bits = Number(m[1]);
  const ts = Number(m[2]);
  const nonce = m[3];
  if (bits < minBits) return { ok: false, error: "pow_too_easy", minBits };
  if (Math.abs(nowSeconds - ts) > skewSeconds) return { ok: false, error: "pow_stale" };
  const bodyHash = await sha256Hex(body);
  const digest = await sha256(`${POW_DOMAIN}${ts}\n${bodyHash}\n${nonce}`);
  if (leadingZeroBits(digest) < bits) return { ok: false, error: "pow_invalid" };
  return { ok: true };
}

// ---- receipts -------------------------------------------------------------

const RECEIPT_RE = /^[0-9a-f]{32}$/;

export function isReceipt(s: string): boolean {
  return RECEIPT_RE.test(s);
}

/** 128 random bits as 32 lower-case hex characters. */
export function newReceipt(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return toHex(b);
}

/** Only this hash is stored, so a copy of the database cannot delete reviews. */
export function receiptHash(receipt: string): Promise<string> {
  return sha256Hex(`encryp-feedback-receipt-v1\n${receipt}`);
}

// ---- per-source rate limit key --------------------------------------------

/** IPv4 as is; IPv6 reduced to its /64 so one household cannot take 2^64 identities. */
export function normalizeSource(ip: string): string {
  const s = ip.trim().toLowerCase();
  if (!s.includes(":")) return s;
  const zone = s.indexOf("%");
  const addr = zone >= 0 ? s.slice(0, zone) : s;
  const sides = addr.split("::");
  if (sides.length > 2) return s;
  const head = sides[0] === "" ? [] : sides[0].split(":");
  const tail = sides.length === 2 && sides[1] !== "" ? sides[1].split(":") : [];
  let groups: string[];
  if (sides.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return s;
    groups = [...head, ...Array<string>(fill).fill("0"), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return s;
  return groups
    .slice(0, 4)
    .map((g) => g.padStart(4, "0"))
    .join(":");
}

export const SECONDS_PER_HOUR = 3600;

export function hourWindow(nowSeconds: number): number {
  return Math.floor(nowSeconds / SECONDS_PER_HOUR);
}

/**
 * Short-lived hash of the source: HMAC-SHA-256 keyed with the secret and the
 * hour number, truncated to 128 bits. It changes every hour, so it cannot be
 * linked across hours, and it is deleted after about two hours.
 */
export async function sourceBucket(secret: string, window: number, ip: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(`encryp-feedback-rate-v1|${secret}|${window}`),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(normalizeSource(ip))));
  return toHex(mac.slice(0, 16));
}

// ---- dates ----------------------------------------------------------------

/** UTC day as YYYY-MM-DD. */
export function utcDay(nowSeconds: number): string {
  return new Date(nowSeconds * 1000).toISOString().slice(0, 10);
}

/** Reviews with created_day before this day are past the 12-month retention. */
export function retentionCutoffDay(nowSeconds: number): string {
  const d = new Date(nowSeconds * 1000);
  const y = d.getUTCFullYear() - 1;
  const m = d.getUTCMonth();
  // Clamp 29 February to the last day of the same month a year earlier.
  const last = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
  return new Date(Date.UTC(y, m, Math.min(d.getUTCDate(), last))).toISOString().slice(0, 10);
}

export function parseIntVar(value: string | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined || !/^\d+$/.test(value)) return fallback;
  return Math.min(max, Math.max(min, Number(value)));
}
