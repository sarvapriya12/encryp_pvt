import test from "node:test";
import assert from "node:assert/strict";
import { handle } from "../src/index.ts";
import { D1Store } from "../src/store.ts";
import { sha256, sha256Hex, leadingZeroBits, receiptHash, POW_DOMAIN } from "../src/logic.ts";
import type { Env } from "../src/types.ts";
import { makeDb } from "./d1shim.ts";
import type { TestDb } from "./d1shim.ts";

const NOW = Date.UTC(2026, 11, 9, 12) / 1000;
const IP = "203.0.113.77";
const BITS = 8; // test difficulty (the Worker minimum allowed); production default is 20

async function solve(body: string, ts = NOW, bits = BITS): Promise<string> {
  const h = await sha256Hex(new TextEncoder().encode(body));
  for (let n = 0; ; n++) {
    if (leadingZeroBits(await sha256(`${POW_DOMAIN}${ts}\n${h}\n${n}`)) >= bits) return `1:${bits}:${ts}:${n}`;
  }
}

function setup(vars: Partial<Env> = {}) {
  const db = makeDb();
  const env: Env = { DB: db, RATE_SECRET: "test-secret", MIN_POW_BITS: String(BITS), ...vars };
  const call = (req: Request, now = NOW) => handle(req, env, new D1Store(db), now);
  return { db, env, call };
}

async function post(
  call: (r: Request, n?: number) => Promise<Response>,
  body: string,
  opts: { ip?: string; pow?: string | null; type?: string | null; now?: number } = {},
) {
  const headers: Record<string, string> = { "cf-connecting-ip": opts.ip ?? IP };
  if (opts.type !== null) headers["content-type"] = opts.type ?? "application/json";
  const pow = opts.pow === undefined ? await solve(body, opts.now ?? NOW) : opts.pow;
  if (pow !== null) headers["x-encryp-pow"] = pow;
  return call(new Request("https://f.example/v1/feedback", { method: "POST", headers, body }), opts.now ?? NOW);
}

const count = (db: TestDb, table: string) =>
  (db.raw.prepare(`SELECT count(*) AS c FROM ${table}`).get() as { c: number }).c;

test("accepts a valid review, returns a receipt, stores only the hash", async () => {
  const { db, call } = setup();
  const body = '{"rating":"okay","comment":"works, a bit slow"}';
  const res = await post(call, body);
  assert.equal(res.status, 201);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const { receipt } = (await res.json()) as { receipt: string };
  assert.match(receipt, /^[0-9a-f]{32}$/);

  const row = db.raw.prepare("SELECT * FROM reviews").get() as Record<string, unknown>;
  assert.equal(row.receipt_hash, await receiptHash(receipt));
  assert.notEqual(row.receipt_hash, receipt);
  assert.equal(row.created_day, "2026-12-09");
  assert.equal(row.rating, "okay");
  assert.equal(row.comment, "works, a bit slow");
  assert.deepEqual(db.raw.prepare("SELECT day, rating, n FROM counts").all().map((r) => ({ ...r })), [
    { day: "2026-12-09", rating: "okay", n: 1 },
  ]);
  assert.equal(db.dump().includes(receipt), false, "the plain receipt must not be in the database");
});

test("no IP address (or anything derived from it by a plain hash) is stored", async () => {
  const { db, call } = setup();
  await post(call, '{"rating":"good"}');
  const dump = db.dump();
  assert.equal(dump.includes(IP), false);
  assert.equal(dump.includes("203.0.113"), false);
  assert.equal(dump.includes(await sha256Hex(IP)), false);
  const rate = db.raw.prepare("SELECT * FROM rate").all() as Array<{ bucket: string; win: number; n: number }>;
  assert.equal(rate.length, 1);
  assert.match(rate[0].bucket, /^[0-9a-f]{32}$/);
});

test("rejects: wrong content type, oversize body, bad proof of work, bad JSON", async () => {
  const { db, call } = setup();
  const ok = '{"rating":"good"}';
  assert.equal((await post(call, ok, { type: "text/plain" })).status, 415);
  assert.equal((await post(call, ok, { type: null })).status, 415);
  const huge = JSON.stringify({ rating: "good", comment: "a".repeat(9000) });
  assert.equal((await post(call, huge)).status, 413);
  assert.equal((await post(call, ok, { pow: null })).status, 400);
  const r = await post(call, ok, { pow: "1:4:1:1" });
  assert.equal(r.status, 400);
  assert.deepEqual(await r.json(), { error: "pow_too_easy", min_bits: BITS });
  assert.equal((await post(call, ok, { pow: await solve(ok, NOW - 5000) })).status, 400); // stale
  assert.equal((await post(call, ok, { pow: await solve('{"rating":"bad"}') })).status, 400); // bound to another body
  assert.equal((await post(call, "{nope")).status, 400);
  assert.equal((await post(call, '{"rating":"great"}')).status, 400);
  assert.equal((await post(call, '{"rating":"good","version":"1.2.3"}')).status, 400);
  assert.equal((await post(call, JSON.stringify({ rating: "good", comment: "a".repeat(1001) }))).status, 400);
  assert.equal(count(db, "reviews"), 0);
  assert.equal(count(db, "rate"), 0, "rejected requests must not write anything");
});

test("a declared Content-Length over the cap is refused without reading", async () => {
  const { call } = setup();
  const res = await call(
    new Request("https://f.example/v1/feedback", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": "999999", "x-encryp-pow": "1:12:1:1" },
      body: "{}",
    }),
  );
  assert.equal(res.status, 413);
});

test("per-source rate limit: 5 per hour, other sources unaffected, next hour allowed", async () => {
  const { db, call } = setup({ RATE_LIMIT_PER_HOUR: "3" });
  for (let i = 0; i < 3; i++) assert.equal((await post(call, `{"rating":"good","comment":"${i}"}`)).status, 201);
  const blocked = await post(call, '{"rating":"good","comment":"x"}');
  assert.equal(blocked.status, 429);
  assert.equal(blocked.headers.get("retry-after"), "3600");
  assert.equal((await post(call, '{"rating":"good","comment":"y"}', { ip: "198.51.100.1" })).status, 201);
  assert.equal(count(db, "reviews"), 4);
  const later = NOW + 3600;
  assert.equal((await post(call, '{"rating":"good","comment":"z"}', { now: later })).status, 201);
});

test("global daily cap stops new reviews and resets the next UTC day", async () => {
  const { db, call } = setup({ DAILY_CAP: "2", RATE_LIMIT_PER_HOUR: "50" });
  assert.equal((await post(call, '{"rating":"good","comment":"1"}', { ip: "192.0.2.1" })).status, 201);
  assert.equal((await post(call, '{"rating":"good","comment":"2"}', { ip: "192.0.2.2" })).status, 201);
  const capped = await post(call, '{"rating":"good","comment":"3"}', { ip: "192.0.2.3" });
  assert.equal(capped.status, 503);
  assert.deepEqual(await capped.json(), { error: "daily_cap_reached" });
  assert.equal(count(db, "reviews"), 2);
  const tomorrow = NOW + 86400;
  assert.equal((await post(call, '{"rating":"good","comment":"4"}', { ip: "192.0.2.3", now: tomorrow })).status, 201);
});

test("delete by receipt: works once, then 404; other receipts and counts untouched", async () => {
  const { db, call } = setup();
  const a = (await (await post(call, '{"rating":"good","comment":"keep"}', { ip: "192.0.2.1" })).json()) as { receipt: string };
  const b = (await (await post(call, '{"rating":"bad","comment":"drop"}', { ip: "192.0.2.2" })).json()) as { receipt: string };
  const del = (r: string) => call(new Request(`https://f.example/v1/feedback/${r}`, { method: "DELETE" }));
  const res = await del(b.receipt);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { deleted: true });
  assert.equal((await del(b.receipt)).status, 404);
  assert.equal((await del("0".repeat(32))).status, 404);
  assert.equal((await del("not-a-receipt")).status, 400);
  assert.equal((await del(b.receipt.toUpperCase())).status, 400);
  assert.deepEqual(db.raw.prepare("SELECT comment FROM reviews").all().map((r) => ({ ...r })), [{ comment: "keep" }]);
  assert.equal(count(db, "counts"), 2, "anonymous counts are kept");
  assert.equal(db.dump().includes("drop"), false);
  assert.ok(a.receipt);
});

test("routing: no endpoint reads reviews; wrong methods refused", async () => {
  const { call } = setup();
  for (const [method, path, status] of [
    ["GET", "/v1/feedback", 405],
    ["PUT", "/v1/feedback", 405],
    ["GET", "/v1/feedback/" + "a".repeat(32), 405],
    ["POST", "/v1/feedback/" + "a".repeat(32), 405],
    ["GET", "/", 404],
    ["GET", "/v1/reviews", 404],
    ["GET", "/v1/feedback/", 404],
    ["GET", "/admin", 404],
  ] as const) {
    const res = await call(new Request("https://f.example" + path, { method }));
    assert.equal(res.status, status, `${method} ${path}`);
  }
});

test("retention: purge deletes reviews older than 12 months and stale rate rows, keeps counts", async () => {
  const { db, call } = setup({ RATE_LIMIT_PER_HOUR: "50" });
  const old = Date.UTC(2025, 10, 1, 12) / 1000; // 2025-11-01, more than 12 months before NOW
  const recent = Date.UTC(2025, 11, 20, 12) / 1000; // 2025-12-20, inside 12 months of NOW
  await post(call, '{"rating":"good","comment":"old"}', { now: old, ip: "192.0.2.1" });
  await post(call, '{"rating":"bad","comment":"recent"}', { now: recent, ip: "192.0.2.2" });
  await post(call, '{"rating":"okay","comment":"today"}', { now: NOW, ip: "192.0.2.3" });
  assert.equal(count(db, "reviews"), 3);
  await new D1Store(db).purge(NOW);
  assert.deepEqual(
    db.raw.prepare("SELECT comment FROM reviews ORDER BY comment").all().map((r) => ({ ...r })),
    [{ comment: "recent" }, { comment: "today" }],
  );
  assert.equal(count(db, "counts"), 3, "counts are kept forever");
  assert.equal(count(db, "rate"), 1, "rate rows older than the previous hour are gone");
  assert.equal(count(db, "daily"), 1);
});

test("insert is atomic: a failing counts write leaves no review behind", async () => {
  const { db } = setup();
  db.raw.exec("DROP TABLE counts");
  await assert.rejects(
    new D1Store(db).insertReview({ receiptHash: "h", day: "2026-12-09", rating: "good", comment: "x" }),
  );
  assert.equal(count(db, "reviews"), 0);
});

test("schema refuses a rating outside the enum and an over-long comment", () => {
  const { db } = setup();
  assert.throws(() => db.raw.exec("INSERT INTO reviews VALUES ('h','2026-12-09','great',NULL)"));
  assert.throws(() => db.raw.exec(`INSERT INTO reviews VALUES ('h','2026-12-09','good','${"a".repeat(1001)}')`));
  db.raw.exec(`INSERT INTO reviews VALUES ('h','2026-12-09','good','${"a".repeat(1000)}')`);
});
