import test from "node:test";
import assert from "node:assert/strict";
import {
  isJsonContentType,
  isReceipt,
  leadingZeroBits,
  newReceipt,
  normalizeSource,
  parseReview,
  receiptHash,
  retentionCutoffDay,
  sourceBucket,
  utcDay,
  verifyPow,
  parseIntVar,
} from "../src/logic.ts";

const enc = new TextEncoder();

test("content type: application/json only", () => {
  assert.equal(isJsonContentType("application/json"), true);
  assert.equal(isJsonContentType("Application/JSON; charset=utf-8"), true);
  assert.equal(isJsonContentType("application/json; charset=latin1"), false);
  assert.equal(isJsonContentType("text/plain"), false);
  assert.equal(isJsonContentType("application/jsonp"), false);
  assert.equal(isJsonContentType(null), false);
});

test("parseReview accepts the three ratings and an optional comment", () => {
  for (const r of ["good", "okay", "bad"]) {
    const p = parseReview(JSON.stringify({ rating: r }));
    assert.deepEqual(p, { ok: true, review: { rating: r, comment: null } });
  }
  const p = parseReview(JSON.stringify({ rating: "bad", comment: "slow\nand odd\t<b>" }));
  assert.deepEqual(p, { ok: true, review: { rating: "bad", comment: "slow\nand odd\t<b>" } });
  assert.deepEqual(parseReview('{"rating":"good","comment":"  "}'), { ok: true, review: { rating: "good", comment: null } });
});

test("parseReview rejects everything else", () => {
  const bad: Array<[string, string]> = [
    ["not json", "invalid_json"],
    ["[]", "invalid_json"],
    ["null", "invalid_json"],
    ['{"rating":"great"}', "invalid_rating"],
    ['{"rating":1}', "invalid_rating"],
    ["{}", "invalid_rating"],
    ['{"rating":"good","version":"1.0"}', "unknown_field"],
    ['{"rating":"good","email":"a@b.c"}', "unknown_field"],
    ['{"rating":"good","comment":5}', "invalid_comment"],
    ['{"rating":"good","comment":"a\\u0000b"}', "invalid_comment"],
    ['{"rating":"good","comment":"a\\u001bb"}', "invalid_comment"],
    ['{"rating":"good","comment":"\\ud800"}', "invalid_comment"],
  ];
  for (const [text, code] of bad) assert.deepEqual(parseReview(text), { ok: false, error: code }, text);
});

test("comment limit counts code points, as the CLI does", () => {
  const ok1000 = "a".repeat(1000);
  const emoji1000 = "\u{1F600}".repeat(1000); // 2000 UTF-16 units, 4000 bytes
  assert.equal(parseReview(JSON.stringify({ rating: "good", comment: ok1000 })).ok, true);
  assert.equal(parseReview(JSON.stringify({ rating: "good", comment: emoji1000 })).ok, true);
  assert.deepEqual(parseReview(JSON.stringify({ rating: "good", comment: "a".repeat(1001) })), {
    ok: false,
    error: "comment_too_long",
  });
  assert.deepEqual(parseReview(JSON.stringify({ rating: "good", comment: "\u{1F600}".repeat(1001) })), {
    ok: false,
    error: "comment_too_long",
  });
});

test("leadingZeroBits", () => {
  assert.equal(leadingZeroBits(new Uint8Array([0xff])), 0);
  assert.equal(leadingZeroBits(new Uint8Array([0x7f])), 1);
  assert.equal(leadingZeroBits(new Uint8Array([0x01])), 7);
  assert.equal(leadingZeroBits(new Uint8Array([0, 0x10])), 11);
  assert.equal(leadingZeroBits(new Uint8Array([0, 0, 0])), 24);
});

// The same vector is in tests/feedback/vector_test.go (Go solver output).
const BODY = enc.encode('{"rating":"good","comment":"vector"}');
const TS = 1800000000;
const VECTOR = "1:12:1800000000:498";

test("proof of work: the Go client's token verifies", async () => {
  assert.deepEqual(await verifyPow(VECTOR, BODY, TS, 12), { ok: true });
  assert.deepEqual(await verifyPow(VECTOR, BODY, TS + 600, 12), { ok: true });
});

test("proof of work: rejections", async () => {
  assert.deepEqual(await verifyPow(null, BODY, TS, 12), { ok: false, error: "pow_missing" });
  assert.deepEqual(await verifyPow("", BODY, TS, 12), { ok: false, error: "pow_missing" });
  assert.deepEqual(await verifyPow("garbage", BODY, TS, 12), { ok: false, error: "pow_malformed" });
  assert.deepEqual(await verifyPow("2:12:1800000000:498", BODY, TS, 12), { ok: false, error: "pow_malformed" });
  assert.deepEqual(await verifyPow(VECTOR, BODY, TS, 13), { ok: false, error: "pow_too_easy", minBits: 13 });
  assert.deepEqual(await verifyPow(VECTOR, BODY, TS + 601, 12), { ok: false, error: "pow_stale" });
  assert.deepEqual(await verifyPow(VECTOR, BODY, TS - 601, 12), { ok: false, error: "pow_stale" });
  assert.deepEqual(await verifyPow("1:12:1800000000:497", BODY, TS, 12), { ok: false, error: "pow_invalid" });
  assert.deepEqual(await verifyPow(VECTOR, enc.encode('{"rating":"bad"}'), TS, 12), { ok: false, error: "pow_invalid" });
});

test("receipts are 128 random bits, hashed before storage", async () => {
  const a = newReceipt();
  const b = newReceipt();
  assert.match(a, /^[0-9a-f]{32}$/);
  assert.notEqual(a, b);
  assert.equal(isReceipt(a), true);
  assert.equal(isReceipt(a.toUpperCase()), false);
  assert.equal(isReceipt(a + "0"), false);
  const h = await receiptHash(a);
  assert.match(h, /^[0-9a-f]{64}$/);
  assert.notEqual(h, a);
  assert.equal(h, await receiptHash(a));
});

test("source normalisation: IPv6 is reduced to its /64", () => {
  assert.equal(normalizeSource("203.0.113.7"), "203.0.113.7");
  assert.equal(normalizeSource("2001:db8:1:2:3:4:5:6"), "2001:0db8:0001:0002");
  assert.equal(normalizeSource("2001:db8:1:2::9"), "2001:0db8:0001:0002");
  assert.equal(normalizeSource("2001:DB8::1"), "2001:0db8:0000:0000");
  assert.equal(normalizeSource("::1"), "0000:0000:0000:0000");
  assert.equal(normalizeSource("nonsense:::"), "nonsense:::");
});

test("source bucket: stable within an hour, unlinkable across hours and secrets", async () => {
  const a = await sourceBucket("s3cret", 100, "203.0.113.7");
  assert.match(a, /^[0-9a-f]{32}$/);
  assert.equal(a, await sourceBucket("s3cret", 100, "203.0.113.7"));
  assert.notEqual(a, await sourceBucket("s3cret", 101, "203.0.113.7"));
  assert.notEqual(a, await sourceBucket("other", 100, "203.0.113.7"));
  assert.notEqual(a, await sourceBucket("s3cret", 100, "203.0.113.8"));
  assert.equal(a.includes("203"), false);
  // Two addresses in one /64 share a bucket.
  assert.equal(await sourceBucket("s", 1, "2001:db8:1:2::1"), await sourceBucket("s", 1, "2001:db8:1:2:ffff::2"));
});

test("dates and retention cutoff", () => {
  const t = Date.UTC(2026, 11, 9, 12) / 1000;
  assert.equal(utcDay(t), "2026-12-09");
  assert.equal(retentionCutoffDay(t), "2025-12-09");
  assert.equal(retentionCutoffDay(Date.UTC(2028, 1, 29, 1) / 1000), "2027-02-28"); // leap day
  assert.equal(retentionCutoffDay(Date.UTC(2026, 0, 1) / 1000), "2025-01-01");
});

test("parseIntVar clamps and falls back", () => {
  assert.equal(parseIntVar(undefined, 5, 1, 10), 5);
  assert.equal(parseIntVar("abc", 5, 1, 10), 5);
  assert.equal(parseIntVar("0", 5, 1, 10), 1);
  assert.equal(parseIntVar("99", 5, 1, 10), 10);
  assert.equal(parseIntVar("7", 5, 1, 10), 7);
});
