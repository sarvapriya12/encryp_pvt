// Static checks that keep the Worker from drifting into logging or storing
// identifying data. They read the source and config files as text.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const root = new URL("../", import.meta.url);
const read = (rel: string) => readFileSync(new URL(rel, root), "utf8");
const srcFiles = readdirSync(new URL("src/", root)).filter((f) => f.endsWith(".ts"));

test("no logging calls in Worker source", () => {
  for (const f of srcFiles) {
    const text = read(`src/${f}`).replace(/\/\/.*$/gm, ""); // comments may mention console
    assert.equal(/\bconsole\s*\./.test(text), false, `${f} calls console.*`);
  }
});

test("the connecting address is read in exactly one place and never stored", () => {
  const users = srcFiles.filter((f) => /cf-connecting-ip/i.test(read(`src/${f}`).replace(/\/\/.*$/gm, "")));
  assert.deepEqual(users, ["index.ts"]);
  for (const f of srcFiles) {
    const text = read(`src/${f}`).replace(/\/\/.*$/gm, "");
    assert.equal(/x-forwarded-for|x-real-ip|true-client-ip|request\.cf\b|\.cf\./i.test(text), false, `${f} reads other address or location data`);
    assert.equal(/user-agent|referer|cookie/i.test(text), false, `${f} reads identifying headers`);
  }
});

test("the schema has no column that could hold an address or identifier", () => {
  const schema = read("schema.sql").replace(/--.*$/gm, "");
  const columns = [...schema.matchAll(/^\s+(\w+)\s+(?:TEXT|INTEGER)/gm)].map((m) => m[1]);
  assert.deepEqual(columns.sort(), [
    "bucket", "comment", "created_day", "day", "day", "n", "n", "n", "rating", "rating", "receipt_hash", "win",
  ].sort());
});

test("wrangler.toml: Workers Logs off, no public workers.dev, no previews, daily cron", () => {
  const toml = read("wrangler.toml").replace(/#.*$/gm, "");
  assert.match(toml, /\[observability\]\s*\n\s*enabled\s*=\s*false/);
  assert.match(toml, /head_sampling_rate\s*=\s*0\b/);
  assert.equal(/enabled\s*=\s*true/.test(toml), false);
  assert.match(toml, /workers_dev\s*=\s*false/);
  assert.match(toml, /preview_urls\s*=\s*false/);
  assert.match(toml, /crons\s*=\s*\[\s*"[^"]+"\s*\]/);
  assert.equal(/RATE_SECRET\s*=/.test(toml), false, "secrets must not be in wrangler.toml");
});
