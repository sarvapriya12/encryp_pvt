// Run: node deploy/edge/test.mjs   (checks the Worker's routing and cache rules without Cloudflare)
import assert from "node:assert/strict";
import { assetPath, cacheControl } from "./logic.js";
import worker from "./worker.js";

// assetPath: the prefix is stripped, the page and odd paths are not ours
assert.equal(assetPath("/oss/release.json", "/oss"), "/release.json");
assert.equal(assetPath("/release.json", "/oss"), "/release.json");   // the download host has no prefix
assert.equal(assetPath("/oss/data/manifest.json", "/oss"), "/data/manifest.json");
assert.equal(assetPath("/ossy/release.json", "/oss"), "/ossy/release.json"); // only a whole path segment is a prefix
for (const p of ["/oss", "/oss/", "/", "/oss/index.html", "/oss//x", "/oss/../x", ""]) assert.equal(assetPath(p, "/oss"), null, p);
assert.equal(assetPath("/oss/x", ""), "/oss/x");                     // no prefix configured

// cacheControl
assert.match(cacheControl("/data/knowledge-2026.12.1.json"), /immutable/);
assert.equal(cacheControl("/release.json"), "no-cache");
assert.equal(cacheControl("/encrypp_linux_amd64.tar.gz"), "no-cache");

// the Worker: a known file is returned, an unknown path and a POST go on to the website
const files = { "/release.json": "R", "/data/knowledge-1.json": "K" };
const seen = [];
const env = {
  STRIP_PREFIX: "/oss",
  ASSETS: { fetch: async (req) => { seen.push(new URL(req.url).pathname); const b = files[new URL(req.url).pathname]; return b ? new Response(b) : new Response("nf", { status: 404 }); } },
};
globalThis.fetch = async (req) => new Response("website", { headers: { "x-from": "origin" } });
const get = (u, init) => worker.fetch(new Request(u, init), env);

let r = await get("https://encrypp.com/oss/release.json");
assert.equal(await r.text(), "R"); assert.equal(r.headers.get("cache-control"), "no-cache");
assert.deepEqual(seen, ["/release.json"]);                            // the prefix was stripped before the lookup
r = await get("https://oss.encrypp.com/data/knowledge-1.json");
assert.equal(await r.text(), "K"); assert.match(r.headers.get("cache-control"), /immutable/);
r = await get("https://encrypp.com/oss/nope.txt");
assert.equal(r.headers.get("x-from"), "origin");                      // not a file: the website answers
r = await get("https://encrypp.com/oss/");
assert.equal(r.headers.get("x-from"), "origin");
r = await get("https://encrypp.com/oss/release.json", { method: "POST", body: "x" });
assert.equal(r.headers.get("x-from"), "origin");
console.log("edge worker: ok");
