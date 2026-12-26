# encrypp-inv feedback Worker

Receives the reviews sent by `encrypp-inv feedback`. Cloudflare Worker (TypeScript)
plus one D1 database. **Not deployed.** Setup by the maintainer: see `SETUP.md`.
What users are told: `../../PRIVACY.md`.

## Protocol

| Request | Success | Errors |
| --- | --- | --- |
| `POST /v1/feedback` `Content-Type: application/json`, header `X-Encryp-PoW`, body `{"rating":"good\|okay\|bad","comment":"..."}` (comment optional, at most 1000 code points, no other fields) | `201 {"receipt":"<32 hex>"}` | `400` `invalid_json`, `invalid_rating`, `invalid_comment`, `comment_too_long`, `unknown_field`, `pow_missing`, `pow_malformed`, `pow_too_easy` (with `min_bits`), `pow_stale`, `pow_invalid`; `413 body_too_large` (over 8 KiB); `415 unsupported_media_type`; `429 rate_limited`; `503 daily_cap_reached`; `500 internal` |
| `DELETE /v1/feedback/<receipt>` | `200 {"deleted":true}` | `400 invalid_receipt`, `404 not_found` |

Everything else is `404` or `405`. There is no endpoint that reads reviews.

### Proof of work

`X-Encryp-PoW: 1:<bits>:<unix-seconds>:<nonce>`. Valid when SHA-256 of
`"encryp-feedback-pow-v1\n" + ts + "\n" + hex(sha256(body)) + "\n" + nonce` has at
least `<bits>` leading zero bits, `<bits>` is at least `MIN_POW_BITS` (default 20,
about a million hashes, a fraction of a second on a laptop) and `ts` is within 10
minutes of the server clock. The token is bound to the body, so it cannot be
reused for another comment, but the same request can be replayed for 10 minutes;
the rate limit and daily cap bound that. If the server raises `MIN_POW_BITS`,
old clients get `pow_too_easy` with `min_bits` and the CLI retries once (up to 26).
Go implementation: `internal/feedback/pow.go`; here: `src/logic.ts`. A shared
test vector (`1:12:1800000000:498`) keeps both in step.

### Abuse limits, in the order they run

1. content type `application/json` only; body at most 8 KiB (checked against
   `Content-Length` and while streaming);
2. proof of work;
3. strict validation (rating enum, comment length and characters, no unknown fields);
4. per-source limit (`RATE_LIMIT_PER_HOUR`, default 5) using a one-hour keyed hash of the
   connecting address, stored in D1 table `rate` and deleted after about two hours;
5. global cap (`DAILY_CAP`, default 300 reviews per UTC day) so the D1 free quota
   (100,000 writes a day, 2 rows written per indexed insert) cannot be exhausted. At the
   cap only new reviews are refused.

A botnet of many addresses could still make one `rate` write per address; the proof of
work makes that cost CPU, and the cap on accepted reviews bounds the rest.

### Retention

A cron (`17 3 * * *` UTC) deletes `reviews` older than 12 months (UTC calendar
date), `rate` rows older than the previous hour and `daily` rows older than two
days. `counts` (no text) stay.

## Files

| File | Purpose |
| --- | --- |
| `src/index.ts` | request handling, `fetch` and `scheduled` entry points |
| `src/logic.ts` | pure functions: validation, proof of work, receipts, source hash, dates |
| `src/store.ts` | the only code that touches D1 (`Store` interface, `D1Store`) |
| `src/types.ts` | minimal local types for D1 and the environment |
| `schema.sql` | the four tables |
| `wrangler.toml` | configuration: logs off, cron, D1 binding, limits |
| `test/*.test.ts` | tests that run with plain Node |

## Tests

Node 24 (type stripping and `node:sqlite`) is enough; nothing is downloaded:

```
cd deploy/feedback-worker
node --test "test/*.test.ts"
```

- `logic.test.ts`: validation, proof-of-work vector shared with the Go client, receipts, source hash, retention dates.
- `handler.test.ts`: the full request handler against the **real SQL and schema** in an in-memory SQLite database that stands in for D1 (`test/d1shim.ts`): accept, every rejection, rate limit, daily cap, delete, retention, atomic insert, and that no IP is stored.
- `privacy.test.ts`: static checks (no `console.*`, the address header is read in one file only, no identifying columns, Workers Logs off in `wrangler.toml`).

What these do not cover: the real D1 service, the real Workers runtime (CPU
limit of 10 ms per request on the free plan), Cloudflare's own handling of
requests. Type checking needs TypeScript: `npm install` then `npm run typecheck`
(not run in this environment).

## Manual test plan (after setup, before announcing)

1. `npx wrangler dev` (local mode). With `ENCRYP_FEEDBACK_URL=http://127.0.0.1:8787` run
   `encrypp-inv feedback` interactively: preview, decline (nothing sent), then send; note the receipt.
2. `npx wrangler d1 execute encryp-feedback --local --command "select * from reviews"`:
   one row, receipt hash not equal to the receipt, no address anywhere in `rate`.
3. `encrypp-inv feedback --delete <receipt> --yes`: success, second time exit 1 (not found).
4. Send 6 reviews in an hour from one machine: the 6th gets 429 (exit 3 with the Discussions link).
5. After deploying: repeat 1 to 3 against the real URL, then check the dashboard shows no
   Workers Logs and that `wrangler tail` is not left running.
6. Check CPU time per request in the dashboard against the free plan limit of 10 ms. The Worker does a few SHA-256 and HMAC operations and waits on D1 (waiting is not CPU time), so it should fit; this has not been measured.
