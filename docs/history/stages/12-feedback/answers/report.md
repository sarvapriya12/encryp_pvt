# Stage 12 report: feedback command, Worker, privacy documents

Status: done in code and tests; nothing deployed, no account created, nothing sent anywhere. Verification: `verification.md`.

## What was built

**CLI (`internal/feedback`, `internal/commands/feedback.go`).** `encryp-inv feedback [--rating good|okay|bad] [--comment text] [--yes] [--delete RECEIPT]`.

- On a terminal it asks for what was not given as a flag, prints the secrets warning, prints the exact request, asks `[y/N]`, sends, prints the thank-you with the Discussions link, the receipt id and how to delete. Without a terminal it requires `--rating` and `--yes` (exit 2 otherwise, nothing sent). Declining or end of input sends nothing and exits 0.
- Payload is `{"rating":...,"comment":...}` only (comment omitted when empty). Comment: trimmed, CRLF folded, at most 1000 Unicode code points, control characters other than newline/tab and invalid UTF-8 rejected locally with a message giving the length and the limit.
- The preview line is the same byte slice that is posted; a test extracts the preview line and compares it with what the server received.
- HTTP: 15 s timeout, redirects never followed, reply capped at 64 KiB, body capped at 8 KiB, generic `User-Agent: encryp-inv` (no version), https only (plain http only for loopback, so tests and local Worker dev work), no request at all when the endpoint is empty or under `.invalid`.
- Proof of work (hashcash style, 20 bits by default, bound to the body hash and the time) in `X-Encryp-PoW`; one retry if the server raises its minimum (ceiling 26 bits).
- On any failure it prints the reason and the Discussions link on stderr and exits 3; user interrupt is 130; a receipt that is not found on `--delete` exits 1.
- Endpoint and Discussions link live in `internal/feedback/config.json` (placeholders `https://feedback.example.invalid`, `https://github.com/OWNER/REPO/discussions`), with env overrides `ENCRYP_FEEDBACK_URL` and `ENCRYP_FEEDBACK_DISCUSSIONS_URL`. A rule test fails if either placeholder appears in Go code.
- `internal/commands/feedback.go` does no networking and imports only `internal/feedback` and `internal/utils`.

**Worker (`deploy/feedback-worker/`).** TypeScript, no runtime dependencies. `POST /v1/feedback`, `DELETE /v1/feedback/<receipt>`, nothing that reads reviews. Content-type check, 8 KiB cap (header and streaming), proof-of-work check, strict validation with unknown fields rejected, per-source limit with a one-hour HMAC bucket (the address is never stored or logged; IPv6 reduced to /64), global daily cap (atomic upsert), random 128-bit receipt (only its hash is stored), delete by receipt, daily cron deleting reviews older than 12 months plus expired rate rows, `[observability] enabled = false`, `workers_dev = false`, `preview_urls = false`. Queries use `RETURNING` so success does not depend on a change counter. Schema in `schema.sql`.

**Documents.** `PRIVACY.md` (what is sent, never sent, stored, who reads, retention, deletion, example, update check, and a numbered "What we could not verify" list), `SECURITY.md` (private channel placeholders, scope), `deploy/feedback-worker/README.md` (protocol, limits, tests, manual test plan), `deploy/feedback-worker/SETUP.md` (manual Cloudflare steps).

**Rule test (`tests/rules`).** Parses every `.go` file (test files included) and fails on `net`, `net/*` (except `net/url`, `net/netip`, `net/mail`), `crypto/tls`, `golang.org/x/net`, grpc, websocket libraries and cgo `"C"` outside `internal/datasync`, `internal/feedback` and their test dirs `tests/datasync`, `tests/feedback`. Includes a non-vacuity check (it must see `net/http` in `internal/feedback/client.go`), negative tests on temporary modules, an unparsable-file test and the placeholder test.

## Tests

- Go: `tests/feedback` (25 test functions plus subtests: validation, exact bytes, preview equals sent bytes, nothing sent without confirmation/`--yes`, decline paths, over-long comment, timeout, redirect, placeholder endpoint makes no request, retry on harder PoW, bad/huge replies, delete, cancellation, header allow-list, exit codes through `commands.Run`), `tests/rules`.
- Worker: 27 Node tests, including the real SQL and `schema.sql` on an in-memory SQLite (`node:sqlite`) that stands in for D1, and a PoW vector produced by the Go solver and verified by the TypeScript code.

## Deviations from the plan

1. Added `--delete RECEIPT` to the CLI (the plan only listed the endpoint). Needed to make the documented deletion procedure usable.
2. Rate limiting uses D1 counters, not the Workers Rate Limiting binding (Free-plan availability unconfirmed; docs also say it is per-location and not strict).
3. Worker unit tests exercise the whole handler (not only pure functions) because Node 24 is installed; no npm packages were installed. Types were not checked with `tsc` (see verification.md).
4. The dialogue (warning, preview, prompts) goes to stderr, the result (thank-you, receipt) to stdout, following the CLAUDE.md stream rule.
5. Interactive mode is decided by whether `env.Stdin` is a terminal `*os.File`, because `Env.IsTTY` describes stdout and `commands.go` is not mine to change.

## Final file list

- `internal/feedback/`: `config.go`, `config.json`, `payload.go`, `pow.go`, `client.go`, `flow.go`
- `internal/commands/feedback.go`
- `tests/feedback/`: `feedback_test.go`, `command_test.go`, `vector_test.go`
- `tests/rules/`: `network_boundary_test.go`, `placeholders_test.go`
- `deploy/feedback-worker/`: `README.md`, `SETUP.md`, `package.json`, `tsconfig.json`, `wrangler.toml`, `schema.sql`, `src/{index,logic,store,types}.ts`, `test/{logic,handler,privacy}.test.ts`, `test/d1shim.ts`
- `PRIVACY.md`, `SECURITY.md`
- `stages/12-feedback/answers/`: `report.md`, `verification.md`, `decisions.md`, `open-questions.md` (and the existing `README.md`)

## Notes for brain.md

- Stage 12 done in code, not deployed. The CLI never contacts anything unless the user confirms or passes `--yes`; with the placeholder endpoint it makes no request at all (`.invalid` check).
- Protocol v1: `POST /v1/feedback` body `{"rating","comment"?}`; header `X-Encryp-PoW: 1:<bits>:<ts>:<nonce>` where SHA-256 of `"encryp-feedback-pow-v1\n"+ts+"\n"+hex(sha256(body))+"\n"+nonce` has `bits` leading zero bits (default 20, window plus or minus 10 min). Go and TypeScript share the vector `1:12:1800000000:498`.
- Cloudflare facts re-read 2026-12-09: Workers Free 100k requests/day, 10 ms CPU/request, 5 cron triggers/account; D1 Free 5M reads, 100k writes/day, 5 GB, an indexed write counts as two rows; D1 batch is transactional; **new Workers have observability on by default and invocation logs can retain `cf-connecting-ip`, so `[observability] enabled=false` must be explicit**; **D1 Time Travel is always on, 7 days on Free, so deleted rows stay restorable for 7 days**; Rate Limiting binding periods 10 or 60 s, per-location, eventually consistent, Free availability still unconfirmed (not used). Still unverified: Cloudflare's own request-level IP records for Workers, D1 data location, backups beyond Time Travel.
- Rule test location is `tests/rules` (external test package), not `internal/rules` as docs/PLAN.md section 11 says; allowed dirs are `internal/datasync`, `internal/feedback`, `tests/datasync`, `tests/feedback`. Other stages must not import `net*` elsewhere; `net/url`, `net/netip`, `net/mail` are allowed.
- Placeholders still to replace by the maintainer: endpoint and Discussions URL in `internal/feedback/config.json`; `OWNER/REPO` and contacts in `SECURITY.md`; `<feedback address>` and contacts in `PRIVACY.md`; `database_id` and route in `wrangler.toml`. Steps: `deploy/feedback-worker/SETUP.md`.
- docs/PLAN.md section 10 says "about 1,000 chars, consider 280"; implemented 1000.
