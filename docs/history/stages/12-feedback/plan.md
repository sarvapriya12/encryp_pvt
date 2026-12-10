# Stage 12: Feedback command, Worker and privacy documents

- **Wave:** 1
- **Depends on:** none (uses the existing CLI framework)
- **Can run in parallel with:** 01, 02, 03, 04, 11
- **Files this stage owns (no other stage edits them):** `internal/feedback/**`, `internal/commands/feedback.go`, `deploy/feedback-worker/**`, `PRIVACY.md`, `SECURITY.md`, `tests/feedback/**`, `tests/rules/**`
- **Answers go in:** `stages/12-feedback/answers/`

## Goal

Let a user send a review (good/okay/bad plus an optional comment) only when they choose, after seeing exactly what is sent, to a Cloudflare Worker only the maintainer can read, with no telemetry of any kind.

## Inputs you need

- docs/PLAN.md section 10 and 11; brain.md section 2 (agreed feedback design)
- Cloudflare Workers/D1 documentation (read it; limits quoted in brain.md must be re-checked)
- Go standard library net/http/httptest

## Deliverables

- `encryp-inv feedback [--rating good|okay|bad] [--comment text] [--yes]`: interactive on a TTY; non-TTY requires explicit flags and `--yes`; warns not to include secrets; shows the exact payload; asks to confirm; sends; prints the thank-you message and the GitHub Discussions link; on failure prints the link
- Payload: rating enum, comment up to 1000 characters, nothing else (no version, no contact, no ID)
- `deploy/feedback-worker/`: TypeScript Worker + D1 schema + wrangler config: body size cap, content-type check, enum validation, proof-of-work token, per-source rate limit with a short-lived hash (never a stored IP), global daily write cap, Workers Logs off, random receipt id, delete-by-receipt endpoint, scheduled deletion of comments older than 12 months, read access only for the maintainer
- `PRIVACY.md` (what is sent, what never is, that Cloudflare's network sees the sender's IP and its own retention is unverified, retention, deletion procedure, example payload, the update check's no-identifier request) and `SECURITY.md` (private reporting channel)
- `tests/rules`: a test that parses every package's imports and fails if any package other than `internal/datasync` and `internal/feedback` imports `net`, `net/http` or related network packages

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** CLI side: payload type, preview, confirmation, HTTP send with timeout and size checks, thank-you/fallback messages, exit codes (0 sent, 3 failure, 2 usage); tests with httptest and injected stdin/stdout.
2. **[P]** Worker: implement validation, PoW token check, rate limit, daily cap, D1 writes, delete endpoint and retention job; local tests if Node tooling is available, otherwise unit tests of the pure functions plus a documented manual test plan.
3. **[P]** Write PRIVACY.md and SECURITY.md in plain language; mark claims that could not be verified (Cloudflare retention) honestly.
4. Network-boundary rule test in tests/rules; confirm that it fails when a forbidden import is added (negative test with a temporary package).
5. Document the manual Cloudflare setup steps for the maintainer (account, D1 database, secrets, deploy, two-factor)

## Acceptance criteria

- Nothing is sent unless the user confirms or passes `--yes` explicitly
- The preview equals the bytes sent (test compares them)
- Comment over 1000 characters is rejected locally with a clear message
- The boundary test passes now and fails if a forbidden import appears
- Worker code stores no IP address and has logs disabled in its config
- PRIVACY.md states what could not be verified

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- (optional, if Node is installed) worker unit tests

## Out of scope

- Creating the Cloudflare account or deploying the Worker (manual, maintainer)
- Usage telemetry of any kind

## Risks

- Free-text comments may hold secrets: warning, cap, preview and deletion are the mitigations
- Cloudflare specifics may have changed: re-read docs before final wording

## Decisions that may need the user

- Endpoint URL and the GitHub Discussions link (use https://feedback.example.invalid and https://github.com/OWNER/REPO/discussions as clearly marked placeholders until the user supplies them)

## Answers folder (required)

Everything this stage produces besides code goes in `stages/12-feedback/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
