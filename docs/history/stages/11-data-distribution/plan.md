# Stage 11: Signed data distribution and update notices

- **Wave:** 2
- **Depends on:** 01 (knowledge data layout and lock file)
- **Can run in parallel with:** 05, 12
- **Files this stage owns (no other stage edits them):** `internal/datasync/**`, `internal/commands/data.go`, `tools/bundle/**`, `docs/DISTRIBUTION.md`, `tests/datasync/**`
- **Answers go in:** `stages/11-data-distribution/answers/`

## Goal

Ship knowledge data separately from the binary: a signed manifest and bundle, offline verification, safe activation, once-a-day non-blocking update notice, offline import.

## Inputs you need

- docs/PLAN.md section 9 and brain.md section 3 (signing design, update UX)
- Stage 01 data layout and LOCK.json
- Go standard library crypto/ed25519, net/http, net/http/httptest (no new dependencies)

## Deliverables

- `internal/datasync`: manifest and bundle types, Ed25519 verification with primary and backup public keys embedded, checks for version monotonicity (rollback), expiry (freeze), minimum tool version, schema version, bundle SHA-256 and size
- Cache directory via os.UserCacheDir, atomic activation, previous version retained
- Commands `data status|update|import <file>|verify`; global `--offline`
- Update check: at most once a day, background, ~2 s timeout, cached timestamp, stderr only, TTY only, never in CI; opt-outs `ENCRYP_NO_UPDATE_CHECK`, `NO_UPDATE_NOTIFIER`, `DO_NOT_TRACK`, config flag; notice repeats each run until updated; never auto-applied; `severity: critical` shown more prominently
- `tools/bundle`: builds bundle + manifest from data/knowledge, signs with a key file given by path (the real key is never in the repo)
- `docs/DISTRIBUTION.md`: hosting layout (GitHub Releases primary, Cloudflare static mirror), key ceremony, rotation, expiry policy

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Manifest/bundle format, verification and rules (rollback, freeze, mix-and-match via hash in the signed manifest); fuzz the manifest parser.
2. **[P]** HTTP client: https only, timeouts, size limits, no redirect to http, generic client name, no tool version or identifier sent; tested with httptest including slow, oversized, redirecting and tampered responses.
3. **[P]** `tools/bundle` build and sign tool with test keys generated at test time; documentation of the offline key procedure.
4. Cache, activation and rollback logic; baseline embedded in the binary remains the fallback; expired manifest blocks updates only.
5. Update notice UX and opt-outs; integrate with `Env.IsTTY` and CI detection; tests with injected clock and getenv.
6. Document that the bundle contains data only (no code) and that proof models are never downloadable.

## Acceptance criteria

- Tampered manifest, tampered bundle, older version, expired manifest, wrong key, oversize body and http redirect are all rejected
- Offline (no network) every command still works using the baseline
- The update check never delays a scan beyond its timeout and never runs in CI or non-TTY
- No new third-party dependencies
- Network use appears only in internal/datasync

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- go test -fuzz=FuzzManifest -fuzztime=30s ./tests/datasync

## Out of scope

- Running a real server
- Generating the real signing key

## Risks

- Cloudflare/GitHub specifics are unverified; keep hosting details in docs, not code

## Decisions that may need the user

- Hosting URLs, who holds the signing key, expiry period, update-check cadence defaults. If undecided, use placeholders such as https://updates.example.invalid and a key file path flag, and list them in answers/open-questions.md

## Answers folder (required)

Everything this stage produces besides code goes in `stages/11-data-distribution/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
