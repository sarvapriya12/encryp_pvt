# Stage 11 report: signed data distribution and update notices

Written by the orchestrator from the stage agent's hand-back (the agent was not allowed to write this file). Orchestrator re-verification (2026-12-09): after wiring, `gofmt -l .` empty, `go vet ./...` clean, `go test ./... -count=1` passes in tests/commands, core, datasync, feedback, rules, utils. The agent's other figures (fuzz executions, coverage, mutation checks) are its own reports; real output is in `verification.md`.

## What was built (standard library only, go.mod unchanged by this stage)

`internal/datasync` (all network code in `fetch.go`):

| File | Content |
|---|---|
| manifest.go | Manifest and envelope types, strict parsing, `VerifyManifest`, `SignManifest`, `SignPayload`, error sentinels. Ed25519 over the exact payload bytes with a domain-separation prefix; nothing is parsed before the signature verifies; then times, schema, `min_tool_version`, rollback against the data in use (baseline included). Rejects manifests claiming more than 400 days of validity. |
| bundle.go | `BuildBundle` (deterministic; refuses invalid data or a stale lock), `UnpackBundle` (path allow-list: relative, `.json`, at most 3 segments, no duplicates, no `..`; size limits; in memory only), `VerifyBundle`, `ValidateData`. |
| fetch.go | `Fetcher`: https only, redirects only to https, generic client name, size and time limits. A request carries only `User-Agent: encryp-inv`, `Accept`, `Accept-Encoding`: no query, cookie, Referer or version. |
| store.go | Cache layout, `Load`, `Install`, atomic activation, `Rollback`, pending manifest and last-check bookkeeping. |
| update.go | `Update`, `Import`, `VerifyPackage`, `VerifyInstalled`. |
| notice.go | Gate, `Notifier`/`Job`, notice text, user settings file. |
| config.go, config.json | Embedded placeholder config (`https://updates.example.invalid`, `baseline_version` 2026.12.0, empty primary and backup keys) and env overrides. With no keys, `data update` is refused before any request and the notice never runs. |
| version.go, keyfile.go | Dotted-integer versions; key generation and key file formats. |
| bundletool/bundletool.go | Logic of the maintainer tool. |

`tools/bundle/main.go`: `keygen` (O_EXCL, mode 0600, never overwrites), `pubkey`, `build -data -out -version -key [-backup-key -valid-days -expires -min-tool -severity -summary]`, `verify` (with `-data` it rebuilds and compares bytes). The key file is given by path; the real key is never in the repo.

`internal/commands/data.go`: `data status [--json]`, `update [--check] [--url]`, `import <bundle> [--manifest]`, `verify [<bundle>]`, `rollback`, `notice [on|off]`; exports `ApplyGlobalFlags`, `StartUpdateNotice`, `ActiveKnowledge`.

`docs/DISTRIBUTION.md`: formats, ordered client checks, cache and rollback, the notice and what a request contains, hosting layout (placeholders, `[verify]` marks), key ceremony, release procedure, expiry policy, rotation, env vars, and the statement that the bundle is data only and proof models are never downloadable.

`tests/datasync`: 8 files, about 125 test and subtest names, `FuzzManifest`. Keys are generated at test time, servers are `httptest`, one test runs the real `go run ./tools/bundle`. Every rejection test compares a before/after snapshot of the cache.

## Acceptance criteria

Rejected, with the cache byte-identical afterwards: tampered manifest, tampered bundle, swapped bundle (mix-and-match), older version, expired manifest, wrong key, oversize body, redirect to http, a bundle with a script, a traversal path. An expired manifest blocks updates only. Offline, every command works from the baseline. The update check never runs in CI, off a TTY, offline or with an opt-out; at most once a day; a slow server cannot delay a run beyond its 2 s budget. Network use only in `internal/datasync`; `tests/rules` passes.

## Deviations

Added `data rollback` and `data notice on|off` (home for the config-flag opt-out); `import <file>` takes the bundle and finds `manifest.json` beside it (or `--manifest`); added `ENCRYP_DATA_EXTRA_KEYS` (extra trusted keys so command tests can sign with throwaway keys; `data status` shows when active; open for veto in open-questions.md); `baseline_version` lives in `internal/datasync/config.json`, not `data/knowledge/` (stage 01's loader rejects stray files); plain-http base URL accepted for loopback hosts only.

## Orchestrator wiring (done 2026-12-09)

`commands.go`: `ApplyGlobalFlags` at the top of `Run`, `StartUpdateNotice`/`finish()` around `c.Run`, a "Global flags" help section. `knowledge.go` (list, resolve, show, stale) and `score.go` load through `ActiveKnowledge(env)`; `knowledge check` without `--dir` and `knowledge lock` stay on the embedded or directory data. `main.go` already sets `Env.IsTTY` and `Env.Version`.

## Unverified or not run

`-race`; Linux and macOS; a real interactive terminal (notice tested with injected `IsTTY`); concurrent updates (no cross-process lock, data stays consistent but one of two simultaneous updates may be lost); a real server, DNS or key (by rule). GitHub Releases layout and redirects, Cloudflare static limits and IP logging, and hardware-token Ed25519 support stay `[verify]`. Defaults for 90-day validity and re-signing about every 30 days are guesses.

## Decisions for the user

Hosting URLs, key custody, expiry cadence, and whether to keep `ENCRYP_DATA_EXTRA_KEYS`.

## Notes for brain.md

Merged by the orchestrator into brain.md section 9. Gotchas: `baseline_version` is bumped by hand before tagging; a stale `LOCK.json` blocks `bundle build` (run `go run . knowledge lock` first); `tests/datasync` takes about 10 to 20 s; key file mode 0600 has no effect on Windows ACLs.
