# Stage 11 verification

Run on Windows 11, Go 1.26.7, 2026-12-09, from `D:\Encryp\Encryp`. Other agents were editing stages 03, 04 and 12 in the same tree; the full gate below passed with their files as they were at the time of the run.

## Gate (real output)

```
$ gofmt -l .
(exit 0)            <- printed nothing

$ go vet ./...
(exit 0)            <- printed nothing

$ go test ./... -count=1
?   	encrypinv	[no test files]
?   	encrypinv/data	[no test files]
?   	encrypinv/internal/commands	[no test files]
?   	encrypinv/internal/core/finding	[no test files]
?   	encrypinv/internal/core/knowledge	[no test files]
?   	encrypinv/internal/core/observe	[no test files]
?   	encrypinv/internal/core/score	[no test files]
?   	encrypinv/internal/core/walk	[no test files]
?   	encrypinv/internal/datasync	[no test files]
?   	encrypinv/internal/datasync/bundletool	[no test files]
?   	encrypinv/internal/feedback	[no test files]
?   	encrypinv/internal/utils	[no test files]
ok  	encrypinv/tests/commands	3.919s
ok  	encrypinv/tests/core	19.351s
ok  	encrypinv/tests/datasync	12.019s
ok  	encrypinv/tests/feedback	8.673s
ok  	encrypinv/tests/rules	2.087s
ok  	encrypinv/tests/utils	1.656s
?   	encrypinv/tools/bundle	[no test files]
```

`tests/rules` (stage 12's network-boundary test) passes with `internal/datasync` and `tests/datasync` importing `net/http` and `net/http/httptest`; `internal/commands/data.go`, `internal/datasync/bundletool` and `tools/bundle` import no net package.

## Fuzz run (real output)

```
$ go test -fuzz=FuzzManifest -fuzztime=30s ./tests/datasync
fuzz: elapsed: 0s, gathering baseline coverage: 0/24 completed
fuzz: elapsed: 0s, gathering baseline coverage: 24/24 completed, now fuzzing with 12 workers
fuzz: elapsed: 3s, execs: 39835 (13265/sec), new interesting: 31 (total: 55)
fuzz: elapsed: 6s, execs: 64412 (8190/sec), new interesting: 37 (total: 61)
fuzz: elapsed: 9s, execs: 70665 (2084/sec), new interesting: 39 (total: 63)
fuzz: elapsed: 12s, execs: 79106 (2815/sec), new interesting: 39 (total: 63)
fuzz: elapsed: 15s, execs: 95663 (5517/sec), new interesting: 39 (total: 63)
fuzz: elapsed: 18s, execs: 96806 (381/sec), new interesting: 40 (total: 64)
fuzz: elapsed: 21s, execs: 102676 (1958/sec), new interesting: 43 (total: 67)
fuzz: elapsed: 24s, execs: 103760 (361/sec), new interesting: 44 (total: 68)
fuzz: elapsed: 27s, execs: 124770 (7000/sec), new interesting: 45 (total: 69)
fuzz: elapsed: 30s, execs: 132429 (2556/sec), new interesting: 53 (total: 77)
fuzz: elapsed: 31s, execs: 132429 (0/sec), new interesting: 53 (total: 77)
PASS
ok  	encrypinv/tests/datasync	36.868s
```

About 132,000 executions, no crash. The fuzz body exercises `ParseEnvelope`, `ParseManifest`, `VerifyManifest` on the raw input, and also signs every input with a throwaway key so the post-signature payload parser is reached. It asserts what the rest of the code relies on for anything accepted: a valid version, a plain `.json` bundle name, a 64-digit lower-case hash, size within the limit, no control character in the summary, a known severity, `expires_at` after `issued_at`, and that an input which is not the seed manifest never verifies. A run earlier in the session ran slower (about 14,000 executions in 30 s); worker throughput on this machine varies a lot between runs.

## Coverage

```
$ go test ./tests/datasync -count=1 -cover -coverpkg=./internal/datasync/...,./internal/commands/
ok  	encrypinv/tests/datasync	5.283s	coverage: 69.2% of statements in ./internal/datasync/..., ./internal/commands/
```

(The figure includes all of `internal/commands`, most of which belongs to other stages and is not exercised by these tests.)

## Acceptance criteria, mapped to tests (all in `tests/datasync`)

| Criterion | Test |
|---|---|
| Tampered manifest | `TestVerifyManifestRejects/tampered payload`, `/tampered signature`; `TestInstallRejectsAndChangesNothing/tampered manifest`; `TestUpdateRejectsHostileServers/tampered manifest` |
| Tampered bundle | `TestVerifyBundleChecksSizeAndHash`; `TestInstallRejectsAndChangesNothing/tampered bundle`; `TestUpdateRejectsHostileServers/tampered bundle`; command level `TestDataLifecycleThroughTheCommand`, `TestImportAndVerifyFiles` |
| Mix and match | `TestInstallRejectsAndChangesNothing/mix and match` |
| Older version (rollback) | `TestVerifyManifestRejects/older than the data in use`; `TestInstallRejectsAndChangesNothing/older version`, `/older than the baseline`; `TestUpdateRejectsHostileServers/older version served` |
| Expired manifest | `TestVerifyManifestRejects/expired`; `TestInstallRejectsAndChangesNothing/expired manifest`; `TestUpdateRejectsHostileServers/expired manifest`; `TestExpiryBlocksUpdatesNeverUse` (installed data keeps working after expiry) |
| Wrong key | `TestVerifyManifestRejects/wrong key`; `TestInstallRejectsAndChangesNothing/wrong key`; `TestUpdateRejectsHostileServers/wrong key` |
| Oversize body | `TestFetchRejectsOversizeReplies` (Content-Length, chunked, bundle longer or shorter than the signed size); `TestUpdateRejectsHostileServers/oversize manifest`, `/bundle longer than signed` |
| Redirect to http | `TestFetchFollowsHTTPSRedirectsButNeverHTTP` (plain-http server fails the test if contacted); `TestUpdateRejectsHostileServers/bundle redirected to http`, `/manifest redirected to http` |
| Slow server | `TestFetchTimesOutOnSlowServers` (hanging server, dripping body, caller deadline); `TestNoticeNeverDelaysBeyondItsTimeout` |
| Offline: every command works from the baseline | `TestOfflineNeverTouchesTheNetwork` (0 requests recorded), `TestBaselineIsTheFallback`, `TestDataStatusOnTheBaseline`, `TestCacheTamperingFallsBackToBaseline`, `TestActiveKnowledgeUsesTheCacheAndFallsBack` |
| Check never runs in CI or off a terminal; opt-outs | `TestNoticeDisabledReasons`, `TestNoticeNeverRunsWhenDisabled`, `TestStartUpdateNoticeHook` (env and clock injected; request counts on a loopback host) |
| Once a day, repeats until updated, never auto-applied | `TestNoticeChecksOncePerDayAndRepeatsUntilUpdated` |
| Critical shown more prominently | `TestNoticeShowsCriticalMoreProminently` |
| Generic client name, no identifiers | `TestFetchHappyPathSendsOnlyAGenericClientName` (header allow-list: User-Agent, Accept, Accept-Encoding; bare path) |
| https only, TLS verified | `TestFetchRefusesInsecureBaseURLs`, `TestFetchVerifiesTLS`, `TestBaseURLRules` |
| Data only | `TestBundleCarriesDataOnly`, `TestUnpackRejectsHostileBundles`, `TestInstallRejectsAndChangesNothing/bundle with a script`, `/bundle with a traversal path` |
| Atomic activation, previous kept, rollback | `TestInstallActivatesAndKeepsPrevious`, `TestInterruptedInstallLeavesTheOldDataInUse`, `TestRollbackIsExplicitAndReversible`; every rejection test also compares a snapshot of the cache before and after |
| Build tool, test keys at test time | `TestBundleToolBuildVerifyAndInstall` (build, verify, byte-identical rebuild, install the tool's output), `TestBundleToolRefusesBadInput`, `TestPrivateKeyFormats`, `TestBundleMainRuns` (real `go run ./tools/bundle`) |
| Fuzz the manifest parser | `FuzzManifest` |
| No new dependencies | `go.mod` unchanged (module `encrypinv`, no requires) |
| Network only in `internal/datasync` | `tests/rules` passes |

## Checks that the tests can fail

Two mutations were applied to the production code and reverted afterwards:

- the redirect check in `fetch.go` disabled: `TestFetchFollowsHTTPSRedirectsButNeverHTTP` and `TestUpdateRejectsHostileServers/bundle_redirected_to_http` failed;
- the rollback comparison in `manifest.go` disabled: `TestVerifyManifestRejects/older_than_the_data_in_use`, `TestInstallRejectsAndChangesNothing/older_version`, `/older_than_the_baseline` and `TestUpdateRejectsHostileServers/older_version_served` failed.

A bug found by the tests while writing them: the once-a-day check treated "last check at exactly the current second" as due (`last.Before(now)` instead of `!last.After(now)`), so a second run in the same second retried; fixed in `notice.go`.

## Manual smoke run

```
$ go run . data status          # baseline 2026.12.0, no signing keys embedded yet, exit 0
$ go run . data update          # error: this build has no signing keys embedded yet (placeholder configuration) ..., exit 3, no request made
$ go run . data verify          # ok: baseline 2026.12.0 verified offline, exit 0
```

## Not run or not verified

- `go test -race`: cannot run on this machine (see CLAUDE.md). The notice uses one goroutine and files written with write-then-rename; no race detector run was made.
- Linux and macOS: not run. Windows file replacement via `os.Rename` was exercised by the tests; behaviour under antivirus scanning or two processes updating at once was not tested.
- A real terminal: the notice was exercised with `Env.IsTTY` injected, not in an interactive console.
- No real server, no real DNS, no real key: by rule. `https://updates.example.invalid` was never contacted.
- The orchestrator wiring (see report.md) is not in `commands.go` yet; the tests drive it through `commands.ApplyGlobalFlags` and `commands.StartUpdateNotice` exactly as the wiring will.
