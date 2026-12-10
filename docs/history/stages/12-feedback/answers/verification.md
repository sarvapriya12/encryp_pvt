# Stage 12 verification

Run on 2026-12-09, Windows 11, Go 1.26.7, Node v24.12.0. Real output below, trimmed only where marked.

## gofmt
```
$ gofmt -l .
(exit 0, no files listed)
```

## go vet (full module)
```
$ go vet ./...
(exit 0)
```

## Go tests of this stage (verbose, PASS/FAIL lines only)
```
$ go test ./tests/feedback ./tests/rules -count=1 -v
--- PASS: TestLoadConfigDefaultsAndOverrides (0.00s)
--- PASS: TestPlaceholderEndpointMakesNoRequest (0.00s)
--- PASS: TestCancelledContextIsReported (0.00s)
--- PASS: TestMaxBodyFits (0.00s)
--- PASS: TestBodyOverLimitNotSent (0.00s)
--- PASS: TestOverlongCommentFlagRejectedLocally (0.00s)
--- PASS: TestPoWCancelled (0.00s)
--- PASS: TestNonInteractiveRequiresFlagsAndYes (0.00s)
    --- PASS: TestNonInteractiveRequiresFlagsAndYes/no_flags (0.00s)
    --- PASS: TestNonInteractiveRequiresFlagsAndYes/rating_without_yes (0.00s)
    --- PASS: TestNonInteractiveRequiresFlagsAndYes/yes_without_rating (0.00s)
--- PASS: TestPoWVectorAndVerify (0.00s)
--- PASS: TestMarshalIsExactAndMinimal (0.00s)
--- PASS: TestOverlongCommentMessageIsClear (0.00s)
--- PASS: TestCommandHelp (0.00s)
--- PASS: TestCommandPlaceholderEndpointFailsWithLink (0.00s)
--- PASS: TestInteractiveDeclineSendsNothing (0.00s)
--- PASS: TestPayloadValidation (0.00s)
    --- PASS: TestPayloadValidation/good (0.00s)
    --- PASS: TestPayloadValidation/1000_multibyte_runes_(4000_bytes) (0.00s)
    --- PASS: TestPayloadValidation/whitespace_only_counts_as_empty (0.00s)
    --- PASS: TestPayloadValidation/newline_and_tab_ok (0.00s)
    --- PASS: TestPayloadValidation/escape_char (0.00s)
    --- PASS: TestPayloadValidation/1001_multibyte_runes (0.00s)
    --- PASS: TestPayloadValidation/empty_rating (0.00s)
    --- PASS: TestPayloadValidation/1001_ascii (0.00s)
    --- PASS: TestPayloadValidation/1000_ascii (0.00s)
    --- PASS: TestPayloadValidation/bad_with_comment (0.00s)
    --- PASS: TestPayloadValidation/unknown_rating (0.00s)
    --- PASS: TestPayloadValidation/okay_upper (0.00s)
    --- PASS: TestPayloadValidation/invalid_utf8 (0.00s)
    --- PASS: TestPayloadValidation/nul_byte (0.00s)
--- PASS: TestInteractiveSendPreviewEqualsBytesSent (0.01s)
--- PASS: TestInteractiveOverlongCommentReasks (0.01s)
--- PASS: TestServerFailurePrintsLink (0.00s)
--- PASS: TestRequestCarriesNothingExtra (0.00s)
--- PASS: TestRedirectIsNotFollowed (0.01s)
--- PASS: TestDelete (0.01s)
--- PASS: TestBadReceiptAndHugeReply (0.01s)
--- PASS: TestHarderProofIsRetriedOnce (0.01s)
--- PASS: TestCommandExitCodes (0.15s)
--- PASS: TestTimeout (0.15s)
ok  	encrypinv/tests/feedback	4.410s
--- PASS: TestNoNetworkOutsideAllowedPackages (0.01s)
--- PASS: TestBoundaryFailsOnForbiddenImport (0.45s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/net (0.04s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/net/http (0.07s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/net/http/httptest (0.03s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/net/rpc (0.02s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/net/smtp (0.04s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/net/textproto (0.14s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/crypto/tls (0.02s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/golang.org/x/net/http2 (0.05s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/google.golang.org/grpc (0.02s)
    --- PASS: TestBoundaryFailsOnForbiddenImport/C (0.02s)
--- PASS: TestBoundaryCatchesRenamedAndTestFileImports (0.03s)
--- PASS: TestBoundaryReportsUnparsableFiles (0.02s)
--- PASS: TestPlaceholderURLsAreNotHardCodedInGo (0.01s)
ok  	encrypinv/tests/rules	2.349s
```

## Full gate
```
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
?   	encrypinv/internal/feedback	[no test files]
?   	encrypinv/internal/utils	[no test files]
ok  	encrypinv/tests/commands	6.272s
ok  	encrypinv/tests/core	34.352s
ok  	encrypinv/tests/feedback	5.688s
ok  	encrypinv/tests/rules	2.271s
ok  	encrypinv/tests/utils	1.974s
```

## Worker unit tests (Node, no network, no npm install)
```
$ node --version
v24.12.0
$ cd deploy/feedback-worker && node --test "test/*.test.ts"
✔ accepts a valid review, returns a receipt, stores only the hash (33.2203ms)
✔ no IP address (or anything derived from it by a plain hash) is stored (8.259ms)
✔ rejects: wrong content type, oversize body, bad proof of work, bad JSON (57.828ms)
✔ a declared Content-Length over the cap is refused without reading (0.7549ms)
✔ per-source rate limit: 5 per hour, other sources unaffected, next hour allowed (53.2764ms)
✔ global daily cap stops new reviews and resets the next UTC day (33.6642ms)
✔ delete by receipt: works once, then 404; other receipts and counts untouched (7.8667ms)
✔ routing: no endpoint reads reviews; wrong methods refused (1.0246ms)
✔ retention: purge deletes reviews older than 12 months and stale rate rows, keeps counts (20.5931ms)
✔ insert is atomic: a failing counts write leaves no review behind (2.0245ms)
✔ schema refuses a rating outside the enum and an over-long comment (1.0688ms)
✔ content type: application/json only (1.4773ms)
✔ parseReview accepts the three ratings and an optional comment (1.3404ms)
✔ parseReview rejects everything else (0.5284ms)
✔ comment limit counts code points, as the CLI does (1.3891ms)
✔ leadingZeroBits (0.2104ms)
✔ proof of work: the Go client's token verifies (9.3005ms)
✔ proof of work: rejections (0.7318ms)
✔ receipts are 128 random bits, hashed before storage (0.8746ms)
✔ source normalisation: IPv6 is reduced to its /64 (0.3657ms)
✔ source bucket: stable within an hour, unlinkable across hours and secrets (2.3547ms)
✔ dates and retention cutoff (1.0882ms)
✔ parseIntVar clamps and falls back (0.1662ms)
✔ no logging calls in Worker source (2.2164ms)
✔ the connecting address is read in exactly one place and never stored (2.8701ms)
✔ the schema has no column that could hold an address or identifier (0.5217ms)
✔ wrangler.toml: Workers Logs off, no public workers.dev, no previews, daily cron (0.6302ms)
ℹ tests 27
ℹ suites 0
ℹ pass 27
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 366.2174
```

## Not run, and why

- `tsc` type check of the Worker: the global `tsc` shim in this environment is broken (`Cannot find module ...\typescript\bin\tsc`), and `npm install` is not allowed (network is for reading documentation only). The tests run TypeScript through Node's type stripping, which checks syntax but not types.
- `wrangler dev`, `wrangler deploy`, any real D1 or Workers runtime: not installed, and out of scope (no deploy, no account).
- `go test -race`: cannot run on this Windows machine (CLAUDE.md); Linux/macOS CI.

## Notes

- An earlier full run of `go test ./...` showed one failure in `tests/commands` (`TestFilesDeterministicAcrossWorkersAndRuns`, `unknown command "--json"`), from another stage's files being edited at the same time. It is not in this stage's code; the run above, taken later, is green.
- Negative test for the network boundary: `TestBoundaryFailsOnForbiddenImport` builds a temporary module with a scanner package that imports each of ten network-capable paths (`net`, `net/http`, `net/http/httptest`, `net/rpc`, `net/smtp`, `net/textproto`, `crypto/tls`, `golang.org/x/net/http2`, `google.golang.org/grpc`, `"C"`) and requires exactly one violation, while the same import in `internal/feedback` is accepted. It never writes into the real tree, so it cannot disturb other stages building at the same time.
