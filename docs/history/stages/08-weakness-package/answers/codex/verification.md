# Stage 08 verification (2026-12-09)

Initial snapshot gate: `gofmt -l .` printed `internal\commands\scan.go`; `go vet ./...` and `CGO_ENABLED=0 go build ./...` exited 0. `go test ./... -count=1` failed in `tests/core` and `tests/commands`: the small scoring corpus lacked `ground_truth.jsonl`, config tests expected lines 10/2/1 where the parser correctly reported 8/6/2, and a corpus path pointed to `codex-work2/test_repos` rather than `D:/Encryp/test_repos`. A later full run exposed the nondeterministic request-count assertion in `TestNoticeNeverDelaysBeyondItsTimeout`; it was changed to assert that a second same-day run makes no additional request.

After fixes:

```text
> gofmt -l .
(no output; exit 0)
> go vet ./...
(no output; exit 0)
> go test ./... -count=1
ok  encrypinv/tests/commands  11.837s
ok  encrypinv/tests/core      32.413s
ok  encrypinv/tests/datasync  6.389s
ok  encrypinv/tests/feedback  0.599s
ok  encrypinv/tests/rules     6.985s
ok  encrypinv/tests/utils     6.242s
(all other listed packages: [no test files]; exit 0)
> $env:CGO_ENABLED='0'; go build ./...
(no output; exit 0)
> go test ./tests/core -run 'TestResolve|TestSuppress|TestEncconfig' -count=1
ok  encrypinv/tests/core  1.991s
```

The strict benchmark command was `go run . scan D:\Encryp\test_repos --format json --rel-to D:\Encryp\test_repos | go run . score --truth D:\Encryp\test_repos --findings - --json`. Its output reported `overall: tp 60, fp 3, fn 118, precision 0.952381, recall 0.337079, f1 0.497925`; `true_negatives: cases 29, cases_hit 0, false_positives 0`. A scanner query of the four acceptance lines showed resolved MD5, SHA-1, AES-CBC and unknown `algo = os.environ["HASH_ALGO"]` respectively. No race test was run on this Windows host.
