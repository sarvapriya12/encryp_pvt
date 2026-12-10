# Stage 09 verification after feedback

Windows 11, Go 1.26. Commands were run from D:\Encryp\codex-work\Encryp. Fixtures under D:\Encryp\test_repos were read as data only.

## Formatting and dependency graph

- gofmt -l .: exit 0, but printed .gotmp\go-build2169244618\b001\_testmain.go (generated and outside Stage 09 ownership).
- gofmt -l on every owned reader directory and reader test file: no output.
- go list -deps ./internal/core/readers/... | Select-String gotreesitter: no output.

## Vet and build

- go vet ./...: exit 0, no output. For this run GOCACHE and GOTMPDIR pointed under the system temp directory.
- CGO_ENABLED=0 go build ./...: exit 0, no output.

## Strict corpus

Command: go test ./tests/core -run 'Test(CreaderCorpus|CppreaderCorpus|JsreaderCorpus|TsreaderCorpus|RustreaderCorpus|CsreaderCorpus|CfgreaderCorpus|MfreaderCorpus|PemreaderCorpus)' -v -count=1

- C 14/16 TP/UNK, 2/2 TN: c-rsa-pkcs1, c-handwritten-chacha fail.
- C++ 7/7, 2/2: pass.
- JavaScript 16/16, 2/2: pass.
- TypeScript 6/7, 2/2: ts-ml-kem fails.
- Rust 10/13, 2/2: rs-ring-gcm, rs-rsa-pkcs1, rs-ml-kem fail.
- C# 16/16, 2/2: pass.
- Config 16/16, 3/3: pass.
- Manifest 15/15, 5/5: pass.
- PEM 7/7, 1/1: pass.

The helper checks token-boundary evidence on the labelled line, rejects empty matches, checks line bounds and duplicate tuples, and checks comment/prose TNs. Focused exact idiom tests for all nine readers passed.

## Fuzz

Each command used go test -run '^$' -fuzz '^Fuzz<Name>$' -fuzztime=15s -parallel=1 ./tests/core. All exited 0:

| Target | Result | Reported duration |
|---|---|---:|
| FuzzCreader | PASS | 16.427s |
| FuzzCppreader | PASS | 15.480s |
| FuzzJsreader | PASS | 16.482s |
| FuzzTsreader | PASS | 16.381s |
| FuzzRustreader | PASS | 16.488s |
| FuzzCsreader | PASS | 16.494s |
| FuzzCfgreader | PASS | 16.399s |
| FuzzMfreader | PASS | 15.497s |
| FuzzPemreader | PASS | 15.867s |

## Full test gate

go test ./... -count=1 with the workspace Go environment exited 1. The owned test failures are the six strict IDs above. Existing tests/commands and tests/core score tests also fail because tests/core/testdata/score/corpus has no ground_truth.jsonl. Other package tests passed.

A second run with GOCACHE and GOTMPDIR under the system temp directory also exited 1, adding walk: Access is denied failures in command, scan, and walk tests because that temp location is outside the allowed workspace for those subprocesses. The workspace-environment run above is the representative test result.

The generated .gotmp and .gocache directories could not be removed: an absolute-path-checked PowerShell Remove-Item command was rejected by automatic policy review as blocked by policy. They are outside the Stage 09 edit paths.
