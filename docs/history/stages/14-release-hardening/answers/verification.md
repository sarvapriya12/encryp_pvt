# Stage 14 verification (2026-12-10, Windows 11, go1.26.7)

```
$ gofmt -l .   (spike modules under stages/ excluded)
$ go vet ./...
ok
$ go test ./... -count=1
ok  	encrypinv/tests/commands	9.987s
ok  	encrypinv/tests/core	70.242s
ok  	encrypinv/tests/datasync	22.377s
ok  	encrypinv/tests/e2e	18.484s
ok  	encrypinv/tests/feedback	0.849s
ok  	encrypinv/tests/rules	11.404s
ok  	encrypinv/tests/utils	8.769s
$ go vet -tags gotreesitter_no_copyleft ./...
ok
$ go test -tags gotreesitter_no_copyleft ./... -count=1
ok  	encrypinv/tests/commands	3.127s
ok  	encrypinv/tests/core	58.745s
ok  	encrypinv/tests/datasync	12.975s
ok  	encrypinv/tests/e2e	9.294s
ok  	encrypinv/tests/feedback	1.696s
ok  	encrypinv/tests/rules	3.804s
ok  	encrypinv/tests/utils	3.193s
$ go run . knowledge check
files: 21  entities: 237  names: 692  oids: 59  bindings: 962  signals: 9  profiles: nist  rules: 30 (2 unverified)
entities flagged verify (excluded from verdicts by default): 32
ok
$ CGO_ENABLED=0 go build ./...
ok
```

## Reproducible build
Two release-style builds (CGO_ENABLED=0, tag, -trimpath, -buildvcs=false, version ldflags) from two different directories on this machine gave the same SHA-256 (76f86b95...9f12), 20,543,488 bytes. All six release targets (linux, darwin, windows x amd64, arm64) cross-compiled. This was run before the two reader fixes; it was not repeated across machines.

## Fuzzing
Every target ran 6 s. Two failed (JS reader panic on ".A=0", Python reader invalid output on "def"); both fixed, inputs kept in tests/core/testdata/fuzz/. The nine source-reader targets then ran 20 s each without a failure. This is smoke fuzzing, not a long campaign.

## Not run
- goreleaser check and snapshot build: goreleaser is not installed.
- govulncheck: not installed.
- go test -race: does not work on this machine.
- The GitHub Actions workflow has never run (no repository).
