# Stage 03 verification (real output, Windows 11, go1.26.7, git 2.47.1.windows.1)

## Gate on the merged tree (final run)

```
$ gofmt -l .
internal\datasync\keyfile.go
(exit 0)
```
The only file listed is stage 11's (`internal/datasync`, being written concurrently). Nothing of stage 03 is listed (`gofmt -l internal/core/walk internal/commands tests` prints nothing). Earlier in the session the same command listed other datasync files and `tests\core\walk_oracle_test.go`; the latter was fixed.

```
$ go vet ./...
(exit 0, no output)

$ go test ./... -count=1
ok  	encrypinv/tests/commands	5.462s
ok  	encrypinv/tests/core	21.585s
ok  	encrypinv/tests/feedback	4.835s
ok  	encrypinv/tests/rules	3.415s
ok  	encrypinv/tests/utils	3.084s
(other packages: no test files)
```

## Fuzz

```
$ go test -fuzz=FuzzIgnore -fuzztime=30s ./tests/core
fuzz: elapsed: 0s, gathering baseline coverage: 0/85 completed
fuzz: elapsed: 1s, gathering baseline coverage: 85/85 completed, now fuzzing with 12 workers
...
fuzz: elapsed: 30s, execs: 197485 (3285/sec), new interesting: 156 (total: 241)
PASS
ok  	encrypinv/tests/core	57.793s
```
No failures; no `testdata/fuzz` corpus was written. `FuzzWalkLines` (line helpers and `Classify` on arbitrary bytes) was added afterwards and runs its seeds in `go test`; it was not fuzzed for 30 s.

## Git oracle

`TestWalkIgnoreTableAgainstGit`: 77 table cases (of 81; four have names that cannot exist on Windows or are not ASCII) each built in a temp repo and compared with `git check-ignore --no-index -z --stdin` (`core.ignorecase=false`, no global excludes): all agree.

`TestWalkIgnoreRandomTreesAgainstGit`: 60 seeded random trees (nested `.gitignore` files, `.git/info/exclude`, negation, `**`, classes). Totals from the run: 3539 paths compared, 1786 ignored by git (so the comparison is not trivial); 0 disagreements. A one-off run with 400 trees (`trees := 400` in a temporary copy) also passed. The default stays at 60 (10 with `-short`) to keep the suite fast.

## Corpus: `go run . files D:\Encryp\test_repos --json`

70 files, `stats: {"source":"walk","files":70,"skipped":{},"missing":0}`, no warnings, 70 unique paths, no backslash in the output. Counts by (kind, context): config 17, doc 1, key 8, manifest 6, other 12, source/normal 20, source/test 2, source/vendored 4. Non-normal files: `go/vendor/legacy.go`, `java/vendor/LegacyHelper.java`, `javascript/node_modules/fake/index.js`, `python/vendor/third_party_hash.py` (vendored); `java/src/test/java/fx/CiphersTest.java`, `python/tests/test_hashes.py` (test). Spot rows: `manifests/pom.xml xml manifest`, `manifests/go.mod gomod manifest`, `config/ssh/sshd_config ssh-config config`, `pem/invalid_empty.pem pem key` (size 55, a header and footer with no body), `cpp/src/botan_cryptopp.cpp cpp source`. `TestWalkCorpus` asserts 28 such rows and that every file on disk is listed exactly once.

Byte-identical output:
```
$ for w in 1 2 8; do encryp-inv files D:/Encryp/test_repos --json --workers $w | sha256sum; done
309dba3f6b84da9f6b642f58b55ce8ee8fa72f6dbf3b7d1d2da4a54c5e36f46f *-
309dba3f6b84da9f6b642f58b55ce8ee8fa72f6dbf3b7d1d2da4a54c5e36f46f *-
309dba3f6b84da9f6b642f58b55ce8ee8fa72f6dbf3b7d1d2da4a54c5e36f46f *-
$ encryp-inv files 'D:\Encryp\test_repos' --json --no-git | sha256sum
309dba3f...36f46f *-
```
Also covered in tests: `TestWalkDeterministicAcrossRunsAndWorkers` (workers 1,2,3,8,16,0), `TestWalkCorpusIsIdenticalAcrossWorkersAndRuns`, `TestFilesDeterministicAcrossWorkersAndRuns`.

## Other behaviours checked by tests (all pass)

- Symlinks (this machine could create them): listed as `symlink` and not entered by default; with `--follow-symlinks` inside links followed, outside targets `escapes-root`, loop `symlink-loop` and terminates, broken link `unreadable`; symlinked root works.
- Binary (NUL in first 8 KiB), too-large, a sparse 3 GiB file listed in under a second without being read, empty file.
- git mode equals built-in list on a repo with nested/negated rules; tracked file deleted from disk counted in `stats.missing`; nested repository expanded; `.encrypinvignore` applied in git mode; scanning an ignored subdirectory of a repo uses the built-in matcher; missing git binary falls back with `source: walk`.
- Cancelled context returns `context.Canceled` (command exits 130).

## Coverage and skips

`go test -cover -coverpkg=encrypinv/internal/core/walk ./tests/core -run 'TestWalk|Fuzz'`: 85.8% of statements.
Skipped on this machine, with a message: `TestWalkUnreadableFile`, `TestWalkUnreadableDirectoryWarns` (Windows cannot remove read permission).
Not run: `go test -race` (documented local limitation), Linux/macOS, the Python corpus check (no corpus edits were made).
