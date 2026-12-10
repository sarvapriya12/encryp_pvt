# Stage 01 verification (run 2026-12-09, Windows 11, Go go1.26.7 windows/amd64, module language level go 1.23)

All output below is real. Commands ran from `D:\Encryp\Encryp`.

## Gate

```
$ gofmt -l .
tests\core\walk_oracle_test.go            <- not a stage 01 file (stage 03); every stage 01 file is clean
$ go vet ./...
(no output, exit 0)
$ go test ./... -count=1
ok  encrypinv/tests/commands   5.923s
ok  encrypinv/tests/core       13.607s
ok  encrypinv/tests/feedback   9.236s
ok  encrypinv/tests/rules      3.463s
ok  encrypinv/tests/utils      2.637s
(packages without test files listed as "no test files")
$ go run . knowledge check
files: 10  entities: 229  names: 651  oids: 59  bindings: 0  signals: 0  profiles: nist  rules: 30 (2 unverified)
entities flagged verify (excluded from verdicts by default): 23
ok
(exit 0)
$ ENCRYP_CORPUS=D:\Encryp\test_repos go test ./tests/core -run Corpus -count=1 -v
--- PASS: TestKnowledgeCorpusCoverage
--- PASS: TestScoreRealCorpusPerfect / Empty / Noisy / NearMiss / Loads   (stage 04 tests matching "Corpus")
$ python D:\Encryp\test_repos\tools\gen_ground_truth.py --check
total 208 cases   (corpus untouched)
```

Coverage of `internal/core/knowledge` by the tests in `tests/core` (`go test ./tests/core -count=1 -cover -coverpkg=./internal/core/knowledge`): 95.3% of statements. Running only the `Knowledge|Embedded` subset gives 51.3%, so the 95.3% figure needs the whole package (stage 04 and other tests also load the knowledge base).
Fuzz: `go test ./tests/core -run xxx -fuzz FuzzKnowledgeLoad -fuzztime 10s` ended PASS (last progress line: 145,214 execs, 205 interesting inputs). `FuzzNormalizeNeverMerges` is also in the test suite; its seed corpus runs in every `go test`, a longer fuzz run of it was not recorded here.
`-race` was not run (cannot on this machine, see CLAUDE.md).

## Tamper detection (acceptance criterion)

`TestCommandCheckFailsWhenEditedWithoutLocking` copies the data to a temp dir, edits one note in `entities/hash.json`, and runs `knowledge check --dir`: exit 1 with `modified since it was locked`. After `knowledge lock --dir` the check exits 0. `TestCommandLockRefusesInvalidData` shows `lock` refuses invalid data and leaves LOCK.json untouched. `TestEmbeddedDataMatchesLock` makes `go test` fail if a data file is edited without re-locking.

## Primary documents fetched for this stage (access date 2026-12-09)

Saved as text under the session scratchpad `...\scratchpad\docs\` (temporary, will not persist; the entity `sources` carry the URLs). Fetched: 143 RFC texts (for example 2104, 2246, 2268, 3447, 4253, 5116, 5246, 5656, 6151, 7465, 7518, 7748, 8017, 8018, 8032, 8446, 8996, 9142, 9580, 9794, 10024), NIST FIPS 180-4, 186-5, 197, 198-1, 202, 203, 204, 205 and the FIPS 206 pages, NIST IR 8547 (final and IPD), SP 800-131A Rev. 2 and Rev. 3 IPD, SP 800-52 Rev. 2, SP 800-57 Pt 1 Rev. 5, SP 800-67 Rev. 2, SP 800-90A Rev. 1, SP 800-38A to F, 108 Rev. 1, 132, 185, 208, 227, 232, 56A/B/C, csrc pages for the PQC project and round 4, IANA JOSE, TLS and SSH registries, and the Java standard-names, OpenSSL, Node, .NET, WebCrypto and RustCrypto pages used for name checks.
"Fetched" is not "read end to end". Each entity `notes` says when a claim was not re-read; those entities carry `verify` (see open-questions.md).

## OIDs

The generator refused any `oids` value that did not appear in a fetched primary document (RFC ASN.1 modules and NIST text). All 59 OIDs in the shipped data passed. The secp256k1 OID was dropped because no fetched document lists it. OIDs for AES by mode and size are not registered (see decisions.md). Lookups are tested in `TestResolveOID`. `knowledge check` prints `oids: 59`.

## Ecosystem names

A throwaway script (session scratchpad, not in the repo) checked each name under `names` and `scoped_names` against that ecosystem's own listing: JCA names against the Java standard-names text, JOSE against the IANA registry, TLS against the IANA cipher-suite CSVs, SSH against the IANA SSH page plus RFC 5656, `hashlib` against `hashlib.algorithms_available` (Python 3.14.0), OpenSSL against `openssl list` output and `openssl ciphers` plus doc pages, Node against `crypto.getHashes/getCiphers/getCurves`, Go via `go doc`, and .NET, WebCrypto and RustCrypto against saved documentation pages.
Final run: `ok 321 bad 2 skipped 0`. The 2 are SSH `ecdsa-sha2-nistp384` and `ecdsa-sha2-nistp521`: IANA lists the pattern `ecdsa-sha2-*` and RFC 5656 defines the names as `ecdsa-sha2-` plus the curve identifier, but only the nistp256 form appears literally. Kept, with RFC 5656 as source.
Names that failed earlier runs were removed from the data: JCA `AES_128/...` forms, JCA `SHA1`, Node `rc4`, the `curve25519-sha256@libssh.org` and `@openssh.com` SSH names, Go `crypto/cipher.NewGCM`, Python `AES`.
Limits: the script confirms a spelling exists in that ecosystem's listing; it does not prove the spelling means that algorithm. Flat `aliases` were not machine-checked.
