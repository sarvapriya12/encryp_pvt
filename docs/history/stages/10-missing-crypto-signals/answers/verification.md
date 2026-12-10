# Stage 10 verification

All commands run from `D:\Encryp\Encryp` on Windows 11, Go 1.26.7 (language level 1.23). Real output below; nothing edited by hand except trimming `no test files` lines.

## Gate

```
$ gofmt -l .
(exit 0)
$ go vet ./...
(exit 0)
$ go test ./... -count=1
ok  	encrypinv/tests/commands	6.139s
ok  	encrypinv/tests/core	16.637s
ok  	encrypinv/tests/datasync	3.990s
ok  	encrypinv/tests/feedback	5.218s
ok  	encrypinv/tests/rules	3.790s
ok  	encrypinv/tests/utils	1.934s
$ go run . knowledge check
files: 14  entities: 237  names: 666  oids: 59  bindings: 607  signals: 9  profiles: nist  rules: 30 (2 unverified)
entities flagged verify (excluded from verdicts by default): 26
ok
```

`-race` was not run (it cannot run on this machine, see CLAUDE.md). One earlier full run showed `TestFetchTimesOutOnSlowServers` (datasync, timing) fail once under load; it passed on the next two runs and in the final run above.

## Signals tests (`go test ./tests/core -run TestSignals -count=1 -v`, top-level tests)

```
--- PASS: TestSignalsValidation (0.00s)
--- PASS: TestSignalsDataValidation (0.00s)
--- PASS: TestSignalsDataBackwardCompatible (0.00s)
--- PASS: TestSignalsShippedData (0.01s)
--- PASS: TestSignalsCorpusGoPythonJava (0.07s)
--- PASS: TestSignalsURLGuards (1.36s)
--- PASS: TestSignalsEvidenceRedactsSecrets (0.03s)
--- PASS: TestSignalsFindingsAreCandidates (0.02s)
--- PASS: TestSignalsDeferToAlgorithmFindings (0.02s)
--- PASS: TestSignalsWeakRandomnessNeedsAHint (0.18s)
--- PASS: TestSignalsRunContextsAndSwitch (0.09s)
--- PASS: TestSignalsNoSignalsFlag (0.07s)
--- PASS: TestSignalsEngineKnowsNoNames (0.00s)
--- PASS: TestSignalsFixtures (0.02s)
--- PASS: TestSignalsEveryRuleAndPatternIsExercised (0.02s)
--- PASS: TestSignalsNegativeForNamesRealSignals (0.02s)
ok  	encrypinv/tests/core	2.249s
```

`TestSignalsFixtures` runs 18 fixture files (go, python, java through the real readers; c, csharp, js, python-attrs, rust, config as observation fixtures) and asserts the exact set of (line, signal, pattern) hits; `TestSignalsEveryRuleAndPatternIsExercised` requires a positive fixture for every one of the 67 patterns and a negative fixture for every one of the 9 signals. Fuzz: `go test ./tests/core -run XXX -fuzz FuzzSignalsMatch -fuzztime 20s` ran 82,130 executions, no failure.

## False-positive guards (what is asserted)

- https, ldaps, sftp, ssh endpoints: nothing (`TestSignalsURLGuards`, 4 cases; go/python/java/js/config negatives).
- Loopback: localhost (any case), `127.0.0.0/8`, `[::1]`, `0.0.0.0`, `*.localhost`: nothing, in code and in config.
- Example, test and documentation hosts: example.com/.org/.net and subdomains, `.test`, `.example`, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32: nothing.
- `.invalid`: nothing in code; a candidate in configuration values (open-questions.md item 1).
- XML namespace/licence hosts and `.dtd/.xsd/...` identifiers: nothing.
- Not one whole URL (bare `http://`, `http://%s/`, `${HOST}`, `{host}`, `<h>`, `host:port`, a sentence containing a URL): nothing.
- Comments, docstrings and Javadoc containing `http://`, `ftp://`, `verify=False`, `InsecureSkipVerify: true`, `ssl.CERT_NONE`, `algorithm="none"`, `TLSv1`, `(h, s) -> true` in the Go, Python and Java negatives: nothing (readers never emit them); `TestSignalsRunContextsAndSwitch` repeats this on a temporary tree with `.md`, commented `.go` and `.py` files.
- `verify=True`, `InsecureSkipVerify: false`, `rejectUnauthorized: true`, `SSL_VERIFY_PEER`, `CURLOPT_SSL_VERIFYPEER 1L`, `TLSv1.2/1.3`, `jwt HS256/RS256`, `crypto/rand`, `secrets`, `SecureRandom`, `rand` in `roll_dice`/`shuffle`: nothing.
- A `BiPredicate` lambda `(a, b) -> true` in a file that imports only `SSLContext`: nothing.
- `algorithm: "none"` of a compression library (no JWT import): nothing.
- `listen 443 ssl`, `listen 8080`, `listen [::]:443 ssl http2`, `listen 80 ssl`: nothing; `ssl_protocols TLSv1.2 TLSv1.3 -SSLv3`: nothing.

Result: all pass. Real-code spot check (not a test): scanning `golang.org/x` and `anthropics` from the Go module cache gave plaintext-http hits only on real `http://` strings (for example a generator that downloads from `http://www.unicode.org`, test files tagged `test`), and one false positive class that was fixed during the stage (a DTD identifier compared in `x/net/html`, now excluded by the `.dtd` rule). No precision claim is made from that.

## Scan and score (signal, tls, jwt categories)

```
$ encryp-inv scan D:\Encryp\test_repos --format json --rel-to D:\Encryp\test_repos --no-signals | cmp - before.json
(no output: identical to the pre-stage output)

$ encryp-inv scan D:\Encryp\test_repos --format json --rel-to D:\Encryp\test_repos | encryp-inv score --truth D:\Encryp\test_repos --findings -
```

Full before/after tables (strict and lenient, per language, per category) are in `scores.md`. Summary, strict: whole corpus TP 56 -> 59, FP 4 -> 4, FN 122 -> 119 (P 0.933 -> 0.937, R 0.315 -> 0.331); go+python+java rows R 0.862 -> 0.908, F1 0.896 -> 0.922; signal category 1/0/9 -> 3/0/7; tls 2/0/7 -> 3/0/6; jwt unchanged 1/1/4.

Signal findings on the corpus (all three readable directories): go/app/crypto.go:65:21, java/src/main/java/fx/Signals.java:15:39, python/app/signals.py:8:12, all `signal-tls-verification-disabled`. `scan go` shows both findings of line 65, one per label:

```
go/app/crypto.go:65:21  resolved  signal: possible insecure configuration: TLS certificate verification may be disabled: InsecureSkipVerify is true (evidence: cry...  -  called  high  insecure-config,missing-crypto  security  signal-tls-verification-disabled
go/app/crypto.go:65:47  resolved  TLS-1.0  encrypt  called  high  deprecated  security  go-crypto-tls-Config-MinVersion
```

## Knowledge data

`go run . knowledge lock` was run after every edit of `data/knowledge/signals.json`; `go run . knowledge check` prints `ok` (14 files, 9 signals) and `TestEmbeddedDataMatchesLock` passes.
