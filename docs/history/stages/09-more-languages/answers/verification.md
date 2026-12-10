# Stage 09 verification (2026-12-09)

The first `knowledge lock` after writing `config.json` refused four positive snippet `expect` values that named labels rather than entity IDs; `knowledge check` also reported the new file absent from the lock. The snippets were corrected (`TLS-1.0`, `ssh-dh-group1-sha1`) and the data was locked again. A full test run then exposed old tests whose expectations predated manifest/config registration; these were updated to assert the new default manifest mention and config signal. An unverified SSH alias added to the previously primary-confirmed 3DES entity failed `TestUnconfirmedFactsStayFlagged`; that alias and a similar TLS alias were removed, preserving the original verification state.

Final gate output:

```text
> gofmt -l .
(no output; exit 0)
> go vet ./...
(no output; exit 0)
> go test ./... -count=1
ok  encrypinv/tests/commands  2.305s
ok  encrypinv/tests/core      14.343s
ok  encrypinv/tests/datasync  3.911s
ok  encrypinv/tests/feedback  0.937s
ok  encrypinv/tests/rules     3.625s
ok  encrypinv/tests/utils     3.278s
(other packages: [no test files]; exit 0)
> $env:CGO_ENABLED='0'; go build ./...
(no output; exit 0)
> go run . knowledge lock
locked 21 files in data/knowledge/LOCK.json
> go run . knowledge check
files: 21  entities: 237  names: 679  oids: 59  bindings: 665  signals: 9  profiles: nist  rules: 30 (2 unverified)
entities flagged verify (excluded from verdicts by default): 32
ok
```

Strict scan and score commands, with full raw results retained in the named artifacts:

```text
> go run . scan D:\Encryp\test_repos --format json --rel-to D:\Encryp\test_repos --output stages/09-more-languages/answers/corpus-findings.json
wrote 172 findings to stages/09-more-languages/answers/corpus-findings.json
> go run . score --truth D:\Encryp\test_repos --findings stages/09-more-languages/answers/corpus-findings.json --json > stages/09-more-languages/answers/strict-score.json
(exit 0)
> go run . score --truth D:\Encryp\test_repos --findings stages/09-more-languages/answers/corpus-findings.json --json --lenient > stages/09-more-languages/answers/lenient-score.json
(exit 0)
> go run . scan D:\Encryp\test_repos --format json --rel-to D:\Encryp\test_repos --composite primary --output stages/09-more-languages/answers/corpus-primary-findings.json
wrote 166 findings to stages/09-more-languages/answers/corpus-primary-findings.json
> go run . score --truth D:\Encryp\test_repos --findings stages/09-more-languages/answers/corpus-primary-findings.json --json > stages/09-more-languages/answers/primary-score.json
(exit 0)
```

The strict scorer output reports TP 149 / FP 15 / FN 29 and zero TN lines hit. Lenient: 151/13/27. Primary composite strict: 148/10/30. `TestMorePEMCorpusScore` reported 7/0/0 for PEM; manifest positive/negative fixtures asserted only `mentioned` evidence. The nginx hybrid finding was `X25519MLKEM768`, primitive `key-agreement`, flags `[hybrid-pq]`. No race test was run on this Windows host.
