# Stage 06 verification (real output, 2026-12-09, Windows 11, Go 1.23 language level)

## Gate

```
$ gofmt -l .
(empty)
$ go vet ./...
(clean)
$ go run . knowledge lock && go run . knowledge check
files: 14  entities: 237  names: 666  oids: 59  bindings: 607  signals: 0  profiles: nist  rules: 30 (2 unverified)
entities flagged verify (excluded from verdicts by default): 26
ok
$ go test ./... -count=1
ok  encrypinv/tests/commands  33.878s
ok  encrypinv/tests/core      42.127s
ok  encrypinv/tests/datasync  5.575s
ok  encrypinv/tests/feedback  12.665s
ok  encrypinv/tests/rules     6.700s
ok  encrypinv/tests/utils     6.083s
```

`go test -race` was not run (not possible on this machine, see CLAUDE.md).

## The reported problem, before and after

Before: `scan D:\Encryp\test_repos\python --stats` gave `observations: 96, findings: 0`.

After:

```
files: 13 seen, 11 read; skipped: no-reader=2
no reader for: json=1 jsonl=1
observations: 96
findings: 27 total; resolved 24, ambiguous 1, unknown 2
```

## Determinism

`scan test_repos --format json --rel-to test_repos` with `--workers 1`, `--workers 8` and the default all hash to `f5452759a10b8e7a8a9e1852a168380712038dc156ce0d805444f6eeaf4f9385`.

## Score (go, python, java truth; final tree)

```
strict, composite=parts:    Overall (micro): TP 56  FP 4  FN 9  precision 0.933  recall 0.862  F1 0.896
lenient, composite=parts:   Overall (micro): TP 57  FP 3  FN 8  precision 0.950  recall 0.877  F1 0.912
strict, composite=primary:  Overall (micro): TP 56  FP 3  FN 9  precision 0.949  recall 0.862  F1 0.903
lenient, composite=primary: Overall (micro): TP 57  FP 2  FN 8  precision 0.966  recall 0.877  F1 0.919
per language (strict, parts): go 16/1/2  java 17/1/1  python 23/2/6   (TP/FP/FN)
whole corpus (12 dirs, strict, parts): TP 56 FP 4 FN 122  P 0.933  R 0.315  F1 0.471
```

Details and causes: `benchmark-baseline.md`.

## Tests added in step 5

- `tests/core/scan_engine_test.go`: `TestScanengKeywordArguments`, `TestScanengParamsOnlyRefinesEarlierUse`, `TestScanengDefaultMode`, `TestScanengEntityCandidates`, `TestScanengAbsorbRestatedCall` (all with the synthetic knowledge base).
- `tests/core/knowledge_bindings_test.go`: `TestBindingsKeywordParamsOnlyDefaultMode`, `TestBindingsEntityCandidates` (accept and reject cases for each new field).
- `tests/core/testdata/bindings/{python,java}/manifest.json` and fixtures: groups `py-liboqs` and `java-keygen-init`; the existing `py-cryptography-keys` hit for `ec.generate_private_key` now lists the ambiguous (empty-entity) result.
- Phase 1 tests updated for the symbol-key change (synthetic reader and `scanengMatch` add the imports that make Python and Go symbols legitimate; `scanengMatchRaw` is used by the import-gate test).
