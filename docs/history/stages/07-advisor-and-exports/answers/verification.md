# Stage 07 verification (2026-12-10)

```
$ gofmt -l .   (spike modules excluded)
$ go vet ./...
ok
$ go test ./... -count=1
ok  	encrypinv/tests/commands	2.396s
ok  	encrypinv/tests/core	48.549s
ok  	encrypinv/tests/datasync	8.279s
ok  	encrypinv/tests/feedback	0.785s
ok  	encrypinv/tests/rules	4.147s
ok  	encrypinv/tests/utils	3.605s
$ go run . knowledge check
ok
$ CGO_ENABLED=0 go build ./...
ok
$ scan test_repos | score
Overall (micro): TP 151  FP 30  FN 27  precision 0.834  recall 0.848  F1 0.841
```

SARIF and CBOM schema validation runs inside go test (TestExportGoldenAndSchema, TestExportCorpusValidates) against docs/third_party.
