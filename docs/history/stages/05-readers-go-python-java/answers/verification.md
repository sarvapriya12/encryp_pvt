# Stage 05 verification (orchestrator, 2026-12-09, Windows 11, go1.26.7)

Per-reader runs (fuzz, real-world sets) are in go-reader/, java-reader/, python-reader/verification.md. Commands below were re-run by the orchestrator after all three readers finished.

```
$ gofmt -l . | grep -v spikes
$ go vet ./...
exit 0
$ go test ./... -count=1
ok  	encrypinv/tests/commands	3.937s
ok  	encrypinv/tests/core	32.224s
ok  	encrypinv/tests/datasync	14.517s
ok  	encrypinv/tests/feedback	3.313s
ok  	encrypinv/tests/rules	1.583s
ok  	encrypinv/tests/utils	1.144s
$ go test -tags gotreesitter_no_copyleft ./tests/core -run "Javareader|Goreader|Pyreader" -count=1
ok  	encrypinv/tests/core	3.314s
$ go list -deps ./... | grep -c gotreesitter   (default build)
0
$ go list -deps -tags gotreesitter_no_copyleft ./internal/core/readers/java | grep -c gotreesitter
24
$ CGO_ENABLED=0 go build ./...
ok
```
