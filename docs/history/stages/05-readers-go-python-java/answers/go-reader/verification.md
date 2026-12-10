# Go reader verification (2026-12-09)

- `gofmt -l .` : no output
- `go vet ./...` : no output
- `go test ./... -count=1` : all packages ok (tests/core 32.99s)
- `go test ./tests/core -run Goreader -count=1 -v` : 19 Goreader tests pass; TP 18 of 18, TN 2 of 2
- `go test ./tests/core -run '^$' -fuzz=FuzzGoreaderRead -fuzztime=30s` : PASS, 115,341 execs on the final reader build (264,031 on an earlier build), 401 corpus entries, no failure
