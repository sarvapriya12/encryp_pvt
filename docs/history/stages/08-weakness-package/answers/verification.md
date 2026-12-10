# Stage 08: verification

Run from `D:\Encryp\Encryp` on Windows 11, Go 1.23 language level.

| Check | Command | Result |
|-------|---------|--------|
| format | `gofmt -l .` | empty |
| vet | `go vet ./...` | clean |
| tests | `go test ./... -count=1` | all packages ok (tests/commands, core, datasync, feedback, rules, utils) |
| reader tests, copyleft-free Java build | `go test ./tests/core -count=1 -tags gotreesitter_no_copyleft -run "Javareader|Readers|Observe|Resolve"` | ok |
| knowledge | `go run . knowledge check` | ok (no data change; no lock needed) |
| scorer | see before_after.md | strict F1 go+java+python 0.922 -> 0.938, FP 4 -> 3, no TP lost |

`go test -race` was not run (not possible on this machine, see CLAUDE.md).

New tests (package core_test): `resolve_wrappers_test.go`, `resolve_consts_test.go`, `resolve_config_test.go`
(with a fuzz target), `resolve_readers_test.go`, `resolve_fallback_test.go`, `resolve_rules_test.go` (no algorithm word
in the resolve, suppress and config sources; resolve does not import the knowledge base), `config_test.go` (strict
parser table with line numbers, validation against the knowledge base, exit code 2, declared wrapper and binding end to
end, fuzz target), `suppress_test.go` (inline, ignore file, baseline round trip, stale entries, schema validation,
fingerprint stability, `--fail-on` exclusion, `--show-suppressed`). Fixtures: `tests/core/testdata/weakness/`.
