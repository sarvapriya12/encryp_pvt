# Stage 05 decisions

1. Three readers built by three agents in parallel, one package each, tests prefixed per reader (`goreader`, `pyreader`, `javareader`) because `tests/core` is one package.
2. Python: stdlib tokenizer + recursive-descent parser, not gotreesitter (GPL/MPL scanner leak in untagged builds; measured 99.9%+ agreement with the tree-sitter Python grammar). Alternatives rejected: gotreesitter Python grammar (licence leak, +9 to 13 MB), cgo.
3. Java: tokenizer default, gotreesitter behind `gotreesitter_no_copyleft`. Alternatives rejected: always importing gotreesitter (copyleft scanners in default build), dropping the parser (loses macro/type-accurate structure for later languages). Open: fork or vendor the grammar runtime.
4. observe unchanged for now; the gaps are listed in report.md and will be fixed by the stage that needs them.
5. User approved the gotreesitter dependency (2026-12-09); `go mod tidy` run afterwards, go.mod has the single require.
