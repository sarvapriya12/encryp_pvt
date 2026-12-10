# Java reader: report

Built `internal/core/readers/java` (Java reader, stage 05 step 3), tests `tests/core/readers_java_test.go` and `tests/core/readers_java_fuzz_test.go`. See `decisions.md` (design, copyleft analysis), `verification.md` (commands and numbers), `open-questions.md`.

Files: `reader.go` (Reader, ReadResult, size cap, timeout, fallback), `extract.go` (tree extractor), `fold.go`, `symbols.go`, `jstring.go`, `node.go`, `fallback.go` (tokenizer), `parse_gts.go` / `parse_nogts.go` (tag split).

Result: 18/18 corpus TP, 2/2 TN in both the default (tokenizer) and tagged (tree-sitter) builds; fuzz 30 s clean in both; 8,635 real Java files read without panic.

Deviation from the plan: the tree-sitter path is behind `gotreesitter_no_copyleft`; the default build uses the tokenizer (decisions.md section 1).
