# Java reader: verification

Run on Windows 11, Go 1.26.7, 2026-12-09. Other agents were editing the tree at the same time.

## Gate

```
gofmt -l .                      -> only the nested spike modules (known), nothing from this stage
go vet ./...                    -> clean
go vet -tags gotreesitter_no_copyleft ./internal/core/readers/java ./tests/core   -> clean
go test ./... -count=1          -> all ok (tests/core 15.7 s)
go test -tags gotreesitter_no_copyleft ./tests/core -run Javareader -count=1       -> ok (3.8 s)
```

## Corpus (D:\Encryp\test_repos\java), both builds

- TP: 18 of 18 have a call or literal observation on the labelled line that shows the matched text and carries the labelled function (`TestJavareaderCorpusTruePositives`); symbols and arguments of 14 calls are asserted by hand (`TestJavareaderCorpusSymbolsAndArguments`), including `"AES/" + MODE + "/PKCS5Padding"` resolved to `AES/CBC/PKCS5Padding` with provenance `const MODE at src/main/java/fx/Ciphers.java:10`, `g.initialize(1024)` as `java.security.KeyPairGenerator.initialize`, and the lambda `(hostname, session) -> true` as a literal `true` in function `allowAll`.
- TN: 2 of 2 silent (comment line 28 and field `md5Retries` line 29: no call, and no literal mentioning the comment or `md5`); no observation anywhere is built from a comment (`TestJavareaderCorpusTrueNegatives`).
- Mode: default build = tokenizer (`TreeParserLinked() == false`), tagged build = tree-sitter; both pass the same tests. `TestJavareaderTokenizerAgreesWithParser` (tagged build) finds identical call/constant/import/literal sets for the tokenizer and the parser on the 4 corpus files and on the sample.

## Behaviour tests

Sample file with imports (single, wildcard, static, static wildcard), constants (string, int, concatenation, `Outer.CONST`, final local, final instance field), unresolved concatenation, field/param/local receivers, lambdas, anonymous classes, text blocks, escapes, Javadoc and comments with calls inside; CRLF, lone CR, BOM, BOM+CRLF (line and byte column), invalid UTF-8 in strings and comments, empty, BOM-only, binary (NUL), 5000 `{`, 3000-deep parentheses, syntax errors (partial result, error nodes counted), cancelled context, parse cap (2000 calls through the tokenizer), parse timeout (1 microsecond, falls back), and the copyleft link check (`go list -deps`: default build has no gotreesitter package; tagged build has `grammars/java` and none of caddy, disassembly, jq, nim, nor the aggregate `grammars` catalog).

## Real-world robustness (not part of the default run; `JAVAREADER_REAL=<dir> go test -tags gotreesitter_no_copyleft ./tests/core -run JavareaderRealWorld -v`)

8,635 `.java` files (Bouncy Castle `bc-java` and others, found in the Go module cache; at most 1 MiB each), each read by the parser and by the tokenizer:

- no panic, no error, every observation passes `Validate`;
- 0 files with syntax errors, 0 unexpected tokenizer fallbacks;
- parser: 475,437 call observations; tokenizer: 469,010; same line and symbol in both: 460,312 (96.8% of the parser's calls found by the tokenizer, 98.1% of the tokenizer's calls confirmed). Total wall time for both modes 178 s (about 10 ms per file per mode).

## Fuzz

`go test -run '^$' -fuzz=FuzzJavareaderRead -fuzztime=30s ./tests/core` (each input is read with the default reader and with the tokenizer forced):

- default build: 796,650 executions in 30 s, pass.
- `-tags gotreesitter_no_copyleft`: 80,703 executions in 30 s, pass.
- The fuzzer found two bugs, both fixed: `new()` produced a call with an empty symbol (now `<unknown>`), and a number lexeme with an invalid UTF-8 byte was not sanitised in an argument.

## Not verified

- Linux and macOS (only Windows run); `-race` (cannot run here).
- Java 21+ syntax beyond what the grammar covers (pattern matching `switch`, string templates) was not exercised.
- Tree-sitter parse time under load was not benchmarked separately; the 178 s above includes both modes.
