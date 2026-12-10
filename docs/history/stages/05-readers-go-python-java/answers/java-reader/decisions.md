# Java reader: decisions

Package: `internal/core/readers/java` (import `encrypinv/internal/core/readers/java`). Tests: `tests/core/readers_java_test.go`, `tests/core/readers_java_fuzz_test.go`.

## 1. How the untagged build avoids copyleft grammars

Measured in a scratch module (not in the repo) with gotreesitter v0.59.0:

| Build | Links | Result |
|---|---|---|
| import the aggregate `grammars` registry, no tags | all 206 grammars | 29 MB; includes GPL-3.0 (caddy, disassembly, jq) and MPL-2.0 (nim) blobs. Unacceptable. |
| import only the standalone `grammars/java` package, no tags | Java blob only (the linker drops the other 205 `//go:embed` blobs: 18 MB without `-s -w`, 12.7 MB with) | **But** `grammars/runtime`, which every standalone grammar package imports, compiles hand-ported external scanners for caddy, disassembly and nim unless `gotreesitter_no_copyleft` is set. `go tool nm` shows 44 `Caddy/Disassembly/NimExternalScanner` symbols in the untagged binary. That is GPL-derived code in the default build. |
| same import, `-tags gotreesitter_no_copyleft` | Java blob only; 0 copyleft scanner symbols | 12.7 MB with `-s -w`. `grammar_subset*` tags are not needed for this. |

A build tag cannot be set from inside a package, so the only way to keep the default build clean is to not import gotreesitter at all without the tag:

- `parse_gts.go`: `//go:build gotreesitter_no_copyleft && (!grammar_subset || grammar_subset_java)`. Imports `gotreesitter` and `grammars/java` (never the aggregate `grammars` package).
- `parse_nogts.go`: the negation. No gotreesitter import; `parseTree` returns an error and every file is read by the in-package tokenizer.

Consequences:

- Default `go build` / `go test ./...`: no gotreesitter in the dependency graph (`go list -deps` check is in `TestJavareaderNoCopyleftInDefaultBuild`), Java read by the tokenizer. The corpus passes this way (18/18 TP, 2/2 TN).
- Release build and the CI job that must exercise the parser: add `-tags gotreesitter_no_copyleft` (the documented 8-grammar tag set `gotreesitter_no_copyleft grammar_subset grammar_subset_java ...` also works; with `grammar_subset` set, `grammar_subset_java` must be present or the reader silently falls back to the tokenizer).
- The tokenizer and the parser path agree on the corpus and on the sample (test `TestJavareaderTokenizerAgreesWithParser`), so the default build is not a degraded corpus-wise; real-world numbers are in `verification.md`.
- The stage 02 decision text said "use through the registry". That would link every grammar in an untagged build, so the reader uses the standalone package and `Parser.ParseStrict` directly. Spike A's registry-parity result (registry path and direct `Parser.Parse` give identical trees) is what makes this equivalent; the registry's Java token-source factory is not used.

## 2. Parser integration

- `parseTree` creates a parser per file, sets the cancellation flag from a `context.WithTimeout` (via `context.AfterFunc`) and `SetTimeoutMicros`, calls `ParseStrict`, releases the tree and converts it into a parser-neutral `node` tree (`node.go`). The extractor never sees gotreesitter types, so it compiles in every build.
- A parse that stops early (timeout, cancel, work limit), returns no tree, or panics is dropped and the file is read by the tokenizer. A cancelled caller context returns `ctx.Err()`.
- Files above `Reader.MaxParseBytes` (default 2 MiB; the walker's own cap is 1 MiB by default) go to the tokenizer: the spike measured 355 to 530 MB of heap on 6 MB of hostile input.
- Only named nodes count as literals; files with ERROR or MISSING nodes return what was found with `Result.Partial = true` and `Result.ErrorNodes`.
- Binary-looking content (NUL in the first 8000 bytes) and empty content return no observations and `Result.Skipped`.
- BOM: parsed without the BOM, positions computed against the original bytes with `walk.NewLineIndex`, so lines and byte columns match the walker's helpers. CRLF and lone CR are line terminators.

## 3. Tokenizer fallback

`fallback.go`. The lexer is adapted from the stage 02 spike C tokenizer (provenance note in the file header; Java paths only). The structure pass (classes, methods, anonymous classes, lambdas, fields, locals, imports) and the extraction are new and reuse the tree extractor's import table, constant table, folding and symbol rules. Known weaker spots: no block scoping inside a method, `this(...)` and generic corner cases are heuristic, lambdas with block bodies are not searched for `return true;`. Its results are always `Partial`.

## 4. What is reported

- **call**: method calls (Symbol at the method name), `new T(...)` (Symbol = qualified type, position at `new`), `this(...)`/`super(...)`. Enum constant arguments and annotation arguments are not calls; literals inside them are reported as literals.
- **Symbol**: qualified through single-type imports, single static imports and the declared type of a local, parameter or field (`g.initialize` with `KeyPairGenerator g` becomes `java.security.KeyPairGenerator.initialize`; `var x = new T()` is typed T). Wildcard-imported names, `java.lang` names and same-package names stay as written (no list of `java.lang` classes is kept; the import observations of the file carry the wildcard prefixes). Receiver is a call: `recv().method` (`a.b().c()` becomes `a.b().c`); receiver is `new T(..)`, a cast or a string literal: that type; other receivers: the method name alone.
- **import**: Symbol is the dotted path (`.*` for wildcards); static imports keep `static` in Raw.
- **constant**: `static final` fields and interface constants always (Value when it folds); instance `final` fields and `final` locals only when they fold. Folded: string and char literals, `int` literals (decimal, hex, octal, binary), `+ - *` on ints, string concatenation with any of those, `Outer.CONST` / `this.CONST` / package-qualified references to constants declared in the same file, constants referring to constants (cycles and ambiguity are not folded). No fold for `long` overflow, floats, `<<`, method calls, or constants from other files.
- **arguments**: literal (string, char as string, number lexeme as written, bool, null); identifier (as written, `Resolved` and `Provenance` when it is a same-file constant); expression (clipped source, `Resolved` and `Provenance` when a pure literal / constant expression). Provenance reads `const NAME at path:line` (all constants used, `; ` separated) or `literal expression`. Unresolved values keep kind `identifier` or `expression` with the source text and an empty `Resolved`; `unknown` is only used for ERROR nodes, as the observe model defines it.
- **literal**: string, char and number literals not already captured as a call argument or a folded constant; bool and null only as the value of a lambda (`x -> true`, or `return true;` directly in a lambda block, parser path only), with `Raw` = the lambda text. This is how the corpus case `(hostname, session) -> true` is observed; the model has no lambda kind (see open-questions).
- **Function**: innermost enclosing method, constructor or compact constructor; lambdas inherit it; field initializers, static initializers and enum constants have none.
- A value that folds to the empty string cannot be expressed (empty `Resolved` means nothing folded), so such arguments stay unresolved. The constant observation still carries `Value: ""`.
- Escapes are decoded (`\n`, `\uXXXX` including surrogate pairs, octal, `\s`), text blocks get the JLS indentation stripping.

## 5. Rejected alternatives

- Registry/aggregate `grammars` import in the default build: copyleft blobs and scanners linked.
- Making the tokenizer the only Java reader: precision (spike C: 97.7% call precision on real code) is lower than the parser's; kept as the fallback.
- Emitting a literal observation for every `true`/`false`: too noisy; limited to lambda results, the only corpus-labelled place where the boolean itself is the finding.
- A synthetic-tree fallback parser (one extractor for both paths): more code than the token heuristics for a path that is meant to be rare in release builds.
