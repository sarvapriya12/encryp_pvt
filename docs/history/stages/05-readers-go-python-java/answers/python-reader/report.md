# Python reader: report

Stage 05, step 2. Decision record: `decisions.md`.

## Built

`internal/core/readers/python` (standard library only, `python.New()` implements `observe.Reader`):

| File | Content |
|---|---|
| `lex.go` | tokenizer: INDENT/DEDENT/NEWLINE, string prefixes, triple quotes, f-string replacement fields (3.12 nesting, comments), bracket resync |
| `strlit.go` | escape decoding, prose shape rule, value clipping |
| `ast.go`, `parse_expr.go`, `parse_stmt.go` | recursive-descent parser with per-statement recovery and a call-finding fallback scan |
| `scope.go` | scopes, import and alias resolution, shadowing, same-file constant table |
| `fold.go` | literal folding with provenance |
| `walk.go` | observations: call, import, constant, literal |
| `reader.go` | `Read`, sanitising, canonical order, internal-error containment |

Tests: `tests/core/readers_python_test.go` (24 test functions, helpers prefixed `pyreader`), `tests/core/readers_python_fuzz_test.go` (`FuzzPyreaderRead`).

## Results

- Corpus (`D:\Encryp\test_repos\python`): 30 of 30 TP/UNK cases have a call observation at the labelled line with the expected symbol and arguments (28 strictly; 2 are labelled on a `def` header and are checked by the weaker rule, see gaps); 4 of 4 TN lines silent (no call, no string literal); `app/noise.py` has no call or string literal at all.
- Against the gotreesitter Python grammar on 13,701 real files (CPython 3.13 Lib, lib2to3, 11,425 site-packages files, 228 MB): 99.99% of 1.4 million calls at the same position, argument counts equal on all but 26, enclosing function equal on all but 7 (see decisions.md for the table).
- Fuzz: see verification.md.

## Deviations from the plan

- Parser: not gotreesitter (the plan allowed either); reason and numbers in decisions.md. No `grammar_subset_python` tag is needed and none must be added.
- Two TP cases (`py-handwritten-chacha`, `py-xor-obfuscation`) are labelled on a `def` line, where no call or literal exists. The test requires observations inside the labelled function instead. Needs an observe change to be strict (see below).

## Observe gaps (nothing was edited in `internal/core/observe`)

1. **No definition observation.** A function definition (name, parameter names, line) cannot be expressed. Needed for the two def-line corpus cases and for one-hop wrapper resolution (`digest_with(name, data)` passes its first parameter to the inner call; today a later stage can only infer it from `Function` and an identifier argument). Suggest `KindDefinition` (Symbol = name, Args = parameters as identifier args with `Name`), with `Validate` allowing args on it.
2. **No class on an observation.** `Function` is the bare method name; the class is lost. Suggest `Observation.Scope` or a qualified `Function`.
3. **No bytes literal type** (`LitType`): `b"abc"` is a string literal `abc`.
4. **`Arg.Resolved` has no type.** A constant `1024` and `"1024"` both resolve to `1024`; the type is only in `Provenance` (` (number)`). Suggest `ResolvedType`.
5. **Identifier arguments carry no import-resolved path** (`ssl.PROTOCOL_TLSv1` is as written; an alias import `from ssl import PROTOCOL_TLSv1 as P` leaves `P`). A later stage resolves it from the import observations of the same file.

## Notes for brain.md

- Python reader done: in-tree parser, no new dependency, no new build tag. 30 of 30 corpus positives, 4 of 4 negatives.
- gotreesitter finding that affects every reader that uses it: the untagged `go build` of any package that imports a gotreesitter grammar (even the standalone `grammars/<lang>` packages) links `grammars/runtime`, which contains the hand-ported scanners of the GPL-3.0 grammars (caddy, disassembly) and the MPL-2.0 one (nim) unless `-tags gotreesitter_no_copyleft` is set. Verified with `go tool nm` (82 symbols untagged, 5 table symbols with the tag). The registry package `grammars` additionally embeds all 206 blobs untagged (29 MB). The default `go build`/`go test` therefore cannot be made GPL-free for Java/C/etc. readers without tags or vendoring; needs an orchestrator decision (wrapper that always passes the tags, plus a rule test that checks the link).
- Tag note: if the other readers use the `grammar_subset` tags, `grammars/<lang>` packages carry `//go:build !grammar_subset || grammar_subset_<lang>`; a subset build that forgets one language fails with "build constraints exclude all Go files".
- Provenance strings: `const NAME at path:line`, ` (number)` for non-strings, `folded literals at path:line`, `folded at path:line from const ...`.
