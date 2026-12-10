# Stage 05 report: readers for Go, Python and Java

Written by the orchestrator from the three reader agents' hand-backs; per-reader detail is in `go-reader/`, `java-reader/`, `python-reader/`. Orchestrator re-verification is in `verification.md`.

## Built

| Reader | Package | Parser | Corpus TP | Corpus TN |
|---|---|---|---|---|
| Go | `internal/core/readers/golang` | `go/parser`, stdlib | 18/18 | 2/2 |
| Java | `internal/core/readers/java` | tokenizer by default; gotreesitter behind tag `gotreesitter_no_copyleft`, tokenizer as per-file fallback | 18/18 (both builds) | 2/2 |
| Python | `internal/core/readers/python` | in-tree tokenizer + recursive-descent parser, stdlib | 30/30 (28 strict; 2 labelled on a `def` header are checked inside the labelled function) | 4/4 |

All three implement `observe.Reader`, hold no algorithm knowledge (a tripwire test checks the sources), never emit observations from comments, docstrings or prose, give resolved constants provenance, leave unresolved values unknown with the original expression, and survive empty, binary, BOM, CRLF, lone-CR and invalid UTF-8 input (fuzz targets `FuzzGoreaderRead`, `FuzzJavareaderRead`, `FuzzPyreaderRead`, 30 s each, no failures).

Larger checks (agents' figures): Java on 8,635 real files (tokenizer matches 96.8% of the parser's calls); Python vs the tree-sitter Python grammar on CPython Lib, lib2to3 and site-packages (recall and precision above 99.9%, 1.04 million calls on site-packages).

## Deviations

- **Python does not use gotreesitter.** Its grammar is MIT and worked well, but importing any gotreesitter grammar package links `grammars/runtime`, which contains scanners ported from GPL-3.0 and MPL-2.0 grammars unless the build tag `gotreesitter_no_copyleft` is set (82 such symbols found with `go tool nm` in an untagged Python-only binary). The Python reader is therefore stdlib-only.
- **Java uses the same finding differently:** gotreesitter is imported only behind `gotreesitter_no_copyleft`; the default build has no gotreesitter in its dependency graph (tested with `go list -deps`). The default build reads Java with the tokenizer. This departs from docs/decisions/0001-parser.md, which named the parser as primary; it is recorded below as a decision.
- Java uses the standalone `grammars/java` package and `ParseStrict` instead of the registry (identical trees in spike A).
- Go reader adds `ReadDetailed` (syntax errors) and reports `x.F = v` assignments as config-key observations.

## Decisions and conventions for stage 06

- Release builds and CI must pass `-tags gotreesitter_no_copyleft` and run reader tests in both modes. Open user decision: fork or vendor the grammar runtime without the copyleft scanners if the parser should be in the default build.
- Go: call Symbol is `<import path>.<Name>`. A composite literal of a named type gives a call (Args carry field names) and one config-key per field: match on one, not both. Identifier args are not import-qualified.
- Python: call position is the callee start; chains render as `a.b().c`, `a[].b`, `?.join`. Function-local constants (`algo = "md5"` then `hashlib.new(algo)`) are deliberately not resolved, so `py-env-algo` stays unknown. Provenance formats: `const NAME at path:line`, ` (number)`, `folded literals at path:line`.
- Java: lambda results appear as a `literal` `true` with Raw = lambda text; wildcard-imported, `java.lang` and same-package names stay as written.

## Observation-model gaps found (observe unchanged)

No definition observation (name, parameters; needed by stage 08 wrapper summaries and for the two Python cases labelled on `def` lines), no class on an observation, no bytes-literal type, no lambda kind, `Arg` has no line, `Arg.Resolved` is untyped and cannot express a folded empty string, no import-qualified identifier field, no per-file partial-parse flag, no wildcard-import candidate field. Additive changes to `internal/core/observe` should be made together with the stage that needs them.

## Unverified

Linux and macOS, `-race`, Java 21+ syntax, Python 3.14 template strings and 3.12 type-parameter lists (found only by the fallback scan), and a thin Go corpus (one app file and one vendored file).

## Notes for brain.md

Merged by the orchestrator into brain.md section 9.
