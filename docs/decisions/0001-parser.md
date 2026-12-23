# 0001: How the scanner parses Java, C, C++, JavaScript/TypeScript, Rust and C#

- Status: accepted 2026-12-09 (the user said yes to the one new dependency, gotreesitter v0.59.0, with the no-copyleft build tags)
- Date: 2026-12-09
- Stage: 02 (parser spike). The spike code and its raw output were removed in the 2026-12-10 cleanup; the numbers below are the record of them.

## Decision

**Primary: `github.com/odvcencio/gotreesitter` v0.59.0** (MIT, pure Go, `CGO_ENABLED=0`), used through its grammar registry with the per-language build tags, so the binary carries only the eight grammars the scanner needs and no copyleft grammar.

**Fallback: a small in-tree lexical reader** (a comment- and string-aware tokenizer with bracket matching, spike C, standard library only), used per file when the tree parser fails or times out, and as the project-level fallback if gotreesitter becomes unusable. It keeps the "single static binary, no toolchain" promise and costs no dependency, but it is less precise (numbers below) and cannot see types or macro structure.

**Not adopted: the official `go-tree-sitter` through cgo (spike B).** It works on Windows with `zig cc`, but it needs a 64-bit C compiler to build, loses `go install` for users without one, failed to cross-build for macOS from this machine, and was slower. It changes the product promise, so it is recorded as a finding and left to the user (see "If the pure-Go option stops being enough").

Build shape to use when the dependency is added (verified to build and parse real files for linux/amd64, darwin/arm64 and windows/amd64 with `CGO_ENABLED=0`):

```
go build -tags 'gotreesitter_no_copyleft grammar_subset grammar_subset_java grammar_subset_c grammar_subset_cpp grammar_subset_javascript grammar_subset_typescript grammar_subset_tsx grammar_subset_rust grammar_subset_c_sharp' -ldflags '-s -w'
```

(Add `grammar_subset_python` if the Python reader also uses tree-sitter; not measured here.) The code calls `grammars.DetectLanguage(name)` and `entry.ParseContext(ctx, src)`; `ParseContext` takes the scan's `context.Context`, so cancellation needs no goroutine.

## Context

The project rules promise one static binary, no cgo, minimal dependencies. The scanner must turn Java, C, C++, JS/TS, Rust and C# sources into observations (calls with literal/identifier arguments, string and number literals, enclosing function) without reporting text from comments. Go uses `go/parser` (standard library) and is out of scope here. docs/brain.md planned: spike gotreesitter first, official go-tree-sitter via cgo as fallback, then decide. Stage 02 added a third option, a hand-written tokenizer, to measure what no dependency at all would give.

## Options measured

| | A: gotreesitter (pure Go) | B: go-tree-sitter (cgo) | C: tokenizer (stdlib) |
|---|---|---|---|
| Runtime | Go port of the tree-sitter parser, grammar tables as embedded blobs | C runtime, grammars compiled from C sources | none |
| Version tested | v0.59.0 (2026-12-01) | go-tree-sitter v0.25.0 + grammar modules (c 0.24.2, c-sharp 0.24.0, cpp 0.23.4, java 0.23.5, javascript 0.25.0, rust 0.24.2, typescript 0.23.2) | spike code, about 1,100 lines |

All three used the same corpus scorer and the same output format. A and B used byte-identical extraction code, so differences between them come from the parsers.

## Measurements

Machine: Windows 11, Go 1.26.7, 12 logical CPUs, shared with other builds (timings indicative; ordering stable across repeats). Linux and macOS were not run (see Unverified).

### Correctness on the labelled corpus (7 languages: 93 positive lines, 14 TN lines)

Scorer: `spikes/tools/score.py`. It checks reader-level responsibility, not detection. `tier1` = a call or literal observation starts on the labelled line and overlaps the matched text; `tier2` = identifier references also count (some cases, such as `return RSA_PKCS1_PADDING` or `CryptoPP::GCM<CryptoPP::AES>::Encryption gcm;`, contain neither a call nor a literal). `func` = the enclosing function equals the label. `strlit` = every quoted string in the matched text is reported as a literal. `strarg` = it is reported as a literal argument of a call on that line. `TN comment` = comment-only TN lines produce no observation.

| Spike | tier1 | tier2 | func | strlit | strarg | TN comment lines silent |
|---|---|---|---|---|---|---|
| A gotreesitter | 80/93 | 93/93 | 92/92 | 21/21 | 16/21 | 7/7 |
| B go-tree-sitter | 80/93 | 93/93 | 92/92 | 21/21 | 16/21 | 7/7 |
| C tokenizer | 80/93 | 93/93 | 89/92 | 21/21 | 16/21 | 7/7 |

A and B produce byte-identical observation files on the corpus. The 13 tier-1 misses are identifier-only cases (the information exists as identifier references). The 5 `strarg` misses are one string concatenation (`"AES/" + MODE`) and four strings that sit inside an object-literal argument (`{ algorithm: "none" }`, `{ name: "AES-GCM" }`); the literal is still reported as a literal observation inside the call. The 3 `func` misses of C are C# expression-bodied members and the C function-signature line. TN code lines (`static int sha1_total = 0;`) are nominated as identifiers by all three, as they should be: a name only nominates, and the matcher decides.

### Hostile and near-miss fixtures (`spikes/traps/`, live calls `real_N` must appear, calls in comments, strings, raw strings, text blocks must not)

| Spike | live calls found | trapped calls wrongly reported |
|---|---|---|
| A | 31/32 | 1 (a call inside a C `#if 0` branch: tree-sitter parses dead preprocessor branches) |
| B | 31/32 | 1 (same) |
| C | 31/32 | 1 (same) |

Misses: A and B do not see calls inside a Rust macro invocation (`println!("{}", f(2))`) because tree-sitter returns macro arguments as an unparsed token tree; C misses a call inside a C# interpolation hole (`$"{f(1)}"`). Neither failure is a corpus case today, both are real and both are stage-09 reader work (re-parse token trees; walk interpolation holes).

### Real-world robustness and agreement (4,506 real files, 26.0 MB: jjwt, Bouncy Castle Java and C#, musl libc, crypto-algorithms, Crypto++, crypto-js, node-forge, jose, RustCrypto hashes and block ciphers, ring, jwt-dotnet; the Rust tree includes ring's C/asm sources, parsed as C by extension)

No labels exist for these files, so the tree-sitter C runtime (B) is the reference for A, and A is the reference for C.

| Language | files | A files with ERROR nodes | A vs B: identical observations | A vs C: calls recall / precision | A vs C: literals recall / precision |
|---|---|---|---|---|---|
| Java | 1,311 | 0 | 107,597 / 107,597 | 97.8% / 97.7% | 100% / 100% |
| C | 1,213 | 181 | 123,633 / 123,633 | 99.8% / 97.9% | 97.2% / 98.0% |
| C++ | 464 | 389 | 219,845 of 220,427 (A-only 582, B-only 113) | 95.1% / 91.6% | 97.6% / 97.5% |
| JavaScript | 164 | 1 | 41,225 / 41,225 | 98.2% / 100% | 100% / 100% |
| TypeScript | 139 | 0 | 15,343 of 15,345 (2 `import()` type positions, B-only) | 90.4% / 99.4% | 99.0% / 100% |
| Rust | 559 | 14 | 153,385 / 153,385 | 99.4% / 91.5% | 98.1% / 99.2% |
| C# | 656 | 30 | 80,352 / 80,352 | 99.4% / 98.0% | 99.8% / 99.8% |

Reading the table:

- **A reproduces the reference parser.** On 5 of 7 languages the two observation sets are identical to the byte, and the same files contain the same number of ERROR/MISSING nodes. On C++ the 0.3% difference is error recovery on macro-heavy code (Crypto++, 389 of 464 files contain syntax the grammar cannot parse); A and B also use different grammar revisions. The two TypeScript differences are `typeof import('x')` in a type position: B (older grammar) reports a call, A parses it as a type, which is correct.
- **No panic, hang or timeout** in any of the three spikes on the real files, nor on 63 generated hostile files (empty, BOM + CRLF, invalid UTF-8, NUL bytes, truncated, 3,000-deep nesting, a single 1.5 MB line, a 200,000-element table, 100,000 calls) (`results/hostile.run.txt`).
- **C (tokenizer) agrees with the parse at 90% to 100%** (call recall and precision, literal recall and precision per language), with precision loss from declarations that look like calls (interface and prototype methods without a type system, macros such as Crypto++'s `AS2(...)`, Rust attribute-like macros) and recall loss from constructs it does not model (IIFE `}(x)`, calls whose receiver spans odd syntax). Findings built on it would need a lower confidence.
- The registry code path (`LangEntry.ParseContext`) gives output identical to the direct `Parser.Parse` path on the corpus and on all seven real-world sets (`results/registry_parity.txt`).

### Speed and memory (3 runs, min wall time; whole process including start-up, reading files, parsing and extraction)

| Language | files / MB | A | B | C |
|---|---|---|---|---|
| Java | 1,311 / 7.0 | 1,062 ms | 1,871 ms | 218 ms |
| C | 1,213 / 1.9 | 847 ms | 21,891 ms | 154 ms |
| C++ | 464 / 6.2 | 1,532 ms | 3,124 ms | 188 ms |
| JavaScript | 164 / 2.2 | 374 ms | 657 ms | 97 ms |
| TypeScript | 139 / 0.9 | 217 ms | 358 ms | 63 ms |
| Rust | 559 / 3.7 | 846 ms | 1,639 ms | 185 ms |
| C# | 656 / 4.1 | 1,061 ms | 2,063 ms | 153 ms |
| Peak working set | | 34 to 127 MB | 15 to 79 MB | 12 to 62 MB |

- A is about 2x faster end to end than B, and about 2.7x faster on the parse alone (excluding the C directory; in-process parse time A 1.8 s versus B 4.7 s). The official Go binding routes every C allocation through a Go callback (`allocator.go`); the older `smacker` binding, which calls C `malloc` directly, parsed in 3.7 s on the same files (excluding the C directory), so the C runtime itself is slower here than the Go port, and the binding overhead accounts for the rest (`results/smacker.timing.txt`).
- **Pathological input for the C runtime:** musl's generated tables (`gb18030.h` 145 KB, `big5.h` 84 KB) take 7.2 s and 2.7 s in B and 73 ms and 51 ms in A. One directory of such tables dominates the C row for B (13.9 s of parse) and for the smacker variant (12.8 s). A scanner reading real repositories will meet such tables.
- A pays a one-time grammar decode of about 15 to 20 ms per language (130 ms for the first parse of seven grammars).
- A uses more memory on very large single files: about 355 to 530 MB of heap on 6 MB of hostile input versus about 90 to 140 MB for B. The scanner must keep its file size cap (`utils.ReadCapped`).

### Binary size, build, licences

| | A (pure Go) | B (cgo) | C |
|---|---|---|---|
| Binary, recommended shape, `-s -w`, windows/amd64 | 10.74 MB (hello world 1.59 MB) | 18.0 MB (8 grammars) | 2.18 MB |
| Same, linux/amd64, darwin/arm64 | 10.51 MB, 10.03 MB | 19.16 MB (linux); darwin failed | not built |
| All 206 grammars linked, `-s -w`, no_copyleft | 29.18 MB | n/a | n/a |
| `CGO_ENABLED=0` build | works, all three OS targets | impossible: the Go files of the grammar bindings are excluded | works |
| Compiler needed | none | 64-bit C compiler. This machine's MinGW gcc is 32-bit only (`cc1.exe: sorry, unimplemented: 64-bit mode not compiled in`); `zig cc -target x86_64-windows-gnu` worked | none |
| Cross-build from Windows | linux/amd64, darwin/arm64, windows/amd64 all built | linux/amd64 built with `zig cc`; **darwin/arm64 failed to link** (`unable to find system framework "CoreFoundation"`, `dynamic system library "resolv"`: no macOS SDK) | n/a |
| Cold build (fresh Go build cache, other work running) | 85 s | 47 s (cold) | 9 s |
| Go modules added to go.mod | 1 (`gotreesitter`; its `x/sync` and `yaml.v3` requirements are not linked) | 1 + one module per grammar (8) + `go-pointer` | 0 |

Licences. gotreesitter: MIT. Its `licenses/grammars.json` records the grammar licences: the eight grammars used (c, cpp, java, javascript, typescript, tsx, rust, c_sharp) and python and go are all MIT. Of the 206 vendored grammars, 3 are GPL-3.0 (caddy, disassembly, jq) and 1 is MPL-2.0 (nim); the `gotreesitter_no_copyleft` tag removes them, and the `grammar_subset_*` tags leave only the languages named (verified: the recommended build registers exactly 8 grammars and finds none for Python). The MIT copyright notices for gotreesitter and the eight grammars must ship with the binary (stage 14). B: go-tree-sitter, the tree-sitter C library and the grammar modules are MIT (LICENSE files read in the module cache). C: none.

Maintenance risk. gotreesitter: created 2026-02-20, 115 tags (v0.59.0 on 2026-12-01), last push 2026-12-07, 597 stars, 13 open issues, and one dominant author (5,174 commits; the next four contributors have 9 to 14). It is young and single-maintainer. The mitigations are that it is MIT and pure Go (it can be vendored: the eight blobs are about 1.3 MB), that the output matched the C reference on every file we tried, and that the in-tree fallback exists. go-tree-sitter (official): 310 stars, last push 2025-11-16, the binding most Go tools use is `smacker` (572 stars, last push 2024-08-27); both are thin wrappers over a C library with a very large user base (tree-sitter: 27,790 stars). Spike C: ours, about 1,100 lines, per-language heuristics that need a test per case.

## Criteria matrix

| Criterion | A gotreesitter | B go-tree-sitter (cgo) | C tokenizer |
|---|---|---|---|
| Correctness (corpus) | full (identical to B) | full | full on corpus, weaker real-world |
| Correctness (real files vs reference) | identical on 5/7 languages, 99.7% on C++ | reference | 90 to 100% agreement |
| Comment/string traps | 31/32 | 31/32 | 31/32 |
| Licences | MIT, copyleft grammars excludable | MIT | none |
| Build simplicity | `go build`, no toolchain | needs 64-bit C compiler per target | trivial |
| Binary size (8 languages) | 10.7 MB | 18.0 MB | 2.2 MB |
| Speed | best of the tree parsers | about 2x slower end to end, 26x on table-heavy C | 3 to 8x faster than A |
| Memory on huge files | worst | best | best |
| Maintenance risk | highest (young, one author), vendorable | low (official) | ours, medium |
| Keeps "single static binary, no toolchain, no cgo" | yes | no | yes |

## Why this choice

The decisive facts are that A met the correctness bar (identical to the C reference on 5 of 7 languages, within 0.3% on the rest), was faster and smaller than B, and keeps the product promise; B's only advantage (a mature C runtime) did not show up in the numbers. C is not precise enough to be the main parser (91.5 to 100% call precision on real code), but it is accurate on the corpus and the traps, has no dependency, and is useful as the per-file degraded mode. The risk that is left, a young single-author dependency, is a project-management risk and has a stated exit (vendor the MIT code).

## Consequences

- One new module in `go.mod` (the orchestrator adds it: `go get github.com/odvcencio/gotreesitter@v0.59.0`). The tags above go into the build instructions, `bin/` wrappers and goreleaser config (stage 14).
- Readers for these languages (stages 05 and 09) are written against `observe.Reader` and walk trees from gotreesitter. They own the syntax knowledge for the node kinds; none of it is algorithm knowledge. The spike's `extract.go` is a working starting point for the node-kind tables but is throwaway.
- Reader requirements found by the spikes: use only named nodes for literals (the TypeScript type keyword `string` has the same kind as a string literal); do not treat declarations or `#if 0` branches as proof of use; re-parse Rust macro token trees; walk C# interpolation holes and JS template substitutions; treat files containing ERROR nodes as partial (report the observations found, count the file as partially parsed).
- `internal/core/observe` is parser-neutral (no dependency); the parser lives only in the readers.
- Stage 14 CI must run the corpus and a real-world sample on Linux and macOS, and must carry the licence notices.

## Decision needed

The user must accept one third-party dependency in `go.mod` (gotreesitter, MIT, no transitive modules linked). Nothing else needs a decision for the recommended path.

## If the pure-Go option stops being enough

Only if gotreesitter becomes unmaintained and vendoring it is rejected, or if a language needs a grammar it lacks: the cgo route (B) is proven to work on Windows with `zig cc` and on Linux with `zig cc`, but it would mean a C toolchain in the build and release process, no `go install` for users without a compiler, a separate macOS runner (cross-linking from Windows failed), and the loss of the single-static-binary promise. That is a product decision for the user; it was not adopted.

## Unverified

- Nothing was run on Linux or macOS; only cross-builds were checked. Stage 14 CI runs `go test` and the corpus there.
- Grammar revisions differ between A (pinned by gotreesitter) and B (latest releases), so some differences are grammar differences, not parser differences.
- Python was not measured (gotreesitter has a Python grammar, MIT).
- No timing run was made on a quiet machine, and the Windows machine was shared; ratios, not absolute numbers, are the finding.
- The real-world agreement figures compare parsers with each other; the only absolute correctness numbers are the corpus and trap fixtures.
