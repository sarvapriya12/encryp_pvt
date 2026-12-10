# Stage 02 report: parser spike and observation model

Written by the orchestrator from the stage agent's hand-back (the agent was not allowed to write this file). Numbers below are the agent's measurements; the re-runnable scripts are in `spikes/` and raw output is in `spikes/results/`. The orchestrator re-verified only: main `go.mod` unchanged (no dependencies), `go vet ./internal/core/observe/...` clean, observe tests pass, no ProjectEncryp imports.

## Outcome

- **Primary parser:** `github.com/odvcencio/gotreesitter` v0.59.0 (MIT, pure Go, `CGO_ENABLED=0`). Registry use (`grammars.DetectLanguage` + `ParseContext`) with tags `gotreesitter_no_copyleft grammar_subset grammar_subset_{java,c,cpp,javascript,typescript,tsx,rust,c_sharp}` registers exactly 8 MIT grammars; the GPL-3.0 (caddy, disassembly, jq) and MPL-2.0 (nim) grammars are excluded.
- **Fallback:** in-tree tokenizer + bracket matcher (spike C, standard library), used per file when the tree parser fails or times out, or project-wide if gotreesitter is abandoned. Vendoring the MIT code (about 1.3 MB of blobs for 8 grammars) is also open.
- **cgo not adopted.** Official go-tree-sitter works with `zig cc` on Windows and Linux, but needs a 64-bit C compiler and breaks the single-static-binary promise. Needs an explicit user decision if ever required.
- **Not yet added to go.mod.** Status of `docs/decisions/0001-parser.md` is "proposed".
- **Python is not in the 8-grammar subset and was not measured.** Stage 05 must decide how to read Python (extra grammar, or the tokenizer).

## Measured (Windows, shared machine; indicative ratios)

Labelled corpus, 107 lines in 7 languages:

| Spike | Lines found (calls, literals, identifier refs) | Calls and literals only | Enclosing function correct | Comment-only lines silent |
|---|---|---|---|---|
| A gotreesitter | 93/93 | 80/93 | 92/92 | 7/7 |
| B go-tree-sitter (cgo) | 93/93 | 80/93 | 92/92 | 7/7 |
| C tokenizer | 93/93 | 80/93 | 89/92 | 7/7 |

Real-world set (4,506 files, 26 MB, read only): A equals B exactly on Java, C, JS, Rust, C# (~400,000 observations); C++ differs 0.3% (macros, different grammar revisions); TypeScript differs by 2 observations. C agrees with the tree output at 90 to 100%.

Hostile inputs (63 files: empty, BOM, invalid UTF-8, NUL, truncated, 3,000-deep nesting, 1.5 MB line): no panic or timeout in any spike.

Trap fixtures: all three found 31 of 32 live calls and reported one trapped call (inside a C `#if 0` branch, which tree-sitter parses as live). A and B miss a call inside Rust `println!` arguments (unparsed token tree); C misses a call inside a C# interpolation hole.

| | A | B | C |
|---|---|---|---|
| Wall time, all 7 trees | 5.9 s | 31.6 s | 1.1 s |
| Binary (8 grammars, -s -w, Windows) | 10.74 MB | 18.0 MB | 2.18 MB |
| Cold build | 85 s | 47 s | 9 s |

A: 10.51 MB linux/amd64, 10.03 MB darwin/arm64; cross-builds with `CGO_ENABLED=0` pass (build only, not run). A uses about 355 to 530 MB heap on 6 MB of hostile input, so the scanner keeps its file size cap. B: default MinGW gcc is 32-bit only; `CC="zig cc -target x86_64-windows-gnu"` works; linux/amd64 works; darwin/arm64 fails to link (no SDK).

Maintenance risk: created 2026-02-20, 115 tags, v0.59.0 released 2026-12-01, one dominant author (5,174 commits; next four have 9 to 14).

## Built

- `internal/core/observe` (stdlib only): `Observation`, `Arg`, `Kind`, `ArgKind`, `LitType`, `File`, `Reader`, `ReaderFunc`, `Readers`, `Checked`, `Validate`, `Less`/`Sort`, `ClipRaw`, `Sanitize`. Tests in `tests/core/observe_{model,reader,rules,fuzz}_test.go` (96.8% coverage, two fuzz targets, a tripwire that fails if the package contains algorithm names in code).
- Spikes A, B (plus a smacker variant), C, scorer, comparison, bench, hostile generator, trap fixtures, real-world fetch script (pinned versions), `run_all.sh`, `crossbuild.sh` under `spikes/` with their own `go.mod`.
- `docs/decisions/0001-parser.md` with the criteria matrix.

## Deviations

- Added a real-world set, A-vs-B comparison, smacker variant, registry-mode parity check and trap fixtures, because the corpus (about 380 lines) is too small to test the "fails on messy files" risk.
- Extra observation fields: `Arg.LitType`, `Arg.Name`, `Arg.Resolved`, `Arg.Provenance`, `Observation.Value` (reasons in decisions.md).
- Named fallback is the tokenizer, not cgo.

## Unverified

Nothing run on Linux or macOS; Python not measured; no quiet-machine timing; A-vs-B agreement compares parsers with each other (absolute correctness only from the corpus and trap fixtures); grammar revisions differ between A and B.

## Reader work found by the spikes (for stages 05 and 09)

Use named nodes only for literals (TS type keyword `string` shares the node kind of a string literal); Rust macro token trees and C# interpolation holes need their own handling; TS overload signatures and C `#if 0` branches are not proof of use; files with ERROR nodes (common in C/C++) are partial results. Extend the tripwire test to `internal/core/readers` once those exist. Ship MIT notices for gotreesitter and the 8 grammars in stage 14.

## Notes for brain.md

Merged by the orchestrator into brain.md section 9.
