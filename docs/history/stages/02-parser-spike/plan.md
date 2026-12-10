# Stage 02: Parser spike and observation model

- **Wave:** 1
- **Depends on:** none
- **Can run in parallel with:** 01, 03, 04, 12
- **Files this stage owns (no other stage edits them):** `internal/core/observe/**`, `docs/decisions/0001-parser.md`, `stages/02-parser-spike/answers/spikes/** (throwaway code, own go.mod)`
- **Answers go in:** `stages/02-parser-spike/answers/`

## Goal

Decide how the scanner parses Java, C, C++, JavaScript/TypeScript, Rust and C#, and define the language-neutral observation model and Reader interface every reader will produce.

## Inputs you need

- brain.md section 3 (parsing plan: gotreesitter first, go-tree-sitter via cgo as fallback)
- Sample sources: D:\Encryp\test_repos\{java,c,cpp,javascript,typescript,rust,csharp,python}
- Toolchain notes: this Windows machine's MinGW gcc is 32-bit only; zig is at D:\Encryp\tools\zig-dl\zig-x86_64-windows-0.17.1\zig.exe
- Network access to fetch Go modules and read licences

## Deliverables

- `docs/decisions/0001-parser.md`: decision record with measurements and the criteria matrix
- `internal/core/observe`: Observation, Arg, Reader types and tests
- Spike code and raw results under `stages/02-parser-spike/answers/spikes/` (own go.mod; never imported by the main module)

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Spike A: pure-Go gotreesitter. Parse every fixture of the 7 languages, extract call expressions with string/number/identifier arguments, enclosing function names and string literals. Measure correctness against the corpus lines, speed, binary size, `CGO_ENABLED=0` build, and grammar licences (use the no-copyleft build tag).
2. **[P]** Spike B: official go-tree-sitter via cgo. Try building with zig cc as C compiler. Record whether it works on Windows and what it costs (toolchain requirement, binary size, cross-compile).
3. **[P]** Spike C: a small hand-written tokenizer plus bracket matcher that extracts calls and literals per language family (comment/string aware). Measure precision on the corpus, especially comment-only and near-miss cases.
4. Cross-build check for linux/amd64, darwin/arm64 and windows/amd64 with the winning option (build only; running other OSes happens in stage 14 CI).
5. Write the decision record: criteria (correctness, licences, build simplicity, binary size, maintenance risk), measured results, recommendation, fallback.
6. Define the observation model: Observation{Kind: call|import|literal|constant|config-key|dependency|pem, Lang, File, Line, Col, Function, Symbol, Args []Arg, Raw}, Arg{Kind: literal|identifier|expression|unknown, Value}; Reader interface `Read(ctx, File) ([]Observation, error)`. Add unit tests and document that readers hold no algorithm knowledge.

## Acceptance criteria

- The decision record exists, shows numbers for all three spikes, and names one primary option and one fallback
- The chosen option builds with CGO_ENABLED=0, or the record states plainly why not and what the cost is
- `internal/core/observe` compiles, has tests, and imports nothing outside the standard library
- Spike code is isolated and does not change the main go.mod

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- Each spike has a runnable README with the command and its recorded output in answers/

## Out of scope

- Writing the real per-language readers (stages 05 and 09)

## Risks

- gotreesitter is young: check correctness on real, messy files, not only the fixtures
- Windows cgo may be impractical; that is an acceptable finding

## Decisions that may need the user

- If the pure-Go option fails and cgo is required, tell the user before adopting it: it changes the 'single static binary, no toolchain' promise

## Answers folder (required)

Everything this stage produces besides code goes in `stages/02-parser-spike/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
