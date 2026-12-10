# Stage 05: Readers for Go, Python and Java

- **Wave:** 2
- **Depends on:** 02 (observation model, parser decision), 03 (walker)
- **Can run in parallel with:** 11 (data distribution)
- **Files this stage owns (no other stage edits them):** `internal/core/readers/golang/**`, `internal/core/readers/python/**`, `internal/core/readers/java/**`, `tests/core/readers_*_test.go`
- **Answers go in:** `stages/05-readers-go-python-java/answers/`

## Goal

Turn Go, Python and Java source files into observations (calls, imports, string literals, constants), with import/alias resolution and enclosing function, never emitting observations from comments or prose strings.

## Inputs you need

- Stage 02 output: docs/decisions/0001-parser.md and internal/core/observe
- Stage 03 output: internal/core/walk (file list, line helpers)
- Fixtures: D:\Encryp\test_repos\{go,python,java} with their ground_truth.jsonl
- No algorithm knowledge may be put in readers (CLAUDE.md)

## Deliverables

- Three readers implementing observe.Reader
- Import and alias resolution (`hashlib.md5`, `from hashlib import md5 as m`, Java imports and static imports, Go import aliases)
- Same-file constant table (module-level UPPER names, Java `static final`, Go `const`) and literal concatenation folding, recorded on observations as resolved values with provenance
- Tests keyed to corpus lines

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Go reader with go/parser and go/ast: calls, selector resolution through imports, composite literals for config structs (`tls.Config{...}` fields), consts, enclosing function.
2. **[P]** Python reader: calls, attribute chains, imports/aliases, keyword arguments, module-level constants, f-string/concat folding of pure literals, enclosing function; exclude docstrings and comments.
3. **[P]** Java reader: calls, qualified names via imports, string literals, `static final` constants, string concatenation of literals, lambda bodies, enclosing method; exclude comments and Javadoc.
4. Observation provenance: each resolved constant records where its value came from; unresolved values are `unknown` with the original expression.
5. Corpus tests: for every TP case in the three languages, assert an observation exists at the labelled line with the expected symbol and arguments; for every TN case, assert no observation of kind call/literal is produced from the commented/prose text.

## Acceptance criteria

- For all Go, Python and Java TP cases an observation exists at the labelled line (strict) with correct symbol/arguments
- No observation is produced from comments, docstrings or the TN prose strings
- `CGO_ENABLED=0 go build` still passes (if the stage 02 decision allows)
- Readers never panic on empty, binary-looking or invalid UTF-8 files (fuzz test)

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- go test -fuzz=FuzzRead -fuzztime=30s ./tests/core

## Out of scope

- Interpreting what an observation means (stage 06)
- Other languages (stage 09)

## Risks

- Parser choice from stage 02 may constrain Java/Python quality; if the primary option underperforms, switch to the recorded fallback and note it

## Decisions that may need the user

- None

## Answers folder (required)

Everything this stage produces besides code goes in `stages/05-readers-go-python-java/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
