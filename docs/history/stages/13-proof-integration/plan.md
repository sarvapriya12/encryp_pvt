# Stage 13: Proof-engine integration (verified evidence)

- **Wave:** 4
- **Depends on:** 06
- **Can run in parallel with:** 07, 08, 09, 10
- **Files this stage owns (no other stage edits them):** `internal/core/verify/**`, `internal/commands/verify flags in scan.go`, `docs/PROOF_INTEGRATION.md`, `tests/core/verify_*_test.go`, `testdata/evidence/**`
- **Answers go in:** `stages/13-proof-integration/answers/`

## Goal

Let a finding reach the evidence level `verified` without importing the proof engine, by validating evidence files it produced, or by running its binary only when the user configures it.

## Inputs you need

- The proof engine's evidence format: read D:\Encryp\ProjectEncryp\reports\evidence\*.json and D:\Encryp\ProjectEncryp\internal\kernel\prove.go (read only; do not import). Copy a few evidence files into testdata/evidence/ as fixtures with provenance notes
- CLAUDE.md independence rule: no imports and no go.mod replace
- Corpus handwritten cases (py-handwritten-chacha, c-handwritten-chacha, go-aes-ecb-by-hand)

## Deliverables

- `docs/PROOF_INTEGRATION.md`: the evidence contract as understood, with the source files read
- `internal/core/verify`: evidence loader and validator (source content hash must match the scanned file; model id and scope recorded; unsupported schema versions rejected)
- `scan --evidence-dir <dir>`: findings backed by a valid evidence file for the same source hash become `verified (external evidence)` with the evidence id and scope shown
- `scan --verify-with <path to encryp binary>`: optional; runs `prove` as an external process on candidate functions with a timeout; off by default; never required
- Handwritten-implementation candidates carry the exact `encryp prove` command line in the report

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Read and document the evidence contract; copy fixtures with provenance; define the validator.
2. **[P]** Implement evidence matching (source hash, function, model) and the `verified` evidence level; scope text is shown verbatim and never widened.
3. Implement the optional external-process path with context timeout and output limits; test with a fake binary.
4. Tests: valid evidence upgrades the finding; modified source file does not; unknown schema is rejected; missing evidence leaves the finding at `implemented`.

## Acceptance criteria

- `verified` can only come from a validated evidence file or a successful external run
- A changed source file never inherits `verified`
- The main module has no import of the proof engine and no replace directive
- The feature is off unless a flag is given

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- grep for 'ProjectEncryp' and '"encryp/' in go files and go.mod: no results

## Out of scope

- Proving anything inside this project
- Adding models to the proof engine

## Risks

- The evidence format belongs to another project and can change: pin the schema version you support and fail closed

## Decisions that may need the user

- None

## Answers folder (required)

Everything this stage produces besides code goes in `stages/13-proof-integration/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
