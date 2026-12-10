# Stage 04: Findings schema and scoring harness

- **Wave:** 1
- **Depends on:** none (uses a small resolver interface; the default resolver uses the knowledge base)
- **Can run in parallel with:** 01, 02, 03, 12
- **Files this stage owns (no other stage edits them):** `internal/core/score/**`, `internal/core/finding/**`, `internal/commands/score.go`, `docs/FINDINGS_SCHEMA.md`, `tests/core/score_*_test.go`, `tests/commands/score_test.go`
- **Answers go in:** `stages/04-scoring-harness/answers/`

## Goal

Define the findings contract every later stage emits, and build the harness that scores any findings file against the test repos' ground truth so quality is measured from the first scanner run.

## Inputs you need

- D:\Encryp\test_repos\README.md (label schema and scoring rules)
- D:\Encryp\test_repos\*\ground_truth.jsonl (208 cases)
- brain.md section 5 (benchmark design: matching, metrics, unknowns)

## Deliverables

- `docs/FINDINGS_SCHEMA.md` and `internal/core/finding`: Finding{id, rule, file, line, col, function, algorithm, mode, key_bits, curve, hash, padding, primitive, role, evidence, flags, context, status resolved|ambiguous|unknown, candidates, confidence, fingerprint, replacement}
- `internal/core/score`: loader for ground truth, matcher, metrics
- `encryp-inv score --truth <test_repos dir> --findings <file.json> [--json] [--lenient]`
- Golden tests with synthetic findings

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Define and document the findings schema (v0) and its JSON encoding; stable field names; deterministic ordering (path, line, col, rule).
2. **[P]** Ground-truth loader for all language directories; validate against the schema in test_repos/README.md; refuse unknown labels.
3. **[P]** Matcher: greedy one-to-one on normalised file path + line within tolerance (0 strict, 3 lenient) + algorithm-family equality via an injected `FamilyResolver` (default: knowledge base `Resolve`, so SHA-256 and SHA2-256 agree, SHA-512/256 does not equal SHA-256).
4. Metrics: TP/FP/FN, precision/recall/F1 micro and macro, per language, per category, per primitive; field accuracy (mode, key_bits, curve, flags) among matched; false-positive rate on TN lines; UNK handling (correct answer is status unknown; report coverage = resolved / total and recall on resolved separately); optional bootstrap confidence intervals.
5. Output: readable text table and JSON; exit code 0 always (it is a report) unless inputs are invalid (2).
6. Golden tests: a perfect findings file (all metrics 1.0), an empty file (recall 0), a noisy file (known FP count), a near-miss file (SHA-512/256 reported as SHA-256 must count as wrong)

## Acceptance criteria

- Perfect findings score precision 1.0 and recall 1.0 on every language
- An empty findings file scores recall 0 with no crash
- Reporting an algorithm on a TN line is counted as a false positive in that category
- An unknown on a `resolvable:false` case is correct abstention, not a miss
- Scoring is deterministic and documented in docs/FINDINGS_SCHEMA.md

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- go run . score --truth D:\Encryp\test_repos --findings <golden perfect file>

## Out of scope

- Producing real findings (stage 06)

## Risks

- A scorer that is too lenient hides problems: keep the strict mode as the headline number

## Decisions that may need the user

- None

## Answers folder (required)

Everything this stage produces besides code goes in `stages/04-scoring-harness/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
