# Stage 04 report: findings schema and scoring harness

## What was built

- `internal/core/finding`: the findings contract (schema `encryp-inv/findings/v0`): `Finding`, `Candidate`, `Replacement`, `Document`; `Validate`, strict `Decode` (unknown fields refused), canonical `Sort` and `Encode`, `Finalize` (ids and fingerprints that do not depend on line numbers).
- `internal/core/score`:
  - `truth.go`: loader for every `<dir>/ground_truth.jsonl` over an `fs.FS`; refuses unknown labels, categories, contexts, flags, unknown JSON fields, duplicate ids, missing twins, wrong language.
  - `resolver.go`: `FamilyResolver` interface; `KBResolver` (default; knowledge-base entity id, whole-name fallback), `NameResolver`, `FuncResolver`.
  - `score.go`: deterministic one-to-one phased matcher (strict 0 / lenient 3 lines), false-positive attribution, field scoring.
  - `report.go`: metrics (micro and macro P/R/F1, per language, category and primitive, field accuracy, coverage, TN false-positive rate, abstention statistics), JSON and text output.
  - `bootstrap.go`: seeded percentile intervals.
- `internal/commands/score.go`: `encryp-inv score --truth <dir> --findings <file|-> [--json] [--lenient] [--details] [--bootstrap N] [--seed N]`. Exit 0 always for a report, 2 for invalid input.
- Tests: `tests/core/score_*_test.go` (golden x4, matcher rules, loader refusals, finding schema, real-corpus x4), `tests/commands/score_test.go`; golden data in `tests/core/testdata/score/` (mini corpus, four findings files, four byte-compared reports).
- `stages/04-scoring-harness/answers/perfect-real-corpus.findings.json`: perfect findings generated from the 208 labels (used for the CLI check).

## Deviations from the plan

- The plan's field list was extended with `severity` (CLAUDE.md rule 11) and `detail` (the unresolved expression for unknown/ambiguous findings).
- `confidence` is categorical, not a number (decisions.md 10).
- Ambiguous answers are scored as their own outcome, never as true positives (decisions.md 3).
- Findings in corpus metadata files and outside the corpus are ignored and counted (decisions.md 9).
- Golden flag is `-update-score`, not `-update` (a shared test package; decisions.md 15).

## Final file list

```
internal/core/finding/finding.go
internal/core/score/{truth,resolver,score,report,bootstrap}.go
internal/commands/score.go
tests/core/score_helpers_test.go, score_golden_test.go, score_match_test.go,
          score_truth_test.go, score_finding_test.go, score_corpus_test.go
tests/commands/score_test.go
tests/core/testdata/score/corpus/{alpha,beta}/ground_truth.jsonl, corpus/tools/gen.py
tests/core/testdata/score/{perfect,empty,noisy,nearmiss}.findings.json
tests/core/testdata/score/{perfect,empty,noisy,nearmiss}.report.golden.json
stages/04-scoring-harness/answers/{report,verification,decisions,open-questions}.md
stages/04-scoring-harness/answers/perfect-real-corpus.findings.json
docs/FINDINGS_SCHEMA.md
```

No other stage's files were edited. Gate: `gofmt -l .` empty, `go vet ./...` clean, `go test ./... -count=1` all packages ok (see verification.md).

## Notes for brain.md

Suggested text for sections 6 (current state) and 7 (next steps); brain.md was not edited by this stage.

- **State:** Stage 04 done. `internal/core/finding` defines findings schema v0 (`encryp-inv/findings/v0`, contract in `docs/FINDINGS_SCHEMA.md`); `internal/core/score` loads the 208-case corpus, matches findings one-to-one (strict line tolerance 0 is the headline, lenient 3), and reports micro/macro P/R/F1 per language, category and primitive, field accuracy, coverage, TN false-positive rate, abstention stats, optional bootstrap. `encryp-inv score --truth D:\Encryp\test_repos --findings <file>`; exit 0 always for a report, 2 for invalid input. A perfect findings file scores 1.000 everywhere; an empty file recall 0 with precision undefined. Verified only with synthetic findings (no scanner yet).
- **Decisions to remember:** finding paths are relative to the truth dir (`python/app/x.py`); an ambiguous answer is not a true positive; an unknown on a resolvable case is a miss; silence on an UNK case is not a correct abstention; a resolved answer on UNK is a guess (FP); the family key is the knowledge-base entity id (no parent climbing), so scanners must emit `AES` + `key_bits`, not `AES-256`; confidence is categorical; fingerprints ignore line numbers; golden flag is `-update-score`.
- **Next steps / open:** decide family granularity with stage 06 (open-questions 1); the corpus has only 1 UNK case and uneven flag labelling (open-questions 4, 6); dev/held-out split not implemented; run on Linux/macOS and with `-race` in CI; real scanner output (stage 06) is the first non-synthetic test of the scorer.
- **Gotchas:** tests sharing `package core_test` must not define `flag.Bool("update")` or generic helper names; real-corpus tests skip when `D:\Encryp\test_repos` is missing (`ENCRYP_TEST_REPOS` overrides).
