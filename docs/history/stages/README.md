# Stages

The inventory scanner is built in 14 stages. Each stage has a folder:

```
stages/NN-slug/
  plan.md      what to build, in what order, how to know it is done
  answers/     everything the stage produces besides code (report, verification output, decisions, open questions)
```

`plan.md` files are the source of truth. `prompt.md` (repo root) is generated from `stages/_prompt_header.md` plus every `plan.md` by `tools/build_prompt.py`. Edit the stage plans, then regenerate; never edit `prompt.md` by hand.

## Dependency graph

```
Wave 1 (all independent, run together)
  01 knowledge-core    02 parser-spike    03 repo-walker    04 scoring-harness    12 feedback

Wave 2 (after the wave 1 stages named)
  05 readers-go-python-java   needs 02, 03
  11 data-distribution        needs 01

Wave 3
  06 scanner-core             needs 01, 04, 05

Wave 4 (all independent of each other, after 06)
  07 advisor-and-exports      needs 06
  08 weakness-package         needs 06
  09 more-languages           needs 02, 03, 06
  10 missing-crypto-signals   needs 06
  13 proof-integration        needs 06

Wave 5
  14 release-hardening        needs everything
```

A wave starts when every stage it depends on has `answers/report.md` and `answers/verification.md`. Stages in the same wave own disjoint files (listed in each plan), so they can be built at the same time by separate subagents.

Stage 12 (feedback) and stage 11 (data distribution) are the only stages allowed to use the network. Stage 12 has no dependencies, so it is in wave 1 even though it ships late.

## Status

| Stage | Wave | State |
|---|---|---|
| 01 knowledge-core | 1 | done (orchestrator re-verified 2026-12-09) |
| 02 parser-spike | 1 | done; gotreesitter v0.59.0 accepted and in go.mod (tag-gated) |
| 03 repo-walker | 1 | done (orchestrator re-verified 2026-12-09) |
| 04 scoring-harness | 1 | done (orchestrator re-verified 2026-12-09) |
| 12 feedback | 1 | done (orchestrator re-verified 2026-12-09; Worker not type-checked or deployed) |
| 05 readers-go-python-java | 2 | done (orchestrator re-verified 2026-12-09) |
| 11 data-distribution | 2 | done (orchestrator re-verified and wired 2026-12-09; keys and URLs are placeholders) |
| 06 scanner-core | 3 | done (orchestrator re-verified 2026-12-09; strict go+python+java P 0.933 R 0.862 F1 0.896, whole corpus F1 0.471 because 9 directories have no reader yet) |
| 07 advisor-and-exports | 4 | done (2026-12-10): `--format sarif\|cbom`, NIST policy verdicts, replacements; schemas validate; no cnsa2 profile |
| 08 weakness-package | 4 | done (Codex repaired the integration; orchestrator re-ran the gate 2026-12-10) |
| 09 more-languages | 4 | done after review fixes (2026-12-10): whole corpus strict 151/30/27, F1 0.841 at review (155/31/23, F1 0.852 after the family gaps were closed), 0 TN hits; config precision weak; new binding facts `verify: true`; see answers/orchestrator-review.md |
| 10 missing-crypto-signals | 4 | done (orchestrator re-verified 2026-12-09; whole-corpus strict F1 0.471 -> 0.490; rules for other languages untested until their readers land) |
| 13 proof-integration | 4 | done (2026-12-10): library and `scan --evidence-dir/--verify-with` wired; verifies nothing on real code until the scanner reports hand-written implementations; never run against the real engine |
| 14 release-hardening | 5 | files done (2026-12-10); goreleaser check, snapshot build, govulncheck, race and CI NOT run |

Update this table when a stage finishes.
