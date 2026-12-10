# Stage 08: Weakness package (wrappers, constants, config, suppressions)

- **Wave:** 4
- **Depends on:** 06
- **Can run in parallel with:** 07, 09, 10, 13
- **Files this stage owns (no other stage edits them):** `internal/core/resolve/**`, `internal/core/suppress/**`, `internal/core/config/**`, `tests/core/resolve_*_test.go`, `tests/core/suppress_*_test.go`
- **Answers go in:** `stages/08-weakness-package/answers/`

## Goal

Reduce unknowns and false positives without guessing: wrapper summaries, constant propagation, config-driven lookup, user declarations and suppressions, and the library-detected fallback.

## Inputs you need

- docs/PLAN.md section 6 (weakness table)
- Corpus cases: py-wrapper-md5, py-sha1-constant, py-env-algo, java-aes-concat, ts-aes-cbc-constant, go-aes-ecb-by-hand
- Stage 06 scanner and findings

## Deliverables

- One-hop wrapper summaries: a repo function whose parameter flows into a known sink becomes a binding; calls to it are resolved
- Constant propagation within a file and across a module for const/final/UPPER names and literal concatenation
- Config lookup: when an argument is a config key read (env, properties, YAML), search the repo's config files and list all values found (ambiguous, with candidates) or unknown
- `.encryp.yml`: declared wrappers, extra bindings, ignore paths, policy selection
- Inline `encryp-inv:ignore <rule> -- reason`, baseline file keyed by fingerprint, suppressions reported (SARIF `suppressions`), never silently dropped
- Fallback finding: library imported but calls not classified

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Wrapper summaries and call-site resolution (one hop only; deeper chains remain unknown).
2. **[P]** Constant propagation and provenance recording; never evaluate arbitrary code.
3. **[P]** Config lookup and value listing with confidence; `.encryp.yml` parser with strict validation and clear errors (exit 2).
4. Suppressions and baselines: inline comments, ignore file, baseline; suppressed findings stay visible in JSON/SARIF.
5. Re-run the scorer; record before/after numbers for the affected categories in answers/.

## Acceptance criteria

- `py-wrapper-md5`, `py-sha1-constant`, `java-aes-concat`, `ts-aes-cbc-constant`(if stage 09 reader exists) resolve; `py-env-algo` stays unknown with the expression shown
- Multi-hop wrappers are reported unknown, not guessed
- Suppressed findings appear as suppressed, with their reason
- Malformed `.encryp.yml` gives a precise usage error, exit code 2

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- Scorer before/after table in answers/

## Out of scope

- Inter-procedural data flow beyond one hop
- Reflection resolution

## Risks

- Propagation that resolves too eagerly creates false positives: every resolved value carries provenance and confidence

## Decisions that may need the user

- None

## Answers folder (required)

Everything this stage produces besides code goes in `stages/08-weakness-package/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
