# Stage 06: Scanner core: matcher, bindings, findings, first benchmark

- **Wave:** 3
- **Depends on:** 01 (knowledge, bindings schema), 04 (findings + scorer), 05 (readers)
- **Can run in parallel with:** none
- **Files this stage owns (no other stage edits them):** `internal/core/scan/**`, `internal/commands/scan.go`, `data/knowledge/bindings/{go,python,java}.json`, `tests/core/scan_*_test.go`, `tests/commands/scan_test.go`
- **Answers go in:** `stages/06-scanner-core/answers/`

## Goal

Combine walker, readers and knowledge into the first working `scan` command for Go, Python and Java, emit findings in the agreed schema, and measure it against the corpus.

## Inputs you need

- Outputs of stages 01 to 05
- docs/PLAN.md section 5 (scan algorithm) and section 6 (weakness table)
- CLAUDE.md honesty rules (nominate only; resolved/ambiguous/unknown)

## Deliverables

- `internal/core/scan`: indexes built from the knowledge base; matcher; parameter extraction through binding rules; role inference from the binding; composite decomposition; evidence levels; fingerprints; dedupe; context tags
- Binding data for Go, Python and Java libraries (stdlib/JCA/hashlib/cryptography/PyCryptodome/BouncyCastle basics), each with a positive and a negative fixture
- `encryp-inv scan <path> [--format text|json] [--output file] [--fail-on none|weak|quantum]`
- First benchmark report in the stage answers folder

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Write binding data files for Go, Python, Java (one per language), covering every API idiom the corpus uses plus the common neighbours. Each binding: symbol, library, entity or entity template, parameter rule, role, evidence level.
2. Build the matcher: observation -> candidate bindings via (language, library, symbol); parameter reading from literal or resolved-constant arguments; strings resolved by whole-name alias lookup only.
3. Role inference from the binding; composite decomposition (SHA256withRSA yields two findings); status resolved/ambiguous/unknown; confidence; fingerprint = hash(rule, path, normalised matched text), not line number.
4. Wire `scan`: walk -> read -> match -> findings; deterministic ordering; text and JSON output; `--fail-on` exit code 1 when findings meet the threshold.
5. Run the scorer on the Go, Python and Java corpora; write the baseline (precision/recall per category, list of misses and false positives) to `answers/benchmark-baseline.md`; fix bugs found, not by special-casing fixtures.
6. Add negative bindings fixtures: near-misses must not match (sha512_256, sha3, pycrypto vs pycryptodome, `cryptography` substring).

## Acceptance criteria

- `scan` runs on D:\Encryp\test_repos\{go,python,java} and produces valid findings JSON
- Zero findings on comment-only, variable-name-only and URL-only TN cases
- Near-miss cases (SHA-512/256, SHA3-256, AES-GCM vs AES-ECB twins) are classified correctly
- Unresolvable cases are reported as unknown, not guessed
- No code path special-cases fixture file names or ids
- Baseline numbers are recorded honestly, including failures

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- go run . scan D:\Encryp\test_repos\python --format json > out.json && go run . score --truth D:\Encryp\test_repos --findings out.json

## Out of scope

- Wrapper/constant propagation beyond same-file literals (stage 08)
- Advice, CBOM, SARIF (stage 07)
- Other languages (stage 09)

## Risks

- Over-fitting to the corpus: write bindings from API documentation, not from the fixture lines
- Scorer matching ambiguity between co-located findings on one line

## Decisions that may need the user

- None

## Answers folder (required)

Everything this stage produces besides code goes in `stages/06-scanner-core/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
