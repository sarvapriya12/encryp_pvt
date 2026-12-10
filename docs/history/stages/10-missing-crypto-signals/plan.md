# Stage 10: Missing-crypto and insecure-configuration signals

- **Wave:** 4
- **Depends on:** 06 (and 09 for non-Go/Python/Java sources)
- **Can run in parallel with:** 07, 08, 09, 13
- **Files this stage owns (no other stage edits them):** `internal/core/signals/**`, `data/knowledge/signals.json`, `tests/core/signals_*_test.go`
- **Answers go in:** `stages/10-missing-crypto-signals/answers/`

## Goal

Detect places where protection may be missing or disabled, reported as candidates with evidence and confidence, never as facts.

## Inputs you need

- docs/PLAN.md section 8 (signal list)
- Corpus cases with category `signal`, `tls`, `jwt` and the twin cases (https endpoint TN, jwt HS256)
- Knowledge base signals schema from stage 01

## Deliverables

- Signal rules as data (`data/knowledge/signals.json`), engine in `internal/core/signals`
- Rules: http:// and ftp:// and telnet and plain ldap:// endpoints (excluding loopback and documentation hosts), TLS verification disabled (`verify=False`, `InsecureSkipVerify`, `rejectUnauthorized:false`, trust-all, allow-all hostname verifier, SSL_VERIFY_NONE), deprecated TLS/SSL versions in code and config, JWT `none`, weak RNG used where the API is security-related, cleartext plain-HTTP listeners in configs
- Wording rule: findings say `possible missing protection` with evidence and confidence

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Rule schema and engine: match on observations and config entries; context-aware exclusions (loopback, example/invalid hosts, test directories tagged).
2. **[P]** Author rules for each language family and config format; each rule has a positive and a negative fixture.
3. Integrate with scan and the findings schema (flags `missing-crypto`, `insecure-config`); score the signal categories.
4. Write the false-positive guard tests (https endpoints, comments, docs) and record results in answers/.

## Acceptance criteria

- Signal-category TP cases are found; the https endpoint TN and comment TNs produce nothing
- Every signal finding is labelled as a candidate with its evidence
- No signal fires on loopback or documentation hosts
- Rules live in data, not code

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- scan + score for signal, tls, jwt categories

## Out of scope

- Detecting hardcoded secrets (excluded product scope)
- Judging data sensitivity

## Risks

- Signals are noisy by nature: keep them separate from algorithm findings and easy to disable (`--no-signals`)

## Decisions that may need the user

- None

## Answers folder (required)

Everything this stage produces besides code goes in `stages/10-missing-crypto-signals/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
