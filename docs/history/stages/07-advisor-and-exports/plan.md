# Stage 07: Advisor and export formats

- **Wave:** 4
- **Depends on:** 06
- **Can run in parallel with:** 08, 09, 10, 13
- **Files this stage owns (no other stage edits them):** `internal/core/advise/**`, `internal/core/export/**`, `internal/commands/report flags in scan.go`, `data/knowledge/policies/**`, `tests/core/advise_*_test.go`, `tests/core/export_*_test.go`
- **Answers go in:** `stages/07-advisor-and-exports/answers/`

## Goal

Turn findings into advice (weak, deprecated, quantum-vulnerable, replacement by role, priority) under a selectable policy profile, and export CycloneDX CBOM 1.7, SARIF 2.1.0, JSON and text.

## Inputs you need

- Stage 06 findings and the knowledge replacements and policy files
- CycloneDX 1.7 JSON schema (fetch it; store a copy under docs/third_party with provenance)
- GitHub SARIF requirements: rule id, shortDescription, fullDescription, help, region on locations, level, security-severity, partialFingerprints, suppressions

## Deliverables

- `internal/core/advise`: verdict flags (weak, deprecated, quantum-vulnerable, grover-reduced, pq-safe, hybrid-pq), replacement lists by role with caveats, priority ordering (key establishment first), policy profile selection `--policy nist|cnsa2`
- `internal/core/export`: cbom.go, sarif.go, json.go, text.go
- `scan --format text|json|sarif|cbom`, `--output`, `--fail-on`
- Golden files for each format

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Advisor: apply policy rules (floors, disallowed modes, dated deprecations) and knowledge facts (quantum status) to findings; attach replacement(s) for the finding's role; never advise from an unverified policy rule unless `--include-unverified`.
2. **[P]** CBOM 1.7 exporter: cryptographic-asset components with cryptoProperties (assetType, primitive, parameterSetIdentifier, mode, padding, curve, classical and quantum security levels, OID), evidence.occurrences with file/line/symbol. Validate output against the official schema in a test.
3. **[P]** SARIF 2.1.0 exporter: one rule per rule id with full descriptions and help, results with message, location region, level, security-severity, partialFingerprints, suppressions; limits respected (25,000 results, 10 MB).
4. **[P]** Text report: grouped by file, evidence level and flags visible, colour only on a TTY, summary counts, clear unknown/ambiguous section.
5. Golden-file tests for all formats; deterministic output; `-update` flag to regenerate; paths repo-relative forward-slash.

## Acceptance criteria

- CBOM output validates against the CycloneDX 1.7 schema
- SARIF output validates against the 2.1.0 schema and carries the fields GitHub requires
- The same findings give identical output across runs and OSes
- A finding the policy marks weak shows its source and effective date
- RSA key transport and RSA signatures receive different replacements

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- Schema validation of the generated CBOM and SARIF (python jsonschema or equivalent, command recorded in answers/)

## Out of scope

- Hosting or uploading SARIF

## Risks

- Schema versions drift: pin and record the schema copy used

## Decisions that may need the user

- None

## Answers folder (required)

Everything this stage produces besides code goes in `stages/07-advisor-and-exports/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
