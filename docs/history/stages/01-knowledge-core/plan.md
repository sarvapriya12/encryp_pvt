# Stage 01: Knowledge core

- **Wave:** 1
- **Depends on:** none (builds on the existing internal/core/knowledge)
- **Can run in parallel with:** 02, 03, 04, 12
- **Files this stage owns (no other stage edits them):** `internal/core/knowledge/**`, `data/knowledge/**`, `docs/KNOWLEDGE_SCHEMA.md`, `tests/core/knowledge_*_test.go`
- **Answers go in:** `stages/01-knowledge-core/answers/`

## Goal

Grow the knowledge base from a 14-entity seed into the data and loader the scanner needs: entities for all Tier 1 cryptography, library bindings, policy profiles, missing-crypto signals, and a lock file that pins the data.

## Inputs you need

- brain.md sections 3 and 5 (decisions, research, verify-flags)
- docs/PLAN.md section 4 (knowledge model and tiers)
- Existing code: internal/core/knowledge/knowledge.go, data/knowledge/*.json
- Primary documents (FIPS 197/180-4/202/203/204/205, RFCs, NIST SP 800-131A/57, IR 8547). Fetch and read them; do not rely on memory.
- Names the corpus expects: every `expected.algorithm` value in D:\Encryp\test_repos\*\ground_truth.jsonl

## Deliverables

- `docs/KNOWLEDGE_SCHEMA.md`: field-by-field schema with `schema_version`
- Entities split into several files under `data/knowledge/entities/` (symmetric, hash, mac-kdf, asymmetric, pq, protocol, legacy-broken)
- `data/knowledge/bindings/` schema + loader (data files for languages arrive in stages 06 and 09)
- `data/knowledge/policies/nist.json` with dated rules; `data/knowledge/signals.json` (empty-but-valid until stage 10)
- `data/knowledge/LOCK.json` (SHA-256 per data file) and `encryp-inv knowledge check|lock|show`
- Tests under `tests/core/`

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Write `docs/KNOWLEDGE_SCHEMA.md` and extend the loader types: directory loading, `schema_version`, bindings (language, library, symbol -> entity template, parameter rules, role), policy rules (profile id, rule, effective date, status `verified|unverified`), signals.
2. **[P]** Author Tier 1 entities in the split files. Each needs type, quantum status, status tags, security bits where defined, aliases, OIDs, at least one primary source, `review_by`. Mark anything from a secondary source `verify: true`.
3. **[P]** Aliases and cross-ecosystem names: JCA transformations, hashlib names, OpenSSL names, Go package names, Node names, .NET types, RustCrypto crates, JOSE `alg`, TLS cipher-suite names, SSH algorithm names. Each must be an explicit alias; do not loosen `Normalize`.
4. Policy profile `nist`: key-size floors, disallowed modes/algorithms, deprecation dates, quantum timelines. A rule whose source was not read in primary form is `unverified` and excluded from verdicts unless a flag includes it.
5. Lock file and `knowledge check` (validates data, aliases, OIDs, lock hash, staleness). Add `knowledge show <name>` (entity, parts, replacements per role).
6. Corpus coverage test: when env `ENCRYP_CORPUS` points at the test repos, every `expected.algorithm` that is a recognised algorithm resolves in the knowledge base (list the exceptions explicitly).

## Acceptance criteria

- `go test ./...` passes; new tests cover directory loading, bindings/policy/signal validation, lock tamper detection, parent inheritance, role-keyed replacement, composite decomposition, staleness
- Near-miss names stay distinct: SHA-512/256 is not SHA-256, SHA3-256 is not Keccak-256, HMAC-MD5 is not MD5, `pycrypto` is not `pycryptodome`
- No alias or OID collisions; every entity has a source and `review_by`
- `knowledge check` fails when a data file is edited without re-locking
- Every `[verify]` fact is either confirmed against a primary source (source updated) or left `verify: true`

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l . (empty)
- go vet ./...
- go test ./... -count=1
- go run . knowledge check
- ENCRYP_CORPUS=D:\Encryp\test_repos go test ./tests/core -run Corpus -count=1

## Out of scope

- Library bindings data for specific languages (stages 06 and 09)
- Downloading or signing data (stage 11)

## Risks

- Facts change: always record the access date and `review_by`
- Policy dates from secondary sources must stay unverified until a primary document is read

## Decisions that may need the user

- None blocking. If a primary document cannot be fetched, keep the fact `verify: true` and note it in answers/open-questions.md

## Answers folder (required)

Everything this stage produces besides code goes in `stages/01-knowledge-core/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
