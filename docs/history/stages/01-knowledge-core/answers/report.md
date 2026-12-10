# Stage 01 report: knowledge core

Status: built, gate green (see verification.md). Nothing committed (no git here). Date of work: 2026-12-09.

## What was built

All paths under `D:\Encryp\Encryp`.

Code (`internal/core/knowledge/`): `knowledge.go` (types, vocabularies, resolve, replacements, stale), `load.go` (strict loader), `policy.go` (NIST-style profiles and dated rules), `bindings.go`, `signals.go` (schema and loaders; no data shipped), `lock.go` and `check.go` (LOCK.json and the consistency check).
CLI: `internal/commands/knowledge.go` with `list`, `resolve <name> [--in eco]`, `show <name> [--profile nist] [--include-unverified]`, `stale`, `check [--dir] [--fail-on-stale] [--json]`, `lock [--dir]`. `commands.go` was not touched (`knowledgeCommand()` was already in the table).
Data (`data/knowledge/`): `entities/{symmetric,hash,mac-kdf,asymmetric,pq,protocol,legacy-broken}.json`, `relations.json`, `policies/nist.json`, `signals.json` (empty), `LOCK.json`. The old `entities.json` was removed. `data/data.go` unchanged.
Docs: `docs/KNOWLEDGE_SCHEMA.md`.
Tests (`tests/core/`): `knowledge_test.go`, `knowledge_policy_test.go`, `knowledge_bindings_test.go`, `knowledge_lock_test.go`, `knowledge_corpus_test.go` (includes `FuzzKnowledgeLoad` and `FuzzNormalizeNeverMerges`). Helpers are prefixed `kn`.
Answers: this directory.

Numbers from `go run . knowledge check`: 229 entities, 651 names, 59 OIDs, 54 compositions and 36 replacements (counted when the data was built), 30 NIST rules (2 unverified), 23 entities flagged verify, 0 bindings, 0 signals.

## Acceptance

- Whole-name resolution, near-misses, ecosystem names, scoped names, OIDs, compositions, role replacements with inheritance, validation errors, verify flags, staleness, and coverage of the corpus labels are tested. The corpus test passes against `D:\Encryp\test_repos` (two labels, "TLS 1.0/1.1" and "SSL/TLS negotiation", are listed exceptions in the test; "none" resolves only through `ResolveIn("jose", ...)`).
- Editing a data file without re-locking makes `knowledge check` exit 1 and `TestEmbeddedDataMatchesLock` fail.
- `Normalize` is unchanged. The public API from the seed is kept.

## Deviations and gaps

- No bindings data and no signals data ship: the schema, loader and tests exist, and later stages fill them.
- Only a NIST profile. CNSA 2.0, BSI, EU and UK profiles were not encoded (primary documents not read).
- 23 entities and 2 rules are unconfirmed (open-questions.md). Verdicts exclude them by default.
- The signature replacement default (ML-DSA-65) is an editorial choice, flagged.
- `-race` not run locally (known machine limit).
- `gofmt -l .` prints `tests\core\walk_oracle_test.go`, which belongs to another stage; every stage 01 file is clean.
- The generator and name-checker scripts were throwaway and are not in the repo, so the JSON files are the only source of truth.

## Notes for brain.md

- State: the knowledge base is 229 entities in 7 files under `data/knowledge/entities/`, relations in `relations.json`, one NIST profile in `policies/nist.json`, plus `signals.json`, `bindings/` (empty) and `LOCK.json`. Every file carries `schema_version: 1` and loading is strict (unknown fields and unknown vocabulary values are errors).
- Gotcha: after ANY edit to a data file (including bindings from stages 06, 09 and 10), run `go run . knowledge lock` or `TestEmbeddedDataMatchesLock` and `knowledge check` fail. `lock` refuses to pin data that does not validate. The hash folds CRLF to LF.
- Gotcha: `Load` does not check the lock; only `check` and the test do.
- New verified facts (primary documents fetched 2026-12-09): IR 8547 says RSA, ECDSA, EdDSA, DH and ECDH are deprecated after 2030 and disallowed after 2035, and recommends ML-KEM-768 as the key-establishment default; SHA-1 handling is also in IR 8547. SP 800-67 Rev. 2 is withdrawn (3DES encryption no longer approved). The NIST round-4 page says SIKE is insecure. The NIST PQC page showed FN-DSA and HQC as not final.
- Not verified: CNSA 2.0, BSI, FIPS 46-3 withdrawal, the Dual_EC backdoor claim, PBKDF2 iteration floors, the 112-bit symmetric 2030 item, and OIDs for AES by mode and size (not registered).
- Concepts: `names` (per ecosystem) and `aliases` share one global namespace with collision checks. `scoped_names` resolve only via `ResolveIn(ecosystem, name)`. Libraries (pycrypto vs pycryptodome) are entities. `Entity.Verified()` is the inverse of the derived `Verify` flag. Replacement targets may not carry broken, deprecated, withdrawn, legacy, backdoored or prohibited-in-tls tags. `ReplacementsFor(ECDSA)` shows a key-agree rule inherited from ECC (harmless, noted).
- CLI exit codes for `knowledge`: 0 ok, 1 no match or failed check, 2 usage, 3 runtime.
- Next step: stages 06, 09 and 10 add bindings and signals and must re-lock; stage 07 may want a `min-iterations` rule kind.
