# Stage 13 report: evidence loader and validator (steps 1, 2, 3, 4)

Date: 2026-12-09. Status: library, docs, fixtures and tests done. `scan --evidence-dir` and `scan --verify-with` are NOT wired (another stage is editing `internal/commands/scan.go` and `internal/core/scan`); a clean API is provided instead. `brain.md` is not updated (not this agent's file; notes for it are at the end).

## What was built

- `internal/core/verify` (standard library only):
  - `evidence.go`: `Parse` (one file), `LoadDir` (a directory; bad files become `Reject{File, Reason}`, never an error), `Evidence`, `Options{Pins, Digests, SameAlgorithm}`, `SupportedSchemas = ["0.6"]`.
  - `match.go`: `Index`, `Match(finding, src, index, siblingReader)`, `Verified{EvidenceID, ModelID, Scope (verbatim), SchemaVersion, ...}`, `LanguageOf`.
  - `upgrade.go`: `Upgrade(findings, readFile, index) Report`, `Apply`, `Annotation`.
  - `prove_command.go`: `ProveCommand(path, function)`, `ProveCommandWithEvidence`, `ProveHint(finding)`.
  - `external.go`: `External{Binary, Timeout, MaxOutput, Env, ExtraArgs, TempDir, Options}.Prove(...)` (step 3, optional): runs `<binary> prove --file ... --func ... --evidence-dir <private temp dir>`, then validates the written evidence with the same `Parse` and `Match`; context timeout, output cap (the run is killed when exceeded), restricted environment, nothing searched on PATH.
- `docs/PROOF_INTEGRATION.md`: sources read, schema `0.6` contract, rules, what is not supported, threat model, API, integration design, command-line format.
- `testdata/evidence/`: 4 real evidence files (Python, Go one-file, Go 12-file package, LLVM IR) with their source files, 15 tampered/unknown-schema variants in `rejected/`, 1 mismatched-hash variant in `stale/`, `PROVENANCE.md` (source path, date, schema, sha256), `.gitattributes` (`* -text`, because hashes are byte exact).
- `tests/core/verify_{load,upgrade,prove,external}_test.go`.

## Evidence contract in one paragraph

An evidence file is the proof engine's `kernel.Attempt` JSON, `schema_version` `"0.6"`, written by `encryp prove --evidence-dir` only for proved attempts with a non-empty `verified_claim`. The binding to source is `target.file_hashes`: `basename:sha256(raw file bytes)`, one entry for Python/LLVM IR attempts, every compiled file of the package for Go. The scope text is `verified_claim`; the model is `spec.id` plus `spec.fingerprint`; the function is `target.symbol`. The evidence is unsigned.

## Deviations from the plan

- `--evidence-dir` / `--verify-with` flags are not in `scan` (told not to touch it). The functions the wiring needs exist and are tested.
- The plan says findings become `verified (external evidence)` with the evidence id and scope shown. The findings schema has no field for it, so the text is in `Detail` (see schema gaps).
- Evidence matching is stricter than "same hash": it also requires the same function, the same algorithm (whole-name compare) and, for Go package proofs, all sibling files unchanged.
- C/C++ findings are never verified by `.ll` evidence (the hash would be of the compiler output, not the source). The `ProveHint` for a C candidate gives a note instead of a command.
- Extras not asked for: `Options.Digests` and `Options.Pins` (optional pinning, the only defence against forged evidence), `Report.UnbackedVerified`.

## Schema gaps (internal/core/finding was not edited)

1. No field for the evidence reference. Needed: an optional object such as `"proof": {"evidence_id", "model", "model_version", "schema", "scope", "origin": "file|run"}`. Until then `Detail` carries one line:
   `verified (external evidence): evidence=<id> model=<model>@<ver> schema=0.6 [build=...] scope=<verbatim claim>`.
2. `Detail` is documented as "for unknown and ambiguous"; using it on a resolved finding is a convention to bless or replace.
3. `Finding.Validate` does not reject `evidence: verified` without proof. A consumer cannot tell a verified finding from a claimed one except by `Detail`. Suggested: validate that `verified` implies a `proof` object.

## Final file list

- `D:\Encryp\Encryp\internal\core\verify\{evidence,match,upgrade,prove_command,external}.go`
- `D:\Encryp\Encryp\docs\PROOF_INTEGRATION.md`
- `D:\Encryp\Encryp\tests\core\verify_load_test.go`, `verify_upgrade_test.go`, `verify_prove_test.go`, `verify_external_test.go`
- `D:\Encryp\Encryp\testdata\evidence\` (`.gitattributes`, `PROVENANCE.md`, `valid/` 4, `rejected/` 15, `stale/` 1, `sources/` 16 files)
- `D:\Encryp\Encryp\stages\13-proof-integration\answers\{report,verification,decisions,open-questions}.md`

## Notes for brain.md section 9

- 2026-12-09, stage 13 library done, scan wiring open: `internal/core/verify` (`LoadDir`, `Parse`, `Match`, `Upgrade`, `ProveCommand`/`ProveHint`, optional `External` runner). Supports evidence schema `0.6` only; evidence is unsigned, so `--evidence-dir` is a trust decision (`Options.Digests`/`Pins` are the defence). `verified` needs: valid evidence, same function, same algorithm, SHA-256 of the scanned file (and every sibling file of a Go package proof) equal to the recorded hash. C is not matched (the engine proves `.ll`). Findings schema has no field for the evidence id/scope: it is in `Detail` until `finding` gets a `proof` object. Do not combine `--evidence-dir` with corpus scoring (labels expect `implemented`).
