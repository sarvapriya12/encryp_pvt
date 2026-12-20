# Proof-engine integration (stage 13)

`encrypp-inv` can show a finding at the evidence level `verified` without importing a proof engine. It reads the evidence files an external proof engine writes, checks them, and ties each one to the exact bytes of the scanned source file. The code is `internal/core/verify`. Nothing here proves anything: an external proof engine does that, and `encrypp-inv` never imports one (no `replace`, no shared module). The proof engine this was designed against (a separate project, module `encryp`) was removed from the author's machine on 2026-12-16; the evidence files under `tests/core/testdata/evidence` are real output from it, kept byte for byte, and are now the reference for the format.

Status: library built and tested; `scan --evidence-dir` and `--verify-with` are wired (2026-12-10). **Limit:** the scanner reports only some hand-written implementations (`implemented` findings), which are what the engine proves, and attaching evidence to them has not been tested. `--evidence-digests` and `--evidence-pins` are not exposed.

## What `verified` means here

A finding is `verified` only when both hold:

1. A **validated evidence file** (schema `0.6`) says the proof engine proved the function the finding sits in equal to a named mathematical model, and the SHA-256 of the scanned file's bytes (and of every file the proof covered) equals the hash recorded in that evidence. Or a run of the engine, started by the user's explicit configuration, produced such a file and it passed the same checks.
2. The finding's algorithm is the evidence model's algorithm.

It means: *that function, in those exact bytes, implements the stated model* (for example "SHA-1 compression function"). It does not mean the program is secure, that the function is called correctly, that the rest of the file is correct, or that anything outside the `scope` text is proved. The scope text is the evidence file's `verified_claim`, copied verbatim and never widened.

A changed file never inherits `verified`: the hash no longer matches, the finding stays at its old level, and the report says "source changed since the proof".

## Sources read (read only, never imported or copied into Go code)

All under the proof engine's own folder (no longer on disk, see above), read 2026-12-09:

| File | What it gave |
|---|---|
| `internal/kernel/prove.go` | `Attempt` (the evidence document), `SpecRef`, `TargetInfo`, `ObligationResult`, `Claim` (the claim gate), `ProveLifted` (how a lifted Python / LLVM IR attempt is filled), the literal `"0.6"` schema version |
| `cmd/encryp/math.go` | `proveCommand` (flags of `encryp prove`), `writeEvidence` (what is written: only proved attempts with a non-empty `verified_claim`, file name `<language>-<base>-<symbol>.json`) |
| `internal/registry/plan.go` | `LoadEvidence`: how the engine itself re-validates evidence (status proved, registered contract, claim equals the contract's claim, model fingerprint equals the pinned one) |
| `internal/registry/contracts.go` | `Contract` (`ModelFingerprint`, `VerifiedClaim`), to understand which checks need the engine's registry |
| `internal/kernel/model.go` | `entitlement` (what the claim gate consults) |
| `internal/kernel/golang.go` | `Program.FileHashes`: Go hashes are of every compiled file of the package, `basename:sha256(file bytes)`, sorted by name |
| `internal/engine/engine.go` | Lifted (non-Go) attempts: `SourceHash = basename + ":" + sha256(bytes read from the file)`; `frontendFor` picks the language by extension |
| `internal/engine/readers.go` | Front ends: Go `.go`, Python `.py`, LLVM IR `.ll`; Go `--file` proves the file's package directory |
| `internal/contenthash/contenthash.go` | The hash is plain SHA-256, lower-case hex, of the raw bytes |
| `testdata/cfixtures/build.ps1` | How C reaches the engine (compiled to `.ll` text with `-S -emit-llvm -fno-discard-value-names`) |
| `reports/evidence/*.json` | The 64 real evidence files: all `schema_version` `"0.6"`, all `status` `"proved"`, languages: 29 Go (no `language` field), 16 Python, 19 `llvm-ir` |
| `README.md` (one line) | `prove` reads `.go`, `.py`, `.ll`; `--evidence-dir`; without a solver the engine proves only structurally |

Not read: the engine's models, specs, contracts catalogue data, Z3 integration. Not run: the engine (no binary was executed while writing this stage except the test's own fake).

## Evidence contract as understood

**Schema supported: `schema_version` = `"0.6"` only** (`verify.SupportedSchemas`). Any other value, or none, is rejected before anything else is looked at. When the engine bumps its schema, a human reads what changed, extends the decoder and the list, and adds a fixture. Silent acceptance of a new version is the failure this avoids.

One evidence file is one JSON document (a leading UTF-8 BOM is tolerated, as the engine's own reader tolerates it; two JSON values in one file are refused). Fields used:

| Field | Use |
|---|---|
| `schema_version` | must be supported |
| `status` | must be `"proved"` |
| `unsupported` | must be absent or `null` |
| `obligations[]` | at least one; every `status` must be `"proved"`; none may carry a `counterexample` |
| `contract` | non-empty; recorded |
| `verified_claim` | non-empty, at most 256 bytes, valid UTF-8, no control characters; this is the **scope** shown, verbatim. Only the engine's claim gate sets it (`kernel.Claim`: proved, every obligation proved, contract registered with matching model fingerprint) |
| `spec.id` | the **model id** (recorded, matched via the algorithm) |
| `spec.version`, `spec.variant` | recorded |
| `spec.fingerprint` | 64 lower-case hex digits; recorded; optionally pinned (see Options) |
| `spec.algorithm` | the algorithm the proof is about; must equal the finding's algorithm (whole-name compare after folding case and `_`/space to `-`; a caller can inject a smarter resolver) |
| `spec.scope` | short token (`compress`, `hash`, ...); recorded |
| `target.symbol` | the proved function; must equal the finding's `function` (Go: `(*T).M`, `(T).M`, `T.M` compare equal; a bare `M` never matches `T.M`) |
| `target.language` | `""` (Go), `python`, `llvm-ir`; any other value is rejected |
| `target.file_hashes[]` | `name:sha256`, name a plain file name with the language's extension, hash 64 hex digits, no duplicates; Python and LLVM IR attempts list exactly one file and `target.dir`'s last element must be that file |
| `target.tags`, `target.goos`, `target.goarch` | recorded and shown (a proof holds for one build context) but **not enforced** against the scanned file's build constraints |
| `target.dir` | not trusted and not used for matching (it is the path on the prover's machine, often absolute) |

Everything else (`binding`, `solver`, `duration_ms`, `folds`, `components`, `library_summaries`, ...) is ignored. Unknown fields are ignored on purpose, because the engine may add fields inside a schema version; what this package relies on is checked above.

**Source binding.** For a finding at `file`, function `fn`: an evidence file matches only if `language` fits the file extension, `target.symbol` equals `fn`, the algorithm agrees, the base name of `file` is in `file_hashes` with a hash equal to SHA-256 of the file bytes handed in, and, for a Go package attempt that hashed several files, every other listed file, read from the same directory through the scanner's reader, also hashes to its recorded value (a proof of a Go function depends on the whole package; if a sibling is unreadable or changed, nothing verifies). Bytes are hashed raw: no BOM or line-ending normalisation, because the engine hashes the raw bytes too.

**Evidence id.** `ev-` plus the first 16 hex digits of the SHA-256 of the evidence file bytes. A report that cites it cites exactly the file that was read.

### Not supported

- Any schema version other than `0.6`.
- C and C++ source files. The engine proves LLVM IR text; its evidence hashes the `.ll` file, which says nothing about the `.c` it came from (the compiler, flags and optimisation level are in between). A `.c` finding is never verified by `.ll` evidence. `ProveHint` says how to compile and prove; a scan of the `.c` stays at its level.
- Languages other than Go, Python and LLVM IR text (Java, JavaScript, Rust sources, ...).
- Verifying the model itself. This package does not have the engine's contract registry or specification lock, so it cannot check that `spec.fingerprint` is the fingerprint the engine pins today, nor that `contract` is registered. It checks the shape and records both. A caller who holds the pins passes `Options.Pins` (model id to fingerprint); a mismatch or an unlisted model is rejected.
- Authenticity. See the threat model.
- Enforcing build tags, `GOOS`/`GOARCH` or Go version: shown, not enforced.
- Checking the solver: the `solver` string is not examined.
- Equivalence of "the function the finding is in" with "the function proved" beyond the same name in the same file: a handwritten ChaCha `quarter_round` finding is not verified by evidence for `Block`; that needs a finding in `Block`.

## Threat model

The proof engine does not sign evidence. So:

- **Stale evidence** (source edited after the proof): defeated by the hash binding. Tested.
- **Malformed or half-edited evidence** (status flipped, an unproved obligation, claim removed, truncated, hash malformed, text with control characters that could forge a report line): rejected with a reason, and the other files in the directory still load. Tested.
- **Well-formed forged or widened evidence** (someone with write access to the evidence directory writes a valid-looking file, or edits `verified_claim` to a wider sentence): **not detectable by structure**. A directory of evidence is therefore trusted exactly as much as its owner. Two defences are built in and are optional: `Options.Digests` (file name to SHA-256; unlisted or changed files are rejected), which the user can keep in a place the attacker cannot write, and `Options.Pins` (model fingerprints). The documentation of the flag must say plainly that `--evidence-dir` is a trust decision.
- Evidence matching never runs scanned code and never touches the network.

## API (`internal/core/verify`)

```
Parse(name string, raw []byte, opts Options) (*Evidence, error)   // one file; never panics
LoadDir(dir string, opts ...Options) (*Index, []Reject, error)    // error only if dir is unreadable
Match(f finding.Finding, src []byte, ix *Index, sib Reader) (*Verified, string)
Upgrade(fs []finding.Finding, readFile Reader, ix *Index) Report  // sets Evidence and Detail in place
Apply(f *finding.Finding, v Verified)                              // for a Verified from Match or External
Annotation(v Verified) string
ProveCommand(path, function string) string
ProveCommandWithEvidence(path, function, evidenceDir string) string
ProveHint(f finding.Finding) (Hint, bool)
External{...}.Prove(ctx, repoRoot, f, readFile) (*Verified, error)   // optional
```

`Reader` is `func(repoPath string) ([]byte, error)` over repo-relative slash paths; the core never opens files itself. Limits: 4 MiB per evidence file, 5000 files per directory, 256 bytes of scope text; larger inputs are rejected with a reason, not truncated.

`Upgrade` reads a file only when some evidence names the finding's language and function, and at most once per path. Its `Report` lists what was upgraded, what had evidence nearby but did not match and why (with `Stale` set for a changed source), how many had no evidence, unreadable files, and any finding that arrived already `verified` without backing (`UnbackedVerified`; `Upgrade` never trusts or alters it, the caller decides).

### Where the evidence is recorded

Findings schema v0 has no field for an evidence id or scope. `finding` was not edited (not this stage's file), so `Upgrade` writes `Evidence = "verified"` and one line in `Detail`:

```
verified (external evidence): evidence=ev-1a2b3c4d5e6f7a8b model=sha1.compress@1 schema=0.6 [build=tags:purego;windows/amd64] scope=SHA-1 compression function
```

`scope=` is last and everything after it is the verbatim `verified_claim`. For a run started by `External` the prefix is `verified (external run)`. `Detail` is neither in the fingerprint nor validated for resolved findings, so fingerprints and `Validate` are unaffected (tested). **Needed schema addition** (`encryp-inv/findings/v1` or a v0 amendment): an optional object, for example `"proof": {"evidence_id": "...", "model": "sha1.compress", "model_version": "1", "schema": "0.6", "scope": "...", "origin": "file|run"}`, so that reports and SARIF stop parsing `Detail`. The scoring doc's "field accuracy" would then also be able to score it.

## `encryp prove` command line for candidates

Format, from `cmd/encryp/math.go` (`proveCommand`):

```
encryp prove --file <source> --func <function>
```

`--file` takes `.go`, `.py` or `.ll`; for Go the engine proves the package the file is in. `--func` is a function name (`Type.Method` or `(*Type).Method` for Go). `--evidence-dir <dir>` makes the engine write evidence that `scan --evidence-dir <dir>` can read (`ProveCommandWithEvidence`). `--z3 <exe>` enables solver-backed proofs; without it only structural checks are possible, and this package does not guess where Z3 is installed, so the printed line has no `--z3`.

Examples (from the corpus' handwritten cases):

| Finding | Output |
|---|---|
| `python/app/handwritten.py` `quarter_round` (py-handwritten-chacha) | `encryp prove --file app/handwritten.py --func quarter_round` (path relative to the scanned root) |
| `go/app/crypto.go` `ecbByHand` | `encryp prove --file app/crypto.go --func ecbByHand` |
| `c/src/handwritten.c` `qround` (c-handwritten-chacha) | no command; note: compile to LLVM IR (`-S -emit-llvm -fno-discard-value-names`), then `encryp prove --file <file>.ll --func qround`; the proof covers the `.ll` file, so the C finding does not become verified |

Paths and function names that cannot be quoted identically for POSIX shells, PowerShell and cmd.exe (`"`, `'`, `$`, backtick, `\`, `!`, `%`, control characters, a leading `-`) produce no command (an explanatory note instead). Only `implemented` resolved findings with an algorithm and a function are candidates; a library call is nominated by its API and has nothing to prove. These are suggestions: the engine may well answer "inconclusive" (it proves 12 of 58 families so far), so a report must not imply a proof is likely.

## Integration design

Owned by whoever edits `internal/commands/scan.go` and `internal/core/scan` next.

1. `scan --evidence-dir <dir>` (off unless given). In `commands`: `ix, rejects, err := verify.LoadDir(dir)`. An unreadable directory is exit 2 (a usage/config error). Rejects are warnings on stderr (`evidence ignored: <file>: <reason>`), never an exit code, and never printed into the data stream. After findings are finalised: `verify.Upgrade(findings, reader, ix)` with a reader over the scan root (the same bytes the scanner read; so hashing matches). `Report.Skipped` with `Stale` is printed as a note ("evidence X was made for a different version of this file"). `Report.UnbackedVerified` must be empty; treat anything else as a bug (exit 3).
2. Optional flags to expose when the schema/UX is decided: `--evidence-digests <file>` (sha256sum-style list into `Options.Digests`) and `--evidence-pins <file>` (model id to fingerprint into `Options.Pins`). Inject `Options.SameAlgorithm` from the knowledge base (`kb.Resolve` entity ids), so `SHA-256` and `SHA2-256` agree and `SHA-512/256` does not.
3. `scan --verify-with <path to encryp binary>` (off unless given, never required, never defaulted from PATH): for each `ProveHint` candidate, `verify.External{Binary, Timeout, MaxOutput, Env, ExtraArgs}.Prove(...)`. The result goes through the same `Parse` and `Match` as a file, because the child is only asked to write evidence into a private temporary directory (removed afterwards) and that evidence is validated against the bytes read before the run. Exit 0 with nothing usable proves nothing; the run is killed on timeout (default 5 min), on output above 1 MiB, and on cancellation. The child gets only the environment the caller passes plus `GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly CGO_ENABLED=0`.
   - **Risk to put in the flag's help text:** the engine's Go front end loads the package with the Go tool chain. That can invoke build tooling on the scanned repository. The scan itself never executes scanned code; this flag lets a third-party binary and the Go tool chain look at it. Hence off by default, and only candidates, and only when asked.
4. Output: the finding line shows level `verified`, the evidence id, the model and the scope verbatim; the text format should render `Detail` for verified findings (or the `proof` object once the schema has one). JSON, SARIF and CBOM exports carry the same fields. Do not run `scan --evidence-dir` for corpus scoring: the labels expect `implemented`, and `score` would count `verified` as a field error.
5. Candidates: in the report, print `ProveHint(f).Command` (or its `Note`) under each `implemented` handwritten finding that has no evidence.

## Tests

`tests/core/verify_*_test.go`, fixtures in `tests/core/testdata/evidence/` with `PROVENANCE.md`:

- valid evidence (Python, Go one-file, Go 12-file package, LLVM IR) upgrades the finding; fingerprint, `Validate` and idempotence checked;
- modified source (byte flip, appended newline, CRLF, BOM, emptied) never upgrades and is reported stale, for all four fixtures; an edit in any one of the 11 sibling files of the Go package, or an unreadable sibling, blocks it;
- unknown schema (`0.7`, `0.5`, `1`, empty, `0.6.1`, ...) rejected; the rest of the directory still loads;
- missing evidence (nil index, empty index, other function, no function) leaves `implemented`, `called` or `mentioned` untouched;
- 15 tampered files, 22 programmatic tamperings and 4 truncations rejected with reasons; a well-formed edit of the scope is accepted without a digest pin and rejected with one (the documented limit);
- wrong algorithm, substring algorithm, ambiguous/signal findings, C sources, bad paths refused;
- `ProveCommand` table (quoting, refusals), `ProveHint`;
- the external runner against a fake engine compiled by the test: success, stale evidence, file changed during the run, wrong function, no output, pin refusal, failure, timeout, output flood, cancellation, argument refusals, temp-dir cleanup, restricted environment;
- `FuzzVerifyLoad` (20 s clean): any accepted evidence satisfies the contract, a match implies the bytes' hash is recorded.
