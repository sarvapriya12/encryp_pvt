# Scan engine: decisions (stage 06, steps 2 to 4)

Code: `internal/core/scan/` (scan.go types, index.go, entity.go, value.go, match.go, run.go), `internal/commands/scan.go`. Tests: `tests/core/scan_engine_test.go`, `tests/core/scan_run_test.go`, `tests/commands/scan_test.go` (helpers prefixed `scaneng` / `scanCmd`).

## Pipeline and resolution order

`Run` = `walk.Walk` -> read each file (utils.ReadCapped) -> reader selected by walk language (`observe.Readers`; a language with no reader is counted under `no-reader` and `Stats.NoReader[lang]`, never an error) -> drop observations that fail `Validate` (counted) -> `Engine.MatchFile` per file -> path prefix -> `finding.Finalize`. Files are processed by a worker pool, each result goes to its own slot, so the document is identical for any worker count (tested at 1, 3, 8).

Per observation (calls and config-keys only; nothing else can nominate):

1. Candidate bindings: exact `(language, symbol)` (step 5: the symbol is already fully qualified; was `library + "." + symbol`); if none, the symbol is tried under each wildcard import of the file (`p.*`) and the language's implicit imports (Java: `java.lang`). Several candidates from different libraries with different answers give an ambiguous finding.
2. Entity: fixed `entity`, or `entity_from` read from an argument by its parse format.
3. Argument reading (`value.go`): literal -> its text; identifier/expression with `Resolved` -> the folded value (provenance copied to the finding's detail); identifier without `Resolved` -> only its import-qualified forms (`tls.VersionTLS10` with `import "crypto/tls"` -> `crypto/tls.VersionTLS10`, then as written) and only if its first part is bound by an import; a bare identifier names nothing (a variable called `md5` is not MD5); an expression that is itself a call observation (`elliptic.P256()`, `hashes.SHA256()`) resolves through that call's own binding and the nested call is then not reported again (all calls with the same text on the same line are consumed).
4. Names: whole-name lookup only. `name`/`curve` -> `Resolve`; `jose-alg` -> `ResolveIn("jose")`; `cipher-suite`/`protocol` -> `ResolveIn("tls")`; `ssh-name` -> `ResolveIn("ssh")`; `oid` -> `ResolveOID`; `transformation` -> `ResolveIn("jca")` on the whole string, else ALG/MODE/PADDING part by part (mode must be a mode entity, padding recorded as written when it is not an entity; an unrecognised mode keeps the algorithm and lowers confidence; a bare ALG is flagged "provider default applies", confidence medium).
5. Entity to components (`entity.go`): a plain entity is one component. A `composite-*` entity is split with `kb.Parts`: modes fold into their block cipher (AES + GCM = AES, mode GCM), every other part is a finding of its own with the part's role; the part whose role equals the binding role is primary and records the hash part in `hash`. Option `Composite=primary` (`--composite primary`) reports only the primary. A non-composite entity that lists a hash among its parts (HMAC-SHA-256) stays one finding with `hash` set.
6. Family name: the entity id, except a key-size variant of its parent (same type, one `key_bits` value that the parent lists: AES-256) -> parent + `key_bits`, and a `padding` entity -> parent + `padding`. No general parent climbing (SHA-256 stays SHA-256), which is what the scorer's family key wants.
7. Parameters: `key-bits`, `key-bytes` (x8), `mode`, `padding`, `hash`, `curve` fill finding fields (type-checked: a `hash` parameter must be a hash entity, and so on); every other kind (`iterations`, `cost`, ...) is appended to `detail` as `kind=value` because the schema has no field. A parameter that cannot be read leaves the field empty, adds a note to `detail` and lowers confidence to medium; it never guesses.
8. Mode correlation (file level): a call that names only a mode of operation (mode-like: type `mode`, or `aead` that some composition combines with a block cipher; computed from the data) takes the block cipher from the nearest earlier resolved call in the same function. The cipher call is folded into the mode finding (reported once, at the mode's line, confidence medium, detail says which line). No cipher in the function -> unknown; two different ciphers in reach -> ambiguous listing both; the cipher calls stay reported then.
9. Dedupe: a Go composite literal gives a call and one config-key per field; if the call matched a binding its fields are not reported again (structural rule: same function, field name among the call's named args); otherwise the fields are matched. Findings equal in file, line, column, function, content and status are collapsed.

## Output decisions

- `status`: resolved / ambiguous / unknown only. `evidence`: `called` for a bound call or a code-language config-key; `mentioned` for a config-key in a `config`/`manifest` file and for `--mentions` findings; never `implemented` or `verified`.
- `confidence`: high for fixed or literal answers; medium for correlation, defaults, unrecognised parts, unreadable parameters; low for ambiguous, unknown and mentions.
- `context`: walk `normal` -> `security` (the schema has no `normal`; `non-security` needs a judgement the engine does not make), `test`, `vendored` unchanged.
- `flags` (provisional until stage 07): status tags broken, broken-collision, insecure-by-design, backdoored, pattern-leaking, non-cryptographic -> `weak`; deprecated, withdrawn, legacy, prohibited-in-tls -> `deprecated`; quantum shor-vulnerable/grover-reduced/pq-safe -> the flag of the same meaning. Union over the entity and the mode entity. This is vocabulary translation, no algorithm names; it is a table in `entity.go`.
- `primitive`: from entity type and role (hash, block-cipher, ae, pke, signature, kem, kdf, drbg, mac, protocol, library, ...), same vocabulary as the corpus.
- `rule` is the binding id (`mention.<kind>` for mentions). Fingerprints come from `finding.Finalize`.
- `--mentions` (off): literal, constant, config-key values and dependency names that are the whole name of an entity and that no binding nominated. Off because the corpus counts any extra finding as a false positive and a bare `"md5"` string is weak evidence.
- Paths: `--path-prefix p` puts `p/` in front; `--rel-to dir` computes that prefix as the scan root's path below `dir` (error exit 2 if the root is not inside `dir`). Chosen over "base name as prefix" because it is explicit and works for any depth: `scan D:\corpus\python --rel-to D:\corpus` gives `python/app/x.py`; `scan D:\corpus --format json | score` needs no option.
- `--fail-on weak`: resolved findings flagged weak or deprecated; `quantum`: those plus quantum-vulnerable. Test and vendored findings, ambiguous and unknown findings do not count. Flags come only from the entity facts, so stage 07 can replace the rule with policy verdicts.
- Stats go to stdout inside the text report, and to stderr with `--stats` for json (the findings document has no room for them: `finding.Decode` refuses unknown fields). With `--output` the report goes to the file and one line to stderr.
- `Strict` (`observe.Checked`) is an option of `scan.Run`, not exposed as a flag yet.

## Rejected

- Emitting the composite's parts only as fields: the plan says SHA256withRSA yields two findings; the corpus labels only the RSA one, so `--composite primary` exists and the baseline (step 5) should report both numbers.
- Resolving a bare identifier argument by its text (`hashlib.new(sha256)`): would turn a variable name into an algorithm.
- Per-file climbing for key sizes (AES-128/192/256 as separate families): breaks the scorer's family key.
- Guessing the cipher of an orphan mode: unknown is the honest answer.
