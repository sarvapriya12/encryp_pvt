# Encrypp Inventory: a cryptographic inventory, advisor and update system on top of the proof engine

> The original plan (2026-12-09). The scanner is built; for what exists now read [ARCHITECTURE.md](ARCHITECTURE.md), [result.md](result.md) and [brain.md](brain.md). Kept for the reasoning behind the design. Original note: no code is written by this plan. Research date: 2026-12-09. Facts from the web research are marked **[verify]** where they could not be confirmed from a primary source; re-check them against the primary document before they are encoded as data.

## 1. Context

Encrypp today (built, tested) is a local Go CLI that **proves** cryptographic implementations equal to versioned mathematical models: 36 models, 12 of 58 families, 28 of 158 identities proved, Go/Python/C (LLVM IR) readers, a single claim gate (`kernel.Claim`), and whole-message hash proofs for ten hash functions. It cannot tell a user where crypto is in a repo, what is weak, or what to replace. It also has no update or feedback channel.

The new goal, agreed in discussion:
1. **Inventory:** scan a repo (never executing it) in many languages and report every use of cryptography: algorithm, mode, key size, file, line, function, how it was found.
2. **Knowledge:** one knowledge base for all cryptography, including the latest (post-quantum), as data in a single place.
3. **Advice:** say what is weak, deprecated or quantum-vulnerable, what to replace it with (by usage role and policy profile), and where crypto appears to be missing.
4. **Distribution:** the knowledge data lives on a server, is downloaded on first use, updated at any time with a skippable notice, and signed.
5. **Feedback:** a user-triggered review (good/okay/bad + comment) to a Cloudflare Worker. No usage telemetry, no IDs, nothing sent unless the user runs the command.
6. **Proofs stay the differentiator:** where the repo implements an algorithm itself, the existing engine can upgrade a finding from "implemented" to "verified".

## 2. Principles (non-negotiable, extend the existing rules)

- A name, import, constant or API call only **nominates**. Only the proof engine can say "verified". Inventory output uses evidence levels: `mentioned` < `called` < `implemented` < `verified`.
- Every observation ends as **resolved**, **ambiguous (candidates listed)** or **unknown**. Never silently guessed, never silently dropped.
- Facts (neutral, cited) are stored apart from policy (opinions with effective dates).
- Scanned code is never executed. Clones are read-only.
- Network access exists in exactly two packages (feedback, data sync), enforced by a rule test.
- Downloadable data cannot change what counts as proved: models and the claim gate stay in the signed binary.

## 3. Architecture

```
encryp inventory <path>      encryp prove (built)     encryp data ...      encryp feedback
        │                          │                        │                    │
  [1] detect languages/files       │                  signed data bundle    preview → confirm
  [2] readers → observations       │                  (downloaded, verified)     │
  [3] matcher (indexes)            │                        │              Cloudflare Worker + D1
  [4] resolve params, roles        │                        ▼
  [5] evaluate (facts + policy) ───┼──► knowledge base (entities, relations, bindings, policies, signals)
  [6] advise (replacements)        │
  [7] signals (missing crypto)     │
  [8] report: text, JSON, CBOM 1.7, SARIF
        └── optional: hand in-repo implementations to the proof engine ──┘
```

## 4. Knowledge base

**Model:** a graph in meaning, stored as flat records referencing each other by ID, with hash indexes built in memory at load. A graph database is not needed: relations are shallow (is-a at most 3 levels, replaced-by one hop, composed-of one to two). A flat name-to-record dictionary is not enough (composites, role-dependent replacement, inheritance, families).

**Files (source of truth, JSON, schema-validated, in git):**
- `entities/`: primitives, parameter sets, constructions, protocols, standards. Fields: id, type (cipher, mode, AEAD, hash, XOF, MAC, KDF, password-hash, RNG, KEM, signature, key-agreement, protocol), parent, properties (security level, key/size limits, quantum status: Shor-vulnerable / Grover-reduced / PQ-safe), status tags, aliases, OIDs, sources with dates, `review_by`.
- `relations/`: composed-of (SHA256withRSA = SHA-256 + RSA), replaced-by **keyed by role** (key agreement vs signature vs encryption vs hash), broken-by (attack + source), standardised-in.
- `bindings/`: per language and library: API symbol to entity template, how to read parameters (e.g. argument 0 parsed as `ALG/MODE/PAD`), role of the call. Each binding ships a positive and a negative test snippet.
- `policies/`: profiles (NIST first, CNSA 2.0 stricter, BSI, ANSSI later) with rules and effective dates, kept separate from facts.
- `signals/`: missing-crypto patterns (section 8).
- Existing reuse: `internal/registry/identity.go` already has normalised aliases, namespaces (OIDs, API names) and collision checks; `specs/catalog/identities.json` (158 identities) is the seed; `specs/specs.go` shows the `go:embed` + `MANIFEST.lock` pinning pattern to copy.

**Coverage tiers (honest about "everything"):**
- Tier 1 (must detect and rate): RSA, DH, DSA, ECDSA/ECDH (P-curves, secp256k1, Brainpool), Ed25519/X25519, ElGamal; MD2/4/5, SHA-1, DES, 3DES, RC4, ECB, unauthenticated CBC, RSA PKCS#1 v1.5 encryption, short keys, SSL/TLS below 1.2, Dual_EC_DRBG, SIKE, Rainbow; AES, GCM, CCM, ChaCha20-Poly1305, SHA-2/3, SHAKE, HMAC, KMAC, HKDF, PBKDF2, Argon2id, scrypt, bcrypt, DRBGs, ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, hybrids.
- Tier 2: FN-DSA, HQC, FrodoKEM, Classic McEliece (caution), Ascon, BLAKE2/3, Camellia, ARIA, SM2/3/4/9, GOST, KCDSA, Noise, Signal/PQXDH, PGP/CMS, BLS pairings, CMAC/GMAC, XTS, GCM-SIV, key wrap.
- Tier 3: NIST on-ramp round-3 candidates, KpqC winners, Chinese NGCC, ZK/FHE/MPC/secret sharing, lightweight ciphers, legacy codes. Anything crypto-shaped but unrecognised is reported as `unrecognised`, never named.
- Quantum key distribution is out of scope (physics/hardware, not source-code cryptography).

**Freshness:** every entity and policy rule carries source URL, date and `review_by`. Items that change often get monthly review: FIPS 206 (FN-DSA) and HQC drafts/finals, SP 800-131A r3, SP 800-52r2, SP 800-56A/C, SP 800-230, SP 800-38D and SP 800-185 revisions, on-ramp round 3 (HAWK withdrawn), BSI TR-02102 next edition, ANSSI/CNSA 2.0 updates, IETF RFC numbers, library versions (OpenSSL, JDK, Go, .NET, Node). Stale entries are flagged in reports.

**Facts the research reported (encode only after primary-source check) [verify]:**
- FIPS 203/204/205 final (2024-08-13); FIPS 206 still in development; HQC selected 2025-03-11, FIPS in development; SP 800-232 (Ascon) final 2025-08-13; SP 800-227 (KEM) final 2025-09-18; SP 800-208 (LMS/XMSS) final.
- NIST IR 8547 (final, Oct 2026): quantum-vulnerable public-key algorithms deprecated after 2030, disallowed after 2035; 112-bit symmetric disallowed 2030; SHA-1 disallowed in FIPS modules after 2030; ML-KEM-768 recommended default; hybrids allowed.
- CNSA 2.0 (secondary source): ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512; exclusive-use dates 2030 to 2033 by category.
- BSI advised against Classic McEliece in new developments (late Sep 2026, secondary source); BSI TR-02102 at 2026-01. UK NCSC: plan by 2028, priority migration by 2031, complete by 2035. EU roadmap: start by end-2026, high-risk by end-2030, all by 2035. IETF: X25519MLKEM768 etc. in RFC 10024; ML-DSA in X.509 RFC 9881.
- Library names for bindings: JDK 24+ ML-KEM/ML-DSA (JEP 496/497); OpenSSL 3.5+ PQC names; .NET 10 MLKem/MLDsa/SlhDsa (some experimental); Node WebCrypto ML-KEM/ML-DSA; Go `crypto/mlkem` (mldsa only in a draft).

**Export:** CycloneDX CBOM 1.7 (cryptographic-asset, `cryptoProperties`, `evidence.occurrences` for file/line/symbol) plus SARIF and our own JSON. CBOM has no fields for weakness, deprecation, replacement or a quantum-vulnerable flag, so it is an **export format only**; our schema stays the source of truth.

## 5. Scan algorithm

1. Load the knowledge base (baseline in binary, or downloaded bundle), verify hashes, build indexes: alias (normalised whole tokens), binding (language, library, symbol), OID, dependency, constant-fingerprint.
2. Walk the repo (respect ignore files); detect language by extension and content; parse manifests (`go.mod`, `pom.xml`, `requirements.txt`, `package.json`, `Cargo.toml`, `*.csproj`), configs (nginx, sshd, TLS, properties), key/cert files (PEM headers, key size).
3. Readers turn each file into **observations** (import, call + literal args, string literal, constant array, config key, dependency) with location and enclosing function. Readers hold no algorithm knowledge.
4. Resolve observations through the indexes. Strings match **whole tokens** only (so `sha512_256` is never SHA-256; `SHA256withRSA` decomposes).
5. Read parameters via the binding's rule; non-literal: try constant propagation, wrapper summaries, config lookup; still unresolved gives `unknown` with the expression shown.
6. Decompose composites (composed-of). Infer role from the binding (encrypt, sign, key-agree, hash, MAC, KDF, RNG), never from names.
7. Evaluate: facts give quantum status and inherited properties; the selected policy gives verdicts (key size floors, disallowed modes, deprecation dates).
8. Advise: follow replaced-by for that role, filtered by policy, with caveats (interoperability, hybrid, performance, crypto-agility). Prioritise key establishment (harvest-now-decrypt-later) over signatures.
9. Missing-crypto signals run as a separate rule set.
10. Assign evidence level and context tags (test/example/vendored/non-security use such as checksums); merge duplicates; group by file/function.
11. Optional: for in-repo implementations, find candidates by behaviour (existing random simulation against models, `math-scan`) and offer or run `prove`.
12. Report: terminal summary, JSON, CBOM 1.7, SARIF. Reports record the knowledge-data version and hash; `--data-version` pins one.

## 6. Handling the weaknesses

| Weakness | Mitigation | Residual, reported honestly |
|---|---|---|
| Wrappers around crypto APIs | One-hop wrapper summaries: a repo function whose parameter flows into a known sink becomes a binding; `.encryp.yml` lets users declare wrappers | Multi-hop, cross-module wrappers show as unknown |
| Algorithm names built at runtime, reflection | Constant propagation (const/final, concatenation, same-file/module); never guess | `unknown`, with the expression displayed |
| Config-driven selection | Look up the config key in config/env/properties files; list all values found | Values from external stores not seen |
| Binding coverage (unlisted library is invisible) | Semi-automatic binding generation from public API stubs/headers/metadata, reviewed; each binding has positive+negative fixture; import of a known crypto library with unclassified calls reports "library detected, calls not classified"; server updates ship new bindings without a release | Long tail of libraries |
| Hand-written crypto with changed constants | Behavioural identification via the existing engine (simulation against models, no names), structural features (round counts, rotations); "likely X" only | Algorithms without models |
| False positives (comments, tests, checksums) | Parser-based, comments excluded; context tags; confidence; suppression file with reasons | Non-security use of MD5/SHA-1 still needs human judgement (Crypsy reports low precision on actionable weaknesses) |
| Stale knowledge | Sources, dates, `review_by`; stale warnings; fast server updates | Gap between standard change and data release |
| Quality unmeasured | Labelled corpus + CryptoAPI-Bench/CamBench for Java; own cases for other languages; publish precision/recall | Benchmarks cover few languages |
| Compiled/binary-only code | Report `found, not verifiable` when only artifacts exist; LLVM IR route for C/C++/Rust via existing reader | Stripped binaries out of scope in v1 |

## 7. Parsing decision

- Put parsers behind a thin `Reader` interface (observations out).
- **Go:** `go/parser` + existing SSA loader. **Python/LLVM IR:** existing readers (`internal/readers/python`, `internal/readers/llvmir`).
- **Other languages (Java, C/C++, JS/TS, Rust, C#):** prototype with pure-Go **gotreesitter** (MIT; claims parity with the C runtime; young; use the no-copyleft build tag; check each needed grammar's licence). Fallback: official `go-tree-sitter` via cgo (needs a C toolchain on Windows; a zig toolchain is already available in `tools/`).
- Do not depend on Semgrep registry rules (internal-use licence) or CodeQL queries (licence limits). Sonar Cryptography's rules are Apache-2.0 but written as Java code; use them only as a reference for what to cover.
- Dependency policy: consistent with the earlier workspace cleanup (no external repos inside the project). A Go module dependency in `go.mod` is acceptable; anything copied in gets a `PROVENANCE.md` like `testdata/external/xcrypto`.
- Risk: gotreesitter maturity. Mitigation: a spike on real repos on Windows/macOS/Linux before committing.

## 8. Missing-crypto signals (candidates, never facts)

`http://`, `ftp://`, `telnet`, plain `ldap://`; TLS verification disabled (`verify=False`, `InsecureSkipVerify`, trust-all managers); passwords stored or compared without a password hash; DB connections without TLS; secrets written in clear to files/logs; deprecated protocol versions in configs; JWT `alg: none`. Each reports "possible missing protection" with evidence. Sensitivity of data cannot be known, so wording stays "possible".

## 9. Data distribution and updates

- **Bundle:** one JSON data bundle plus a small signed manifest: `version` (monotonic, e.g. 2026.12.1), `issued_at`, `expires_at`, bundle SHA-256, size, minimum tool version, schema version, severity (normal/critical), change summary.
- **Signing:** Ed25519 via Go's standard `crypto/ed25519` (no extra dependency), primary + backup public key embedded in the binary for rotation; private key offline (hardware token; verify the token's Ed25519 support first). Full TUF/go-tuf and sigstore are heavier than needed; the manifest design gives rollback protection (monotonic version), freeze protection (expiry) and mix-and-match protection (hash in the signed manifest). An expired manifest blocks updates only, never use of the baseline or last good bundle.
- **First run:** baseline bundle embedded in the binary so it works offline and in air-gapped setups; then `encryp data update` downloads the latest. `encryp data import <file>` for offline. The previous bundle is kept for rollback by explicit choice.
- **Notification:** at most one check per day, background, about 2 s timeout, cached timestamp, stderr only, TTY only, never in CI; opt-outs `ENCRYP_NO_UPDATE_CHECK`, `NO_UPDATE_NOTIFIER`, `DO_NOT_TRACK`, config flag. The notice repeats on each new run until updated ("skip" = keep current data). Never auto-applied; critical updates are shown more prominently but remain skippable. Commands: `encryp data status|update|import`, `--offline`.
- **Hosting:** GitHub Releases as primary mirror (the signed manifest makes mirrors safe even if untrusted) plus Cloudflare static assets (Workers Free: 100k requests/day; static asset limits **[verify]**). The request carries no tool version or identifiers, only a generic client name.
- **Data only:** the bundle holds no code; schema-validated; size limits; hardened parser. Proof models, fingerprints and the claim gate are never downloadable.
- **Reproducibility/open source:** the bundle is built from the public data repo; anyone can rebuild and compare.

## 10. Feedback

- `encryp feedback`: choose good/okay/bad, optional comment (about 1,000 chars max; the research suggests considering a 280-char cap), a warning not to include secrets, a preview of the exact payload, confirm, send. After sending: "Thank you for the review. For more detail you can leave feedback here: <GitHub Discussions link>". No version, no contact field, no IDs, no technical data.
- **Server:** Cloudflare Worker + D1 (Free: 5M reads/day, 100k writes/day, 5 GB). Only the maintainer reads it (authenticated, two-factor). No IP written to the database; Workers Logs turned off or sampled; never log `cf-connecting-ip`.
- **Abuse limits:** body size cap, content-type check, rating enum, comment length cap, hashcash-style proof-of-work token (Turnstile is not possible from a CLI), per-source rate limit (the Workers rate-limit binding periods are 10 s/60 s and approximate; Free availability **[verify]**), and a global daily write cap so the D1 quota cannot be exhausted (this denies only feedback, never updates).
- **Deletion:** random receipt ID returned to the user; deletion by receipt ID. Raw comments retained 12 months, counts forever.
- If the server is down the CLI prints the GitHub link instead.
- Worker source lives in the repo under `deploy/feedback-worker/`, separate from the engine.

## 11. Privacy, trust and rule tests

- `PRIVACY.md`: what is sent and when, what is never sent, that Cloudflare's network sees the sender's IP and that Cloudflare's own retention could not be verified, who can read the data, retention, deletion procedure, example payload, the no-identifier update check.
- IPs are treated as personal data (CJEU Breyer); we store no IP. Free text may contain personal data or secrets; hence warning, cap, preview, deletion.
- New policy test in `internal/rules`: only the feedback and data-sync packages may import network packages; the scanner and proof engine may not. Existing tests (engine free of algorithm names and crypto imports) stay.
- `SECURITY.md` with a private vulnerability channel; `ADOPTERS.md` as an optional voluntary list (no "who is using it" collection).

## 12. Repo layout and reuse

```
cmd/encryp/                 add: inventory, data, feedback commands (prove etc. unchanged)
internal/inventory/         detect, observations, matcher, resolve, evaluate, advise, signals, report (new)
internal/knowledge/         schema, loader, indexes, bundle verify (new; reuse registry/identity.go ideas)
internal/readers/           python, llvmir (built) + java, c, js, rust, csharp, config, manifest (new)
internal/datasync/          manifest fetch/verify/apply (only network user #1)
internal/feedback/          preview + send (only network user #2)
specs/knowledge/            entities, relations, bindings, policies, signals (data)
deploy/feedback-worker/     Cloudflare Worker + schema
docs/                       PRIVACY.md, SECURITY.md, knowledge schema, MAP.md updates
```
Reuse: `internal/registry` (aliases, normalisation, namespaces, collision checks, identity catalog), `specs/specs.go` embed+lock pattern, `cmd/speclock` (extend, or a sibling tool for the knowledge lock), `internal/readers/*`, `kernel/scan.go` + `math-scan` for behavioural candidates, `internal/rules/policy*` for import/network rules, `internal/contenthash`, `reports/evidence` + registry plan for the "verified" level, `internal/mutation` style for binding fixtures (positive/negative).

## 13. Phases (each ends with tests and a measurement)

0. **Design lock:** knowledge schema (JSON schema + validation tests), evidence-level definitions, report schema. Spike: gotreesitter on 3 real repos on 3 OSes.
1. **Knowledge core:** loader, indexes, alias normalisation (whole-token), composites; seed Tier 1 entities from the 158 identities; NIST policy profile with dated rules (after primary-source check); lock file; tests including no-collision and `review_by` staleness.
2. **Scanner v1:** Go, Python, Java first (bindings for stdlib/JCA/hashlib/cryptography/BouncyCastle), config + manifest readers; observations to findings; text/JSON report. Measure on a labelled corpus (precision/recall) and CryptoAPI-Bench for Java.
3. **Advisor:** roles, replaced-by by role, hybrids, caveats, risk labels (weak, quantum-vulnerable, Grover-reduced, PQ-safe); CBOM 1.7 + SARIF export; schema-validate CBOM output.
4. **Weakness package:** wrapper summaries, constant propagation, config lookup, `.encryp.yml`, context tags, suppressions, "library detected" fallback.
5. **More languages:** C/C++, JS/TS, Rust, C# via the chosen parser; bindings for OpenSSL, Node, .NET, RustCrypto/ring, libsodium; key/cert and TLS-config parsing.
6. **Missing-crypto signals** (section 8) as a separate rule set.
7. **Data distribution:** manifest/bundle format, signing tool, verify/rollback/expiry logic, `encryp data` commands, update notice UX, GitHub Releases + Cloudflare static hosting, offline import.
8. **Feedback + Worker + PRIVACY.md/SECURITY.md**, network-boundary rule test.
9. **Proof integration:** behavioural candidate detection, then a `prove` offer, then evidence level `verified`; later a `--verify` flag. Resume the proof roadmap in parallel (symbolic-index arrays for AES etc., compositions, bignum, hard tail); each new model also adds knowledge-base `verified-for` facts.

## 14. Verification (how we will know it works)

- Unit tests: schema validation, alias/collision, whole-token matching (`sha512_256` is not `sha256`), composite decomposition, role-keyed replacement, policy dating.
- Per-binding positive and negative fixtures (mutation-style: a near-miss must not match).
- Corpus benchmark: labelled snippets/repos per language; report precision and recall per level; CryptoAPI-Bench/CamBench for Java.
- Bundle tests: bad signature, rollback, expired manifest, tampered hash, oversize, schema mismatch all rejected; baseline works offline.
- Update UX tests: TTY/CI detection, once-per-day cache, timeout does not delay a scan, notice repeats until updated.
- Network-boundary rule test passes; scanning a repo with the network blocked behaves identically.
- Existing gates unchanged: `go vet ./...`, `go test ./...` with and without Z3 (`-timeout 90m`), nested modules.
- Feedback: payload preview equals the bytes sent; Worker rejects oversize/malformed/rate-exceeded requests; deletion by receipt ID works; no IP in the database.

## 15. Risks and unverified items

- gotreesitter is young; the cgo fallback needs a C toolchain on Windows.
- Scanner quality depends on binding coverage and benchmarks; published numbers from other tools are self-reported and not comparable.
- Policy dates (IR 8547, CNSA 2.0, BSI, EU, UK) and several standards statuses came from secondary sources or could not be read in primary form; encode only after verification.
- Cloudflare's own IP/log retention could not be confirmed; PRIVACY.md must say so, and we must not claim that the maintainer or Cloudflare cannot see request metadata.
- Workers rate-limit binding availability on Free, and static-asset request limits, are unverified.
- Hardware-token Ed25519 support for the offline signing key is unverified.
- Not legal advice: have PRIVACY.md reviewed before release.
- Knowledge base maintenance never finishes; budget a recurring review (monthly for fast-moving items, quarterly otherwise).

## 16. Decisions, with defaults (change as needed)

1. Baseline bundle embedded in the binary + download on first use. (default)
2. Update check at most once per day, never auto-apply. (default)
3. Signing key held offline by the maintainer only; backup key embedded. (default)
4. GitHub Releases mirror in addition to Cloudflare. (default)
5. Feedback: rating + comment only; no version, no contact, no IDs; 12-month retention for comments. (agreed)
6. First languages: Python, Java, Go; then C/C++, JS/TS, Rust, C#. (default)
7. First policy profile: NIST (with CNSA 2.0 as a stricter option). (default)
8. v1 misuse depth: algorithm, mode, key size where literal, weak/deprecated/quantum labels; hardcoded-secret detection excluded (secret scanning is a different product). (agreed)
9. Parser: spike gotreesitter first, cgo fallback. (default)
10. Product name still open (QEDCipher, Provecrypt, Witnesscrypt, KernelCipher; domains unverified).

## 17. Next step

No code changes yet. Implementation starts only after a separate go-ahead, beginning with Phase 0.
