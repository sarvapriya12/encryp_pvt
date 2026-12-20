# Changelog

## Unreleased

- Download page hero is now a GPU-drawn text tunnel (click and hold to scatter, release to fly through) and the numbers section stays pinned until the hero animation ends.
- Renamed to Encrypp: the app is `Encrypp` (`cmd/encrypp`), the scanner command is `encrypp-inv`. The module path, `ENCRYP_*` variables, config file names and schema ids are unchanged.
- `scan --format csv` and `--format md`, plus `--csv-report` and `--md-report` to write them next to the main report; the app now saves .txt, .json, .csv and .md for every scan.
- Download page rebuilt on the encrypp.com look (Inter Tight, IBM Plex Mono, light and dark themes); install section is the curl command only.
- New interactive app, `Encrypp` (`cmd/encrypp`, `internal/tui`, Bubble Tea): Scan (folder picker, run or cancel, count and time taken, full report), History, About, Settings (resync data, report folder). It runs the same `scan` and `data` commands in-process. New flag `scan --text-report <file>` writes the readable report next to a JSON one. One-command installers `scripts/install.sh` and `scripts/install.ps1` (download the archive for the computer, check SHA-256, install `encryp` and `encrypp-inv`); `go run ./tools/release` builds the six platform archives, `SHA256SUMS` and the installers for the download host. Tests in `tests/tui`.
- Live download host on Cloudflare (`deploy/download-host`): installers, archives, checksums and signed knowledge data. Two Ed25519 signing keys are embedded; Resync (`data update`) works against it.
- Download page redesigned: dark and light themes, a full cinematic demo video (install to report), a scroll-driven hero, an in-page viewer of a real report, self-hosted fonts; the Verify section is gone. The video is built by `tools/demo-video`.
- Demo video re-cut: 30 seconds, solid colours, synthesised sound; the slider now seeks (the page loads the file whole).
- Removed the `bin/` launcher shims, a stale built binary and Python caches.

First version. Nothing has been published.

- `scan`: cryptographic inventory of Go, Java, Python, C, C++, JavaScript, TypeScript, Rust and C# source, config files, dependency manifests and PEM/DER keys and certificates. Findings are resolved, ambiguous or unknown, with an evidence level.
- Looks through one-hop wrappers, constants and config keys; user declarations in `.encryp.yml`; suppressions and baselines.
- Signals for possible missing protection and insecure configuration.
- NIST policy verdicts with dates and sources, replacements by role, severity.
- Output: text, JSON, SARIF 2.1.0, CycloneDX 1.7.
- One engine: name mentions are read on every scan (background, evidence `mentioned`, confidence low, never counted by `--fail-on`); `--mentions=false` turns them off. The library option `Options.Mentions` is unchanged.
- Crypto API leads: 12 more namespaces (Python ssl, secrets, pyOpenSSL, paramiko, cryptography.x509; Java javax.net.ssl, java.security.cert, AlgorithmParameters, Security, Bouncy Castle openssl, Nimbus JOSE, jjwt;). Calls into them are reported as unmodeled-call leads, never as resolved findings.
- Knowledge survey: 155 more names (EC curve families, legacy ciphers, KDFs, MACs, hashes, JCA/SASL names) and 158 library bindings across 13 languages (noble, forge, tweetnacl, libsodium, jose, Tink, Nimbus, jjwt, Spring crypto, ring, RustCrypto, mbedTLS, wolfSSL, libtomcrypt, NSec, BouncyCastle.NET, CryptoKit, CryptoSwift, sodium, paramiko, PyNaCl, x/crypto/ssh, golang-jwt and others).
- `scan --evidence-dir` and `--verify-with` for proof-engine evidence.
- `knowledge`, `files`, `score`, `data` (signed data updates, not yet switched on), `feedback` (not yet connected to a server), `completion`.
- `--fail-on weak` and `quantum` also fail on resolved `insecure-config` signals (verification switched off), not only on weak algorithms.
- Bindings may be written without type arguments (`hkdf::Hkdf::new`) and read the hash or key size from them (`type_arg`); first set: RustCrypto hkdf, hmac, cbc, aes-gcm-siv, argon2, ctr.
- Rust calls with a turbofish before more path (`Hkdf::<Sha256>::new`) are read as calls; `crypto/x509.Parse*` now produce leads instead of nothing.
- Keystores (`.p12`, `.pfx`, `.jks`, `.jceks`, `.bks`) are read without a password: PKCS #12 files report the key and certificate protection, the key-derivation function and the integrity digest they state; JKS, JCEKS and BKS report the format as unknown, and damaged files report unknown with a reason.
- Traditional encrypted PEM keys (`DEK-Info`) report their stated cipher and mode; the key type inside stays unknown.
- Go `crypto/mldsa` (ML-DSA-44, -65, -87) and `x509.DecryptPEMBlock` (legacy PEM encryption) are modelled.
- Algorithm names used as values are reported (evidence `mentioned`): Go `crypto.SHA256` and the other `crypto.Hash` constants, `mldsa.Options`, Rust `ml_kem` and `ml_dsa` parameter-set types, and JCA names such as `HmacSHA256` passed to a constructor. A binding marks such a symbol with `reference: true`.
- A crypto call inside a helper whose algorithm no call site makes readable is reported once, on the call, with the call sites listed, instead of once per call site.
- Without git, `.properties` and YAML files that a `.gitignore` hides are consulted for values code reads from config. They are not scanned, and env files are never read this way.
- When a signed knowledge update is waiting, an interactive run offers Update now, Remind me later or Skip this version. `tools/bundle export-public` builds the public knowledge subset. No update host or signing key is set up yet.
- Config reading: one tolerant YAML reader (`lines.ReadYAML`) now serves both the config reader and the value lookup; quoted keys, `#` inside quotes, a UTF-8 byte-order mark and an anchor on a section header are read, values it cannot represent (flow lists, aliases, templates, block scalars) are kept as unknown instead of being dropped. A duplicated key reports its last value, as YAML does.
- Import names: one rule (`imports.RulesFor`) driven by the language table replaces three copies; Rust `::`, `node:` prefixes and major-version suffixes now agree across scan, signals and resolve.
- Composite names keep every sub-field they state: `RSA/ECB/PKCS1Padding` keeps mode ECB, `AES/KW/NoPadding` keeps KW, PEM `DEK-Info: AES-128-CBC` reports AES with mode CBC and 128 bits (it used to report the unexpanded `AES-CBC`). A mode named next to a non-cipher (the ECB of an RSA transformation) is a naming convention and no longer marks the finding weak.
- Call and import syntax is table data (`lang.CallSyntax`): F#, VB.NET, PowerShell and Clojure reuse the C# and Java vocabularies only behind a matching import; Swift (CryptoKit, CommonCrypto), Perl (Digest, Crypt) and Dart (package:crypto, pointycastle) have bindings, and `certutil -hashfile` in batch files is read. Elixir, Erlang, SQL and Haskell are not covered (no honest import guard or call syntax yet).
- Shell: `curl -s --tlsv1.0` style short flags no longer hide the command; `gpg` cipher and digest options, `keytool -genkeypair` and `--flag=value` forms are read from data (`command_options` in `readers.json`, binding guard `any_arg_name`).
- Knowledge: aliases and entities for `id-aes256-GCM`, `des-ede3-cbc`, MDC2, Whirlpool, CAST5 and the two OpenSSH ML-DSA hybrid signature names; `EVP_RSA_gen` and RustCrypto `ecb::Encryptor` bindings.
- C and C++ header prototypes are no longer reported as calls (real calls in inline functions and macros are kept); JavaScript and TypeScript object-literal parameters held in a variable (`const alg = { name: 'HMAC', hash: 'SHA-256' }`) are resolved at the call.
- Language, key-format, keystore and Dockerfile facts moved into the language table; the binding language list is derived from it, so adding a language row is enough.
- `unresolved <scan.json>`: offline summary of unknown findings grouped by rule and reason with the first location.
- `unresolved --scan <dir> [--names]`: rescan offline in memory and opt-in list sanitised unknown algorithm names (never written to `scan` JSON, SARIF or CBOM).
- Erlang (`crypto:hash`, `crypto:mac`, `crypto_one_time`, `generate_key`) and Elixir (`:crypto.*`) calls are read through the shared call reader; the module-qualified spelling is the guard, and a same-file `-module(crypto)` or `defmodule Crypto` silences them.
- SQL builtins (pgcrypto `digest`, `crypt` with `gen_salt`, `pgp_sym_encrypt`, MySQL `MD5`/`SHA1`/`AES_ENCRYPT`, Oracle `DBMS_CRYPTO`, T-SQL `HASHBYTES` and `CREATE SYMMETRIC KEY`) are read case-insensitively; a same-file `CREATE FUNCTION` of the same name silences the call. Haskell `Crypto.Hash` names are reported as references (evidence `mentioned`) only when imported and not shadowed by a local declaration.
- PEM, keystore and hand-written-crypto findings are built by one claim assembler (`scan/asset_claim.go`) instead of three emitters; wording and rule ids are data (`readers.json` `asset_claims`). Output is unchanged (compared field by field on 18 scans).
- `scan` also reads the words of identifiers and strings (`Ciphersuite_AES_128_GCM_SHA256`, `hashes.SHA256`, `gsha256sum`, `TLSVersion_TLS_VERSION_1_3`) and reports a run of words that spells a whole knowledge-base name as a `mentioned` finding with low confidence (rule `mention.name`). Comments are skipped, lines that already have a finding are left alone, and the limits (stop words, minimum length, per-file cap) are data in `data/knowledge/namelayer.json`. Off by default.
- Name mentions found in a weak position (a `#define` or header guard, a test or mock identifier, a token mostly made of other words, a sentence in a string) get triage reason `mention-weak-position` instead of `mention-only`, and the text view lists them after the other background rows. The rule is data in `data/knowledge/namelayer.json`.
- Name mentions also accept short names (`RSA`, `AES`, `DSA`, `ECC`, `DES`, the modes) when written in capitals (`RSAPublicNumbers`, `"RSA PRIVATE KEY"`), never in lower case; hex constants and byte dumps are skipped for them.
