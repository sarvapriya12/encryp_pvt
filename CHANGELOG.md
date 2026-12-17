# Changelog

## Unreleased

First version. Nothing has been published.

- `scan`: cryptographic inventory of Go, Java, Python, C, C++, JavaScript, TypeScript, Rust and C# source, config files, dependency manifests and PEM/DER keys and certificates. Findings are resolved, ambiguous or unknown, with an evidence level.
- Looks through one-hop wrappers, constants and config keys; user declarations in `.encryp.yml`; suppressions and baselines.
- Signals for possible missing protection and insecure configuration.
- NIST policy verdicts with dates and sources, replacements by role, severity.
- Output: text, JSON, SARIF 2.1.0, CycloneDX 1.7.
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
