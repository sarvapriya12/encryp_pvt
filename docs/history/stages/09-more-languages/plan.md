# Stage 09: More languages, configs, manifests and key material

- **Wave:** 4
- **Depends on:** 02, 03, 06
- **Can run in parallel with:** 07, 08, 10, 13 (and each language task below in parallel)
- **Files this stage owns (no other stage edits them):** `internal/core/readers/{c,cpp,js,ts,rust,csharp,config,manifest,pem}/**`, `data/knowledge/bindings/{c,cpp,javascript,typescript,rust,csharp}.json`, `data/knowledge/bindings/config.json`, `tests/core/readers_<lang>_test.go`
- **Answers go in:** `stages/09-more-languages/answers/`

## Goal

Extend scanning to C, C++, JavaScript, TypeScript, Rust and C#, plus configuration files, dependency manifests and PEM keys/certificates, each scored against its corpus directory.

## Inputs you need

- Stage 02 parser decision and observe model
- Stage 06 scanner and binding format
- Corpus directories {c,cpp,javascript,typescript,rust,csharp,config,manifests,pem}
- Go standard library encoding/pem and crypto/x509 for PEM/DER (no cgo)

## Deliverables

- Readers and binding data for each language (one task per language, disjoint files)
- Config parsers: nginx, sshd_config, Java .properties, YAML (TLS versions, cipher lists, KEX/MAC lists, JWT alg, hash settings, endpoints)
- Manifest parsers: go.mod, pom.xml, requirements.txt, package.json, Cargo.toml, .csproj (library presence = evidence `mentioned`)
- PEM/DER reader: key type and size from the DER, curve, certificate signature algorithm, validity; invalid/empty PEM handled
- TLS cipher-suite and SSH algorithm string decomposition into entities

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** C and C++ (OpenSSL EVP and legacy, libsodium, Botan, Crypto++, CNG): includes macros/constants such as RSA_PKCS1_PADDING and `EVP_aes_128_ecb()`.
2. **[P]** JavaScript and TypeScript (node crypto, WebCrypto, CryptoJS, jsonwebtoken, noble, forge).
3. **[P]** Rust (RustCrypto crates, ring, rsa, rand RNG types, reqwest/rustls verification switches).
4. **[P]** C# (System.Security.Cryptography, BouncyCastle, HttpClientHandler validation callbacks, .NET 10 PQC types).
5. **[P]** Config readers and cipher-suite/SSH/JOSE string decomposition.
6. **[P]** Manifest readers (dependency presence only; never claim usage).
7. **[P]** PEM/DER reader with encoding/pem + crypto/x509; handle sha1WithRSA certificates and unsupported algorithms without crashing.
8. Score each directory; record per-language baseline in answers/; fix reader bugs found.

## Acceptance criteria

- Each language directory scans without errors and is scored; results recorded
- Dependency presence is reported as `mentioned`, never as usage
- PEM labels (rsa1024, rsa2048 public, EC P-256, Ed25519, three certificates, empty invalid) are read from the DER and match the labelled sizes and signature algorithms
- Hybrid `X25519MLKEM768` is reported as hybrid-pq, not X25519
- `pycrypto` and `pycryptodome` are different findings

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- scan + score each corpus directory; paste results into answers/

## Out of scope

- Compiled binaries and stripped artifacts
- Other languages not in the corpus

## Risks

- Parser quality varies per language: the per-language baseline will show it; do not hide weak languages

## Decisions that may need the user

- None

## Answers folder (required)

Everything this stage produces besides code goes in `stages/09-more-languages/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
