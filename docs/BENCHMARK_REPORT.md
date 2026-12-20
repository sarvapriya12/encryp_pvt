# Benchmark report: encrypp-inv after the engine restructure

Run on branch `refactor/engine`, 2026-12-15, tagged build (`-tags gotreesitter_no_copyleft`), strict mode.
Source of every number: `D:\Encryp\Encryp\_workspace\refactor\runs\FINAL` (final run) and `D:\Encryp\Encryp\_workspace\refactor\baseline\out-tagged` (frozen baseline).

## 1. Result in one table

| Check | Result |
|---|---|
| Output files compared with the baseline | 43 |
| Files byte-identical to the baseline | **43 of 43** |
| Findings lost or worse (`bench.py diff`) | **0** |
| Go gate (format, vet, all tests, both builds, knowledge check) | **pass** |

The restructure changed no output. Nothing improved and nothing got worse.

## 2. What was scanned

| Target | Count | How it is judged |
|---|---:|---|
| Labelled corpus (`test_repos`, scanned once from its root) | 1 corpus, 208 labelled cases, 12 languages | scored against the answer key |
| Audited repository (`REPO`) | 1 | scored line by line against a frozen 648-line inventory |
| Real open-source repositories | 35 | output must match the baseline exactly (no answer key) |
| Large products (keycloak, mattermost, sentry, vault) | 4 | output must match the baseline exactly (no answer key) |
| **Scan targets in total** | **41** | |

The 43 compared files are the 36 per-repository outputs (35 real repositories and the audited repository), the 4 product outputs, and the 3 corpus and audit outputs.

## 3. Labelled corpus (strict)

| Metric | Value |
|---|---:|
| Labelled cases | 208 |
| Cases with a vulnerability or use to find (TP + FN) | 178 |
| Safe cases (true negatives) | 29 |
| Cases where the right answer is "unknown" | 1 |
| True positives (TP) | 161 |
| False positives (FP) | 29 |
| False negatives (FN) | 17 |
| **Precision** | **0.847** |
| **Recall** | **0.904** |
| **F1** | **0.875** |
| Macro precision / recall / F1 (mean over 12 languages) | 0.896 / 0.903 / 0.893 |
| Lenient mode: TP / FP / FN | 162 / 28 / 16 |
| Lenient mode: precision / recall / F1 | 0.853 / 0.910 / 0.880 |
| Safe cases that got a finding | 0 of 29 |
| Answerable cases with a resolved answer | 164 of 178 (92.1%) |
| Recall on the resolved ones | 98.2% |
| Cases that should be "unknown", correctly left unknown | 1 of 1 |

### 3.1 By language

| Language | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| c | 14 | 1 | 2 | 0.933 | 0.875 | 0.903 |
| config | 11 | 20 | 5 | 0.355 | 0.688 | 0.468 |
| cpp | 7 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| csharp | 12 | 1 | 4 | 0.923 | 0.750 | 0.828 |
| go | 18 | 1 | 0 | 0.947 | 1.000 | 0.973 |
| java | 18 | 2 | 0 | 0.900 | 1.000 | 0.947 |
| javascript | 15 | 3 | 1 | 0.833 | 0.938 | 0.882 |
| manifests | 15 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| pem | 7 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| python | 28 | 0 | 1 | 1.000 | 0.966 | 0.982 |
| rust | 10 | 0 | 3 | 1.000 | 0.769 | 0.870 |
| typescript | 6 | 1 | 1 | 0.857 | 0.857 | 0.857 |
| **Total** | **161** | **29** | **17** | **0.847** | **0.904** | **0.875** |

### 3.2 Accuracy of the fields of the 161 true positives

| Field | Correct | Total | Accuracy |
|---|---:|---:|---:|
| evidence level | 161 | 161 | 100.0% |
| hash | 13 | 13 | 100.0% |
| key bits | 24 | 24 | 100.0% |
| mode | 22 | 22 | 100.0% |
| curve | 4 | 4 | 100.0% |
| primitive | 146 | 161 | 90.7% |
| context | 145 | 161 | 90.1% |
| padding | 8 | 9 | 88.9% |
| flags | 76 | 161 | 47.2% |

## 4. Audited repository (`REPO`, 648 lines in the frozen inventory)

| Category | Found | Total | Share |
|---|---:|---:|---:|
| Hashing and KDF | 48 | 48 | 100.0% |
| Randomness | 298 | 303 | 98.3% |
| Signatures, tokens and checks | 29 | 36 | 80.6% |
| TLS, SSH and transport | 154 | 180 | 85.6% |
| Symmetric encryption | 16 | 24 | 66.7% |
| MLS operations | 2 | 25 | 8.0% |
| Dependency leads | 0 | 32 | 0.0% |
| **All** | **547** | **648** | **84.4%** |

Extra lines reported outside the inventory: 0.

## 5. Public benchmarks (inside the real-repository run)

### 5.1 OWASP Benchmark 1.2, crypto categories

| Category | TP | FN | FP | TN | Found | False alarms |
|---|---:|---:|---:|---:|---:|---:|
| crypto | 130 | 0 | 0 | 116 | 100% | 0% |
| hash | 89 | 40 | 0 | 107 | 69% | 0% |
| weakrand | 218 | 0 | 0 | 275 | 100% | 0% |
| **All** | **437** | **40** | **0** | **498** | **91.6%** | **0%** |

All 40 missed hash cases are reported as ambiguous, not silently dropped.

### 5.2 CryptoAPI-Bench (171 labelled cases, 1 not on disk)

| Category | TP | FN | FP | TN | Found |
|---|---:|---:|---:|---:|---:|
| brokencrypto | 25 | 5 | 5 | 1 | 83% |
| brokenhash | 20 | 4 | 4 | 1 | 83% |
| dummycertvalidation | 3 | 0 | 0 | 0 | 100% |
| dummyhostnameverifier | 1 | 0 | 0 | 1 | 100% |
| ecbcrypto | 4 | 2 | 1 | 1 | 67% |
| http | 0 | 6 | 0 | 2 | 0% |
| impropersslsocketfactory | 0 | 1 | 0 | 0 | 0% |
| insecureasymmetriccrypto | 2 | 3 | 0 | 1 | 40% |
| pbeiteration | 4 | 3 | 0 | 2 | 57% |
| predictablecryptographickey | 2 | 6 | 0 | 2 | 25% |
| predictablekeystorepassword | 4 | 3 | 0 | 3 | 57% |
| predictablepbepassword | 5 | 3 | 0 | 3 | 62% |
| predictableseeds | 3 | 10 | 0 | 3 | 23% |
| staticinitializationvector | 4 | 4 | 0 | 2 | 50% |
| staticsalts | 3 | 4 | 0 | 2 | 43% |
| untrustedprng | 1 | 0 | 0 | 1 | 100% |
| **All (170 on disk)** | **81** | **54** | **10** | **25** | **60.0%** |

## 6. Algorithm families seen across the real repositories

| Family | Seen | Of | Not seen |
|---|---:|---:|---|
| 01 block ciphers | 9 | 10 | Camellia |
| 02 stream ciphers | 2 | 3 | XOR-cipher |
| 03 modes | 4 | 6 | CFB, OFB |
| 04 AEAD | 7 | 8 | Ascon-AEAD128 |
| 05 hashes | 23 | 27 | Ascon-Hash256, BLAKE3, Keccak-256, Streebog |
| 06 MACs | 7 | 13 | GMAC, HMAC-SHA-224, HMAC-SHA-512/256, HMAC-SHA3-256, KMAC128, KMAC256 |
| 07 KDFs | 16 | 16 | none |
| 08 random generators | 9 | 15 | CTR_DRBG, DRBG, Dual_EC_DRBG, HMAC_DRBG, Hash_DRBG, SmallRng |
| 09 public key | 5 | 5 | none |
| 10 signatures | 7 | 8 | JWS-none |
| 11 key exchange | 4 | 12 | DH-group1, DH-group14, RSA-key-transport, ffdhe2048 to ffdhe8192 |
| 12 post-quantum KEM | 3 | 9 | Classic-McEliece, FrodoKEM, HQC, Kyber, SIKE, sntrup761 |
| 13 post-quantum signatures | 9 | 21 | FN-DSA, LMS, Rainbow, SLH-DSA variants, SPHINCS+ |
| 14 hybrid | 0 | 9 | all nine |
| **All** | **105** | **162** | |

"Not seen" means no scanned repository contained it, not that the scanner would miss it.

## 7. Output volume and run time

| Target | Findings | Files covered | Scan time (s) |
|---|---:|---:|---:|
| 36 repository scans (35 real plus `REPO`) | 11,610 | n/a | 0.4 to 61.9 each |
| keycloak | 936 | 13,745 | 633 |
| mattermost | 216 | 16,585 | 678 |
| sentry | 2,947 | 24,043 | 786 |
| vault | 1,119 | 9,670 | 251 |

Product times are for four scans running in parallel on one machine, so they are indicative only.

## 8. Engine restructure metrics (before to after)

| Metric | Before | After |
|---|---:|---:|
| Language-name branches outside the `lang` table | 229 | 51 |
| Crypto names written in code | 138 | 90 |
| Magic numeric limits | 97 | 29 |
| Functions over 100 lines | 29 | 26 |
| Longest function (`scan.Run` before, `Lex` after) | 433 lines | 212 lines |
| Readers importing `walk` | 9 | 0 |
| Concrete readers imported by `scan` | 19 | 0 |
| Copies of the import-name rule | 3 | 1 |
| Copies of `EnvMatch` | 2 | 1 |
| Cycle workaround (adapter copy) | 1 | 0 |

Of the 51 remaining language branches, 19 are the reader table in `readers/registry` and 18 are in `knowledge/bindings.go`. The remaining crypto names are mostly shell-reader program names and format identifiers kept on purpose.

## 9. What this report does not show

- The labelled corpus and CryptoAPI-Bench were read while fixing their failures, so both overstate performance on new code. There is no held-out benchmark.
- The 35 real repositories and 4 products have no answer key. For them the only check is that output equals the baseline.
- Not run: `go test -race`, CI, Linux, macOS.
- No detection improvement was made in this work, so the 17 misses and 29 false positives are unchanged. Config files cause 20 of the 29 false positives.
