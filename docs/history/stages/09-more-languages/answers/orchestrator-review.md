# Stage 09: review of the Codex work (2026-12-10)

Codex's report in this folder (`report.md`, score files) describes the state **before** this review. The numbers below replace its numbers.

## Merged as delivered
Nine readers registered, dependency mentions, DER-derived PEM findings, hybrid KEM kept as one group. Its corpus scores reproduced exactly (strict 149/15/29).

## Problems found by probing with ordinary code
| Problem | Fix |
|---|---|
| `ssl_ciphers` read only argument 2, `sshd Ciphers` only argument 1 (where the corpus case sits) | bindings gained `rest`, `drop_prefixes`, `trim_prefixes`; every enabled entry is reported, unrecognised ones in one `unknown` finding |
| `crypto.subtle.generateKey` hard-coded to AES-GCM | read from the `name` property; JS/TS readers pass object properties as named arguments |
| `cache.hash.algorithm`, `hashing.algorithm` exist only in the corpus | removed |
| `require('node:crypto')` matched nothing | matcher folds the `node:` scheme |
| bindings covered little beyond corpus symbols (58) | 301 added (355 for these languages now) covering OpenSSL, libsodium, Node, WebCrypto, jsonwebtoken, bcrypt, crypto-js, RustCrypto, .NET (all `verify: true`) |
| bindings' own samples were never executed | `tests/core/binding_snippets_test.go` runs every one |
| no SSH cipher names in the knowledge base | added, confirmed against RFC 4253, 4344, 4345 and the OpenSSH `sshd_config` manual |
| unpinned `requirements.txt` lines skipped | fixed, with a test |
| one datasync test could no longer detect a retry | strengthened |

## Corpus after the fixes (strict)
TP 151, FP 30, FN 27, precision 0.834, recall 0.848, F1 0.841 (lenient 153/28/25, F1 0.852). 0 of 29 true-negative cases got a finding.

Precision fell from 0.909 because config lists are now read in full. Most of `config`'s 21 "false positives" are other enabled entries on lines where the ground truth labels one (for example the other suites in `ssl_ciphers`). The ground truth was not edited.

## Still weak or unverified
- New binding facts are not checked against the library documentation (`verify: true`).
- XChaCha20-Poly1305 is reported as ChaCha20-Poly1305.
- `aes.Mode = CipherMode.ECB` (C#) is not applied to the object.
- A bare `min_version: "1.0"` stays unknown (whole-name rule).
- PEM findings carry evidence `called`, which is a stretch for a key file; an EC key's role is reported as `sign` and an RSA key's as `encrypt`.
- RSA-1024 is flagged only `quantum-vulnerable`; key-size verdicts belong to the stage 07 policy work.
