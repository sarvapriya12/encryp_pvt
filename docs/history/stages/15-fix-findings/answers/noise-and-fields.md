# Group D (items 13-16)

Done 2026-12-10.

## What was actually wrong

- Bugs found on the way: `RSA_generate_key_ex` read the key size from the third
  argument (it is the second), and C++ had no rule for it, so C and C++
  RSA-1024 was never flagged. Binary DER certificates and keys were skipped as
  "binary" files (almost all of them hold a zero byte).
- Padding "0 of 9" was mostly spelling (`RSAES-OAEP` against `OAEP`); the
  scorer now compares padding schemes, not spellings.
- Config "false positives" are mostly the labels listing one answer per line
  while the scanner reports each part of a cipher suite. Not changed: removing
  true parts to improve the score would be wrong.

## What changed

- Bindings have `states` (size, mode, hash named by the symbol:
  `EVP_aes_256_gcm`, `Aes128Gcm`, `pbkdf2_hmac::<Sha256>`).
- Java transformations report padding and the OAEP digest.
- C# curve and hash member names; ECDSA signature OIDs (RFC 5758, 3279);
  XMSS OIDs (RFC 9802); OpenSSH security-key types.
- DER: only key-shaped structures are keys. Revocation lists report their
  signature, parameter files report nothing, certificate requests, DSA and
  X25519 keys and OpenSSH private keys are read, encrypted keys say so.
- One "library imported, not classified" note per file, listing the imports.
- `tls.min_version: "1.0"` is read.

## Measured

| Corpus, strict | Before | After |
|---|---|---|
| TP / FP / FN | 155 / 31 / 23 | 159 / 28 / 19 |
| key_bits | 19 of 24 | 24 of 24 |
| hash | 8 of 13 | 13 of 13 |
| curve | 3 of 4 | 4 of 4 |
| mode | 20 of 21 | 21 of 21 |
| padding | 0 of 9 | 8 of 9 |
| flags exact match | 52% | 50% (79 of 159) |

| Real repositories | Before | After |
|---|---|---|
| unknown findings | 2,341 | 1,089 |
| resolved findings | 8,530 | 8,847 |
| PEM/DER resolved | 283 | 584 |

The corpus was read to make these fixes, so it is not an independent measure.

## Not changed, on purpose

- Flags: 64 of the mismatches are `grover-reduced`, which the labels rarely
  mark. The rest are judgement calls (is 3DES "weak" or "deprecated"; does a
  TLS 1.0 setting also get `insecure-config`). Data is not bent to the labels.
- Labels `TLS 1.0/1.1` and `Diffie-Hellman group1` still count as wrong.
