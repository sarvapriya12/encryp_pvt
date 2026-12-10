# Group H design: hand-written encryption

A library call names what it is. Hand-written code does not, so it can only be
recognised by what it contains. Five kinds of fingerprint, all data
(`data/knowledge/constructions.json`); the engine knows no algorithm:

| Fingerprint | Example | Evidence |
|---|---|---|
| published constants (a set of words, or a run of table entries) | SHA-256 round constants, AES S-box | `implemented` if the file also does XOR and shifts, else `mentioned` |
| rotation distances used together in one function | ChaCha quarter round: 16, 12, 8, 7 | `implemented` |
| two constants XORed in one function | HMAC pads 0x36 and 0x5c | `implemented` |
| a line shape | XOR with a key that repeats; RC4 key schedule | `implemented` |
| a raw block cipher called in a loop with no XOR | ECB built by hand | `called` |

Rules:

- Comments are ignored. Strings are ignored except where a rule asks for one.
- Never more than `medium` confidence: a match says the code looks like the
  algorithm, not that it computes it correctly. Only the proof engine could.
- Where two algorithms share a fingerprint the finding is `ambiguous`.
- Function names are never used.

Not attempted: a single-byte XOR (too common in parsing and masking code),
big-number RSA and elliptic-curve arithmetic, and any cipher that was
deliberately disguised.
