# Groups A, B and E (items 1, 4-9, 12)

Done 2026-12-10.

## What changed

- Names (4, 5, 9, 12): C# ML-DSA, SLH-DSA, Composite ML-DSA and ML-KEM import
  rules; IDEA, SM2, BIKE and more mode and hybrid names in
  `data/knowledge/entities/real-code-names.json`; `sized_names` keeps the key
  size of names such as `aes-256-gcm`. Not added because unconfirmed:
  `ssh-ecdsa-nistp384-mldsa65`, `p256_mlkem512`.
- PBE iteration counts (6): new `iterations` finding field and a NIST
  `min-iterations` rule (SP 800-132 section 5.2, 1000).
- Variables (7, 8, 1): `internal/core/resolve/flow.go`. Readers now report every
  change to a variable. One possible value resolves, several are listed as
  ambiguous, anything unreadable stays unknown. Java, Python and Go.
- Found on the way: calls in Java files with wildcard imports were never treated
  as sinks, so wrappers did not work in them. Fixed.

## Limits

- Order of execution is not analysed. A value assigned in a branch that never
  runs still counts, so some answers are ambiguous.
- Parameter values are followed to callers in the same file; across files only
  through the one-hop wrapper rewrite.
- Conversions (`String.valueOf(chars)`, `Integer.parseInt(s)`) are not read.

## Measured

| | Before | After |
|---|---|---|
| CryptoAPI-Bench weak-algorithm cases found | 10 of 73 | 55 of 73 |
| of which passed through a local to a method (ABI) | 0 of 36 | 22 of 36 |
| of which to another class (ABMC) | 0 of 12 | 11 of 12 |
| OWASP Benchmark (cipher, hash, weakrand) | 130/130, 89/129, 218/218 | unchanged |
| Corpus strict TP / FP / FN | 155 / 31 / 23 | unchanged |

The CryptoAPI-Bench figures are **not** an independent measure any more: the
work was done after reading its failures. The tests are in
`tests/core/scan_flow_test.go` and do not copy benchmark files.
