# Stage 06 report (steps 2 to 5)

Built: `internal/core/scan` (index, matcher, argument reading, composite decomposition, correlation, run pipeline) and the `scan` command; binding data for go, python and java (607 bindings, locked); additive binding schema (`name`, `params_only`, `entity_candidates`, `default_mode`); corpus baseline.

Result (strict, go+python+java truth): TP 56, FP 4, FN 9, precision 0.933, recall 0.862, F1 0.896 (primary composite: FP 3, F1 0.903; lenient F1 0.912). The first real scan of the same corpus gave TP 53, FP 12, FN 12 (F1 0.815); the shipped tree started at 0 findings because of the index-key bug.

The 9 remaining misses are signals (2, stage 10), handwritten crypto (3) and wrappers (1) for stage 08, a scorer pairing artefact (1), a jwt label that names `none` instead of an entity (1), and an ECDSA/ECDH ambiguity the scanner reports honestly (1). Full table: `benchmark-baseline.md`. Decisions: `decisions.md`. Open: `open-questions.md`. Gate output: `verification.md`.

The scanner never emits `verified` or `implemented`; every result is resolved, ambiguous with candidates, or unknown.

## Notes for brain.md

- Stage 06 steps 2-5 done: engine, scan command, 607 bindings, baseline F1 0.896 strict on go/python/java (corpus is small; not an accuracy claim).
- Bug found in step 5: index key must be the full symbol (library is only a label). Python and Go matches are import-gated.
- Binding schema grew additively (still schema_version 1): `name` / `arg:-1` keyword addressing, `params_only` (refines the earlier use of the same receiver type in the same function), `entity_candidates` (always ambiguous), `default_mode` (bare AES is ECB, stated as assumed).
- Not done on purpose: signals (stage 10), wrappers and handwritten crypto (stage 08), jwt `none` alias, scorer changes.
- After any data edit: `go run . knowledge lock`, then `knowledge check` must print ok.
- Next: stage 07/08 as planned; ask the owner about open-questions 1-3.
