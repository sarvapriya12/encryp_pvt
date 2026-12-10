# Stage 08: open questions

1. Name of the suppressions file (`.encrypinv-suppressions` is a placeholder).
2. Library fallback is on by default; keep it on?
3. `--write-baseline` exits 0 even when findings exist; should it be 1 like a scan with findings?
4. Handwritten cases stay misses. Accept, or invest in a structural nominator later (needs its own TN corpus)?
5. The `policy` key of `.encryp.yml` is parsed and validated but not yet applied by the scan.
6. Observation cache: the two-pass scan reads each file twice. A cache keyed by content hash would halve it.

Known limitations: cross-file wrappers do not re-qualify non-parameter identifier arguments; the `Via` text lacks the
`--path-prefix`/`--rel-to` prefix; config read forms are a small table; loops, `with` and augmented assignments that
rebind a name are not seen; Go methods and Python instance receivers other than `self`/`cls` are not matched;
no function-local constant propagation.
