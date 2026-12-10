# Stage 08: decisions

1. Two passes. Pass 1 summarises each file (`resolve.Summarize`); pass 2 rewrites a file's observations
   (`Repo.Rewrite`) before the engine matches them. Signals still see the original observations. The read time doubles
   for scans that resolve; `--no-resolve` turns it off.
2. Observation model gains `definition` and `assignment` kinds plus `Class`, `Via`, `Group`, `MaxConfidence`. Readers
   report facts only; nothing about algorithms. `Via` is route text shown in the finding detail and bypasses the import gate.
3. A wrapper is a definition whose plain, never reassigned parameter flows directly into an argument a binding reads.
   Matching a call to a definition is by dotted-suffix of the qualified name (Python module path, Java dir + class,
   Go directory). One hop only: a wrapper of a wrapper stays unknown with a note.
4. Several definitions with one name: same answer gives one finding; different answers give one ambiguous finding with
   the candidates; a mix of wrapper and non-wrapper is unknown (`resolve-ambiguous-callee`). Never picked.
5. A wrapper with no call sites keeps its own finding and says so. A wrapper with call sites loses its sink finding;
   the call sites carry the findings.
6. Results derived by a name match across files (wrapper, constant of another file) are capped at medium confidence;
   config values are low ("the deployed value may differ"). Code defaults are listed as a candidate beside config values.
7. A parameter or a locally assigned name shadows an imported constant of the same name: not resolved.
8. Config lookup sits behind `resolve.ConfigSource`; the built-in reader reads `.properties`, `.env` and plain-scalar
   YAML and counts what it skips. The read forms are a small table of expression shapes per language.
9. `.encryp.yml` is a strict hand-written YAML subset; any problem is exit code 2 with the line. Declared bindings get
   rule ids `user.<id>`. `policy` is validated and recorded in the stats; the scan does not apply it yet.
10. Suppressions: inline `encryp-inv:ignore <rule> -- reason` (comment leader required; reason mandatory, otherwise a
    warning and no effect), an ignore file `.encrypinv-suppressions` (`<path pattern> <rule> -- reason`), a baseline
    `encryp-inv/baseline/v0` keyed by fingerprint. Suppressed findings stay in every output with a `suppressed` marker
    and are not counted by `--fail-on`. `--write-baseline` exits 0.
11. Library fallback (`library-imported-unclassified`): a file that imports a library the knowledge base binds, has no
    algorithm finding, gets one unknown finding at evidence `mentioned`. On by default, `--no-libraries` turns it off.
    Libraries whose bindings are all random generators are excluded.
12. Handwritten implementations are not nominated: a data-driven structural rule that finds the four labelled cases
    without false positives on the TN cases was not found; they remain documented misses
    (go-aes-ecb-by-hand, py-handwritten-chacha, py-xor-obfuscation, and the Java one if any).
13. Resolved key-bits from a constant of another file now carry their provenance in the finding detail.
