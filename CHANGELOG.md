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
