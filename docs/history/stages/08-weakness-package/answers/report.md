# Stage 08 report: weakness package

Built: one-hop wrapper summaries with collisions as ambiguous (`internal/core/resolve`), cross-file constants with
provenance, config lookup behind an interface with `.properties`/`.env`/`.yml` readers, the strict `.encryp.yml`
parser (`internal/core/config`), suppressions (`internal/core/suppress`; inline, ignore file, baseline), the library
fallback finding, and the scan/CLI hooks (`--no-resolve --no-libraries --config --no-config --suppressions --baseline
--write-baseline --no-suppress --show-suppressed`). Results: before_after.md. Checks: verification.md. Decisions and
open points: decisions.md, open-questions.md.

Corpus (strict, go+java+python): TP 59 -> 60, FP 4 -> 3, FN 6 -> 5, F1 0.922 -> 0.938. Lenient: TP 60 -> 61, FP 3 -> 2.

Schema and observe changes: finding gets an optional `suppressed` object (kind, reason, source); schema string
unchanged. Observation gets kinds `definition` and `assignment` and fields `Class`, `Via`, `Group`, `MaxConfidence`.
