# Stage 07 report: advisor and exports (2026-12-10)

Done by Claude after Codex ran out of quota.

## Built
- `internal/core/advise`: dated policy verdicts (with the source's own wording and `in_force`), a replacement by role, severity high/medium/low/info.
- `internal/core/export`: SARIF 2.1.0 and CycloneDX 1.7 (CBOM).
- `scan --format text|json|sarif|cbom`, `--policy`, `--as-of`, `--include-unverified`; `.encryp.yml` `policy:` is now applied.
- Tests: `advise_test.go`, `export_golden_test.go` (golden files, `-update-golden`), `export_schema_test.go` (schema validation of the sample and of the whole corpus).

## Deviations from the plan
- **Only the `nist` profile.** `cnsa2` needs its primary document read before any date is encoded.
- The text report stayed in `internal/commands` (a table plus an ADVICE section); JSON stays `finding.Encode`. No `export/text.go` or `export/json.go`.
- The ADVICE section is ordered by severity; the table is still ordered by file, not grouped.
- Colour in the text report was not added.
- Schema validation uses a small stdlib validator in the tests (no `jsonschema` library on this machine, no new dependency). It fails on any keyword it does not implement.
- The 10 MB SARIF size limit is not enforced; the 25,000 result limit is.
