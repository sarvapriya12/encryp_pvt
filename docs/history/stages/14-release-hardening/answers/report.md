# Stage 14 report: release, CI, hardening, benchmark (2026-12-10)

## Built
- `LICENSE` (Apache-2.0), `THIRD_PARTY_NOTICES.md`, `third_party_notices/`.
- `completion bash|zsh|fish|powershell`.
- `tests/e2e`: builds the real binary; formats, exit codes, baseline, `--output`, and that a scan does not run scanned code.
- Fuzz target for the suppression files; two reader bugs found and fixed.
- `.github/workflows/ci.yml` (three systems, both build modes, race and coverage on Linux and macOS, govulncheck).
- `.goreleaser.yaml` with `OWNER/REPO` placeholders and uploads off.
- README rewritten, `docs/USAGE.md`, `docs/FAQ.md`, `CHANGELOG.md`.
- `benchmark.md` in this folder.

## Not met
The acceptance criteria "`goreleaser check` passes and a snapshot build produces archives" is **not met**: goreleaser is not installed. The CI workflow has never run. So the stage is complete as files, not as a proven release pipeline.

## Deviations
- End-to-end tests use a small harness, not testscript (no new dependency).
- Completion covers command names and files, not flags.
