# Stage 03: Repo walker and file classification

- **Wave:** 1
- **Depends on:** none
- **Can run in parallel with:** 01, 02, 04, 12
- **Files this stage owns (no other stage edits them):** `internal/core/walk/**`, `internal/commands/files.go`, `tests/core/walk_*_test.go`, `tests/commands/files_test.go`
- **Answers go in:** `stages/03-repo-walker/answers/`

## Goal

Walk a repository safely, fast and deterministically, and classify every file: language, kind (source, manifest, config, key/cert), context tag (normal, test, vendored), skipped reason.

## Inputs you need

- CLAUDE.md CLI rules 7 and 10 (determinism, bytes, binary and size caps)
- internal/utils/fs.go (RelSlash, IsBinary, ReadCapped)
- Test targets: D:\Encryp\test_repos (12 directories including vendor/, node_modules/, tests/)

## Deliverables

- `internal/core/walk`: Walk(ctx, root, Options) -> sorted []File{RelPath, Lang, Kind, Context, Size, SkipReason}
- Ignore handling: `git ls-files -z --cached --others --exclude-standard` when git and a repo are present; otherwise a pure-Go .gitignore matcher (patterns, negation, directory slash, `**`) plus an `.encrypinvignore` file
- Language detection by extension, shebang and a small content sniff; kind detection for manifests, configs, PEM
- Command `encryp-inv files <path> [--json]` for debugging the walker
- Tests and fuzz targets

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** Implement the walker: WalkDir, skip `.git`, skip symlinks by default (Lstat), reject path escapes, bounded worker pool for reading/classifying, context cancellation, deterministic sort by path.
2. **[P]** Implement the pure-Go ignore matcher and the git-based path; when git is available, test the matcher against `git check-ignore` as an oracle on generated trees.
3. **[P]** Implement language/kind detection and context tags (vendor/, node_modules/, third_party/, test directories and `_test`, `Test`, `.spec.`/`.test.` name patterns). Tags do not skip files; they travel with findings.
4. Skips: binaries (NUL in first 8 KiB), files over a configurable cap (default 1 MiB), unreadable files; report counts of each skipped reason.
5. Handle BOM, CRLF, lone CR and invalid UTF-8 without panics; provide line-splitting helpers that report 1-based lines consistently.
6. `files` command with text and JSON output; fuzz the ignore parser; table tests for each rule.

## Acceptance criteria

- On D:\Encryp\test_repos every fixture file is listed once with the right language and kind; files under `vendor/` and `node_modules/` are tagged vendored and `tests/`/`src/test` are tagged test
- Output is byte-identical across runs and across worker counts
- Paths are repo-relative with forward slashes on every OS
- Symlink loops, huge files, binary files, and path escapes are handled without hanging or panicking
- Ignore matcher agrees with `git check-ignore` on the generated oracle trees

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- go run . files D:\Encryp\test_repos --json | (inspect)
- go test -fuzz=FuzzIgnore -fuzztime=30s ./tests/core

## Out of scope

- Reading file contents into observations (stage 05)

## Risks

- Windows symlink creation needs privileges: skip those tests with a clear message
- Git not installed: the pure-Go path must be fully tested on its own

## Decisions that may need the user

- None

## Answers folder (required)

Everything this stage produces besides code goes in `stages/03-repo-walker/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
