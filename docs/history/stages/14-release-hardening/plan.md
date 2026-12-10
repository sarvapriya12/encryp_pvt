# Stage 14: Release, CI, hardening and final benchmark

- **Wave:** 5
- **Depends on:** all earlier stages
- **Can run in parallel with:** none
- **Files this stage owns (no other stage edits them):** `.github/workflows/**`, `.goreleaser.yaml`, `docs/**`, `CHANGELOG.md`, `LICENSE`, `tests/e2e/**`
- **Answers go in:** `stages/14-release-hardening/answers/`

## Goal

Make the tool shippable: CI on three operating systems, reproducible release builds, shell completions, end-to-end tests, fuzzing, final benchmark and documentation.

## Inputs you need

- All stage answers folders
- brain.md section 5 (goreleaser, signing, CI notes)
- A decision on LICENSE and the product name

## Deliverables

- GitHub Actions: Linux/macOS/Windows matrix running gofmt check, vet, tests, `-race`, coverage, corpus `--check`, govulncheck
- `.goreleaser.yaml`: CGO_ENABLED=0, -trimpath, ldflags version stamp, checksums, cosign keyless signing, SBOM, Homebrew cask, Scoop, winget; `goreleaser check` passes
- `completion bash|zsh|fish|powershell` command
- End-to-end tests (testscript if the dependency is accepted, otherwise a small harness) running the real binary
- Fuzz targets for every parser with seeds
- Reproducibility check: two builds produce identical hashes
- Final benchmark on the corpus (all languages) with the held-out split noted; report in answers/
- README, usage guide, FAQ, CHANGELOG, LICENSE, final PRIVACY review checklist

## Steps

`[P]` marks a step that can run in parallel with the other `[P]` steps of this stage (give each its own subagent and keep their files disjoint).

1. **[P]** CI workflows and goreleaser configuration.
2. **[P]** Completion command and help polish; examples in every command's help.
3. **[P]** End-to-end tests and fuzz targets.
4. **[P]** Documentation set and CHANGELOG.
5. Run the final benchmark and write the honest results (what works, what does not, per language and category).
6. Reproducible-build check and release dry run (`goreleaser release --snapshot --clean`).

## Acceptance criteria

- CI definition is syntactically valid and covers the three operating systems
- `goreleaser check` passes and a snapshot build produces archives with checksums
- Two builds from the same commit have identical checksums
- Final benchmark is recorded with its limitations
- All earlier stages' answers folders are complete

## Verification

Run and record the output in `answers/verification.md`:

- gofmt -l .
- go vet ./...
- go test ./... -count=1
- goreleaser check
- snapshot build and checksum comparison

## Out of scope

- Publishing a release (needs the user)

## Risks

- Race detector cannot run on the author's Windows machine: it must pass in CI
- Name and licence are still undecided

## Decisions that may need the user

- Product name, LICENSE, GitHub owner/repo, Homebrew/Scoop/winget publishing accounts

## Answers folder (required)

Everything this stage produces besides code goes in `stages/14-release-hardening/answers/`:

- `report.md`: what was built, how it deviates from this plan and why, the final file list.
- `verification.md`: the exact commands run and their real output (pass or fail).
- `decisions.md`: choices made, with the reason and the alternatives rejected.
- `open-questions.md`: anything unresolved, anything that needs the user, any `verify` fact left unconfirmed.
- Any stage-specific artifacts named in Deliverables (benchmarks, spike results, schemas).

A stage is not done until `report.md` and `verification.md` exist and `brain.md` has been updated.
