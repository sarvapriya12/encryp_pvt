# CLAUDE.md: working rules for this project

Read this first, then `docs/brain.md` (decisions, research, current state), `docs/ARCHITECTURE.md` (where things live) and `docs/PLAN.md` (the original plan).

## What this is

`encrypp-inv`: a local, open-source CLI that scans a source repository (never executing it), reports where cryptography is used, what is weak or quantum-vulnerable, what to replace it with, and where protection may be missing. Written in Go, one static binary, no cgo, minimal dependencies.

## Self-contained (hard rule)

This is a **single, self-contained module** (`encrypinv`). It imports no other local project, uses no `replace` directives and no shared module. The one optional link to a proof engine is by files and an external program the user names (`scan --evidence-dir`, `--verify-with`, see `docs/PROOF_INTEGRATION.md`); the proof engine itself is not part of this repository and not needed to build, test or run it.

## Layout (base structure; Go flavour)

```
main.go               tiny: wires the process into commands.Run, exits with its result (the encrypp-inv CLI)
cmd/encrypp/          the interactive app (command "Encrypp"); a thin main over internal/tui
internal/tui/         the app screens; calls commands.Run, holds no scan logic
internal/gitscan/     GitHub link check and safe clone (runs the external git program; no network library, never runs cloned code)
scripts/              install.sh, install.ps1: the one-command installers (download, check SHA-256, install)
internal/commands/    CLI: command table, flag parsing, output, exit-code mapping. No business logic.
internal/core/        business logic, one package per pipeline stage (see docs/ARCHITECTURE.md).
                      Knows nothing about flags, stdout, or os.Args.
internal/utils/       logging, terminal/colour detection, file helpers
internal/datasync/    signed data updates (one of the two packages allowed to use the network)
internal/feedback/    user-triggered review (the other)
data/                 embedded knowledge data (JSON) + data.go
tests/                commands/, core/, datasync/, e2e/, feedback/, rules/, utils/ (external test packages)
tools/                real-repository fetch and report scripts, data bundle tool, release builder (tools/release)
deploy/               the feedback worker and the download host (Cloudflare)
docs/                 start at docs/README.md: guides, reference, project state, history
_workspace/           git-ignored: test corpora, cloned repositories, benchmark and research scripts
```

Test repos, benchmarks and research notes live in `_workspace/` (git-ignored, ignored by the Go tooling because of the underscore): `test_repos/` is the ground truth for the scanner, `real_repos/` and `holdout-products/` are public projects cloned for benchmarks, `refactor/` holds the gate scripts and baseline, `research/` the research. See `_workspace/README.md`.

## CLI rules (from research; see docs/brain.md)

1. `main` only calls `commands.Run(ctx, args, env)` and `os.Exit`s with the result. `Run` never calls `os.Exit`.
2. Core packages never touch `os.Stdout`, `os.Args` or `os.Getenv`; they take options and `io.Writer`s. Env, stdin/out/err and TTY state are injected through `commands.Env`.
3. Data and reports go to **stdout**; logs, progress and errors to **stderr**.
4. Exit codes: `0` ok, `1` findings (or a lookup with no match), `2` usage/config error, `3` runtime error, `130` interrupted. Typed errors map to codes in one place (`exitCode`).
5. Flags work before, between and after positional arguments (`parse` in `flags.go`). Every flag has a long form. Never accept secrets as flags.
6. Colour only on a TTY, never with `NO_COLOR`, `TERM=dumb` or `--no-color` (`utils.ColorEnabled`). Machine formats are never mixed with log text.
7. Output is deterministic: sorted, no timestamps or absolute paths unless asked. Paths in output are repo-relative with forward slashes on every OS (`utils.RelSlash`).
8. Standard library `flag` with a command table first; add cobra/kong only inside `internal/commands` if completion or help becomes a burden.
9. Use `signal.NotifyContext` at the top and pass `ctx` down. Wrap errors with `%w`. Log with `log/slog` to stderr.
10. Treat file content as bytes; handle BOM, CRLF and invalid UTF-8 without panicking; skip binaries (`utils.IsBinary`) and over-size files (`utils.ReadCapped`) and count them.
11. Findings carry rule id, severity and confidence as separate fields, with a stable fingerprint that does not depend on line numbers. SARIF 2.1.0, JSON and CycloneDX 1.7 (CBOM) are export formats; our own schema is the source of truth.

## Honesty rules (product rules)

- A name, import, API call or constant only **nominates**. Findings carry an evidence level: `mentioned` < `called` < `implemented` < `verified`. Only the proof engine (a separate project) may ever justify `verified`.
- Every observation ends as **resolved**, **ambiguous (candidates listed)** or **unknown**. Never guess, never silently drop.
- Names resolve as **whole names only**; never search for a name inside a longer string (`sha512_256` is not SHA-256). `Normalize` folds case and `_`/space to `-` and removes nothing else; accepted spellings are explicit aliases in the data.
- Facts (neutral, cited, with `review_by`) are stored separately from policy (opinions with effective dates).
- Anything from a secondary source or unconfirmed is marked `verify`. Do not encode policy dates (NIST IR 8547, CNSA 2.0, BSI, EU, UK) before checking the primary document.
- Never execute scanned code. Clones are read-only.

## Network and privacy rules

- Network access only in two future packages: `internal/datasync` (signed data updates) and `internal/feedback` (user-triggered review). A rule test will enforce it. Scanner and core never use the network.
- Scanning a GitHub link (`internal/gitscan`, used by the app) runs the external `git` program on a link the user pasted; the Go code imports no network package, and the rule test still passes. Tokens are never persisted, logged or put in argv.
- No usage telemetry, no IDs, no install counting. The only data ever sent is a review the user chose to send after seeing a preview.
- Downloadable data is JSON only, signed (Ed25519), versioned monotonically, with expiry; the binary embeds a baseline copy and works offline.

## Testing rules

- Tests live in `tests/<area>/` as external packages importing `encrypinv/internal/...`.
- Table-driven, `t.Parallel` where safe; golden files in `testdata/` with an `-update` flag once output formats exist; testscript for end-to-end later; fuzz every parser; `go test -race -cover ./...` on Linux, macOS and Windows.
- Run before finishing any change: `gofmt -l internal tests tools main.go` (must print nothing; do not run it on `_workspace/`, it holds other people's code), `go vet ./...`, `go test ./... -count=1`.
- `-race` cannot run on this Windows machine (the installed MinGW gcc is 32-bit only, and zig cc fails to link the race runtime). Run `go test -race ./...` in Linux/macOS CI instead; do not claim race-freedom from local runs.
- The corpus check: `python _workspace/test_repos/tools/gen_ground_truth.py --check` must pass after any corpus edit.
- A new knowledge entry needs: at least one source (title, URL, accessed date), a `review_by` date, a quantum status where it applies, and a test if it adds a rule (replacement, composite, alias).

## Working style

- Plan and discuss before building anything big; the user wants to be consulted on design.
- Do not add dependencies without a reason written in `docs/brain.md`.
- Keep `docs/brain.md` current: record decisions, what was verified vs not, and the next step, so a new session can resume without the conversation.
