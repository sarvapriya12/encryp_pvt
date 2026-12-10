# Stage 03 report: repo walker and file classification

Status: done. All acceptance criteria met on the corpus; see verification.md for the real output.

## What was built

`internal/core/walk` (standard library only, no stdout/args/getenv):

- `walk.go`: `Walk(ctx, root, Options) (*Result, error)`; `File{RelPath, Lang, Kind, Context, Size, SkipReason}`; `Result{Files, Stats, Warnings}`; bounded worker pool that reads the first 8 KiB of each file (binary check, shebang, sniff) and writes into a pre-sized slot per file, so output never depends on scheduling. Files are sorted by path in byte order.
- `discover.go`: two ways to produce the candidate list. (1) `git ls-files -z --cached --others --exclude-standard` when git is installed and the root is the top of a work tree (checked with `rev-parse --show-toplevel` + `os.SameFile`); run with `-c core.fsmonitor=false`. (2) A pure-Go walk (own recursion over `os.ReadDir`, sorted) that reads `.git/info/exclude` and every `.gitignore` while descending and prunes ignored directories. Any git failure falls back to (2) with a warning. Symlinks are listed as `skip=symlink` and never entered; `FollowSymlinks` follows only links whose resolved target is inside the root, with a visited-set against loops and an `escapes-root` skip for outside targets. Non-regular files are `irregular`. Nested repositories/submodules that git reports as directories are expanded with the built-in walk. Tracked files missing from disk are counted in `Stats.Missing`.
- `ignore.go`, `glob.go`: the gitignore matcher (`Matcher.Add(base, data)`, `Ignored(rel, isDir)`): negation, dir-only `/`, anchoring, `*`/`?`/`[...]`/POSIX classes/escapes, `**` in all three positions, nested files with deeper-wins, parent-excluded implies child-excluded, BOM and CRLF handling, git's "bad pattern never matches" rules. Matching is O(pattern x text), never exponential. `.encrypinvignore` uses the same syntax and is its own layer (exclusion only, see decisions).
- `detect.go`: `Classify(rel, head) (lang, kind, context)`, pure. Language by base name, extension, shebang and a small sniff (`<?php`, `<?xml`, PEM armour, OpenSSH public keys, C vs C++ for `.h`). Kinds: source, manifest, config, key, doc, other. Context: vendored (vendor, node_modules, third_party, ...), test (test dirs, `_test`, `test_`, `.test.`/`.spec.`, `FooTest`, `TestFoo`), normal. Vendored beats test. Tags never skip files.
- `lines.go`: `StripBOM`, `LineIndex` (`NewLineIndex`, `Count`, `Line(offset)`, `Position`, `Text(n)`, `Start(n)`), `SplitLines`. Lines end at LF, CRLF or lone CR; offsets are into the original bytes (BOM included), lines are 1-based, a trailing terminator does not start a new line, invalid UTF-8 and NULs are fine. Stage 05 should use these.

`internal/commands/files.go`: `encryp-inv files [<path>] [--json] [--workers N] [--max-size BYTES] [--no-git] [--no-ignore] [--follow-symlinks]`. Text table or one JSON document on stdout, warnings on stderr, missing/not-a-directory path is a usage error (exit 2), cancellation exits 130.

Tests: `tests/core/walk_ignore_test.go` (81 table cases, nested rules, edge paths, pathological patterns), `walk_oracle_test.go` (the 77 table cases whose names can exist on Windows and 60 random trees with nested `.gitignore` and `.git/info/exclude` compared with `git check-ignore`; skips with a message if git is missing), `walk_detect_test.go`, `walk_lines_test.go`, `walk_walk_test.go` (ordering, skips, ignore files, determinism across 8 worker counts, symlinks, git vs built-in equality, nested repo, missing tracked file, corpus), `walk_fuzz_test.go` (`FuzzIgnore`, `FuzzWalkLines`), `tests/commands/files_test.go`. Statement coverage of `internal/core/walk` from the walk tests: 85.8%.

## Deviations from the plan

- `Walk` returns `*Result` (files + stats + warnings), not a bare `[]File`, because skip counts are required.
- Git mode applies only when the root is the work tree top level. Reason: git lists nothing for a directory the parent repo ignores, so scanning `repo/build` on purpose would return an empty list. Subdirectories use the built-in matcher.
- Line helpers live in `internal/core/walk/lines.go`, not `internal/utils` (no utils file was needed).
- `Lang` is `"unknown"` for unrecognised files (never empty).
- Extra kinds beyond the plan: `doc` and `other`. Extra skip reasons: `symlink`, `irregular`, `escapes-root`, `symlink-loop`.

## Final file list

internal/core/walk/{walk,discover,ignore,glob,detect,lines}.go; internal/commands/files.go; tests/core/walk_{ignore,oracle,detect,lines,walk,fuzz}_test.go; tests/commands/files_test.go; stages/03-repo-walker/answers/{report,verification,decisions,open-questions}.md.

## Notes for brain.md

- State: stage 03 done. `internal/core/walk` provides `Walk`, `Classify`, `Matcher`, `LineIndex`. `encryp-inv files <path> [--json]` exists.
- Corpus walk (`D:\Encryp\test_repos`, 70 files): 20 source normal, 2 test, 4 vendored, 6 manifests, 8 keys, 17 config, 12 other, 1 doc, 0 skipped. It includes `cases.json` (config), `ground_truth.jsonl` (other), `README.md` and `tools/gen_ground_truth.py` (python source), so the scanner must not treat those as fixtures.
- Decision: `.encrypinvignore` is an exclusion-only layer separate from `.gitignore`, identical in git and built-in modes. Both modes can still differ: git lists tracked files even if they match `.gitignore`, and honours global excludes and parent repos' ignores; the built-in matcher does not. `Stats.Source` says which was used.
- Matching is case sensitive everywhere (git on Windows is case-insensitive by default; the oracle tests set `core.ignorecase=false`).
- Gotcha: `git ls-files` run inside an ignored subdirectory returns nothing; hence the top-level-only rule.
- Gotcha: Windows junctions are `ModeIrregular` since Go 1.23, so they are listed as `irregular` and not entered.
- Gotcha: git 2.47 did not run a configured `core.fsmonitor` program even for `git status` on this machine, so the "git config cannot run code" test is a guard, not proof. The walker still passes `-c core.fsmonitor=false`.
- Verified here: matcher agrees with `git check-ignore` 2.47.1 on 60 default (400 in a one-off run) random trees (3539 paths, 1786 ignored, in the 60-tree run) and on every table case. Not verified: Linux/macOS, `-race`, unreadable file/dir tests (skipped on Windows), 200-level nesting limit.
- Next: stage 05 should read `walk.Result.Files` and skip entries with `SkipReason != ""`; use `walk.NewLineIndex` for line numbers.
