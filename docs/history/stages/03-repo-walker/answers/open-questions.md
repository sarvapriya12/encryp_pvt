# Stage 03 open questions and unverified facts

- **Not run on Linux/macOS.** Only Windows 11 was available. The oracle tests need git; on a machine with a different git version the random-tree comparison should be re-run (verified here: git 2.47.1.windows.1).
- **`go test -race` not run** (documented local limitation); stage 14 CI must run it. The worker pool shares only the read-only candidate slice and per-index output slots, but this is unproven by the race detector.
- **Unreadable file/directory tests are skipped on Windows** (cannot remove read permission). The code paths (`unreadable` skip, directory warning) are only exercised on Unix CI.
- **Directory depth limit (200) is untested** (Windows path length makes such a tree hard to build).
- **`git config core.fsmonitor` guard is not demonstrated**: on this machine git did not execute the configured program even without the walker's `-c core.fsmonitor=false`, so the test cannot prove the flag matters. Other repo-config execution vectors for `ls-files`/`rev-parse` were not researched (mark: verify).
- **Global git excludes** (`core.excludesFile`) apply in git mode but not in the built-in matcher; results can differ between machines with and without git. Reported in `stats.source`. If strict cross-machine identity is wanted, run `--no-git` (and the user may want a config setting; needs the user's call, default stays git when available).
- **Tracked-but-ignored files** are listed in git mode and not in built-in mode.
- **Case-insensitive repos:** matching is case sensitive; a repo that relies on case-insensitive ignore rules (Windows/macOS git default) may list files git would hide.
- **Language table is a starting set.** Stage 09 (more languages) may extend `langByExt`/`manifestByName`; the file belongs to this stage, so ask the orchestrator rather than editing in parallel.
- **Kind of `.json` data files** (`cases.json`) is `config`; if the scanner should treat arbitrary JSON as data it can refine by manifest name.
- **Corpus root scan includes `tools/gen_ground_truth.py` and README/ground-truth files**; stage 06's scan of the corpus must scan per language directory or ignore those.
