# Stage 11 open questions

## Needs the maintainer (placeholders in use)

1. **Hosting URL.** `internal/datasync/config.json` has `https://updates.example.invalid`. The real primary (GitHub Releases base URL) and the Cloudflare mirror URL are not decided. Only the primary is read by the client; the mirror is reachable with `ENCRYP_DATA_URL` or `--url` today. Should the client try several URLs in order? Not built.
2. **Who holds the signing keys, and how.** The ceremony in docs/DISTRIBUTION.md assumes an offline machine and an encrypted drive or hardware token. Whether a given hardware token signs Ed25519 is **[verify]**; until confirmed the tool reads a key file.
3. **Expiry and re-signing cadence.** Defaults used: 90 days validity, re-sign about every 30 days, verifier ceiling 400 days. These are guesses, not decisions.
4. **Update-check cadence.** 24 hours and a 2 second budget, from the plan. Unchanged.
5. **`ENCRYP_DATA_EXTRA_KEYS`.** I added an environment variable that adds trusted public keys (for private mirrors and for end-to-end tests with throwaway keys). It only adds, and `data status` shows it. If you would rather have no way to add trust keys outside the binary, remove it and the command-level tests that use it (`tests/datasync/commands_test.go`) would have to drop to the datasync level.
6. **Where the "config flag" lives.** There is no project config file yet. The notice setting is `data notice on|off` in `<UserConfigDir>/encryp-inv/data.json`. When the real config system (flags > env > project > user) exists, this should move into it.
7. **Baseline version bookkeeping.** `baseline_version` in `config.json` must equal the version of the data embedded in the binary (the data under `data/knowledge/`). Nothing checks this automatically. Suggested release step: build the bundle from `data/knowledge`, set `baseline_version` to that version before tagging, and keep the numbers monotonic. A test cannot tie them, because the embedded data has no version of its own and `data/knowledge/` is stage 01's.

## Unverified facts (kept out of code, listed in the docs)

- GitHub Releases: whether `releases/latest/download/<file>` serves a stable path for a bundle plus manifest, its redirect target host, and per-file limits. The client follows https redirects, so redirects are handled, but the exact layout is unconfirmed.
- Cloudflare static assets or R2 limits, and whether Cloudflare keeps request-level IPs or lets platform analytics be disabled per path (brain.md section 5 says not verified). The docs say the host sees IP and time.
- Hardware-token Ed25519 support (see above).

## Known limits and things not done

- **No lock file between processes.** Two `data update` runs at the same moment both write a staging directory and rename; the last `state.json` write wins. The data stays consistent (each activation is verified and atomic), but one update may be lost. A cross-platform lock was judged more machinery than the risk justifies.
- **Replay after an explicit rollback.** Rollback protection compares with the data in use. After `data rollback` to version N, a server can offer N+1 again (it is signed and unexpired). That is intended (it is how you roll forward), but it means rollback is a user choice, not a ratchet. A stored "highest version seen" would add a ratchet; not built.
- **A downgraded tool with a newer cache.** If the tool is downgraded below a cached bundle's `min_tool_version` or schema, the cached bundle fails verification and the baseline is used with a warning. Intended.
- **Leftover `.tmp-*` files** from a killed notice check are removed on the next install, not on the next run.
- **`min_tool_version` is skipped for builds whose version cannot be read** (`dev`, empty). A development build is never held back; a mislabelled release build could use data meant for newer tools.
- **Notice delay.** On the one run a day that does a check, the process can wait up to the remaining part of the 2 second budget at exit if the server is slow. That follows the plan ("never delays beyond its timeout"); say so if even that is too much (the alternative is to never wait and show the result on the next run).
- **Notice is keyed to stdout being a terminal** (`Env.IsTTY`); stderr may still be redirected.
- **Windows key file permissions.** Mode 0600 has no effect on Windows ACLs.
- **Not wired yet** (orchestrator work in `commands.go`, `knowledge.go`): see report.md. Until then `--offline` is not recognised on the command line, no notice appears, and commands read the embedded data only.
- **Not tested here:** `-race`, Linux/macOS, a real terminal, concurrent processes, a real server. All by constraint or rule.
- **Fuzz throughput** on this machine is uneven (14,000 to 132,000 executions in 30 s); no crash in any run.
