# Changelog

## Unreleased

- **No new terminal after installing.** On Windows, `irm https://oss.encrypp.com/install.ps1 | iex` in PowerShell puts the install folder on the PATH of that window too, leaves no variables or functions in the session, and prints a message instead of closing the window when something fails (the `curl.exe ... | powershell -Command -` form still works, for cmd and scripts). `install.sh` installs into `~/.local/bin` or `~/bin` when that folder is already on the PATH (nothing more to do), and otherwise writes the PATH line once into the start-up file of the shell in use and prints the line for the current terminal (the documented command ends with `&& exec "$SHELL" -l`, which restarts the shell in place so no new terminal is needed); `ENCRYP_NO_PATH=1` skips the file change.
- **Signed checksum list.** `tools/release` writes `SHA256SUMS.sig` (an SSH signature over `SHA256SUMS`); `install.sh` and `install.ps1` verify it with `ssh-keygen -Y verify` and stop on a missing or wrong signature (without `ssh-keygen` they say so and continue; `ENCRYP_REQUIRE_SIGNATURE=1` makes that an error). `publish` refuses a release whose signature is missing or invalid, and the `static` kind signs its checksum list too.
- Release hygiene: `govulncheck` and the GitHub actions are pinned, Dependabot added, a gitleaks secret scan with a canary runs in CI, and a release gate rejects placeholders (`.invalid`, `OWNER/REPO`). The feedback command now says honestly when feedback is not set up and points to the Issues page.
- `install.sh` accepts a download address with a trailing slash; the installers, the update check and the data download are tested with an address that has a path (`https://host/oss`).
- `tools/publish`: where the files go is now a setting (`PUBLISH_DEPLOYER`: `pages` as before, `worker`, `dir`), a new `static` command publishes any folder of files checked by SHA-256, and a folder is deployed only after it passed verification.
- `deploy/edge`: a Worker template that serves the release files next to the website (not deployed yet). The build runner's label can come from the repository variable `BUILD_RUNNER`.
- Test: the one-line-JS speed guard compares how the time grows for twice the input instead of a fixed limit, so it no longer fails under the race detector.

## 0.6.0 (2026-12-23)

- Fixed: the scan progress bar could stop short of full when files finished at the same moment; progress is now reported in order.
- Documentation tidied: one document per topic (the FAQ is part of `USAGE.md`, the public subset is part of `KNOWLEDGE_SCHEMA.md`), workflow diagrams in `ARCHITECTURE`, `USAGE`, `DISTRIBUTION` and `PUBLISHING`.
- **New download address.** Updates and installers now come from `https://oss.encrypp.com`. Apps from 0.5.0 and older look at the old address, which keeps serving this release so they can update once.
- The download host moves to a Cloudflare Pages project at `oss.encrypp.com`; the app's update address in `internal/datasync/config.json` follows. The old workers.dev Worker stays up for apps that have not updated yet.
- `tools/publish`: one command that builds, signs, verifies, deploys, checks the live files like a client and keeps an audit record; also `data`, `status`, `rollback`, `adopt` and `export` (the clean source to the public repository).
- `deploy/build-server`: container files for the build server (amd64 and arm64). Everything is reported in Discord: release started, finished with the time taken or failed with the step, expiry warnings and a Monday summary; `publish notify-test` proves the connection.
- A release is refused unless its commit is part of `main`, and after every deploy the previous app's own `--update` must reach the new version, or the last deployment is put back.

## 0.5.0 (2026-12-22, on the download host)

- **A real progress bar.** The scan screen shows a bar that fills as files are read, with a percentage, instead of a block sweeping back and forth. The scanner reports its progress through `scan.Options.Progress` (two passes over the files, so the bar counts both); the result does not depend on it.

- **A short command name.** `encrp` starts the app just like `encrypp` (any capitalisation). The installers add it, and every app update writes it beside the app (a copy, so both names always run the same version; a link made by the user is left alone). An app updated by an older version (0.4.0 does not know the short name) makes it on its first start.

- **Notification when a scan finishes.** A desktop notification appears when a scan ends and the app's window is not in front (it never appears while you are looking at the app, and never for a scan you cancelled). On/Off in Settings; on by default. On Windows the focus is read from the system (Bubble Tea gives no focus events there); other terminals report it themselves.
- Bubble Tea is updated to 1.3.11 for those focus events.
- The self-update code now lives in its own package, `internal/selfupdate`, with the network and signing parts in `internal/datasync`. The release reader ignores fields and platforms it does not know, and a release may list its programs, so later releases can add things without breaking installed apps.
- Removed the unvalidated `.goreleaser.yaml` placeholder (`tools/release` is the release tool) and ten merged local branches.

## 0.4.0 (2026-12-21, on the download host)

- **The app updates itself.** On start it checks the download host (in the background, 4 s limit, silent when offline). When a newer, signed release is announced it opens a full-screen "Update required" page; one key downloads it, checks the signed SHA-256, replaces the app and the scanner, and starts the new version in the same terminal. The previous files are removed at the next start. A failed update changes nothing and lets you continue. `encrypp --update` does the same without the screen, `encrypp --version` prints the version, `ENCRYP_NO_UPDATE_CHECK=1` switches it off. `tools/release -key` now also writes the signed `release.json`. Versions released before this cannot ask for an update; they update once by running the installer again.

- The app now follows the approved final design (`docs/design/`): dark canvas with header and footer bars, the pixel ENCRYPP logo, the GitHub input with a green recognition line, a scan screen with the solid-block typing cat (11.7 frames a second, `internal/tui/cat`, checked byte for byte against the original asset) and a main button whose label rotates in place (Ciphering..., Fingerprinting..., Unsealing..., Handshaking..., Nonce-hunting...), and a result screen with the numbers row and saved reports. Live Files read and Found stay as dashes while scanning because the scanner reports no counts until it ends.

- The app fills the whole terminal edge to edge with no header and no margin, and follows the window when it is resized while open (before, on Windows it kept the size it started with).

## 0.3.0 (2026-12-21, on the download host)

- Fixed: the Windows one-line install did not add `Encrypp` to your PATH, because PowerShell stops reading a multi-line `if/else` from a pipe. The PATH step is rewritten and tested through the real command.
- Download page: the hero rings and the reveal circle now share one exact centre.
- Scan a GitHub repository by link, in the app (`internal/gitscan`, `internal/tui`): Scan now asks "Folder on this computer" or "GitHub link". The link must be `https://github.com/<owner>/<repo>` (also `.git`, a trailing slash, `/tree/<branch>`, `www.`); other hosts, schemes, user names, ports, queries, `..`, spaces and option-like text are refused with a reason shown as you type. The app checks the repository with `git ls-remote` (never a prompt, with a timeout), clones it shallowly into its own `clones` folder under the app data folder with hooks, filters, symlinks, submodules, LFS and non-https transports switched off, scans the copy, deletes it (also after a failure or cancel, and leftovers older than an hour at start-up) and writes the same four reports named after the repository. Private repositories: the app tries your saved git login and the GitHub CLI login, then asks for a masked access token that is used for that one scan and never saved, logged or put on a command line. History shows `owner/repo`. Needs git 2.31 or newer to use a token; if git is missing the app says so.
- Download page hero is now a GPU-drawn text tunnel (click and hold to scatter, release to fly through) and the numbers section stays pinned until the hero animation ends.
- Renamed to Encrypp: the app is `Encrypp` (`cmd/encrypp`), the scanner command is `encrypp-inv`. The module path, `ENCRYP_*` variables, config file names and schema ids are unchanged.
- `scan --format csv` and `--format md`, plus `--csv-report` and `--md-report` to write them next to the main report; the app now saves .txt, .json, .csv and .md for every scan.
- Download page rebuilt on the encrypp.com look (Inter Tight, IBM Plex Mono, light and dark themes); install section is the curl command only.
- New interactive app, `Encrypp` (`cmd/encrypp`, `internal/tui`, Bubble Tea): Scan (folder picker, run or cancel, count and time taken, full report), History, About, Settings (resync data, report folder). It runs the same `scan` and `data` commands in-process. New flag `scan --text-report <file>` writes the readable report next to a JSON one. One-command installers `scripts/install.sh` and `scripts/install.ps1` (download the archive for the computer, check SHA-256, install `encryp` and `encrypp-inv`); `go run ./tools/release` builds the six platform archives, `SHA256SUMS` and the installers for the download host. Tests in `tests/tui`.
- Live download host on Cloudflare (`deploy/download-host`): installers, archives, checksums and signed knowledge data. Two Ed25519 signing keys are embedded; Resync (`data update`) works against it.
- Download page redesigned: dark and light themes, a full cinematic demo video (install to report), a scroll-driven hero, an in-page viewer of a real report, self-hosted fonts; the Verify section is gone. The video is built by `tools/demo-video`.
- Demo video re-cut: 30 seconds, solid colours, synthesised sound; the slider now seeks (the page loads the file whole).
- Removed the `bin/` launcher shims, a stale built binary and Python caches.

Earlier changes, first version of the scanner itself:

- `scan`: cryptographic inventory of Go, Java, Python, C, C++, JavaScript, TypeScript, Rust and C# source, config files, dependency manifests and PEM/DER keys and certificates. Findings are resolved, ambiguous or unknown, with an evidence level.
- Looks through one-hop wrappers, constants and config keys; user declarations in `.encryp.yml`; suppressions and baselines.
- Signals for possible missing protection and insecure configuration.
- NIST policy verdicts with dates and sources, replacements by role, severity.
- Output: text, JSON, SARIF 2.1.0, CycloneDX 1.7.
- One engine: name mentions are read on every scan (background, evidence `mentioned`, confidence low, never counted by `--fail-on`); `--mentions=false` turns them off. The library option `Options.Mentions` is unchanged.
- Crypto API leads: 12 more namespaces (Python ssl, secrets, pyOpenSSL, paramiko, cryptography.x509; Java javax.net.ssl, java.security.cert, AlgorithmParameters, Security, Bouncy Castle openssl, Nimbus JOSE, jjwt;). Calls into them are reported as unmodeled-call leads, never as resolved findings.
- Knowledge survey: 155 more names (EC curve families, legacy ciphers, KDFs, MACs, hashes, JCA/SASL names) and 158 library bindings across 13 languages (noble, forge, tweetnacl, libsodium, jose, Tink, Nimbus, jjwt, Spring crypto, ring, RustCrypto, mbedTLS, wolfSSL, libtomcrypt, NSec, BouncyCastle.NET, CryptoKit, CryptoSwift, sodium, paramiko, PyNaCl, x/crypto/ssh, golang-jwt and others).
- `scan --evidence-dir` and `--verify-with` for proof-engine evidence.
- `knowledge`, `files`, `score`, `data` (signed data updates, not yet switched on), `feedback` (not yet connected to a server), `completion`.
- `--fail-on weak` and `quantum` also fail on resolved `insecure-config` signals (verification switched off), not only on weak algorithms.
- Bindings may be written without type arguments (`hkdf::Hkdf::new`) and read the hash or key size from them (`type_arg`); first set: RustCrypto hkdf, hmac, cbc, aes-gcm-siv, argon2, ctr.
- Rust calls with a turbofish before more path (`Hkdf::<Sha256>::new`) are read as calls; `crypto/x509.Parse*` now produce leads instead of nothing.
- Keystores (`.p12`, `.pfx`, `.jks`, `.jceks`, `.bks`) are read without a password: PKCS #12 files report the key and certificate protection, the key-derivation function and the integrity digest they state; JKS, JCEKS and BKS report the format as unknown, and damaged files report unknown with a reason.
- Traditional encrypted PEM keys (`DEK-Info`) report their stated cipher and mode; the key type inside stays unknown.
- Go `crypto/mldsa` (ML-DSA-44, -65, -87) and `x509.DecryptPEMBlock` (legacy PEM encryption) are modelled.
- Algorithm names used as values are reported (evidence `mentioned`): Go `crypto.SHA256` and the other `crypto.Hash` constants, `mldsa.Options`, Rust `ml_kem` and `ml_dsa` parameter-set types, and JCA names such as `HmacSHA256` passed to a constructor. A binding marks such a symbol with `reference: true`.
- A crypto call inside a helper whose algorithm no call site makes readable is reported once, on the call, with the call sites listed, instead of once per call site.
- Without git, `.properties` and YAML files that a `.gitignore` hides are consulted for values code reads from config. They are not scanned, and env files are never read this way.
- When a signed knowledge update is waiting, an interactive run offers Update now, Remind me later or Skip this version. `tools/bundle export-public` builds the public knowledge subset. No update host or signing key is set up yet.
- Config reading: one tolerant YAML reader (`lines.ReadYAML`) now serves both the config reader and the value lookup; quoted keys, `#` inside quotes, a UTF-8 byte-order mark and an anchor on a section header are read, values it cannot represent (flow lists, aliases, templates, block scalars) are kept as unknown instead of being dropped. A duplicated key reports its last value, as YAML does.
- Import names: one rule (`imports.RulesFor`) driven by the language table replaces three copies; Rust `::`, `node:` prefixes and major-version suffixes now agree across scan, signals and resolve.
- Composite names keep every sub-field they state: `RSA/ECB/PKCS1Padding` keeps mode ECB, `AES/KW/NoPadding` keeps KW, PEM `DEK-Info: AES-128-CBC` reports AES with mode CBC and 128 bits (it used to report the unexpanded `AES-CBC`). A mode named next to a non-cipher (the ECB of an RSA transformation) is a naming convention and no longer marks the finding weak.
- Call and import syntax is table data (`lang.CallSyntax`): F#, VB.NET, PowerShell and Clojure reuse the C# and Java vocabularies only behind a matching import; Swift (CryptoKit, CommonCrypto), Perl (Digest, Crypt) and Dart (package:crypto, pointycastle) have bindings, and `certutil -hashfile` in batch files is read. Elixir, Erlang, SQL and Haskell are not covered (no honest import guard or call syntax yet).
- Shell: `curl -s --tlsv1.0` style short flags no longer hide the command; `gpg` cipher and digest options, `keytool -genkeypair` and `--flag=value` forms are read from data (`command_options` in `readers.json`, binding guard `any_arg_name`).
- Knowledge: aliases and entities for `id-aes256-GCM`, `des-ede3-cbc`, MDC2, Whirlpool, CAST5 and the two OpenSSH ML-DSA hybrid signature names; `EVP_RSA_gen` and RustCrypto `ecb::Encryptor` bindings.
- C and C++ header prototypes are no longer reported as calls (real calls in inline functions and macros are kept); JavaScript and TypeScript object-literal parameters held in a variable (`const alg = { name: 'HMAC', hash: 'SHA-256' }`) are resolved at the call.
- Language, key-format, keystore and Dockerfile facts moved into the language table; the binding language list is derived from it, so adding a language row is enough.
- `unresolved <scan.json>`: offline summary of unknown findings grouped by rule and reason with the first location.
- `unresolved --scan <dir> [--names]`: rescan offline in memory and opt-in list sanitised unknown algorithm names (never written to `scan` JSON, SARIF or CBOM).
- Erlang (`crypto:hash`, `crypto:mac`, `crypto_one_time`, `generate_key`) and Elixir (`:crypto.*`) calls are read through the shared call reader; the module-qualified spelling is the guard, and a same-file `-module(crypto)` or `defmodule Crypto` silences them.
- SQL builtins (pgcrypto `digest`, `crypt` with `gen_salt`, `pgp_sym_encrypt`, MySQL `MD5`/`SHA1`/`AES_ENCRYPT`, Oracle `DBMS_CRYPTO`, T-SQL `HASHBYTES` and `CREATE SYMMETRIC KEY`) are read case-insensitively; a same-file `CREATE FUNCTION` of the same name silences the call. Haskell `Crypto.Hash` names are reported as references (evidence `mentioned`) only when imported and not shadowed by a local declaration.
- PEM, keystore and hand-written-crypto findings are built by one claim assembler (`scan/asset_claim.go`) instead of three emitters; wording and rule ids are data (`readers.json` `asset_claims`). Output is unchanged (compared field by field on 18 scans).
- `scan` also reads the words of identifiers and strings (`Ciphersuite_AES_128_GCM_SHA256`, `hashes.SHA256`, `gsha256sum`, `TLSVersion_TLS_VERSION_1_3`) and reports a run of words that spells a whole knowledge-base name as a `mentioned` finding with low confidence (rule `mention.name`). Comments are skipped, lines that already have a finding are left alone, and the limits (stop words, minimum length, per-file cap) are data in `data/knowledge/namelayer.json`. Off by default.
- Name mentions found in a weak position (a `#define` or header guard, a test or mock identifier, a token mostly made of other words, a sentence in a string) get triage reason `mention-weak-position` instead of `mention-only`, and the text view lists them after the other background rows. The rule is data in `data/knowledge/namelayer.json`.
- Name mentions also accept short names (`RSA`, `AES`, `DSA`, `ECC`, `DES`, the modes) when written in capitals (`RSAPublicNumbers`, `"RSA PRIVATE KEY"`), never in lower case; hex constants and byte dumps are skipped for them.
