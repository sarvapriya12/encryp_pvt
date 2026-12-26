# Signed data distribution

How the knowledge data (`data/knowledge/`) reaches users separately from the binary. Code: `internal/datasync` (the only network user besides `internal/feedback`), the maintainer tool `tools/bundle`, the CLI in `internal/commands/data.go`. Design background: `brain.md` section 3 (private).

The live host is `https://oss.encrypp.com` (`deploy/download-host/`, a Cloudflare Pages project, static files); the update URL and the two public keys are in `internal/datasync/config.json`. Nothing in the logic hard-codes a host.

## What users get

- The binary embeds a **baseline** copy of the data (`data/data.go`). Every command works offline from it. `internal/datasync/config.json` records its version (`baseline_version`).
- `encrypp-inv data update` downloads a newer signed bundle, verifies it, and activates it. `data import` does the same from files obtained elsewhere (air-gapped machines). `data rollback` returns to the previous version. `data verify` re-checks everything offline. `data status` shows what is in use.
- A once-a-day notice on a terminal says when a newer bundle exists. It is never applied automatically.

## The bundle contains data only

- A bundle is one JSON document holding the `.json` files of the knowledge layout (`entities/*.json`, `policies/*.json`, `bindings/*.json`, `relations.json`, `signals.json`, `LOCK.json`). No code, no scripts, no binaries.
- The client accepts only relative paths of at most three segments ending in `.json`, rejects duplicates, `..`, absolute paths, backslashes and a file below another file, and then runs the same full validation as the embedded data (`knowledge.Load` plus the lock file). Unknown JSON fields are errors. Data that fails is never activated.
- The bundle is unpacked in memory. Nothing from it is ever written to a path it chose.
- **Proof models are never downloadable.** The proof engine's models, identities, fingerprints and claim gate are not knowledge data, are not in `data/knowledge/`, and cannot be put in a bundle (the layout check and the data validator reject them). Otherwise a compromised server could manufacture `verified` findings. Only inventory knowledge is distributed.
- Limits: bundle 32 MiB, 256 files, 16 MiB per file, manifest 64 KiB.

## Files on the server

Two files per release, side by side under one base URL:

```
<base>/manifest.json               signed manifest (small)
<base>/knowledge-<version>.json    the bundle named inside the manifest
```

### manifest.json (envelope)

```json
{
  "format": 1,
  "payload": "<base64 of the manifest JSON below>",
  "signatures": [ {"key": "primary", "sig": "<base64 Ed25519 signature>"} ]
}
```

The signature covers the string `encrypp-inv data manifest v1\n` followed by the decoded payload bytes exactly as stored, so no canonical JSON is needed. A client accepts the manifest when at least one signature verifies with one of the embedded public keys. The `key` label is informational.

### payload

| Field | Meaning |
|---|---|
| `format` | 1 |
| `version` | monotonic dotted integers, at most four, for example `2026.12.1` (compared numerically) |
| `issued_at`, `expires_at` | RFC 3339; validity may not exceed 400 days |
| `schema_version` | knowledge data schema the bundle uses (this build reads 1) |
| `min_tool_version` | optional; oldest tool that may use it (a development build with an unreadable version is not held back) |
| `severity` | `normal` or `critical` |
| `summary` | one line of printable text, at most 500 characters (control characters are rejected so a manifest cannot inject terminal escapes) |
| `bundle.name` | plain file name next to the manifest |
| `bundle.sha256`, `bundle.size` | hash and exact size of the bundle |

Unknown fields are rejected. Because `bundle.sha256` is inside the signed payload, a bundle cannot be swapped for another one (mix-and-match).

## Checks the client makes, in order

```mermaid
flowchart TD
  S[Download manifest] --> C1{Signature from an embedded key?}
  C1 -- no --> X[Stop: cache and data untouched]
  C1 -- yes --> C2{Not expired, version newer, schema supported?}
  C2 -- no --> X
  C2 -- yes --> C3[Download bundle]
  C3 --> C4{Exact size and SHA-256?}
  C4 -- no --> X
  C4 -- yes --> C5{Layout and full data validation?}
  C5 -- no --> X
  C5 -- yes --> OK[Activate atomically]
```


1. Manifest size, envelope syntax, at least one embedded key exists.
2. Signature from an embedded key. Nothing in the payload is parsed before this passes.
3. Payload syntax and consistency (version, dates, names, hash, size, summary).
4. `issued_at` not more than a day in the future.
5. `expires_at` not passed (**freeze** protection).
6. `schema_version` supported; `min_tool_version` not newer than the tool.
7. Version strictly newer than the data in use, baseline included (**rollback** protection). Equal means "up to date".
8. The reply is read with a hard limit; the bundle must be exactly `bundle.size` bytes and match `bundle.sha256`.
9. Bundle layout, then full data validation including `LOCK.json`.
10. Atomic activation.

Any failure leaves the cache and the data in use untouched.

## Cache, activation, rollback

Directory: `<os.UserCacheDir()>/encryp-inv/data/` (`ENCRYP_CACHE_DIR` moves the base).

```
state.json                active and previous version (the commit point)
bundles/<version>/        manifest.json and bundle.json, exactly as downloaded
pending-manifest.json     newest verified manifest seen by an update check (drives the notice)
last-check                time of the last check attempt
```

- Activation writes `staging-*`, renames it to `bundles/<version>`, then replaces `state.json` through a temporary file and rename. A crash leaves the old data in use; leftovers are removed on the next install.
- Every load re-verifies the manifest signature and the bundle hash and unpacks in memory. A cache file that was edited, truncated or replaced makes the client fall back to the baseline and say so on stderr (`data verify` exits 1).
- The previous version is kept. `data rollback` swaps active and previous (an empty side means the built-in baseline), so it can be undone. It is always an explicit choice.
- Cached data not newer than the baseline of a freshly upgraded binary is ignored.
- **An expired manifest blocks updates only.** Data already installed, and the baseline, keep working after `expires_at`; `data status` and `data verify` say so.

## Update notice

- At most one check per 24 hours, started in the background, 2 second budget, timestamp cached (written before the request, so an offline or slow network is not retried on every run). The run never waits longer than what is left of the 2 seconds.
- Output goes to stderr only, only when stdout is a terminal, never in CI (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `JENKINS_URL`, `TF_BUILD`, `BUILDKITE` and others; `CI=false` or `0` does not count).
- Opt-outs (any non-empty value): `ENCRYP_NO_UPDATE_CHECK`, `NO_UPDATE_NOTIFIER`, `DO_NOT_TRACK`. Or `encrypp-inv data notice off` (setting file in the user config directory, `ENCRYP_CONFIG_DIR` moves it). `--offline` or `ENCRYP_OFFLINE` turns it off with every other network use.
- The notice repeats on every run until the user updates; it comes from the cached, re-verified manifest, so repeating costs no request. `critical` is shown on several lines with a `!!` prefix; both stay skippable.
- The `data`, `version` and `feedback` commands never show it.

## What a request contains

One `GET` per file: path only, headers `User-Agent: encrypp-inv`, `Accept: application/json` and the transport's `Accept-Encoding`. No tool version, platform, identifier, cookie, query string or Referer (redirects strip it). https only (plain http only for a loopback host, for local mirrors and tests); redirects only to https, at most five. The host and any network in between still see the client's IP address and the request time; this document does not claim otherwise, and Cloudflare's own retention was **not verified** (docs/brain.md section 5). Users who object use `--offline` and `data import`.

## Hosting layout (placeholders; unverified details stay here, not in code)

- **Primary: GitHub Releases.** Each release uploads `manifest.json` and `knowledge-<version>.json`. The "latest release" download path gives a stable base URL of the form `https://github.com/<owner>/<repo>/releases/latest/download`. Release downloads redirect to a CDN host over https, which the client follows. Per-file limits and the exact redirect behaviour **[verify]** before the first release.
- **Mirror: Cloudflare static assets** (or R2) serving the same two files under `https://oss.encrypp.com/data`. Free-tier limits for static assets **[verify]**. Any mirror, even an untrusted one, is safe because the client trusts the signature, not the host.
- Upload the bundle first and `manifest.json` last, so a client never sees a manifest whose bundle is not there yet.
- `ENCRYP_DATA_URL` or `data update --url <base>` points a client at another mirror. `ENCRYP_DATA_EXTRA_KEYS` (comma-separated hex public keys) adds trusted keys for an organisation's private mirror; `data status` shows when it is active. It only adds keys.

## Key ceremony (offline, once)

The real signing key is **never in the repository** and never on a networked build machine. The tests make throwaway keys at test time.

1. Use an offline machine (no network, ideally booted from read-only media). Build the tool from a reviewed commit: `go build -o bundle ./tools/bundle`.
2. Make two keys, each in its own empty directory, and note the public keys it prints:
   `bundle keygen -out primary.pem -pub primary.pub` and `bundle keygen -out backup.pem -pub backup.pub`.
   The private files are created with mode 0600 and the tool never overwrites a key.
3. Put the primary on an encrypted removable drive or a hardware token in daily use; put the backup in a different physical place (safe, sealed copy) and never use it for routine releases. Whether a given hardware token supports Ed25519 signing **[verify]**; `tools/bundle` reads a PKCS#8 PEM or hex key file, so an unverified token means an encrypted file.
4. Copy the two public keys (hex) into `internal/datasync/config.json` as `primary_key` and `backup_key`, set `base_url`, commit, and ship that binary before any bundle is published.
5. Sign a test bundle, run `bundle verify` with each public key, and run `encrypp-inv data import` against a build that embeds them. Record the key fingerprints (the public hex) in the release notes.
6. Decide who holds each key and write it down outside the repo (open question for the maintainer).

## Release procedure

1. `go run . knowledge check` and `go test ./...` pass; `go run . knowledge lock` was run after the last data edit.
2. Pick the next version (strictly greater than the last published one), for example `2026.12.2`.
3. On the signing machine: `bundle build -data data/knowledge -out dist -version 2026.12.2 -key /secure/primary.pem -valid-days 90 -summary "..."` (add `-severity critical` and `-min-tool` where they apply; `-backup-key` signs with both).
4. `bundle verify -manifest dist/manifest.json -bundle dist/knowledge-2026.12.2.json -pub <primary hex> -data data/knowledge` also rebuilds the bundle from the tree and compares bytes. Anyone can repeat this from the public repository, since the bundle depends only on the file contents.
5. Upload the bundle, then the manifest, to every host.

## Publishing a release

Two distribution channels use the same manifest/bundle format (`deploy/download-host/`):

- **`core`**: the public subset exported by `go run ./tools/bundle export-public --tiers tools/bundle/tiers/public.json --out dist/public-knowledge`.
- **`full`**: the complete knowledge base in `data/knowledge/`.

> **OPEN DECISION:** Who may download the `full` channel (open to everyone, or gated behind a token) is an open decision for the project owner. No access control is implemented; update checks remain a plain `GET` with no user or tool identifiers (`PRIVACY.md`).

To publish a release for a channel (`core` or `full`):

1. **Validate and export:** run `go run . knowledge check` and `go test ./...`. For `core`, run `bundle export-public`.
2. **Build and sign offline:** on the offline signing machine, run `bundle build -data <dir> -out dist/<channel> -version <V> -key /secure/primary.pem -summary "..."` (strictly greater `<V>` than the last published release).
3. **Verify:** run `bundle verify -manifest dist/<channel>/manifest.json -bundle dist/<channel>/knowledge-<V>.json -pub <primary hex> -data <dir>` to confirm signature, hash, and byte-reproducibility.
4. **Upload:** upload `knowledge-<V>.json` first, then `manifest.json` last, to the channel's static host (`deploy/download-host/README.md`).
5. **Rollback:** because client version checks strictly reject older versions (`ErrRollback`), rolling back a published release means publishing a newer version number `<V+1>` built from the previous good data tree (or users running `encrypp-inv data rollback` locally to return to their previous cached version).

## App updates (the program itself)

```mermaid
flowchart TD
  ST[App starts] --> CK[Background check of release.json, 4 s limit]
  CK -->|offline, bad signature, expired, not newer| RUN[Start as usual]
  CK -->|newer and valid| REQ{required?}
  REQ -- no --> OPT[Offer the update, can be put off]
  REQ -- yes --> UP[Update required page: Update now or Quit]
  UP --> DL[Download archive, check size and SHA-256]
  DL -->|ok| SW[Swap files, keep .old, restart]
  DL -->|error| FB[Show reason, nothing changed]
```

The interactive app (`encrypp`) updates itself. It is separate from the knowledge data above but uses the same keys and the same envelope format.

- **What is published:** `release.json` at the root of the download host, signed by `tools/release -key <primary.pem> -backup-key <backup.pem>` with its own signing context (`encrypp app release v1`), so a data-manifest signature is never valid for it. It holds the version, `required`, a one-line summary and, for each platform, the archive name, SHA-256 and size. The archives are the same `encrypp_<os>_<arch>.zip|tar.gz` the installers use.
- **Check:** every start, in the background, with a 4 second limit. It downloads `release.json` (a plain GET, generic client name, nothing else) and verifies in order: envelope, signature from an embedded key, payload, issue and expiry time, and that the version is newer than the running one. Any failure (offline, bad signature, expired) is silent and the app starts as usual.
- **Forced update:** when a newer release has `required: true` (the default; `-optional` makes it skippable), the app opens on a full-screen "Update required" page with `Update now` and `Quit`. A running scan is never interrupted; the page appears when it ends.
- **Install:** the archive must have exactly the signed size and SHA-256. Only the files named `encrypp` and `encrypp-inv` (with `.exe` on Windows) are taken from it, whatever folders it claims. Each new file is written beside the old one, the old one is renamed `<name>.old`, the new one takes its name; on any error everything is put back. Renaming works while a program runs (Windows does not allow overwriting or deleting it), so the app replaces itself, then starts the new version in the same terminal. The `.old` files are deleted at the next start (Windows keeps the running one locked until it exits).
- **If it fails** (no write permission, disk full, connection lost) the page shows the reason with `Try again` and `Continue without updating`; nothing was changed.
- **Not covered:** development builds (no release version) never update; `ENCRYP_NO_UPDATE_CHECK=1` switches the check off; `ENCRYP_APP_URL` points it at a mirror (the signature still decides). Versions released before this feature cannot ask for an update, because the code is not in them: those users update once by running the installer again.
- **`release.json` expires** (90 days by default, `-valid-days`): publish a release or re-run `tools/release -key` before then, otherwise clients stop seeing updates (they never lose the app).
- Command line: `encrypp --version`, `encrypp --update` (check and install without the screen).

### How the app update may grow

The update path must keep working for apps that are already installed, so the format is built to be extended, not changed:

- **Tolerant reader.** `selfupdate.Verify` ignores fields and platforms it does not know. A later release may add a field (a notes URL, a rollout hint) or a platform (`linux/riscv64`) and older apps still update.
- **Fixed for ever:** `format: 1`, the signing context `encrypp app release v1`, the file name `release.json`, and the keys' ability to sign it. Apps in the field verify with these. A new kind of signed file gets its own context (`datasync.SignDocument`), never a changed one.
- **Compatibility rule.** 0.4.0 apps are strict about unknown fields; apps newer than 0.4.0 ignore them. So until every app that must still update is newer than 0.4.0, a release's `release.json` keeps exactly the 0.4.0 fields, and archive names stay `encrypp_<os>_<arch>.zip|tar.gz`. The test `TestAReleaseThatWasPublishedStillReads` keeps the real 0.4.0 file and fails if a code change could no longer read it.
- **Add a program:** list it in `programs` (it must start with `encrypp`, and `encrypp` itself must be listed). Apps newer than 0.4.0 install every listed program beside the app; the default list is `encrypp` and `encrypp-inv`.
- **Add a platform:** add its archive to `tools/release` targets; older apps skip an archive they do not know.
- **Channels (beta, stable):** another folder on the host with its own `release.json`, selected with `ENCRYP_APP_URL` or a new `app_url` in `internal/datasync/config.json`. No format change is needed.
- **Rotate keys:** sign `release.json` with the backup key and ship the new public key list inside a release; the app trusts every embedded key (`primary_key`, `backup_key`).
- **After an update:** the new version starts as a new process, so it migrates its own settings; the updater never edits user data.

## Expiry policy

- Default validity 90 days (`-valid-days`). The client refuses a manifest that claims more than 400 days, so a signer mistake cannot switch freeze protection off.
- Re-sign at least every 30 days even when the data did not change: publish a new version number with the same content. A stale mirror then stops offering updates by itself instead of serving old data forever.
- An expired manifest never takes data away: it only blocks installing that manifest.

## Rotation and compromise

- **Routine rotation:** generate a new primary offline, ship a binary that embeds the new primary and the existing backup, and keep dual-signing manifests (`-key old.pem -backup-key new.pem` with the matching labels) until old binaries are rare. Old binaries verify with the old key, new ones with either.
- **Primary compromised:** sign with the backup key (every binary already embeds it), ship a binary that drops the compromised key and adds a fresh backup, and stop signing with the old primary. Binaries that still embed the old primary stay exposed until they upgrade; the 90 day expiry bounds how long a leaked-key manifest can be replayed.
- **Both compromised:** only a new binary release can change the trust roots. This design deliberately has no remote key change.
- Embedded keys change only with a binary release, never through the data channel.

## Environment variables and flags

| Name | Effect |
|---|---|
| `--offline`, `ENCRYP_OFFLINE` | no network request at all; `data update` is refused, the notice is off |
| `ENCRYP_NO_UPDATE_CHECK`, `NO_UPDATE_NOTIFIER`, `DO_NOT_TRACK` | any non-empty value turns the update notice off |
| `ENCRYP_DATA_URL` | base URL override (https, or http on loopback) |
| `ENCRYP_DATA_EXTRA_KEYS` | additional trusted public keys, hex, comma separated |
| `ENCRYP_CACHE_DIR`, `ENCRYP_CONFIG_DIR` | move the cache and the settings file |

## Limits of this design

- It protects integrity and freshness of data, not the privacy of the request (see above).
- It trusts the maintainer's keys and the binary that embeds them. TUF and sigstore were judged heavier than needed for one signer and one small data set.
- Nothing here proves the content is correct. The data's own review process (sources, `review_by`, the `verify` flag) is separate.
