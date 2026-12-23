# Publishing

How a release reaches users. The command is `tools/publish`; it runs on the build server and reads everything from environment variables.

## Branches and release

Developers work on one branch, `feature`. A pull request merges it into `main` (merge commits only); the tests run there. A tag `vX.Y.Z` on `main` is the release.

```mermaid
flowchart LR
  F[feature branch] -->|pull request, tests| M[main]
  M -->|tag vX.Y.Z| T[release workflow on the build server]
  T --> P[publish release]
  P -->|everything passed| X[publish export]
  X --> PUB[public repository: one commit and the tag]
  P -->|a step failed| AL[Discord alert, site unchanged or put back]
```

## The flow

```mermaid
flowchart TD
  A[1 preflight] --> B[2 gates: format, vet, tests]
  B --> C[3 build and sign, six archives]
  C --> D[4 verify like a client]
  D --> E[5 deploy to Cloudflare Pages]
  E --> F{6 live check}
  F -- fails --> RB[previous deployment put back, alert]
  F -- ok --> G{7 update test}
  G -- fails --> RB
  G -- ok --> H[8 keep copy and audit record, Discord report]
  H --> I[9 export source to public repository]
```


```
tag vX.Y.Z (private repo) -> approval -> publish release -> publish export
```

1. **preflight**: the commit is part of the reviewed main branch (`PUBLISH_MAIN_REF`, default `origin/main`), clean tree, HEAD carries the tag, signing key present, the address in `internal/datasync/config.json` is the address being published to, the version is higher than the live one.
2. **gates**: `gofmt`, `go vet`, `go test`, and the protected-file checksum when the list exists.
3. **build**: `tools/release` builds six archives, the installers and the signed `release.json`.
4. **verify**: the folder is checked the way a client would: signatures against the keys baked into the app, every archive hash and size, `SHA256SUMS`, the installers carry the address, the data manifest and bundle verify, and `release.json` has exactly the fields older apps accept.
5. **deploy**: Wrangler direct upload of the whole site to the Cloudflare Pages project.
6. **live check**: the live `release.json`, `SHA256SUMS` and installers must equal what was built, all six archives must download with the signed size and hash, the live data manifest must verify. If this fails the previous deployment is put back and an alert is sent.
7. **update test**: the app that was live before this release runs its own `--update` against the new live files (in an empty home folder) and both programs must report the new version. Skipped, and logged, when the signing key is not one the apps trust (a rehearsal) or the previous version cannot update itself. If it fails, the previous deployment is put back.
8. **keep**: the deployed folder is saved (last 5), an audit record is written, a message goes to Discord.
9. **export**: the clean source and the tag are added to the public repository (no force-push).

A Pages deployment replaces the whole site, so the server keeps a copy of what is live (`<state>/site`) and a release only changes the files it owns. Seed that copy once with `publish adopt -from <folder>`.

## Commands

| Command | What it does |
|---|---|
| `publish release -version V -summary "..."` | the flow above; `-optional` lets users skip it, `-dry-run` builds and verifies only |
| `publish data -version 2027.1.1 -summary "..."` | sign and deploy new knowledge data |
| `publish status [-notify] [-summary]` | what is live and the days left on each signed file; `-notify` alerts and pings the heartbeat; `-summary` also posts the weekly summary |
| `publish rollback [-to name]` | redeploy an earlier saved deployment (apps that already updated stay on the newer version) |
| `publish adopt -from <folder>` | seed the server with the files that are live now |
| `publish notify-test` | send a test message to the Discord channels that are set up, to prove the connection |
| `publish export -version V` | push the clean source and tag to the public repository; `-dry-run -keep <folder>` to inspect |

## Settings (environment variables)

| Name | Meaning |
|---|---|
| `PUBLISH_BASE_URL` | the public address, `https://oss.encrypp.com` |
| `PUBLISH_PROJECT` | the Cloudflare Pages project name |
| `PUBLISH_STATE` | folder for logs, the live copy, saved deployments, audit records |
| `ENCRYP_SIGNING_KEY`, `ENCRYP_SIGNING_BACKUP_KEY` | paths to the signing key files |
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` | used by Wrangler; the token needs only Pages edit on one account |
| `DISCORD_WEBHOOK_URL`, `DISCORD_ALERTS_WEBHOOK_URL` | releases channel, alerts channel (optional) |
| `PUBLISH_HEARTBEAT_URL` | pinged after each good status check (optional dead-man switch) |
| `PUBLIC_REPO_URL`, `PUBLIC_REPO_KEY`, `PUBLIC_GIT_NAME`, `PUBLIC_GIT_EMAIL` | where `export` pushes, the deploy key file, the author |
| `PUBLISH_MAIN_REF` | the reviewed branch a release must come from (default `origin/main`) |
| `PUBLISH_REHEARSAL=1`, `PUBLISH_EXTRA_KEYS` | rehearsal with throwaway keys: address mismatch warns, extra public keys are trusted |

No secret is ever a flag or a file in the repository. The webhook addresses go to `curl` on stdin and are never logged.

Every `release`, `data`, `rollback` and `export` run, successful or not, leaves a record in `<state>/runs/` (command, version, commit, start, duration, result, first line of the error). Discord gets a message when a release starts and when it ends (with the time taken), warnings when a signed file is close to expiring, and a summary of the last runs every Monday; see `deploy/build-server/README.md`.

## What `export` leaves out

`.publish-exclude` lists the paths that stay private and the words that must appear nowhere in the public tree; the export stops if one is found, and also if it sees a `.pem` file or a `.env` file. The file itself and the self-hosted-runner workflow are never exported.

## Moving from the old address

Apps built before 0.6.0 have the old workers.dev address baked in and will look for updates there. So the first release that carries the new address (0.6.0) goes to **both** hosts:

1. Publish 0.6.0 to `oss.encrypp.com` with `publish release`.
2. Copy `<state>/site` to a scratch folder, replace the address in `install.sh` and `install.ps1` with the old one, and deploy that folder to the old Worker with `wrangler deploy -c wrangler.worker.toml` (the archives and `release.json` are identical on both hosts).
3. Keep the old Worker up until the old address stops being asked for; after that it can be removed.

## Rehearsal

`deploy/build-server/` is a stand-in for the real server: Docker, throwaway keys, a preview Pages project, a test Discord channel, no published ports.

## One-time settings in the private repository

These live in GitHub, not in the code.

1. **Branch protection on `main`**: require a pull request, one approval and passing tests; allow no force-push and no deletion.
2. **Environment `release`** (Settings, Environments): add the people who may approve a release as required reviewers, and under "Deployment branches and tags" allow only `main` and the tag pattern `v*`.
3. **Actions** (Settings, Actions, General): do not run workflows from outside collaborators' pull requests.
4. **Runner**: register the build server's runner in this repository only, with the label `encrypp-build`.
5. Developers work on feature branches (`feature/...`). Nothing runs on the build server for them; the normal tests run on GitHub's machines. A merge to `main` runs tests only; a tag on `main` is the release.
