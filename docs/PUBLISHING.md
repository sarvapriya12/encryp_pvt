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
| `publish static -into docs -from <folder> -version V -summary "..."` | publish any folder of files under `<address>/docs/`, checked by SHA-256 only (see Modular design) |
| `publish adopt -from <folder>` | seed the server with the files that are live now |
| `publish notify-test` | send a test message to the Discord channels that are set up, to prove the connection |
| `publish export -version V` | push the clean source and tag to the public repository; `-dry-run -keep <folder>` to inspect |

## Settings (environment variables)

| Name | Meaning |
|---|---|
| `PUBLISH_BASE_URL` | the public address, `https://oss.encrypp.com` |
| `PUBLISH_PROJECT` | the Cloudflare Pages project name |
| `PUBLISH_DEPLOYER` | where the files go: `pages` (default), `worker` or `dir`; see Modular design for the settings of each |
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

## Modular design

Everything that can change is behind one small seam. Adding one means one file and one line in a switch; the rest of `publish` and the workflow stay as they are.

```mermaid
flowchart LR
  subgraph host["build host: any runner with the label"]
    W[release workflow] --> K{release kind}
    K -->|app| A[tools/release: archives, release.json]
    K -->|data| D[tools/bundle: signed data]
    K -->|static| S[folder + SHA256SUMS]
    A --> V[verify the staged folder]
    D --> V
    S --> V
    V --> DP{deployer}
  end
  DP -->|pages| P[Cloudflare Pages]
  DP -->|worker| WK[Worker with static assets, deploy/edge]
  DP -->|dir| F[a folder or web root]
  DP --> L[live check] --> U[update test] --> R[rollback copy] --> N[Discord] --> X[export to the public repository, last]
```

| What | Today | How to change it | Where |
|---|---|---|---|
| Release kind (what a release is) | `app`, `data`, `static` | a kind is: build into the staging folder, verify that folder, check it live; add a command in the style of `static.go` | `tools/publish/site.go`, `static.go` |
| Deployer (where files go) | `pages` | set `PUBLISH_DEPLOYER`; new host = a type with `name`, `check`, `deploy` | `tools/publish/deploy.go` |
| Build host | the Oracle/Docker container | register a runner with a new label, set the variable `BUILD_RUNNER`; the handoff package stays valid | `.github/workflows`, `deploy/build-server` |
| Notifier | Discord via `curl` | the `notify` function is the only sender | `tools/publish/notify.go` |
| Store (rollback copy) | folders under `PUBLISH_STATE` | `snapshots`, `copyTree` | `tools/publish/site.go` |
| Exporter (public repository) | git over SSH deploy key | the `export` command, run after the release in the workflow | `tools/publish/export.go` |

**The contracts** (what must stay true when something is swapped):
1. *File layout.* The site is a folder: `release.json`, `SHA256SUMS`, `install.sh`, `install.ps1`, the archives, `data/manifest.json` and `data/knowledge-*.json`, plus any `static` folders. Nothing else needs to know where the folder is hosted.
2. *Public address.* `PUBLISH_BASE_URL` (a host, or a host with a path such as `https://encrypp.com/oss`). It is baked into the installers and into the app (`internal/datasync/config.json`), so it changes only with a new app release; keep the old address serving the same files so installed apps can still update.
3. *Order.* Verify, then deploy, then live check, then update test, then save the rollback copy, then (in the workflow) export. `ship` refuses to deploy a folder that did not pass verification. A deployer that is not atomic writes `release.json`, `manifest.json` and `SHA256SUMS` last.

**Deployers and the token each needs**

| `PUBLISH_DEPLOYER` | Settings | Least permission |
|---|---|---|
| `pages` | `PUBLISH_PROJECT` | Account, Cloudflare Pages: Edit |
| `worker` | `PUBLISH_WORKER_NAME` (default: the project), `PUBLISH_ZONE`, optional `PUBLISH_WORKER_ROUTES` (comma separated; default derived from the address, for `https://encrypp.com/oss`: `encrypp.com/oss/*`), optional `PUBLISH_WORKER_STRIP_PREFIX` (default: the path of the address) | Account, Workers Scripts: Edit; Zone (only the one zone), Workers Routes: Edit |
| `dir` | `PUBLISH_DEPLOY_DIR` | none (a local folder) |

The `worker` deployer fills `deploy/edge/wrangler.toml` and runs `wrangler deploy`. The Worker serves a file when the site has it and passes every other request on to the website, so `encrypp.com/oss` (the page) keeps working while `encrypp.com/oss/release.json` is a file. Test it first on a spare name and a spare route; it has not been deployed yet. Run `node deploy/edge/test.mjs` for its routing and cache rules. While `oss.encrypp.com` is still a Pages custom domain, a route on it passes unknown paths to Pages; once Pages is retired, serve that host from the Worker as a custom domain instead.

**Static kind.** `publish static -into docs -from ./folder -version 2027.1 -summary "..."` copies the folder to `<address>/docs/`, writes `SHA256SUMS` if the folder has none, refuses unlisted, missing, changed or empty files, deploys with the same steps as a release and downloads every file from the public address to compare. Names are plain (`A-Za-z0-9._-`), files are 1 byte to 128 MiB. It is always signed (`SHA256SUMS.sig`): like every `publish` command it needs `ENCRYP_SIGNING_KEY` (the commit checks stop without it), and the live check downloads the signature too.

## Trust and hygiene

What lets a stranger trust a download, and what keeps the repository clean. All of it is product-neutral: another product reuses it by changing names, not code.

```mermaid
flowchart LR
  B[build host] -->|signs| S[SHA256SUMS + SHA256SUMS.sig]
  S --> H[(download host)]
  I[install.sh / install.ps1] -->|downloads| H
  I -->|ssh-keygen -Y verify, key list baked into the installer| OK{signed by the release key?}
  OK -->|yes| C[check the archive against SHA256SUMS, install]
  OK -->|no| X[stop, nothing installed]
  R[README on GitHub: key fingerprints, second install command] -.off-host root of trust.-> I
```

| Layer | What it protects against | What it does not |
|---|---|---|
| `SHA256SUMS.sig` (SSH signature, Ed25519) made by the release tool for any kind (app, data, static); the installers verify it with `ssh-keygen -Y verify` | a download host or CDN that serves changed archives or a changed checksum list | a host that also replaces the installer itself; a plain `curl https://host/install.sh | sh` still trusts TLS and the host for the script |
| Key fingerprints and a second install command in the public repository README | the host-serves-the-installer gap, because the reader gets the key from GitHub, not from the host | readers who never look |
| Signed `release.json` (the installed app checks it with keys inside the binary) | a bad update after the first install | the first install |
| `publish` refuses a folder whose `SHA256SUMS.sig` is missing or does not verify, and installers without a signer list | a release built without a key | a stolen signing key |

**Policy in the installers.** If `ssh-keygen` is present, a missing or wrong signature stops the install (fail closed). If it is absent the installer says so and continues; `ENCRYP_REQUIRE_SIGNATURE=1` makes that a failure too (use it in CI). The signer list (public keys of the primary and backup key, one line each, joined with `|`) is written into the installers by `tools/release` from the key files; nothing secret is in it. The block at the top of each installer (`PRODUCT`, `ARCHIVE_PREFIX`, `BINARIES`, `SIGN_NAMESPACE`, `SIGNERS`) is the only part another product changes. The namespace keeps a signature made for one product from being accepted for another.

**Not verified yet:** `ssh-keygen -Y verify` on macOS (the macOS CI job will show it), and the bash installer test is skipped on Windows (it runs on Linux and macOS).

**Hygiene gates** (all in CI or in `publish`, none touch the program itself):
- Tools are pinned: `govulncheck` by one version variable, GitHub actions by commit; Dependabot proposes updates.
- A secret scan (`.gitleaks.toml`, narrow allowlists for test fixtures and the public keys; `.github/secret_scanning.yml`) with a canary check that proves a real-looking token outside `tests/` still fails.
- A release gate (`tools/publish/gate.go`, patterns in one data file) refuses a release whose shipped files still contain placeholders such as `.invalid` or `OWNER/REPO`.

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
4. **Runner**: register the build server's runner in this repository only, with the label `encrypp-build`. To move builds to another host, register a runner there with a new label and set the repository variable `BUILD_RUNNER` to it (Settings, Secrets and variables, Actions, Variables); without the variable the label is `encrypp-build`.
5. Developers work on feature branches (`feature/...`). Nothing runs on the build server for them; the normal tests run on GitHub's machines. A merge to `main` runs tests only; a tag on `main` is the release.

## Handing the build server to an operator

The server (`deploy/build-server`) can be run by someone else on an Oracle machine. The owner prepares a folder with everything, including the secrets, and the operator runs one script.

```mermaid
flowchart TD
  O1[Owner: stop the old container and delete the old runner on GitHub] --> O2[Owner: send the encrypted zip, password by another route]
  O2 --> O3[Operator: unzip, then asks for a runner token]
  O3 --> O4[Owner: makes a fresh runner token and sends it]
  O4 --> O5[Operator: saves it in secrets/runner_token and runs bash setup.sh]
  O5 --> O6[Owner: checks the runner is online on GitHub]
  O6 --> O7[Owner: pushes a test tag and watches Discord]
```

**Owner steps**
1. Prepare the folder `oracle-handoff/` in the repository root (it is git-ignored, it holds secrets): `GUIDE.md`, `setup.sh`, `bin/` (the publishing program for Intel and ARM, built with `GOOS=linux CGO_ENABLED=0 go build ./tools/publish`), and `build-server/` with the compose file without the source mount, `.env` and `secrets/`.
2. Leave `signing_backup.pem` empty. The backup key stays offline with the owner.
3. Stop the old container (`docker compose down`, never `-v`) and delete the old runner in GitHub: Settings, Actions, Runners.
4. Zip the folder and encrypt it: `openssl enc -aes-256-cbc -pbkdf2 -salt -in oracle-handoff.zip -out oracle-handoff.zip.enc`. Send the password by another route.
5. When the operator is ready, make a runner token: `gh api -X POST repos/encrypp/encryppScannerPrivate/actions/runners/registration-token --jq .token` (valid one hour, works once) and send it.
6. After `setup.sh` finishes, check the runner is online at https://github.com/encrypp/encryppScannerPrivate/settings/actions/runners and push a test tag.
7. If the operator leaves or the machine is lost: delete the Cloudflare token and the deploy key, and rotate the signing key (see `DISTRIBUTION.md`, "Rotation and compromise").
