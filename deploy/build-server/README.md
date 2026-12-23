# Build server

The container that builds, signs and publishes releases. Today it runs in Docker on a PC (a rehearsal with throwaway keys); later the same image runs on the Oracle server, and only the secrets and the project name change.

- It **calls out** to GitHub (the runner), Cloudflare and Discord. Nothing calls in, and no port is published.
- Everything you need to know arrives in **Discord**: a message when a release starts, when it finishes (with how long it took) or fails (with the step), warnings when a signed file is close to expiring, and a summary every Monday with the last runs. Builds are approved, cancelled and re-run in GitHub (Actions).
- Every run also leaves a record in the state volume (`runs/`), which the Monday summary reads.

## Files

| File | What it is |
|---|---|
| `Dockerfile` | Go, Node, git, curl, Wrangler (on first use) and the GitHub runner; picks the runner for amd64 or arm64 |
| `compose.yml` | the service, its volume and its secrets |
| `entrypoint.sh` | loads the secrets, starts the daily check, registers the runner once and runs it |
| `.env.example` | copy to `.env`: addresses and names, no secrets |
| `secrets/` | one file per secret, git-ignored |

## Connect Discord (once)

Two channels, each with its own webhook. In Discord: channel settings, Integrations, Webhooks, New Webhook, Copy Webhook URL.

| Channel | Gets | File in `secrets/` |
|---|---|---|
| `#releases` | started, published, weekly summary | `discord_releases_webhook` |
| `#alerts` | failures, rollbacks, expiry warnings | `discord_alerts_webhook` |

Save each URL alone on one line. A file left empty means "not set"; with only one webhook, put it in both files. Then prove it, sending one test message to each channel:

```
docker compose up -d --force-recreate
docker compose exec buildbox bash -c '. /opt/secrets.sh; /state/publish notify-test'
```

The webhook address is a password for the channel: it is only ever in that file, never in a command line, a log or git.

## Connect it to the private repository (once)

1. In the private repository: Settings, Actions, Runners, **New self-hosted runner**, Linux. Copy the token from the line `./config.sh --url ... --token XXXXX`. It is valid for one hour.
2. Save only the token, on one line, as `secrets/runner_token`.
3. In `.env` set `RUNNER_VERSION` (a release number from https://github.com/actions/runner/releases) and keep `RUNNER_URL` as the private repository.
4. `docker compose build` and `docker compose up -d --force-recreate`.
5. The runner `encrypp-build` should show as **Idle** under Settings, Actions, Runners.
6. Empty `secrets/runner_token`: the registration is stored in the volume and the token is no longer needed.
7. Prove the link without releasing anything: merge the `runner-check` workflow into `main`, then Actions, **runner-check**, Run workflow. It also sends a test message to Discord.

The runner keeps its login in the `state` volume, so a restart reconnects without a token. After a forced restart GitHub may still hold the old connection for a minute or two; the runner says "Conflict, retrying" and then reconnects by itself. Deleting the volume means registering again.

## Secrets (files in `secrets/`)

`signing_primary.pem`, `signing_backup.pem` (rehearsal: throwaway keys), `cloudflare_api_token`, `discord_releases_webhook`, `discord_alerts_webhook`, `heartbeat_url`, `public_repo_key`, `runner_token`. An empty file means "not set". Anything the compose file lists must exist as a file.

## Everyday commands

```
docker compose up -d          start
docker compose logs -f        watch
docker compose restart        restart
docker compose down           stop (the volume and its data stay)
```

## Full rehearsal without real accounts

`compose.rehearsal.yml` adds a stand-in for Cloudflare Pages (a web server on the container's own loopback address) and a stand-in public repository (a bare git repository in the volume), so a whole tagged release can run end to end with throwaway keys:

```
docker compose -f compose.yml -f compose.rehearsal.yml up -d --force-recreate
```
Seed the stand-in site once with a folder that holds a signed site whose installers carry `http://127.0.0.1` (`docker compose cp <folder> buildbox:/tmp/seed`, then `publish adopt -from /tmp/seed` and copy the folder into `/pages`). Then push a tag higher than the seeded version.
The real server never uses this file.
