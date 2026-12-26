#!/bin/bash
# Loads the secrets from /run/secrets into environment variables. The container start-up
# and any shell opened with `docker compose exec` both use it, so they see the same settings.
secret() { [ -f "/run/secrets/$1" ] && tr -d '\r\n' < "/run/secrets/$1" || true; }
export ENCRYP_SIGNING_KEY=/run/secrets/signing_primary
[ -s /run/secrets/signing_backup ] && export ENCRYP_SIGNING_BACKUP_KEY=/run/secrets/signing_backup
export CLOUDFLARE_API_TOKEN="$(secret cloudflare_api_token)"
export DISCORD_WEBHOOK_URL="$(secret discord_releases_webhook)"
export DISCORD_ALERTS_WEBHOOK_URL="$(secret discord_alerts_webhook)"
export PUBLISH_HEARTBEAT_URL="$(secret heartbeat_url)"
if [ -s /run/secrets/public_repo_key ]; then
  # ssh refuses a key file other users can read, so use a private copy
  install -m 600 /run/secrets/public_repo_key /tmp/public_repo_key
  export PUBLIC_REPO_KEY=/tmp/public_repo_key
fi
true
