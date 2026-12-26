#!/bin/bash
# Starts the build server: loads secrets from files, starts the daily checks that talk to
# Discord, then connects the GitHub runner and waits for approved release jobs.
set -euo pipefail

# Secrets are files mounted at /run/secrets, never environment values in the compose file.
secret() { [ -f "/run/secrets/$1" ] && tr -d '\r\n' < "/run/secrets/$1" || true; }
. /opt/secrets.sh

git config --global --add safe.directory "*"   # the mounted source belongs to another user
mkdir -p /state/runner
# Rehearsal: a local path as the public repository means a stand-in bare repository.
case "${PUBLIC_REPO_URL:-}" in /*) [ -d "$PUBLIC_REPO_URL" ] || git init -q --bare --initial-branch=main "$PUBLIC_REPO_URL" ;; esac

# In the rehearsal the source is mounted; the program is built once from it. On the real
# server the release job builds it from its own checkout instead.
if [ -d /work/repo ]; then
  (cd /work/repo && go build -o /state/publish ./tools/publish)
fi

# Daily check: expiry dates, live files, heartbeat; a problem goes to the alerts channel in Discord.
# On Mondays it also posts a short summary (what is live, the last runs with their times) to the releases channel.
# It waits until the program exists (the release job builds it).
( while true; do
    if [ -x /state/publish ]; then
      if [ "$(date +%u)" = 1 ]; then /state/publish status -notify -summary || true; else /state/publish status -notify || true; fi
    fi
    sleep 86400
  done ) &

# The GitHub runner registers once with a one-time token, and keeps its login in the state volume.
cd /opt/runner
files=(.runner .credentials .credentials_rsaparams)
for f in "${files[@]}"; do [ -f "/state/runner/$f" ] && ln -sf "/state/runner/$f" "/opt/runner/$f"; done
if [ ! -f /state/runner/.runner ]; then
  token="$(secret runner_token)"
  if [ -z "${RUNNER_URL:-}" ] || [ -z "$token" ]; then
    echo "No RUNNER_URL or runner_token: not connected. See deploy/build-server/README.md"
    exec sleep infinity
  fi
  ./config.sh --unattended --url "$RUNNER_URL" --token "$token" \
    --name "${RUNNER_NAME:-encrypp-build}" --labels "${RUNNER_LABEL:-encrypp-build}" --replace
  for f in "${files[@]}"; do mv "/opt/runner/$f" "/state/runner/$f"; ln -s "/state/runner/$f" "/opt/runner/$f"; done
fi
exec ./run.sh
