#!/usr/bin/env bash
# Proves a running Totem container works, the way a person would use it:
#   - the image's own health check reports healthy
#   - GET /v1/health answers with status ok
#   - GET / serves the web app, and its wasm is served with the right type
#   - `totemd token` inside the container prints a token the hub accepts
#
# Usage: check-docker.sh <container-name>. The container must publish 127.0.0.1:8787.
set -euo pipefail

name=${1:?usage: check-docker.sh <container-name>}
base=http://127.0.0.1:8787

# The HEALTHCHECK runs every 30s after a 20s start period, so a healthy status takes at least
# one interval. Wait up to three minutes for it; stop early when the container exits.
deadline=$((SECONDS + 180))
status=starting
while ((SECONDS < deadline)); do
    status=$(docker inspect --format '{{.State.Health.Status}}' "$name")
    running=$(docker inspect --format '{{.State.Running}}' "$name")
    [[ $running == true ]] || { echo "::error::the container stopped"; exit 1; }
    [[ $status == healthy || $status == unhealthy ]] && break
    sleep 3
done
echo "health check: $status"
[[ $status == healthy ]] || { echo "::error::the container is $status, expected healthy"; exit 1; }

health=$(curl -fsS "$base/v1/health")
echo "GET /v1/health: $health"
jq -e '.status == "ok"' <<<"$health" >/dev/null

page=$(curl -fsS -D "$RUNNER_TEMP/index.headers" "$base/")
grep -qi '^content-type: text/html' "$RUNNER_TEMP/index.headers"
grep -q '<title>Totem</title>' <<<"$page"
grep -q 'app.js' <<<"$page"
echo "GET / serves the web app"
wasm_type=$(curl -fsS -o /dev/null -w '%{content_type}' "$base/app_bg.wasm")
[[ $wasm_type == application/wasm* ]] || { echo "::error::app_bg.wasm served as $wasm_type"; exit 1; }
echo "GET /app_bg.wasm: $wasm_type"

out=$(docker exec "$name" totemd token)
sed 's/[A-Za-z0-9_-]\{24,\}/<token>/g' <<<"$out"
token=$(awk '/^Access token/ { print $3 }' <<<"$out")
[[ -n $token ]] || { echo "::error::totemd token printed no token"; exit 1; }
grep -qF "#token=$token" <<<"$out" || { echo "::error::no sign-in link with the token"; exit 1; }

code=$(curl -sS -o /dev/null -w '%{http_code}' "$base/v1/integrations")
[[ $code == 401 ]] || { echo "::error::GET /v1/integrations without a token answered $code, expected 401"; exit 1; }
integrations=$(curl -fsS -H "Authorization: Bearer $token" "$base/v1/integrations")
jq -e '.integrations | type == "array"' <<<"$integrations" >/dev/null
echo "the access token from totemd token is accepted: $(jq -c '[.integrations[] | {id, state}]' <<<"$integrations")"
