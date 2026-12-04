#!/usr/bin/env bash
# Runs the web app against a real hub and walks through adding, changing, turning off and
# removing integrations, then adding a room, moving a device into it, renaming and removing
# it, in headless Chrome, saving a screenshot of every step. On a hub without the room routes
# the rooms steps are skipped with a message saying so.
#
# Usage: apps/totem-ui/web/real-hub-check.sh [screenshot-folder]
#
#   screenshot-folder  defaults to apps/totem-ui/target/real-hub-check
#   CHROME=<binary>    Chrome, Chromium or chrome-headless-shell (found on its own if unset)
#   SKIP_BUILD=1       reuse target/debug/totemd and the last web build in target/real-hub-web
#
# Each run starts a new totemd in a fresh temporary HOME on a free port, signs in with the
# hub's own access token, and removes everything again when it ends. Needs Node 22 or later.
# check/real-hub.mjs and check/approvals.mjs hold the steps and what each one checks.
set -euo pipefail

ui_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
repo=$(cd "$ui_dir/../.." && pwd)
out=${1:-$ui_dir/target/real-hub-check}
web=$ui_dir/target/real-hub-web

find_chrome() {
    if [[ -n ${CHROME:-} ]]; then echo "$CHROME"; return; fi
    local found
    found=$(ls -d "$HOME"/Library/Caches/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell \
        "$HOME"/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell 2>/dev/null | sort | tail -n 1 || true)
    if [[ -n $found ]]; then echo "$found"; return; fi
    for candidate in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
        "$(command -v chromium 2>/dev/null || true)" "$(command -v google-chrome 2>/dev/null || true)"; do
        if [[ -n $candidate && -x $candidate ]]; then echo "$candidate"; return; fi
    done
}
chrome=$(find_chrome)
if [[ -z $chrome ]]; then
    echo "No Chrome found. Set CHROME to a Chrome, Chromium or chrome-headless-shell binary." >&2
    exit 2
fi
if ! node -e 'process.exit(typeof WebSocket === "function" ? 0 : 1)' 2>/dev/null; then
    echo "The check needs Node 22 or later (for its built-in WebSocket)." >&2
    exit 2
fi

if [[ -z ${SKIP_BUILD:-} ]]; then
    (cd "$repo" && cargo build -p totem-daemon)
    "$ui_dir/web/build.sh" "$web"
fi
totemd=$(cd "$repo" && cargo metadata --format-version 1 --no-deps 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/totemd
if [[ ! -x $totemd || ! -f $web/index.html ]]; then
    echo "Build first: run without SKIP_BUILD." >&2
    exit 2
fi

home=$(mktemp -d "${TMPDIR:-/tmp}/totem-real-hub.XXXXXX")
hub_pid=
cleanup() {
    if [[ -n $hub_pid ]]; then kill "$hub_pid" 2>/dev/null || true; wait "$hub_pid" 2>/dev/null || true; fi
    rm -rf "$home"
}
trap cleanup EXIT

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
config=$home/totem.toml
HOME=$home "$totemd" init --output "$config" --data-dir "$home/data" >/dev/null
# The hub serves this build of the web app, on a port nothing else uses.
python3 - "$config" "$port" "$web" <<'EOF'
import sys
path, port, web = sys.argv[1:]
text = open(path).read()
text = text.replace('bind_addr = "127.0.0.1:8787"', f'bind_addr = "127.0.0.1:{port}"', 1)
text = text.replace('# ui_dir = ', f'ui_dir = "{web}"\n# ui_dir = ', 1)
open(path, "w").write(text)
EOF

HOME=$home "$totemd" --config "$config" >"$home/hub.log" 2>&1 &
hub_pid=$!
base=http://127.0.0.1:$port
for _ in $(seq 1 100); do
    if curl -fsS "$base/v1/hub" >/dev/null 2>&1; then break; fi
    if ! kill -0 "$hub_pid" 2>/dev/null; then cat "$home/hub.log" >&2; exit 1; fi
    sleep 0.2
done
curl -fsS "$base/v1/hub" >/dev/null || { echo "The hub did not start:" >&2; cat "$home/hub.log" >&2; exit 1; }

mkdir -p "$out"
rm -f "$out"/*.png
status=0
CHROME=$chrome node "$ui_dir/web/check/real-hub.mjs" "$base" "$home/data/access-token" "$out" || status=$?
if [[ $status -ne 0 ]]; then
    echo "Hub log:" >&2
    tail -n 40 "$home/hub.log" >&2
    exit $status
fi
# A fresh hub has no device a member's request would need approval for, so the approval
# step plays the hub (see check/approvals.mjs) against the same build of the app.
CHROME=$chrome node "$ui_dir/web/check/approvals.mjs" "$web" "$out"
