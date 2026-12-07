#!/usr/bin/env bash
# Runs the web app against a real hub and walks through adding, changing, turning off and
# removing integrations, then rooms: Helpers' switches in No room, a room made from a device's
# row, renamed, a device renamed and given its own name back, a reload, the room removed, and a
# family and a guest token, then routines: one made from a sentence, renamed to a name with an
# apostrophe and an accent, the same after a reload, and a sentence the hub can't run refused
# with its reason; names in every language (Arabic, Chinese, emoji, accents, a 40-character
# name, two devices called the same) and a guest's token on every screen; and keyboard and
# screen-reader basics (names, Tab order, focus ring, Return, Space, Escape); and the app opened
# over plain http on the home network, with no WebGPU, moving to WebGL2 and sitting still when
# nothing changes; in headless Chrome, saving a screenshot of every step. The `totem` command
# runs beside the app on the same hub and has to agree with it at every rooms and routines step.
#
# Usage: apps/totem-ui/web/real-hub-check.sh [screenshot-folder]
#
#   screenshot-folder  defaults to apps/totem-ui/target/real-hub-check
#   CHROME=<binary>    Chrome, Chromium or chrome-headless-shell (found on its own if unset)
#   SKIP_BUILD=1       reuse target/debug/totemd, target/debug/totem and the last web build in
#                      target/real-hub-web
#
# Each run starts a new totemd in a fresh temporary HOME on a free port (and a second one for the
# rooms steps), signs in with the hub's own access token (family and guest tokens are minted
# with totemd access mint), and removes everything again when it ends. Needs Node 22 or later.
# check/real-hub.mjs, check/sign-in-link.mjs, check/rooms.mjs, check/routines.mjs,
# check/names.mjs (with ink.mjs), check/keyboard.mjs, check/plain-http.mjs,
# check/hub-features.mjs (with fake-shelly.mjs and hub-features.toml) and check/approvals.mjs hold
# the steps and what each one checks.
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
    (cd "$repo" && cargo build -p totem-daemon -p totem-cli)
    "$ui_dir/web/build.sh" "$web"
fi
totemd=$(cd "$repo" && cargo metadata --format-version 1 --no-deps 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/totemd
totem=$(dirname "$totemd")/totem
if [[ ! -x $totemd || ! -x $totem || ! -f $web/index.html ]]; then
    echo "Build first: run without SKIP_BUILD." >&2
    exit 2
fi

homes=()
hub_pids=()
cleanup() {
    for pid in "${hub_pids[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
    for dir in "${homes[@]}"; do rm -rf "$dir"; done
}
trap cleanup EXIT

# Starts a new totemd in a fresh temporary HOME on a free port, serving this build of the web
# app, with the settings in the file $1 (if given) added to its totem.toml, its home time zone
# set to $2 (if given) and the name $3 (if given) in its allowed_hosts. Sets home, config and base.
start_hub() {
    local extra=${1:-} zone=${2:-} host=${3:-}
    home=$(mktemp -d "${TMPDIR:-/tmp}/totem-real-hub.XXXXXX")
    homes+=("$home")
    local port
    port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
    config=$home/totem.toml
    HOME=$home "$totemd" init --output "$config" --data-dir "$home/data" >/dev/null
    python3 - "$config" "$port" "$web" <<'EOF'
import sys
path, port, web = sys.argv[1:]
text = open(path).read()
text = text.replace('bind_addr = "127.0.0.1:8787"', f'bind_addr = "127.0.0.1:{port}"', 1)
text = text.replace('# ui_dir = ', f'ui_dir = "{web}"\n# ui_dir = ', 1)
open(path, "w").write(text)
EOF
    if [[ -n $extra ]]; then cat "$extra" >>"$config"; fi
    if [[ -n $zone ]]; then
        python3 - "$config" "$zone" <<'EOF'
import sys
path, zone = sys.argv[1:]
text = open(path).read().replace("[daemon]\n", f'[daemon]\ntime_zone = "{zone}"\n', 1)
open(path, "w").write(text)
EOF
    fi
    if [[ -n $host ]]; then
        python3 - "$config" "$host" <<'EOF'
import sys
path, host = sys.argv[1:]
text = open(path).read().replace("# allowed_hosts = ", f'allowed_hosts = ["{host}"]\n# allowed_hosts = ', 1)
open(path, "w").write(text)
EOF
    fi
    HOME=$home "$totemd" --config "$config" >"$home/hub.log" 2>&1 &
    local pid=$!
    hub_pids+=("$pid")
    base=http://127.0.0.1:$port
    for _ in $(seq 1 100); do
        if curl -fsS "$base/v1/hub" >/dev/null 2>&1; then break; fi
        if ! kill -0 "$pid" 2>/dev/null; then cat "$home/hub.log" >&2; exit 1; fi
        sleep 0.2
    done
    curl -fsS "$base/v1/hub" >/dev/null || { echo "The hub did not start:" >&2; cat "$home/hub.log" >&2; exit 1; }
}

hub_failed() {
    echo "Hub log:" >&2
    tail -n 40 "$home/hub.log" >&2
    exit "$1"
}

mkdir -p "$out"
rm -f "$out"/*.png
status=0

start_hub
CHROME=$chrome node "$ui_dir/web/check/real-hub.mjs" "$base" "$home/data/access-token" "$out" || status=$?
[[ $status -eq 0 ]] || hub_failed $status

# Rooms on a hub of their own, with the `totem` command beside the app, a family member and a
# guest. (Helpers, which the rooms steps add, can't start on a hub that has already run Shelly:
# both register energy.kwh@1 with different definitions.)
start_hub
for role in family guest; do
    HOME=$home "$totemd" access mint --config "$config" --id "/principals/check-$role" --role "$role" \
        --name "Check $role" --json 2>/dev/null \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["bearer_token"])' >"$home/$role-token"
done
CHROME=$chrome TOTEM_CLI=$totem FAMILY_TOKEN_FILE=$home/family-token GUEST_TOKEN_FILE=$home/guest-token \
    CHECK_HOME=$home node "$ui_dir/web/check/rooms.mjs" "$base" "$home/data/access-token" "$out" || status=$?
[[ $status -eq 0 ]] || hub_failed $status

# Routines on a hub of their own: one in-hub switch and no Sunrise and sunset.
start_hub
CHROME=$chrome TOTEM_CLI=$totem node "$ui_dir/web/check/routines.mjs" "$base" "$home/data/access-token" "$out" || status=$?
[[ $status -eq 0 ]] || hub_failed $status

# Names in every language and a guest, then keyboard and screen-reader basics on every screen,
# on a hub of their own.
start_hub
HOME=$home "$totemd" access mint --config "$config" --id /principals/check-guest --role guest \
    --name "Check guest" --json 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["bearer_token"])' >"$home/guest-token"
CHROME=$chrome TOTEM_CLI=$totem GUEST_TOKEN_FILE=$home/guest-token CHECK_HOME=$home \
    node "$ui_dir/web/check/names.mjs" "$base" "$home/data/access-token" "$out" || status=$?
[[ $status -eq 0 ]] || hub_failed $status
CHROME=$chrome node "$ui_dir/web/check/keyboard.mjs" "$base" "$home/data/access-token" "$out" || status=$?
[[ $status -eq 0 ]] || hub_failed $status

# What the hub gained, on a hub of its own: numbers, a choice, a counter, a timer and a group in
# Helpers, the hub's alarm, a Shelly relay played by check/fake-shelly.mjs, and a home time zone
# far from this computer's; with family, guest and assistant tokens.
shelly_port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
node "$ui_dir/web/check/fake-shelly.mjs" "$shelly_port" &
hub_pids+=("$!")
features=$(mktemp "${TMPDIR:-/tmp}/totem-features.XXXXXX")
homes+=("$features")
sed "s/@SHELLY_PORT@/$shelly_port/g" "$ui_dir/web/check/hub-features.toml" >"$features"
start_hub "$features" Pacific/Kiritimati
for role in family guest agent; do
    HOME=$home "$totemd" access mint --config "$config" --id "/principals/check-$role" --role "$role" \
        --name "Check $role" --json 2>/dev/null \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["bearer_token"])' >"$home/$role-token"
done
CHROME=$chrome TOTEM_CLI=$totem CHECK_HOME=$home SHELLY_PORT=$shelly_port HOME_ZONE=Pacific/Kiritimati \
    FAMILY_TOKEN_FILE=$home/family-token GUEST_TOKEN_FILE=$home/guest-token AGENT_TOKEN_FILE=$home/agent-token \
    node "$ui_dir/web/check/hub-features.mjs" "$base" "$home/data/access-token" "$out" || status=$?
[[ $status -eq 0 ]] || hub_failed $status

# Plain http on the home network (#2), on a hub of its own that also answers to a home-network
# name: no WebGPU there, so the app has to move to WebGL2 and sit still when nothing changes.
start_hub "" "" totem.home.arpa
CHROME=$chrome node "$ui_dir/web/check/plain-http.mjs" "$base" "$home/data/access-token" "$out" || status=$?
[[ $status -eq 0 ]] || hub_failed $status

# A fresh hub has no device a member's request would need approval for, so the approval
# step plays the hub (see check/approvals.mjs) against the same build of the app.
CHROME=$chrome node "$ui_dir/web/check/approvals.mjs" "$web" "$out"
