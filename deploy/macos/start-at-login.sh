#!/usr/bin/env bash
# Starts the Totem hub when you log in to this Mac, and keeps it running.
#
#   deploy/macos/start-at-login.sh            # set it up, or update it after reinstalling totemd
#   deploy/macos/start-at-login.sh --remove   # stop the hub and stop starting it at login
#
# What it does, and nothing else:
#   - writes ~/Library/LaunchAgents/com.github.anomalyco.totem.plist, a launchd agent that runs
#     totemd as you, at every login, and starts it again if it stops by mistake
#   - loads the agent, so the hub starts now
#   - sends the hub's messages to ~/Library/Logs/totem/totemd.log
#
# It needs no sudo. The hub keeps its configuration and data where totemd always does
# (~/.config/totem and ~/.local/share/totem); --remove leaves them, so setting it up again picks
# up where you left off. Use another binary with TOTEM_BIN=/path/to/totemd.
set -euo pipefail

label=com.github.anomalyco.totem
agents_dir=$HOME/Library/LaunchAgents
plist=$agents_dir/$label.plist
log_dir=$HOME/Library/Logs/totem
log=$log_dir/totemd.log
domain=gui/$(id -u)

fail() {
    echo "start-at-login.sh: $*" >&2
    exit 1
}

remove=false
case ${1:-} in
    "") ;;
    --remove) remove=true ;;
    *)
        echo "usage: deploy/macos/start-at-login.sh [--remove]" >&2
        exit 2
        ;;
esac

command -v launchctl >/dev/null 2>&1 || fail "launchctl was not found; this script is for macOS. On Linux, see docs/install-systemd.md"

# Unload the agent if it is loaded, so the hub it runs stops.
if agent_info=$(launchctl print "$domain/$label" 2>/dev/null); then
    old_pid=$(printf '%s\n' "$agent_info" | awk -F'= ' '/^[[:space:]]*pid = [0-9]+$/ { print $2; exit }')
    launchctl bootout "$domain/$label" 2>/dev/null || true
    # launchctl bootout returns asynchronously before totemd finishes exiting.
    for ((i = 0; i < 50; i++)); do
        if [[ -n ${old_pid:-} ]]; then
            kill -0 "$old_pid" 2>/dev/null || break
        else
            pgrep -x totemd >/dev/null 2>&1 || break
        fi
        sleep 0.2
    done
    echo "Stopped the hub started at login"
fi

if $remove; then
    rm -f "$plist"
    echo "Removed $plist; the hub no longer starts at login"
    echo "Your configuration and data are kept; the log stays in $log"
    exit 0
fi

bin=${TOTEM_BIN:-$(command -v totemd || true)}
[[ -n $bin && -x $bin ]] || fail "totemd was not found. Install it first: cargo install --locked --path crates/totem-daemon"
case $bin in
    /*) ;;
    *) bin=$PWD/$bin ;;
esac

if running=$(pgrep -x totemd 2>/dev/null); then
    fail "a hub is already running (process $(echo "$running" | tr '\n' ' ' | sed 's/ $//')). Stop it first with: pkill -x totemd"
fi

# The plist is XML: escape the three characters that would break it.
xml() {
    local value=${1//&/&amp;}
    value=${value//</&lt;}
    printf '%s' "${value//>/&gt;}"
}

mkdir -p "$agents_dir" "$log_dir"
cat > "$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$label</string>
    <key>ProgramArguments</key>
    <array>
        <string>$(xml "$bin")</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$(xml "$HOME")</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardOutPath</key>
    <string>$(xml "$log")</string>
    <key>StandardErrorPath</key>
    <string>$(xml "$log")</string>
</dict>
</plist>
EOF
chmod 0644 "$plist"
echo "Wrote $plist"

launchctl bootstrap "$domain" "$plist" || fail "launchd did not load $plist; see the message above"
echo "The hub starts now and at every login. Its messages go to $log"
echo "Check it with: totem status"
