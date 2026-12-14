#!/usr/bin/env bash
# Installs the Wrath hub as a systemd service on Linux.
#
# Works from either an unpacked release archive (bin/ and share/wrath/ui/) or a source
# checkout built with:
#   cargo build --release --locked -p wrath-daemon -p wrath-cli -p wrath-mcp
#   apps/wrath-ui/web/build.sh
# Then install:
#   sudo deploy/install.sh
#
# What it does, and nothing else:
#   - creates the system user and group "wrath" if they do not exist
#   - installs wrathd, wrath, and wrath-mcp (when present) to /usr/local/bin
#   - installs the web app to /usr/local/share/wrath/ui (skipped when it was not built)
#   - writes /etc/wrath/wrath.toml from deploy/systemd/wrath.toml, unless one exists
#   - installs /etc/systemd/system/wrath.service, then enables and starts it
#
# Running it again upgrades the binaries and the web app and keeps your configuration and
# data. Override the source folders with WRATH_BIN_DIR and WRATH_UI_DIR.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [[ -n ${WRATH_BIN_DIR:-} ]]; then
    bin_dir=$WRATH_BIN_DIR
elif [[ -x $repo/bin/wrathd ]]; then
    bin_dir=$repo/bin
else
    bin_dir=$repo/target/release
fi
if [[ -n ${WRATH_UI_DIR:-} ]]; then
    ui_src=$WRATH_UI_DIR
elif [[ -f $repo/share/wrath/ui/index.html ]]; then
    ui_src=$repo/share/wrath/ui
else
    ui_src=$repo/apps/wrath-ui/dist
fi
prefix=/usr/local
config_dir=/etc/wrath
data_dir=/var/lib/wrath
unit=/etc/systemd/system/wrath.service

fail() {
    echo "install.sh: $*" >&2
    exit 1
}

[[ $(id -u) -eq 0 ]] || fail "run it as root: sudo deploy/install.sh"
command -v systemctl >/dev/null 2>&1 || fail "this system does not use systemd; see docs/install-docker.md instead"
[[ -x $bin_dir/wrathd ]] || fail "no hub binary at $bin_dir/wrathd. Build it first: cargo build --release --locked -p wrath-daemon -p wrath-cli"

if ! getent group wrath >/dev/null; then
    groupadd --system wrath
    echo "Created group wrath"
fi
if ! id -u wrath >/dev/null 2>&1; then
    useradd --system --gid wrath --home-dir "$data_dir" --no-create-home \
        --shell /usr/sbin/nologin wrath
    echo "Created user wrath"
fi

install -d -o root -g wrath -m 0750 "$config_dir"
install -d -o wrath -g wrath -m 0700 "$data_dir"

install -m 0755 "$bin_dir/wrathd" "$prefix/bin/wrathd"
echo "Installed $prefix/bin/wrathd"
if [[ -x $bin_dir/wrath ]]; then
    install -m 0755 "$bin_dir/wrath" "$prefix/bin/wrath"
    echo "Installed $prefix/bin/wrath"
fi
if [[ -x $bin_dir/wrath-mcp ]]; then
    install -m 0755 "$bin_dir/wrath-mcp" "$prefix/bin/wrath-mcp"
    echo "Installed $prefix/bin/wrath-mcp"
fi

ui_dest=$prefix/share/wrath/ui
if [[ -f $ui_src/index.html ]]; then
    rm -rf "$ui_dest"
    install -d -m 0755 "$ui_dest"
    cp -R "$ui_src"/. "$ui_dest"/
    chmod -R u=rwX,go=rX "$ui_dest"
    echo "Installed the web app in $ui_dest"
else
    echo "No web app at $ui_src, so the hub will show a page explaining how to add it."
    echo "  Build it with apps/wrath-ui/web/build.sh, then run this script again."
fi

if [[ -e $config_dir/wrath.toml ]]; then
    echo "Kept your configuration in $config_dir/wrath.toml"
else
    install -m 0640 -o root -g wrath "$repo/deploy/systemd/wrath.toml" "$config_dir/wrath.toml"
    echo "Wrote $config_dir/wrath.toml"
fi

install -m 0644 "$repo/deploy/systemd/wrath.service" "$unit"
echo "Installed $unit"

if ! runuser -u wrath -- "$prefix/bin/wrathd" check --config "$config_dir/wrath.toml"; then
    fail "the configuration has a problem (shown above). Fix $config_dir/wrath.toml, then run this script again"
fi

systemctl daemon-reload
systemctl enable wrath.service
systemctl restart wrath.service
echo
echo "Wrath is installed and running."
echo "  Status    systemctl status wrath"
echo "  Logs      journalctl -u wrath -f"
echo "  Sign in   sudo -u wrath wrathd token --config $config_dir/wrath.toml"
