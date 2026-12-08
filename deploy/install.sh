#!/usr/bin/env bash
# Installs the Totem hub as a systemd service on Linux.
#
# Works from either an unpacked release archive (bin/ and share/totem/ui/) or a source
# checkout built with:
#   cargo build --release --locked -p totem-daemon -p totem-cli -p totem-mcp
#   apps/totem-ui/web/build.sh
# Then install:
#   sudo deploy/install.sh
#
# What it does, and nothing else:
#   - creates the system user and group "totem" if they do not exist
#   - installs totemd, totem, and totem-mcp (when present) to /usr/local/bin
#   - installs the web app to /usr/local/share/totem/ui (skipped when it was not built)
#   - writes /etc/totem/totem.toml from deploy/systemd/totem.toml, unless one exists
#   - installs /etc/systemd/system/totem.service, then enables and starts it
#
# Running it again upgrades the binaries and the web app and keeps your configuration and
# data. Override the source folders with TOTEM_BIN_DIR and TOTEM_UI_DIR.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [[ -n ${TOTEM_BIN_DIR:-} ]]; then
    bin_dir=$TOTEM_BIN_DIR
elif [[ -x $repo/bin/totemd ]]; then
    bin_dir=$repo/bin
else
    bin_dir=$repo/target/release
fi
if [[ -n ${TOTEM_UI_DIR:-} ]]; then
    ui_src=$TOTEM_UI_DIR
elif [[ -f $repo/share/totem/ui/index.html ]]; then
    ui_src=$repo/share/totem/ui
else
    ui_src=$repo/apps/totem-ui/dist
fi
prefix=/usr/local
config_dir=/etc/totem
data_dir=/var/lib/totem
unit=/etc/systemd/system/totem.service

fail() {
    echo "install.sh: $*" >&2
    exit 1
}

[[ $(id -u) -eq 0 ]] || fail "run it as root: sudo deploy/install.sh"
command -v systemctl >/dev/null 2>&1 || fail "this system does not use systemd; see docs/install-docker.md instead"
[[ -x $bin_dir/totemd ]] || fail "no hub binary at $bin_dir/totemd. Build it first: cargo build --release --locked -p totem-daemon -p totem-cli"

if ! getent group totem >/dev/null; then
    groupadd --system totem
    echo "Created group totem"
fi
if ! id -u totem >/dev/null 2>&1; then
    useradd --system --gid totem --home-dir "$data_dir" --no-create-home \
        --shell /usr/sbin/nologin totem
    echo "Created user totem"
fi

install -d -o root -g totem -m 0750 "$config_dir"
install -d -o totem -g totem -m 0700 "$data_dir"

install -m 0755 "$bin_dir/totemd" "$prefix/bin/totemd"
echo "Installed $prefix/bin/totemd"
if [[ -x $bin_dir/totem ]]; then
    install -m 0755 "$bin_dir/totem" "$prefix/bin/totem"
    echo "Installed $prefix/bin/totem"
fi
if [[ -x $bin_dir/totem-mcp ]]; then
    install -m 0755 "$bin_dir/totem-mcp" "$prefix/bin/totem-mcp"
    echo "Installed $prefix/bin/totem-mcp"
fi

ui_dest=$prefix/share/totem/ui
if [[ -f $ui_src/index.html ]]; then
    rm -rf "$ui_dest"
    install -d -m 0755 "$ui_dest"
    cp -R "$ui_src"/. "$ui_dest"/
    chmod -R u=rwX,go=rX "$ui_dest"
    echo "Installed the web app in $ui_dest"
else
    echo "No web app at $ui_src, so the hub will show a page explaining how to add it."
    echo "  Build it with apps/totem-ui/web/build.sh, then run this script again."
fi

if [[ -e $config_dir/totem.toml ]]; then
    echo "Kept your configuration in $config_dir/totem.toml"
else
    install -m 0640 -o root -g totem "$repo/deploy/systemd/totem.toml" "$config_dir/totem.toml"
    echo "Wrote $config_dir/totem.toml"
fi

install -m 0644 "$repo/deploy/systemd/totem.service" "$unit"
echo "Installed $unit"

if ! runuser -u totem -- "$prefix/bin/totemd" check --config "$config_dir/totem.toml"; then
    fail "the configuration has a problem (shown above). Fix $config_dir/totem.toml, then run this script again"
fi

systemctl daemon-reload
systemctl enable totem.service
systemctl restart totem.service
echo
echo "Totem is installed and running."
echo "  Status    systemctl status totem"
echo "  Logs      journalctl -u totem -f"
echo "  Sign in   sudo -u totem totemd token --config $config_dir/totem.toml"
