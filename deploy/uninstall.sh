#!/usr/bin/env bash
# Removes the Totem hub installed by deploy/install.sh.
#
#   sudo deploy/uninstall.sh           # keeps /etc/totem and /var/lib/totem
#   sudo deploy/uninstall.sh --purge   # also deletes them and the totem user
#
# Without --purge your configuration, devices, routines, vault and access token stay on disk,
# so installing again picks up where you left off. --purge cannot be undone: make a backup
# first (docs/backup-and-restore.md).
set -euo pipefail

purge=false
case ${1:-} in
    "") ;;
    --purge) purge=true ;;
    *)
        echo "usage: sudo deploy/uninstall.sh [--purge]" >&2
        exit 2
        ;;
esac

if [[ $(id -u) -ne 0 ]]; then
    echo "uninstall.sh: run it as root: sudo deploy/uninstall.sh" >&2
    exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now totem.service 2>/dev/null || true
    rm -f /etc/systemd/system/totem.service
    systemctl daemon-reload
    echo "Stopped and removed the totem service"
fi

rm -f /usr/local/bin/totemd /usr/local/bin/totem /usr/local/bin/totem-mcp
rm -rf /usr/local/share/totem
echo "Removed the hub, the command-line tool and the web app"

if $purge; then
    rm -rf /etc/totem /var/lib/totem
    if id -u totem >/dev/null 2>&1; then
        userdel totem
    fi
    if getent group totem >/dev/null; then
        groupdel totem
    fi
    echo "Deleted /etc/totem, /var/lib/totem and the totem user"
else
    echo "Kept /etc/totem and /var/lib/totem. Run with --purge to delete them."
fi
