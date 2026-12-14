#!/usr/bin/env bash
# Removes the Wrath hub installed by deploy/install.sh.
#
#   sudo deploy/uninstall.sh           # keeps /etc/wrath and /var/lib/wrath
#   sudo deploy/uninstall.sh --purge   # also deletes them and the wrath user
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
    systemctl disable --now wrath.service 2>/dev/null || true
    rm -f /etc/systemd/system/wrath.service
    systemctl daemon-reload
    echo "Stopped and removed the wrath service"
fi

rm -f /usr/local/bin/wrathd /usr/local/bin/wrath /usr/local/bin/wrath-mcp
rm -rf /usr/local/share/wrath
echo "Removed the hub, the command-line tool and the web app"

if $purge; then
    rm -rf /etc/wrath /var/lib/wrath
    if id -u wrath >/dev/null 2>&1; then
        userdel wrath
    fi
    if getent group wrath >/dev/null; then
        groupdel wrath
    fi
    echo "Deleted /etc/wrath, /var/lib/wrath and the wrath user"
else
    echo "Kept /etc/wrath and /var/lib/wrath. Run with --purge to delete them."
fi
