#!/usr/bin/env bash
# Packages a self-contained Totem release archive from built binaries and the
# static web UI bundle. Only allow-listed files are included (stray binaries
# such as totem-server are excluded).
#
# Usage:
#   scripts/package-release.sh <version> <target> <bin-dir> <ui-dir> <out-dir>
#
# Targets: linux-x64, linux-arm64, macos-arm64, macos-x64
set -euo pipefail

if [ $# -ne 5 ]; then
  echo "Usage: $0 <version> <target> <bin-dir> <ui-dir> <out-dir>" >&2
  exit 2
fi

version=$1
target=$2
bin_dir=$3
ui_dir=$4
out_dir=$5

case "$target" in
  linux-x64 | linux-arm64 | macos-arm64 | macos-x64) ;;
  *)
    echo "package-release.sh: unsupported target: $target" >&2
    exit 1
    ;;
esac

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
prefix="totem-${version}-${target}"
staging=$(mktemp -d "${TMPDIR:-/tmp}/totem-pkg.XXXXXX")
trap 'rm -rf "$staging"' EXIT

pkg="$staging/$prefix"
mkdir -p "$pkg/bin" "$pkg/share/totem/ui"

for bin in totemd totem totem-mcp; do
  src="$bin_dir/$bin"
  [ -x "$src" ] || { echo "package-release.sh: missing executable $src" >&2; exit 1; }
  cp "$src" "$pkg/bin/$bin"
  chmod 0755 "$pkg/bin/$bin"
done

for req in index.html app.js app_bg.wasm icon.png; do
  [ -s "$ui_dir/$req" ] || { echo "package-release.sh: missing $ui_dir/$req" >&2; exit 1; }
done
shopt -s nullglob
fonts=("$ui_dir"/Inter-*.ttf)
[ "${#fonts[@]}" -gt 0 ] || { echo "package-release.sh: missing Inter-*.ttf in $ui_dir" >&2; exit 1; }

for entry in "$ui_dir"/*; do
  name=$(basename "$entry")
  [ "$name" = SHA256SUMS ] && continue
  cp -R "$entry" "$pkg/share/totem/ui/$name"
done

case "$target" in
  linux-*)
    mkdir -p "$pkg/deploy/systemd"
    cp "$repo/deploy/install.sh" "$pkg/deploy/install.sh"
    cp "$repo/deploy/uninstall.sh" "$pkg/deploy/uninstall.sh"
    chmod 0755 "$pkg/deploy/install.sh" "$pkg/deploy/uninstall.sh"
    cp "$repo/deploy/systemd/totem.service" "$pkg/deploy/systemd/totem.service"
    cp "$repo/deploy/systemd/totem.toml" "$pkg/deploy/systemd/totem.toml"
    ;;
  macos-*)
    mkdir -p "$pkg/deploy/macos"
    cp "$repo/deploy/macos/start-at-login.sh" "$pkg/deploy/macos/start-at-login.sh"
    chmod 0755 "$pkg/deploy/macos/start-at-login.sh"
    ;;
esac

cp "$repo/LICENSE-APACHE" "$pkg/LICENSE-APACHE"
cp "$repo/LICENSE-MIT" "$pkg/LICENSE-MIT"

mkdir -p "$out_dir"
archive="$out_dir/${prefix}.tar.gz"
COPYFILE_DISABLE=1 tar -czf "$archive" -C "$staging" "$prefix"

listing=$(tar -tzf "$archive")
if grep -Eq '(^|/)totem-server$' <<< "$listing"; then
  echo "package-release.sh: unexpected totem-server binary in archive" >&2
  exit 1
fi
if grep -Eq '(^|/)SHA256SUMS$' <<< "$listing"; then
  echo "package-release.sh: unexpected SHA256SUMS inside archive" >&2
  exit 1
fi

echo "Packaged $archive"
