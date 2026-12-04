#!/usr/bin/env bash
# Builds a release Totem.app for macOS from apps/totem-ui.
#
# Usage: apps/totem-ui/macos/bundle.sh [output-dir]
# Output defaults to apps/totem-ui/target/macos.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
app_root="$(cd "$here/.." && pwd)"
out_dir="${1:-$app_root/target/macos}"
manifest="$app_root/Cargo.toml"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "bundle.sh builds a macOS app and must run on macOS." >&2
  exit 2
fi
for tool in cargo sips iconutil codesign plutil; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "bundle.sh needs \`$tool\`, which was not found on PATH." >&2
    exit 2
  fi
done

# The version shown in Finder comes from the package version in Cargo.toml.
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$manifest" | head -n 1)"
if [[ -z "$version" ]]; then
  echo "Could not read the version from $manifest." >&2
  exit 1
fi

echo "Building totem-ui $version (release)"
cargo build --release --manifest-path "$manifest" --bin totem-ui

target_dir="$(cargo metadata --format-version 1 --no-deps --manifest-path "$manifest" \
  | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
binary="$target_dir/release/totem-ui"
if [[ ! -x "$binary" ]]; then
  echo "The release binary was not found at $binary." >&2
  exit 1
fi

app="$out_dir/Totem.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$binary" "$app/Contents/MacOS/Totem"

# Icon: every size iconutil expects, drawn from the 512 px source.
iconset="$(mktemp -d)/Totem.iconset"
mkdir -p "$iconset"
# The macOS shape (an inset rounded square), as the Dock and Finder show app icons.
source_icon="$app_root/assets/totem-icon-macos-512.png"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$source_icon" --out "$iconset/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  if [[ "$double" -le 512 ]]; then
    sips -z "$double" "$double" "$source_icon" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
  fi
done
iconutil --convert icns "$iconset" --output "$app/Contents/Resources/Totem.icns"
rm -rf "$(dirname "$iconset")"

sed -e "s/@VERSION@/$version/g" "$here/Info.plist.in" > "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist" >/dev/null
printf 'APPL????' > "$app/Contents/PkgInfo"

# An ad hoc signature opens only on the Mac that built the app. To give it to someone else,
# sign it with a Developer ID and notarize it, or Gatekeeper on their Mac refuses to open it.
codesign --force --deep --sign - "$app"
codesign --verify --strict "$app"

echo "Wrote $app"
