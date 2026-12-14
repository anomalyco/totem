#!/usr/bin/env bash
# Builds a release Wrath.app for macOS from apps/wrath-ui.
#
# Usage: apps/wrath-ui/macos/bundle.sh [output-dir]
# Output defaults to apps/wrath-ui/target/macos.
#
# Optional environment variables:
#   WRATH_VERSION       Display version stamped into Info.plist and --version
#                       (defaults to package.version in apps/wrath-ui/Cargo.toml).
#   WRATH_BUILD_NUMBER  Numeric CFBundleVersion (defaults to run number for
#                       0.0.0-dev-N, else major*10000 + minor*100 + patch).
#   WRATH_CARGO_TARGET  Cargo target triple (for example aarch64-apple-darwin).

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

# The version shown in Finder comes from WRATH_VERSION or apps/wrath-ui/Cargo.toml.
version="${WRATH_VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$manifest" | head -n 1)}"
if [[ -z "$version" ]]; then
  echo "Could not read the version from $manifest." >&2
  exit 1
fi
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid version string: $version" >&2
  exit 1
fi

if [[ -n "${WRATH_BUILD_NUMBER:-}" ]]; then
  build_version="$WRATH_BUILD_NUMBER"
else
  case "$version" in
    0.0.0-dev-[0-9]*)
      build_version="${version#0.0.0-dev-}"
      ;;
    *)
      build_version="$(printf '%s\n' "${version%%-*}" | awk -F. '{ print ($1 * 10000) + ($2 * 100) + $3 }')"
      ;;
  esac
fi

echo "Building wrath-ui $version (build $build_version, release)"
cargo_args=(build --release --locked --manifest-path "$manifest" --bin wrath-ui)
if [[ -n "${WRATH_CARGO_TARGET:-}" ]]; then
  cargo_args+=(--target "$WRATH_CARGO_TARGET")
fi
WRATH_VERSION="$version" cargo "${cargo_args[@]}"

target_dir="$(cargo metadata --format-version 1 --no-deps --manifest-path "$manifest" \
  | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
if [[ -n "${WRATH_CARGO_TARGET:-}" ]]; then
  binary="$target_dir/$WRATH_CARGO_TARGET/release/wrath-ui"
else
  binary="$target_dir/release/wrath-ui"
fi
if [[ ! -x "$binary" ]]; then
  echo "The release binary was not found at $binary." >&2
  exit 1
fi

app="$out_dir/Wrath.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$binary" "$app/Contents/MacOS/Wrath"

# Icon: every size iconutil expects, drawn from the 512 px source.
iconset="$(mktemp -d)/Wrath.iconset"
mkdir -p "$iconset"
# The macOS shape (an inset rounded square), as the Dock and Finder show app icons.
source_icon="$app_root/assets/wrath-icon-macos-512.png"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$source_icon" --out "$iconset/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  if [[ "$double" -le 512 ]]; then
    sips -z "$double" "$double" "$source_icon" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
  fi
done
iconutil --convert icns "$iconset" --output "$app/Contents/Resources/Wrath.icns"
rm -rf "$(dirname "$iconset")"

sed \
  -e "s/@VERSION@/$version/g" \
  -e "s/@BUILD_VERSION@/$build_version/g" \
  "$here/Info.plist.in" > "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist" >/dev/null
printf 'APPL????' > "$app/Contents/PkgInfo"

# An ad hoc signature opens only on the Mac that built the app. To give it to someone else,
# sign it with a Developer ID and notarize it, or Gatekeeper on their Mac refuses to open it.
codesign --force --deep --sign - "$app"
codesign --verify --strict "$app"

echo "Wrote $app"
