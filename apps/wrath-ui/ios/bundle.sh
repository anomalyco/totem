#!/usr/bin/env bash
# Builds a standalone development/sideloading Wrath.app bundle for iOS from apps/wrath-ui.
#
# Usage: apps/wrath-ui/ios/bundle.sh [output-dir]
# Output defaults to apps/wrath-ui/target/ios-<target>.
#
# Optional environment variables:
#   WRATH_IOS_TARGET                Target mode: device or sim (default: sim).
#   WRATH_IOS_PROFILE               Cargo profile: release or debug (default: release).
#   WRATH_IOS_BUNDLE_ID             CFBundleIdentifier (default: anomaly.wrath).
#   WRATH_IOS_MIN_VERSION           MinimumOSVersion (default: 15.0).
#   WRATH_IOS_SIGN                  codesign identity (default: "-" on sim; skipped on device if unset).
#   WRATH_IOS_PROVISIONING_PROFILE  Path to a .mobileprovision file to embed for device signing.
#   WRATH_IOS_ENTITLEMENTS          Optional entitlements plist; if omitted with a provisioning
#                                   profile, a minimal development entitlements plist is generated.
#   WRATH_IOS_BINARY                Prebuilt Mach-O binary to bundle instead of running cargo build.
#   WRATH_VERSION                   Display version (defaults to package.version in Cargo.toml).
#   WRATH_BUILD_NUMBER              Numeric CFBundleVersion.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
app_root="$(cd "$here/.." && pwd)"
manifest="$app_root/Cargo.toml"

target_mode="${WRATH_IOS_TARGET:-sim}"
profile="${WRATH_IOS_PROFILE:-release}"
bundle_id="${WRATH_IOS_BUNDLE_ID:-anomaly.wrath}"
min_os="${WRATH_IOS_MIN_VERSION:-15.0}"

if [[ ! "$bundle_id" =~ ^[A-Za-z0-9.-]+$ ]]; then
  echo "Invalid WRATH_IOS_BUNDLE_ID: $bundle_id" >&2
  exit 1
fi
if [[ ! "$min_os" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
  echo "Invalid WRATH_IOS_MIN_VERSION: $min_os" >&2
  exit 1
fi

case "$target_mode" in
  device)
    rust_target="aarch64-apple-ios"
    is_sim=0
    ;;
  sim)
    rust_target="aarch64-apple-ios-sim"
    is_sim=1
    ;;
  *)
    echo "Unsupported WRATH_IOS_TARGET: $target_mode (expected device or sim)." >&2
    exit 2
    ;;
esac

case "$profile" in
  release|debug) ;;
  *)
    echo "Unsupported WRATH_IOS_PROFILE: $profile (expected release or debug)." >&2
    exit 2
    ;;
esac

out_dir="${1:-$app_root/target/ios-$target_mode}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "bundle.sh builds an iOS app and must run on macOS." >&2
  exit 2
fi
for tool in cargo sips codesign plutil security install_name_tool otool; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "bundle.sh needs \`$tool\`, which was not found on PATH." >&2
    exit 2
  fi
done

raw_version="${WRATH_VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$manifest" | head -n 1)}"
if [[ -z "$raw_version" ]]; then
  echo "Could not read the version from $manifest." >&2
  exit 1
fi
if [[ ! "$raw_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid version string: $raw_version" >&2
  exit 1
fi
short_version="${raw_version%%-*}"

if [[ -n "${WRATH_BUILD_NUMBER:-}" ]]; then
  build_version="$WRATH_BUILD_NUMBER"
else
  case "$raw_version" in
    0.0.0-dev-[0-9]*)
      dev_num="${raw_version#0.0.0-dev-}"
      build_version="${dev_num%%[!0-9]*}"
      ;;
    *)
      build_version="$(printf '%s\n' "$short_version" | awk -F. '{ print ($1 * 10000) + ($2 * 100) + $3 }')"
      ;;
  esac
fi
if [[ ! "$build_version" =~ ^[0-9]+(\.[0-9]+){0,2}$ ]]; then
  echo "Invalid numeric build version: $build_version" >&2
  exit 1
fi

if [[ -n "${WRATH_IOS_BINARY:-}" ]]; then
  binary="$WRATH_IOS_BINARY"
else
  if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed | grep -qx "$rust_target"; then
      echo "Missing Rust target $rust_target. Run: rustup target add $rust_target" >&2
      exit 2
    fi
  fi
  echo "Building wrath-ui $raw_version (build $build_version, $rust_target, $profile)"
  cargo_args=(build --locked --manifest-path "$manifest" --bin wrath-ui --target "$rust_target")
  if [[ "$profile" == "release" ]]; then
    cargo_args+=(--release)
  fi
  IPHONEOS_DEPLOYMENT_TARGET="$min_os" WRATH_VERSION="$raw_version" cargo "${cargo_args[@]}"

  if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    target_dir="$CARGO_TARGET_DIR"
  else
    target_dir="$(cargo metadata --format-version 1 --no-deps --manifest-path "$manifest" \
      | plutil -extract target_directory raw - 2>/dev/null || echo "$app_root/target")"
  fi
  binary="$target_dir/$rust_target/$profile/wrath-ui"
fi

if [[ ! -x "$binary" ]]; then
  echo "The iOS binary was not found at $binary." >&2
  exit 1
fi

app="$out_dir/Wrath.app"
rm -rf "$app"
mkdir -p "$app"
cp "$binary" "$app/Wrath"
chmod +x "$app/Wrath"
existing_rpaths="$(otool -l "$app/Wrath" | awk '/cmd LC_RPATH/{f=2} f&&/path /{print $2; f=0}')"
for rp in /usr/lib/swift @executable_path/Frameworks; do
  if ! printf '%s\n' "$existing_rpaths" | grep -Fxq "$rp"; then
    install_name_tool -add_rpath "$rp" "$app/Wrath"
  fi
done
printf 'APPL????' > "$app/PkgInfo"

source_icon="$app_root/assets/wrath-icon-512.png"
sips -z 120 120 "$source_icon" --out "$app/AppIcon60x60@2x.png" >/dev/null
sips -z 180 180 "$source_icon" --out "$app/AppIcon60x60@3x.png" >/dev/null
sips -z 152 152 "$source_icon" --out "$app/AppIcon76x76@2x.png" >/dev/null
sips -z 167 167 "$source_icon" --out "$app/AppIcon83.5x83.5@2x.png" >/dev/null

sed \
  -e "s/@BUNDLE_ID@/$bundle_id/g" \
  -e "s/@VERSION@/$short_version/g" \
  -e "s/@BUILD_VERSION@/$build_version/g" \
  -e "s/@MIN_OS_VERSION@/$min_os/g" \
  "$here/Info.plist.in" > "$app/Info.plist"
cp "$here/PrivacyInfo.xcprivacy" "$app/PrivacyInfo.xcprivacy"
plutil -lint "$app/Info.plist" >/dev/null
plutil -lint "$app/PrivacyInfo.xcprivacy" >/dev/null

tmp_entitlements=""
cleanup() {
  if [[ -n "$tmp_entitlements" ]]; then
    rm -f "$tmp_entitlements"
  fi
}
trap cleanup EXIT

entitlements="${WRATH_IOS_ENTITLEMENTS:-}"
if [[ -n "${WRATH_IOS_PROVISIONING_PROFILE:-}" ]]; then
  if [[ ! -f "$WRATH_IOS_PROVISIONING_PROFILE" ]]; then
    echo "Provisioning profile not found: $WRATH_IOS_PROVISIONING_PROFILE" >&2
    exit 1
  fi
  cp "$WRATH_IOS_PROVISIONING_PROFILE" "$app/embedded.mobileprovision"
  if [[ -z "$entitlements" ]]; then
    team_id="$(security cms -D -i "$WRATH_IOS_PROVISIONING_PROFILE" 2>/dev/null \
      | plutil -extract 'Entitlements.com\.apple\.developer\.team-identifier' raw - 2>/dev/null || true)"
    if [[ -n "$team_id" ]]; then
      get_task_allow="$(security cms -D -i "$WRATH_IOS_PROVISIONING_PROFILE" 2>/dev/null \
        | plutil -extract 'Entitlements.get-task-allow' raw - 2>/dev/null || echo false)"
      if [[ "$get_task_allow" == "true" ]]; then
        gta_xml="<true/>"
      else
        gta_xml="<false/>"
      fi
      tmp_entitlements="$(mktemp "${TMPDIR:-/tmp}/wrath-ios-entitlements.XXXXXX")"
      cat > "$tmp_entitlements" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>application-identifier</key>
	<string>${team_id}.${bundle_id}</string>
	<key>com.apple.developer.team-identifier</key>
	<string>${team_id}</string>
	<key>get-task-allow</key>
	${gta_xml}
</dict>
</plist>
EOF
      plutil -lint "$tmp_entitlements" >/dev/null
      entitlements="$tmp_entitlements"
    else
      echo "Could not read team-identifier from $WRATH_IOS_PROVISIONING_PROFILE; pass WRATH_IOS_ENTITLEMENTS explicitly." >&2
      exit 1
    fi
  fi
fi

sign_id="${WRATH_IOS_SIGN:-}"
if [[ -z "$sign_id" && "$is_sim" -eq 1 ]]; then
  sign_id="-"
fi

if [[ -n "$sign_id" ]]; then
  sign_args=(--force --sign "$sign_id")
  if [[ "$sign_id" == "-" ]]; then
    sign_args+=(--timestamp=none)
  fi
  if [[ -n "$entitlements" ]]; then
    sign_args+=(--entitlements "$entitlements")
  fi
  echo "Signing $app (identity: $sign_id)"
  codesign "${sign_args[@]}" "$app"
  codesign --verify --strict "$app"
else
  if [[ -n "${WRATH_IOS_PROVISIONING_PROFILE:-}" ]]; then
    echo "Warning: provisioning profile embedded, but WRATH_IOS_SIGN is unset so the device bundle is unsigned." >&2
  else
    echo "Skipping codesign for device bundle (set WRATH_IOS_SIGN to sign)."
  fi
fi

echo "Wrote $app"
