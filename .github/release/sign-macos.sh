#!/usr/bin/env bash
# sign-macos.sh <unsigned Totem.app zip> <out dir>: signs Totem.app inside-out
# with the Developer ID identity (hardened runtime, secure timestamp, and
# .github/release/totem.entitlements), notarizes and staples it, then writes
# the two macOS desktop release targets from the stapled app:
#   totem-<version>-macos-arm64.zip  (root Totem.app)
#   totem-<version>-macos-arm64.dmg  (signed, notarized, stapled, with /Applications link)
# The app is treated strictly as data here: it is never launched.
#
# Environment: TOTEM_VERSION, TOTEM_SIGNING_IDENTITY, TOTEM_KEYCHAIN,
# TOTEM_NOTARY_KEY, TOTEM_NOTARY_KEY_ID, TOTEM_NOTARY_ISSUER.
. "$(dirname "$0")/lib.sh"

[ $# -eq 2 ] || die "Usage: $0 <unsigned Totem.app zip> <out dir>"
input=$1
out=$2
release=$(cd "$(dirname "$0")" && pwd)
entitlements="$release/totem.entitlements"
[ -f "$entitlements" ] || die "Missing entitlements at $entitlements."

: "${TOTEM_VERSION:?Set TOTEM_VERSION}"
: "${TOTEM_SIGNING_IDENTITY:?Set TOTEM_SIGNING_IDENTITY}"
: "${TOTEM_KEYCHAIN:?Set TOTEM_KEYCHAIN}"
: "${TOTEM_NOTARY_KEY:?Set TOTEM_NOTARY_KEY}"
: "${TOTEM_NOTARY_KEY_ID:?Set TOTEM_NOTARY_KEY_ID}"
: "${TOTEM_NOTARY_ISSUER:?Set TOTEM_NOTARY_ISSUER}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
zip="$out/totem-$TOTEM_VERSION-macos-arm64.zip"
dmg="$out/totem-$TOTEM_VERSION-macos-arm64.dmg"

/usr/bin/ditto -x -k "$input" "$work/unpacked"
app="$work/unpacked/Totem.app"
if [ ! -d "$app" ] || [ "$(find "$work/unpacked" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')" != 1 ]; then
  die "The macOS build must hold exactly Totem.app."
fi
plist="$app/Contents/Info.plist"
[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist")" = dev.totem.ui ] ||
  die "Totem.app has the wrong bundle identifier."
[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$plist")" = Totem ] ||
  die "Totem.app has the wrong executable name."
[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist")" = "$TOTEM_VERSION" ] ||
  die "Totem.app is not version $TOTEM_VERSION."

# The bundle holds one Mach-O, the app's own executable; anything else would
# ship unsigned or unnoticed.
found=$(cd "$app" && find . -type f -exec sh -c 'file -b "$1" | grep -q Mach-O && printf "%s\n" "${1#./}"' _ {} \; | LC_ALL=C sort)
[ "$found" = Contents/MacOS/Totem ] || die "Unexpected code in Totem.app: $(echo "$found" | tr '\n' ' ')"
[ "$(lipo -archs "$app/Contents/MacOS/Totem")" = arm64 ] || die "Totem is not an arm64 binary."

sign() {
  codesign --force --timestamp --options runtime --keychain "$TOTEM_KEYCHAIN" \
    --sign "$TOTEM_SIGNING_IDENTITY" "$@"
}

notarize() { # <path> <label>
  local target=$1 label=$2 json="$work/notary-$2.json" status id
  xcrun notarytool submit "$target" \
    --key "$TOTEM_NOTARY_KEY" \
    --key-id "$TOTEM_NOTARY_KEY_ID" \
    --issuer "$TOTEM_NOTARY_ISSUER" \
    --wait --timeout 45m \
    --output-format json > "$json" || true
  cat "$json"
  status=$(jq -r '.status // empty' "$json" 2>/dev/null || true)
  if [ "$status" != Accepted ]; then
    id=$(jq -r '.id // empty' "$json" 2>/dev/null || true)
    if [ -n "$id" ]; then
      xcrun notarytool log "$id" \
        --key "$TOTEM_NOTARY_KEY" \
        --key-id "$TOTEM_NOTARY_KEY_ID" \
        --issuer "$TOTEM_NOTARY_ISSUER" || true
    fi
    die "Notarization of $label ended with status '${status:-unknown}'."
  fi
}

# Sign inside-out: inner executable first, then the outer app bundle.
sign --entitlements "$entitlements" "$app/Contents/MacOS/Totem"
sign --entitlements "$entitlements" "$app"
codesign --verify --deep --strict --verbose=2 "$app"

# Notarize the app first so its ticket is stapled inside both the zip and DMG.
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$app" "$work/notarize.zip"
notarize "$work/notarize.zip" "app"
xcrun stapler staple "$app"
xcrun stapler validate "$app"

rm -f "$zip" "$dmg"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"

mkdir "$work/staging"
/usr/bin/ditto "$app" "$work/staging/Totem.app"
ln -s /Applications "$work/staging/Applications"
# hdiutil on hosted runners intermittently fails (Resource busy).
for attempt in 1 2 3 4 5; do
  hdiutil create -fs APFS -format ULFO -volname Totem -srcfolder "$work/staging" "$dmg" && break
  [ "$attempt" -lt 5 ] || die "hdiutil create failed after 5 attempts."
  echo "hdiutil create failed (attempt $attempt); retrying" >&2
  rm -f "$dmg"
  sleep 10
done
codesign --force --timestamp --keychain "$TOTEM_KEYCHAIN" --sign "$TOTEM_SIGNING_IDENTITY" "$dmg"
notarize "$dmg" "dmg"
xcrun stapler staple "$dmg"
xcrun stapler validate "$dmg"

ls -l "$out"
