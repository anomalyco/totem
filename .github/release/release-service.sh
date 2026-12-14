#!/usr/bin/env bash
# release-service.sh publish <dist> <notes-url>: publishes Wrath hub tarballs
# (--artifact hub) and signed macOS Wrath.app (--artifact desktop) to Anomaly's
# release service (https://anoma.ly/release) using the vendored OIDC client
# (.github/release/release-client.sh). Uses pure GitHub OIDC
# (permissions: id-token: write) with no static secrets or AWS roles.
#
# On check runs (WRATH_DRY_RUN=true), verifies attestations on every assembled
# file and prints the planned targets without contacting the release service.
. "$(dirname "$0")/lib.sh"

[ $# -eq 3 ] && [ "$1" = publish ] || die "Usage: $0 publish <dist> <notes-url>"
dist=$(posix "$2")
notes_url=$3

release=${RELEASE:-https://anoma.ly/release}
release=${release%/}
case "$release" in
  https://anoma.ly/release) ;;
  *) die "RELEASE must be https://anoma.ly/release, got $release." ;;
esac

version=${WRATH_VERSION:?Set WRATH_VERSION}
channel=${WRATH_RELEASE_CHANNEL:?Set WRATH_RELEASE_CHANNEL}
macos_signed=${WRATH_MACOS_SIGNED:-false}
case "$channel" in
  dev | beta | stable) ;;
  *) die "Unknown release channel: $channel." ;;
esac

hub_targets=(linux-x64 linux-arm64 macos-arm64 macos-x64)
hub_target_args=()
for target in "${hub_targets[@]}"; do
  local_file="$dist/wrath-${version}-${target}.tar.gz"
  [ -s "$local_file" ] || die "Missing $local_file"
  verify_attestation "$local_file"
  hub_target_args+=(--target "${target}=${local_file}=wrath-${target}.tar.gz")
done

desktop_target_args=()
if [ "$macos_signed" = true ]; then
  zip_file="$dist/wrath-${version}-macos-arm64.zip"
  dmg_file="$dist/wrath-${version}-macos-arm64.dmg"
  [ -s "$zip_file" ] || die "Missing $zip_file"
  [ -s "$dmg_file" ] || die "Missing $dmg_file"
  verify_attestation "$zip_file"
  verify_attestation "$dmg_file"
  desktop_target_args+=(
    --target "macos-arm64=${zip_file}=Wrath.zip"
    --target "macos-arm64-dmg=${dmg_file}=Wrath.dmg"
  )
elif ! dry_run; then
  die "Refusing to publish without signed macOS desktop artifacts (WRATH_MACOS_SIGNED=${macos_signed})."
fi

if dry_run; then
  summary "### Release service (dry run)" "" "Would publish Wrath $version to $release/wrath/hub ($channel):"
  for target in "${hub_targets[@]}"; do
    summary "- $target -> wrath-${version}-${target}.tar.gz (published as wrath-${target}.tar.gz)"
  done
  if [ "$macos_signed" = true ]; then
    summary "" "Would publish Wrath $version to $release/wrath/desktop ($channel):"
    summary "- macos-arm64 -> wrath-${version}-macos-arm64.zip (published as Wrath.zip)"
    summary "- macos-arm64-dmg -> wrath-${version}-macos-arm64.dmg (published as Wrath.dmg)"
  else
    summary "" "Desktop artifact ($release/wrath/desktop) skipped on check run because MACOS_SIGNING is not enabled."
  fi
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

jq -n \
  --arg channel "$channel" \
  --arg version "$version" \
  --arg notes_url "$notes_url" \
  '{channel: $channel, version: $version, notes_url: $notes_url, distributions: [{kind: "direct"}]}' \
  > "$work/release.json"

publish_artifact() { # <artifact> <manifest-out> <target-args...>
  local artifact=$1 manifest_out=$2 attempt=1 delay=10
  shift 2
  while :; do
    if RELEASE="$release" bash "$(dirname "$0")/release-client.sh" publish \
      --app wrath \
      --artifact "$artifact" \
      --release "$work/release.json" \
      --out "$manifest_out" \
      --verify-downloads \
      "$@"; then
      return 0
    fi
    [ "$attempt" -lt 3 ] || die "Release service publish ($artifact) failed after $attempt attempts."
    echo "release-service publish ($artifact) attempt $attempt failed; retrying in ${delay}s" >&2
    sleep "$delay"
    attempt=$((attempt + 1))
    delay=30
  done
}

publish_artifact hub "$dist/manifest-hub.json" "${hub_target_args[@]}"
publish_artifact desktop "$dist/manifest-desktop.json" "${desktop_target_args[@]}"

summary "### Release service ($channel)" "" \
  "Published Wrath $version to $release/wrath/hub/$channel.json" \
  '```json' "$(cat "$dist/manifest-hub.json")" '```' "" \
  "Published Wrath $version to $release/wrath/desktop/$channel.json" \
  '```json' "$(cat "$dist/manifest-desktop.json")" '```'
