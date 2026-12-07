#!/usr/bin/env bash
# release-service.sh publish <dist> <notes-url>: publishes Totem hub tarballs
# to Anomaly's release service (https://anoma.ly/release) using the vendored
# OIDC client (.github/release/release-client.sh). Uses pure GitHub OIDC
# (permissions: id-token: write) with no static secrets or AWS roles.
#
# On check runs (TOTEM_DRY_RUN=true), verifies the tarballs and prints the
# planned targets without contacting the release service.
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

version=${TOTEM_VERSION:?Set TOTEM_VERSION}
channel=${TOTEM_RELEASE_CHANNEL:?Set TOTEM_RELEASE_CHANNEL}
case "$channel" in
  dev | beta | stable) ;;
  *) die "Unknown release channel: $channel." ;;
esac

targets=(linux-x64 linux-arm64 macos-arm64 macos-x64)
target_args=()
for target in "${targets[@]}"; do
  local_file="$dist/totem-${version}-${target}.tar.gz"
  [ -s "$local_file" ] || die "Missing $local_file"
  verify_attestation "$local_file"
  target_args+=(--target "${target}=${local_file}=totem-${target}.tar.gz")
done

if dry_run; then
  summary "### Release service (dry run)" "" "Would publish Totem $version to $release/totem/hub ($channel):"
  for target in "${targets[@]}"; do
    summary "- $target -> totem-${version}-${target}.tar.gz (published as totem-${target}.tar.gz)"
  done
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

attempt=1
delay=10
while :; do
  if RELEASE="$release" bash "$(dirname "$0")/release-client.sh" publish \
    --app totem \
    --artifact hub \
    --release "$work/release.json" \
    --out "$dist/manifest.json" \
    --verify-downloads \
    "${target_args[@]}"; then
    break
  fi
  [ "$attempt" -lt 3 ] || die "Release service publish failed after $attempt attempts."
  echo "release-service publish attempt $attempt failed; retrying in ${delay}s" >&2
  sleep "$delay"
  attempt=$((attempt + 1))
  delay=30
done

summary "### Release service ($channel)" "" "Published Totem $version to $release/totem/hub/$channel.json" '```json' "$(cat "$dist/manifest.json")" '```'
