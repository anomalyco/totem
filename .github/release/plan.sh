#!/usr/bin/env bash
# plan.sh: decides what this run builds and where it publishes from the event,
# ref, workspace manifests, and channel input, and writes outputs to $GITHUB_OUTPUT.
#
#   check   dispatch from dev: full build, verification, attestation, dry-run
#           publish, and throwaway v0.0.0-test-<run> tag push+delete.
#   dev     push or dispatch on dev: 0.0.0-dev-<run> to GHCR and anoma.ly/release.
#   beta    dispatch from dev: <X.Y.Z-beta.N> to GHCR, anoma.ly/release, tag,
#           and prerelease GitHub Release (requires docs/releases/<version>.md).
#   stable  dispatch from dev: <X.Y.Z> to GHCR, anoma.ly/release, tag, and
#           Latest GitHub Release (requires docs/releases/<version>.md).
#
# Environment: EVENT, REF_NAME, CHANNEL, INPUT_VERSION, SHA, GITHUB_SHA,
# GITHUB_REPOSITORY, GITHUB_RUN_NUMBER, GH_TOKEN.
. "$(dirname "$0")/lib.sh"

[ -n "${SHA:-}" ] && [ "$SHA" = "${GITHUB_SHA:-}" ] ||
  die "The checked-out commit ${SHA:-<empty>} is not this run's commit ${GITHUB_SHA:-<empty>}."
[ "${REF_NAME:-}" = dev ] ||
  die "Releases only run from dev, not ${REF_NAME:-<empty>}."

root_version=$(awk '
  /^\[workspace\.package\]/ { section = 1; next }
  /^\[/ { section = 0 }
  section && /^version = "/ { gsub(/^version = "|"$/, ""); print; exit }
' Cargo.toml)

ui_version=$(awk '
  /^\[package\]/ { section = 1; next }
  /^\[/ { section = 0 }
  section && /^version = "/ { gsub(/^version = "|"$/, ""); print; exit }
' apps/totem-ui/Cargo.toml)

[ -n "$root_version" ] || die "Could not read [workspace.package] version from Cargo.toml."
[ -n "$ui_version" ] || die "Could not read [package] version from apps/totem-ui/Cargo.toml."
[ "$root_version" = "$ui_version" ] ||
  die "Version mismatch: Cargo.toml has $root_version while apps/totem-ui/Cargo.toml has $ui_version."

semver_re='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-beta\.[1-9][0-9]*)?$'
[[ "$root_version" =~ $semver_re ]] ||
  die "Workspace version must be X.Y.Z or X.Y.Z-beta.N, got $root_version."

check_tag_unused() {
  local check_tag=$1 refs
  refs=$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/$check_tag" --jq '.[].ref')
  if grep -Fxq "refs/tags/$check_tag" <<< "$refs"; then
    die "Tag $check_tag already exists; bump the version on dev first."
  fi
}

channel=${CHANNEL:-check}
input_version=${INPUT_VERSION:-}
prerelease=false
dry_run_flag=false

case "$channel" in
  check)
    [ "${EVENT:-}" = workflow_dispatch ] || die "The check channel requires workflow_dispatch."
    release_channel=dev
    release_version="0.0.0-dev-${GITHUB_RUN_NUMBER}"
    tag="v0.0.0-test-${GITHUB_RUN_NUMBER}"
    dry_run_flag=true
    notes_url="https://github.com/$GITHUB_REPOSITORY/commit/$SHA"
    ;;
  dev)
    release_channel=dev
    release_version="0.0.0-dev-${GITHUB_RUN_NUMBER}"
    tag=""
    prerelease=true
    notes_url="https://github.com/$GITHUB_REPOSITORY/commit/$SHA"
    ;;
  beta)
    [ "${EVENT:-}" = workflow_dispatch ] || die "Beta releases must be dispatched manually from dev."
    if [ -n "$input_version" ]; then
      [[ "$input_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-beta\.[1-9][0-9]*$ ]] ||
        die "Beta version must match X.Y.Z-beta.N, got $input_version."
      base_crate=${root_version%%-*}
      base_input=${input_version%%-*}
      [ "$base_crate" = "$base_input" ] ||
        die "Beta version $input_version does not match Cargo.toml base version $base_crate."
      release_version=$input_version
    elif [[ "$root_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-beta\.[1-9][0-9]*$ ]]; then
      release_version=$root_version
    else
      release_version="${root_version}-beta.1"
    fi
    release_channel=beta
    tag="v$release_version"
    prerelease=true
    check_tag_unused "$tag"
    [ -f "docs/releases/$release_version.md" ] ||
      die "Add release notes at docs/releases/$release_version.md before cutting $release_version."
    notes_url="https://github.com/$GITHUB_REPOSITORY/releases/tag/$tag"
    ;;
  stable)
    [ "${EVENT:-}" = workflow_dispatch ] || die "Stable releases must be dispatched manually from dev."
    [[ "$root_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
      die "Stable releases need a plain X.Y.Z version in Cargo.toml, not $root_version."
    if [ -n "$input_version" ] && [ "$input_version" != "$root_version" ]; then
      die "Input version $input_version does not match Cargo.toml version $root_version."
    fi
    release_channel=stable
    release_version=$root_version
    tag="v$release_version"
    prerelease=false
    check_tag_unused "$tag"
    [ -f "docs/releases/$release_version.md" ] ||
      die "Add release notes at docs/releases/$release_version.md before cutting $release_version."
    notes_url="https://github.com/$GITHUB_REPOSITORY/releases/tag/$tag"
    ;;
  *)
    die "Unknown channel: $channel."
    ;;
esac

{
  echo "version=$root_version"
  echo "channel=$channel"
  echo "release-channel=$release_channel"
  echo "release-version=$release_version"
  echo "tag=$tag"
  echo "prerelease=$prerelease"
  echo "dry-run=$dry_run_flag"
  echo "service=https://anoma.ly/release"
  echo "notes-url=$notes_url"
} >> "$GITHUB_OUTPUT"

summary "Planning Totem $release_version (channel=$channel, release-channel=$release_channel, dry-run=$dry_run_flag) from $SHA."
