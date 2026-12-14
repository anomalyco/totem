#!/usr/bin/env bash
# publish-github-release.sh <dist> <attestation-dir>: creates or updates the
# GitHub Release for WRATH_RELEASE_TAG (after tag-release.sh has pushed it),
# verifies each release file's Sigstore attestation, uploads all hub tarballs,
# signed macOS Wrath.app artifacts (.dmg and .zip), SHA256SUMS, and the
# attestation bundle to a draft release, byte-compares every uploaded file
# after download, and publishes the release.
#
# Beta releases are marked --prerelease=true and --latest=false.
# Stable releases are marked --prerelease=false and --latest=true.
. "$(dirname "$0")/lib.sh"

[ $# -eq 2 ] || die "Usage: $0 <dist> <attestation-dir>"
dist=$(posix "$1")
attest_dir=$(posix "$2")

repo=${WRATH_RELEASE_REPO:-${GITHUB_REPOSITORY:?Set GITHUB_REPOSITORY}}
version=${WRATH_VERSION:?Set WRATH_VERSION}
commit=${WRATH_RELEASE_COMMIT:?Set WRATH_RELEASE_COMMIT}
tag=${WRATH_RELEASE_TAG:?Set WRATH_RELEASE_TAG}
source_dir=${WRATH_RELEASE_SOURCE:?Set WRATH_RELEASE_SOURCE}
prerelease=${WRATH_PRERELEASE:?Set WRATH_PRERELEASE}
: "${GH_TOKEN:?Set GH_TOKEN}"

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-beta\.[1-9][0-9]*)?$ ]] ||
  die "Only beta or stable versions go to GitHub Releases, not $version."
[ "$tag" = "v$version" ] || die "Tag $tag does not match v$version."

notes="$source_dir/docs/releases/$version.md"
[ -f "$notes" ] || die "Missing release notes at docs/releases/$version.md."

[ -f "$dist/SHA256SUMS" ] || die "Missing $dist/SHA256SUMS."
[ -f "$attest_dir/attestation.sigstore.json" ] || die "Missing $attest_dir/attestation.sigstore.json."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage="$work/assets"
mirror="$work/mirror"
mkdir -p "$stage" "$mirror"

shopt -s nullglob
tarballs=("$dist"/wrath-"$version"-*.tar.gz)
[ "${#tarballs[@]}" -eq 4 ] || die "Expected 4 tarballs in $dist, found ${#tarballs[@]}."

desktop_files=(
  "$dist/wrath-${version}-macos-arm64.dmg"
  "$dist/wrath-${version}-macos-arm64.zip"
)
for desktop in "${desktop_files[@]}"; do
  [ -s "$desktop" ] || die "Missing signed macOS desktop artifact: $(basename "$desktop")."
done

for asset in "${tarballs[@]}" "${desktop_files[@]}"; do
  verify_attestation "$asset"
  cp "$asset" "$stage/"
done
cp "$dist/SHA256SUMS" "$stage/SHA256SUMS"
cp "$attest_dir/attestation.sigstore.json" "$stage/attestation.sigstore.json"

{
  cat "$notes"
  echo
  echo "## Verification"
  echo
  echo '```sh'
  echo "sha256sum -c SHA256SUMS"
  echo "gh attestation verify wrath-${version}-linux-x64.tar.gz --repo $repo"
  echo "gh attestation verify wrath-${version}-macos-arm64.dmg --repo $repo"
  echo '```'
} > "$work/notes.md"

if dry_run; then
  summary "### GitHub Release (dry run)" "" "Would publish $tag ($version, prerelease=$prerelease):"
  for f in "$stage"/*; do
    summary "- $(basename "$f")"
  done
  exit 0
fi

tagged=$(gh api "repos/$repo/git/ref/tags/$tag" --jq '.object.sha')
[ "$tagged" = "$commit" ] || die "Tag $tag points to $tagged, expected $commit."

if ! gh release view "$tag" -R "$repo" --json name > /dev/null 2>&1; then
  gh release create "$tag" -R "$repo" \
    --draft \
    --verify-tag \
    --title "Wrath $version" \
    --notes-file "$work/notes.md"
fi

for file in "$stage"/*; do
  name=$(basename "$file")
  gh release upload "$tag" "$file" -R "$repo" --clobber
  gh release download "$tag" -R "$repo" --pattern "$name" --dir "$mirror" --clobber
  cmp -s "$file" "$mirror/$name" || die "Uploaded asset $name differs from local bytes."
  rm -f "$mirror/$name"
done

if [ "$prerelease" = true ]; then
  gh release edit "$tag" -R "$repo" --draft=false --prerelease=true --latest=false
else
  gh release edit "$tag" -R "$repo" --draft=false --prerelease=false --latest=true
fi

summary "GitHub Release: https://github.com/$repo/releases/tag/$tag"
