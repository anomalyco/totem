#!/usr/bin/env bash
# publish-ghcr.sh <in-dir>: verifies the per-arch OCI tarballs produced by the
# unprivileged build-docker jobs, combines them into a multi-arch OCI image
# index using a SHA-256-pinned crane binary, and pushes to ghcr.io/anomalyco/totem
# (or prints the dry-run plan on check runs).
#
# Outputs image and digest to $GITHUB_OUTPUT when published so the caller can
# attach a Sigstore attestation to the pushed multi-arch digest.
. "$(dirname "$0")/lib.sh"

[ $# -eq 1 ] || die "Usage: $0 <in-dir>"
in=$(posix "$1")

image=${TOTEM_GHCR_IMAGE:-ghcr.io/anomalyco/totem}
version=${TOTEM_VERSION:?Set TOTEM_VERSION}
channel=${TOTEM_CHANNEL:?Set TOTEM_CHANNEL}
sha=${SHA:?Set SHA}
short_sha=${sha:0:12}

# Pinned crane release (google/go-containerregistry v0.22.1, linux/amd64).
crane_version="v0.22.1"
crane_url="https://github.com/google/go-containerregistry/releases/download/${crane_version}/go-containerregistry_Linux_x86_64.tar.gz"
crane_sha256="0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0"

amd64_tar="$in/build-oci-linux-amd64/totem-oci-linux-amd64.tar"
arm64_tar="$in/build-oci-linux-arm64/totem-oci-linux-arm64.tar"
[ -s "$amd64_tar" ] || die "Missing $amd64_tar"
[ -s "$arm64_tar" ] || die "Missing $arm64_tar"

verify_attestation "$amd64_tar"
verify_attestation "$arm64_tar"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSL --retry 5 --retry-all-errors "$crane_url" -o "$work/crane.tar.gz"
printf '%s  %s\n' "$crane_sha256" "$work/crane.tar.gz" | sha256 -c - > /dev/null ||
  die "crane tarball checksum mismatch."
mkdir -p "$work/bin" "$work/amd64" "$work/arm64"
tar -xzf "$work/crane.tar.gz" -C "$work/bin" crane
crane="$work/bin/crane"

tar -xf "$amd64_tar" -C "$work/amd64"
tar -xf "$arm64_tar" -C "$work/arm64"

"$crane" index append "$work/multi" -m "$work/amd64" -m "$work/arm64"
index_list=$("$crane" index list "$work/multi")
echo "$index_list"
grep -q 'linux/amd64' <<< "$index_list" || die "Multi-arch OCI index is missing linux/amd64."
grep -q 'linux/arm64' <<< "$index_list" || die "Multi-arch OCI index is missing linux/arm64."

tags=("$version" "sha-$short_sha")
case "$channel" in
  check)
    tags=("$version" "sha-$short_sha")
    ;;
  dev)
    tags+=("dev")
    ;;
  beta)
    tags+=("beta")
    ;;
  stable)
    major_minor=${version%.*}
    tags+=("$major_minor" "latest")
    ;;
  *)
    die "Unknown channel: $channel"
    ;;
esac

if dry_run; then
  summary "### GHCR (dry run)" "" "Verified multi-arch OCI index for $image (linux/amd64, linux/arm64)." "Would publish tags:"
  for t in "${tags[@]}"; do
    summary "- \`$image:$t\`"
  done
  exit 0
fi

: "${GH_TOKEN:?Set GH_TOKEN}"
: "${GITHUB_ACTOR:?Set GITHUB_ACTOR}"
printf '%s' "$GH_TOKEN" | "$crane" auth login ghcr.io -u "$GITHUB_ACTOR" --password-stdin

primary="${tags[0]}"
pushed=$("$crane" push --index "$work/multi" "$image:$primary")
digest=${pushed##*@}
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "Unexpected digest returned by crane push: $pushed"

for t in "${tags[@]:1}"; do
  "$crane" tag "$image@$digest" "$t"
done

remote_list=$("$crane" index list "$image@$digest")
echo "$remote_list"
grep -q 'linux/amd64' <<< "$remote_list" || die "Pushed index missing linux/amd64."
grep -q 'linux/arm64' <<< "$remote_list" || die "Pushed index missing linux/arm64."

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "image=$image"
    echo "digest=$digest"
  } >> "$GITHUB_OUTPUT"
fi

summary "### GHCR ($channel)" "" "Published \`$image@$digest\`:"
for t in "${tags[@]}"; do
  summary "- \`$image:$t\`"
done
