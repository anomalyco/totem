#!/usr/bin/env bash
# assemble.sh <in> <dist>: gathers the 4 verified release tarballs from
# <in>/<artifact>/ into <dist>, enforces an exact allow-list (refusing any
# unexpected files or stray binaries such as totem-server), and writes a
# deterministic top-level SHA256SUMS.
. "$(dirname "$0")/lib.sh"

[ $# -eq 2 ] || die "Usage: $0 <in> <dist>"
in=$(posix "$1")
dist=$(posix "$2")
v=${TOTEM_VERSION:?Set TOTEM_VERSION}

expected_targets=(linux-x64 linux-arm64 macos-arm64 macos-x64)

rm -rf "$dist"
mkdir -p "$dist"

shopt -s nullglob
for file in "$in"/*/*; do
  [ -f "$file" ] || continue
  name=$(basename "$file")
  dir_name=$(basename "$(dirname "$file")")
  [ "$name" = SHA256SUMS ] && continue
  if [ "$dir_name" = attestation ] && [ "$name" = attestation.sigstore.json ]; then
    continue
  fi
  case "$name" in
    "totem-${v}-linux-x64.tar.gz" | \
    "totem-${v}-linux-arm64.tar.gz" | \
    "totem-${v}-macos-arm64.tar.gz" | \
    "totem-${v}-macos-x64.tar.gz")
      ;;
    *)
      die "$name is not an expected release tarball for Totem $v."
      ;;
  esac
  [ ! -e "$dist/$name" ] || die "Duplicate release tarball: $name."
  cp "$file" "$dist/$name"
done

for target in "${expected_targets[@]}"; do
  archive="$dist/totem-${v}-${target}.tar.gz"
  [ -s "$archive" ] || die "Missing expected release tarball: $(basename "$archive")."
  listing=$(tar -tzf "$archive")
  if grep -Eq '(^|/)totem-server$' <<< "$listing"; then
    die "Unexpected totem-server binary found inside $(basename "$archive")."
  fi
  for required in bin/totemd bin/totem bin/totem-mcp share/totem/ui/index.html LICENSE-APACHE LICENSE-MIT; do
    if ! grep -Fq "/${required}" <<< "$listing"; then
      die "Missing $required inside $(basename "$archive")."
    fi
  done
done

(
  cd "$dist"
  manifest=$(mktemp)
  for target in $(printf '%s\n' "${expected_targets[@]}" | LC_ALL=C sort); do
    sha256 "totem-${v}-${target}.tar.gz"
  done > "$manifest"
  mv "$manifest" SHA256SUMS
  ls -la
  cat SHA256SUMS
) | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
