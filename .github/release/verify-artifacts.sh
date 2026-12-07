#!/usr/bin/env bash
# verify-artifacts.sh <dir>: verifies every downloaded artifact in <dir>/<name>.
# Its SHA256SUMS must match the digest reported by the job that built it
# (TOTEM_DIGESTS="name=digest ..."), every listed file must match its hash,
# and no unlisted files may exist.
. "$(dirname "$0")/lib.sh"

[ $# -eq 1 ] || die "Usage: $0 <dir>"
root=$(posix "$1")

# download-artifact unpacks a single matching artifact directly into <dir>;
# move it back under <dir>/<name> using its manifest digest.
if [ -f "$root/SHA256SUMS" ]; then
  lone=$(sha256 "$root/SHA256SUMS" | cut -c1-64)
  name=""
  for pair in ${TOTEM_DIGESTS:-}; do
    if [ "${pair#*=}" = "$lone" ]; then
      name=${pair%%=*}
    fi
  done
  [ -n "$name" ] || die "Downloaded artifact SHA256SUMS has no matching reported digest"
  staging=$(mktemp -d)
  find "$root" -mindepth 1 -maxdepth 1 -exec mv {} "$staging/" \;
  mv "$staging" "$root/$name"
fi

shopt -s nullglob
found=0
for dir in "$root"/*/; do
  name=$(basename "$dir")
  digest=""
  for pair in ${TOTEM_DIGESTS:-}; do
    if [ "${pair%%=*}" = "$name" ]; then
      digest=${pair#*=}
    fi
  done
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "No digest was reported for $name"
  (
    cd "$dir"
    [ -f SHA256SUMS ] || die "Missing SHA256SUMS in $name"
    [ "$(sha256 SHA256SUMS | cut -c1-64)" = "$digest" ] || die "SHA256SUMS digest mismatch in $name"
    sha256 -c SHA256SUMS > /dev/null || die "Checksum mismatch in $name"
    diff \
      <(find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort) \
      <(cut -c67- SHA256SUMS | LC_ALL=C sort) ||
      die "Unexpected or missing files in $name"
  )
  echo "verified $name ($digest)"
  found=$((found + 1))
done
[ "$found" -gt 0 ] || die "No artifacts in $root"
