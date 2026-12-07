# shellcheck shell=bash
# Shared helpers for the release scripts. Sourced, never executed.
#
# .github/release/ and .github/workflows/release.yml form the release
# boundary (docs/releasing.md). Jobs running in the release environment
# check out only .github/release/ (plus docs/releases/ for release notes)
# and run only these scripts and SHA-pinned actions on verified artifacts
# treated as data.

set -euo pipefail
if [ "${BASH_VERSINFO[0]}" -gt 4 ] || { [ "${BASH_VERSINFO[0]}" = 4 ] && [ "${BASH_VERSINFO[1]}" -ge 4 ]; }; then
  shopt -s inherit_errexit
fi

die() {
  echo "::error::$*" >&2
  exit 1
}

dry_run() {
  [ "${TOTEM_DRY_RUN:-false}" = true ]
}

sha256() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

# Windows runners pass D:\a\_temp paths; Git Bash tools want /d/a/_temp.
posix() {
  if command -v cygpath > /dev/null 2>&1; then
    cygpath -u "$1"
  else
    printf '%s' "$1"
  fi
}

summary() {
  printf '%s\n' "$@"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '%s\n' "$@" >> "$GITHUB_STEP_SUMMARY"
  fi
}

# Verifies that a file was attested by this workflow on refs/heads/dev.
verify_attestation() {
  local file=$1
  gh attestation verify "$file" \
    --repo "$GITHUB_REPOSITORY" \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml" \
    --source-ref refs/heads/dev > /dev/null ||
    die "No valid build attestation from this workflow on dev for $(basename "$file")"
}
