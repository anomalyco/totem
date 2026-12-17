#!/usr/bin/env bash
# Run from a clean checkout with origin/dev available and Git signature verification configured.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

changes=$(git status --porcelain --untracked-files=normal)
if [[ -n "$changes" ]]; then
  printf 'Preflight requires a clean working tree:\n%s\n' "$changes" >&2
  exit 1
fi

git verify-commit HEAD || {
  echo "Preflight requires a signed HEAD that Git can verify." >&2
  exit 1
}

github=$(git diff --name-only origin/dev HEAD -- .github/)
if [[ -n "$github" ]]; then
  printf 'Unexpected changes under .github/:\n%s\n' "$github" >&2
  exit 1
fi

# A rename into tests also creates a new Cargo test target.
targets=$(git diff --no-renames --diff-filter=A --name-only origin/dev HEAD -- ':(glob)**/tests/*.rs')
if [[ -n "$targets" ]]; then
  printf 'Extend existing integration tests instead of adding targets:\n%s\n' "$targets" >&2
  exit 1
fi

if [[ -f scripts/file-size.sh ]]; then
  bash scripts/file-size.sh
fi

cargo test --locked -p wrath-daemon \
  --test integration_boundaries \
  --test app_catalog_copy \
  --test docker_context \
  --test repo_paths \
  --test copy_rules \
  --test backup_coverage_e2e \
  --test apple_home_e2e \
  --test schema_definitions \
  --test unsafe_policy
