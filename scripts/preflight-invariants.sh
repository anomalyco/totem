#!/usr/bin/env bash
# Requires origin/dev. Use --allow-dirty only for a checkout with patches applied.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [[ $# -eq 0 ]]; then
  changes=$(git status --porcelain --untracked-files=normal)
  if [[ -n "$changes" ]]; then
    printf 'Preflight requires a clean working tree:\n%s\n' "$changes" >&2
    exit 1
  fi

  git verify-commit HEAD || {
    echo "Preflight requires a signed HEAD that Git can verify." >&2
    exit 1
  }
elif [[ $# -ne 1 || $1 != --allow-dirty ]]; then
  echo "Usage: $0 [--allow-dirty]" >&2
  exit 2
fi

# Include staged, unstaged and newly applied files when checking a patched tree.
github=$(
  git diff --no-renames --name-only origin/dev -- .github/ &&
    git ls-files --others --exclude-standard -- .github/
)
if [[ -n "$github" ]]; then
  printf 'Unexpected changes under .github/:\n%s\n' "$github" >&2
  exit 1
fi

# A rename into tests also creates a new Cargo test target.
tests=':(glob)**/tests/*.rs'
targets=$(
  git diff --no-renames --diff-filter=A --name-only origin/dev -- "$tests" &&
    git ls-files --others --exclude-standard -- "$tests"
)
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
  --test plain_log_lines \
  --test backup_coverage_e2e \
  --test apple_home_e2e \
  --test schema_definitions \
  --test unsafe_policy

cargo test --locked -p wrath-protocol --test openapi_tests
