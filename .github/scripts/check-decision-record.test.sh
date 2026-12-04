#!/usr/bin/env bash
# Tests check-decision-record.sh against a throwaway repository.
# Usage: .github/scripts/check-decision-record.test.sh (from anywhere).
set -euo pipefail

check=$(cd "$(dirname "$0")" && pwd)/check-decision-record.sh
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
cd "$repo"

git init -q -b dev
git config user.name "Decision Record Test"
git config user.email "test@example.invalid"
# Fixture commits only: the throwaway repository has no signing key.
git config commit.gpgsign false

mkdir -p crates/totem-core/src docs/decisions
echo "kernel" >crates/totem-core/src/kernel.rs
echo "grant" >crates/totem-core/src/grant.rs
echo "bus" >crates/totem-core/src/bus.rs
git add -A && git commit -q -m "start"

failures=0
expect() {
    local want=$1 label=$2 base=$3 head=$4 got=0
    "$check" "$base" "$head" >/dev/null 2>&1 || got=$?
    if [[ "$want" == pass && $got -ne 0 ]] || [[ "$want" == fail && $got -eq 0 ]]; then
        echo "FAIL: $label (wanted $want, exit $got)"
        failures=$((failures + 1))
    else
        echo "ok:   $label"
    fi
}

start=$(git rev-parse HEAD)

echo "bus 2" >crates/totem-core/src/bus.rs
git commit -qam "bus only"
expect pass "a change outside kernel.rs and grant.rs needs no record" "$start" HEAD

base=$(git rev-parse HEAD)
echo "kernel 2" >crates/totem-core/src/kernel.rs
git commit -qam "kernel change"
expect fail "a kernel change with no record fails" "$base" HEAD

echo "# 0002" >docs/decisions/0002-x.md
git add -A && git commit -q -m "record"
expect pass "a kernel change with a record in the same range passes" "$base" HEAD

base=$(git rev-parse HEAD)
echo "grant 2" >crates/totem-core/src/grant.rs
git commit -qam "grant rename" -m "Decision-Record: none (renames a local variable)"
expect pass "a grant change with a waiver trailer passes" "$base" HEAD

base=$(git rev-parse HEAD)
echo "grant 3" >crates/totem-core/src/grant.rs
git commit -qam "grant change" -m "Decision-Record: none ()"
expect fail "a waiver with no reason fails" "$base" HEAD

git checkout -q -b feature "$base"
echo "grant 4" >crates/totem-core/src/grant.rs
git commit -qam "grant on a branch"
git update-ref refs/remotes/origin/dev dev
expect fail "a new branch (zero base) is checked from where it left origin/dev" 0000000000000000000000000000000000000000 HEAD

if ((failures > 0)); then
    echo "$failures case(s) failed"
    exit 1
fi
echo "all cases passed"
