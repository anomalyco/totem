#!/usr/bin/env bash
# A change to the core's kernel or grant model needs a decision record.
#
# Fails when crates/totem-core/src/kernel.rs or crates/totem-core/src/grant.rs changed in the
# range and no file under docs/decisions/ changed in the same range, unless a commit in the
# range carries the trailer "Decision-Record: none (<reason>)" with a reason.
#
# Usage: check-decision-record.sh <base> <head>
#   base: the commit the range starts after (a push's "before", a pull request's base). Empty
#         or all zeros (a new branch) means: from where <head> left origin/dev.
#   head: the last commit of the range.
set -euo pipefail

base=${1-}
head=${2:?usage: check-decision-record.sh <base> <head>}

guarded=(crates/totem-core/src/kernel.rs crates/totem-core/src/grant.rs)

if [[ -z "$base" || "$base" =~ ^0+$ ]]; then
    base=$(git merge-base origin/dev "$head" 2>/dev/null || git rev-list --max-parents=0 "$head" | tail -n 1)
fi

# Three dots: what the range itself changed, not what its base changed meanwhile.
changed=$(git diff --name-only "$base...$head")

touched=()
for file in "${guarded[@]}"; do
    if grep -qxF "$file" <<<"$changed"; then
        touched+=("$file")
    fi
done

if ((${#touched[@]} == 0)); then
    echo "No change to ${guarded[*]}: no decision record needed."
    exit 0
fi

if grep -q '^docs/decisions/' <<<"$changed"; then
    echo "${touched[*]} changed, and so did docs/decisions/:"
    grep '^docs/decisions/' <<<"$changed" | sed 's/^/  /'
    exit 0
fi

waiver=$(git log --format=%B "$base..$head" | grep -E '^Decision-Record: none \(.*[^ ].*\)[[:space:]]*$' | head -n 1 || true)
if [[ -n "$waiver" ]]; then
    echo "${touched[*]} changed without a record; a commit says why: $waiver"
    exit 0
fi

echo "::error::${touched[*]} changed in $base..$head but nothing under docs/decisions/ did." >&2
echo "Add docs/decisions/NNNN-title.md (problem, options, choice, cost), or, when the change" >&2
echo "decides nothing (a rename, a comment), add this trailer to a commit in the range:" >&2
echo "  Decision-Record: none (<reason>)" >&2
exit 1
