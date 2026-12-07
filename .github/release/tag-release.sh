#!/usr/bin/env bash
# tag-release.sh: pushes the lightweight tag TOTEM_RELEASE_TAG at the released
# commit SHA (the checked-out HEAD) using GH_TOKEN via a temporary GIT_ASKPASS
# helper (so checkout can keep persist-credentials: false). Runs last after
# publishing succeeds; tags trigger nothing. On check runs
# (TOTEM_RELEASE_TAG_TEST=1), pushes and deletes a throwaway v0.0.0-test-<run>
# tag to verify tagging works.
. "$(dirname "$0")/lib.sh"

tag=${TOTEM_RELEASE_TAG:?Set TOTEM_RELEASE_TAG}
sha=${SHA:?Set SHA}
: "${GH_TOKEN:?Set GH_TOKEN}"

[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-(beta\.[1-9][0-9]*|test-[0-9]+))?$ ]] ||
  die "Unexpected tag format: $tag."
[ "$(git rev-parse HEAD)" = "$sha" ] ||
  die "Checked-out HEAD is not the released commit $sha."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
umask 077
askpass="$work/askpass.sh"
cat > "$askpass" <<'ASKPASS'
#!/usr/bin/env bash
case "$1" in
  *Username*) printf '%s\n' "x-access-token" ;;
  *Password*) printf '%s\n' "$GH_TOKEN" ;;
  *) printf '\n' ;;
esac
ASKPASS
chmod 700 "$askpass"

git_cmd() {
  GIT_TERMINAL_PROMPT=0 GIT_ASKPASS="$askpass" command git -c core.hooksPath=/dev/null "$@"
}

existing=$(git_cmd ls-remote origin "refs/tags/$tag" | cut -f1)
if [ -n "$existing" ]; then
  [ "$existing" = "$sha" ] || die "Tag $tag already points to $existing, not $sha."
  echo "Tag $tag already points to $sha."
else
  git_cmd push -q origin "$sha:refs/tags/$tag"
  [ "$(git_cmd ls-remote origin "refs/tags/$tag" | cut -f1)" = "$sha" ] ||
    die "Tag $tag did not land on $sha."
  echo "Tagged $sha as $tag."
fi

if [ "${TOTEM_RELEASE_TAG_TEST:-}" = 1 ]; then
  git_cmd push -q origin ":refs/tags/$tag"
  [ -z "$(git_cmd ls-remote origin "refs/tags/$tag")" ] ||
    die "Could not delete throwaway test tag $tag."
  echo "Deleted throwaway test tag $tag."
fi
