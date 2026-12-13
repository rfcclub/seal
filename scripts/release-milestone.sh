#!/usr/bin/env bash
# Milestone release, shared by orca, seal, hammerhead and pilotfish (docs/releasing.md).
#
#   check    validate the milestone and the commit; writes step outputs
#   notes    write the release notes to $NOTES_FILE
#   publish  tag $SHA, fill a draft release, upload and verify assets, then publish it
#
# Env: REPO (owner/name), SHA (the full commit being released, already checked out for
# check), MILESTONE_NUMBER or MILESTONE_TITLE, DEFAULT_BRANCH (default master).
# Every step can be rerun: an existing tag is reused only if it points to $SHA, a draft
# release is resumed, and a published release is left alone.
set -euo pipefail

err() { echo "::error::$*" >&2; exit 1; }
notice() { echo "::notice::$*"; }
out() { if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1" >> "$GITHUB_OUTPUT"; else echo "$1"; fi; }

: "${REPO:?REPO is required}"
: "${SHA:?SHA is required}"
BRANCH=${DEFAULT_BRANCH:-master}
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || err "SHA must be a full 40-character commit hash, got \"$SHA\"."

# GitHub lists come back 100 items a page; --paginate prints one JSON array per page.
list() { gh api --paginate "$1" | jq -s 'add // []'; }

milestone_json() {
  if [ -n "${MILESTONE_NUMBER:-}" ]; then
    gh api "repos/$REPO/milestones/$MILESTONE_NUMBER"
  else
    : "${MILESTONE_TITLE:?MILESTONE_NUMBER or MILESTONE_TITLE is required}"
    list "repos/$REPO/milestones?state=all&per_page=100" | jq --arg t "$MILESTONE_TITLE" 'map(select(.title == $t)) | first'
  fi
}

# The commit a tag on origin points to (peeled for annotated tags), or nothing.
remote_tag_commit() {
  git ls-remote --tags origin "refs/tags/$1" "refs/tags/$1^{}" | awk '{print $1}' | tail -n 1
}

# The release for a tag, drafts included, or null. GitHub can detach a release from its tag
# (an update that leaves tag_name out does this to a draft) and give it an "untagged-..."
# tag_name. Such a release counts only if it is named after the tag and its notes name
# $SHA, as this script writes them; more than one such release, or one named after the
# tag whose notes do not name $SHA, stops the release for a maintainer to sort out.
find_release() {
  local all exact detached n
  all=$(list "repos/$REPO/releases?per_page=100")
  exact=$(jq --arg t "$1" 'map(select(.tag_name == $t)) | first' <<<"$all")
  if [ "$exact" != "null" ]; then echo "$exact"; return 0; fi
  detached=$(jq --arg t "$1" 'map(select(.name == $t and (.tag_name | startswith("untagged-"))))' <<<"$all")
  n=$(jq length <<<"$detached")
  [ "$n" -le 1 ] || err "$n releases named $1 are detached from any tag. Keep the right one, delete the others, then rerun."
  if [ "$n" = 1 ] && ! jq -e --arg c "Commit: $SHA" '.[0].body // "" | split("\n") | map(rtrimstr("\r")) | index($c)' <<<"$detached" >/dev/null; then
    err "Release $1 ($(jq -r '.[0].id' <<<"$detached")) is detached from its tag and its notes do not name $SHA, so it cannot be confirmed as this release. Check it by hand."
  fi
  jq 'first' <<<"$detached"
}

cmd_check() {
  local m title version state open number tag_commit rel
  m=$(milestone_json)
  if [ -z "$m" ] || [ "$m" = "null" ]; then err "No milestone ${MILESTONE_NUMBER:-${MILESTONE_TITLE:-}}."; fi
  title=$(jq -r .title <<<"$m")
  if ! [[ "$title" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    notice "Milestone \"$title\" is not a version (vX.Y.Z or vX.Y.Z-pre), so nothing is released."
    out release=false
    return 0
  fi
  [ "$(git rev-parse HEAD)" = "$SHA" ] || err "The checkout is $(git rev-parse HEAD), not $SHA."
  git fetch -q origin "$BRANCH"
  git merge-base --is-ancestor "$SHA" FETCH_HEAD || err "$SHA is not on $BRANCH."
  version=$(node -p "require('./package.json').version")
  [ "$title" = "v$version" ] || err "Milestone $title does not match package.json at $SHA (v$version). Bump the version on $BRANCH first, then close the milestone again."
  state=$(jq -r .state <<<"$m")
  open=$(jq -r .open_issues <<<"$m")
  number=$(jq -r .number <<<"$m")
  [ "$state" = "closed" ] || err "Milestone $title is still open. Close it to release."
  [ "$open" = "0" ] || err "Milestone $title still has $open open issue(s) or PR(s). Close or move them, then close the milestone again."
  tag_commit=$(remote_tag_commit "$title")
  if [ -n "$tag_commit" ] && [ "$tag_commit" != "$SHA" ]; then
    err "Tag $title already exists at $tag_commit, not $SHA. Nothing is released."
  fi
  rel=$(find_release "$title")
  if [ "$rel" != "null" ] && [ "$(jq -r .draft <<<"$rel")" = "false" ] && [ "$(jq -r .tag_name <<<"$rel")" = "$title" ]; then
    [ "$tag_commit" = "$SHA" ] || err "Release $title is published but its tag does not point to $SHA."
    notice "Release $title is already published at $SHA. Nothing to do."
    out release=false
    return 0
  fi
  if [ -n "$tag_commit" ]; then notice "Tag $title already points to $SHA; resuming the release."; fi
  out release=true
  out "version=$version"
  out "tag=$title"
  out "milestone=$number"
  if [[ "$version" == *-* ]]; then out prerelease=true; else out prerelease=false; fi
}

cmd_notes() {
  : "${MILESTONE_NUMBER:?}" "${TAG:?}" "${NOTES_FILE:?}"
  local m items desc
  m=$(gh api "repos/$REPO/milestones/$MILESTONE_NUMBER")
  items=$(list "repos/$REPO/issues?milestone=$MILESTONE_NUMBER&state=closed&per_page=100")
  desc=$(jq -r '.description // ""' <<<"$m")
  {
    echo "Milestone: [$TAG](https://github.com/$REPO/milestone/$MILESTONE_NUMBER?closed=1)"
    echo
    echo "Commit: $SHA"
    echo
    if [ -n "$desc" ]; then echo "$desc"; echo; fi
    echo "## Issues"
    jq -r '[.[] | select(.pull_request | not)] | if length == 0 then "- none" else .[] | "- #\(.number) \(.title)" end' <<<"$items"
    echo
    echo "## Pull requests"
    jq -r '[.[] | select(.pull_request)] | if length == 0 then "- none" else .[] | "- #\(.number) \(.title)" end' <<<"$items"
    if [ -n "${NOTES_EXTRA:-}" ]; then echo; echo "$NOTES_EXTRA"; fi
    echo
    echo "Not published to npm."
  } > "$NOTES_FILE"
  cat "$NOTES_FILE"
}

sha_of() { sha256sum "$1" | awk '{print $1}'; }

cmd_publish() {
  : "${TAG:?}" "${NOTES_FILE:?}"
  local prerelease=${PRERELEASE:-false} assets_dir=${ASSETS_DIR:-}
  local tag_commit rel id draft assets f name aid got final
  tag_commit=$(remote_tag_commit "$TAG")
  if [ -z "$tag_commit" ]; then
    git push origin "$SHA:refs/tags/$TAG"
    tag_commit=$(remote_tag_commit "$TAG")
  fi
  [ "$tag_commit" = "$SHA" ] || err "Tag $TAG points to ${tag_commit:-nothing}, not $SHA."

  rel=$(find_release "$TAG")
  if [ "$rel" = "null" ]; then
    rel=$(gh api -X POST "repos/$REPO/releases" -f tag_name="$TAG" -f name="$TAG" \
      -F body=@"$NOTES_FILE" -F draft=true -F prerelease="$prerelease")
  elif [ "$(jq -r .draft <<<"$rel")" = "false" ] && [ "$(jq -r .tag_name <<<"$rel")" = "$TAG" ]; then
    notice "Release $TAG is already published. Nothing to do."
    return 0
  fi
  id=$(jq -r .id <<<"$rel")
  draft=$(jq -r .draft <<<"$rel")

  # A draft is filled and its assets uploaded. A release that was published but detached
  # from its tag keeps what it has: its assets are only checked below.
  if [ "$draft" = "true" ]; then
    # Every update names the tag: an update without tag_name can detach a draft from it.
    gh api -X PATCH "repos/$REPO/releases/$id" -f tag_name="$TAG" -F body=@"$NOTES_FILE" -F prerelease="$prerelease" >/dev/null
    if [ -n "$assets_dir" ]; then
      for f in "$assets_dir"/*; do
        name=$(basename "$f")
        assets=$(gh api "repos/$REPO/releases/$id/assets?per_page=100")
        aid=$(jq -r --arg n "$name" '.[] | select(.name == $n) | .id' <<<"$assets")
        if [ -n "$aid" ]; then gh api -X DELETE "repos/$REPO/releases/assets/$aid" >/dev/null; fi
        gh api -X POST "https://uploads.github.com/repos/$REPO/releases/$id/assets?name=$name" \
          -H "Content-Type: application/octet-stream" --input "$f" >/dev/null
      done
    fi
  fi

  if [ -n "$assets_dir" ]; then
    assets=$(gh api "repos/$REPO/releases/$id/assets?per_page=100")
    for f in "$assets_dir"/*; do
      name=$(basename "$f")
      aid=$(jq -r --arg n "$name" '.[] | select(.name == $n) | .id' <<<"$assets")
      [ -n "$aid" ] || err "Release $TAG is missing the asset $name."
      got=$(gh api -H "Accept: application/octet-stream" "repos/$REPO/releases/assets/$aid" | sha256sum | awk '{print $1}')
      [ "$got" = "$(sha_of "$f")" ] || err "Asset $name on release $TAG does not match the packed file."
    done
  fi

  if [ "$draft" = "true" ]; then
    gh api -X PATCH "repos/$REPO/releases/$id" -f tag_name="$TAG" -F draft=false >/dev/null
  else
    gh api -X PATCH "repos/$REPO/releases/$id" -f tag_name="$TAG" >/dev/null
    notice "Release $TAG was published detached from its tag; its assets match, so it is now attached to $TAG."
  fi
  final=$(gh api "repos/$REPO/releases/$id")
  [ "$(jq -r .draft <<<"$final")" = "false" ] || err "Release $TAG is still a draft."
  [ "$(jq -r .tag_name <<<"$final")" = "$TAG" ] || err "Release $TAG has the wrong tag."
  echo "Released $TAG at $SHA."
}

case "${1:-}" in
  check) cmd_check ;;
  notes) cmd_notes ;;
  publish) cmd_publish ;;
  *) echo "usage: $0 check|notes|publish" >&2; exit 2 ;;
esac
