#!/usr/bin/env bash
# Tests for release-milestone.sh against a local git remote and a fake `gh api`.
# Run: bash scripts/test-release-milestone.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/release-milestone.sh"
FAKE="$HERE/release-test/fake-gh.py"
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
mkdir -p "$ROOT/bin"
printf '#!/bin/sh\nexec python3 "%s" "$@"\n' "$FAKE" > "$ROOT/bin/gh"
chmod +x "$ROOT/bin/gh"
export PATH="$ROOT/bin:$PATH" REPO=acme/pkg
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=push.negotiate GIT_CONFIG_VALUE_0=false
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com
pass=0

ok() { echo "ok - $1"; pass=$((pass + 1)); }
die() { echo "not ok - $1" >&2; exit 1; }

# A fresh remote with two commits on master that share version 1.2.3-beta.1:
# A (the commit the milestone decided on) and B (pushed after the milestone closed).
setup() {
  local t="$ROOT/$1"
  rm -rf "$t"; mkdir -p "$t"
  git init -q --bare -b master "$t/origin.git"
  git clone -q "$t/origin.git" "$t/work" 2>/dev/null
  cd "$t/work"
  echo '{"name":"pkg","version":"1.2.3-beta.1"}' > package.json
  git add package.json && git commit -q -m A
  A=$(git rev-parse HEAD)
  echo b > b.txt && git add b.txt && git commit -q -m B
  B=$(git rev-parse HEAD)
  git push -q origin master
  git checkout -q "$A"
  export SHA=$A FAKE_GH_STATE="$t/state.json"
  python3 - "$FAKE_GH_STATE" <<'PY'
import json, sys
json.dump({"milestones": [{"number": 7, "title": "v1.2.3-beta.1", "state": "closed", "open_issues": 0, "description": "Train note."}],
           "issues": [], "releases": [], "fail": []}, open(sys.argv[1], "w"))
PY
  mkdir -p "$t/assets"; echo tarball > "$t/assets/pkg-1.2.3-beta.1.tgz"; echo sum > "$t/assets/pkg-1.2.3-beta.1.tgz.sha256"
  ASSETS="$t/assets"
  echo "notes" > "$t/notes.md"; NOTES="$t/notes.md"
}
state() { python3 -c "import json,sys;s=json.load(open('$FAKE_GH_STATE'));print(eval(sys.argv[1]))" "$1"; }
set_state() { python3 -c "import json,sys;p='$FAKE_GH_STATE';s=json.load(open(p));exec(sys.argv[1]);json.dump(s,open(p,'w'))" "$1"; }
check() { GITHUB_OUTPUT="$1" MILESTONE_NUMBER=${MN-7} MILESTONE_TITLE=${MT:-} bash "$SCRIPT" check; }
publish() { TAG=v1.2.3-beta.1 NOTES_FILE="$NOTES" ASSETS_DIR="${1-$ASSETS}" PRERELEASE=true bash "$SCRIPT" publish; }
tag_at() { git ls-remote --tags origin refs/tags/v1.2.3-beta.1 | awk '{print $1}'; }

# 1. master moves after the milestone closes: the release still tags the decided commit.
setup pin
check "$ROOT/out1" >/dev/null
grep -qx release=true "$ROOT/out1" || die "pin: check should release"
publish >/dev/null
[ "$(tag_at)" = "$A" ] || die "pin: tag should point to A, not master ($B)"
[ "$(state 'len(s["releases"])')" = 1 ] && [ "$(state 's["releases"][0]["draft"]')" = False ] || die "pin: one published release"
[ "$(state 's["releases"][0]["tag_name"]')" = v1.2.3-beta.1 ] || die "pin: release keeps its tag through every update"
ok "tags the commit the milestone decided on, not a later master"

# 2. release creation fails after the tag was pushed: a rerun resumes and publishes once.
setup tag-then-fail
set_state 's["fail"]=["create_release"]'
check "$ROOT/out2" >/dev/null
if publish >/dev/null 2>&1; then die "tag-then-fail: first publish should fail"; fi
[ "$(tag_at)" = "$A" ] || die "tag-then-fail: tag should exist at A"
[ "$(state 'len(s["releases"])')" = 0 ] || die "tag-then-fail: no release yet"
check "$ROOT/out2b" >/dev/null
grep -qx release=true "$ROOT/out2b" || die "tag-then-fail: rerun check should resume"
publish >/dev/null
[ "$(state 'len(s["releases"])')" = 1 ] && [ "$(state 's["releases"][0]["draft"]')" = False ] || die "tag-then-fail: one published release"
ok "resumes after the tag was pushed and the release failed"

# 3. the second asset upload fails: the draft stays unpublished; a rerun completes it.
setup upload-fail
set_state 's["fail"]=["upload:1"]'
check "$ROOT/out3" >/dev/null
if publish >/dev/null 2>&1; then die "upload-fail: first publish should fail"; fi
[ "$(state 's["releases"][0]["draft"]')" = True ] || die "upload-fail: release should still be a draft"
[ "$(state 'len(s["releases"][0]["assets"])')" = 1 ] || die "upload-fail: one asset uploaded"
publish >/dev/null
[ "$(state 'len(s["releases"])')" = 1 ] || die "upload-fail: still one release"
[ "$(state 's["releases"][0]["draft"]')" = False ] || die "upload-fail: published"
[ "$(state 'sorted(a["name"] for a in s["releases"][0]["assets"])')" = "['pkg-1.2.3-beta.1.tgz', 'pkg-1.2.3-beta.1.tgz.sha256']" ] || die "upload-fail: both assets, once each"
[ "$(state 'bytes.fromhex(next(a["data"] for a in s["releases"][0]["assets"] if a["name"].endswith(".tgz"))).decode()')" = "tarball" ] || die "upload-fail: asset content"
ok "keeps the release a draft until every asset is uploaded and verified"

# 4. a tag that points elsewhere is refused.
setup conflict
git push -q origin "$B:refs/tags/v1.2.3-beta.1"
if check "$ROOT/out4" >/dev/null 2>"$ROOT/err4"; then die "conflict: check should fail"; fi
grep -q "already exists at $B" "$ROOT/err4" || die "conflict: message"
if publish >/dev/null 2>&1; then die "conflict: publish should fail"; fi
[ "$(state 'len(s["releases"])')" = 0 ] || die "conflict: no release"
ok "refuses a tag that points to another commit"

# 5. an already published release is left alone.
setup published
check "$ROOT/out5" >/dev/null; publish >/dev/null
check "$ROOT/out5b" >/dev/null
grep -qx release=false "$ROOT/out5b" || die "published: rerun should do nothing"
publish >/dev/null
[ "$(state 'len(s["releases"])')" = 1 ] || die "published: still one release"
ok "does nothing when the release is already published"

# 6. a manual run finds a milestone past the first page, and notes list >100 items.
setup paging
set_state '
s["milestones"] = [{"number": n, "title": f"plan {n}", "state": "open", "open_issues": 0} for n in range(1, 131)]
s["milestones"].append({"number": 131, "title": "v1.2.3-beta.1", "state": "closed", "open_issues": 0, "description": ""})
s["issues"] = [{"number": n, "title": f"item {n}", "state": "closed", "milestone": 131, **({"pull_request": {}} if n % 2 else {})} for n in range(1, 121)]'
MN="" MT=v1.2.3-beta.1 check "$ROOT/out6" >/dev/null
grep -qx milestone=131 "$ROOT/out6" || die "paging: milestone on page 2"
MILESTONE_NUMBER=131 TAG=v1.2.3-beta.1 NOTES_FILE="$ROOT/notes6" bash "$SCRIPT" notes >/dev/null
[ "$(grep -c '^- #' "$ROOT/notes6")" = 120 ] || die "paging: notes should list 120 items"
grep -q "Commit: $A" "$ROOT/notes6" || die "paging: notes name the commit"
ok "paginates milestone lookup and release notes"

# 7. guards: a commit not on master, an open milestone, a version mismatch, a non-version title.
setup guards
git checkout -q -b side "$A"; echo s > s.txt; git add s.txt; git commit -q -m side
SIDE=$(git rev-parse HEAD)
if SHA=$SIDE check "$ROOT/out7" >/dev/null 2>&1; then die "guards: commit off master"; fi
git checkout -q "$A"
set_state 's["milestones"][0]["state"]="open"'
if check "$ROOT/out7" >/dev/null 2>&1; then die "guards: open milestone"; fi
set_state 's["milestones"][0].update(state="closed", title="v9.9.9")'
if check "$ROOT/out7" >/dev/null 2>&1; then die "guards: version mismatch"; fi
set_state 's["milestones"][0]["title"]="forge prep"'
check "$ROOT/out7b" >/dev/null
grep -qx release=false "$ROOT/out7b" || die "guards: non-version milestone is skipped"
if SHA=master check "$ROOT/out7" >/dev/null 2>&1; then die "guards: SHA must be a full hash"; fi
ok "refuses off-branch commits, open milestones, mismatched versions and short SHAs"

# 8. GitHub detached a release from its tag (tag_name "untagged-..."): a draft whose notes
# name the commit is resumed, not duplicated, and a published one is reattached once its
# assets match the packed files.
setup untagged
git push -q origin "$A:refs/tags/v1.2.3-beta.1"
set_state 's["releases"]=[{"id":5,"tag_name":"untagged-5","name":"v1.2.3-beta.1","body":"Milestone\r\n\r\nCommit: '"$A"'\r\n","draft":True,"prerelease":True,"assets":[]}]'
check "$ROOT/out8" >/dev/null
grep -qx release=true "$ROOT/out8" || die "untagged: a detached draft should be resumed"
publish >/dev/null
[ "$(state 'len(s["releases"])')" = 1 ] || die "untagged: no second release"
[ "$(state '(s["releases"][0]["draft"], s["releases"][0]["tag_name"])')" = "(False, 'v1.2.3-beta.1')" ] || die "untagged: draft published with its tag"
set_state 's["releases"][0]["tag_name"]="untagged-5"; s["releases"][0]["body"]="Commit: '"$A"'"'
check "$ROOT/out8b" >/dev/null
grep -qx release=true "$ROOT/out8b" || die "untagged: a published release without its tag is not done"
publish >/dev/null
[ "$(state 'len(s["releases"])')" = 1 ] || die "untagged: still one release"
[ "$(state 's["releases"][0]["tag_name"]')" = v1.2.3-beta.1 ] || die "untagged: published release reattached to its tag"
check "$ROOT/out8c" >/dev/null
grep -qx release=false "$ROOT/out8c" || die "untagged: nothing left to do once reattached"
ok "resumes or reattaches a release GitHub detached from its tag"

# 9. a published, detached release whose assets are missing or differ is not reattached.
setup untagged-assets
git push -q origin "$A:refs/tags/v1.2.3-beta.1"
set_state 's["releases"]=[{"id":5,"tag_name":"untagged-5","name":"v1.2.3-beta.1","body":"Commit: '"$A"'","draft":False,"prerelease":True,"assets":[{"id":6,"name":"pkg-1.2.3-beta.1.tgz","data":"6f74686572"}]}]'
if publish >/dev/null 2>&1; then die "untagged-assets: missing asset should stop"; fi
set_state 's["releases"][0]["assets"].append({"id":7,"name":"pkg-1.2.3-beta.1.tgz.sha256","data":open("'"$ASSETS"'/pkg-1.2.3-beta.1.tgz.sha256","rb").read().hex()})'
if publish >/dev/null 2>&1; then die "untagged-assets: a different tarball should stop"; fi
[ "$(state 's["releases"][0]["tag_name"]')" = untagged-5 ] || die "untagged-assets: release left as it was"
[ "$(state '[a["data"] for a in s["releases"][0]["assets"] if a["id"]==6][0]')" = 6f74686572 ] || die "untagged-assets: published assets are not replaced"
ok "does not reattach a detached release whose assets are missing or differ"

# 10. detached releases that cannot be told apart, or tied to this commit, stop the run.
setup untagged-ambiguous
git push -q origin "$A:refs/tags/v1.2.3-beta.1"
set_state 's["releases"]=[{"id":5,"tag_name":"untagged-5","name":"v1.2.3-beta.1","body":"Commit: '"$A"'","draft":True,"prerelease":True,"assets":[]},{"id":6,"tag_name":"untagged-6","name":"v1.2.3-beta.1","body":"Commit: '"$A"'","draft":True,"prerelease":True,"assets":[]}]'
if check "$ROOT/out10" >/dev/null 2>&1; then die "untagged-ambiguous: two candidates should stop the check"; fi
if publish >/dev/null 2>&1; then die "untagged-ambiguous: two candidates should stop publish"; fi
set_state 's["releases"]=[{"id":5,"tag_name":"untagged-5","name":"v1.2.3-beta.1","body":"Commit: '"$B"'","draft":True,"prerelease":True,"assets":[]}]'
if publish >/dev/null 2>&1; then die "untagged-ambiguous: notes for another commit should stop"; fi
set_state 's["releases"][0]["body"]="hand-made"'
if publish >/dev/null 2>&1; then die "untagged-ambiguous: notes without a commit should stop"; fi
[ "$(state '[(r["draft"], r["tag_name"]) for r in s["releases"]]')" = "[(True, 'untagged-5')]" ] || die "untagged-ambiguous: nothing changed"
ok "stops when a detached release is ambiguous or not tied to this commit"

echo "$pass tests passed"
