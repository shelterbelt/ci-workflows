#!/usr/bin/env bash
# Writes build=true or build=false to GITHUB_OUTPUT. The answer is false only
# when every changed file matches SKIP_REGEX. Whenever it cannot be sure, the
# answer is true.
#
# EVENT       github.event_name
# REF_TYPE    github.ref_type
# BEFORE      github.event.before (pushes only)
# SKIP_REGEX  Extended regular expression for paths that need no build.
#
# Needs a checkout with full history (fetch-depth: 0).
set -euo pipefail

answer() {
  echo "changes: build=$1 ($2)"
  echo "build=$1" >>"$GITHUB_OUTPUT"
  exit 0
}

case "${EVENT:-}/${REF_TYPE:-}" in
  pull_request/*)
    # The default checkout is the merge of the branch into its base, so the
    # first parent is the base. Any other checkout would hide earlier commits.
    git rev-parse -q --verify 'HEAD^2' >/dev/null 2>&1 ||
      answer true "the checkout is not the pull request's merge commit"
    base='HEAD^1'
    ;;
  push/branch) base="${BEFORE:-}" ;;
  *) answer true "tags and manual runs always build" ;;
esac

if [ -z "$base" ] || ! git rev-parse -q --verify "${base}^{commit}" >/dev/null 2>&1; then
  answer true "no base commit to compare with"
fi

pattern="${SKIP_REGEX:-}"
[ -n "$pattern" ] || answer true "the skip pattern is empty"
# A trailing line break or an empty alternative would match every file.
if grep -qE -- "$pattern" <<<"" 2>/dev/null; then
  answer true "the skip pattern matches everything"
fi

# --no-renames lists both sides of a rename, so a source file moved into a
# skipped path still counts.
files="$(git -c core.quotePath=false diff --name-only --no-renames "$base" HEAD)" ||
  answer true "could not list the changed files"
[ -n "$files" ] || answer true "no changed files"

# File names are untrusted: stop the runner reading them as commands.
token="changes-$$-${RANDOM}${RANDOM}"
echo "changes: changed files"
echo "::stop-commands::${token}"
sed 's/^/  /' <<<"$files"
echo "::${token}::"

rc=0
grep -qvE -- "$pattern" <<<"$files" || rc=$?
case "$rc" in
  0) answer true "a changed file is outside the skip pattern" ;;
  1) answer false "every changed file matches the skip pattern" ;;
  *) answer true "the skip pattern is not valid" ;;
esac
