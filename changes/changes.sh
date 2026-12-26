#!/usr/bin/env bash
# Writes build=true or build=false to GITHUB_OUTPUT. The answer is false only
# when every changed file matches SKIP_REGEX and, after a push, the commit
# before the push passed. Whenever it cannot be sure, the answer is true.
#
# EVENT       github.event_name
# REF_TYPE    github.ref_type
# BEFORE      github.event.before (pushes only)
# SKIP_REGEX  Extended regular expression for paths that need no build.
#
# Used only to ask about the previous push, so only on a branch push:
# GH_TOKEN             a token that may read workflow runs (actions: read)
# GITHUB_REPOSITORY    owner/name
# GITHUB_REF_NAME      the branch
# GITHUB_WORKFLOW_REF  owner/name/path of the workflow file@ref
#
# On a branch push a build is skipped only when the commit before the push has
# at least one push run of this workflow on this branch, and every such run is
# completed and successful. A run that is still going, was cancelled, failed,
# does not exist or cannot be read means build. Workflow runs are asked, not
# check runs: a check run belongs to a commit, not to a push.
#
# Needs a checkout with full history (fetch-depth: 0), and gh and jq.
set -euo pipefail

answer() {
  echo "changes: build=$1 ($2)"
  echo "build=$1" >>"$GITHUB_OUTPUT"
  exit 0
}

# require_green_push SHA: answers true unless the push that made SHA the head of
# the branch passed this workflow. Returns only when it did.
require_green_push() {
  local workflow runs found
  [ -n "${GH_TOKEN:-}" ] || answer true "no token to ask about the previous push"
  [ -n "${GITHUB_REPOSITORY:-}" ] && [ -n "${GITHUB_REF_NAME:-}" ] ||
    answer true "the repository or the branch is not known"
  # owner/name/.github/workflows/x.yml@refs/heads/y, without the first and last part.
  workflow="${GITHUB_WORKFLOW_REF:-}"
  workflow="${workflow#"${GITHUB_REPOSITORY}/"}"
  workflow="${workflow%%@refs/*}"
  [ -n "$workflow" ] || answer true "the workflow file is not known"

  runs="$(gh api --method GET "repos/${GITHUB_REPOSITORY}/actions/runs" \
    -f "head_sha=$1" -f event=push -f "branch=${GITHUB_REF_NAME}" -f per_page=100)" ||
    answer true "could not ask about the previous push; the job needs the permission actions: read"

  found="$(jq -r --arg workflow "$workflow" '
    if (.total_count | type) != "number" or (.workflow_runs | type) != "array"
    then error("not a list of runs")
    elif .total_count > (.workflow_runs | length)
    then "more runs than one answer holds"
    else
      [.workflow_runs[] | select((.path | split("@")[0]) == $workflow)]
      | if length == 0 then "no run of this workflow"
        else
          [.[] | select(.status != "completed" or .conclusion != "success")
               | .conclusion // .status]
          | if length == 0 then "passed" else unique | join(", ") end
        end
    end' <<<"$runs")" || answer true "could not read the answer about the previous push"
  [ "$found" = passed ] ||
    answer true "the previous push did not pass: ${found:-empty answer}"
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
  1)
    reason="every changed file matches the skip pattern"
    if [ "$EVENT" = push ]; then
      require_green_push "$base"
      reason="${reason} and the previous push passed"
    fi
    answer false "$reason"
    ;;
  *) answer true "the skip pattern is not valid" ;;
esac
