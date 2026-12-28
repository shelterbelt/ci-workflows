#!/usr/bin/env bash
# Writes the text that security-report left as the pull request comment: one
# comment, updated in place, and only while this run's head is the head of the
# pull request. It runs no code of the change and needs no checkout.
#
# NEEDS        toJSON(needs). The job that ran security-report hands over the
#              digest of the text as the output security-comment.
# GH_TOKEN     actions: read, pull-requests: write.
# EVENT, PR_NUMBER, PR_HEAD_SHA  from the event.
#
# Needs GITHUB_REPOSITORY, GITHUB_RUN_ID, RUNNER_TEMP, gh, jq and python3.
#
# The exit status is always 0. The verdict is given by security-report and does
# not depend on the comment, so whatever goes wrong here is a warning.
set -uo pipefail

MARKER='<!-- security-report -->'

here="$(cd "$(dirname "$0")" && pwd)"

warn() {
  echo "::warning::security-comment: $1"
}

# limited SECONDS COMMAND: a call that stalls must end.
limited() {
  if command -v timeout >/dev/null 2>&1; then
    timeout --kill-after=5 "$@"
  else
    shift
    "$@"
  fi
}

api() {
  limited 60 gh api "$@"
}

comment() {
  local repo="${GITHUB_REPOSITORY:?}" work why head ids id
  work="$(mktemp -d "${RUNNER_TEMP:?}/security-comment.XXXXXX")" ||
    { warn "no temporary folder, so no comment is written"; return; }
  why="$(bash "$here/../security-report/fetch-artifact.sh" security-comment "$work/text")" ||
    { warn "${why:-the text cannot be fetched}, so no comment is written"; return; }
  [ -f "$work/text/comment.md" ] ||
    { warn "the artifact security-comment holds no text, so no comment is written"; return; }

  head="$(api "repos/${repo}/pulls/${PR_NUMBER:?}" --jq .head.sha)" ||
    { warn "the pull request cannot be read, so no comment is written"; return; }
  if [ "$head" != "${PR_HEAD_SHA:-}" ]; then
    echo "security-comment: the pull request has a newer head, so its comment is left as it is"
    return
  fi
  ids="$(api --paginate "repos/${repo}/issues/${PR_NUMBER}/comments?per_page=100" \
    --jq ".[] | select(.user.login == \"github-actions[bot]\" and (.body | startswith(\"${MARKER}\"))) | .id")" ||
    { warn "the comments cannot be read, so no comment is written"; return; }
  id="${ids%%$'\n'*}"
  if [ -n "$id" ]; then
    api --method PATCH "repos/${repo}/issues/comments/${id}" -F "body=@$work/text/comment.md" >/dev/null ||
      { warn "the comment cannot be updated"; return; }
  else
    api --method POST "repos/${repo}/issues/${PR_NUMBER}/comments" -F "body=@$work/text/comment.md" >/dev/null ||
      { warn "the comment cannot be written"; return; }
  fi
  echo "security-comment: the comment is written"
}

if [ "${EVENT:-}" = pull_request ]; then
  # In a shell of its own, so that no failure in it changes the status.
  (comment) || warn "the comment could not be written"
else
  echo "security-comment: this run is not for a pull request, so there is no comment to write"
fi
exit 0
