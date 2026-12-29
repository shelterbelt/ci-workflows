#!/usr/bin/env bash
# For the weekly and the manual run: warns when what the next push is judged from
# is about to be lost. GitHub deletes runs after the retention period of the
# repository. A red push is known only by its run, and so is the last pass.
#
# It warns and changes nothing: the exit status is 0 and no verdict reads it.
#
# GH_TOKEN             a token with actions: read
# DEFAULT_BRANCH       the branch whose push runs are read
# GITHUB_REPOSITORY    owner/name
# RETRY_WAIT_SECONDS   wait between two tries of a question. Default 10.
#
# Needs gh and jq.
#
# Output, written to GITHUB_OUTPUT: warning (one line, empty when there is nothing
# to say).
set -uo pipefail

job=security
TRIES=3
LOOKS=30
# Under 60 days, after which GitHub switches off the scheduled workflows of a
# public repository that nothing happens in, so that a weekly run still says it.
AGE_DAYS=45

warning=''
say() {
  warning="${warning:+${warning}; }$1"
}

answer() {
  printf 'warning=%s\n' "$warning" >>"${GITHUB_OUTPUT:?}"
  exit 0
}

cannot() {
  say "whether a red push is about to be forgotten could not be checked: $1"
  answer
}

limited() {
  if command -v timeout >/dev/null 2>&1; then
    timeout --kill-after=5 "$@"
  else
    shift
    "$@"
  fi
}

ask() {
  local attempt out
  for ((attempt = 1; attempt <= TRIES; attempt++)); do
    if out="$(limited 60 gh api --method GET "$@")"; then
      printf '%s' "$out"
      return 0
    fi
    [ "$attempt" -eq "$TRIES" ] || sleep "${RETRY_WAIT_SECONDS:-10}"
  done
  return 1
}

repo="${GITHUB_REPOSITORY:-}"
branch="${DEFAULT_BRANCH:-}"
[ -n "$repo" ] && [ -n "$branch" ] && [ -n "${GH_TOKEN:-}" ] ||
  cannot "the repository, the branch or the token is not known"

listed="$(ask "repos/${repo}/actions/runs" -f "branch=${branch}" -f event=push -f per_page=100)" ||
  cannot "the runs cannot be listed; the job needs the permission actions: read"
# Newest first: the run and its age in days.
rows="$(jq -r --arg branch "$branch" '
  if (.workflow_runs | type) != "array" then error("not a list of runs") else . end
  | .workflow_runs[]
  | select(.event == "push" and .head_branch == $branch and .status == "completed")
  | "\(.id) \((now - (.created_at | fromdate)) / 86400 | floor)"' <<<"$listed")" ||
  cannot "the list of runs cannot be read"

looks=0
judged=''
red=''
age=''
while read -r id days; do
  [[ "$id" =~ ^[0-9]+$ && "$days" =~ ^-?[0-9]+$ ]] || continue
  [ "$looks" -lt "$LOOKS" ] || break
  jobs="$(ask "repos/${repo}/actions/runs/${id}/jobs" -f filter=latest -f per_page=100)" &&
    state="$(jq -r --arg job "$job" '
      if (.jobs | type) != "array" then error("not a list of jobs") else . end
      | [.jobs[] | select(.name == $job)] as $own
      | if ($own | length) == 0 then "absent"
        elif all($own[]; .conclusion == "success") then "passed"
        else "failed"
        end' <<<"$jobs")" || cannot "the jobs of a run cannot be read"
  # A run without the job, of another workflow, is not one of the LOOKS.
  [ "$state" != absent ] || continue
  looks=$((looks + 1))
  if [ -z "$judged" ]; then
    judged="$id"
    [ "$state" = passed ] || red="$id"
  fi
  if [ "$state" = passed ]; then
    age="$days"
    break
  fi
done <<<"$rows"

[ -n "$judged" ] ||
  say "GitHub lists no earlier push run with the job ${job}, so the next push passes only with GitGuardian's own result for its commit"
[ -z "$red" ] ||
  say "the job ${job} of the newest push run did not pass (run ${red}); what was red is known only while GitHub keeps that run, so deal with it before the retention period ends, after which it is forgotten"
[ -z "$age" ] || [ "$age" -le "$AGE_DAYS" ] ||
  say "the newest push run whose job ${job} passed is ${age} days old; GitHub deletes runs after the retention period (90 days unless changed), after which the next push passes only with GitGuardian's own result for its commit"
answer
