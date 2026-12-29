#!/usr/bin/env bash
# Says from which commit a push is judged. A push whose job "security" failed
# must not be forgotten by the next one, so the start is not the commit before
# the push but the newest commit in the history of the pushed one for which that
# job passed in a push run of this workflow on the default branch. A manual or
# weekly run, a pull request, another branch and another workflow do not count.
#
# When no such run is found, the outputs say so (passed=false), and only
# GitGuardian's own result for the pushed commit can then pass the push. The
# start is then as far back as anything is known: the parent of the oldest earlier
# push that this job judged, or the commit before this push.
#
# GH_TOKEN             a token with actions: read
# REF_TYPE             github.ref_type
# BEFORE               github.event.before
# DEFAULT_BRANCH       github.event.repository.default_branch
# GITHUB_REPOSITORY    owner/name
# GITHUB_SHA           the pushed commit
# GITHUB_RUN_ID        this run, which does not count
# GITHUB_WORKFLOW_REF  owner/name/path of the workflow file@ref
# RETRY_WAIT_SECONDS   wait between two tries of a question. Default 10.
#
# Needs a checkout with full history (fetch-depth: 0), git, gh and jq.
#
# The log line "security-scan: this push is judged from <commit>" names the start
# for the person, or the script, that gets a GitGuardian result for those commits.
#
# Outputs, written to GITHUB_OUTPUT: start (a commit, or empty), passed (true or
# false) and error (empty, or why the start cannot be told, which turns the
# verdict red). The exit status is 0 in both cases.
set -uo pipefail

# The job with the verdict, also when the job maven-packages asks, so that both
# take the same start. Its name in a run is its id: it has no "name:".
job=security
TRIES=3
# GitHub lists 1000 runs of a filtered list at most.
PAGES=10
# One question for the jobs of a run each: the token has 1000 an hour.
LOOKS=300

give() {
  printf '%s=%s\n' "$1" "$2" >>"${GITHUB_OUTPUT:?}"
}

# answer START PASSED [ERROR]
answer() {
  give start "$1"
  give passed "$2"
  give error "${3:-}"
  exit 0
}

failed() {
  echo "security-scan: $1"
  answer '' false "where this push is judged from cannot be told: $1"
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

# ask PATH ARGUMENT...: a GET, tried again when it fails.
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

is_commit() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]] && [[ ! "$1" =~ ^0+$ ]]
}

# in_history COMMIT OF: 0 when COMMIT is OF or one of its ancestors. A commit that
# the full checkout does not have is in no history of it.
in_history() {
  local status=0
  git cat-file -e "$1^{commit}" 2>/dev/null || return 1
  git merge-base --is-ancestor "$1" "$2" || status=$?
  [ "$status" -le 1 ] || failed "git cannot compare two commits"
  return "$status"
}

repo="${GITHUB_REPOSITORY:-}"
sha="${GITHUB_SHA:-}"
run="${GITHUB_RUN_ID:-}"
branch="${DEFAULT_BRANCH:-}"
[ -n "$repo" ] && [ -n "$branch" ] && [[ "$run" =~ ^[0-9]+$ ]] ||
  failed "the repository, the run or the default branch is not known"
[ -n "${GH_TOKEN:-}" ] || failed "there is no token"

# owner/name/.github/workflows/x.yml@refs/heads/y, without the first and last part.
workflow="${GITHUB_WORKFLOW_REF:-}"
workflow="${workflow#"${repo}/"}"
workflow="${workflow%%@refs/*}"
[[ "$workflow" =~ ^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$ ]] ||
  failed "the workflow file is not known"

[ "$(git rev-parse --is-shallow-repository)" = false ] ||
  failed "the checkout does not have the whole history (fetch-depth: 0)"
is_commit "$sha" && git cat-file -e "${sha}^{commit}" 2>/dev/null ||
  failed "the pushed commit is not in the checkout"

# The head of the oldest earlier push that this job judged.
oldest=''
looks=0
total=0
full=1
for ((page = 1; page <= PAGES; page++)); do
  listed="$(ask "repos/${repo}/actions/workflows/${workflow##*/}/runs" \
    -f "branch=${branch}" -f event=push -f per_page=100 -f "page=${page}")" ||
    failed "the earlier runs of this workflow cannot be listed; the job needs the permission actions: read"
  # What was asked for is checked again here: a run counts only when it is what
  # it has to be.
  rows="$(jq -r --arg workflow "$workflow" --arg branch "$branch" --argjson run "$run" '
    if (.total_count | type) != "number" or (.workflow_runs | type) != "array"
    then error("not a list of runs") else . end
    | "\(.total_count) \(.workflow_runs | length)",
      (.workflow_runs[]
       | select(.event == "push" and .head_branch == $branch and .id != $run
                and (.path | split("@")[0]) == $workflow)
       | "\(.id) \(.head_sha)")' <<<"$listed")" ||
    failed "the list of earlier runs cannot be read"
  read -r total listed_count <<<"${rows%%$'\n'*}"
  [[ "$total" =~ ^[0-9]+$ && "$listed_count" =~ ^[0-9]+$ ]] ||
    failed "the list of earlier runs cannot be read"

  # Newest first, as GitHub lists them.
  while read -r id head; do
    [ -n "$head" ] || continue
    [[ "$id" =~ ^[0-9]+$ ]] && is_commit "$head" || continue
    in_history "$head" "$sha" || continue
    looks=$((looks + 1))
    [ "$looks" -le "$LOOKS" ] || failed "more than ${LOOKS} earlier runs without a passed job ${job}"
    jobs="$(ask "repos/${repo}/actions/runs/${id}/jobs" -f filter=latest -f per_page=100)" ||
      failed "the jobs of an earlier run cannot be read"
    state="$(jq -r --arg job "$job" '
      if (.total_count | type) != "number" or (.jobs | type) != "array"
      then error("not a list of jobs") else . end
      | [.jobs[] | select(.name == $job)] as $own
      | if ($own | length) > 0
        then (if all($own[]; .conclusion == "success") then "passed" else "judged" end)
        elif .total_count > (.jobs | length) then error("cut off")
        else "absent"
        end' <<<"$jobs")" || failed "the jobs of an earlier run cannot be read"
    case "$state" in
      passed)
        echo "security-scan: this push is judged from ${head}"
        echo "security-scan: the job ${job} last passed there (run ${id})"
        answer "$head" true
        ;;
      judged) oldest="$head" ;;
      absent) ;;
      *) failed "the jobs of an earlier run cannot be read" ;;
    esac
  done <<<"$(tail -n +2 <<<"$rows")"

  if [ "$listed_count" -lt 100 ]; then
    full=0
    break
  fi
done
[ "$full" = 0 ] || [ "$total" -le $((PAGES * 100)) ] ||
  failed "there are more earlier runs than GitHub lists, and none that it lists passed"

# --- no earlier push passed ----------------------------------------------

start=''
if [ -n "$oldest" ]; then
  start="$(git rev-parse -q --verify "${oldest}^1^{commit}")" || start="$oldest"
fi
if is_commit "${BEFORE:-}" && in_history "$BEFORE" "$sha"; then
  if [ -z "$start" ] || in_history "$BEFORE" "$start"; then start="$BEFORE"; fi
fi
if [ -z "$start" ] && [ "${REF_TYPE:-}" = tag ]; then
  start="$(git rev-parse -q --verify "${sha}^1^{commit}")" || start=''
fi
[ -z "$start" ] || echo "security-scan: this push is judged from ${start}"
echo "security-scan: no earlier push run has a passed job ${job}"
answer "$start" false
