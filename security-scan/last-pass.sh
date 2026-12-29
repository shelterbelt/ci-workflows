#!/usr/bin/env bash
# Says from which commit a push is judged. A push whose job "security" failed
# must not be forgotten by the next one, so the start is not the commit before
# the push but the newest commit in the history of the pushed one for which that
# job passed in a push run of this workflow on the default branch. A manual or
# weekly run, a pull request, another branch and another workflow do not count.
#
# When no other run has a pass and this is a re-run, an earlier attempt of this
# same run counts: it is the same push, and the job passed it. Earlier attempts of
# other runs never count; of those, the latest one does.
#
# When nothing passed, the outputs say so (passed=false), and only GitGuardian's
# own result for the pushed commit can then pass the push. The start is then as
# far back as anything is known: where the oldest earlier push run of this
# workflow that GitHub still lists began ("before" of its check suite), or the
# commit before this push when that is older. A push that created the branch, or
# history that was replaced, takes it back to the first commit. The first commit
# itself cannot be in a pull request, so it is not checked (first=true).
#
# GH_TOKEN             a token with actions: read; checks: read too, which is
#                      asked for only when nothing passed
# REF_TYPE             github.ref_type
# BEFORE               github.event.before
# DEFAULT_BRANCH       github.event.repository.default_branch
# GITHUB_REPOSITORY    owner/name
# GITHUB_SHA           the pushed commit
# GITHUB_RUN_ID        this run
# GITHUB_RUN_ATTEMPT   which attempt of it this is
# GITHUB_WORKFLOW_REF  owner/name/path of the workflow file@ref
# RETRY_WAIT_SECONDS   wait between two tries of a question. Default 10.
#
# Needs a checkout with full history (fetch-depth: 0), git, gh and jq.
#
# The log line "security-scan: this push is judged from <commit>" names the start
# for the person, or the script, that gets a GitGuardian result for those commits.
#
# Outputs, written to GITHUB_OUTPUT: start (a commit, or empty), passed (true or
# false), first (true when the start is the first commit and nothing passed) and
# error (empty, or why the start cannot be told, which turns the verdict red).
# The exit status is 0 in every case.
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

# answer START PASSED [ERROR] [FIRST]
answer() {
  give start "$1"
  give passed "$2"
  give error "${3:-}"
  give first "${4:-false}"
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

# has_job COMMIT: whether the workflow file of that commit names the job. A run of
# a commit without it has no job to look for. When the file cannot be read, the
# run is looked at.
has_job() {
  local text
  text="$(git cat-file -p "$1:${workflow}" 2>/dev/null)" || return 0
  grep -q -E "^[[:space:]]+[\"']?${job}[\"']?[[:space:]]*:" <<<"$text"
}

# job_state JSON: what a list of jobs says of the job: passed, judged or absent.
job_state() {
  jq -r --arg job "$job" '
    if (.total_count | type) != "number" or (.jobs | type) != "array"
    then error("not a list of jobs") else . end
    | [.jobs[] | select(.name == $job)] as $own
    | if ($own | length) > 0
      then (if all($own[]; .conclusion == "success") then "passed" else "judged" end)
      elif .total_count > (.jobs | length) then error("cut off")
      else "absent"
      end' <<<"$1"
}

# reach COMMIT: sets "reached" to where that state of the branch joins the history
# of the pushed commit: the commit itself, what the two have in common, or the
# first commit when nothing is known of it.
reach() {
  local was="$1" joined='' compared
  if is_commit "$was"; then
    if git cat-file -e "${was}^{commit}" 2>/dev/null; then
      joined="$(git merge-base "$was" "$sha")" || joined=''
    elif compared="$(ask "repos/${repo}/compare/${was}...${sha}?per_page=1")"; then
      joined="$(jq -r '.merge_base_commit.sha // empty' <<<"$compared")" || joined=''
    fi
  fi
  if is_commit "$joined" && in_history "$joined" "$sha"; then
    reached="$joined"
  else
    reached="$root"
  fi
}

# older COMMIT: moves "start" back so that what COMMIT does not have is judged too.
older() {
  if [ -z "$start" ] || in_history "$1" "$start"; then
    start="$1"
  elif ! in_history "$start" "$1"; then
    start="$(git merge-base "$start" "$1")" || start="$root"
  fi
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

# The oldest earlier push run of this workflow, whatever became of it and of its
# commits.
oldest=''
oldest_suite=''
looks=0
total=0
need=''
seen=0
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
       | "\(.id) \(.head_sha) \(.check_suite_id)")' <<<"$listed")" ||
    failed "the list of earlier runs cannot be read"
  read -r total listed_count <<<"${rows%%$'\n'*}"
  [[ "$total" =~ ^[0-9]+$ && "$listed_count" =~ ^[0-9]+$ ]] ||
    failed "the list of earlier runs cannot be read"
  [ -n "$need" ] || need=$((total < PAGES * 100 ? total : PAGES * 100))
  seen=$((seen + listed_count))

  # Newest first, as GitHub lists them.
  while read -r id head suite; do
    [ -n "$head" ] || continue
    [[ "$id" =~ ^[0-9]+$ ]] && is_commit "$head" || continue
    # A run that started after this one says nothing about what came before it.
    if [ "$id" -lt "$run" ] && { [ -z "$oldest" ] || [ "$id" -lt "$oldest" ]; }; then
      oldest="$id"
      oldest_suite="$suite"
    fi
    in_history "$head" "$sha" && has_job "$head" || continue
    looks=$((looks + 1))
    [ "$looks" -le "$LOOKS" ] || failed "more than ${LOOKS} earlier runs without a passed job ${job}"
    jobs="$(ask "repos/${repo}/actions/runs/${id}/jobs" -f filter=latest -f per_page=100)" ||
      failed "the jobs of an earlier run cannot be read"
    state="$(job_state "$jobs")" || failed "the jobs of an earlier run cannot be read"
    case "$state" in
      passed)
        echo "security-scan: this push is judged from ${head}"
        echo "security-scan: the job ${job} last passed there (run ${id})"
        answer "$head" true
        ;;
      judged | absent) ;;
      *) failed "the jobs of an earlier run cannot be read" ;;
    esac
  done <<<"$(tail -n +2 <<<"$rows")"

  if [ "$listed_count" -lt 100 ]; then
    full=0
    break
  fi
done
# A short list would leave runs out without saying so.
[ "$seen" -ge "$need" ] ||
  failed "GitHub listed ${seen} earlier runs and counts ${need}"
[ "$full" = 0 ] || [ "$total" -le $((PAGES * 100)) ] ||
  failed "there are more earlier runs than GitHub lists, and none that it lists passed"

# --- an earlier attempt of this run ---------------------------------------

# Without this, re-running the only passing run turns it red. The report still
# asks what GitGuardian says of the commit now.
attempt="${GITHUB_RUN_ATTEMPT:-1}"
[[ "$attempt" =~ ^[1-9][0-9]{0,3}$ ]] || failed "the number of this attempt is not known"
for ((n = attempt - 1; n >= 1; n--)); do
  jobs="$(ask "repos/${repo}/actions/runs/${run}/attempts/${n}/jobs" -f per_page=100)" &&
    state="$(job_state "$jobs")" || failed "an earlier attempt of this run cannot be read"
  [ "$state" = passed ] || continue
  echo "security-scan: this push is judged from ${sha}"
  echo "security-scan: the job ${job} passed it in attempt ${n} of this run"
  answer "$sha" true
done

# --- nothing passed -------------------------------------------------------

root="$(git rev-list --first-parent "$sha" | tail -n 1)"
is_commit "$root" || failed "the first commit of the history cannot be found"

start=''
if [ -n "$oldest" ]; then
  [[ "$oldest_suite" =~ ^[0-9]+$ ]] || failed "the oldest earlier run names no check suite"
  suite="$(ask "repos/${repo}/check-suites/${oldest_suite}")" &&
    was="$(jq -r 'if has("before") then .before // "" else error("no before") end' <<<"$suite")" ||
    failed "where the oldest earlier push began cannot be read; the job needs the permission checks: read"
  reach "$was"
  start="$reached"
fi
if is_commit "${BEFORE:-}" &&
  before="$(git rev-parse -q --verify "${BEFORE}^{commit}")" && in_history "$before" "$sha"; then
  older "$before"
fi
if [ -z "$start" ] && [ "${REF_TYPE:-}" = tag ]; then
  start="$(git rev-parse -q --verify "${sha}^1^{commit}")" || start=''
fi
# The pushed commit must not be what it is compared with: everything it holds
# would count as there before.
if [ "$start" = "$sha" ]; then
  start="$(git rev-parse -q --verify "${sha}^1^{commit}")" || start=''
fi
first=false
if [ -n "$start" ]; then
  echo "security-scan: this push is judged from ${start}"
  git rev-parse -q --verify "${start}^1^{commit}" >/dev/null || first=true
fi
echo "security-scan: no earlier push run has a passed job ${job}"
[ "$first" != true ] ||
  echo "security-scan: ${start} is the first commit of the history; it cannot be in a pull request and is not checked"
answer "$start" false '' "$first"
