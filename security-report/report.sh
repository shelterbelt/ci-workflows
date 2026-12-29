#!/usr/bin/env bash
# Collects what evaluate.py judges: the results of the scans, the accept list and
# the baseline on both sides, GitGuardian's result and, for a public repository,
# what CodeQL found (codeql.py). Then writes the run summary and the text of the
# pull request comment, and ends with the verdict. It runs no code of the change,
# and needs a checkout only with CODEQL_LANGUAGES, to count files. It writes
# nothing to the repository: the comment is written by security-comment, in a job
# of its own.
#
# RESULTS        Folder with the result files of the scans that ran in this job:
#                the output "results" of security-scan. On a push it also holds
#                the file push-start, which says from which commit the push is
#                judged: the last one whose push job passed. The file warnings,
#                if there, holds lines that are named in the report.
# ARTIFACTS      Space-separated names of result files that come from other jobs;
#                may be empty. name:output may be missing only when the job
#                "changes" succeeded and wrote exactly "false" to that output.
# NEEDS          toJSON(needs). May be empty or {} when ARTIFACTS is empty and
#                the calling job needs no other.
# ACCEPT_FILE    Path of the accept list in the repository.
# BASELINE_FILE  Path of the baseline in the repository.
# CODEQL_LANGUAGES  Space-separated CodeQL languages of a public repository; may
#                be empty.
# GH_TOKEN       contents: read, checks: read, pull-requests: read; actions: read
#                when ARTIFACTS is not empty; and what reads code scanning
#                results when CODEQL_LANGUAGES is not empty.
# EVENT, REF_TYPE, REF_NAME, BEFORE, PR_HEAD_SHA, DEFAULT_BRANCH
#                from the event.
#
# Needs GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_STEP_SUMMARY, GITHUB_OUTPUT,
# RUNNER_TEMP, gh, jq and python3, and GITHUB_RUN_ID when ARTIFACTS is not empty.
# With CODEQL_LANGUAGES also GITHUB_REF, GITHUB_BASE_REF and git.
#
# The last line of the log is "security: passed" or "security: failed: ...".
# Exit status: 0 passed, 1 anything else. Whatever cannot be read is a failure.
set -euo pipefail

GITGUARDIAN_APP=46505
CHECK_NAME='GitGuardian%20Security%20Checks'
TRIES=30
WAIT_SECONDS=10

here="$(cd "$(dirname "$0")" && pwd)"

stop() {
  echo "::error::security: $1"
  echo "security: failed: $1"
  exit 1
}

work="$(mktemp -d "${RUNNER_TEMP:?}/security-report.XXXXXX")" || stop "no temporary folder"
mkdir "$work/local" "$work/results" "$work/out" || stop "no temporary folder"
: >"$work/errors"
: >"$work/names"
: >"$work/not_run"
: >"$work/warnings"

# A problem makes the verdict red.
problem() {
  printf '%s\n' "$1" >>"$work/errors"
}

warn() {
  echo "::warning::security-report: $1"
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

repo="${GITHUB_REPOSITORY:?}"
sha="${GITHUB_SHA:?}"

# --- the results of the scans of this job ---------------------------------

found=0
if [ -n "${RESULTS:-}" ] && [ -d "$RESULTS" ]; then
  for file in "$RESULTS"/*.json; do
    [ -f "$file" ] || continue
    if cp "$file" "$work/local/"; then found=$((found + 1)); fi
  done
fi
[ "$found" -gt 0 ] || problem "there is no result of the scans of this job"
# Only from this job: a line of it is shown, never judged.
if [ -n "${RESULTS:-}" ] && [ -f "$RESULTS/warnings" ]; then
  cp "$RESULTS/warnings" "$work/warnings" || warn "the warnings of the scan cannot be read"
fi

# --- the results that come from other jobs --------------------------------

read -r -d '' -a scans <<<"${ARTIFACTS:-}" || true

needs_read=false
if printf '%s' "${NEEDS:-}" | jq -se '
  length == 1
  and (.[0]
       | type == "object"
         and length > 0
         and all(.[]; type == "object" and (.result | type == "string")))' >/dev/null 2>&1; then
  needs_read=true
elif [ "${#scans[@]}" -gt 0 ] ||
  { [ -n "${NEEDS:-}" ] && ! printf '%s' "$NEEDS" | jq -se 'length == 1 and .[0] == {}' >/dev/null 2>&1; }; then
  problem "needs is empty or malformed"
fi

# written_false OUTPUT: the job "changes" succeeded and wrote exactly "false".
written_false() {
  [ "$needs_read" = true ] && printf '%s' "$NEEDS" | jq -e --arg output "$1" \
    '.changes.result == "success" and .changes.outputs[$output] == "false"' >/dev/null 2>&1
}

listing=''
list_artifacts() {
  listing="$(api --paginate "repos/${repo}/actions/runs/${GITHUB_RUN_ID:?}/artifacts?per_page=100" \
    --jq '.artifacts[] | select(.expired | not) | .name')" || {
    problem "the artifacts of this run cannot be listed"
    listing=''
    return 1
  }
}
listable=false
if [ "${#scans[@]}" -gt 0 ] && list_artifacts; then
  listable=true
fi

# Whether a result is missing for a reason that "changes" gave.
excused=false
for scan in ${scans[@]+"${scans[@]}"}; do
  if [[ ! "$scan" =~ ^[A-Za-z0-9._-]+(:[A-Za-z0-9_-]+)?$ ]]; then
    problem "the name of a scan is not valid"
    continue
  fi
  name="${scan%%:*}"
  output=''
  [ "$name" = "$scan" ] || output="${scan#*:}"
  # GitHub can take a moment to list what a job has just uploaded.
  for attempt in 1 2 3 4 5; do
    [ "$listable" = true ] && ! grep -q -x -F -- "${name}" <<<"$listing" || break
    [ -z "$output" ] || ! written_false "$output" || break
    sleep 5
    list_artifacts || break
  done
  if ! grep -q -x -F -- "${name}" <<<"$listing"; then
    if [ -n "$output" ] && written_false "$output"; then
      excused=true
      echo "$name" >>"$work/not_run"
    else
      problem "the result of the scan ${name} is missing"
    fi
  elif why="$(bash "$here/fetch-artifact.sh" "$name" "$work/results/${name}")"; then
    echo "$name" >>"$work/names"
  else
    problem "${why:-the artifact ${name} cannot be fetched}"
  fi
done

# --- the jobs this one needs ----------------------------------------------

# A skipped job is right only when its result is excused above.
if [ "$needs_read" = true ]; then
  refused="$(printf '%s' "$NEEDS" | jq -r --arg excused "$excused" '
    to_entries[]
    | select((.value.result == "success" or (.value.result == "skipped" and $excused == "true")) | not)
    | "the job \(.key) ended with \(.value.result)"')" || refused='the needed jobs cannot be judged'
  [ -z "$refused" ] || while IFS= read -r line; do problem "$line"; done <<<"$refused"
fi

# --- where a push is judged from ------------------------------------------

is_commit() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]] && [[ ! "$1" =~ ^0+$ ]]
}

# The newest commit whose push job passed, as security-scan found it: what a red
# push brought in is then judged again, until it is dealt with. push_passed is
# false when there is no such commit.
push_start=''
push_passed=false
push_error=''
push_first=false
if [ "${EVENT:-}" = push ]; then
  handed="${RESULTS:-}/push-start"
  if [ -f "$handed" ]; then
    push_start="$(sed -n 's/^start=//p' "$handed")" || push_start=''
    push_passed="$(sed -n 's/^passed=//p' "$handed")" || push_passed=false
    push_error="$(sed -n 's/^error=//p' "$handed")" || push_error='where this push is judged from cannot be read'
    push_first="$(sed -n 's/^first=//p' "$handed")" || push_first=false
  else
    push_error='the scan did not say where this push is judged from'
  fi
  is_commit "$push_start" || push_start=''
  [ "$push_passed" = true ] && [ -n "$push_start" ] || push_passed=false
  [ -z "$push_error" ] || problem "$push_error"
fi

# --- what the change is compared with -------------------------------------

base=''
kind=change

parents() {
  api "repos/${repo}/git/commits/${sha}" --jq '.parents[].sha'
}

# The same base that security-scan takes.
case "${EVENT:-}/${REF_TYPE:-}" in
  pull_request/*)
    listed="$(parents)" || listed=''
    first="${listed%%$'\n'*}"
    second="${listed#*$'\n'}"
    [ "$second" != "${PR_HEAD_SHA:-}" ] || base="$first"
    ;;
  push/*) base="$push_start" ;;
  schedule/*) kind=snapshot ;;
  workflow_dispatch/*)
    # A snapshot asks no GitGuardian and takes the branch's own baseline, so on
    # another branch its check must not stand in for the one of a pull request.
    kind=snapshot
    [ "${REF_TYPE:-}/${REF_NAME:-}" = "branch/${DEFAULT_BRANCH:-}" ] ||
      problem "a run started by hand off the default branch does not judge a change"
    ;;
  *) problem "the event ${EVENT:-} is not supported" ;;
esac

changed=null
if [ "$kind" = change ]; then
  if is_commit "$base"; then
    # 300 files are all that GitHub lists, so 300 means that some may be left out.
    changed="$(api "repos/${repo}/compare/${base}...${sha}" --jq '
      if (.files | type) != "array" or (.files | length) >= 300 then null
      else [.files[] | .filename, (.previous_filename // empty)] end')" || changed=null
    [ -n "$changed" ] || changed=null
  else
    base=''
    problem "what the change is compared with cannot be determined"
  fi
fi

# --- the accept list and the baseline -------------------------------------

# fetch PATH COMMIT FILE: leaves no file when it cannot be read.
fetch() {
  if [[ ! "$1" =~ ^[A-Za-z0-9._/-]+$ || "$1" == *..* ]] ||
    ! api -H 'Accept: application/vnd.github.raw+json' "repos/${repo}/contents/$1?ref=$2" >"$3" 2>/dev/null; then
    rm -f "$3"
    echo "security-report: a file is missing or cannot be read at ${2:0:12}"
  fi
}

accept_file="${ACCEPT_FILE:-.github/security-accept.json}"
baseline_file="${BASELINE_FILE:-.github/security-baseline.json}"
fetch "$accept_file" "$sha" "$work/accept.change"
fetch "$baseline_file" "$sha" "$work/baseline.change"
if [ "$kind" = change ] && [ -n "$base" ]; then
  fetch "$accept_file" "$base" "$work/accept.base"
  fetch "$baseline_file" "$base" "$work/baseline.base"
fi

# --- CodeQL ---------------------------------------------------------------

if [ -n "${CODEQL_LANGUAGES:-}" ]; then
  EVENT="${EVENT:-}" python3 -I "$here/codeql.py" "$work" ||
    problem "what CodeQL found cannot be collected"
fi

# --- GitGuardian ----------------------------------------------------------

secrets_state=failed
secrets_reason=''
secrets_detail=''
secrets_url=''
secrets_commits=''

# newest_run COMMIT: "status conclusion url first-line-of-the-text" of the newest
# GitGuardian check run of the commit, separated by tabs, or "none".
newest_run() {
  api "repos/${repo}/commits/$1/check-runs?app_id=${GITGUARDIAN_APP}&check_name=${CHECK_NAME}&filter=all&per_page=100" |
    jq -r --argjson app "$GITGUARDIAN_APP" '
      [.check_runs[] | select(.app.id == $app)] | max_by(.id)
      | if . == null then "none"
        else [.status, (.conclusion // "-"), (.html_url // "-"),
              ((.output.text // "") | split("\n")[0] // "")] | @tsv
        end'
}

# The app writes "Commit scanned: 1" and "Commits scanned: 2".
# read_run LINE: sets run_status, run_conclusion, run_url, run_text, run_commits.
read_run() {
  IFS=$'\t' read -r run_status run_conclusion run_url run_text <<<"$1" || true
  # The app writes the figure in bold.
  run_text="${run_text//\*/}"
  run_commits="$(sed -n 's/^Commits\{0,1\} scanned: *\([0-9][0-9]*\).*/\1/p' <<<"${run_text:-}")"
}

passed() {
  secrets_state=passed
  secrets_detail="$1"
}

refused() {
  secrets_state=failed
  secrets_reason="$1"
  secrets_detail="$2"
  secrets_url="${3:-}"
}

judge_pull_request() {
  local attempt line
  for ((attempt = 1; attempt <= TRIES; attempt++)); do
    line="$(newest_run "${PR_HEAD_SHA:?}")" || line=unreadable
    read_run "$line"
    [ "$run_status" != completed ] || break
    [ "$attempt" -eq "$TRIES" ] || sleep "$WAIT_SECONDS"
  done
  if [ "$run_status" != completed ]; then
    refused "GitGuardian gave no result for the head commit" \
      "GitGuardian gave no result for the head commit of the pull request in time."
    return
  fi
  secrets_commits="$run_commits"
  if [ "$run_conclusion" = success ]; then
    passed "GitGuardian reported success for the head commit. ${run_text:-}"
  else
    refused "GitGuardian did not report success" \
      "GitGuardian ended with ${run_conclusion}. ${run_text:-}" "$run_url"
  fi
}

# The commits that are judged: from push_start, where the job last passed, to the
# pushed one. Sets push_count, empty when they cannot be told; push_commits, their
# chain along the first parents, only when the list of GitHub is complete; and
# this_push, the commits of this push alone.
read_push() {
  push_count=''
  push_commits=''
  this_push="$sha"
  local compared=''
  if [ "${REF_TYPE:-}" != tag ]; then
    # A push that created the branch or rewrote it is not judged.
    is_commit "${BEFORE:-}" || return 0
    compared="$(api "repos/${repo}/compare/${BEFORE}...${sha}")" || return 0
    this_push="$(printf '%s' "$compared" | jq -r 'select(.status == "ahead") | .commits[].sha')" ||
      this_push=''
    [ -n "$this_push" ] || return 0
  fi
  [ -n "$push_start" ] || return 0
  # A tag had nothing compared yet, also when it is moved from the start.
  if [ "${REF_TYPE:-}" = tag ] || [ "$push_start" != "${BEFORE:-}" ]; then
    compared="$(api "repos/${repo}/compare/${push_start}...${sha}")" || return 0
  fi
  push_count="$(printf '%s' "$compared" |
    jq -r 'select(.status == "ahead" or .status == "identical") | .total_commits')" || push_count=''
  push_commits="$(printf '%s' "$compared" | jq -r --arg head "$sha" '
    select(.status == "ahead" and (.commits | length) == .total_commits)
    | (.commits | map({(.sha): (.parents[0].sha // "")}) | add) as $parent
    | $head | while($parent[.] != null; $parent[.])')" || push_commits=''
}

# from_pull_request COMMIT BRANCH: 0 when a pull request merged into the branch
# names the commit and GitGuardian passed its head; 1 when none is named (yet);
# 2 when GitGuardian failed the head of each.
from_pull_request() {
  local heads head failed=''
  heads="$(api "repos/${repo}/commits/$1/pulls?per_page=100" |
    jq -r --arg branch "$2" '.[] | select(.merged_at != null and .base.ref == $branch) | .head.sha')" ||
    return 1
  for head in $heads; do
    read_run "$(newest_run "$head" || echo unreadable)"
    [ "$run_status" = completed ] || continue
    [ "$run_conclusion" != success ] || return 0
    failed="${run_conclusion} ${run_url}"
  done
  [ -n "$failed" ] || return 1
  run_conclusion="${failed%% *}"
  run_url="${failed#* }"
  return 2
}

# A push passes when every commit since the job last passed came through a merged
# pull request that GitGuardian passed, or when GitGuardian passed the pushed
# commit itself and scanned as many commits as that. When the job never passed
# before, only the second counts.
judge_push() {
  local readme="https://github.com/${repo%%/*}/ci-workflows#a-push-without-a-pull-request"
  local branch="${REF_NAME:-}" attempt commit found covered=' ' uncovered since unchecked=''
  [ "$push_passed" = true ] || [ "$push_first" != true ] ||
    unchecked=" The first commit of the history, ${push_start}, cannot be part of a pull request and is not checked."
  [ "${REF_TYPE:-}" != tag ] || branch="${DEFAULT_BRANCH:-}"
  read_push
  for ((attempt = 1; attempt <= TRIES; attempt++)); do
    read_run "$(newest_run "$sha" || echo unreadable)"
    if [ "$run_status" = completed ] && [ "$run_conclusion" != success ]; then
      secrets_commits="$run_commits"
      refused "GitGuardian did not report success" \
        "GitGuardian ended with ${run_conclusion}. ${run_text:-}" "$run_url"
      return
    fi
    if [ "$run_status" = completed ] && [[ "$push_count" =~ ^[0-9]+$ ]] &&
      [ -n "$run_commits" ] && [ "$run_commits" -ge "$push_count" ]; then
      secrets_commits="$run_commits"
      passed "GitGuardian reported success for the pushed commit. ${run_text}${unchecked}"
      return
    fi
    # With nothing to count and nothing to walk, waiting cannot change the answer.
    [ -n "$push_count" ] || break
    uncovered=''
    if [ "$push_passed" != true ]; then
      # Only a result for the commit itself can pass: wait only while one comes.
      case "$run_status" in
        none | completed) break ;;
      esac
    else
      if [ "$push_count" = 0 ]; then
        secrets_commits=0
        passed "The job already passed for this commit."
        return
      fi
      for commit in $push_commits; do
        [[ "$covered" != *" $commit "* ]] || continue
        found=0
        from_pull_request "$commit" "$branch" || found=$?
        if [ "$found" = 2 ]; then
          refused "GitGuardian did not report success" \
            "A merged pull request of the commits since ${push_start} had a GitGuardian result of ${run_conclusion}." "$run_url"
          return
        fi
        # One commit without an answer is enough to try again later.
        if [ "$found" != 0 ]; then
          uncovered="$commit"
          break
        fi
        covered+="$commit "
      done
      if [ -n "$push_commits" ] && [ -z "$uncovered" ]; then
        secrets_commits="$push_count"
        passed "Every commit since ${push_start}, where this job last passed, came through a merged pull request whose head GitGuardian passed."
        return
      fi
      # GitHub's record of a commit of this push can lag behind the merge. An
      # older commit has had its time, so it is not waited for as long.
      if [ -n "$uncovered" ] && [ "$attempt" -ge 6 ] && ! grep -q -x -F -- "$uncovered" <<<"$this_push"; then
        break
      fi
    fi
    [ "$attempt" -eq "$TRIES" ] || sleep "$WAIT_SECONDS"
  done
  if [ -n "$push_error" ]; then
    since="$push_error."
  elif [ -z "$push_start" ] || [ -z "$push_count" ]; then
    since="The push created or rewrote the branch, or what GitHub answered about it was incomplete."
  elif [ "$push_passed" = true ]; then
    since="Judged are the commits since ${push_start}, where this job last passed."
  else
    since="No earlier push passed this job, so only GitGuardian's own result for the pushed commit counts, for the commits since ${push_start}.${unchecked}"
  fi
  refused "pushed without a pull request, so not checked for secrets" \
    "Pushed without a pull request, so not checked for secrets. ${since} See the section 'A push without a pull request':" \
    "$readme"
}

case "${EVENT:-}" in
  pull_request) judge_pull_request ;;
  push) judge_push ;;
  schedule | workflow_dispatch)
    secrets_state=not-asked
    secrets_detail="Secrets are not checked by this run. They are checked at push (GitHub push protection, public repositories only), on pull requests and on pushes without one (GitGuardian's check), and the GitGuardian app watches every push and reports to its dashboard."
    ;;
  *) refused "secrets cannot be checked for this event" "Secrets cannot be checked for this event." ;;
esac
[ "$secrets_state" != failed ] || echo "::error::security: ${secrets_reason}"

# --- the verdict ----------------------------------------------------------

jq -n \
  --arg kind "$kind" \
  --rawfile errors "$work/errors" \
  --rawfile names "$work/names" \
  --rawfile not_run "$work/not_run" \
  --rawfile warnings "$work/warnings" \
  --argjson changed "$changed" \
  --arg accept "$accept_file" \
  --arg baseline "$baseline_file" \
  --arg state "$secrets_state" \
  --arg reason "$secrets_reason" \
  --arg detail "$secrets_detail" \
  --arg url "$secrets_url" \
  --arg commits "$secrets_commits" '
  def lines: split("\n") | map(select(. != ""));
  {kind: $kind, errors: ($errors | lines), results: ($names | lines), not_run: ($not_run | lines),
   warnings: ($warnings | lines),
   changed_files: $changed, accept_path: $accept, baseline_path: $baseline,
   guardian: {state: $state, reason: $reason, detail: $detail, url: $url, commits: $commits}}' \
  >"$work/context.json" || stop "what was collected cannot be written"

python3 -I "$here/evaluate.py" "$work" || stop "the findings cannot be evaluated"

cat "$work/out/summary.md" >>"${GITHUB_STEP_SUMMARY:?}" || warn "the run summary cannot be written"
echo "candidate=$work/out/baseline-candidate.json" >>"${GITHUB_OUTPUT:?}" ||
  warn "the baseline candidate is not handed over"

# --- the text of the pull request comment ---------------------------------

# The action uploads it, red verdict or not, and hands its digest over to the job
# that writes the comment.
if [ "${EVENT:-}" = pull_request ]; then
  echo "comment=$work/out/comment.md" >>"${GITHUB_OUTPUT:?}" ||
    warn "the text of the comment is not handed over"
fi

verdict="$(cat "$work/out/verdict")" || stop "there is no verdict"
[ "$verdict" = "security: passed" ] || echo "::error::security: see the run summary"
echo "$verdict"
[ "$verdict" = "security: passed" ]
