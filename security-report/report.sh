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
#                the output "results" of security-scan.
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
if [ "${#scans[@]}" -gt 0 ]; then
  listing="$(api --paginate "repos/${repo}/actions/runs/${GITHUB_RUN_ID:?}/artifacts?per_page=100" \
    --jq '.artifacts[] | select(.expired | not) | .name')" || {
    problem "the artifacts of this run cannot be listed"
    listing=''
  }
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

# --- what the change is compared with -------------------------------------

base=''
kind=change

parents() {
  api "repos/${repo}/git/commits/${sha}" --jq '.parents[].sha'
}

first_parent() {
  local listed
  listed="$(parents)" || return 1
  printf '%s' "${listed%%$'\n'*}"
}

is_commit() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]] && [[ ! "$1" =~ ^0+$ ]]
}

# The same base that security-scan takes.
case "${EVENT:-}/${REF_TYPE:-}" in
  pull_request/*)
    listed="$(parents)" || listed=''
    first="${listed%%$'\n'*}"
    second="${listed#*$'\n'}"
    [ "$second" != "${PR_HEAD_SHA:-}" ] || base="$first"
    ;;
  push/branch)
    if is_commit "${BEFORE:-}"; then
      status="$(api "repos/${repo}/compare/${BEFORE}...${sha}?per_page=1" --jq .status)" || status=''
      case "$status" in
        ahead | identical) base="$BEFORE" ;;
      esac
    fi
    [ -n "$base" ] || base="$(first_parent)" || base=''
    ;;
  push/tag) base="$(first_parent)" || base='' ;;
  schedule/* | workflow_dispatch/*) kind=snapshot ;;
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

# The commits of a push, along the first parents from the pushed commit back to
# where the branch was. Sets push_count, and push_commits only when the list of
# GitHub is complete.
read_push() {
  push_count=''
  push_commits=''
  if [ "${REF_TYPE:-}" = tag ]; then
    # A tag is judged by its commit.
    push_count=1
    push_commits="$sha"
    return
  fi
  is_commit "${BEFORE:-}" || return 0
  local compared
  compared="$(api "repos/${repo}/compare/${BEFORE}...${sha}")" || return 0
  push_count="$(printf '%s' "$compared" | jq -r 'select(.status == "ahead") | .total_commits')" ||
    push_count=''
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

# A push passes when every commit of it came through a merged pull request that
# GitGuardian passed, or when GitGuardian passed the pushed commit itself and
# scanned all of the push.
judge_push() {
  local readme="https://github.com/${repo%%/*}/ci-workflows#a-push-without-a-pull-request"
  local branch="${REF_NAME:-}" attempt commit found covered=' ' uncovered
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
      passed "GitGuardian reported success for the pushed commit. ${run_text}"
      return
    fi
    # With no start there is nothing to count and nothing to walk, so waiting
    # cannot change the answer.
    [ -n "$push_count" ] || break
    uncovered=''
    for commit in $push_commits; do
      [[ "$covered" != *" $commit "* ]] || continue
      found=0
      from_pull_request "$commit" "$branch" || found=$?
      if [ "$found" = 2 ]; then
        refused "GitGuardian did not report success" \
          "A merged pull request of this push had a GitGuardian result of ${run_conclusion}." "$run_url"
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
      passed "Every commit of the push came through a merged pull request whose head GitGuardian passed."
      return
    fi
    [ "$attempt" -eq "$TRIES" ] || sleep "$WAIT_SECONDS"
  done
  refused "pushed without a pull request, so not checked for secrets" \
    "Pushed without a pull request, so not checked for secrets (or what GitHub answered about the push was incomplete). See the section 'A push without a pull request':" \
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
