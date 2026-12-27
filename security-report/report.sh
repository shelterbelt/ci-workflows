#!/usr/bin/env bash
# Collects what evaluate.py judges: the results of the scans, the accept list and
# the baseline on both sides, and GitGuardian's result. Then writes the run
# summary and the pull request comment and ends with the verdict. It runs no code
# of the change and needs no checkout.
#
# ARTIFACTS      Space-separated names of the scans. The result of the scan
#                <name> is the artifact security-<name>.
# NEEDS          toJSON(needs).
# ACCEPT_FILE    Path of the accept list in the repository.
# BASELINE_FILE  Path of the baseline in the repository.
# GH_TOKEN       contents: read, actions: read, checks: read, pull-requests: write.
# EVENT, REF_TYPE, REF_NAME, BEFORE, PR_NUMBER, PR_HEAD_SHA, DEFAULT_BRANCH
#                from the event.
#
# Needs GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_RUN_ID, GITHUB_STEP_SUMMARY,
# GITHUB_OUTPUT, RUNNER_TEMP, gh, jq and python3.
#
# The last line of the log is "security: passed" or "security: failed: ...".
# Exit status: 0 passed, 1 anything else. Whatever cannot be read is a failure.
set -euo pipefail

GITGUARDIAN_APP=46505
CHECK_NAME='GitGuardian%20Security%20Checks'
TRIES=30
WAIT_SECONDS=10
MARKER='<!-- security-report -->'

here="$(cd "$(dirname "$0")" && pwd)"

stop() {
  echo "::error::security: $1"
  echo "security: failed: $1"
  exit 1
}

work="$(mktemp -d "${RUNNER_TEMP:?}/security-report.XXXXXX")" || stop "no temporary folder"
mkdir "$work/results" "$work/out" || stop "no temporary folder"
: >"$work/errors"
: >"$work/names"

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

# --- the jobs this one needs ----------------------------------------------

if printf '%s' "${NEEDS:-}" | jq -se '
  length == 1
  and (.[0]
       | type == "object"
         and length > 0
         and all(.[]; type == "object" and (.result | type == "string")))' >/dev/null 2>&1; then
  refused="$(printf '%s' "$NEEDS" | jq -r '
    to_entries[] | select(.value.result != "success")
    | "the job \(.key) ended with \(.value.result)"')" || refused='the needed jobs cannot be judged'
  [ -z "$refused" ] || while IFS= read -r line; do problem "$line"; done <<<"$refused"
else
  problem "needs is empty or malformed"
fi

# --- the results of the scans ---------------------------------------------

listing="$(api --paginate "repos/${repo}/actions/runs/${GITHUB_RUN_ID:?}/artifacts?per_page=100" \
  --jq '.artifacts[] | select(.expired | not) | .name')" || {
  problem "the artifacts of this run cannot be listed"
  listing=''
}

read -r -d '' -a scans <<<"${ARTIFACTS:-}" || true
[ "${#scans[@]}" -gt 0 ] || problem "no scan is named"
for scan in ${scans[@]+"${scans[@]}"}; do
  if [[ ! "$scan" =~ ^[A-Za-z0-9._-]+$ ]]; then
    problem "the name of a scan is not valid"
    continue
  fi
  if ! grep -q -x -F -- "security-${scan}" <<<"$listing"; then
    problem "the result of the scan ${scan} is missing"
  elif limited 120 gh run download "$GITHUB_RUN_ID" --repo "$repo" \
    --name "security-${scan}" --dir "$work/results/${scan}"; then
    echo "$scan" >>"$work/names"
  else
    problem "the result of the scan ${scan} cannot be downloaded"
  fi
done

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

# A push has no check run of its own unless the same commits went through a pull
# request. Then the run is on the pushed commit and must cover the whole push.
judge_push() {
  local readme="https://github.com/${repo%%/*}/ci-workflows#a-push-without-a-pull-request"
  local count=1 line
  if [ "${REF_TYPE:-}" = branch ]; then
    count=''
    if is_commit "${BEFORE:-}"; then
      count="$(api "repos/${repo}/compare/${BEFORE}...${sha}?per_page=1" \
        --jq 'select(.status == "ahead") | .total_commits')" || count=''
    fi
  fi
  line="$(newest_run "$sha")" || line=unreadable
  read_run "$line"
  if [ "$run_status" = completed ] && [ "$run_conclusion" != success ]; then
    secrets_commits="$run_commits"
    refused "GitGuardian did not report success" \
      "GitGuardian ended with ${run_conclusion}. ${run_text:-}" "$run_url"
  elif [ "$run_status" = completed ] && [[ "$count" =~ ^[0-9]+$ ]] &&
    [ -n "$run_commits" ] && [ "$run_commits" -ge "$count" ]; then
    secrets_commits="$run_commits"
    passed "GitGuardian reported success for the pushed commit. ${run_text}"
  else
    refused "pushed without a pull request, so not checked for secrets" \
      "Pushed without a pull request, so not checked for secrets. See the section 'A push without a pull request':" \
      "$readme"
  fi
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
  --argjson changed "$changed" \
  --arg accept "$accept_file" \
  --arg baseline "$baseline_file" \
  --arg state "$secrets_state" \
  --arg reason "$secrets_reason" \
  --arg detail "$secrets_detail" \
  --arg url "$secrets_url" \
  --arg commits "$secrets_commits" '
  def lines: split("\n") | map(select(. != ""));
  {kind: $kind, errors: ($errors | lines), results: ($names | lines), not_run: [],
   changed_files: $changed, accept_path: $accept, baseline_path: $baseline,
   secrets: {state: $state, reason: $reason, detail: $detail, url: $url, commits: $commits}}' \
  >"$work/context.json" || stop "what was collected cannot be written"

python3 -I "$here/evaluate.py" "$work" || stop "the findings cannot be evaluated"

cat "$work/out/summary.md" >>"${GITHUB_STEP_SUMMARY:?}" || warn "the run summary cannot be written"
echo "candidate=$work/out/baseline-candidate.json" >>"${GITHUB_OUTPUT:?}" ||
  warn "the baseline candidate is not handed over"

# --- the pull request comment ---------------------------------------------

# One comment, updated in place, and only while this run's head is the head of
# the pull request. A comment that cannot be written does not change the verdict.
comment() {
  local head ids id
  head="$(api "repos/${repo}/pulls/${PR_NUMBER:?}" --jq .head.sha)" ||
    { warn "the pull request cannot be read, so no comment is written"; return; }
  if [ "$head" != "${PR_HEAD_SHA:-}" ]; then
    echo "security-report: the pull request has a newer head, so its comment is left as it is"
    return
  fi
  ids="$(api --paginate "repos/${repo}/issues/${PR_NUMBER}/comments?per_page=100" \
    --jq ".[] | select(.user.login == \"github-actions[bot]\" and (.body | startswith(\"${MARKER}\"))) | .id")" ||
    { warn "the comments cannot be read, so no comment is written"; return; }
  id="${ids%%$'\n'*}"
  if [ -n "$id" ]; then
    api --method PATCH "repos/${repo}/issues/comments/${id}" -F "body=@$work/out/comment.md" >/dev/null ||
      warn "the comment cannot be updated"
  else
    api --method POST "repos/${repo}/issues/${PR_NUMBER}/comments" -F "body=@$work/out/comment.md" >/dev/null ||
      warn "the comment cannot be written"
  fi
}

[ "${EVENT:-}" != pull_request ] || comment

verdict="$(cat "$work/out/verdict")" || stop "there is no verdict"
[ "$verdict" = "security: passed" ] || echo "::error::security: see the run summary"
echo "$verdict"
[ "$verdict" = "security: passed" ]
