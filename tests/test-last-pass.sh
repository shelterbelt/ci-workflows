#!/usr/bin/env bash
# Runs security-scan/last-pass.sh, which says from which commit a push is judged,
# in a real repository with stand-ins for gh and sleep.
# Written for bash 3.2 and later. Needs git and jq.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/security-scan/last-pass.sh"
ACTION="${REPO_ROOT}/security-scan/action.yml"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-last-pass.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT
API="${TMP}/api"
REPO="${TMP}/repo"
ZERO=0000000000000000000000000000000000000000
GONE=1234567890123456789012345678901234567890 # a commit the checkout does not have

checks=0
failures=0
status=0
log=''

assert() {
  local description="$1"
  shift
  checks=$((checks + 1))
  if "$@"; then
    if [ "${TEST_FORMAT:-}" = tap ]; then
      echo "ok ${checks} - ${description}"
    else
      echo "  ✓ ${description}"
    fi
  else
    failures=$((failures + 1))
    if [ "${TEST_FORMAT:-}" = tap ]; then
      echo "not ok ${checks} - ${description}"
    else
      echo "  ✗ ${description}" >&2
    fi
  fi
}

# section NAME: a heading, which is a comment in TAP.
section() {
  if [ "${TEST_FORMAT:-}" = tap ]; then
    echo "# $1"
  else
    echo "$1"
  fi
}

[ "${TEST_FORMAT:-}" != tap ] || echo "TAP version 13"

finish() {
  [ "${TEST_FORMAT:-}" != tap ] || echo "1..${checks}"
  if [ "${failures}" -gt 0 ]; then
    echo "${failures} assertion(s) failed" >&2
    exit 1
  fi
  [ "${TEST_FORMAT:-}" = tap ] || echo "All assertions passed."
}

# --- stand-ins ------------------------------------------------------------

mkdir "${TMP}/bin"

# API holds one file per page of runs, runs.N.json, one per run for its jobs,
# jobs.ID.json, one per earlier attempt, attempt.ID.N.json, one per check suite,
# suite.ID.json, and compare.json. A file fail.KIND holding N makes the first N
# questions of that kind fail.
cat >"${TMP}/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >>"${CALLS}"
[ "$1 $2 $3" = "api --method GET" ] || exit 64
path="$4"
shift 4
page=1
for word in "$@"; do
  case "${word}" in page=*) page="${word#page=}" ;; esac
done
failing() {
  [ -f "${API}/fail.$1" ] || return 0
  echo . >>"${API}/asked.$1"
  [ "$(wc -l <"${API}/asked.$1")" -gt "$(cat "${API}/fail.$1")" ] && return 0
  echo "gh: Resource not accessible by integration (HTTP 403)" >&2
  exit 1
}
case "${path}" in
  repos/owner/repo/actions/workflows/ci.yml/runs)
    failing runs
    if [ -f "${API}/runs.${page}.json" ]; then
      cat "${API}/runs.${page}.json"
    else
      echo '{"total_count": 0, "workflow_runs": []}'
    fi
    ;;
  repos/owner/repo/actions/runs/*/attempts/*/jobs)
    failing attempts
    id="${path#repos/owner/repo/actions/runs/}"
    n="${id#*/attempts/}"
    cat "${API}/attempt.${id%%/*}.${n%/jobs}.json" 2>/dev/null || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
    ;;
  repos/owner/repo/check-suites/*)
    failing suites
    cat "${API}/suite.${path##*/}.json" 2>/dev/null || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
    ;;
  repos/owner/repo/compare/*)
    cat "${API}/compare.json" 2>/dev/null || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
    ;;
  repos/owner/repo/actions/runs/*/jobs)
    failing jobs
    id="${path#repos/owner/repo/actions/runs/}"
    cat "${API}/jobs.${id%/jobs}.json" 2>/dev/null || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
    ;;
  *) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
esac
EOF
# shellcheck disable=SC2016 # expanded by the stand-in, not here
printf '#!/usr/bin/env bash\necho "sleep $*" >>"${CALLS}"\n' >"${TMP}/bin/sleep"
chmod +x "${TMP}/bin/gh" "${TMP}/bin/sleep"

# --- the repository -------------------------------------------------------

in_repo() {
  git -C "${REPO}" -c user.name=test -c user.email=test@example.invalid \
    -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"
}

# commit NAME: an empty commit; prints its hash.
commit() {
  in_repo commit -q --allow-empty -m "$1" && in_repo rev-parse HEAD
}

git init -q -b main "${REPO}"
ONE="$(commit one)"
TWO="$(commit two)"
THREE="$(commit three)"
# A commit that a force-push took off main.
in_repo checkout -q -b abandoned "${TWO}"
ABANDONED="$(commit abandoned)"
# A branch that is merged: its commit is in history through the second parent.
in_repo checkout -q -b side "${TWO}"
SIDE="$(commit side)"
in_repo checkout -q main
FOUR="$(commit four)"
HEAD_SHA="${FOUR}"
in_repo checkout -q -b merged "${THREE}"
in_repo merge -q --no-ff side -m merge
MERGE="$(in_repo rev-parse HEAD)"
in_repo checkout -q main

# --- fixtures -------------------------------------------------------------

fresh() {
  rm -rf "${API}"
  mkdir -p "${API}"
  : >"${TMP}/calls"
}

# a_run ID HEAD [BRANCH] [EVENT] [PATH]
a_run() {
  jq -cn --argjson id "$1" --arg h "$2" --arg b "${3:-main}" --arg e "${4:-push}" \
    --arg p "${5:-.github/workflows/ci.yml}" \
    '{id: $id, head_sha: $h, head_branch: $b, event: $e, path: $p, check_suite_id: ($id + 10000)}'
}

# began ID COMMIT: the commit that the branch had before the push of that run.
began() {
  jq -cn --arg b "$2" '{before: $b}' >"${API}/suite.$(($1 + 10000)).json"
}

# attempt ID N CONCLUSION: an earlier attempt of a run.
attempt() {
  jq -cn --arg c "$3" '{total_count: 1, jobs: [{name: "security", conclusion: $c}]}' \
    >"${API}/attempt.$1.$2.json"
}

# page N TOTAL RUN...: one page of the list, newest first.
page() {
  local number="$1" total="$2"
  shift 2
  printf '%s\n' "$@" | jq -s --argjson t "${total}" '{total_count: $t, workflow_runs: .}' >"${API}/runs.${number}.json"
}

# listed RUN...: the whole list on one page.
listed() {
  page 1 "$#" "$@"
}

# jobs ID NAME=CONCLUSION...
jobs() {
  local id="$1"
  shift
  printf '%s\n' "$@" | jq -R 'split("=") | {name: .[0], conclusion: .[1]}' |
    jq -s '{total_count: length, jobs: .}' >"${API}/jobs.${id}.json"
}

# verdict ID CONCLUSION: the run, with the job security ending that way.
verdict() {
  jobs "$1" unit=success "security=$2" ci-ok=success
}

# last_pass: one run of the script for a push of HEAD_SHA.
last_pass() {
  : >"${TMP}/output"
  log="$(
    cd "${CHECKOUT:-${REPO}}" &&
      env PATH="${TMP}/bin:${PATH}" CALLS="${TMP}/calls" API="${API}" GITHUB_OUTPUT="${TMP}/output" \
        GH_TOKEN="${TOKEN-token}" GITHUB_REPOSITORY=owner/repo GITHUB_SHA="${HEAD_SHA}" GITHUB_RUN_ID=900 \
        GITHUB_RUN_ATTEMPT="${ATTEMPT-1}" RETRY_WAIT_SECONDS=1 \
        GITHUB_WORKFLOW_REF="${WORKFLOW_REF-owner/repo/.github/workflows/ci.yml@refs/heads/main}" \
        GITHUB_JOB="${JOB-security}" DEFAULT_BRANCH=main REF_TYPE="${REF_TYPE:-branch}" \
        BEFORE="${BEFORE-${THREE}}" bash "${SCRIPT}" 2>&1
  )"
  status=$?
}

out() {
  sed -n "s/^$1=//p" "${TMP}/output"
}
# from COMMIT: judged from a commit where the job passed.
from() {
  [ "${status}" -eq 0 ] && [ "$(out start)" = "$1" ] && [ "$(out passed)" = true ] && [ -z "$(out error)" ]
}
# never COMMIT: no earlier pass; the start is given all the same, or empty.
never() {
  [ "${status}" -eq 0 ] && [ "$(out start)" = "$1" ] && [ "$(out passed)" = false ] && [ -z "$(out error)" ]
}
# untold TEXT: the start cannot be told, and nothing is assumed.
untold() {
  [ "${status}" -eq 0 ] && [ -z "$(out start)" ] && [ "$(out passed)" = false ] && [[ "$(out error)" == *"$1"* ]]
}
logged() {
  grep -q -F -- "$1" <<<"${log}"
}
called() {
  grep -q -F -- "$1" "${TMP}/calls"
}
not_called() {
  ! grep -q -F -- "$1" "${TMP}/calls"
}

# --- which run counts -----------------------------------------------------

section "the newest commit whose push job passed"

fresh
listed "$(a_run 2 "${THREE}")" "$(a_run 1 "${TWO}")"
verdict 2 success
verdict 1 success
last_pass
assert "the newest passing push run is the start" from "${THREE}"
assert "the log names it" logged "security-scan: this push is judged from ${THREE}"
assert "only push runs of the default branch are asked for" called "-f branch=main -f event=push"
assert "of this workflow" called "actions/workflows/ci.yml/runs"
assert "the jobs of the latest attempt are read" called "actions/runs/2/jobs -f filter=latest"
assert "older runs are not looked at" not_called "actions/runs/1/jobs"

fresh
listed "$(a_run 3 "${THREE}")" "$(a_run 2 "${TWO}")" "$(a_run 1 "${ONE}")"
verdict 3 failure
verdict 2 failure
verdict 1 success
last_pass
assert "a red push is not forgotten: the start is before both" from "${ONE}"

for conclusion in cancelled skipped null; do
  fresh
  listed "$(a_run 2 "${THREE}")" "$(a_run 1 "${ONE}")"
  verdict 2 "${conclusion}"
  verdict 1 success
  last_pass
  assert "a job that ended ${conclusion} did not pass" from "${ONE}"
done

fresh
listed "$(a_run 2 "${THREE}")" "$(a_run 1 "${ONE}")"
jobs 2 security=failure security-comment=success ci-ok=success
verdict 1 success
last_pass
assert "the success of another job does not count" from "${ONE}"

section "what does not count"

fresh
listed "$(a_run 6 "${THREE}" other)" "$(a_run 5 "${THREE}" main workflow_dispatch)" \
  "$(a_run 4 "${THREE}" main schedule)" "$(a_run 3 "${THREE}" main pull_request)" \
  "$(a_run 2 "${THREE}" main push .github/workflows/security.yml)" "$(a_run 1 "${ONE}")"
for id in 6 5 4 3 2 1; do verdict "${id}" success; done
last_pass
assert "another branch, a manual, weekly or pull request run and another workflow do not count" from "${ONE}"
assert "their jobs are not even read" test "$(grep -c '/jobs ' "${TMP}/calls")" -eq 1

fresh
listed "$(a_run 900 "${THREE}")" "$(a_run 1 "${ONE}")"
verdict 900 success
verdict 1 success
last_pass
assert "a re-run does not count its own earlier attempt" from "${ONE}"

fresh
listed "$(a_run 2 "${THREE}" main push '.github/workflows/ci.yml@main')"
verdict 2 success
last_pass
assert "a path with a ref is the same workflow" from "${THREE}"

section "history"

fresh
HEAD_SHA="${TWO}"
listed "$(a_run 2 "${FOUR}")" "$(a_run 1 "${ONE}")"
verdict 2 success
verdict 1 success
BEFORE="${ONE}" last_pass
assert "a re-run of an older run does not count a newer commit that passed" from "${ONE}"
HEAD_SHA="${FOUR}"

fresh
listed "$(a_run 3 "${ABANDONED}")" "$(a_run 2 "${GONE}")" "$(a_run 1 "${TWO}")"
for id in 3 2 1; do verdict "${id}" success; done
BEFORE="${ABANDONED}" last_pass
assert "after a force-push, a passed commit that is gone from history does not count" from "${TWO}"

fresh
HEAD_SHA="${MERGE}"
listed "$(a_run 1 "${SIDE}")"
verdict 1 success
last_pass
assert "a passed commit that came in through a merge is in history" from "${SIDE}"
HEAD_SHA="${FOUR}"

fresh
listed "$(a_run 1 "${FOUR}")"
verdict 1 success
last_pass
assert "the pushed commit itself, passed in another run, is the start" from "${FOUR}"

# --- no earlier pass ------------------------------------------------------

section "no earlier push passed"

fresh
listed
last_pass
assert "a new workflow, or runs that retention deleted: no pass is assumed" never "${THREE}"
assert "the start is then the commit before the push" logged "no earlier push run has a passed job security"

fresh
listed "$(a_run 3 "${THREE}")" "$(a_run 2 "${TWO}")"
verdict 3 failure
verdict 2 failure
began 2 "${ONE}"
last_pass
assert "with red runs left only, the start is where the oldest of them began" never "${ONE}"
assert "which its check suite says" called "check-suites/10002"

# One red push of TWO and THREE, then one of FOUR.
fresh
listed "$(a_run 1 "${THREE}")"
verdict 1 failure
began 1 "${ONE}"
last_pass
assert "every commit of the oldest red push is judged, not its last one only" never "${ONE}"

fresh
listed "$(a_run 2 "${THREE}")"
verdict 2 failure
began 2 "${TWO}"
BEFORE="${ONE}" last_pass
assert "the commit before the push is used when it is older" never "${ONE}"

fresh
listed "$(a_run 2 "${THREE}")" "$(a_run 1 "${TWO}")"
verdict 2 failure
jobs 1 unit=success ci-ok=success
began 1 "${ONE}"
last_pass
assert "a run whose job is not listed still says where the oldest push began" never "${ONE}"

fresh
listed "$(a_run 1 "${TWO}")"
verdict 1 failure
began 1 "${ZERO}"
last_pass
assert "a push that created the branch takes the start to the first commit" never "${ONE}"
assert "and that commit is said not to be checked" test "$(out first)" = true
assert "in the log too" logged "${ONE} is the first commit of the history"

fresh
listed "$(a_run 1 "${GONE}")"
began 1 "${ABANDONED}"
last_pass
assert "after a force-push, the start is what the two histories have in common" never "${TWO}"

fresh
listed "$(a_run 1 "${GONE}")"
began 1 "${GONE}"
echo "{\"merge_base_commit\": {\"sha\": \"${TWO}\"}}" >"${API}/compare.json"
last_pass
assert "for a commit that the checkout does not have, GitHub is asked" never "${TWO}"

fresh
listed "$(a_run 1 "${GONE}")"
began 1 "${GONE}"
last_pass
assert "and when nothing is known of it, the start is the first commit" never "${ONE}"

# SIDE and THREE have TWO in common.
fresh
HEAD_SHA="${MERGE}"
listed "$(a_run 1 "${GONE}")"
began 1 "${SIDE}"
BEFORE="${THREE}" last_pass
assert "two commits that are not one behind the other give what they share" never "${TWO}"
HEAD_SHA="${FOUR}"

# A re-run of the run that created the branch: only a newer run is listed.
fresh
listed "$(a_run 901 "${FOUR}")"
verdict 901 failure
began 901 "${FOUR}"
BEFORE="${ZERO}" last_pass
assert "a run that started later says nothing about where to begin" never ''

fresh
listed "$(a_run 1 "${GONE}")"
began 1 "${FOUR}"
BEFORE="${ZERO}" last_pass
assert "the pushed commit is never what it is compared with" never "${THREE}"

fresh
listed "$(a_run 1 "${TWO}")"
verdict 1 failure
last_pass
assert "a check suite that cannot be read gives no start" untold "checks: read"

fresh
listed "$(a_run 1 "${TWO}")"
verdict 1 failure
echo '{}' >"${API}/suite.10001.json"
last_pass
assert "nor one that does not say what was there before" untold "cannot be read"

for before in "${ZERO}" '' "${GONE}"; do
  fresh
  listed
  BEFORE="${before}" last_pass
  assert "nothing to go by gives no start and no error: '${before:0:8}'" never ''
done

fresh
listed "$(a_run 1 "${THREE}")"
jobs 1 'Security check=success'
began 1 "${TWO}"
last_pass
assert "a job with a name of its own is not found, so nothing counts" never "${TWO}"

fresh
listed
REF_TYPE=tag BEFORE="${ZERO}" last_pass
assert "a tag without an earlier pass starts at its first parent" never "${THREE}"

fresh
listed "$(a_run 1 "${TWO}")"
verdict 1 success
REF_TYPE=tag BEFORE="${ZERO}" last_pass
assert "a tag is judged from where the default branch passed" from "${TWO}"

# --- an earlier attempt of this run ---------------------------------------

section "a re-run of the only passing run"

fresh
listed "$(a_run 900 "${FOUR}")"
attempt 900 1 success
ATTEMPT=2 last_pass
assert "an earlier attempt of this run that passed counts" from "${FOUR}"
assert "the log names it" logged "passed it in attempt 1 of this run"

fresh
listed "$(a_run 900 "${FOUR}")"
attempt 900 1 success
attempt 900 2 failure
ATTEMPT=3 last_pass
assert "also when a later one failed" from "${FOUR}"

fresh
listed
attempt 900 1 failure
ATTEMPT=2 last_pass
assert "an attempt that failed does not" never "${THREE}"

fresh
listed "$(a_run 900 "${FOUR}")" "$(a_run 1 "${ONE}")"
verdict 1 success
attempt 900 1 success
ATTEMPT=2 last_pass
assert "a pass of another run comes first" from "${ONE}"
assert "and then the attempts are not read" not_called "/attempts/"

fresh
listed "$(a_run 2 "${THREE}")"
verdict 2 failure
attempt 2 1 success
attempt 900 1 failure
began 2 "${TWO}"
ATTEMPT=2 last_pass
assert "an earlier attempt of another run never counts" never "${TWO}"
assert "and is not asked for" not_called "actions/runs/2/attempts"

fresh
listed "$(a_run 900 "${FOUR}")"
attempt 900 1 success
last_pass
assert "a first attempt has none to read" not_called "/attempts/"

fresh
listed
ATTEMPT=2 last_pass
assert "attempts that cannot be read give no start" untold "earlier attempt"

# --- many runs ------------------------------------------------------------

section "more runs than one page holds"

# hundred FIRST: a full page of red runs of THREE.
hundred() {
  jq -cn --arg h "${THREE}" --argjson first "$1" \
    'range($first; $first + 100) | {id: ., head_sha: $h, head_branch: "main", event: "push", path: ".github/workflows/ci.yml"}'
}

fresh
page 1 101 "$(hundred 1000)"
page 2 101 "$(a_run 1 "${ONE}")"
for ((id = 1000; id < 1100; id++)); do verdict 1100 failure; cp "${API}/jobs.1100.json" "${API}/jobs.${id}.json"; done
verdict 1 success
last_pass
assert "a pass on the second page is found" from "${ONE}"
assert "which is asked for" called "-f page=2"

for ((id = 1100; id < 1400; id++)); do cp "${API}/jobs.1000.json" "${API}/jobs.${id}.json"; done
page 1 400 "$(hundred 1000)"
page 2 400 "$(hundred 1100)"
page 3 400 "$(hundred 1200)"
page 4 400 "$(hundred 1300)"
: >"${TMP}/calls"
last_pass
assert "after 300 runs without a pass the start cannot be told" untold "more than 300 earlier runs"
assert "and no more is asked" test "$(grep -c '/jobs ' "${TMP}/calls")" -eq 300

fresh
for ((n = 1; n <= 10; n++)); do page "${n}" 1500 "$(a_run "${n}" "${GONE}")"; done
for ((n = 1; n <= 10; n++)); do
  jq -cn --arg h "${GONE}" 'range(0; 100) | {id: (. + 5000), head_sha: $h, head_branch: "main", event: "push", path: ".github/workflows/ci.yml"}' |
    jq -s '{total_count: 1500, workflow_runs: .}' >"${API}/runs.${n}.json"
done
last_pass
assert "more runs than GitHub lists, none of them a pass, is not 'never passed'" untold "more earlier runs than GitHub lists"

fresh
page 1 120 "$(a_run 2 "${THREE}")"
verdict 2 failure
last_pass
assert "a list that is shorter than GitHub counts is not the whole list" untold "listed 1 earlier runs and counts 120"

# --- commits without the job ----------------------------------------------

section "runs of commits that do not have the job"

git init -q -b main "${TMP}/jobless"
mkdir -p "${TMP}/jobless/.github/workflows"
other() {
  git -C "${TMP}/jobless" -c user.name=test -c user.email=test@example.invalid \
    -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"
}
# written CONTENT: commits it as the workflow; prints the hash.
written() {
  printf '%b' "$1" >"${TMP}/jobless/.github/workflows/ci.yml" &&
    other add -A && other commit -q -m change && other rev-parse HEAD
}
WITHOUT="$(written 'jobs:\n  unit:\n    permissions:\n      security-events: read\n')"
WITH="$(written 'jobs:\n  unit:\n  security:\n    runs-on: x\n')"
QUOTED="$(written 'jobs:\n    "security" :\n        runs-on: x\n')"
LATEST="$(written 'jobs:\n  security: {runs-on: x}\n')"

# many COMMIT: 100 runs of it.
many() {
  jq -cn --arg h "$1" --argjson first "$2" \
    'range($first; $first + 100) | {id: ., head_sha: $h, head_branch: "main", event: "push", path: ".github/workflows/ci.yml", check_suite_id: (. + 10000)}'
}

fresh
page 1 400 "$(many "${WITHOUT}" 400)"
page 2 400 "$(many "${WITHOUT}" 300)"
page 3 400 "$(many "${WITHOUT}" 200)"
page 4 400 "$(many "${WITHOUT}" 100)"
began 100 "${ZERO}"
CHECKOUT="${TMP}/jobless" HEAD_SHA="${LATEST}" BEFORE="${QUOTED}" last_pass
assert "more than 300 runs from before the job are no dead end" never "${WITHOUT}"
assert "their jobs are not asked for" not_called "/jobs "

for commit in "${WITH}" "${QUOTED}" "${LATEST}"; do
  fresh
  listed "$(a_run 1 "${commit}")"
  verdict 1 success
  CHECKOUT="${TMP}/jobless" HEAD_SHA="${LATEST}" last_pass
  assert "a job written in another way is looked for: ${commit:0:8}" from "${commit}"
done

# --- what cannot be read --------------------------------------------------

section "what cannot be read is not guessed"

fresh
echo 99 >"${API}/fail.runs"
last_pass
assert "without the permission the start cannot be told" untold "actions: read"
assert "after three tries" test "$(grep -c '/runs ' "${TMP}/calls")" -eq 3

fresh
listed "$(a_run 1 "${TWO}")"
verdict 1 success
echo 1 >"${API}/fail.runs"
last_pass
assert "one failed question is asked again" from "${TWO}"

fresh
listed "$(a_run 2 "${THREE}")" "$(a_run 1 "${TWO}")"
verdict 1 success
last_pass
assert "jobs that cannot be read stop the search: no older pass is taken" untold "jobs of an earlier run"

for answer in '{}' 'not json' '{"total_count": 1, "workflow_runs": {}}' ''; do
  fresh
  printf '%s' "${answer}" >"${API}/runs.1.json"
  last_pass
  assert "a list of runs that cannot be read: '${answer}'" untold "cannot be"
done

for answer in '{}' 'not json' '{"total_count": 200, "jobs": []}'; do
  fresh
  listed "$(a_run 1 "${TWO}")"
  printf '%s' "${answer}" >"${API}/jobs.1.json"
  last_pass
  assert "a list of jobs that cannot be read: '${answer}'" untold "jobs of an earlier run"
done

fresh
TOKEN='' last_pass
assert "no token" untold "no token"

fresh
listed "$(a_run 1 "${TWO}")"
verdict 1 success
JOB=maven-packages last_pass
assert "the job maven-packages is given the start of the job security" from "${TWO}"

fresh
WORKFLOW_REF='' last_pass
assert "no workflow file" untold "workflow file is not known"

fresh
git clone -q --depth 1 "file://${REPO}" "${TMP}/shallow"
listed "$(a_run 1 "${TWO}")"
verdict 1 success
CHECKOUT="${TMP}/shallow" last_pass
assert "a shallow checkout cannot tell what is in history" untold "whole history"

# --- the action -----------------------------------------------------------

section "the action"

step() {
  awk '/^    - id: / { inside = ($3 == "push") } inside' "${ACTION}"
}
step_has() {
  grep -q -F -- "$1" <<<"$(step)"
}
assert "the lookup runs on every push, also for the Maven packages" step_has "if: github.event_name == 'push'"
assert "it runs last-pass.sh" step_has 'last-pass.sh'
assert "it has the token" step_has 'GH_TOKEN: ${{ inputs.github-token }}'
# shellcheck disable=SC2016 # the text of the action, not a variable
for output in 'PUSH_START: ${{ steps.push.outputs.start }}' 'PUSH_PASSED: ${{ steps.push.outputs.passed }}' \
  'PUSH_ERROR: ${{ steps.push.outputs.error }}'; do
  assert "the scan gets ${output%%:*}" grep -q -F -- "${output}" "${ACTION}"
done

finish
