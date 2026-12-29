#!/usr/bin/env bash
# Runs security-scan/push-age.sh, which warns in a weekly run when what the next
# push is judged from is about to be forgotten, with stand-ins for gh and sleep.
# Written for bash 3.2 and later. Needs jq.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/security-scan/push-age.sh"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-push-age.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT
API="${TMP}/api"

checks=0
failures=0
status=0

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
  if [ "${TEST_FORMAT:-}" = tap ]; then echo "# $1"; else echo "$1"; fi
}

mkdir -p "${TMP}/bin"
cat >"${TMP}/bin/gh" <<'STUB'
#!/usr/bin/env bash
# Answers from the files in ${API}; a question without a file fails.
printf '%s\n' "$*" >>"${API}/calls"
case "$4" in
  */actions/runs) cat "${API}/runs.json" 2>/dev/null ;;
  */jobs)
    run="${4%/jobs}"
    cat "${API}/jobs.${run##*/}.json" 2>/dev/null
    ;;
  *) exit 1 ;;
esac
STUB
printf '#!/bin/sh\nexit 0\n' >"${TMP}/bin/sleep"
chmod +x "${TMP}/bin/gh" "${TMP}/bin/sleep"

# fresh: no runs yet.
fresh() {
  rm -rf "${API}"
  mkdir -p "${API}"
  echo '{"total_count": 0, "workflow_runs": []}' >"${API}/runs.json"
}

# a_run ID DAYS CONCLUSION [BRANCH] [STATUS]: a push run made DAYS days ago,
# listed after those added before it. CONCLUSION is the job's; "" for a run
# without the job.
a_run() {
  jq --argjson id "$1" --argjson days "$2" --arg branch "${4:-main}" --arg status "${5:-completed}" \
    '.workflow_runs += [{id: $id, event: "push", head_branch: $branch, status: $status,
      created_at: (now - ($days * 86400 + 3600) | floor | todate)}] | .total_count += 1' \
    "${API}/runs.json" >"${API}/runs.new" && mv "${API}/runs.new" "${API}/runs.json"
  if [ -n "$3" ]; then
    printf '{"jobs": [{"name": "build", "conclusion": "success"}, {"name": "security", "conclusion": "%s"}]}' "$3"
  else
    printf '{"jobs": [{"name": "build", "conclusion": "success"}]}'
  fi >"${API}/jobs.$1.json"
}

# age: runs the script; its one output line is left in ${warning}.
age() {
  : >"${TMP}/output"
  env PATH="${TMP}/bin:${PATH}" API="${API}" GH_TOKEN="${TOKEN-token}" GITHUB_REPOSITORY=o/r \
    DEFAULT_BRANCH=main GITHUB_OUTPUT="${TMP}/output" RETRY_WAIT_SECONDS=1 \
    bash "${SCRIPT}" >"${TMP}/log" 2>&1
  status=$?
  warning="$(sed -n 's/^warning=//p' "${TMP}/output")"
}

says() {
  case "$warning" in *"$1"*) return 0 ;; esac
  return 1
}

quiet() {
  [ "$status" -eq 0 ] && [ -z "$warning" ] && grep -q '^warning=$' "${TMP}/output"
}

section "nothing to say"

fresh
a_run 2 1 success
a_run 1 80 failure
age
assert "the newest push run passed a day ago" quiet
assert "the runs of the default branch and of pushes are asked for" \
  grep -q -F -- 'repos/o/r/actions/runs -f branch=main -f event=push' "${API}/calls"
assert "and nothing older than the newest pass is read" test "$(grep -c '/jobs' "${API}/calls")" -eq 1

fresh
a_run 1 45 success
age
assert "a pass of 45 days is not yet warned of" quiet

section "a red push that would be forgotten"

fresh
a_run 7 1 failure
a_run 6 3 success
age
assert "the newest run did not pass" says "did not pass (run 7)"
assert "what that means is said" says "forgotten"
assert "and the step ends well" test "${status}" -eq 0

fresh
a_run 7 1 cancelled
a_run 6 3 success
age
assert "a cancelled job did not pass either" says "did not pass (run 7)"

fresh
a_run 9 1 failure main in_progress
a_run 8 1 failure other
a_run 7 2 ''
a_run 6 3 success
age
assert "runs in progress, of another branch and without the job are not counted" quiet

section "a pass that would be forgotten"

fresh
a_run 1 46 success
age
assert "the newest pass is 46 days old" says "is 46 days old"
assert "it is one line" test "$(grep -c . "${TMP}/output")" -eq 1

fresh
a_run 2 50 failure
a_run 1 60 success
age
assert "with a red push both are said" says "did not pass (run 2)"
assert "and the age" says "is 60 days old"
assert "still on one line" test "$(grep -c . "${TMP}/output")" -eq 1

fresh
age
assert "no push run at all is said" says "lists no earlier push run with the job security"

fresh
for n in $(seq 100 134); do a_run "$n" 1 ''; done
a_run 1 2 success
age
assert "many runs of another workflow do not hide the pass" quiet

fresh
for n in $(seq 100 129); do a_run "$n" 1 failure; done
a_run 1 90 success
age
assert "after 30 runs with the job the search ends" says "did not pass (run 100)"
assert "and reads no more" test "$(grep -c '/jobs' "${API}/calls")" -eq 30

section "what cannot be read"

fresh
rm "${API}/runs.json"
age
assert "runs that cannot be listed are a warning" says "could not be checked: the runs cannot be listed"
assert "that names the permission" says "actions: read"
assert "not an error" test "${status}" -eq 0
assert "after three tries" test "$(grep -c . "${API}/calls")" -eq 3

fresh
a_run 1 1 success
rm "${API}/jobs.1.json"
age
assert "so are jobs that cannot be read" says "the jobs of a run cannot be read"

fresh
echo '{"message": "no"}' >"${API}/runs.json"
age
assert "and an answer that is no list" says "the list of runs cannot be read"

fresh
TOKEN='' age
assert "and a missing token" says "could not be checked"

echo
if [ "${failures}" -eq 0 ]; then
  echo "${checks} checks passed."
else
  echo "${failures} of ${checks} checks failed." >&2
  exit 1
fi
