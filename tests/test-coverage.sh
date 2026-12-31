#!/usr/bin/env bash
# Runs coverage/coverage.sh and coverage/report.js with stand-ins for gh, curl,
# sha256sum and octocov, the way the coverage action calls them.
# Written for bash 3.2 and later. Needs jq and node.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/coverage/coverage.sh"
REPORT="${REPO_ROOT}/coverage/report.js"
ACTION="${REPO_ROOT}/coverage/action.yml"
# Read from the script, so that a new version is judged by whether the action
# works. The form of the two pins is asserted in the section "the pin".
SHA256="$(sed -n 's/^SHA256=//p' "${SCRIPT}")"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-coverage.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT

checks=0
failures=0
output=''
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

mkdir "${TMP}/bin" "${TMP}/release"

# ARTIFACTS is a folder with one folder per artifact of the run.
cat >"${TMP}/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >>"${CALLS}"
case "$1 $2" in
  "api --paginate")
    [ -z "${LIST_FAILS:-}" ] || exit 1
    ls "${ARTIFACTS}"
    ;;
  "run download")
    [ -z "${DOWNLOAD_FAILS:-}" ] || exit 1
    [ -z "${DOWNLOAD_HANGS:-}" ] || exec /bin/sleep 30
    while [ $# -gt 0 ]; do
      [ "$1" = --name ] && name="$2"
      [ "$1" = --dir ] && dir="$2"
      shift
    done
    mkdir -p "${dir}"
    cp -R "${ARTIFACTS}/${name}/." "${dir}/"
    ;;
  *) exit 64 ;;
esac
EOF

cat >"${TMP}/bin/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >>"${CALLS}"
[ -z "${CURL_FAILS:-}" ] || exit 22
while [ $# -gt 0 ]; do
  [ "$1" = --output ] && out="$2"
  shift
done
tar -czf "${out}" -C "${RELEASE}" octocov
EOF

cat >"${TMP}/bin/sha256sum" <<'EOF'
#!/usr/bin/env bash
echo "${SUM}  $1"
EOF

printf '#!/usr/bin/env bash\necho "sleep $*" >>"${CALLS}"\n' >"${TMP}/bin/sleep"

# The octocov inside the stand-in release. It records that it was started.
cat >"${TMP}/release/octocov" <<'EOF'
#!/usr/bin/env bash
echo "octocov $*" >>"${CALLS}"
[ -z "${OCTOCOV_HANGS:-}" ] || exec /bin/sleep 30
printf '%b' "${OCTOCOV_PRINTS-             main (abc1234)\\n  \\033[1mCoverage\\033[0m             60.2%  \\n    Files    2\\n}"
printf '%b' "${OCTOCOV_COMPLAINS-}" >&2
exit "${OCTOCOV_STATUS:-0}"
EOF
chmod +x "${TMP}/bin/"* "${TMP}/release/octocov"

# Runs report.js with stand-ins for the core and exec objects of github-script.
cat >"${TMP}/run-report.js" <<'EOF'
const { spawn } = require('child_process');
const exec = {
  exec: (command, args, options) => new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: options.cwd, env: process.env });
    child.stdout.on('data', options.listeners.stdout);
    child.stderr.on('data', options.listeners.stderr);
    child.on('error', reject);
    child.on('close', (code) => (code !== 0 && !options.ignoreReturnCode
      ? reject(new Error(`exit ${code}`)) : resolve(code)));
  }),
};
const core = {
  info: (message) => console.log(message),
  warning: (message) => console.log(`::warning::${message}`),
  setFailed: (message) => { console.log(`::error::${message}`); process.exitCode = 1; },
  error: (message) => console.log(`::error::${message}`),
};
require(process.env.REPORT_JS)({ core, exec }).catch((error) => {
  console.log(`threw: ${error.message}`);
  process.exitCode = 1;
});
EOF

# --- running the action ---------------------------------------------------

# fresh: a new run without artifacts.
fresh() {
  rm -rf "${TMP}/run"
  mkdir -p "${TMP}/run/artifacts" "${TMP}/run/temp" "${TMP}/run/workspace"
  : >"${TMP}/run/calls"
  : >"${TMP}/run/out"
  : >"${TMP}/run/summary"
}

# artifact NAME FILE [TEXT]
artifact() {
  mkdir -p "$(dirname "${TMP}/run/artifacts/$1/$2")"
  printf '%s' "${3-mode: set
}" >"${TMP}/run/artifacts/$1/$2"
}

# step VAR=value...: runs coverage.sh.
step() {
  status=0
  output="$(env PATH="${TMP}/bin:${PATH}" CALLS="${TMP}/run/calls" \
    ARTIFACTS="${TMP}/run/artifacts" RELEASE="${TMP}/release" SUM="${SHA256}" \
    RUNNER_TEMP="${TMP}/run/temp" GITHUB_OUTPUT="${TMP}/run/out" \
    GITHUB_STEP_SUMMARY="${TMP}/run/summary" GITHUB_REPOSITORY=owner/repo \
    GITHUB_RUN_ID=42 PATTERN='coverage-*' EXCLUDE='' "$@" bash "${SCRIPT}" 2>&1)" || status=$?
}

result() {
  sed -n "s/^$1=//p" "${TMP}/run/out"
}

# report VAR=value...: the second step of the action, run only when the first
# one said it found something. Appends to output and status.
report() {
  local more code=0
  [ "$(result found)" = true ] || return 0
  more="$(env CALLS="${TMP}/run/calls" OCTOCOV="$(result octocov)" \
    OCTOCOV_CONFIG="$(result config)" REPORT_JS="$(result report)" \
    GITHUB_WORKSPACE="${TMP}/run/workspace" "$@" node "${TMP}/run-report.js" 2>&1)" || code=$?
  output="${output}"$'\n'"${more}"
  [ "${code}" -eq 0 ] || status="${code}"
}

says() {
  grep -q -x -F -- "$1" <<<"${output}"
}

warns() {
  grep -q -e "^::warning::coverage: .*$1" <<<"${output}"
}

no_warning() {
  ! grep -q '^::warning::' <<<"${output}"
}

called() {
  grep -c -e "^$1" "${TMP}/run/calls"
}

config() {
  jq -e "$1" "$(result config)" >/dev/null
}

# --- cases ----------------------------------------------------------------

section "the pin"
assert "octocov has a version of three numbers" \
  test "$(grep -c -E '^VERSION=[0-9]+\.[0-9]+\.[0-9]+$' "${SCRIPT}")" -eq 1
assert "and a checksum" test "$(grep -c -E '^SHA256=[0-9a-f]{64}$' "${SCRIPT}")" -eq 1

section "coverage, nothing to report"
fresh
step
assert "no artifact gives 'Coverage: no data'" says "Coverage: no data"
assert "no artifact is status 0" test "${status}" -eq 0
assert "the summary says so too" grep -q -x 'Coverage: no data' "${TMP}/run/summary"
assert "no artifact leaves octocov unfetched" test "$(called curl)" -eq 0
assert "no artifact gives no warning" no_warning

fresh
artifact other-thing a.out
step
assert "artifacts that do not match the pattern give no data" says "Coverage: no data"
assert "an artifact that does not match is not downloaded" test "$(called 'gh run download')" -eq 0

fresh
artifact coverage-go a.out ''
step
assert "an empty coverage file gives no data" says "Coverage: no data"

section "coverage, a good run"
fresh
artifact coverage-go markdown.out
artifact coverage-js 'web/lcov.info' 'SF:a.js
end_of_record
'
artifact other-thing secret.txt
step EXCLUDE='  **/generated/**

vendor/**'
report
assert "a good run is status 0" test "${status}" -eq 0
assert "a good run prints the figure without colour codes" says "Coverage: 60.2%"
assert "a good run gives no warning" no_warning
assert "only matching artifacts are downloaded" test "$(called 'gh run download')" -eq 2
assert "octocov is started once" test "$(called octocov)" -eq 1
assert "octocov is given the generated configuration" \
  grep -q -x -F "octocov --config $(result config)" "${TMP}/run/calls"
assert "the configuration is under RUNNER_TEMP, outside the checkout" \
  test "${TMP}/run/temp" = "$(dirname "$(dirname "$(result config)")")"
assert "both coverage files are named" config '.coverage.paths | length == 2'
assert "coverage paths are relative to the configuration" \
  config '.coverage.paths | all(startswith("files/"))'
all_there=1
for file in $(jq -r '.coverage.paths[]' "$(result config)"); do
  [ -s "$(dirname "$(result config)")/${file}" ] || all_there=0
done
assert "every named coverage file exists" test "${all_there}" -eq 1
assert "exclude holds the two patterns" config '.coverage.exclude == ["**/generated/**", "vendor/**"]'
assert "test execution time is off" config '.testExecutionTime.if == "false"'
assert "no viewer pages" config '.viewer == "none"'
assert "a comment on pull requests" config '.comment.if == "is_pull_request"'
assert "a new comment replaces the earlier one" config '.comment.deletePrevious == true'
assert "no footer link in the comment" config '.comment.hideFooterLink == true'
assert "a summary on every run" config '.summary.if == "true" and .summary.hideFooterLink == true'
assert "a report is stored on the default branch only" config '.report.if == "is_default_branch"'
assert "the report is stored as an artifact" \
  config '.report.datastores == ["artifact://${GITHUB_REPOSITORY}"]'
assert "the comparison reads the artifact" \
  config '.diff.datastores == ["artifact://${GITHUB_REPOSITORY}"]'
assert "no acceptance level anywhere" config '[.. | objects | has("acceptable")] | any | not'

fresh
artifact coverage-go a.out
step
assert "without an exclude input there is no exclude key" config '.coverage | has("exclude") | not'

fresh
artifact coverage-go 'a $HOME [x] {y}.out'
printf 'coverage:\n  acceptable: 100%%\n' >"${TMP}/run/workspace/.octocov.yml"
step
report
assert "file names are copied under plain names" \
  config '.coverage.paths == ["files/1-a__HOME__x___y_.out"]'
assert "a configuration in the checkout is not used" \
  grep -q -x -F "octocov --config $(result config)" "${TMP}/run/calls"

for figure in 0.0 100.0; do
  fresh
  artifact coverage-go a.out
  step
  report OCTOCOV_PRINTS="  Coverage   ${figure}%\n"
  assert "${figure}% is printed" says "Coverage: ${figure}%"
  assert "${figure}% passes without a warning" test "${status}" -eq 0 -a -z "$(grep '^::warning' <<<"${output}")"
done

section "coverage, errors are warnings"
fresh
artifact coverage-go a.out
step LIST_FAILS=1
report
assert "a failed listing warns" warns "list the artifacts"
assert "a failed listing is status 0" test "${status}" -eq 0
assert "a failed listing starts no octocov" test "$(called octocov)" -eq 0

fresh
artifact coverage-go a.out
step DOWNLOAD_FAILS=1
report
assert "a failed download warns" warns "download a coverage artifact"
assert "a failed download is status 0" test "${status}" -eq 0
assert "a failed download starts no octocov" test "$(called octocov)" -eq 0

fresh
artifact coverage-go a.out
step CURL_FAILS=1
report
assert "no octocov release warns" warns "download octocov"
assert "no octocov release is status 0" test "${status}" -eq 0
assert "the release is tried three times" test "$(called curl)" -eq 3

fresh
artifact coverage-go a.out
step SUM=0000000000000000000000000000000000000000000000000000000000000000
report
assert "a wrong checksum warns" warns "checksum"
assert "a wrong checksum is status 0" test "${status}" -eq 0
assert "with a wrong checksum octocov is never started" test "$(called octocov)" -eq 0
assert "with a wrong checksum nothing is unpacked" \
  test -z "$(find "${TMP}/run/temp" -type f -name octocov)"

fresh
artifact coverage-go a.out
step
report OCTOCOV_STATUS=1 OCTOCOV_PRINTS='' OCTOCOV_COMPLAINS='Error: nothing could be measured\n'
assert "an octocov exit of 1 warns with its last message" warns "status 1: Error: nothing could be measured"
assert "an octocov exit of 1 is status 0" test "${status}" -eq 0

fresh
artifact coverage-go a.out
step
report OCTOCOV_PRINTS='no table\n'
assert "a missing figure warns" warns "no coverage figure"
assert "a missing figure is status 0" test "${status}" -eq 0

fresh
artifact coverage-go a.out
step
report OCTOCOV_COMPLAINS='Skip some of the code coverage reports: broken\n'
assert "a coverage file that was left out warns" warns "Skip some of the code coverage reports"

fresh
artifact coverage-go a.out
step
report GITHUB_EVENT_NAME=pull_request OCTOCOV_COMPLAINS='Skip commenting report to pull request: 403\n'
assert "a comment that could not be written warns on a pull request" warns "Skip commenting"
assert "a comment that could not be written is status 0" test "${status}" -eq 0

fresh
artifact coverage-go a.out
step
report GITHUB_EVENT_NAME=push OCTOCOV_COMPLAINS='Skip commenting report to pull request: none\n'
assert "a push has no comment to miss" no_warning

fresh
artifact coverage-go a.out
step
report OCTOCOV="${TMP}/no-such-octocov"
assert "an octocov that cannot be started warns" warns "could not be run"
assert "an octocov that cannot be started is status 0" test "${status}" -eq 0

fresh
artifact coverage-go a.out
step
report OCTOCOV_HANGS=1 OCTOCOV_TIME_LIMIT=1
assert "an octocov that stalls is stopped with a warning" warns "did not finish in time"
assert "an octocov that stalls is status 0" test "${status}" -eq 0

# The collecting step as action.yml runs it, with a short limit.
collect="$(sed -n '/^      run: >-$/,/gave up collecting/p' "${ACTION}" | sed '1d' | tr '\n' ' ')"
fresh
artifact coverage-go a.out
status=0
started=${SECONDS}
output="$(env PATH="${TMP}/bin:${PATH}" CALLS="${TMP}/run/calls" \
  ARTIFACTS="${TMP}/run/artifacts" RELEASE="${TMP}/release" SUM="${SHA256}" \
  RUNNER_TEMP="${TMP}/run/temp" GITHUB_OUTPUT="${TMP}/run/out" \
  GITHUB_REPOSITORY=owner/repo GITHUB_RUN_ID=42 DOWNLOAD_HANGS=1 COLLECT_TIME_LIMIT=2 \
  GITHUB_ACTION_PATH="${REPO_ROOT}/coverage" bash -eo pipefail -c "${collect}" 2>&1)" || status=$?
assert "a download that stalls is stopped with a warning" warns "gave up collecting"
assert "a download that stalls is status 0" test "${status}" -eq 0
assert "a download that stalls is stopped at the limit" test "$((SECONDS - started))" -lt 20
assert "a download that stalls reports nothing" test -z "$(result found)"

fresh
artifact coverage-go a.out
step RUNNER_TEMP="${TMP}/no-such-folder"
assert "an unexpected error warns" warns ""
assert "an unexpected error is status 0" test "${status}" -eq 0

fresh
artifact coverage-go a.out
step GITHUB_RUN_ID= GITHUB_REPOSITORY=
assert "an empty environment is still status 0" test "${status}" -eq 0

# --- the action -----------------------------------------------------------

section "coverage/action.yml"
for input in pattern exclude github-token; do
  assert "declares the input ${input}" grep -q "^  ${input}:$" "${ACTION}"
done
assert "takes the artifacts named coverage-* by default" grep -q -F "default: 'coverage-*'" "${ACTION}"
assert "runs the script from the action folder" \
  grep -q -F 'bash "$GITHUB_ACTION_PATH/coverage.sh"' "${ACTION}"
assert "limits the time of the collecting step" \
  grep -q -F "COLLECT_TIME_LIMIT: '150'" "${ACTION}"
assert "starts report.js only when files were found" \
  grep -q -F "if: steps.collect.outputs.found == 'true'" "${ACTION}"
assert "pins github-script to a commit" \
  grep -q -E 'uses: actions/github-script@[0-9a-f]{40} # v' "${ACTION}"

finish
