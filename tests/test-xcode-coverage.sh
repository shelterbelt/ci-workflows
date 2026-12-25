#!/usr/bin/env bash
# Runs xcode-coverage/xcode-coverage.sh with a stand-in xcrun that prints a
# small coverage report. No Xcode is needed, so this runs on Linux too.
# Written for bash 3.2 and later. TEST_FORMAT=tap prints TAP instead of marks.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
COVERAGE="${REPO_ROOT}/xcode-coverage/xcode-coverage.sh"
ACTION="${REPO_ROOT}/xcode-coverage/action.yml"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

REPO="${TMP}/repo"
mkdir -p "${TMP}/bin" "${TMP}/runner" "${REPO}/tests.xcresult"

# Writes its arguments to "args", one per line, and prints "report".
cat >"${TMP}/bin/xcrun" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' "$@" >"${FAKE_DIR}/args"
cat "${FAKE_DIR}/report"
exit "${FAKE_STATUS:-0}"
FAKE
chmod +x "${TMP}/bin/xcrun"

failures=0
count=0
status=0
[ "${TEST_FORMAT:-}" = tap ] && echo "TAP version 13"

assert() {
  local description="$1"
  shift
  count=$((count + 1))
  if "$@"; then
    if [ "${TEST_FORMAT:-}" = tap ]; then echo "ok ${count} - ${description}"
    else echo "  ✓ ${description}"; fi
  else
    failures=$((failures + 1))
    if [ "${TEST_FORMAT:-}" = tap ]; then echo "not ok ${count} - ${description}"
    else echo "  ✗ ${description}" >&2; fi
  fi
}

finish() {
  [ "${TEST_FORMAT:-}" = tap ] && echo "1..${count}"
  if [ "${failures}" -gt 0 ]; then
    echo "${failures} assertion(s) failed" >&2
    exit 1
  fi
  [ "${TEST_FORMAT:-}" = tap ] || echo "All assertions passed."
}

heading() {
  if [ "${TEST_FORMAT:-}" = tap ]; then echo "# $1"; else echo "$1"; fi
}

OUT="${TMP}/out/coverage/xcode.lcov"

# run_coverage [EXCLUDE [BUNDLE [OUTPUT]]]
run_coverage() {
  rm -rf "${TMP}/out" "${TMP}/args"
  status=0
  (cd "${REPO}" &&
    PATH="${TMP}/bin:${PATH}" FAKE_DIR="${TMP}" RUNNER_TEMP="${TMP}/runner" \
      GITHUB_WORKSPACE="${REPO}" EXCLUDE="${1-}" \
      RESULT_BUNDLE="${2-${REPO}/tests.xcresult}" OUTPUT="${3-${OUT}}" \
      bash "${COVERAGE}") >"${TMP}/log" 2>&1 || status=$?
}

# report PATH...: each path has one covered line, one missed line and one line
# that cannot run. A path that does not start with / is inside the repository.
report() {
  local path
  for path in "$@"; do
    case "${path}" in
      /*) printf '%s\0' "${path}" ;;
      *) printf '%s\0' "${REPO}/${path}" ;;
    esac
  done | jq -Rs '
    split("\u0000") | map(select(. != "")) | map({
      key: .,
      value: [
        {line: 1, isExecutable: false},
        {line: 2, isExecutable: true, executionCount: 3, subranges: []},
        {line: 3, isExecutable: true, executionCount: 0}
      ]
    }) | from_entries' >"${TMP}/report"
}

# listed PATH...: the output names exactly these files.
listed() {
  [ -f "${OUT}" ] &&
    [ "$(sed -n 's/^SF://p' "${OUT}" | LC_ALL=C sort)" = "$(printf '%s\n' "$@" | LC_ALL=C sort)" ]
}

warned() {
  grep -q '^::warning::xcode-coverage: ' "${TMP}/log"
}

# warns DESCRIPTION: of the last run.
warns() {
  assert "$1: status 0" test "${status}" = 0
  assert "$1: a warning" warned
  assert "$1: no output file" test ! -e "${OUT}"
}

[ "${TEST_FORMAT:-}" = tap ] || echo "xcode-coverage.sh"
heading "the LCOV file"

report App/Model.m "App/Views/Main View.m"
run_coverage
assert "a report is converted with status 0" test "${status}" = 0
assert "without a warning" test -z "$(grep '::warning::' "${TMP}/log")"
assert "xccov is asked for the whole report of the bundle" \
  test "$(cat "${TMP}/args" 2>/dev/null)" = \
  "$(printf '%s\n' xccov view --archive --json "${REPO}/tests.xcresult")"
assert "one SF, DA and end_of_record block per file, without lines that cannot run" \
  test "$(cat "${OUT}" 2>/dev/null)" = "SF:App/Model.m
DA:2,3
DA:3,0
end_of_record
SF:App/Views/Main View.m
DA:2,3
DA:3,0
end_of_record"
assert "the log says how many files" grep -q '^xcode-coverage: 2 file(s)$' "${TMP}/log"

jq -n --arg root "${REPO}/" '{
  ($root + "App/Empty.h"): [{line: 1, isExecutable: false}],
  ($root + "App/Uncounted.m"): [{line: 7, isExecutable: true}]
}' >"${TMP}/report"
run_coverage
assert "a file with no line that can run is left out, and a missing count is 0" \
  test "$(cat "${OUT}" 2>/dev/null)" = "SF:App/Uncounted.m
DA:7,0
end_of_record"

report App/Model.m
run_coverage "" "${REPO}/tests.xcresult" "made/here.lcov"
assert "a relative output path is taken from the current folder" \
  test -s "${REPO}/made/here.lcov"
rm -rf "${REPO}/made"

rm -rf "${TMP}/out"
(cd "${REPO}" &&
  env -u GITHUB_WORKSPACE PATH="${TMP}/bin:${PATH}" FAKE_DIR="${TMP}" \
    RUNNER_TEMP="${TMP}/runner" RESULT_BUNDLE="${REPO}/tests.xcresult" \
    OUTPUT="${OUT}" bash "${COVERAGE}") >"${TMP}/log" 2>&1
assert "without GITHUB_WORKSPACE the current folder is the repository" \
  listed App/Model.m

heading "what is left out"

report App/Model.m App/ModelTests.m Testing/Helper.m \
  Pods/Mixpanel/Mixpanel.m Vendor/Pods/Other/Other.m \
  AppTests/AppTests.m App/AppUITests/Launch.m \
  /Elsewhere/Outside.m "${REPO}-copy/App/Copy.m" \
  "App/two
lines.m"
run_coverage
assert "Pods, test folders, other places and names with a line break are left out" \
  listed App/Model.m App/ModelTests.m Testing/Helper.m

report App/Model.m App/Model.swift Generated/Api.m Vendor/Lib.m
run_coverage '^(Generated|Vendor)/'
assert "files that match exclude are left out" listed App/Model.m App/Model.swift
run_coverage '\.swift$'
assert "exclude is an extended regular expression" \
  listed App/Model.m Generated/Api.m Vendor/Lib.m
run_coverage '^Vendor/
'
assert "a line break after exclude does not exclude everything" \
  listed App/Model.m App/Model.swift Generated/Api.m
run_coverage '^Vendor/

^Generated/'
assert "exclude may hold one expression per line" listed App/Model.m App/Model.swift

report App/Model.m Pods/Mixpanel/Mixpanel.m
run_coverage '^Nothing/'
assert "exclude does not bring Pods back" listed App/Model.m

heading "problems are warnings"

report App/Model.m
run_coverage "" ""
warns "no result bundle named"
run_coverage "" "${REPO}/missing.xcresult"
warns "a bundle that does not exist"
assert "and xccov is not run" test ! -e "${TMP}/args"
run_coverage "" "${REPO}/tests.xcresult" ""
assert "no output file named: status 0 and a warning" \
  test "${status}" = 0 -a -n "$(grep '^::warning::xcode-coverage: ' "${TMP}/log")"

FAKE_STATUS=1
export FAKE_STATUS
run_coverage
unset FAKE_STATUS
warns "a failing xcrun"

printf '{"%s/App/Model.m": [' "${REPO}" >"${TMP}/report"
run_coverage
warns "broken JSON"
: >"${TMP}/report"
run_coverage
warns "no output of xccov"
echo '["App/Model.m"]' >"${TMP}/report"
run_coverage
warns "JSON that is not a report"
jq -n --arg root "${REPO}/" '{($root + "App/Model.m"): "text"}' >"${TMP}/report"
run_coverage
warns "a file entry that is not a list of lines"

report Pods/Mixpanel/Mixpanel.m AppTests/AppTests.m
run_coverage
warns "a report with no file of the app"
report App/Model.m
run_coverage '.*'
warns "exclude that leaves no file"
run_coverage '('
warns "an exclude that is not a regular expression"

report App/Model.m
: >"${TMP}/blocked"
run_coverage "" "${REPO}/tests.xcresult" "${TMP}/blocked/xcode.lcov"
assert "an output that cannot be written: status 0 and a warning" \
  test "${status}" = 0 -a -n "$(grep '^::warning::xcode-coverage: ' "${TMP}/log")"

[ "${TEST_FORMAT:-}" = tap ] || echo "action.yml"
heading "action.yml"
for input in result-bundle output exclude; do
  assert "declares the input ${input}" grep -q "^  ${input}:$" "${ACTION}"
done
# shellcheck disable=SC2016
for line in 'RESULT_BUNDLE: ${{ inputs.result-bundle }}' 'OUTPUT: ${{ inputs.output }}' \
  'EXCLUDE: ${{ inputs.exclude }}' 'run: bash "$GITHUB_ACTION_PATH/xcode-coverage.sh"'; do
  assert "has the line ${line}" grep -q -F -e "${line}" "${ACTION}"
done

finish
