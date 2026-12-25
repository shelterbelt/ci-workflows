#!/usr/bin/env bash
# Runs test-count/test-count.sh over reports of every format.
# Written for bash 3.2 and later. Needs jq and python3.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/test-count/test-count.sh"
ACTION="${REPO_ROOT}/test-count/action.yml"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-test-count.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT

checks=0
failures=0
output=''
status=0
summary=''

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

# Stand-in for xcrun: the "result bundle" is a folder that holds the summary.
mkdir "${TMP}/bin"
cat >"${TMP}/bin/xcrun" <<'EOF'
#!/usr/bin/env bash
[ "$1 $2 $3 $4 $5" = "xcresulttool get test-results summary --path" ] || exit 64
cat "$6/summary.json"
EOF
chmod +x "${TMP}/bin/xcrun"

# count FORMAT REPORTS OUTCOME [LABEL]
count() {
  status=0
  : >"${TMP}/summary"
  output="$(cd "${TMP}" && PATH="${TMP}/bin:${PATH}" GITHUB_STEP_SUMMARY="${TMP}/summary" \
    FORMAT="$1" REPORTS="$2" OUTCOME="$3" LABEL="${4:-}" bash "${SCRIPT}" 2>&1)" || status=$?
  summary="$(cat "${TMP}/summary")"
}

says() {
  grep -q -x -F -- "$1" <<<"${output}"
}

prints() {
  local description="$1" line="$2"
  assert "${description}" says "${line}"
  assert "${description}, with status 0" test "${status}" -eq 0
}

refuses() {
  assert "$1 (status ${status})" test "${status}" -eq 1
  assert "$1, with an error annotation" grep -q '^::error::test-count: ' <<<"${output}"
  assert "$1, without a count line" test -z "$(grep '^Tests ran:' <<<"${output}")"
}

# --- reports --------------------------------------------------------------

cat >"${TMP}/go-a.json" <<'EOF'
{"Action":"start","Package":"p"}
{"Action":"run","Package":"p","Test":"TestA"}
{"Action":"run","Package":"p","Test":"TestA/sub"}
{"Action":"pass","Package":"p","Test":"TestA/sub"}
{"Action":"pass","Package":"p","Test":"TestA"}
{"Action":"skip","Package":"p","Test":"TestB"}
{"Action":"output","Package":"p","Output":"ok\n"}
{"Action":"pass","Package":"p"}
EOF
cat >"${TMP}/go-b.json" <<'EOF'
{"Action":"fail","Package":"q","Test":"TestC"}
{"Action":"fail","Package":"q"}
EOF
cat >"${TMP}/go-build.json" <<'EOF'
{"ImportPath":"q","Action":"build-output","Output":"undefined: x\n"}
{"ImportPath":"q","Action":"build-fail"}
{"Action":"fail","Package":"q","FailedBuild":"q"}
EOF
printf '{"Action":"pass","Package":"p","Test":"TestA"}\n{"Action":"pa' >"${TMP}/go-cut.json"

cat >"${TMP}/junit-a.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="one" tests="3">
    <testcase name="passes"/>
    <testcase name="fails"><failure message="no"/></testcase>
    <testcase name="left out"><skipped/></testcase>
  </testsuite>
  <testsuite name="two" tests="1">
    <testcase name="errs"><error message="no"/></testcase>
  </testsuite>
</testsuites>
EOF
cat >"${TMP}/junit-b.xml" <<'EOF'
<testsuite name="three" tests="2">
  <testcase name="passes"/>
  <testcase name="left out"><skipped message="why"/></testcase>
</testsuite>
EOF
printf '<testsuites/>\n' >"${TMP}/junit-none.xml"
printf '<testsuite><testcase name="cut"' >"${TMP}/junit-cut.xml"
printf '<html><body>no report</body></html>\n' >"${TMP}/junit-page.xml"

printf '{"numTotalTests":10,"numPendingTests":2,"numTodoTests":1,"testResults":[]}\n' >"${TMP}/jest-a.json"
printf '{"numTotalTests":4,"numPendingTests":0,"numTodoTests":0,"testResults":[]}\n' >"${TMP}/jest-b.json"
printf '{"numTotalTests":0,"numPendingTests":0,"numTodoTests":0,"testResults":[]}\n' >"${TMP}/jest-none.json"
printf '{"numTotalTests":"a[$(touch injected)]","numPendingTests":0,"numTodoTests":0}\n' >"${TMP}/jest-text.json"
printf '{"success":true}\n' >"${TMP}/jest-other.json"
printf '{"numTotalTests":' >"${TMP}/jest-cut.json"

for bundle in a b none cut; do mkdir "${TMP}/${bundle}.xcresult"; done
printf '{"totalTestCount":7,"skippedTests":2,"result":"Passed"}\n' >"${TMP}/a.xcresult/summary.json"
printf '{"totalTestCount":3,"skippedTests":0,"result":"Passed"}\n' >"${TMP}/b.xcresult/summary.json"
printf '{"totalTestCount":0,"skippedTests":0,"result":"unknown"}\n' >"${TMP}/none.xcresult/summary.json"
printf '{"totalTestCount":' >"${TMP}/cut.xcresult/summary.json"

: >"${TMP}/empty"

# --- go -------------------------------------------------------------------

section "test-count.sh, go"
count go go-a.json success go
prints "go: subtests count and skipped tests are separate" "Tests ran: 2, skipped: 1 (go)"
assert "go: the summary gets the same line" test "${summary}" = "Tests ran: 2, skipped: 1 (go)"
count go 'go-a.json
go-b.json' success
prints "go: two report files add up" "Tests ran: 3, skipped: 1"
count go 'go-b.json
go-a.json' success
prints "go: the order of the report files does not change the count" "Tests ran: 3, skipped: 1"
count go 'go-*.json' failure
refuses "go: a cut report among the matches of a glob"
count go 'go-[ab].json' failure
prints "go: a report is counted when the test step failed" "Tests ran: 3, skipped: 1"
count go 'go-a.json
go-a.*' success
prints "go: a file named twice is counted once" "Tests ran: 2, skipped: 1"
count go go-build.json failure
refuses "go: a build that failed is not a run without tests"

# --- junit ----------------------------------------------------------------

section "test-count.sh, junit"
count junit junit-a.xml success
prints "junit: test cases minus the skipped ones" "Tests ran: 3, skipped: 1"
count junit 'junit-a.xml
junit-b.xml' success
prints "junit: two report files add up" "Tests ran: 4, skipped: 2"
count junit 'junit-b.xml
junit-a.xml' success
prints "junit: the order of the report files does not change the count" "Tests ran: 4, skipped: 2"
count junit junit-none.xml success
prints "junit: a report without tests gives zero" "Tests ran: 0, skipped: 0"
count junit junit-page.xml success
refuses "junit: an XML file that is no test report"

# --- jest -----------------------------------------------------------------

section "test-count.sh, jest"
count jest jest-a.json success
prints "jest: total minus pending and todo" "Tests ran: 7, skipped: 3"
count jest 'jest-a.json
jest-b.json' success
prints "jest: two report files add up" "Tests ran: 11, skipped: 3"
count jest jest-none.json success
prints "jest: a report without tests gives zero" "Tests ran: 0, skipped: 0"
count jest jest-text.json success
refuses "jest: a count that is text"
assert "jest: text in a report is never run" test ! -e "${TMP}/injected"
count jest jest-other.json success
refuses "jest: JSON that is no test report"

# --- xcresult -------------------------------------------------------------

section "test-count.sh, xcresult"
count xcresult a.xcresult success
prints "xcresult: total minus skipped" "Tests ran: 5, skipped: 2"
count xcresult 'a.xcresult
b.xcresult' success
prints "xcresult: two result bundles add up" "Tests ran: 8, skipped: 2"
count xcresult none.xcresult success
prints "xcresult: a bundle without tests gives zero" "Tests ran: 0, skipped: 0"

# --- number ---------------------------------------------------------------

section "test-count.sh, number"
count number 12 success scripts
prints "number: the number itself" "Tests ran: 12, skipped: 0 (scripts)"
count number 008 success
prints "number: leading zeros are read as decimal" "Tests ran: 8, skipped: 0"
count number 0 success
prints "number: zero after success" "Tests ran: 0, skipped: 0"
count number 0 failure
refuses "number: zero after a failed step"
for wrong in abc -1 1.5 '1 2' 'a[$(touch injected)]'; do
  count number "${wrong}" success
  refuses "number: '${wrong}' is refused"
done
assert "number: the input is never run" test ! -e "${TMP}/injected"

# --- every format ---------------------------------------------------------

section "test-count.sh, every format"
for format in go junit jest xcresult number; do
  wanted="Tests ran: 0, skipped: 0"
  if [ "${format}" != number ]; then
    count "${format}" 'nothing-here/*' success
    prints "${format}: a missing report after success gives zero" "${wanted}"
    count "${format}" empty success
    prints "${format}: an empty report after success gives zero" "${wanted}"
    count "${format}" empty failure
    refuses "${format}: an empty report after failure"
  else
    count "${format}" '' success
    refuses "${format}: no number at all"
  fi
  for outcome in failure cancelled skipped ''; do
    count "${format}" 'nothing-here/*' "${outcome}"
    refuses "${format}: a missing report after outcome '${outcome}'"
  done
done

count go go-cut.json success
refuses "go: a broken report after success"
count junit junit-cut.xml success
refuses "junit: a broken report"
count jest jest-cut.json success
refuses "jest: a broken report"
count xcresult cut.xcresult success
refuses "xcresult: a broken report"

count tap go-a.json success
refuses "an unknown format"
count 'go; touch injected' go-a.json success
refuses "a format that looks like a command"
assert "an unknown format is never run" test ! -e "${TMP}/injected"

printf 'x' >"${TMP}/::warning::name.json"
count jest '::warning::name.json' success
assert "a report name is printed between stop-commands markers" \
  test "$(grep -c -e '^::stop-commands::' <<<"${output}")" -eq 1

# --- the action -----------------------------------------------------------

section "test-count/action.yml"
for input in format path outcome label; do
  assert "declares the input ${input}" grep -q "^  ${input}:$" "${ACTION}"
done
assert "runs the script from the action folder" \
  grep -q -F 'run: bash "$GITHUB_ACTION_PATH/test-count.sh"' "${ACTION}"
assert "passes the report paths as REPORTS, leaving PATH alone" \
  grep -q -F 'REPORTS: ${{ inputs.path }}' "${ACTION}"

finish
