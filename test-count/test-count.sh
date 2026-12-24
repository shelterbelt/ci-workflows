#!/usr/bin/env bash
# Prints how many tests ran and how many were skipped, to the log and to the run
# summary.
#
# FORMAT   Kind of report:
#            go        events of "go test -json"; subtests count
#            junit     JUnit XML, one test case per <testcase>
#            jest      the file written by "jest --json"
#            xcresult  an Xcode result bundle
#            number    REPORTS is the number of tests itself
# REPORTS  One report path or glob per line. Counts from all files are added up.
# OUTCOME  steps.<id>.outcome of the step that ran the tests.
# LABEL    What was tested, shown in brackets. Optional.
#
# An existing report is counted whatever the outcome was. Zero tests are printed
# only when the test step succeeded, so that a crash is never shown as a run
# without tests.
#
# Exit status: 0 a count was printed, 1 anything else.
set -euo pipefail

fail() {
  echo "::error::test-count: $1"
  exit 1
}

# File names are untrusted: stop the runner reading them as commands.
quoted() {
  local token="test-count-$$-${RANDOM}${RANDOM}"
  echo "::stop-commands::${token}"
  sed 's/^/  /' <<<"$1"
  echo "::${token}::"
}

# count_go FILE: prints "ran skipped".
count_go() {
  jq -rs '
    if all(.[]; type == "object" and has("Action")) then . else error("not go test events") end
    | [ .[] | select(.Test != null) | .Action ] as $actions
    | "\([ $actions[] | select(. == "pass" or . == "fail") ] | length) \([ $actions[] | select(. == "skip") ] | length)"
  ' "$1"
}

count_junit() {
  python3 -I -c '
import sys, xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()
if root.tag not in ("testsuites", "testsuite"):
    sys.exit("not a JUnit report")
cases = list(root.iter("testcase"))
skipped = sum(1 for case in cases if case.find("skipped") is not None)
print(len(cases) - skipped, skipped)
' "$1"
}

count_jest() {
  jq -rs '
    if length == 1 and (.[0].numTotalTests | type) == "number" then .[0] else error("not a jest report") end
    | ((.numPendingTests // 0) + (.numTodoTests // 0)) as $skipped
    | "\(.numTotalTests - $skipped) \($skipped)"
  ' "$1"
}

count_xcresult() {
  xcrun xcresulttool get test-results summary --path "$1" |
    jq -rs '
      if length == 1 and (.[0].totalTestCount | type) == "number" then .[0] else error("not a test summary") end
      | (.skippedTests // 0) as $skipped
      | "\(.totalTestCount - $skipped) \($skipped)"
    '
}

case "${FORMAT:-}" in
  go | junit | jest | xcresult | number) ;;
  *) fail "unknown format" ;;
esac

ran=0
skipped=0
if [ "$FORMAT" = number ]; then
  number="${REPORTS:-}"
  [[ "$number" =~ ^[0-9]+$ ]] || fail "a whole number is wanted"
  ran=$((10#$number))
else
  found=''
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [ -n "$line" ] || continue
    if [ -e "$line" ]; then
      found="${found}${line}"$'\n'
    else
      matches="$(compgen -G "$line" || true)"
      [ -z "$matches" ] || found="${found}${matches}"$'\n'
    fi
  done <<<"${REPORTS:-}"
  # A file named by two patterns is counted once.
  found="$(printf '%s' "$found" | LC_ALL=C sort -u)"

  if [ -n "$found" ]; then
    echo "test-count: reports"
    quoted "$found"
    while IFS= read -r report; do
      counts=''
      if [ ! -s "$report" ] && [ -f "$report" ]; then
        counts='0 0'
      else
        counts="$("count_${FORMAT}" "$report")" || fail "a report cannot be read"
      fi
      # Only digits go into arithmetic, which would otherwise run text as code.
      [[ "$counts" =~ ^[0-9]+\ [0-9]+$ ]] || fail "a report cannot be read"
      read -r more_ran more_skipped <<<"$counts"
      ran=$((ran + more_ran))
      skipped=$((skipped + more_skipped))
    done <<<"$found"
  fi
fi

if [ "$ran" -eq 0 ] && [ "$skipped" -eq 0 ] && [ "${OUTCOME:-}" != success ]; then
  fail "no test was reported and the test step did not succeed"
fi

label="${LABEL:-}"
label="${label//$'\n'/ }"
result="Tests ran: ${ran}, skipped: ${skipped}${label:+ (${label})}"
echo "$result"
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "$result" >>"$GITHUB_STEP_SUMMARY"
