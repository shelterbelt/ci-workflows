#!/usr/bin/env bash
# Prints how many tests ran and how many were skipped, to the log and to the run
# summary.
#
# FORMAT   Kind of report:
#            go  events of "go test -json"; subtests count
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

case "${FORMAT:-}" in
  go) ;;
  *) fail "unknown format" ;;
esac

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

ran=0
skipped=0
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
    read -r more_ran more_skipped <<<"$counts"
    ran=$((ran + more_ran))
    skipped=$((skipped + more_skipped))
  done <<<"$found"
fi

if [ "$ran" -eq 0 ] && [ "$skipped" -eq 0 ] && [ "${OUTCOME:-}" != success ]; then
  fail "no test was reported and the test step did not succeed"
fi

label="${LABEL:-}"
label="${label//$'\n'/ }"
result="Tests ran: ${ran}, skipped: ${skipped}${label:+ (${label})}"
echo "$result"
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "$result" >>"$GITHUB_STEP_SUMMARY"
