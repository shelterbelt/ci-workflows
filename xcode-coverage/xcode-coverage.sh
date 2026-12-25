#!/usr/bin/env bash
# Turns the coverage that an Xcode test run left in its result bundle into an
# LCOV file.
#
# RESULT_BUNDLE     the .xcresult
# OUTPUT            the LCOV file to write
# EXCLUDE           extended regular expression on repository paths. Optional.
# GITHUB_WORKSPACE  the repository; the current folder when unset
# RUNNER_TEMP       where the working files go
#
# Only files of the repository are listed, and never those under Pods/ or in a
# folder whose name ends in Tests: third-party code and tests are not the code
# that is being measured.
#
# Coverage never decides whether a change is good: every problem is a warning,
# no file is written and the exit status is 0.
set -euo pipefail

finished=0
trap 'if [ "$finished" != 1 ]; then echo "::warning::xcode-coverage: stopped early"; fi; exit 0' EXIT

warn() {
  echo "::warning::xcode-coverage: $1"
  finished=1
  exit 0
}

bundle="${RESULT_BUNDLE:-}"
output="${OUTPUT:-}"
[ -n "$output" ] || warn "no output file is named"
[ -n "$bundle" ] || warn "no result bundle is named"
[ -e "$bundle" ] || warn "the result bundle does not exist"

root="${GITHUB_WORKSPACE:-$PWD}"
root="${root%/}/"

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/xcode-coverage.XXXXXX")" ||
  warn "no temporary folder"

xcrun xccov view --archive --json "$bundle" >"$work/report.json" ||
  warn "xccov cannot read the result bundle"

# jq's own messages are dropped: they can quote the report, which names files of
# the change under test. A name with a line break would split an LCOV record.
jq -rs --arg root "$root" '
  if length == 1 and (.[0] | type) == "object" then .[0] else error("not a coverage report") end
  | keys[]
  | select(startswith($root))
  | ltrimstr($root)
  | select(test("[\n\r]") | not)
  | select(split("/")[:-1] | any(. == "Pods" or endswith("Tests")) | not)
' "$work/report.json" >"$work/names" 2>/dev/null ||
  warn "the coverage report of xccov cannot be read"

if [ -n "${EXCLUDE:-}" ] && [ -s "$work/names" ]; then
  # An empty line would be a pattern that matches every path.
  sed '/^[[:space:]]*$/d' <<<"$EXCLUDE" >"$work/exclude" || warn "exclude cannot be read"
  if [ -s "$work/exclude" ]; then
    status=0
    grep -E -v -f "$work/exclude" "$work/names" >"$work/kept" || status=$?
    [ "$status" -le 1 ] || warn "exclude is not a usable regular expression"
    mv "$work/kept" "$work/names" || warn "exclude cannot be applied"
  fi
fi

jq -r --arg root "$root" --rawfile names "$work/names" '
  . as $report
  | $names | split("\n")[] | select(. != "")
  | . as $name
  | [ $report[$root + $name][]
      | select(.isExecutable == true)
      | "DA:\(.line | numbers),\(.executionCount // 0 | numbers)" ]
  | select(length > 0)
  | "SF:\($name)", .[], "end_of_record"
' "$work/report.json" >"$work/lcov" 2>/dev/null ||
  warn "the coverage report of xccov cannot be read"

# Without this a report whose paths do not start with the repository root would
# pass in silence.
[ -s "$work/lcov" ] || warn "the result bundle has no coverage of files in the repository"

mkdir -p "$(dirname -- "$output")" || warn "the folder of the output file cannot be made"
cp "$work/lcov" "$output" || warn "the output file cannot be written"

echo "xcode-coverage: $(grep -c '^SF:' "$work/lcov") file(s)"
finished=1
