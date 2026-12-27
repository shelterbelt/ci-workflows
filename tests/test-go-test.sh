#!/usr/bin/env bash
# Runs go-test/go-test.sh over throwaway repositories, with a stand-in for go
# that writes prepared reports. Written for bash 3.2 and later. Needs jq.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/go-test/go-test.sh"
ACTION="${REPO_ROOT}/go-test/action.yml"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-go-test.XXXXXX")" || exit 1
TMP="$(cd "${TMP}" && pwd -P)"
trap 'rm -rf "${TMP}"' EXIT

checks=0
failures=0
output=''
status=0
repo=''
runner="${TMP}/runner temp"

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

# Stand-in for go. In the folder it runs in, "report" is what it prints,
# "status" its exit status and "stderr" what it says on standard error. It
# records the folder, GOWORK and the arguments of every call.
mkdir "${TMP}/bin"
cat >"${TMP}/bin/go" <<'EOF'
#!/usr/bin/env bash
printf '%s\0' "$PWD" >>"$STAND_IN/folders"
printf '%s\n' "${GOWORK-unset}" >>"$STAND_IN/gowork"
printf '%s\n' "$@" >>"$STAND_IN/args"
for argument in "$@"; do
  case "$argument" in
    -coverprofile=*) echo 'mode: set' >"${argument#-coverprofile=}" ;;
  esac
done
[ ! -f stderr ] || cat stderr >&2
[ ! -f report ] || cat report
[ ! -f status ] || exit "$(cat status)"
EOF
chmod +x "${TMP}/bin/go"

# new_repo NAME: an empty folder, which becomes $repo.
new_repo() {
  repo="${TMP}/$1/repo"
  mkdir -p "${repo}"
}

# module DIR: a module with one passing test.
module() {
  mkdir -p "${repo}/$1"
  printf 'module example.com/m\n' >"${repo}/$1/go.mod"
  cat >"${repo}/$1/report" <<'EOF'
{"Action":"run","Package":"p","Test":"TestPasses"}
{"Action":"output","Package":"p","Test":"TestPasses","Output":"output of a passing test\n"}
{"Action":"pass","Package":"p","Test":"TestPasses"}
{"Action":"pass","Package":"p"}
EOF
}

# broken DIR: a module with a failing test and a package that does not build.
broken() {
  module "$1"
  cat >"${repo}/$1/report" <<'EOF'
{"Action":"run","Package":"p","Test":"TestPasses"}
{"Action":"output","Package":"p","Test":"TestPasses","Output":"output of a passing test\n"}
{"Action":"pass","Package":"p","Test":"TestPasses"}
{"Action":"run","Package":"p","Test":"TestFails"}
{"Action":"output","Package":"p","Test":"TestFails","Output":"output of the failing test\n"}
{"Action":"output","Package":"p","Test":"TestFails","Output":"::error::planted by a test\n"}
{"Action":"fail","Package":"p","Test":"TestFails"}
{"Action":"fail","Package":"p"}
{"ImportPath":"q","Action":"build-output","Output":"undefined: somethingMissing\n"}
{"ImportPath":"q","Action":"build-fail"}
{"Action":"fail","Package":"q","FailedBuild":"q"}
EOF
  echo 1 >"${repo}/$1/status"
}

# run_tests MODULES
run_tests() {
  status=0
  rm -rf "${TMP}/stand-in" "${runner}"
  mkdir "${TMP}/stand-in" "${runner}"
  output="$(cd "${repo}" && PATH="${TMP}/bin:${PATH}" STAND_IN="${TMP}/stand-in" \
    RUNNER_TEMP="${runner}" MODULES="$1" bash "${SCRIPT}" 2>&1)" || status=$?
}

says() {
  grep -q -x -F -- "$1" <<<"${output}"
}

mentions() {
  grep -q -F -- "$1" <<<"${output}"
}

silent_on() {
  ! mentions "$1"
}

# tested: how many times go was run.
tested() {
  if [ -f "${TMP}/stand-in/folders" ]; then
    echo $(($(tr -dc '\0' <"${TMP}/stand-in/folders" | wc -c)))
  else
    echo 0
  fi
}

# tested_in DIR: go ran in the folder DIR of the repository.
tested_in() {
  local folder
  [ -f "${TMP}/stand-in/folders" ] || return 1
  while IFS= read -r -d '' folder; do
    [ "${folder}" != "${repo}${1:+/$1}" ] || return 0
  done <"${TMP}/stand-in/folders"
  return 1
}

# left NAME: both files of the module NAME are there.
left() {
  [ -s "${runner}/tests/$1.json" ] && [ -s "${runner}/coverage/$1.out" ]
}

# refused DESCRIPTION: red, with a message, and before any test ran.
refused() {
  assert "$1 fails (status ${status})" test "${status}" -eq 1
  assert "$1 gives a message" grep -q '^::error::go-test: ' <<<"${output}"
  assert "$1 runs no test" test "$(tested)" -eq 0
}

# held LINE: LINE is printed between stop-commands markers.
held() {
  LINE="$1" awk '
    !inside && /^::stop-commands::/ { token = substr($0, 18); inside = 1; next }
    inside && $0 == "::" token "::" { inside = 0; next }
    $0 == ENVIRON["LINE"] { if (inside) found = 1; else loose = 1 }
    END { exit !(found && !loose && !inside) }' <<<"${output}"
}

# --- folders --------------------------------------------------------------

section "go-test.sh, folders"
new_repo two
module cli
module examples/plugin
run_tests $'cli\nexamples/plugin'
assert "two folders pass (status ${status})" test "${status}" -eq 0
assert "the first folder is tested" tested_in cli
assert "the second folder is tested" tested_in examples/plugin
assert "each is tested once" test "$(tested)" -eq 2
assert "the first leaves its report and coverage file" left cli
assert "the second leaves its report and coverage file" left plugin
printf '%s\n' test -json "-coverprofile=${runner}/coverage/cli.out" ./... \
  test -json "-coverprofile=${runner}/coverage/plugin.out" ./... >"${TMP}/wanted"
assert "the go command is go test -json with a coverage profile over ./..." \
  cmp -s "${TMP}/wanted" "${TMP}/stand-in/args"
assert "passing tests print none of their output" silent_on "output of a passing test"

run_tests $'\n  cli  \r\n\n\texamples/plugin/\n'
assert "blank lines, spaces and a closing slash are ignored (status ${status})" test "${status}" -eq 0
assert "both folders are still tested" test "$(tested)" -eq 2
assert "and leave their files under the folder names" left plugin

run_tests $'cli\ncli/\n./cli'
assert "a folder named twice passes (status ${status})" test "${status}" -eq 0
assert "a folder named twice is tested once" test "$(tested)" -eq 1

GOWORK=off run_tests cli
assert "GOWORK is left as the caller set it" grep -q -x off "${TMP}/stand-in/gowork"

# --- patterns -------------------------------------------------------------

section "go-test.sh, patterns"
new_repo pattern
module plugins/one
module plugins/two
module 'plugins/with space'
echo notes >"${repo}/plugins/notes.md"
run_tests 'plugins/*/'
assert "a pattern passes (status ${status})" test "${status}" -eq 0
assert "a pattern finds every folder" test "$(tested)" -eq 3
assert "a folder matched by a pattern leaves its files" left two
assert "a name with a space works" left 'with space'
run_tests 'plugins/*'
assert "a file matched by a pattern is not a module (status ${status})" test "${status}" -eq 0
assert "and the folders are still all tested" test "$(tested)" -eq 3
run_tests 'plugins/with space'
assert "a folder line with a space works (status ${status})" test "${status}" -eq 0
assert "and is tested" tested_in 'plugins/with space'

mkdir "${repo}/plugins/zz-empty"
run_tests 'plugins/*/'
refused "a matching folder without a go.mod"
assert "a matching folder without a go.mod is named" mentions "plugins/zz-empty"

# --- a module without tests ----------------------------------------------

section "go-test.sh, no tests"
new_repo untested
module lib
printf '{"Action":"output","Package":"p","Output":"? p [no test files]\\n"}\n{"Action":"skip","Package":"p"}\n' \
  >"${repo}/lib/report"
run_tests lib
assert "a module without tests passes (status ${status})" test "${status}" -eq 0

# --- failures -------------------------------------------------------------

section "go-test.sh, failures"
new_repo failing
broken first
module second
run_tests $'first\nsecond'
assert "a failing module fails the step (status ${status})" test "${status}" -eq 1
assert "the next module is still tested" tested_in second
assert "the next module leaves its files" left second
assert "the failed module leaves its report" test -s "${runner}/tests/first.json"
assert "the failing test is printed" says "output of the failing test"
assert "a build error is printed" says "undefined: somethingMissing"
assert "passing tests are not printed" silent_on "output of a passing test"
assert "a test that prints ::error:: is not read as a command" held "::error::planted by a test"

new_repo garbled
module lib
printf 'this is not JSON\n::warning::from a broken report\n' >"${repo}/lib/report"
echo 2 >"${repo}/lib/status"
run_tests lib
assert "a report that is not JSON fails (status ${status})" test "${status}" -eq 1
assert "a report that is not JSON is printed as it is" says "this is not JSON"
assert "and still not read as commands" held "::warning::from a broken report"

new_repo noisy
module lib
echo '::error::from standard error' >"${repo}/lib/stderr"
run_tests lib
assert "standard error of go is not read as a command" held "::error::from standard error"

# --- nothing to test ------------------------------------------------------

section "go-test.sh, nothing to test"
new_repo nothing
module cli
run_tests ''
refused "an empty input"
run_tests $'\n  \n'
refused "an input of blank lines"
run_tests 'plugins/*/'
refused "a pattern that matches no folder"
run_tests 'missing'
refused "a folder that does not exist"
run_tests 'cli/go.mod'
refused "a line that names a file"
run_tests $'cli\nplugins/*/'
refused "one line without a folder beside a good one"

# --- equal names ----------------------------------------------------------

section "go-test.sh, names"
new_repo equal
module a/tool
module b/tool
run_tests $'a/tool\nb/tool'
refused "two modules with the same folder name"
run_tests '*/tool'
refused "a pattern that finds the same folder name twice"

new_repo root-module
module .
run_tests .
assert "the repository itself as a module passes (status ${status})" test "${status}" -eq 0
assert "and its files carry its folder name" left repo

new_repo hidden
module .tools
run_tests .tools
refused "a folder whose report would be a hidden file"

new_repo odd
module -dash
module '$(touch injected)'
run_tests $'-dash\n$(touch injected)'
assert "a leading dash and shell syntax in a name pass (status ${status})" test "${status}" -eq 0
assert "a name is never run" test ! -e "${repo}/injected"
assert "both are tested" test "$(tested)" -eq 2

new_repo newline
module $'plugins/line\n::error::name'
run_tests 'plugins/*/'
assert "a folder name with a line break passes (status ${status})" test "${status}" -eq 0
assert "and is not read as a command" held "::error::name"

# --- staying in the repository --------------------------------------------

section "go-test.sh, outside"
new_repo outside
module cli
mkdir -p "${repo}/../other"
printf 'module example.com/other\n' >"${repo}/../other/go.mod"
ln -s ../other "${repo}/link"
run_tests '../other'
refused "a path that leaves the repository"
run_tests "${repo}/cli"
refused "an absolute path"
run_tests 'cli/../../other'
refused "a path that leaves through a folder"
run_tests 'link'
refused "a link that leaves the repository"
run_tests '../*/'
refused "a pattern that leaves the repository"

# --- the action -----------------------------------------------------------

section "go-test/action.yml"
assert "declares the input modules" grep -q '^  modules:$' "${ACTION}"
assert "the input is required" grep -q -x '    required: true' "${ACTION}"
assert "the input goes in through env" grep -q -F 'MODULES: ${{ inputs.modules }}' "${ACTION}"
assert "no input is put into the script text" test "$(grep -c -F '${{' "${ACTION}")" -eq 1
assert "runs the script from the action folder" \
  grep -q -F 'run: bash "$GITHUB_ACTION_PATH/go-test.sh"' "${ACTION}"

finish
