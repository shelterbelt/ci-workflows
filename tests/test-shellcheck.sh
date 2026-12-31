#!/usr/bin/env bash
# Runs shellcheck/shellcheck.sh over throwaway repositories, with a stand-in for
# docker. Written for bash 3.2 and later. Needs git.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/shellcheck/shellcheck.sh"
ACTION="${REPO_ROOT}/shellcheck/action.yml"
# Read from the script, so that a new version is judged by whether the action
# works. Its form is asserted below.
IMAGE="$(sed -n "s/^image='\([^']*\)'.*/\1/p" "${SCRIPT}")"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-shellcheck.XXXXXX")" || exit 1
TMP="$(cd "${TMP}" && pwd -P)"
trap 'rm -rf "${TMP}"' EXIT

checks=0
failures=0
output=''
status=0
repo=''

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

# Stand-in for docker. It records every argument of each call, ended by a NUL,
# fails the first PULL_FAILS pulls, and ends a run with RUN_STATUS.
mkdir "${TMP}/bin"
cat >"${TMP}/bin/docker" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  pull)
    printf '%s\0' "$@" >>"$STAND_IN/pull.args"
    echo pull >>"$STAND_IN/pulls"
    [ "$(wc -l <"$STAND_IN/pulls")" -gt "${PULL_FAILS:-0}" ] || exit 1
    ;;
  run)
    printf '%s\0' "$@" >>"$STAND_IN/run.args"
    echo '::error::printed by shellcheck'
    exit "${RUN_STATUS:-0}"
    ;;
  *) exit 64 ;;
esac
EOF
chmod +x "${TMP}/bin/docker"

# new_repo NAME: an empty repository, which becomes $repo.
new_repo() {
  repo="${TMP}/$1"
  mkdir -p "${repo}"
  git -C "${repo}" init -q
}

# file NAME FIRST_LINE
file() {
  mkdir -p "$(dirname "${repo}/$1")"
  printf '%s\necho hello\n' "$2" >"${repo}/$1"
}

track() {
  git -C "${repo}" -c core.excludesFile=/dev/null add -A
}

# run_check [PULL_FAILS [RUN_STATUS]]
run_check() {
  status=0
  rm -rf "${TMP}/stand-in"
  mkdir "${TMP}/stand-in"
  output="$(cd "${repo}" && PATH="${TMP}/bin:${PATH}" STAND_IN="${TMP}/stand-in" \
    PULL_FAILS="${1:-0}" RUN_STATUS="${2:-0}" PULL_WAIT_SECONDS=0 bash "${SCRIPT}" 2>&1)" || status=$?
}

says() {
  grep -q -x -F -- "$1" <<<"${output}"
}

pulls() {
  if [ -f "${TMP}/stand-in/pulls" ]; then
    echo $(($(wc -l <"${TMP}/stand-in/pulls")))
  else
    echo 0
  fi
}

ran() {
  [ -f "${TMP}/stand-in/run.args" ]
}

# read_run: sets args to the arguments of "docker run", and files to those after
# the "--" that ends the options of shellcheck.
read_run() {
  local item seen=0
  args=()
  files=()
  ran || return 0
  while IFS= read -r -d '' item; do
    args[${#args[@]}]="${item}"
    if [ "${seen}" = 1 ]; then
      files[${#files[@]}]="${item}"
    elif [ "${item}" = -- ]; then
      seen=1
    fi
  done <"${TMP}/stand-in/run.args"
}

# checked NAME: NAME reached shellcheck.
checked() {
  local file
  for file in ${files[@]+"${files[@]}"}; do
    [ "${file}" != "$1" ] || return 0
  done
  return 1
}

not_checked() {
  ! checked "$1"
}

# --- what is checked ------------------------------------------------------

section "shellcheck.sh, what is checked"
new_repo selection
file plain.sh '# no shebang'
file sub/nested.sh '#!/bin/sh'
file bin/bash-path '#!/bin/bash'
file bin/bash-env '#!/usr/bin/env bash'
file bin/sh-path '#!/bin/sh -e'
file bin/sh-env '#! /usr/bin/env sh'
file bin/bash-space '#! /bin/bash'
file bin/zsh-path '#!/bin/zsh'
file bin/zsh-env '#!/usr/bin/env zsh'
file bin/python '#!/usr/bin/env python3'
file bin/lua '#!/usr/bin/lua'
file bin/fish '#!/usr/bin/fish'
file notes.md '# bash'
file second-line '# first
#!/bin/bash'
file folder/inner '#!/usr/bin/python3'
ln -s folder "${repo}/link.sh"
ln -s nowhere "${repo}/dangling.sh"
track
file untracked.sh '#!/bin/bash'
run_check
read_run
assert "passes when shellcheck passes (status ${status})" test "${status}" -eq 0
for name in plain.sh sub/nested.sh bin/bash-path bin/bash-env bin/sh-path bin/sh-env bin/bash-space; do
  assert "checks ${name}" checked "${name}"
done
for name in bin/zsh-path bin/zsh-env bin/python bin/lua bin/fish notes.md second-line folder/inner; do
  assert "does not check ${name}" not_checked "${name}"
done
assert "does not check an untracked file" not_checked untracked.sh
assert "does not check a link to a folder" not_checked link.sh
assert "does not check a link to nothing" not_checked dangling.sh
assert "states how many files it checks" says "Shell files checked: 7"
assert "gives shellcheck that many files" test "${#files[@]}" -eq 7

# --- names ----------------------------------------------------------------

section "shellcheck.sh, names"
new_repo names
file 'with space.sh' '#!/bin/bash'
file $'line\nbreak.sh' '#!/bin/bash'
file '-dash.sh' '#!/bin/bash'
file '-x' '#!/bin/sh'
file '-' '#!/bin/sh'
file '$(touch injected).sh' '#!/bin/sh'
track
run_check
read_run
assert "a name with a space reaches shellcheck unchanged" checked 'with space.sh'
assert "a name with a line break reaches shellcheck unchanged" checked $'line\nbreak.sh'
assert "a name with a leading dash reaches shellcheck unchanged" checked '-dash.sh'
assert "a name that looks like an option reaches shellcheck unchanged" checked '-x'
assert "a file named - is not taken for standard input" checked './-'
assert "a name is never run" test ! -e "${repo}/injected"
assert "counts every one of them" says "Shell files checked: 6"

# --- no file --------------------------------------------------------------

section "shellcheck.sh, no shell file"
new_repo none
file readme.md '# nothing to check'
track
run_check
assert "no shell file fails (status ${status})" test "${status}" -eq 1
assert "no shell file is stated" says "Shell files checked: 0"
assert "no shell file gives a message" says "No shell file found"
assert "no shell file starts no container" test "$(pulls)" -eq 0

mkdir "${TMP}/plain-folder"
repo="${TMP}/plain-folder"
file script.sh '#!/bin/bash'
run_check
assert "a folder that is no repository fails (status ${status})" test "${status}" -ne 0

# --- the pull -------------------------------------------------------------

section "shellcheck.sh, the pull"
new_repo pull
file script.sh '#!/bin/bash'
track
run_check 2
assert "two failed pulls and then a good one go on (status ${status})" test "${status}" -eq 0
assert "that takes three pulls" test "$(pulls)" -eq 3
assert "and runs the check" ran
run_check 3
assert "three failed pulls fail (status ${status})" test "${status}" -eq 1
assert "there is no fourth pull" test "$(pulls)" -eq 3
assert "without the image nothing is run" test ! -e "${TMP}/stand-in/run.args"
assert "the wait between pulls is 10 seconds unless set" grep -q -F '${PULL_WAIT_SECONDS:-10}' "${SCRIPT}"

# --- the result -----------------------------------------------------------

section "shellcheck.sh, the result"
run_check 0 1
assert "an error found by shellcheck fails with its status (status ${status})" test "${status}" -eq 1
run_check 0 3
assert "any other status of shellcheck is kept too (status ${status})" test "${status}" -eq 3

# What shellcheck prints quotes the scripts, so the runner must not obey it.
guarded() {
  local token
  token="$(sed -n 's/^::stop-commands::\(.*\)$/\1/p' <<<"${output}" | head -n 1)"
  [ -n "${token}" ] || return 1
  [ "$(awk -v start="::stop-commands::${token}" -v stop="::${token}::" '
    $0 == start { inside = 1; next }
    $0 == stop { inside = 0; closed = 1; next }
    /^::error::printed by shellcheck$/ && inside { held = 1 }
    END { print (held && closed) ? "yes" : "no" }' <<<"${output}")" = yes ]
}
assert "output of shellcheck is not read as a runner command, also after an error" guarded

# --- the container --------------------------------------------------------

section "shellcheck.sh, the container"
run_check
read_run
printf '%s\n' run --rm --network none -v "${repo}:/src:ro" -w /src "${IMAGE}" \
  shellcheck -S error -- script.sh >"${TMP}/wanted"
printf '%s\n' ${args[@]+"${args[@]}"} >"${TMP}/got"
assert "no network, a read-only mount, the pinned image and errors only" cmp -s "${TMP}/wanted" "${TMP}/got"
printf '%s\0' pull --quiet "${IMAGE}" >"${TMP}/wanted"
assert "pulls the pinned image" cmp -s "${TMP}/wanted" "${TMP}/stand-in/pull.args"
assert "the image is fixed by digest" \
  grep -q -x -E 'koalaman/shellcheck-alpine@sha256:[0-9a-f]{64}' <<<"${IMAGE}"
assert "the image carries its version in a comment" grep -q -E "${IMAGE}'? +# v[0-9]+\.[0-9]+\.[0-9]+$" "${SCRIPT}"

# --- the action -----------------------------------------------------------

section "shellcheck/action.yml"
assert "runs the script from the action folder" \
  grep -q -F 'run: bash "$GITHUB_ACTION_PATH/shellcheck.sh"' "${ACTION}"
assert "takes no input" test -z "$(grep '^inputs:' "${ACTION}")"

finish
