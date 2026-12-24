#!/usr/bin/env bash
# Runs changes/changes.sh in throwaway git repos.
# Written for bash 3.2 and later. TEST_FORMAT=tap prints TAP instead of marks.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHANGES="${REPO_ROOT}/changes/changes.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

# The fixtures must not depend on the machine's git settings.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid

SKIP='(\.md$|^docs/)'
ZERO=0000000000000000000000000000000000000000

failures=0
count=0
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

commit_all() {
  git add -A && git commit -q -m "$1"
}

# Starts a repo with one source file and two docs, and leaves the shell in it.
new_repo() {
  cd "$(mktemp -d "${TMP}/repo.XXXXXX")" || exit 1
  git init -q
  git symbolic-ref HEAD refs/heads/main
  mkdir src docs
  seq 1 40 >src/app.swift
  echo readme >README.md
  echo old >docs/old.md
  commit_all base
  base="$(git rev-parse HEAD)"
}

# expect true|false DESCRIPTION EVENT REF_TYPE BEFORE SKIP_REGEX
# Also requires status 0 and exactly one build= line.
expect() {
  local wanted="$1" description="$2" status=0 lines got
  : >"${TMP}/output"
  EVENT="$3" REF_TYPE="$4" BEFORE="$5" SKIP_REGEX="$6" GITHUB_OUTPUT="${TMP}/output" \
    bash "${CHANGES}" >"${TMP}/log" 2>&1 || status=$?
  lines="$(grep -c '^build=' "${TMP}/output")"
  got="$(sed -n 's/^build=//p' "${TMP}/output")"
  assert "${description}: build=${wanted}" \
    test "${status}/${lines}/${got}" = "0/1/${wanted}"
}

[ "${TEST_FORMAT:-}" = tap ] || echo "changes.sh"

new_repo
echo more >>README.md
echo new >docs/new.txt
commit_all docs
expect false "docs-only push" push branch "${base}" "${SKIP}"
assert "the log lists a changed file" grep -q -F 'docs/new.txt' "${TMP}/log"

# A pull request is checked out as the merge of its branch into the base branch.
new_repo
git checkout -q -b topic
echo more >>README.md
commit_all docs
git checkout -q main
echo 41 >>src/app.swift
commit_all "main moved on"
git merge -q --no-ff -m merge topic
expect false "docs-only pull request" pull_request branch "" "${SKIP}"

new_repo
git checkout -q -b topic
echo 41 >>src/app.swift
commit_all source
echo more >>README.md
commit_all docs
git checkout -q main
git merge -q --no-ff -m merge topic
expect true "pull request with a source change before its last commit" pull_request branch "" "${SKIP}"

new_repo
echo 41 >>src/app.swift
commit_all source
echo more >>README.md
commit_all docs
expect true "pull request checkout that is not a merge commit" pull_request branch "" "${SKIP}"

new_repo
git rm -q docs/old.md
commit_all delete
expect false "docs deletion" push branch "${base}" "${SKIP}"

new_repo
echo cv >'résumé.md'
commit_all non-ascii
expect false "non-ASCII .md name" push branch "${base}" '\.md$'

new_repo
echo more >>README.md
echo 41 >>src/app.swift
commit_all mixed
expect true "one source file among docs files" push branch "${base}" "${SKIP}"

new_repo
echo more >>README.md
commit_all docs
expect true "tag push" push tag "${base}" "${SKIP}"
expect true "manual run" workflow_dispatch branch "" "${SKIP}"
expect true "all-zero base" push branch "${ZERO}" "${SKIP}"
expect true "unknown base commit" push branch 1111111111111111111111111111111111111111 "${SKIP}"
expect true "bad pattern" push branch "${base}" '(\.md$'
expect true "empty pattern" push branch "${base}" ''
expect true "pattern with a trailing line break" push branch "${base}" $'^nothing/\n'
expect true "pattern with an empty alternative" push branch "${base}" '(^nothing/|)'
expect true "no changed files" push branch "$(git rev-parse HEAD)" "${SKIP}"

new_repo
git mv src/app.swift docs/app.md
commit_all rename
expect true "source file renamed to a skipped path" push branch "${base}" "${SKIP}"

new_repo
echo odd >$'notes\nmore.md'
commit_all line-break
expect true "file name containing a line break" push branch "${base}" '\.md$'

new_repo
echo odd >'::error::##[error]x.md'
commit_all command-name
expect false "file name that looks like a workflow command" push branch "${base}" '\.md$'
assert "command processing is off while names are listed" \
  grep -q '^::stop-commands::' "${TMP}/log"

finish
