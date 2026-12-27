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
WORKFLOW=.github/workflows/ci.yml

# What the script needs to ask about the previous push. These replace whatever
# a runner has set.
export GH_TOKEN=test-token
export GITHUB_REPOSITORY=owner/name
export GITHUB_REF_NAME=release/next
export GITHUB_WORKFLOW_REF="${GITHUB_REPOSITORY}/${WORKFLOW}@refs/heads/${GITHUB_REF_NAME}"

# A stand-in for gh: records its arguments and answers from a file.
export GH_ARGS="${TMP}/gh-args" GH_ANSWER="${TMP}/gh-answer" GH_FAIL=""
mkdir "${TMP}/bin"
cat >"${TMP}/bin/gh" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" >>"${GH_ARGS}"
if [ -n "${GH_FAIL}" ]; then
  echo "gh: Resource not accessible by integration (HTTP 403)" >&2
  exit 1
fi
cat "${GH_ANSWER}"
STUB
chmod +x "${TMP}/bin/gh"
export PATH="${TMP}/bin:${PATH}"

# Everything else the script uses, in a folder without gh.
mkdir "${TMP}/no-gh"
for tool in bash git grep sed jq cat; do
  ln -s "$(command -v "${tool}")" "${TMP}/no-gh/${tool}"
done

# previous ["PATH STATUS CONCLUSION" ...]: the runs that the stand-in reports
# for the commit before the push. A conclusion of null is a run without one.
previous() {
  local entry path status conclusion list="" n=0
  for entry in "$@"; do
    read -r path status conclusion <<<"${entry}"
    [ "${conclusion}" = null ] || conclusion="\"${conclusion}\""
    list="${list}${list:+,}{\"path\":\"${path}\",\"status\":\"${status}\",\"conclusion\":${conclusion}}"
    n=$((n + 1))
  done
  printf '{"total_count":%s,"workflow_runs":[%s]}\n' "${n}" "${list}" >"${GH_ANSWER}"
}

GREEN="${WORKFLOW} completed success"
previous "${GREEN}"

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
  : >"${GH_ARGS}"
  EVENT="$3" REF_TYPE="$4" BEFORE="$5" SKIP_REGEX="$6" GITHUB_OUTPUT="${TMP}/output" \
    bash "${CHANGES}" >"${TMP}/log" 2>&1 || status=$?
  lines="$(grep -c '^build=' "${TMP}/output")"
  got="$(sed -n 's/^build=//p' "${TMP}/output")"
  assert "${description}: build=${wanted}" \
    test "${status}/${lines}/${got}" = "0/1/${wanted}"
}

# asked_nothing DESCRIPTION: the last expect did not run gh.
asked_nothing() {
  assert "$1: gh is not asked" test ! -s "${GH_ARGS}"
}

# said TEXT: the last expect gave TEXT in its reason.
said() {
  assert "the reason says \"$1\"" grep -q -F "$1" "${TMP}/log"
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
asked_nothing "docs-only pull request"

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
asked_nothing "a push with a source file"

new_repo
echo more >>README.md
commit_all docs
expect true "tag push" push tag "${base}" "${SKIP}"
asked_nothing "tag push"
expect true "manual run" workflow_dispatch branch "" "${SKIP}"
asked_nothing "manual run"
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

# The previous push. Every case below changes only files the pattern matches.
[ "${TEST_FORMAT:-}" = tap ] || echo "changes.sh: the previous push"
new_repo
echo more >>README.md
commit_all docs

# docs_push true|false DESCRIPTION
docs_push() {
  expect "$1" "$2" push branch "${base}" "${SKIP}"
}

docs_push false "one run, completed and successful"
printf '%s\n' api --method GET "repos/owner/name/actions/runs" \
  -f "head_sha=${base}" -f event=push -f "branch=${GITHUB_REF_NAME}" \
  -f per_page=100 >"${TMP}/wanted-args"
assert "it asks for the push runs of the commit before, on this branch" \
  cmp -s "${TMP}/wanted-args" "${GH_ARGS}"

previous "${GREEN}" "${GREEN}"
docs_push false "two runs, both completed and successful"

previous "${WORKFLOW}@refs/heads/main completed success"
docs_push false "a run path that carries a ref"

previous "${GREEN}" ".github/workflows/other.yml completed failure"
docs_push false "another workflow failed, this one passed"

GITHUB_WORKFLOW_REF="owner/name/${WORKFLOW}@refs/heads/fix@home" \
  docs_push false "a branch name that contains @"

previous "${GREEN}" "${WORKFLOW} completed failure"
docs_push true "two runs, one of them failed"
said "failure"

previous "${WORKFLOW} completed failure"
docs_push true "the previous run failed"
said "the previous push did not pass"

previous "${WORKFLOW} completed cancelled"
docs_push true "the previous run was cancelled"
said "cancelled"

previous "${WORKFLOW} in_progress null"
docs_push true "the previous run is in progress"
said "in_progress"

previous "${WORKFLOW} queued null"
docs_push true "the previous run is queued"
said "queued"

previous "${WORKFLOW} completed skipped"
docs_push true "the previous run was skipped"

previous
docs_push true "no run at all"
said "no run of this workflow"

previous ".github/workflows/other.yml completed success"
docs_push true "only runs of another workflow file"
said "no run of this workflow"

printf '{"total_count":101,"workflow_runs":[{"path":"%s","status":"completed","conclusion":"success"}]}\n' \
  "${WORKFLOW}" >"${GH_ANSWER}"
docs_push true "more runs than the answer holds"

previous "${GREEN}"
GH_FAIL=1 docs_push true "gh fails"
said "actions: read"

echo '<html>Bad gateway</html>' >"${GH_ANSWER}"
docs_push true "gh prints something that is not JSON"

echo '{"message":"Not Found"}' >"${GH_ANSWER}"
docs_push true "gh prints JSON that is no list of runs"

: >"${GH_ANSWER}"
docs_push true "gh prints nothing"

previous "${GREEN}"
GH_TOKEN="" docs_push true "no token"
asked_nothing "no token"

GITHUB_WORKFLOW_REF="" docs_push true "the workflow file is not known"
GITHUB_REF_NAME="" docs_push true "the branch is not known"
GITHUB_REPOSITORY="" docs_push true "the repository is not known"

PATH="${TMP}/no-gh" docs_push true "gh is missing"
assert "gh is really not on that PATH" \
  test -z "$(PATH="${TMP}/no-gh" command -v gh)"

finish
