#!/usr/bin/env bash
# Runs security-comment/comment.sh, and through it security-report/fetch-artifact.sh,
# with a stand-in for gh, the way the security-comment action calls it.
# Written for bash 3.2 and later. Needs jq and python3.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/security-comment/comment.sh"
FETCH="${REPO_ROOT}/security-report/fetch-artifact.sh"
ACTION="${REPO_ROOT}/security-comment/action.yml"

H=2222222222222222222222222222222222222222 # the head of the pull request
NEWER=3333333333333333333333333333333333333333
ZEROS=0000000000000000000000000000000000000000000000000000000000000000

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-security-comment.XXXXXX")" || exit 1
trap 'rm -rf "${TMP:?}"' EXIT
API="${TMP}/run/api"

checks=0
failures=0
log=''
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

mkdir "${TMP}/bin"

# An artifact of the run is a line "id name" in the file uploads, and its zip in
# zips/. A call that writes is noted in the file written.
cat >"${TMP}/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "gh $*" >>"${CALLS}"
[ "$1" = api ] || exit 64
shift
filter=''
method=GET
body=''
path=''
while [ $# -gt 0 ]; do
  case "$1" in
    --jq) filter="$2"; shift ;;
    --method) method="$2"; shift ;;
    -F) body="$2"; shift ;;
    --paginate) ;;
    *) path="$1" ;;
  esac
  shift
done
if [ "${method}" != GET ]; then
  [ -z "${COMMENT_FAILS:-}" ] || { echo "gh: Resource not accessible (HTTP 403)" >&2; exit 1; }
  echo "${method} ${path}" >>"${API}/written"
  cp "${body#body=@}" "${API}/comment"
  echo '{"id": 1}'
  exit
fi
missing() {
  echo "gh: Not Found (HTTP 404)" >&2
  exit 1
}
answer() {
  if [ -n "${filter}" ]; then jq -r -c "${filter}"; else cat; fi
}
path="${path%%\?*}"
path="${path#repos/owner/repo/}"
case "${path}" in
  actions/runs/7/artifacts)
    jq -R 'split(" ") | {id: (.[0] | tonumber), name: .[1], expired: false}' "${API}/uploads" |
      jq -s '{artifacts: .}' | answer
    ;;
  actions/artifacts/*/zip)
    [ -z "${DOWNLOAD_FAILS:-}" ] || exit 1
    id="${path#actions/artifacts/}"
    cat "${API}/zips/${id%/zip}.zip" 2>/dev/null || missing
    ;;
  *)
    [ -f "${API}/${path}.json" ] || missing
    answer <"${API}/${path}.json"
    ;;
esac
STUB
chmod +x "${TMP}/bin/gh"

# --- fixtures -------------------------------------------------------------

put() {
  mkdir -p "$(dirname "${API}/$1")"
  cat >"${API}/$1"
}

# upload TEXT [NAME] [FILE]: an artifact with one file; sets DIGEST.
upload() {
  local id
  id=$(($(wc -l <"${API}/uploads") + 1))
  echo "${id} ${2:-security-comment}" >>"${API}/uploads"
  DIGEST="$(python3 -I - "${API}/zips/${id}.zip" "${3:-comment.md}" "$1" <<'PY'
import hashlib
import sys
import zipfile

path, name, text = sys.argv[1:4]
with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
    archive.writestr(name, text)
with open(path, "rb") as handle:
    print(hashlib.sha256(handle.read()).hexdigest())
PY
)"
}

# handed [DIGEST] [JOB]: needs, with the digest as the output of the job.
handed() {
  jq -cn --arg d "${1-${DIGEST}}" --arg j "${2:-security}" \
    '{($j): {result: "failure", outputs: {"security-comment": $d}}}'
}

TEXT=$'<!-- security-report -->\n## Security: failed\n\nBODY-OF-THE-COMMENT'

fresh() {
  rm -rf "${TMP:?}/run"
  mkdir -p "${API}/zips" "${TMP}/run/temp"
  : >"${TMP}/run/calls"
  : >"${API}/uploads"
  jq -n --arg h "${H}" '{head: {sha: $h}}' | put "pulls/7.json"
  echo '[]' | put "issues/7/comments.json"
  upload "${TEXT}"
}

# comment: one run of the script. EVENT and NEEDS override the defaults.
comment() {
  log="$(
    env PATH="${TMP}/bin:${PATH}" CALLS="${TMP}/run/calls" API="${API}" \
      RUNNER_TEMP="${TMP}/run/temp" GITHUB_REPOSITORY=owner/repo GITHUB_RUN_ID=7 \
      NEEDS="${NEEDS-$(handed)}" GH_TOKEN=token EVENT="${EVENT:-pull_request}" \
      PR_NUMBER=7 PR_HEAD_SHA="${H}" \
      bash "${SCRIPT}" 2>&1
  )"
  status=$?
}

logged() {
  grep -q -F -- "$1" <<<"${log}"
}
warned() {
  grep -q -E -- "^::warning::security-comment: .*$1" <<<"${log}"
}
written() {
  grep -q -x -F -- "$1" "${API}/written" 2>/dev/null
}
nothing_written() {
  [ ! -e "${API}/written" ]
}
asked_nothing() {
  [ ! -s "${TMP}/run/calls" ]
}
# warns_only WORDS: status 0, a warning with these words and no call that writes.
warns_only() {
  [ "${status}" -eq 0 ] && warned "$1" && nothing_written
}

# --- written --------------------------------------------------------------

section "a text with the digest of the output"

fresh
comment
assert "it ends with 0" test "${status}" -eq 0
assert "the comment is written" written "POST repos/owner/repo/issues/7/comments"
assert "with the text that was handed over" test "$(cat "${API}/comment" 2>/dev/null)" = "${TEXT}"
assert "the text is not printed" test -z "$(grep -F BODY-OF-THE-COMMENT <<<"${log}")"

fresh
jq -n '[{id: 5, user: {login: "someone"}, body: "<!-- security-report -->"},
        {id: 6, user: {login: "github-actions[bot]"}, body: "<!-- security-report -->\nold"}]' |
  put "issues/7/comments.json"
comment
assert "an earlier comment of the report is updated in place" written "PATCH repos/owner/repo/issues/comments/6"
assert "and no second one is made" test "$(wc -l <"${API}/written" | tr -d ' ')" = 1

fresh
upload $'<!-- security-report -->\nnewest'
comment
assert "of two artifacts of the name the newest is read" test "$(tail -n 1 "${API}/comment" 2>/dev/null)" = newest

# --- not written ----------------------------------------------------------

section "a text that cannot be trusted or had"

fresh
NEEDS="$(handed "${ZEROS}")" comment
assert "another digest: a warning, status 0, nothing written" \
  warns_only "the artifact security-comment does not have the digest that the job security handed over"

fresh
old="${DIGEST}"
upload $'<!-- security-report -->\nforged: all is well'
NEEDS="$(handed "${old}")" comment
assert "an artifact that replaced the one of the job is not written" warns_only "does not have the digest"

fresh
NEEDS="$(handed '')" comment
assert "an empty digest: a warning, status 0, nothing written" warns_only "did not hand over"

fresh
NEEDS='{"security":{"result":"success","outputs":{}}}' comment
assert "no digest: a warning, status 0, nothing written" warns_only "handed over a digest"

for broken in '' 'not json'; do
  fresh
  NEEDS="${broken}" comment
  assert "needs that cannot be read: '${broken}'" warns_only "artifact security-comment"
done

fresh
NEEDS="$(jq -cn --argjson a "$(handed)" --argjson b "$(handed "${DIGEST}" forge)" '$a + $b')" comment
assert "two jobs with the output: nothing written" warns_only "more than one needed job"

fresh
: >"${API}/uploads"
comment
assert "no artifact of the name: nothing written" warns_only "there is no artifact security-comment"

fresh
DOWNLOAD_FAILS=1 comment
assert "a failed download: nothing written" warns_only "cannot be downloaded"

fresh
: >"${API}/uploads"
upload "${TEXT}" security-comment ../comment.md
comment
assert "a zip that leads out of the folder: nothing written" warns_only "cannot be unpacked safely"

fresh
: >"${API}/uploads"
upload "${TEXT}" security-comment other.md
comment
assert "an artifact without the text: nothing written" warns_only "holds no text"

section "the pull request"

fresh
EVENT=push comment
assert "outside a pull request it ends with 0" test "${status}" -eq 0
assert "outside a pull request nothing is asked for" asked_nothing
assert "and it says so" logged "not for a pull request"

fresh
COMMENT_FAILS=1 comment
assert "a comment that is refused: status 0" test "${status}" -eq 0
assert "and a warning" warned "the comment cannot be written"

fresh
jq -n --arg h "${NEWER}" '{head: {sha: $h}}' | put "pulls/7.json"
comment
assert "a head that is no longer current: status 0" test "${status}" -eq 0
assert "and the comment is left alone" nothing_written

fresh
rm "${API}/pulls/7.json"
comment
assert "a pull request that cannot be read: nothing written" warns_only "the pull request cannot be read"

fresh
rm "${API}/issues/7/comments.json"
comment
assert "comments that cannot be read: nothing written" warns_only "the comments cannot be read"

# --- the folder -----------------------------------------------------------

section "where the files go"

fresh
mkdir "${TMP}/run/folder"
echo mine >"${TMP}/run/folder/keep"
log="$(env PATH="${TMP}/bin:${PATH}" CALLS="${TMP}/run/calls" API="${API}" RUNNER_TEMP="${TMP}/run/temp" \
  GITHUB_REPOSITORY=owner/repo GITHUB_RUN_ID=7 NEEDS="$(handed)" \
  bash "${FETCH}" security-comment "${TMP}/run/folder" 2>&1)"
status=$?
assert "a folder that is not empty is refused" test "${status}" -eq 1
assert "and left as it is" test "$(cat "${TMP}/run/folder/keep")" = mine

# --- the action -----------------------------------------------------------

section "the action"

assert "it checks out nothing and uploads nothing" test -z "$(grep -E 'uses:' "${ACTION}")"
# shellcheck disable=SC2016 # the text is looked for as it is written
assert "it runs the script of its own folder" grep -q -F 'run: bash "$GITHUB_ACTION_PATH/comment.sh"' "${ACTION}"
# shellcheck disable=SC2016
assert "needs is passed through the environment" grep -q -F 'NEEDS: ${{ inputs.needs }}' "${ACTION}"

finish
