#!/usr/bin/env bash
# Runs security-report/report.sh and evaluate.py with stand-ins for gh and
# sleep, the way the security-report action calls them.
# Written for bash 3.2 and later. Needs jq and python3.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/security-report/report.sh"
ACTION="${REPO_ROOT}/security-report/action.yml"

B=1111111111111111111111111111111111111111 # the base
H=2222222222222222222222222222222222222222 # the head of the pull request
M=3333333333333333333333333333333333333333 # the merge or pushed commit
P=4444444444444444444444444444444444444444 # the commit before a push
C=5555555555555555555555555555555555555555 # the first commit of a push
S=6666666666666666666666666666666666666666 # a commit on a merged branch
ZERO=0000000000000000000000000000000000000000
KEY='package-lock.json|lodash|CVE-1'

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-security-report.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT
API="${TMP}/run/api"
RES="${TMP}/run/results"  # the folder of the output "results" of security-scan
TEXT="${TMP}/run/comment" # the text of the pull request comment of the last run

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

# API is a folder of answers. An artifact of the run is a line "id name" in the
# file uploads, its zip in zips/, and its files in artifacts/<name>. The filter of
# --jq is applied with jq, so that the filters of the script are tested too. A file <answer>.delay holding N makes the
# first N-1 questions come back empty.
cat >"${TMP}/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >>"${CALLS}"
if [ "$1 $2" = "run download" ]; then
  [ -z "${DOWNLOAD_FAILS:-}" ] || exit 1
  while [ $# -gt 0 ]; do
    [ "$1" = --name ] && name="$2"
    [ "$1" = --dir ] && dir="$2"
    shift
  done
  mkdir -p "${dir}"
  cp -R "${API}/artifacts/${name}/." "${dir}/"
  exit
fi
[ "$1" = api ] || exit 64
shift
filter=''
method=GET
body=''
path=''
headers=''
paginate=''
while [ $# -gt 0 ]; do
  case "$1" in
    --jq) filter="$2"; shift ;;
    --method) method="$2"; shift ;;
    -H) headers="${headers} $2"; shift ;;
    -F) body="$2"; shift ;;
    --paginate) paginate=1 ;;
    *) path="$1" ;;
  esac
  shift
done
if [ "${method}" != GET ]; then
  [ -z "${COMMENT_FAILS:-}" ] || { echo "gh: Resource not accessible (HTTP 403)" >&2; exit 1; }
  echo "${method} ${path}" >>"${API}/written"
  cp "${body#body=@}" "${API}/comment"
  exit
fi
# The filter of --jq.
missing() {
  echo "gh: Not Found (HTTP 404)" >&2
  exit 1
}
answer() {
  if [ -n "${filter}" ]; then jq -r -c "${filter}"; else cat; fi
}
# Code scanning, for CodeQL: the answers are in scanning/, one file per ref. A
# file <name>.fails stands for an error of GitHub. GitHub answers 404 "no
# analysis found" for a ref that was never analysed.
param() {
  local found
  found="$(tr '&' '\n' <<<"${path#*\?}" | sed -n "s/^$1=//p")"
  found="${found//%2F//}"
  printf '%s' "${found}"
}
none() {
  echo "gh: no analysis found (HTTP 404)" >&2
  exit 1
}
broken() {
  [ ! -f "$1.fails" ] || { echo "gh: Server Error $(cat "$1.fails") (HTTP 500)" >&2; exit 1; }
}
case "${path}" in
  */code-scanning/*)
    name="${path%%\?*}"
    name="${name#repos/owner/repo/code-scanning/}"
    case "${name}" in
      analyses | alerts)
        [ "$(param tool_name)" = CodeQL ] || missing
        ref="$(param ref)"
        key="${API}/scanning/${name}/${ref//\//_}"
        if [ "${name}" = analyses ]; then
          broken "${key}"
          [ -f "${key}.json" ] || none
          answer <"${key}.json"
          exit
        fi
        broken "${key}"
        [ -f "${API}/scanning/analyses/${ref//\//_}.json" ] || none
        key="${key}.$(param state)"
        if [ -f "${key}.json" ]; then answer <"${key}.json"; else echo '[]' | answer; fi
        [ -z "${paginate}" ] || [ ! -f "${key}.page2.json" ] || answer <"${key}.page2.json"
        exit
        ;;
      alerts/*)
        file="${API}/scanning/alert/${name#alerts/}.json"
        broken "${file%.json}"
        [ -f "${file}" ] || missing
        answer <"${file}"
        exit
        ;;
      analyses/*)
        [[ "${headers}" == *"Accept: application/sarif+json"* ]] || missing
        file="${API}/scanning/sarif/${name#analyses/}.json"
        broken "${file%.json}"
        [ -f "${file}" ] || missing
        answer <"${file}"
        exit
        ;;
    esac
    missing
    ;;
  */contents/*)
    ref="${path##*ref=}"
    file="${path#*/contents/}"
    cat "${API}/contents/${ref}/${file%%\?*}" 2>/dev/null || missing
    exit
    ;;
esac
path="${path%%\?*}"
path="${path#repos/owner/repo/}"
if [ "${path}" = actions/runs/7/artifacts ]; then
  [ -z "${LIST_FAILS:-}" ] || exit 1
  # LIST_EMPTY: the numbers of the listings that do not show the artifacts yet.
  echo . >>"${API}/listings"
  if [[ " ${LIST_EMPTY:-} " == *" $(wc -l <"${API}/listings" | tr -d ' ') "* ]]; then
    echo '{"artifacts": []}' | answer
    exit
  fi
  jq -R 'split(" ") | {id: (.[0] | tonumber), name: .[1], expired: false}' "${API}/uploads" |
    jq -s '{artifacts: .}' | answer
  exit
fi
case "${path}" in
  actions/artifacts/*/zip)
    [ -z "${DOWNLOAD_FAILS:-}" ] || exit 1
    id="${path#actions/artifacts/}"
    cat "${API}/zips/${id%/zip}.zip" 2>/dev/null || missing
    exit
    ;;
esac
file="${API}/${path}.json"
if [ -f "${file}.delay" ]; then
  echo . >>"${file}.asked"
  if [ "$(wc -l <"${file}.asked")" -lt "$(cat "${file}.delay")" ]; then
    echo '[]' | answer
    exit
  fi
fi
[ -f "${file}" ] || missing
answer <"${file}"
EOF

# shellcheck disable=SC2016 # expanded by the stand-in, not here
printf '#!/usr/bin/env bash\necho "sleep $*" >>"${CALLS}"\n' >"${TMP}/bin/sleep"
chmod +x "${TMP}/bin/gh" "${TMP}/bin/sleep"

# --- fixtures -------------------------------------------------------------

put() {
  mkdir -p "$(dirname "${API}/$1")"
  cat >"${API}/$1"
}

# finding SEVERITY RULE [PATH] [PACKAGE] [COUNT] [TITLE]
finding() {
  jq -cn --arg s "$1" --arg r "$2" --arg p "${3:-package-lock.json}" --arg n "${4-lodash}" \
    --argjson c "${5:-1}" --arg t "${6:-A title}" \
    '{rule: $r, also: [], path: $p, package: $n, severity: $s, title: $t, line: 3,
      key: (if $n == "" then "\($p)|\($r)" else "\($p)|\($n)|\($r)" end), count: $c}'
}

# results HEAD BASE [FILTER]: the result of the scan of this job. HEAD and BASE
# are findings, one per line; BASE may be the word null.
results() {
  local head base=null
  head="$(jq -cs . <<<"$1")"
  [ "$2" = null ] || base="$(jq -cs . <<<"$2")"
  jq -n --argjson h "${head}" --argjson b "${base}" '
    {schema: 1, scanner: "trivy", covers: "dependencies and configuration", excluded: [],
     head: {examined: [{path: "package-lock.json", count: 493, unit: "packages"}], findings: $h},
     base: (if $b == null then null else {examined: [], findings: $b} end),
     compare: "base", errors: []}' | jq "${3:-.}" >"${RES}/trivy.json"
}

# zip_of ZIP FOLDER: the files of the folder, as GitHub serves an artifact.
zip_of() {
  python3 -I - "$1" "$2" <<'PY'
import os
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as archive:
    for folder, _, files in os.walk(sys.argv[2]):
        for name in sorted(files):
            path = os.path.join(folder, name)
            archive.write(path, os.path.relpath(path, sys.argv[2]))
PY
}

# odd_zip ZIP KIND: a zip that must not be unpacked.
odd_zip() {
  python3 -I - "$1" "$2" <<'PY'
import sys
import zipfile

path, kind = sys.argv[1:3]
with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
    if kind == "outside":
        archive.writestr("../outside.json", "{}")
    elif kind == "root":
        archive.writestr("/outside.json", "{}")
    elif kind == "link":
        member = zipfile.ZipInfo("link.json")
        member.external_attr = 0o120777 << 16
        archive.writestr(member, "/etc/hosts")
    elif kind == "large":
        archive.writestr("large.json", b" " * (50 * 1024 * 1024 + 1))
PY
}

sha256_of() {
  python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
}

# uploaded NAME: one more artifact of the run, whose zip is to be written to ZIP.
uploaded() {
  local id
  id=$(($(wc -l <"${API}/uploads") + 1))
  echo "${id} $1" >>"${API}/uploads"
  ZIP="${API}/zips/${id}.zip"
}

# artifact NAME SCANNER [FILTER]: a result file that another job uploaded, as the
# Xcode analyzer writes it. Sets DIGEST to the digest of its zip.
artifact() {
  jq -n --arg s "$2" '
    {schema: 1, scanner: $s, covers: "1 of 1 file analyzed", excluded: [],
     head: {examined: [{path: "App.m", count: 1, unit: "analyzed"}], findings: []},
     base: null, compare: "baseline", errors: []}' | jq "${3:-.}" | put "artifacts/$1/$2.json"
  uploaded "$1"
  zip_of "${ZIP}" "${API}/artifacts/$1"
  DIGEST="$(sha256_of "${ZIP}")"
}

# strange NAME KIND: an artifact that holds what must not be unpacked.
strange() {
  mkdir -p "${API}/artifacts/$1"
  uploaded "$1"
  odd_zip "${ZIP}" "$2"
  DIGEST="$(sha256_of "${ZIP}")"
}

# handed NAME [DIGEST] [JOB]: needs, with the digest as the output of the job.
handed() {
  jq -cn --arg n "$1" --arg d "${2-${DIGEST}}" --arg j "${3:-xcode}" \
    '{($j): {result: "success", outputs: {($n): $d}}}'
}

# entry ID [PATH] [REASON] [EXPIRES]
entry() {
  jq -cn --arg i "$1" --arg p "${2:-package-lock.json}" --arg r "${3-Not reachable}" \
    --arg e "${4:-2027-01-31}" '{id: $i, path: $p, reason: $r, expires: $e}'
}

# accept COMMIT ENTRY...
accept() {
  local sha="$1"
  shift
  printf '%s\n' "$@" | jq -s '{schema: 1, accepted: .}' | put "contents/${sha}/.github/security-accept.json"
}

# baseline COMMIT KEY...
baseline() {
  local sha="$1"
  shift
  jq -n '{schema: 1, created: "2026-12-01", findings: {trivy: $ARGS.positional}, codeql: []}' \
    --args "$@" | put "contents/${sha}/.github/security-baseline.json"
}

# run ID CONCLUSION [COMMITS] [STATUS] [APP]: one check run of GitGuardian.
run() {
  jq -cn --argjson id "$1" --arg c "$2" --arg n "${3:-2}" --arg s "${4:-completed}" \
    --argjson app "${5:-46505}" '
    {id: $id, status: $s, conclusion: (if $c == "" then null else $c end),
     html_url: "https://example.invalid/runs/\($id)", app: {id: $app},
     output: {text: "Commit\(if $n == "1" then "" else "s" end) scanned: **\($n)**\nmore"}}'
}

# runs COMMIT RUN...
runs() {
  local sha="$1"
  shift
  printf '%s\n' "$@" | jq -s '{check_runs: .}' | put "commits/${sha}/check-runs.json"
}

# pull [MERGED_AT] [BASE_BRANCH] [HEAD]: a pull request that names a commit.
pull() {
  jq -cn --arg m "${1-2026-12-26T10:00:00Z}" --arg b "${2:-main}" --arg h "${3:-${H}}" \
    '{number: 7, merged_at: (if $m == "" then null else $m end), base: {ref: $b}, head: {sha: $h}}'
}

# pulls COMMIT PULL...
pulls() {
  local sha="$1"
  shift
  printf '%s\n' "$@" | jq -s . | put "commits/${sha}/pulls.json"
}

# files NAME...: the list of changed files, as the compare answer holds it.
files() {
  printf '%s\n' "$@" | jq -R . | jq -s 'map(select(. != "") | {filename: .})'
}

# A pull request without findings that passes.
fresh() {
  rm -rf "${TMP}/run"
  mkdir -p "${API}/artifacts" "${API}/zips" "${TMP}/run/temp" "${RES}"
  : >"${API}/uploads"
  DIGEST=''

  : >"${TMP}/run/calls"
  : >"${TMP}/run/output"
  : >"${TMP}/run/summary"
  jq -n --arg b "${B}" --arg h "${H}" '{parents: [{sha: $b}, {sha: $h}]}' | put "git/commits/${M}.json"
  jq -n --argjson f "$(files package-lock.json)" \
    '{status: "ahead", total_commits: 2, files: $f}' | put "compare/${B}...${M}.json"
  jq -n --arg h "${H}" '{head: {sha: $h}}' | put "pulls/7.json"
  echo '[]' | put "issues/7/comments.json"
  runs "${H}" "$(run 1 success)"
  accept "${M}"
  accept "${B}"
  baseline "${M}"
  baseline "${B}"
  results '' ''
}

# from [START] [PASSED] [ERROR]: what security-scan says about where a push is
# judged from.
from() {
  printf 'start=%s\npassed=%s\nerror=%s\n' "${1-${P}}" "${2-true}" "${3-}" >"${RES}/push-start"
}

# pushed [TOTAL]: a push of the commits C and M onto P, each from a merged pull
# request whose head GitGuardian passed.
pushed() {
  fresh
  jq -n --arg p "${P}" --arg c "${C}" --arg m "${M}" --argjson n "${1:-2}" \
    --argjson f "$(files package-lock.json)" '
    {status: "ahead", total_commits: $n, files: $f,
     commits: [{sha: $c, parents: [{sha: $p}]}, {sha: $m, parents: [{sha: $c}]}]}' |
    put "compare/${P}...${M}.json"
  accept "${P}"
  baseline "${P}"
  from
  pulls "${C}" "$(pull)"
  pulls "${M}" "$(pull)"
}

# direct: the same push without any pull request.
direct() {
  pushed
  pulls "${C}"
  pulls "${M}"
}

# fingerprinted: GitHub's SARIF of an analysis names every alert of its ref with
# a fingerprint. An alert of the run for which a test writes no result of its own
# gets one, in the analysis 11.
fingerprinted() {
  local ref="${REF-refs/pull/7/merge}" sarif="${API}/scanning/sarif/11.json" file
  for file in "${API}/scanning/alerts/${ref//\//_}".*.json; do
    [ -f "${file}" ] && [ -f "${sarif}" ] || continue
    jq --slurpfile alerts "${file}" '
      ([.runs[].results[].properties."github/alertNumber"]) as $have
      | .runs[0].results += [$alerts[0][] | select(.number as $n | $have | index([$n]) | not)
          | {ruleId: .rule.id,
             locations: [{physicalLocation: {artifactLocation: {uri: .most_recent_instance.location.path}}}],
             partialFingerprints: {primaryLocationLineHash: "own\(.number):1"},
             properties: {"github/alertNumber": .number}}]' "${sarif}" >"${sarif}.new" &&
      mv "${sarif}.new" "${sarif}"
  done
}

# report: one run of the script. EVENT, NAMES, NEEDS and the like override the
# pull request defaults.
report() {
  : >"${TMP}/run/summary"
  : >"${TMP}/run/output"
  rm -f "${TEXT}"
  mkdir -p "${TMP}/run/checkout"
  [ -z "${LANGUAGES-}" ] || fingerprinted
  log="$(
    cd "${TMP}/run/checkout" &&
    env PATH="${TMP}/bin:${PATH}" CALLS="${TMP}/run/calls" API="${API}" \
      CODEQL_LANGUAGES="${LANGUAGES-}" GITHUB_REF="${REF-refs/pull/7/merge}" \
      GITHUB_BASE_REF="${BASE_REF-main}" GIT_CEILING_DIRECTORIES="${TMP}" \
      RUNNER_TEMP="${TMP}/run/temp" GITHUB_STEP_SUMMARY="${TMP}/run/summary" \
      GITHUB_OUTPUT="${TMP}/run/output" GITHUB_REPOSITORY=owner/repo \
      GITHUB_SHA="${M}" GITHUB_RUN_ID=7 \
      RESULTS="${RESULTS-${RES}}" ARTIFACTS="${NAMES-}" NEEDS="${NEEDS-{\}}" \
      ACCEPT_FILE=.github/security-accept.json \
      BASELINE_FILE=.github/security-baseline.json \
      GH_TOKEN=token EVENT="${EVENT:-pull_request}" REF_TYPE="${REF_TYPE:-branch}" \
      REF_NAME="${REF_NAME:-main}" BEFORE="${BEFORE-}" PR_NUMBER=7 PR_HEAD_SHA="${H}" \
      DEFAULT_BRANCH=main SECURITY_TODAY=2026-12-27 \
      bash "${SCRIPT}" 2>&1
  )"
  status=$?
  local written
  written="$(sed -n 's/^comment=//p' "${TMP}/run/output")"
  [ -z "${written}" ] || cp "${written}" "${TEXT}"
}

push() {
  EVENT=push BEFORE="${BEFORE-${P}}" report
}

schedule() {
  EVENT="${1:-schedule}" report
}

last() {
  local line="${log##*$'\n'}"
  printf '%s' "${line}"
}
green() {
  [ "${status}" -eq 0 ] && [ "$(last)" = "security: passed" ]
}
red() {
  [ "${status}" -eq 1 ] && [[ "$(last)" == "security: failed: "* ]]
}
red_with() {
  red && [[ "$(last)" == *"$1"* ]]
}
logged() {
  grep -q -F -- "$1" <<<"${log}"
}
summary() {
  grep -q -F -- "$1" "${TMP}/run/summary"
}
no_summary() {
  ! grep -q -F -- "$1" "${TMP}/run/summary"
}
commented() {
  grep -q -F -- "$1" "${TEXT}"
}
called() {
  grep -q -F -- "$1" "${TMP}/run/calls"
}
not_called() {
  ! grep -q -F -- "$1" "${TMP}/run/calls"
}
# row NEW ACCEPTED EXISTING: the counts in the table.
row() {
  grep -q -E "^\| trivy: .*\| $1 \| $2 \| $3 \|\$" "${TMP}/run/summary"
}
# line_with A B...: one line of the summary holds all of them.
line_with() {
  local found
  found="$(cat "${TMP}/run/summary")"
  local text
  for text in "$@"; do
    found="$(grep -F -- "${text}" <<<"${found}")" || return 1
  done
}

HIGH="$(finding high CVE-1)"

# --- new and existing -----------------------------------------------------

section "new and existing findings"

fresh
report
assert "a run without findings is green" green
assert "the summary states how many packages were examined" summary "package-lock.json: 493 packages"
assert "the summary states how many commits GitGuardian scanned" summary "2 commits scanned"

fresh
results "${HIGH}" "${HIGH}"
report
assert "high in head and base is green" green
assert "high in head and base is listed as existing" row 0 0 1

fresh
results "${HIGH}" ''
report
assert "high only in head is red and the log names it" red_with CVE-1
assert "high only in head is listed as new" row 1 0 0
assert "a new finding comes with an accept entry to paste, 90 days long" summary \
  '{"id": "CVE-1", "path": "package-lock.json", "package": "lodash", "reason": "", "expires": "2027-03-27"},'

fresh
results "$(finding unknown CVE-2)" ''
report
assert "unknown severity only in head is red" red_with CVE-2

fresh
results "$(finding medium CVE-3)" ''
report
assert "medium only in head is green" green
assert "medium only in head is listed as new" row 1 0 0

fresh
results "$(finding high CVE-1 package-lock.json lodash 2)" "${HIGH}"
report
assert "the same key twice in head and once in base is red" red
assert "of the two, one is new and one existing" row 1 0 1

# --- the accept list ------------------------------------------------------

section "the accept list"

fresh
results "${HIGH}" ''
accept "${M}" "$(entry CVE-1)"
report
assert "accepted with a reason and a future date is green" green
assert "an accepted finding is listed as accepted, with its reason" line_with CVE-1 "Not reachable" 2027-01-31
assert "an accepted finding is counted as accepted" row 0 1 0

fresh
results "${HIGH}" ''
accept "${M}" "$(entry CVE-1 package-lock.json 'Still open' 2026-12-27)"
report
assert "on the day it expires an entry still counts" green

fresh
results "${HIGH}" ''
accept "${M}" "$(entry CVE-1 package-lock.json 'Too old' 2026-12-26)"
report
assert "the day after, a new finding is red" red

fresh
results "${HIGH}" "${HIGH}"
accept "${M}" "$(entry CVE-1 package-lock.json 'Too old' 2026-12-26)"
report
assert "an expired entry is red also when the base has the finding" red_with "expired"
assert "the summary says that the acceptance expired" line_with CVE-1 "expired on 2026-12-26"

fresh
results "$(finding low CVE-9)" "$(finding low CVE-9)"
accept "${M}" "$(entry CVE-9 package-lock.json 'Too old' 2026-12-26)"
report
assert "an expired entry is red for a low finding too" red

fresh
results "${HIGH}" null
accept "${M}" "$(entry CVE-1 package-lock.json 'Too old' 2026-12-26)"
baseline "${M}" "${KEY}"
schedule
assert "an expired entry is red also when the baseline has the finding" red_with "expired"

fresh
results "$(jq -c '.also = ["GHSA-aaaa"]' <<<"${HIGH}")" ''
accept "${M}" "$(entry GHSA-aaaa)"
report
assert "an entry may name the finding by another of its ids" green

fresh
results "${HIGH}" ''
accept "${M}" "$(entry CVE-1 | jq -c '.package = "other"')"
report
assert "an entry for another package accepts nothing" red

fresh
accept "${M}" "$(entry CVE-1 package-lock.json '')"
report
assert "an empty reason is red" red_with "accept list"
assert "an empty reason: the entry is named" line_with "CVE-1" "reason"

fresh
accept "${M}" "$(entry CVE-1 | jq -c '.until = "2030-01-01"')"
report
assert "an unknown field is red" red_with "accept list"
assert "an unknown field: the entry is named" line_with "CVE-1" "until"

fresh
accept "${M}" "$(entry CVE-1 package-lock.json 'A date that does not exist' 2026-02-30)"
report
assert "a date that does not exist is red" red_with "accept list"
assert "a date that does not exist: the entry is named" line_with "CVE-1" "YYYY-MM-DD"

fresh
results "${HIGH}" ''
accept "${M}" "$(entry CVE-1)" "$(entry CVE-1 package-lock.json 'Once more' 2027-02-28)"
report
assert "a duplicate entry is red" red_with "accept list"
assert "a duplicate entry: the entry is named" line_with "CVE-1" "twice"

fresh
echo '{"schema":1,"accepted":[' | put "contents/${M}/.github/security-accept.json"
report
assert "invalid JSON in the accept list is red" red_with "accept list"

fresh
accept "${M}" "$(entry CVE-404)"
accept "${B}" "$(entry CVE-404)"
report
assert "an entry that matches nothing is only a warning" green
assert "the warning names it" line_with "CVE-404" "matches nothing"

# --- changes to the accept list -------------------------------------------

section "changes to the accept list"

fresh
results "${HIGH}" ''
accept "${M}" "$(entry CVE-1 package-lock.json 'Accepted here')"
report
assert "a pull request may accept its own finding" green
assert "the summary names the new entry with reason and date" \
  line_with "| added |" CVE-1 "Accepted here" 2027-01-31
assert "the comment names it too" commented "| added | CVE-1 | package-lock.json | Accepted here | 2027-01-31 |"

fresh
results "${HIGH}" "${HIGH}"
accept "${B}" "$(entry CVE-1 package-lock.json 'Accepted here' 2027-01-15)"
accept "${M}" "$(entry CVE-1 package-lock.json 'Accepted here' 2027-06-30)"
report
assert "a later date is listed with the old and the new date" \
  line_with "| changed |" CVE-1 2027-01-15 2027-06-30

fresh
results "${HIGH}" ''
accept "${B}" "$(entry CVE-1)"
report
assert "a removed entry is listed" line_with "| removed |" CVE-1
assert "and its finding is red when it is new" red

fresh
accept "${M}" "$(entry CVE-404)"
accept "${B}" "$(entry CVE-404)"
report
assert "no difference is said to be none" summary "Accept list: unchanged"

fresh
rm "${API}/contents/${B}/.github/security-accept.json"
accept "${M}" "$(entry CVE-404)" "$(entry CVE-405)"
report
assert "without a list in the base every entry counts as added" line_with "| added |" CVE-404
assert "also the second" line_with "| added |" CVE-405

fresh
results "${HIGH}" ''
accept "${B}" "$(entry CVE-1)"
report
assert "an entry that only the base has accepts nothing" red_with CVE-1

# --- the baseline ---------------------------------------------------------

section "the baseline"

fresh
results "${HIGH}" ''
baseline "${M}" "${KEY}"
report
assert "a new finding cannot be hidden in the baseline" red_with "without proof"
assert "the entry is named" line_with "${KEY//|/\\|}" "without proof"

pushed
results "${HIGH}" ''
baseline "${M}" "${KEY}"
push
assert "nor by a push" red_with "without proof"

fresh
results "${HIGH}" "${HIGH}"
baseline "${M}" "${KEY}"
report
assert "an added entry whose finding the base has is green" green
assert "and is listed as added" line_with "added:" CVE-1

NOBASE='.compare = "baseline" | .base = null'

fresh
results "$(finding high CVE-1 app/code.swift '')" null "${NOBASE}"
baseline "${M}" 'app/code.swift|CVE-1'
report
assert "without a base result, an entry for an untouched file is green" green

fresh
results "$(finding high CVE-1 app/code.swift '')" null "${NOBASE}"
baseline "${M}" 'app/code.swift|CVE-1'
jq -n --argjson f "$(files app/code.swift)" '{status: "ahead", total_commits: 1, files: $f}' |
  put "compare/${B}...${M}.json"
report
assert "without a base result, an entry for a touched file is red" red_with "without proof"

fresh
results "$(finding high CVE-1 app/code.swift '')" null "${NOBASE}"
baseline "${M}" 'app/code.swift|CVE-1'
jq -n --argjson f "$(jq -n '[range(300) | {filename: "f\(.)"}]')" \
  '{status: "ahead", total_commits: 1, files: $f}' | put "compare/${B}...${M}.json"
report
assert "without a base result and with a cut list of files it is red" red_with "without proof"

fresh
results "${HIGH}" "${HIGH}"
baseline "${M}" "${KEY}"
rm "${API}/contents/${B}/.github/security-baseline.json"
report
assert "without a baseline in the base, a proven entry is green" green

fresh
results "${HIGH}" ''
baseline "${M}" "${KEY}"
rm "${API}/contents/${B}/.github/security-baseline.json"
report
assert "without a baseline in the base, an unproven entry is red" red_with "without proof"

fresh
baseline "${B}" "${KEY}"
report
assert "a removed entry is listed" line_with "removed:" CVE-1

fresh
rm "${API}/contents/${M}/.github/security-baseline.json"
report
assert "a change without a baseline is red" red_with "baseline is missing"

# --- schedule and manual run ----------------------------------------------

section "schedule and manual run"

for event in schedule workflow_dispatch; do
  fresh
  results "${HIGH}" null
  baseline "${M}" "${KEY}"
  schedule "${event}"
  assert "${event}: a finding of the baseline is green" green
  assert "${event}: and listed as existing" row 0 0 1

  fresh
  results "$(finding high CVE-1 package-lock.json lodash 2)" null
  baseline "${M}" "${KEY}"
  schedule "${event}"
  assert "${event}: one finding more is red" red_with CVE-1

  fresh
  results "${HIGH}" null
  rm "${API}/contents/${M}/.github/security-baseline.json"
  schedule "${event}"
  assert "${event}: without a baseline file it is red" red_with "baseline is missing"
done

assert "GitGuardian is not asked outside pull requests and pushes" not_called check-runs
assert "the report says where secrets are checked" summary "Secrets are not checked by this run"

# A manual run on another branch asks no GitGuardian and trusts the baseline of
# that branch, so its check must not turn the head of a pull request green.
for ref in "branch feature" "tag main" "tag v1.0.0"; do
  fresh
  results "${HIGH}" null
  baseline "${M}" "${KEY}"
  REF_TYPE="${ref%% *}" REF_NAME="${ref#* }" schedule workflow_dispatch
  assert "a manual run on the ${ref} is red" red_with "1 problems"
  assert "a manual run on the ${ref}: the report says why" summary "does not judge a change"
  assert "a manual run on the ${ref}: the baseline candidate is still handed over" \
    grep -q '^candidate=' "${TMP}/run/output"
done

# --- what is missing or broken --------------------------------------------

section "missing and broken results"

fresh
rm -rf "${RES}"
report
assert "a folder of results that is not there is red" red_with "1 problems"
assert "and the report says so" summary "there is no result of the scans of this job"

fresh
rm "${RES}/trivy.json"
report
assert "a folder without a result file is red" red
assert "also when it holds other files" test "$(echo x >"${RES}/note.txt"; report; echo "${status}")" = 1

fresh
RESULTS='' report
assert "results that are not given are red" red

fresh
RESULTS="${RES}/trivy.json" report
assert "results that are a file and not a folder are red" red

fresh
echo '{"schema": 1' >"${RES}/trivy.json"
report
assert "an unreadable result is red" red

fresh
echo '{"schema": 1, "scanner": "trivy"}' >"${RES}/trivy.json"
report
assert "an incomplete result is red" red

fresh
report
assert "without names of artifacts, none is listed or downloaded" not_called "actions/"
assert "nor with gh run" not_called "gh run"

fresh
results '' '' '.errors = ["the database could not be downloaded"]'
report
assert "a result with errors is red" red
assert "the error is listed" summary "the database could not be downloaded"

fresh
results '' null
report
assert "no base on a pull request is red" red

fresh
results '' null '.compare = "baseline"'
report
assert "no base is right for a scan that compares with the baseline" green

fresh
artifact security-xcode xcode-analyzer
NEEDS="$(handed security-xcode)" NAMES=security-xcode DOWNLOAD_FAILS=1 report
assert "a failed download is red" red

fresh
artifact security-xcode xcode-analyzer
NEEDS="$(handed security-xcode)" NAMES=security-xcode LIST_FAILS=1 report
assert "a failed listing of the artifacts is red" red

# GitHub can take a moment to list what a job has just uploaded. The script asks
# once for the names, and fetch-artifact.sh once more for each file.
for late in "1" "2" "1 2 3"; do
  fresh
  artifact security-xcode xcode-analyzer
  NEEDS="$(handed security-xcode)" NAMES=security-xcode LIST_EMPTY="${late}" report
  assert "an artifact that listing ${late} does not show is still read" green
  assert "after listing ${late}: it is waited for" called "sleep 5"
done

fresh
artifact security-xcode xcode-analyzer
NEEDS="$(handed security-xcode)" NAMES=security-xcode LIST_EMPTY="$(echo {1..20})" report
assert "an artifact that is never listed is red" red
assert "and it was asked for 6 times" test "$(grep -c '^sleep 5' "${TMP}/run/calls")" -eq 5

fresh
artifact security-xcode xcode-analyzer
NEEDS="$(handed security-xcode)" NAMES=security-xcode report
assert "the results of this job and of another are read together" green
assert "each has its row" grep -q -F "| xcode-analyzer: " "${TMP}/run/summary"

fresh
NEEDS='{"changes":{"result":"success","outputs":{"build":"false"}},"xcode":{"result":"skipped","outputs":{}}}' \
  NAMES='security-xcode:build' report
assert "name:output may be missing when changes wrote false" green
assert "and is listed as not run" summary "security-xcode"
assert "nothing is waited for after a job that was rightly skipped" not_called "sleep"

fresh
NEEDS='{"changes":{"result":"success","outputs":{"build":"true"}}}' NAMES='security-xcode:build' report
assert "name:output missing is red when changes wrote true" red

fresh
NEEDS='{"changes":{"result":"failure","outputs":{"build":"false"}}}' NAMES='security-xcode:build' report
assert "name:output missing is red when changes failed" red

fresh
NEEDS='{"changes":{"result":"success","outputs":{}}}' NAMES='security-xcode:build' report
assert "name:output missing is red when the output is not there" red

fresh
NEEDS='{"scan":{"result":"success","outputs":{}}}' NAMES='security-xcode:build' report
assert "name:output missing is red without a job changes" red

fresh
artifact security-xcode xcode-analyzer \
  '.head.findings = [{rule: "core.NullDereference", also: [], path: "App.m", package: "",
    severity: "high", title: "T", line: 1, key: "core.NullDereference|App.m|h", count: 1}]'
NEEDS="$(handed security-xcode | jq -c '.changes = {result: "success", outputs: {build: "false"}}')" \
  NAMES='security-xcode:build' report
assert "an artifact that is there is judged also when it could be missing" red_with core.NullDereference

fresh
NEEDS='{"scan":{"result":"failure","outputs":{}}}' report
assert "a needed job that failed is red" red

fresh
NEEDS='{"scan":{"result":"cancelled","outputs":{}}}' report
assert "a needed job that was cancelled is red" red

fresh
NEEDS='{"scan":{"result":"success","outputs":{}},"xcode":{"result":"skipped","outputs":{}}}' report
assert "a skipped job is red when nothing explains it" red

for given in '' '{}'; do
  fresh
  NEEDS="${given}" report
  assert "needs may be empty when no artifact is named: '${given}'" green
done

for broken in 'not json' '[]' '{"scan":{}}'; do
  fresh
  NEEDS="${broken}" report
  assert "needs that cannot be read is red: '${broken}'" red
done

for empty in '' '{}'; do
  fresh
  artifact security-xcode xcode-analyzer
  NEEDS="${empty}" NAMES=security-xcode report
  assert "needs may not be empty when an artifact is named: '${empty}'" red_with "problems"
done

# --- GitGuardian on a pull request ----------------------------------------

section "GitGuardian on a pull request"

fresh
runs "${H}" "$(run 1 success 1)"
report
assert "success is green" green
assert "a single commit is counted" summary "1 commits scanned"

for conclusion in failure neutral cancelled timed_out skipped; do
  fresh
  runs "${H}" "$(run 1 "${conclusion}")"
  report
  assert "${conclusion} is red" red_with GitGuardian
  assert "${conclusion} comes with the link" summary "https://example.invalid/runs/1"
done

fresh
runs "${H}"
report
assert "no run for the head commit is red" red_with GitGuardian
assert "it asked 30 times before giving up" test "$(grep -c '^sleep 10' "${TMP}/run/calls")" -eq 29

fresh
rm "${API}/commits/${H}/check-runs.json"
runs "${B}" "$(run 1 success)"
report
assert "a result for an older commit does not count" red_with GitGuardian

fresh
runs "${H}" "$(run 1 success)" "$(run 2 failure)"
report
assert "of two runs the newest decides: failure" red_with GitGuardian

fresh
runs "${H}" "$(run 2 success)" "$(run 1 failure)"
report
assert "of two runs the newest decides: success" green

fresh
runs "${H}" "$(run 1 '' 2 in_progress)"
report
assert "a run that does not finish is red" red_with GitGuardian

fresh
runs "${H}" "$(run 1 success 2 completed 999)"
report
assert "a run of another app does not count" red_with GitGuardian

# --- GitGuardian on a push ------------------------------------------------

section "GitGuardian on a push that was merged"

pushed
push
assert "every commit from a merged pull request with a passed head is green" green
assert "the summary states the commits of the push" summary "2 commits scanned"

pushed
pulls "${C}"
push
assert "one commit of several without a pull request is red" red_with "pushed without a pull request"
assert "the message names the README section" summary "ci-workflows#a-push-without-a-pull-request"

pushed
runs "${H}" "$(run 9 failure)"
push
assert "a pull request merged although it failed is red" red_with "GitGuardian did not report success"
assert "with the link to what GitGuardian found" summary "https://example.invalid/runs/9"

pushed
pulls "${C}" "$(pull '')"
push
assert "a pull request that was only closed is red" red_with "pushed without a pull request"

pushed
pulls "${C}" "$(pull 2026-12-26T10:00:00Z other)"
push
assert "a pull request merged into another branch is red" red_with "pushed without a pull request"

pushed
jq -n --arg p "${P}" --arg s "${S}" --arg m "${M}" --argjson f "$(files package-lock.json)" '
  {status: "ahead", total_commits: 2, files: $f,
   commits: [{sha: $s, parents: [{sha: $p}]}, {sha: $m, parents: [{sha: $p}, {sha: $s}]}]}' |
  put "compare/${P}...${M}.json"
push
assert "a merged branch is covered by the pull request of its merge commit" green
assert "its own commits are not asked about" not_called "commits/${S}/pulls"

pushed
echo 3 >"${API}/commits/${C}/pulls.json.delay"
push
assert "a record that appears on the third try is green" green

pushed
rm "${API}/commits/${C}/pulls.json"
push
assert "an unreadable answer is red" red

pushed 300
push
assert "a cut-off list of commits is red" red

for before in "${ZERO}" ''; do
  pushed
  BEFORE="${before}" push
  assert "a push with an unknown start is red: '${before:0:8}'" red
  assert "and does not wait for what cannot come: '${before:0:8}'" not_called "sleep 10"
done

pushed
EVENT=push REF_TYPE=tag REF_NAME=v1.0.0 report
assert "a tag is judged from where the job last passed, like a push" green

fresh
from "${M}" true
jq -n '{status: "identical", total_commits: 0, files: [], commits: []}' | put "compare/${M}...${M}.json"
EVENT=push REF_TYPE=tag REF_NAME=v1.0.0 report
assert "a tag on a commit that passed is green" green
assert "without asking about pull requests" not_called "/pulls"

# A tag is moved from the commit that passed last, so that the commit before the
# push is the start.
pushed
EVENT=push REF_TYPE=tag REF_NAME=v1.0.0 BEFORE="${P}" report
assert "a tag moved forward from the start is judged like any tag" green
assert "from the commits since the start" called "compare/${P}...${M}"

section "GitGuardian on a push without a pull request"

direct
push
assert "without a pull request and without a run it is red" red_with "pushed without a pull request"

direct
runs "${M}" "$(run 3 success 2)"
push
assert "a run on the commit that scanned all of the push is green" green

direct
runs "${M}" "$(run 3 success 1)"
push
assert "a run that scanned fewer commits than the push has is red" red

direct
runs "${M}" "$(run 3 failure)"
push
assert "a failed run on the commit is red" red_with "GitGuardian did not report success"
assert "with its link" summary "https://example.invalid/runs/3"

section "a push is judged from where the job last passed"

# carried: C went to main without a pull request and its run was red. The push
# that follows is M, from a merged pull request: the start stays at P.
carried() {
  pushed
  pulls "${C}"
  jq -n --arg c "${C}" --arg m "${M}" --argjson f "$(files package-lock.json)" \
    '{status: "ahead", total_commits: 1, files: $f, commits: [{sha: $m, parents: [{sha: $c}]}]}' |
    put "compare/${C}...${M}.json"
}

carried
BEFORE="${C}" push
assert "the red of a direct push carries to the next push" red_with "pushed without a pull request"
assert "the message names the start" summary "commits since ${P}"
assert "the commits from the start are asked for" called "compare/${P}...${M}"
assert "an older commit is waited for a shorter time" test "$(grep -c '^sleep' "${TMP}/run/calls")" -eq 5

carried
BEFORE="${C}" push
pushed
push
assert "once its own commits are covered it is green" green
assert "and it says from where" summary "Every commit since ${P}"

direct
push
assert "a commit of this push is waited for the whole time" test "$(grep -c '^sleep' "${TMP}/run/calls")" -eq 29

carried
runs "${M}" "$(run 3 success 2)"
BEFORE="${C}" push
assert "GitGuardian's success for all commits since the start clears it" green

carried
runs "${M}" "$(run 3 success 1)"
BEFORE="${C}" push
assert "a success for the commits of this push alone does not" red

carried
from "${C}" true
BEFORE="${C}" push
assert "a start after the direct push, where the job passed since, is green" green

section "what is compared with is that start too"

carried
baseline "${P}"
baseline "${M}" "${KEY}"
results "$(finding high CVE-1)" ''
BEFORE="${C}" push
assert "a baseline entry is proven against the start, not the commit before" red_with "without proof"
assert "and the files of that commit are read" called "contents/.github/security-baseline.json?ref=${P}"
assert "not those of the commit before the push" not_called "?ref=${C}"

section "no earlier push passed"

pushed
from "${P}" false
runs "${M}"
push
assert "merged pull requests alone do not pass then" red_with "pushed without a pull request"
assert "the message says why" summary "No earlier push passed this job"
assert "and from where GitGuardian has to scan" summary "commits since ${P}"
assert "without asking about pull requests" not_called "/pulls"
assert "and without waiting for what cannot come" not_called "sleep"

pushed
from "${P}" false
runs "${M}" "$(run 3 success 2)"
push
assert "GitGuardian's own success for the commit passes" green

pushed
from "${P}" false
runs "${M}" "$(run 3 success 1)"
push
assert "not when it scanned too few commits" red

pushed
from "${P}" false
runs "${M}" "$(run 3 '' 2 in_progress)"
push
assert "a result that is still coming is waited for" test "$(grep -c '^sleep' "${TMP}/run/calls")" -eq 29
assert "and is red when it does not come" red

pushed
from '' false
push
assert "with no start at all it is red" red_with "pushed without a pull request"

pushed
from "${P}" false
echo first=true >>"${RES}/push-start"
runs "${M}" "$(run 3 success 2)"
push
assert "from the first commit, GitGuardian's success for the rest is green" green
assert "and the report says that the first commit is not checked" summary "cannot be part of a pull request"

pushed
from "${P}" false
echo first=true >>"${RES}/push-start"
runs "${M}"
push
assert "so does a red report" summary "cannot be part of a pull request"

pushed
from "${P}" false
runs "${M}" "$(run 3 success 2)"
push
assert "it is not said of another start" no_summary "cannot be part of a pull request"

section "warnings of the scan"

pushed
echo "something of the base was not read" >"${RES}/warnings"
push
assert "a warning of the scan is named in the report" summary "something of the base was not read"
assert "and turns nothing red" green

section "a start that cannot be told"

pushed
from '' false "where this push is judged from cannot be told: actions: read is missing"
push
assert "a start that the scan could not tell is red" red
assert "and the report says why" summary "actions: read is missing"
assert "and no pull request can stand in" not_called "/pulls"

pushed
from "${P}" true "something went wrong"
push
assert "an error is red even with a start" red
assert "and is named" summary "something went wrong"

pushed
rm "${RES}/push-start"
push
assert "a scan that says nothing about the start is red" red
assert "and the report says so" summary "did not say where this push is judged from"

pushed
from 'not-a-commit' true
push
assert "a start that is no commit is not used" red
assert "there is nothing to compare with then" summary "what the change is compared with cannot be determined"

pushed
rm "${API}/compare/${P}...${M}.json"
BEFORE="${C}" push
assert "commits since the start that cannot be listed are red" red

section "force-push and many commits"

pushed
jq -n '{status: "diverged", total_commits: 2, files: [], commits: []}' | put "compare/${C}...${M}.json"
BEFORE="${C}" push
assert "a force-push stays red, also with every commit covered" red_with "pushed without a pull request"
assert "and says what it was" summary "created or rewrote the branch"

carried
jq -n --arg m "${M}" --arg c "${C}" --argjson f "$(files package-lock.json)" \
  '{status: "ahead", total_commits: 400, files: $f, commits: [{sha: $m, parents: [{sha: $c}]}]}' |
  put "compare/${P}...${M}.json"
BEFORE="${C}" push
assert "more commits since the last pass than GitHub lists are red" red
runs "${M}" "$(run 3 success 400)"
BEFORE="${C}" push
assert "until GitGuardian has scanned them all" green

section "the newest GitGuardian result of a commit counts"

# A re-run of an old check run ends as neutral.
direct
runs "${M}" "$(run 3 failure)" "$(run 8 neutral)"
push
assert "a neutral re-run after a failure is red" red_with "GitGuardian did not report success"

direct
runs "${M}" "$(run 8 neutral)" "$(run 9 success 2)" "$(run 3 failure)"
push
assert "a later success, as of a temporary pull request, clears both" green

direct
runs "${M}" "$(run 3 success 2)" "$(run 8 neutral)"
push
assert "a neutral result after a success is red" red

pushed
runs "${H}" "$(run 3 failure)" "$(run 8 neutral)"
push
assert "the head of a merged pull request with a neutral newest result is red" red_with "GitGuardian did not report success"

carried
runs "${H}" "$(run 3 failure)"
runs "${M}" "$(run 9 success 2)"
BEFORE="${C}" push
assert "a success for all commits since the start clears a failed pull request too" green

# --- order, escaping and size ---------------------------------------------

section "order, escaping and size"

A="$(finding high CVE-7 b/package-lock.json left 1 'Seven')"
Z="$(finding medium CVE-8 a/package-lock.json right 1 'Eight')"
fresh
results "${A}
${Z}
${HIGH}" "${HIGH}"
accept "${M}" "$(entry CVE-7 b/package-lock.json)" "$(entry CVE-404)"
baseline "${M}" "${KEY}"
report
cp "${TMP}/run/summary" "${TMP}/first-summary"
cp "${TEXT}" "${TMP}/first-comment"
first="$(last)"
fresh
results "${HIGH}
${Z}
${A}" "${HIGH}"
accept "${M}" "$(entry CVE-404)" "$(entry CVE-7 b/package-lock.json)"
baseline "${M}" "${KEY}"
report
assert "shuffled input gives the same summary byte for byte" cmp -s "${TMP}/first-summary" "${TMP}/run/summary"
assert "and the same comment" cmp -s "${TMP}/first-comment" "${TEXT}"
assert "and the same verdict" test "$(last)" = "${first}"

columns() {
  grep -F -- "$1" "${TMP}/run/summary" | head -n 1 | sed 's/\\.//g' | tr -cd '|' | wc -c | tr -d ' '
}
outside_commands() {
  awk -v word="$1" '
    /^::stop-commands::/ { token = "::" substr($0, 18) "::"; inside = 1; next }
    inside && $0 == token { inside = 0; next }
    !inside && index($0, word) { found = 1 }
    END { exit found }' <<<"${log}"
}
HOSTILE="$(printf 'a | b ` <img src=x> @octocat www.example.com\n::error::boom')"
fresh
results "$(finding high CVE-1 'x|y/package-lock.json' lodash 1 "${HOSTILE}")" ''
report
assert "a hostile title does not change the table" test "$(columns '| high | CVE-1')" -eq 7
assert "it carries no HTML" no_summary "<img"
assert "it mentions nobody" no_summary "@octocat"
assert "it starts no workflow command" outside_commands boom
assert "no line of the log starts with its command" test -z "$(grep '^::error::boom' <<<"${log}")"

fresh
results '' '' '.head.findings = [range(4000) | {rule: "CVE-\(1000 + .)", also: [], path: "package-lock.json",
  package: "p\(.)", severity: "high", title: ("long " * 30), line: 1,
  key: "package-lock.json|p\(.)|CVE-\(1000 + .)", count: 1}]'
report
assert "many findings keep their verdict" red
assert "the summary stays within its limit" test "$(wc -c <"${TMP}/run/summary")" -lt 1000000
assert "the comment stays within its limit" test "$(wc -c <"${TEXT}")" -lt 65000
assert "the summary says how many are left out" grep -q -E '[0-9]+ more are left out' "${TMP}/run/summary"
assert "the comment says it too" grep -q -E '[0-9]+ more are left out' "${TEXT}"
assert "the log still lists the last one" logged CVE-4999

# --- the comment ----------------------------------------------------------

section "the text of the comment"

fresh
report
assert "a pull request hands the text of the comment over" test -s "${TEXT}"
assert "it starts with its marker" test "$(head -n 1 "${TEXT}")" = "<!-- security-report -->"
assert "nothing is written to the pull request" test ! -e "${API}/written"
assert "and its comments are not asked for" not_called "issues/"
assert "the baseline candidate is handed over" grep -q '^candidate=' "${TMP}/run/output"

fresh
results "${HIGH}" ''
report
assert "a red verdict hands the text over too" commented CVE-1

pushed
push
assert "a push hands no text over" test ! -e "${TEXT}"

fresh
schedule
assert "nor does a scheduled run" test ! -e "${TEXT}"

# --- files from other jobs ------------------------------------------------

NOT_THE_DIGEST="the artifact security-xcode does not have the digest that the job xcode handed over"
SMUGGLED='.covers = "SMUGGLED-COVERS" | .errors = ["SMUGGLED-ERROR"]'
# nothing_smuggled: nothing of the content of the artifact is shown.
nothing_smuggled() {
  no_summary SMUGGLED && ! logged SMUGGLED && ! commented SMUGGLED
}
# analyzer SEVERITY: one finding of the analyzer, as a filter for artifact.
analyzer() {
  echo ".head.findings = [{rule: \"core.NullDereference\", also: [], path: \"App.m\", package: \"\",
    severity: \"$1\", title: \"T\", line: 1, key: \"core.NullDereference|App.m|h\", count: 1}]"
}

section "only this job's results without a name of an artifact"

fresh
results "${HIGH}" ''
artifact security-scan trivy '.compare = "base" | .base = {examined: [], findings: []}'
artifact security-report trivy
artifact security-xcode xcode-analyzer
report
assert "clean artifacts of the run change nothing about a new finding" red_with CVE-1
assert "the new finding stays new" row 1 0 0
assert "and no artifact was asked for" not_called "actions/"

section "a file from another job"

fresh
artifact security-xcode xcode-analyzer "$(analyzer high)"
NEEDS="$(handed security-xcode)" NAMES=security-xcode report
assert "a file with the digest of the output is read" red_with core.NullDereference
assert "it is fetched by its id" called "actions/artifacts/1/zip"
assert "and not by gh run" not_called "gh run"

fresh
artifact security-xcode xcode-analyzer "${SMUGGLED}"
NEEDS="$(handed security-xcode "$(printf '0%.0s' {1..64})")" NAMES=security-xcode report
assert "another digest is red" red
assert "and the artifact and the job are named" summary "${NOT_THE_DIGEST}"
assert "and nothing of its content is shown" nothing_smuggled

fresh
artifact security-xcode xcode-analyzer
old="${DIGEST}"
artifact security-xcode xcode-analyzer "${SMUGGLED}"
NEEDS="$(handed security-xcode "${old}")" NAMES=security-xcode report
assert "an artifact that replaced the one of the job is red" red
assert "and is not read" nothing_smuggled

fresh
artifact security-xcode xcode-analyzer "${SMUGGLED}"
NEEDS='{"xcode":{"result":"success","outputs":{}}}' NAMES=security-xcode report
assert "no job with the output is red" red
assert "no job with the output: the artifact is named" summary "handed over a digest for the artifact security-xcode"
assert "no job with the output: nothing is shown" nothing_smuggled

fresh
artifact security-xcode xcode-analyzer "${SMUGGLED}"
NEEDS="$(jq -cn --argjson a "$(handed security-xcode)" --argjson b "$(handed security-xcode "${DIGEST}" forge)" '$a + $b')" \
  NAMES=security-xcode report
assert "two jobs with the output are red" red
assert "two jobs: the artifact is named" summary "more than one needed job handed over a digest for the artifact security-xcode"
assert "two jobs: nothing is shown" nothing_smuggled

for given in '' 'abc' "sha256:$(printf '0%.0s' {1..64})"; do
  fresh
  artifact security-xcode xcode-analyzer "${SMUGGLED}"
  NEEDS="$(handed security-xcode "${given}")" NAMES=security-xcode report
  assert "an output that is no digest is red: '${given:0:10}'" red
  assert "no digest, the artifact is named: '${given:0:10}'" \
    summary "did not hand over a SHA-256 digest for the artifact security-xcode"
  assert "no digest, nothing is shown: '${given:0:10}'" nothing_smuggled
done

fresh
artifact security-xcode xcode-analyzer "${SMUGGLED}"
NEEDS="$(handed security-xcode "$(printf '0%.0s' {1..64})" |
  jq -c '.changes = {result: "success", outputs: {build: "false"}}')" NAMES='security-xcode:build' report
assert "present although changes wrote false: the digest still decides" red
assert "present although changes wrote false: nothing is shown" nothing_smuggled

for broken in 'not json' '[]' '{"xcode":{}}'; do
  fresh
  artifact security-xcode xcode-analyzer
  NEEDS="${broken}" NAMES=security-xcode report
  assert "needs that cannot be read is red with an artifact: '${broken}'" red_with "problems"
done

for kind in outside root link large; do
  fresh
  strange security-xcode "${kind}"
  NEEDS="$(handed security-xcode)" NAMES=security-xcode report
  assert "a zip is refused: ${kind}" summary "the artifact security-xcode cannot be unpacked safely"
  assert "and the run is red: ${kind}" red
  assert "and nothing is written outside: ${kind}" test -z "$(find "${TMP}/run/temp" -name outside.json)"
done

section "what a result from another job may say"

MAY="the artifact security-xcode may only hand over a result of the scanner xcode-analyzer"

fresh
results "${HIGH}" ''
artifact security-xcode trivy ".compare = \"base\" | .base = {examined: [], findings: [${HIGH}]}"
NEEDS="$(handed security-xcode)" NAMES=security-xcode report
assert "a result that names another scanner is refused" summary "${MAY}"
assert "a finding it lists under base leaves a new finding of this job red" red_with CVE-1
assert "a finding it lists under base leaves it new" row 1 0 0

fresh
results "${HIGH}" ''
artifact security-xcode trivy ".head.findings = [] | .base = {examined: [], findings: [${HIGH}]}"
NEEDS="$(handed security-xcode)" NAMES=security-xcode report
assert "nor when it says that it compares with the baseline" red_with CVE-1

fresh
artifact security-xcode xcode-analyzer '.base = {examined: [], findings: []}'
NEEDS="$(handed security-xcode)" NAMES=security-xcode report
assert "a base that is not null is refused" summary "${MAY}"
assert "a base that is not null is red" red

fresh
artifact security-xcode xcode-analyzer '.compare = "base"'
NEEDS="$(handed security-xcode)" NAMES=security-xcode report
assert "compare base is refused" summary "${MAY}"
assert "compare base is red" red

fresh
results '' '' '.scanner = "xcode-analyzer"'
artifact security-xcode xcode-analyzer "${SMUGGLED}"
NEEDS="$(handed security-xcode)" NAMES=security-xcode report
assert "a scanner that is also on disk is refused" \
  summary "the artifact security-xcode holds a result of a scanner that ran in this job"
assert "a scanner that is also on disk is red" red
assert "and nothing of it is merged" nothing_smuggled

fresh
artifact security-maven trivy "${SMUGGLED}"
NEEDS="$(handed security-maven)" NAMES=security-maven report
assert "another name than the known ones is refused" \
  summary "the artifact security-maven is not one that may hand over a result"
assert "another name is red" red
assert "and nothing of it is shown" nothing_smuggled

fresh
artifact security-xcode xcode-analyzer "$(analyzer high)"
NEEDS="$(handed security-xcode)" NAMES=security-xcode report
assert "a high analyzer finding that is not in the baseline is red" red_with core.NullDereference
assert "and counted as new" grep -q -E '^\| xcode-analyzer: .*\| 1 \| 0 \| 0 \|$' "${TMP}/run/summary"

fresh
artifact security-xcode xcode-analyzer '.head.examined += [{path: "x", count: 9, unit: "packages"}]'
NEEDS="$(handed security-xcode)" NAMES=security-xcode report
assert "it adds nothing to the number of dependency manifests" summary "Dependency manifests: 1"

section "the line about the analyzer"

LINE="made in the job that builds the change"
RUNS="run, or decide what runs, while the analyzer works"
# changes FILE...: the files that the pull request changes.
changes() {
  jq -n --argjson f "$(files "$@")" '{status: "ahead", total_commits: 1, files: $f}' |
    put "compare/${B}...${M}.json"
}
# with_analyzer: a run that reads a result of the analyzer.
with_analyzer() {
  artifact security-xcode xcode-analyzer
  NEEDS="$(handed security-xcode)" NAMES=security-xcode report
}

fresh
with_analyzer
assert "a result of the analyzer comes with the line" summary "${LINE}"
assert "the line is in the comment" commented "${LINE}"
assert "without such files none is named" no_summary "${RUNS}"

fresh
changes A.xcodeproj/project.pbxproj B.xcscheme C.xcconfig tools/run.sh ios/Podfile .github/ci.yml App.m NOTES.md Podfile.lock
with_analyzer
for file in A.xcodeproj/project.pbxproj B.xcscheme C.xcconfig tools/run.sh ios/Podfile .github/ci.yml; do
  assert "the line names ${file}" line_with "${RUNS}" "${file}"
done
for file in App.m NOTES.md Podfile.lock; do
  assert "the line does not name ${file}" test -z "$(grep -F -- "${RUNS}" "${TMP}/run/summary" | grep -F -- "${file}")"
done

fresh
jq -n --argjson f "$(jq -n '[range(300) | {filename: "f\(.)"}]')" \
  '{status: "ahead", total_commits: 1, files: $f}' | put "compare/${B}...${M}.json"
with_analyzer
assert "a list of changed files that is cut off is said" summary "list of changed files is cut off"

fresh
changes 'a @octocat <img>.sh'
with_analyzer
assert "a file name in the line is escaped: no mention" no_summary "@octocat"
assert "a file name in the line is escaped: no HTML" no_summary "<img"
assert "and the file is named" summary "${RUNS}"

fresh
artifact security-xcode xcode-analyzer
NEEDS="$(handed security-xcode)" NAMES=security-xcode schedule
assert "a scheduled run has the line" summary "${LINE}"
assert "and says nothing about changed files" no_summary "changed files"

fresh
changes tools/run.sh
report
assert "without a result from another job there is no line" no_summary "${LINE}"
assert "and no file is named" no_summary "${RUNS}"

fresh
changes tools/run.sh
artifact security-xcode xcode-analyzer
NEEDS="$(handed security-xcode "$(printf '0%.0s' {1..64})")" NAMES=security-xcode report
assert "a result that is refused brings no line" no_summary "${LINE}"

# --- CodeQL ---------------------------------------------------------------

section "CodeQL"

PR_REF=refs_pull_7_merge
MAIN_REF=refs_heads_main
JS=javascript-typescript
RULE=js/command-line-injection

# analysis ID LANGUAGE COMMIT [ERROR]: one entry of the list of analyses.
analysis() {
  jq -cn --argjson id "$1" --arg l "$2" --arg c "$3" --arg e "${4-}" \
    '{id: $id, category: ("/language:" + $l), commit_sha: $c, error: $e,
      created_at: "2026-12-27T00:00:00Z", tool: {name: "CodeQL"}}'
}
# analyses REF ENTRY...: GitHub has the SARIF of every analysis, empty here
# unless a test writes another.
analyses() {
  local ref="$1" id
  shift
  printf '%s\n' "$@" | jq -cs . | put "scanning/analyses/${ref}.json"
  for id in $(printf '%s\n' "$@" | jq -r .id); do
    [ -f "${API}/scanning/sarif/${id}.json" ] ||
      echo '{"runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": []}]}' |
      put "scanning/sarif/${id}.json"
  done
}
# alert NUMBER SECURITY LEVEL [PATH] [LANGUAGE] [STATE]: one alert. SECURITY is
# empty for a rule without a security severity.
alert() {
  jq -cn --argjson n "$1" --arg s "$2" --arg l "$3" --arg p "${4:-src/a.ts}" \
    --arg c "${5:-${JS}}" --arg st "${6:-open}" --arg r "${RULE}" \
    '{number: $n, state: $st, tool: {name: "CodeQL"},
      rule: {id: $r, security_severity_level: (if $s == "" then null else $s end),
        severity: $l, description: "Uncontrolled command line"},
      most_recent_instance: {category: ("/language:" + $c), state: "open",
        location: {path: $p, start_line: 5}}}'
}
# alerts REF STATE ALERT...
alerts() {
  local ref="$1" state="$2"
  shift 2
  printf '%s\n' "$@" | jq -cs . | put "scanning/alerts/${ref}.${state}.json"
}
# one ALERT: what GitHub answers when it is asked by its number.
one() {
  put "scanning/alert/$(jq -r .number <<<"$1").json" <<<"$1"
}
# extracted ID [ID-OF-THE-LIST [FILE...]]: the SARIF of an analysis.
extracted() {
  local id="$1" list="${2-}"
  shift
  [ $# -eq 0 ] || shift
  jq -n --arg list "${list}" '
    {runs: [{tool: {driver: {name: "CodeQL"}}, results: [],
      invocations: [{toolExecutionNotifications:
        (if $list == "" then [] else
          [$ARGS.positional[] | {descriptor: {id: $list},
            locations: [{physicalLocation: {artifactLocation: {uri: .}}}]}]
        end)}]}]}' --args "$@" | put "scanning/sarif/${id}.json"
}
# numbers COMMIT LIST: a baseline that holds these CodeQL alert numbers.
numbers() {
  jq -n --argjson c "$2" '{schema: 1, created: "2026-12-01", findings: {trivy: []}, codeql: $c}' |
    put "contents/$1/.github/security-baseline.json"
}
# tracked FILE...: the files of the checkout.
tracked() {
  local file
  git init -q "${TMP}/run/checkout"
  for file in "$@"; do
    mkdir -p "$(dirname "${TMP}/run/checkout/${file}")"
    echo x >"${TMP}/run/checkout/${file}"
  done
  git -C "${TMP}/run/checkout" add -A
}
# codeql: a pull request whose one language has an analysis of the commit and no
# alert. The base has no analysis.
codeql() {
  fresh
  tracked src/a.ts src/b.js training/x.py .github/workflows/ci.yml README.md
  analyses "${PR_REF}" "$(analysis 11 "${JS}" "${M}")"
  extracted 11
}
# scanned [VAR=VALUE]: a run with CodeQL.
scanned() {
  LANGUAGES="${LANGUAGES-${JS}}" report
}
codeql_row() {
  grep -q -E "^\| codeql: .*\| $1 \| $2 \| $3 \|\$" "${TMP}/run/summary"
}

codeql
alerts "${PR_REF}" open "$(alert 1 high error)"
scanned
assert "a new alert with a high security severity is red" red_with "${RULE}"
assert "it is counted as new" codeql_row 1 0 0
assert "it names the file and the line" line_with "| high | ${RULE}" "src/a.ts:5" "| yes |"
assert "a line to accept it is offered with rule and path" summary "{\"id\": \"${RULE}\", \"path\": \"src/a.ts\""
assert "the table says that CodeQL reports on changed code only" summary "on a pull request only what the change touches"

codeql
alerts "${PR_REF}" open "$(alert 1 critical warning)"
scanned
assert "critical is red too" red_with "${RULE}"

codeql
alerts "${PR_REF}" open "$(alert 1 medium error)"
scanned
assert "a medium security severity is listed and green, also with the level error" green
assert "and counted" codeql_row 1 0 0
assert "as one that does not block" line_with "| medium | ${RULE}" "| no |"

codeql
alerts "${PR_REF}" open "$(alert 1 '' error)"
scanned
assert "no security severity and the level error is red" red_with "${RULE}"

codeql
alerts "${PR_REF}" open "$(alert 1 '' warning)" "$(alert 2 '' note src/b.js)"
scanned
assert "no security severity and a lower level is listed and green" green
assert "both are counted" codeql_row 2 0 0

codeql
alerts "${PR_REF}" open "$(alert 1 high error)"
numbers "${M}" '[1]'
numbers "${B}" '[1]'
scanned
assert "an alert in the baseline is green" green
assert "and existing" codeql_row 0 0 1

codeql
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${PR_REF}" open "$(alert 1 high error)"
alerts "${MAIN_REF}" open "$(alert 1 high error)"
scanned
assert "an alert that is open on the base branch is existing" codeql_row 0 0 1
assert "and green" green

codeql
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${PR_REF}" open "$(alert 2 high error)"
alerts "${MAIN_REF}" open "$(alert 1 high error)"
scanned
assert "an alert that the base branch does not have is new" red_with "${RULE}"

codeql
alerts "${PR_REF}" open "$(alert 1 high error)"
accept "${M}" "$(entry "${RULE}" src/a.ts)"
scanned
assert "an alert accepted by rule and path is accepted" codeql_row 0 1 0
assert "and green" green

codeql
alerts "${PR_REF}" open "$(alert 1 high error)"
numbers "${M}" '[1]'
numbers "${B}" '[1]'
accept "${M}" "$(entry "${RULE}" src/a.ts 'Not reachable' 2026-12-01)"
scanned
assert "an expired entry turns it red, also when the baseline has it" red_with "accept entries have expired"

codeql
alerts "${PR_REF}" open "$(alert 1 high error)"
accept "${M}" "$(entry "${RULE}" src/other.ts)"
scanned
assert "an entry for another path does not accept it" red_with "${RULE}"

codeql
alerts "${PR_REF}" dismissed "$(alert 1 high error src/a.ts "${JS}" dismissed)"
scanned
assert "an alert dismissed in GitHub's interface is still judged as open" red_with "${RULE}"
assert "it is new" codeql_row 1 0 0

# The numbers that the change adds to the baseline.
codeql
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${MAIN_REF}" open "$(alert 7 high error)"
one "$(alert 7 high error)"
numbers "${M}" '[7]'
scanned
assert "a number added for an alert that is open on the base branch is right" green

codeql
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
one "$(alert 7 high error src/untouched.ts)"
numbers "${M}" '[7]'
scanned
assert "a number added for an alert that an analysed base does not have is red" \
  red_with "the baseline adds 1 entries without proof"
assert "and the number is named" summary 'the baseline adds 7 \(codeql\)'

codeql
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${MAIN_REF}" dismissed "$(alert 7 high error src/a.ts "${JS}" dismissed)"
one "$(alert 7 high error)"
numbers "${M}" '[7]'
scanned
assert "an alert dismissed on the base branch is one that the base has" green

codeql
one "$(alert 7 high error src/untouched.ts)"
numbers "${M}" '[7]'
scanned
assert "while the base has no analysis, a number for a file the change does not touch is right" green
assert "the alert is asked for by its number" called "code-scanning/alerts/7"

codeql
one "$(alert 7 high error package-lock.json)"
numbers "${M}" '[7]'
scanned
assert "while the base has no analysis, a number for a touched file is red" summary 'the baseline adds 7 \(codeql\)'
assert "it turns the run red" red

codeql
analyses "${MAIN_REF}" "$(analysis 90 python "${B}")"
one "$(alert 7 high error src/untouched.ts)"
numbers "${M}" '[7]'
scanned
assert "a base with no analysis of that language has no analysis for this purpose" green

codeql
numbers "${M}" '[7]'
scanned
assert "a number that cannot be read is red" summary 'the baseline adds 7 \(codeql\)'
assert "it turns the run red as well" red

codeql
one "$(alert 7 high error src/untouched.ts | jq '.tool.name = "Semgrep"')"
numbers "${M}" '[7]'
scanned
assert "a number of an alert of another tool is red" summary 'the baseline adds 7 \(codeql\)'

codeql
one "$(alert 7 high error src/untouched.ts)"
jq -n --argjson f "$(jq -n '[range(300) | {filename: "f\(.)"}]')" \
  '{status: "ahead", total_commits: 1, files: $f}' | put "compare/${B}...${M}.json"
numbers "${M}" '[7]'
scanned
assert "with a list of changed files that is cut off, the number is not proven" summary 'the baseline adds 7 \(codeql\)'

# pushed_codeql: a push to main whose commit has an analysis.
pushed_codeql() {
  pushed
  tracked src/a.ts
  analyses "${MAIN_REF}" "$(analysis 11 "${JS}" "${M}")"
  extracted 11
  numbers "${M}" '[7]'
  one "$(alert 7 high error "$1")"
  alerts "${MAIN_REF}" open "$(alert 7 high error "$1")"
}
pushed_codeql src/a.ts
REF=refs/heads/main LANGUAGES="${JS}" push
assert "on a push, a number added for an open alert of an untouched file is right" green
pushed_codeql package-lock.json
REF=refs/heads/main LANGUAGES="${JS}" push
assert "on a push, a number added for a touched file is red" summary 'the baseline adds 7 \(codeql\)'

codeql
alerts "${PR_REF}" open "$(alert 1 high error)"
numbers "${M}" '[]'
numbers "${B}" '[1]'
scanned
assert "a number that the change removes still counts until it is merged" green
assert "and the removal is listed" summary "removed: codeql: 1"

# An alert's number is not the same on every ref, so a finding is also known by
# its rule, its path and GitHub's fingerprint of the line.
# found NUMBER FINGERPRINT [PATH]: one result, as the SARIF of an analysis has it.
found() {
  jq -cn --argjson n "$1" --arg f "$2" --arg p "${3:-src/a.ts}" --arg r "${RULE}" \
    '{ruleId: $r, locations: [{physicalLocation: {artifactLocation: {uri: $p}, region: {startLine: 5}}}],
      partialFingerprints: (if $f == "" then {} else {primaryLocationLineHash: $f} end),
      properties: {"github/alertNumber": $n}}'
}
# results_in ID RESULT...: the SARIF of an analysis.
results_in() {
  local id="$1"
  shift
  printf '%s\n' "$@" | jq -s '{runs: [{tool: {driver: {name: "CodeQL"}}, results: .}]}' |
    put "scanning/sarif/${id}.json"
}
# seen_on ALERT REF COMMIT: the alert with the place where GitHub last saw it.
seen_on() {
  jq -c --arg r "$2" --arg c "$3" \
    '.most_recent_instance += {ref: $r, commit_sha: $c}' <<<"$1"
}
# other_number: a pull request on which the alert of the base has another number.
# FINGERPRINT and PATH are those of the alert of the pull request.
other_number() {
  codeql
  alerts "${PR_REF}" open "$(alert 6 high error "${2:-src/a.ts}")"
  results_in 11 "$(found 6 "$1" "${2:-src/a.ts}")"
}

other_number abc:1
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${MAIN_REF}" open "$(alert 1 high error)"
results_in 90 "$(found 1 abc:1)"
scanned
assert "the same rule, path and fingerprint on the base is existing, whatever the number" codeql_row 0 0 1
assert "and green" green

other_number def:1
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${MAIN_REF}" open "$(alert 1 high error)"
results_in 90 "$(found 1 abc:1)"
scanned
assert "another fingerprint is a new alert" red_with "${RULE}"

other_number abc:1 src/b.js
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${MAIN_REF}" open "$(alert 1 high error)"
results_in 90 "$(found 1 abc:1)"
scanned
assert "the same fingerprint in another file is a new alert" red_with "${RULE}"

other_number ''
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${MAIN_REF}" open "$(alert 1 high error)"
results_in 90 "$(found 1 '')"
scanned
assert "without a fingerprint only the number counts" red_with "CodeQL alert 6"

other_number abc:1
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
rm -f "${API}/scanning/sarif/90.json"
scanned
assert "an analysis of the base that cannot be read is red" \
  summary "the CodeQL analyses of the base branch cannot be read"

# The baseline holds numbers, so what each stands for is read where GitHub last
# saw it. Here that is a branch that is neither side of the run.
# baselined: a number of the baseline, seen on another branch.
baselined() {
  numbers "${M}" '[1]'
  numbers "${B}" '[1]'
  one "$(seen_on "$(alert 1 high error)" refs/heads/old "${S}")"
  analyses refs_heads_old "$(analysis 80 "${JS}" "${S}")"
  results_in 80 "$(found 1 abc:1)"
}
other_number abc:1
baselined
scanned
assert "an alert that the baseline holds under another number is existing" codeql_row 0 0 1
assert "and green" green

other_number def:1
baselined
scanned
assert "a changed line is not the alert of the baseline" red_with "${RULE}"

# main_run: a run of main, where the alert of the baseline has a new number.
main_run() {
  fresh
  tracked src/a.ts
  analyses "${MAIN_REF}" "$(analysis 11 "${JS}" "${M}")"
  alerts "${MAIN_REF}" open "$(alert 7 high error)"
  results_in 11 "$(found 7 abc:1)"
  baselined
}
main_run
REF=refs/heads/main LANGUAGES="${JS}" schedule
assert "the weekly run knows the alert of the baseline under its new number" green
assert "as existing" codeql_row 0 0 1

main_run
rm "${API}/scanning/sarif/80.json"
REF=refs/heads/main LANGUAGES="${JS}" schedule
assert "when what a number stands for cannot be read, the alert counts as new" red_with "CodeQL alert 7"

# A number that the change adds, for a finding that the base has under another.
codeql
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${MAIN_REF}" open "$(alert 1 high error)"
results_in 90 "$(found 1 abc:1)"
one "$(seen_on "$(alert 6 high error)" refs/heads/old "${S}")"
analyses refs_heads_old "$(analysis 80 "${JS}" "${S}")"
results_in 80 "$(found 6 abc:1)"
numbers "${M}" '[6]'
scanned
assert "a number added for a finding that the base has under another number is right" green

# What must be there for the verdict.
codeql
analyses "${PR_REF}" "$(analysis 11 "${JS}" "${B}")"
scanned
assert "no analysis of the exact commit is red" red
assert "the language is named" summary "CodeQL has no finished analysis of this commit for ${JS}"
assert "it waits for an analysis that is not there yet" called "sleep"

codeql
rm "${API}/scanning/analyses/${PR_REF}.json"
scanned
assert "a ref that was never analysed is red" summary "CodeQL has no finished analysis of this commit for ${JS}"

codeql
LANGUAGES="${JS} python" scanned
assert "one language of two without an analysis is red" \
  summary "CodeQL has no finished analysis of this commit for python"
assert "and only that one is named" no_summary "analysis of this commit for ${JS}"

codeql
analyses "${PR_REF}" "$(analysis 11 "${JS}" "${M}" 'out of memory')"
scanned
assert "an analysis with an error is red" summary "the CodeQL analysis of ${JS} ended with an error"
assert "it is red" red

codeql
printf '' | put "scanning/analyses/${PR_REF}.fails"
scanned
assert "a list of analyses that cannot be read is red" summary "the CodeQL analyses of this run cannot be read"
assert "it is red as well" red

codeql
printf '' | put "scanning/alerts/${PR_REF}.fails"
scanned
assert "alerts that cannot be read are red" summary "the CodeQL alerts of this run cannot be read"

codeql
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
printf '' | put "scanning/alerts/${MAIN_REF}.fails"
scanned
assert "alerts of the base branch that cannot be read are red" \
  summary "the CodeQL alerts of the base branch cannot be read"

codeql
printf '' | put "scanning/analyses/${MAIN_REF}.fails"
scanned
assert "analyses of the base branch that cannot be read are red" \
  summary "the CodeQL analyses of the base branch cannot be read"

codeql
rm "${API}/scanning/sarif/11.json"
scanned
assert "an analysis that cannot be read is red" summary "the CodeQL analysis of ${JS} cannot be read"

codeql
LANGUAGES=cobol scanned
assert "a language that is not known is red" summary "codeql-languages holds a name that is not a CodeQL language"

codeql
analyses "${PR_REF}" "$(analysis 11 go "${M}")"
LANGUAGES=go scanned
assert "a language with no file is red" summary "CodeQL read no go file"
assert "a run with such a language is red" red

codeql
alerts "${PR_REF}" open "$(alert 1 medium warning)"
printf '%s\n' "$(alert 2 high error src/b.js)" | jq -cs . | put "scanning/alerts/${PR_REF}.open.page2.json"
scanned
assert "more than one page of alerts: all are read" codeql_row 2 0 0
assert "and the one of the second page turns the run red" red_with "${RULE}"

# The number of files.
codeql
extracted 11 js/diagnostics/successfully-extracted-files src/a.ts src/b.js src/c.js src/a.ts
scanned
assert "the number of files comes from the analysis when GitHub returns it" summary "${JS}: 3 files"
assert "and the report says so" summary "as CodeQL says it read them"

codeql
scanned
assert "else the tracked files of the language are counted" summary "${JS}: 2 tracked files"
assert "and the report says so" summary "tracked files; GitHub does not say how many CodeQL read"

codeql
analyses "${PR_REF}" "$(analysis 11 "${JS}" "${M}")" "$(analysis 12 actions "${M}")" \
  "$(analysis 13 python "${M}")"
extracted 12
extracted 13
LANGUAGES="${JS} python actions" scanned
assert "each language has its own count" line_with "| codeql:" "${JS}: 2 tracked files" \
  "python: 1 tracked files" "actions: 1 tracked files"
assert "the log states them" logged "examined python: 1 tracked files"
assert "a run with three analysed languages and no alert is green" green

# What may not speak for CodeQL.
codeql
alerts "${PR_REF}" open "$(alert 1 high error)"
printf '1 security-codeql-%s\n' "${JS}" >"${API}/uploads"
scanned
assert "an artifact security-codeql-<language> in the run has no effect" red_with "${RULE}"
assert "it is not fetched" not_called "actions/artifacts"

codeql
results '' '' '.scanner = "codeql"'
scanned
assert "a result file that names itself codeql is refused" summary "a result file may not speak for CodeQL"

codeql
alerts "${PR_REF}" open "$(alert 5 high error)" "$(alert 3 low note src/b.js)"
scanned
assert "the candidate holds the alert numbers" test \
  "$(jq -c .codeql "$(sed -n 's/^candidate=//p' "${TMP}/run/output")")" = '[3,5]'
assert "and no codeql keys among the findings" test \
  "$(jq -c '.findings | has("codeql")' "$(sed -n 's/^candidate=//p' "${TMP}/run/output")")" = false

# A run outside a pull request.
# dispatched: a run started by hand on main.
dispatched() {
  fresh
  tracked src/a.ts
  analyses "${MAIN_REF}" "$(analysis 11 "${JS}" "${M}")"
  extracted 11
  alerts "${MAIN_REF}" open "$(alert 1 high error)"
}
dispatched
numbers "${M}" '[1]'
REF=refs/heads/main LANGUAGES="${JS}" schedule workflow_dispatch
assert "a run outside a pull request lists the known alerts and is green" green
assert "as existing" codeql_row 0 0 1
assert "the table does not speak of changed code" no_summary "only what the change touches"
dispatched
REF=refs/heads/main LANGUAGES="${JS}" schedule
assert "an alert that is not in the baseline turns the weekly run red" red_with "${RULE}"

fresh
report
assert "without codeql-languages code scanning is not asked" not_called "code-scanning"
assert "and there is no row for it" no_summary "codeql:"

# --- CodeQL findings that are not new ------------------------------------

section "CodeQL: a finding that is not new is a number only"

# The report of a public repository is for anyone, and GitHub shows code scanning
# results only to people with write access.
KEPT_RULE=js/made-up-kept
KEPT_PATH=lib/made-up-kept.ts
KEPT_WORDS='Made-up words of the kept rule'
KEPT_LINE=8675309

# kept NUMBER [STATE]: an alert whose rule, path, line and title are nowhere else.
kept() {
  alert "$1" high error "${KEPT_PATH}" "${JS}" "${2:-open}" |
    jq -c --arg r "${KEPT_RULE}" --arg t "${KEPT_WORDS}" --argjson l "${KEPT_LINE}" \
      '.rule.id = $r | .rule.description = $t | .most_recent_instance.location.start_line = $l'
}
kept_entry() {
  entry "${KEPT_RULE}" "${KEPT_PATH}" "made-up-kept: ${KEPT_WORDS}" "${1:-2027-01-31}"
}
# kept_out: nothing of that alert is in the summary, the comment, the log or what
# is uploaded. "made-up-kept" is part of its rule id and of its path.
kept_out() {
  local candidate words
  candidate="$(sed -n 's/^candidate=//p' "${TMP}/run/output")"
  test -s "${TMP}/run/summary" || return 1
  for words in made-up-kept "${KEPT_WORDS}" "${KEPT_LINE}"; do
    ! grep -q -F -- "${words}" <<<"${log}" || return 1
    ! grep -q -F -- "${words}" "${TMP}/run/summary" || return 1
    [ ! -f "${TEXT}" ] || ! grep -q -F -- "${words}" "${TEXT}" || return 1
    [ ! -f "${candidate}" ] || ! grep -q -F -- "${words}" "${candidate}" || return 1
  done
}
# numbered N...: the summary and the log name these alerts by number.
numbered() {
  local n
  for n in "$@"; do
    grep -q -E "CodeQL.*alert ${n}([^0-9]|\$)" "${TMP}/run/summary" || return 1
    grep -q -E "codeql alert ${n}([^0-9]|\$)" <<<"${log}" || return 1
  done
}

codeql
alerts "${PR_REF}" open "$(kept 1)"
numbers "${M}" '[1]'
numbers "${B}" '[1]'
scanned
assert "baselined: green" green
assert "baselined: counted as existing" codeql_row 0 0 1
assert "baselined: no rule, file, line or words of it anywhere" kept_out
assert "baselined: named by its number" numbered 1
assert "baselined: the comment names it by number" commented "alert 1"
assert "baselined: the title of the section counts it" summary "### Existing (1)"
assert "baselined: the section does not say there is none" \
  test -z "$(sed -n '/^### Existing/,/^### [A-Z]/p' "${TMP}/run/summary" | grep -x 'None.')"
assert "baselined: the reader is told where to look" summary "Security, Code scanning"

codeql
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
alerts "${PR_REF}" open "$(kept 1)"
alerts "${MAIN_REF}" open "$(kept 1)"
scanned
assert "open on the base branch: existing and green" codeql_row 0 0 1
assert "open on the base branch: kept out" kept_out
assert "open on the base branch: named by number" numbered 1

codeql
alerts "${PR_REF}" open "$(kept 1)"
accept "${M}" "$(kept_entry)"
accept "${B}" "$(kept_entry)"
scanned
assert "accepted: green" green
assert "accepted: counted" codeql_row 0 1 0
assert "accepted: kept out, with the path, the id and the reason of the entry" kept_out
assert "accepted: named by number" numbered 1

codeql
alerts "${PR_REF}" open "$(kept 1)"
accept "${M}" "$(kept_entry)"
scanned
assert "an entry that the change adds: green" green
assert "an entry that the change adds: the row is there without its id, path and reason" kept_out
assert "an entry that the change adds: the row names the alert" line_with "| added |" "CodeQL alert 1" "2027-01-31"

codeql
accept "${M}" "$(kept_entry 2027-02-28)"
accept "${B}" "$(kept_entry)"
scanned
assert "an entry that the change edits: kept out" kept_out
assert "an entry that the change edits: the dates are shown" line_with "| changed |" "2027-01-31" "2027-02-28"

codeql
alerts "${PR_REF}" open "$(kept 1)"
accept "${B}" "$(kept_entry)"
scanned
assert "an entry that the change removes: red" red_with "CodeQL alert 1"
assert "an entry that the change removes: the finding was there before, so it is kept out" kept_out
assert "an entry that the change removes: named by number" numbered 1
assert "an entry that the change removes: no line to accept it is offered" no_summary '{"id":'

codeql
alerts "${PR_REF}" open "$(kept 1)"
accept "${M}" "$(kept_entry 2026-12-01)"
accept "${B}" "$(kept_entry 2026-12-01)"
scanned
assert "an expired entry: red, by number" red_with "accept entries have expired for: CodeQL alert 1"
assert "an expired entry: kept out" kept_out
assert "an expired entry: the day it expired is said" line_with "alert 1" "2026-12-01"

codeql
accept "${M}" "$(kept_entry)"
accept "${B}" "$(kept_entry)"
scanned
assert "an entry that matches nothing: green" green
assert "an entry that matches nothing: kept out" kept_out
assert "an entry that matches nothing: it is still said" summary "accept list entries for CodeQL rules that match no finding of this run: 1"

codeql
accept "${M}" "$(kept_entry | jq -c '.reason = ""')" "$(kept_entry | jq -c '."made-up-kept" = 1')" \
  "$(kept_entry)" "$(kept_entry)"
scanned
assert "invalid entries for a CodeQL rule: red" red
assert "invalid entries for a CodeQL rule: kept out, also a field name of theirs" kept_out
assert "invalid entries for a CodeQL rule: named by their place in the list" summary "entry 1: reason is missing or empty"

# Nothing to compare with, so nothing can be told to be new.
# first_run: a run of main before there is a baseline.
first_run() {
  fresh
  tracked src/a.ts
  analyses "${MAIN_REF}" "$(analysis 11 "${JS}" "${M}")"
  extracted 11
  alerts "${MAIN_REF}" open "$(kept 1)"
}
first_run
rm "${API}/contents/${M}/.github/security-baseline.json"
REF=refs/heads/main LANGUAGES="${JS}" schedule workflow_dispatch
assert "without a baseline: red, by number" red_with "CodeQL alert 1"
assert "without a baseline: kept out" kept_out
assert "without a baseline: counted as new" codeql_row 1 0 0
assert "without a baseline: named by number" numbered 1

pushed
tracked src/a.ts
analyses "${MAIN_REF}" "$(analysis 11 "${JS}" "${M}")"
extracted 11
alerts "${MAIN_REF}" open "$(kept 1)"
rm "${API}/contents/${P}/.github/security-baseline.json"
REF=refs/heads/main LANGUAGES="${JS}" push
assert "a push without a baseline before it: red" red
assert "a push without a baseline before it: kept out" kept_out

codeql
alerts "${PR_REF}" open "$(kept 1)"
numbers "${M}" '[]'
rm "${API}/contents/${B}/.github/security-baseline.json"
scanned
assert "the pull request that brings the scans in, a base without baseline or analysis: red" red
assert "the pull request that brings the scans in: kept out" kept_out

codeql
alerts "${PR_REF}" open "$(kept 1)"
one "$(kept 1)"
numbers "${M}" '[1]'
rm "${API}/contents/${B}/.github/security-baseline.json"
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
scanned
assert "a number that the change adds without proof: red" red_with "the baseline adds 1 entries without proof"
assert "a number that the change adds without proof: what the change's baseline holds is kept out" kept_out

pushed
tracked src/a.ts
analyses "${MAIN_REF}" "$(analysis 11 "${JS}" "${M}")"
extracted 11
alerts "${MAIN_REF}" open "$(kept 7)"
one "$(kept 7)"
numbers "${M}" '[7]'
jq -n --arg p "${KEPT_PATH}" '{status: "ahead", total_commits: 2, files: [{filename: $p}]}' |
  put "compare/${P}...${M}.json"
REF=refs/heads/main LANGUAGES="${JS}" push
assert "a push that adds a number and touches the file: red" summary 'the baseline adds 7 \(codeql\)'
assert "a push that adds a number and touches the file: kept out" kept_out

# The number of the baseline cannot be read, so the alert may be that finding.
main_run
alerts "${MAIN_REF}" open "$(kept 7)"
results_in 11 "$(found 7 abc:1 "${KEPT_PATH}")"
rm "${API}/scanning/sarif/80.json"
REF=refs/heads/main LANGUAGES="${JS}" schedule
assert "what a baselined number stands for cannot be read: red" red_with "CodeQL alert 7"
assert "what a baselined number stands for cannot be read: kept out" kept_out

codeql
alerts "${PR_REF}" open "$(kept 6)"
results_in 11 "$(found 6 '' "${KEPT_PATH}")"
analyses "${MAIN_REF}" "$(analysis 90 "${JS}" "${B}")"
scanned
assert "an alert without a fingerprint may be an old one under another number: kept out" kept_out
assert "and red, by number" red_with "CodeQL alert 6"

codeql
alerts "${PR_REF}" open "$(kept 1)"
printf 'made-up-kept' | put "scanning/analyses/${MAIN_REF}.fails"
scanned
assert "a base that cannot be read: red" red
assert "a base that cannot be read: kept out" kept_out

# What GitHub says when it fails can hold anything.
for broken_call in "analyses/${PR_REF}" "alerts/${PR_REF}" "analyses/${MAIN_REF}" "sarif/11"; do
  codeql
  printf '%s %s:%s' "${KEPT_RULE}" "${KEPT_PATH}" "${KEPT_LINE}" | put "scanning/${broken_call}.fails"
  scanned
  assert "an error of GitHub on ${broken_call%%/*} of ${broken_call#*/} is red" red
  assert "and none of its words are written out" kept_out
  assert "but its status is" logged "HTTP 500"
done
codeql
alerts "${PR_REF}" open "$(kept 1)"
printf '%s %s' "${KEPT_RULE}" "${KEPT_PATH}" | put "scanning/alert/7.fails"
numbers "${M}" '[7]'
scanned
assert "an error of GitHub on one alert is red" red
assert "and none of its words are written out either" kept_out

# Neither may a fault of the scripts.
codeql
alerts "${PR_REF}" open "$(kept 1 | jq -c '.rule.security_severity_level = null | .rule.severity = {"made-up-kept": 1}')"
scanned
assert "a fault while judging is red" test "${status}" -eq 1
assert "it prints no trace" test -z "$(grep -F 'Traceback' <<<"${log}")"
assert "and nothing of the finding" test -z "$(grep -F 'made-up-kept' <<<"${log}")"

# What is new stays readable, and so does every other scanner.
codeql
results "${HIGH}" "${HIGH}"
alerts "${PR_REF}" open "$(kept 1)" "$(alert 2 high error src/b.js)"
numbers "${M}" '[1]'
numbers "${B}" '[1]'
scanned
assert "a new finding beside a kept one: red, with its rule" red_with "${RULE}"
assert "it names file and line" line_with "| high | ${RULE}" "src/b.js:5" "| yes |"
assert "a line to accept it is offered" summary "{\"id\": \"${RULE}\", \"path\": \"src/b.js\""
assert "the kept one stays out" kept_out
assert "and is named by number" numbered 1
assert "the existing finding of another scanner is listed as before" line_with "| high | CVE-1" "package-lock.json:3"

dispatched
alerts "${MAIN_REF}" open "$(kept 1)" "$(alert 2 high error src/b.js)"
numbers "${M}" '[1]'
REF=refs/heads/main LANGUAGES="${JS}" schedule
assert "the weekly run names a new finding" line_with "| high | ${RULE}" "src/b.js:5"
assert "and keeps the baselined one out" kept_out

codeql
many="$(jq -nc '[range(1; 601)]')"
jq -nc --arg r "${KEPT_RULE}" --arg p "${KEPT_PATH}" --arg c "/language:${JS}" '
  [range(1; 601) | {number: ., state: "open", tool: {name: "CodeQL"},
    rule: {id: $r, security_severity_level: "low", severity: "note", description: "d"},
    most_recent_instance: {category: $c, state: "open", location: {path: $p, start_line: 5}}}]' |
  put "scanning/alerts/${PR_REF}.open.json"
numbers "${M}" "${many}"
numbers "${B}" "${many}"
scanned
assert "600 kept alerts: green" green
assert "the list of numbers is cut short" summary "and 100 more"
assert "the log names the last one" logged "codeql alert 600"
assert "the comment stays within its limit" test "$(wc -c <"${TEXT}")" -lt 65000

# --- the action -----------------------------------------------------------

section "the action"

assert "codeql-languages is empty by default" \
  test "$(sed -n '/^  codeql-languages:/,/^  [a-z-]*:$/p' "${ACTION}" | grep -c -F "default: ''")" -eq 1
# shellcheck disable=SC2016 # the text is looked for as it is written
assert "and reaches the script through env" grep -q -F 'CODEQL_LANGUAGES: ${{ inputs.codeql-languages }}' "${ACTION}"
assert "a caller cannot set the date" grep -q -E "^ +SECURITY_TODAY: ''$" "${ACTION}"
assert "no artifact is named by default" grep -q -E "^ +default: ''$" "${ACTION}"
assert "the text of the comment is uploaded as security-comment" grep -q -E '^ +name: security-comment$' "${ACTION}"
assert "also when the verdict is red" grep -q -F '!cancelled() && steps.report.outputs.comment' "${ACTION}"
# shellcheck disable=SC2016 # the text is looked for as it is written
assert "its digest is the output comment-digest" grep -q -F 'value: ${{ steps.comment.outputs.artifact-digest }}' "${ACTION}"

finish
