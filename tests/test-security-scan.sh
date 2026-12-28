#!/usr/bin/env bash
# Runs security-scan/scan.sh and collect.py on repositories made here, with
# stand-ins for curl, sha256sum, sleep, docker and Trivy.
# Written for bash 3.2 and later. Needs git, jq and python3.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/security-scan/scan.sh"
ACTION="${REPO_ROOT}/security-scan/action.yml"
SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-security-scan.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT
REPO="${TMP}/run/repo"

checks=0
failures=0
status=0
result=''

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

mkdir "${TMP}/bin" "${TMP}/release"

cat >"${TMP}/bin/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >>"${CALLS}"
[ -z "${CURL_FAILS:-}" ] || exit 22
url=''
while [ $# -gt 0 ]; do
  case "$1" in
    --output) out="$2" ;;
    https://*) url="$1" ;;
  esac
  shift
done
case "${url}" in
  https://semgrep.dev/*)
    [ -z "${RULES_FAIL:-}" ] || exit 22
    printf 'rules:\n- id: fetched\n' >"${out}"
    ;;
  *) tar -czf "${out}" -C "${RELEASE}" trivy ;;
esac
EOF

# The scanners that run in a container. It answers with the prepared report of
# the scanner and of the side whose folder is mounted on /src, and keeps a copy
# of what it was shown. Without a prepared report it has found nothing.
cat >"${TMP}/bin/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >>"${CALLS}"
if [ "$1" = pull ]; then
  [ -z "${PULL_FAILS:-}" ]
  exit
fi
src=''
cfg=''
previous=''
files=()
after=''
for argument in "$@"; do
  [ -z "${after}" ] || files+=("${argument#./}")
  [ "${argument}" != -- ] || after=1
  if [ "${previous}" = -v ]; then
    case "${argument}" in
      *:/src:ro) src="${argument%:/src:ro}" ;;
      *:/cfg:ro) cfg="${argument%:/cfg:ro}" ;;
    esac
  fi
  previous="${argument}"
done
case " $* " in
  *" python3 "*)
    # The reading of the secret rules of the fetched file.
    cat >/dev/null
    echo "total ${TOTAL_RULES:-1074}"
    # shellcheck disable=SC2086
    printf '%s\n' ${SECRET_RULES-generic.secrets.a generic.secrets.b}
    exit 0
    ;;
  *" semgrep scan --config /own/config-rules.yml "*) tool=compose ;;
  *" semgrep scan "*) tool=semgrep ;;
  *koalaman/shellcheck*) tool=shellcheck ;;
  *zizmorcore/zizmor*) tool=zizmor ;;
  *) exit 99 ;;
esac
side="$(basename "${src}")"
mkdir -p "${SEEN}/${tool}-${side}"
cp -R "${src}/." "${SEEN}/${tool}-${side}/"
[ -z "${cfg}" ] || cp "${cfg}/zizmor.yml" "${SEEN}/${tool}-${side}.config"
report="${REPORTS}/${tool}-${side}.json"
if [ -f "${report}" ]; then
  cat "${report}"
else
  case "${tool}" in
    compose) jq -n '{results: [], errors: [], paths: {scanned: $ARGS.positional}}' --args ${files[@]+"${files[@]}"} ;;
    shellcheck) echo '{"comments": []}' ;;
    zizmor) echo '[]' ;;
  esac
fi
status_name="$(printf '%s' "${tool}" | tr '[:lower:]' '[:upper:]')_STATUS"
fails_name="$(printf '%s' "${tool}" | tr '[:lower:]' '[:upper:]')_FAILS_ON"
[ "${side}" != "${!fails_name:-}" ] || exit 2
exit "${!status_name:-0}"
EOF
cat >"${TMP}/bin/sha256sum" <<'EOF'
#!/usr/bin/env bash
echo "${SUM}  $1"
EOF

printf '#!/usr/bin/env bash\nexit 0\n' >"${TMP}/bin/sleep"

# The Trivy inside the stand-in release. It answers with the prepared report of
# the side it is called in and keeps a copy of what it was shown.
cat >"${TMP}/release/trivy" <<'EOF'
#!/usr/bin/env bash
echo "trivy $*" >>"${CALLS}"
if [ "$1" = image ]; then
  [ -z "${DATABASE_FAILS:-}" ]
  exit
fi
[ -z "${TRIVY_FAILS:-}" ] || exit 1
while [ $# -gt 0 ]; do
  [ "$1" = --output ] && out="$2"
  shift
done
side="$(basename "${PWD}")"
mkdir -p "${SEEN}/${side}"
cp -R . "${SEEN}/${side}/"
cp "${REPORTS}/${side}.json" "${out}"
EOF
chmod +x "${TMP}/bin/"* "${TMP}/release/trivy"

# --- fixtures -------------------------------------------------------------

in_repo() {
  git -C "${REPO}" -c user.name=test -c user.email=test@example.invalid \
    -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"
}

# write FILE CONTENT
write() {
  mkdir -p "$(dirname "${REPO}/$1")"
  printf '%s\n' "$2" >"${REPO}/$1"
}

commit() {
  in_repo add -A
  in_repo commit -q --allow-empty -m "$1"
}

LOCK='{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "1"}}, "node_modules/a": {"version": "1.0.0"}}}'

# A repository with one commit on main.
fresh() {
  rm -rf "${TMP}/run"
  mkdir -p "${REPO}" "${TMP}/run/temp" "${TMP}/run/reports" "${TMP}/run/seen"
  : >"${TMP}/run/calls"
  git init -q -b main "${REPO}"
  write package-lock.json "${LOCK}"
  write package.json '{"dependencies": {"a": "1"}}'
  write version.txt base
  commit base
  report head
  report base
}

# merged: a pull request branch merged into main, checked out as the merge.
merged() {
  in_repo checkout -q -b change
  write version.txt change
  commit change
  head_of_pr="$(in_repo rev-parse HEAD)"
  in_repo checkout -q main
  in_repo merge -q --no-ff change -m merge
}

PACKAGES='{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm",
  "Packages": [{"ID": "a@1.0.0", "Name": "a", "Locations": [{"StartLine": 7}]}]}'

# report SIDE [FILTER]: the report of Trivy for head or base.
report() {
  jq -n --argjson p "${PACKAGES}" '{SchemaVersion: 2, Results: [$p]}' |
    jq "${2:-.}" >"${TMP}/run/reports/$1.json"
}

vulnerability() {
  printf '{"VulnerabilityID": "%s", "VendorIDs": ["GHSA-x"], "PkgName": "a", "PkgID": "a@1.0.0", "Severity": "%s", "Title": "T"}' "$1" "$2"
}

# config TARGET TYPE [MISCONFIGURATIONS]
config() {
  printf '{"Target": "%s", "Class": "config", "Type": "%s", "MisconfSummary": {"Successes": 4, "Failures": 0}, "Misconfigurations": %s}' \
    "$1" "$2" "${3:-[]}"
}

# semgrep SIDE SCANNED [RESULTS] [ERRORS]: the report of Semgrep for head or base.
# SCANNED is a list of paths, RESULTS and ERRORS are JSON lists.
semgrep() {
  local scanned="$2" results="${3:-[]}" errors="${4:-[]}"
  # shellcheck disable=SC2086
  jq -n --argjson r "${results}" --argjson e "${errors}" \
    '{results: $r, errors: $e, paths: {scanned: $ARGS.positional}}' --args ${scanned} \
    >"${TMP}/run/reports/semgrep-$1.json"
}

# hit RULE PATH LINE SEVERITY [FINGERPRINT]: one result, as Semgrep writes it for
# rules read from /rules.
hit() {
  printf '{"check_id": "rules.%s", "path": "%s", "start": {"line": %s}, "end": {"line": %s}, "extra": {"severity": "%s", "message": "M", "fingerprint": "%s", "lines": "requires login"}}' \
    "$1" "$2" "$3" "$3" "$4" "${5:-requires login}"
}

# line_hash TEXT: what the key of a code finding holds of the flagged line.
line_hash() {
  python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:16])' "$1"
}

# scan: one run of the script in the repository.
scan() {
  : >"${TMP}/run/output"
  (
    cd "${REPO}" &&
      env -u GIT_LFS_SKIP_SMUDGE PATH="${TMP}/bin:${PATH}" CALLS="${TMP}/run/calls" RELEASE="${TMP}/release" \
        REPORTS="${TMP}/run/reports" SEEN="${TMP}/run/seen" SUM="${SUM:-${SHA256}}" \
        RUNNER_TEMP="${TMP}/run/temp" GITHUB_OUTPUT="${TMP}/run/output" \
        EVENT="${EVENT:-pull_request}" REF_TYPE="${REF_TYPE:-branch}" \
        BEFORE="${BEFORE:-}" PR_HEAD_SHA="${PR_HEAD_SHA-${head_of_pr:-}}" \
        CODE_RULES="${CODE_RULES-false}" EXCLUDE="${EXCLUDE:-}" \
        GITHUB_REPOSITORY="${GITHUB_REPOSITORY_OF_TEST-example-owner/app}" \
        bash "${SCRIPT}" >"${TMP}/run/log" 2>&1
  )
  status=$?
  results="$(sed -n 's/^results=//p' "${TMP}/run/output")"
  result="${results}/trivy.json"
}

# code_scan: a run with the code rules, after which "result" is Semgrep's.
code_scan() {
  CODE_RULES=true scan
  result="${results}/semgrep.json"
}

logged() {
  grep -q -F -- "$1" "${TMP}/run/log"
}
not_called() {
  ! grep -q -F -- "$1" "${TMP}/run/calls"
}

is() {
  [ "$(jq -c "$1" "${result}" 2>/dev/null)" = "$2" ]
}
error() {
  jq -e --arg w "$1" 'any(.errors[]; contains($w))' "${result}" >/dev/null 2>&1
}
no_errors() {
  is .errors '[]'
}
seen() {
  grep -q -F -- "$2" "${TMP}/run/seen/$1"
}
called() {
  grep -q -F -- "$1" "${TMP}/run/calls"
}

# --- a pull request -------------------------------------------------------

section "a pull request"

fresh
write Dockerfile $'FROM alpine\n# trivy:ignore:DS-0002\n#TFSEC:ignore:x\nUSER root'
merged
report head ".Results += [$(config Dockerfile dockerfile \
  '[{"ID": "DS-0002", "Severity": "HIGH", "Title": "root", "Status": "FAIL", "CauseMetadata": {"StartLine": 4}}]')]
  | .Results[0].Vulnerabilities = [$(vulnerability CVE-1 CRITICAL), $(vulnerability CVE-1 CRITICAL),
    $(vulnerability CVE-2 NEGLIGIBLE)]"
report base ".Results += [$(config Dockerfile dockerfile)]"
scan
assert "the scan ends with a result" test "${status}" -eq 0 -a -s "${result}"
assert "it has no errors" no_errors
assert "it compares with the base" is .compare '"base"'
assert "each manifest has its own line with its count" is '.head.examined' \
  '[{"path":"Dockerfile","count":4,"unit":"checks"},{"path":"package-lock.json","count":1,"unit":"packages"}]'
assert "a vulnerable dependency is keyed by path, package and id, with a count" is \
  '[.head.findings[] | select(.rule == "CVE-1") | .key, .count, .severity, .line]' \
  '["package-lock.json|a|CVE-1",2,"critical",7]'
assert "a severity that is not known is unknown" is '[.head.findings[] | select(.rule == "CVE-2") | .severity]' '["unknown"]'
assert "an unsafe setting is keyed by path and rule" is \
  '[.head.findings[] | select(.rule == "DS-0002") | .key]' '["Dockerfile|DS-0002"]'
assert "the head is the change" seen head/version.txt change
assert "the base is the first parent of the merge" seen base/version.txt base
assert "comments cannot switch a check off in the copy" seen head/Dockerfile "trivy-ignore-off:DS-0002"
assert "nor in capitals" seen head/Dockerfile "TFSEC-ignore-off:x"
assert "the checkout itself is not changed" test -z "$(in_repo status --porcelain)"
assert "the copies are removed afterwards" test "$(in_repo worktree list | wc -l | tr -d ' ')" = 1
assert "Trivy gets its own settings and ignore file" called "--config ${TMP}/run/temp/"
assert "Trivy gets its own ignore file" called "--ignorefile ${TMP}/run/temp/"
assert "development dependencies are scanned" called "--include-dev-deps"
assert "findings without a fix are not hidden" test -z "$(grep -e '--ignore-unfixed' "${TMP}/run/calls")"
assert "telemetry is off" called "--disable-telemetry"

# A filter that a .gitattributes of the change turns on stands for git-lfs.
fresh
in_repo config filter.probe.smudge "sh -c 'printf %s \"\${GIT_LFS_SKIP_SMUDGE:-unset}\" >>${TMP}/run/smudge; cat'"
write .gitattributes 'version.txt filter=probe'
commit attributes
merged
rm -f "${TMP}/run/smudge"
scan
assert "git is told to fetch no large files when it makes the copies" \
  test "$(cat "${TMP}/run/smudge" 2>/dev/null)" = 11

# --- what should have been examined ---------------------------------------

section "tracked manifests that nothing examined"

# not_examined DESCRIPTION FILE CONTENT WORD
not_examined() {
  fresh
  write "$2" "$3"
  merged
  scan
  assert "$1" error "$4"
}

not_examined "a Dockerfile without a result is an error" images/Dockerfile.dev 'FROM alpine' images/Dockerfile.dev
fresh
write compose.yaml 'services: {}'
merged
scan
assert "a Compose file is not missed by Trivy, which does not read it" no_errors
not_examined "a Terraform folder without a result is an error" infra/main.tf 'locals {}' "Terraform folder infra"
not_examined "a second lockfile that was not read is an error" web/package-lock.json "${LOCK}" web/package-lock.json
not_examined "dependencies without a lockfile are an error" web/package.json '{"dependencies": {"a": "1"}}' web/package.json
not_examined "a requirements file that declares something is an error" requirements.txt 'flask>=2' requirements.txt

fresh
write web/package-lock.json "${LOCK}"
merged
report head '.Results += [{"Target": "web/package-lock.json", "Class": "lang-pkgs", "Type": "npm", "Packages": []}]'
scan
assert "no package from a lockfile that declares some is an error" error "web/package-lock.json declares packages"

fresh
write web/package.json '{"name": "empty"}'
write web/package-lock.json '{"lockfileVersion": 3, "packages": {"": {"name": "empty"}}}'
merged
scan
assert "a lockfile that declares nothing is no error" no_errors
assert "and is listed with no packages" is '[.head.examined[] | select(.path == "web/package-lock.json") | .count]' '[0]'

fresh
write infra/main.tf 'locals {}'
merged
report head ".Results += [$(config infra terraform)]"
scan
assert "a Terraform folder with a result is no error" no_errors

# --- failures -------------------------------------------------------------

section "failures"

fresh
merged
echo 'not json' >"${TMP}/run/reports/head.json"
scan
assert "an unreadable report of the head is an error" error "no readable report of the head"

fresh
merged
echo '{}' >"${TMP}/run/reports/base.json"
scan
assert "an unreadable report of the base is an error" error "no readable report of the base"
assert "and the base is null, not empty" is .base null

fresh
merged
CURL_FAILS=1 scan
assert "a failed download of Trivy is an error in a result" error "Trivy could not be downloaded"
assert "and the scan still ends with 0" test "${status}" -eq 0

fresh
merged
SUM=0000 scan
assert "a wrong checksum is an error" error "expected checksum"
assert "and Trivy is not run" test -z "$(grep '^trivy' "${TMP}/run/calls")"

fresh
merged
DATABASE_FAILS=1 scan
assert "a failed download of the database is an error" error "vulnerability database"
assert "after three tries" test "$(grep -c '^trivy image' "${TMP}/run/calls")" -eq 3

fresh
merged
TRIVY_FAILS=1 scan
assert "a failure of Trivy is an error" error "Trivy failed on the head"

# --- what is compared with what -------------------------------------------

section "the base"

fresh
PR_HEAD_SHA=1234567890123456789012345678901234567890 scan
assert "a checkout that is not the merge of the head has no base" error "not the merge commit"
assert "and the base is null" is .base null

fresh
before="$(in_repo rev-parse HEAD)"
write version.txt one
commit one
write version.txt two
commit two
EVENT=push BEFORE="${before}" scan
assert "a push compares with the commit before the push" seen base/version.txt base

fresh
write version.txt one
commit one
write version.txt two
commit two
EVENT=push BEFORE=1234567890123456789012345678901234567890 scan
assert "a push with an unknown start compares with the first parent" seen base/version.txt one

fresh
write version.txt one
commit one
EVENT=push REF_TYPE=tag scan
assert "a tag compares with the first parent" seen base/version.txt base

fresh
EVENT=push scan
assert "a commit without a parent has no base and says so" error "base cannot be determined"

for event in schedule workflow_dispatch; do
  fresh
  EVENT="${event}" scan
  assert "${event}: no base and no error" no_errors
  assert "${event}: the base is null" is .base null
done

# --- Semgrep --------------------------------------------------------------

section "semgrep: when it runs"

# A pull request that brings in two code files; the report has scanned both.
code_repo() {
  fresh
  write src/a.js $'const x = 1\nrun(input)\nrun(input)'
  write src/b.py 'run(input)'
  merged
  semgrep head 'src/a.js src/b.py'
  semgrep base ''
}

code_repo
code_scan
assert "code-rules true: Semgrep runs and writes its result" test "${status}" -eq 0 -a -s "${result}"
assert "it has no errors" no_errors
assert "the rules are p/default from the registry" called "https://semgrep.dev/c/p/default"
assert "and are fetched once for both sides" test "$(grep -c 'semgrep.dev' "${TMP}/run/calls")" -eq 1
assert "the image is fixed by digest" called "semgrep/semgrep@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402"
assert "the scan has no network" test "$(grep -c 'semgrep scan' "${TMP}/run/calls")" -eq "$(grep 'semgrep scan' "${TMP}/run/calls" | grep -c -e '--network none')"
assert "and reads a copy it cannot write" called "/code/head:/src:ro"
assert "no variable of the job is handed to the container" test -z "$(grep -e ' -e ' -e '--env' "${TMP}/run/calls")"
assert "metrics are off" called "--metrics=off"
assert "no version check" called "--disable-version-check"
assert "a comment in a file cannot switch a rule off" called "--disable-nosem"
assert "the secret rules are left out by their ids" called "--exclude-rule rules.generic.secrets.a"
assert "every one of them" called "--exclude-rule rules.generic.secrets.b"
assert "and their number is printed" logged "2 secret rules of 1074 are left out"
assert "it compares with the base" is '[.scanner, .compare, (.base | type)]' '["semgrep","base","object"]'
assert "it states how many files it examined" is '.head.examined' '[{"path":"code files","count":2,"unit":"files"}]'

code_repo
CODE_RULES=false scan
assert "code-rules false: Semgrep is not run" not_called "semgrep"
assert "and has no result" test ! -e "${results}/semgrep.json"

for value in '' yes True; do
  code_repo
  CODE_RULES="${value}" scan
  assert "code-rules \"${value}\" is an error" test "${status}" -ne 0
  assert "which names the input" logged "code-rules must be true or false"
done

code_repo
RULES_FAIL=1 code_scan
assert "rules that cannot be fetched are an error of the scanner" error "rules could not be fetched"
assert "after three tries" test "$(grep -c 'semgrep.dev' "${TMP}/run/calls")" -eq 3
assert "and Semgrep does not run without them" not_called "semgrep scan"
assert "the line does not read as an empty repository" is '.head.examined[0].count' 0
assert "but says that the scan failed" is '.head.examined[0].path' '"code files (the scan failed)"'

section "semgrep: findings"

fresh
write src/a.js $'a\nb\nc'
merged
semgrep head 'src/a.js' "[$(hit r.error src/a.js 1 ERROR), $(hit r.warning src/a.js 2 WARNING), $(hit r.info src/a.js 3 INFO),
  $(hit generic.secrets.x src/a.js 1 ERROR)]"
semgrep base ''
code_scan
assert "a finding of level ERROR is high, WARNING medium, INFO low" is \
  '[.head.findings[] | [.rule, .severity, .line]]' '[["r.error","high",1],["r.warning","medium",2],["r.info","low",3]]'
assert "a finding of a secret rule is not listed, should one come back" is \
  '[.head.findings[] | select(.rule | startswith("generic"))]' '[]'

fresh
write src/a.js $'keep\n  run(input)'
commit app
write src/a.js $'keep\n1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n    run(input)\n    run(input)'
in_repo checkout -q -b change
commit move
head_of_pr="$(in_repo rev-parse HEAD)"
in_repo checkout -q main
in_repo merge -q --no-ff change -m merge
semgrep head 'src/a.js' "[$(hit r.a src/a.js 12 ERROR one), $(hit r.a src/a.js 13 ERROR two)]"
semgrep base 'src/a.js' "[$(hit r.a src/a.js 2 ERROR three)]"
code_scan
assert "the key holds the rule, the path and a hash of the flagged line" is \
  '[.head.findings[].key]' "[\"r.a|src/a.js|$(line_hash 'run(input)')\"]"
assert "not the fingerprint of Semgrep" is '[.head.findings[] | select(.key | contains("one"))]' '[]'
assert "a finding moved by ten lines has the same key" is '.base.findings[0].key' "$(jq -c '.head.findings[0].key' "${result}" 2>/dev/null)"
assert "the same line twice has count 2" is '[.head.findings[].count, .base.findings[].count]' '[2,1]'

section "semgrep: what it examined"

code_repo
semgrep head 'src/a.js'
code_scan
assert "fewer files examined than are tracked: an error that names the missing one" error "did not examine 1 tracked code file: src/b.py"

code_repo
semgrep head ''
code_scan
assert "tracked code and nothing examined: an error that names the files" error "did not examine 2 tracked code files: src/a.js, src/b.py"

fresh
write docs/notes.md text
write App.m 'int x;'
ln -s docs "${REPO}/link.js"
merged
semgrep head 'docs/notes.md'
semgrep base ''
code_scan
assert "no tracked code: no error" no_errors
assert "and 0 files examined" is '.head.examined' '[{"path":"code files","count":0,"unit":"files"}]'

fresh
write src/c.mts 'const x = 1'
merged
semgrep head 'src/c.mts'
semgrep base ''
code_scan
assert "code that no rule reads is named, though Semgrep lists it" error "no rules for 1 tracked code file: src/c.mts"

section "semgrep: exclusions"

excluding_repo() {
  fresh
  write old/x.php 'x'
  write old/y.txt 'y'
  write older/z.py 'z'
  write .semgrepignore 'older/'
  write older/.semgrepignore '*.py'
  merged
  semgrep head 'older/z.py'
  semgrep base ''
}

excluding_repo
EXCLUDE=$'old/\nnothing' code_scan
assert "an excluded folder is listed with its number of files, and one that matches nothing" is .excluded \
  '["nothing (0 files: it matches nothing)","old (2 files)"]'
assert "an exclusion that matches nothing is a warning" logged "::warning::security-scan: the exclusion nothing matches no tracked file"
assert "code in an excluded folder is not missed" no_errors
assert "the ignore file of the copy holds the exclusions and nothing else" test \
  "$(cat "${TMP}/run/seen/semgrep-head/.semgrepignore" 2>/dev/null)" = $'/nothing\n/old'
assert "a committed .semgrepignore below the root does not reach the copy" test ! -e "${TMP}/run/seen/semgrep-head/older/.semgrepignore"
assert "the copy holds no git data" test ! -e "${TMP}/run/seen/semgrep-head/.git"

excluding_repo
code_scan
assert "without exclusions the ignore file is empty, whatever the repository commits" test \
  -f "${TMP}/run/seen/semgrep-head/.semgrepignore" -a ! -s "${TMP}/run/seen/semgrep-head/.semgrepignore"
assert "so a committed .semgrepignore does not change the result" error "did not examine 1 tracked code file: old/x.php"

for value in . .. /etc ../x; do
  excluding_repo
  EXCLUDE="${value}" code_scan
  assert "the exclusion ${value} is refused" test "${status}" -ne 0
done

section "semgrep: failures"

code_repo
semgrep head 'src/a.js src/b.py' '[]' '[{"level": "warn", "type": ["PartialParsing", []], "path": "src/b.py", "message": "x"},
  {"level": "error", "type": "Syntax error", "path": "src/a.js", "message": "y"}]'
code_scan
assert "a part of a file that could not be parsed is an error" error "could not read all of src/b.py (PartialParsing)"
assert "so is a file that could not be parsed" error "could not read all of src/a.js (Syntax error)"

code_repo
semgrep head 'src/a.js src/b.py' '[]' '[{"level": "warn", "type": "Timeout", "rule_id": "rules.r", "path": "src/a.js"}]'
code_scan
assert "a rule that ran out of time is an error" error "could not read all of src/a.js (Timeout)"

code_repo
semgrep base 'src/a.js' '[]' '[{"level": "warn", "type": "Syntax error", "path": "src/a.js"}]'
code_scan
assert "a parse error of the base is not held against the change" no_errors

code_repo
SEMGREP_FAILS_ON='head' code_scan
assert "a status of Semgrep that is not 0 is an error" error "Semgrep ended with status 2 on the head"

code_repo
SEMGREP_FAILS_ON='base' code_scan
assert "also on the base" error "Semgrep ended with status 2 on the base"
assert "and the base is null, not empty" is .base null

code_repo
echo 'not json' >"${TMP}/run/reports/semgrep-head.json"
code_scan
assert "an unreadable report is an error" error "no readable report of the head"

code_repo
PULL_FAILS=1 code_scan
assert "an image that cannot be pulled is an error" error "image of Semgrep could not be pulled"

code_repo
EVENT=schedule code_scan
assert "a scheduled run scans the head alone" is '[.base, (.errors | length)]' '[null,0]'
assert "once" test "$(grep -c 'semgrep scan' "${TMP}/run/calls")" -eq 1

# --- Compose files and port blocks ----------------------------------------

# tool_scan SCANNER: a run after which "result" is that scanner's.
tool_scan() {
  scan
  result="${results}/$1.json"
}

# read_files SCANNER SIDE SCANNED [RESULTS] [ERRORS]: the report of the own rules.
rules_report() {
  local scanned="$2" results_="${3:-[]}" errors="${4:-[]}"
  # shellcheck disable=SC2086
  jq -n --argjson r "${results_}" --argjson e "${errors}" \
    '{results: $r, errors: $e, paths: {scanned: $ARGS.positional}}' --args ${scanned} \
    >"${TMP}/run/reports/compose-$1.json"
}
own_hit() {
  printf '{"check_id": "own.%s", "path": "%s", "start": {"line": %s}, "end": {"line": %s}, "extra": {"severity": "ERROR", "message": "M", "lines": "requires login"}}' \
    "$1" "$2" "$3" "$3"
}

section "Compose files and port blocks: what is read"

COMPOSE_FILES='.devcontainer/docker-compose.yml compose.yaml deploy/docker-compose.prod.yml roles/x/docker-compose.yml.j2'

compose_repo() {
  fresh
  local file
  for file in ${COMPOSE_FILES}; do
    write "${file}" 'services: {}'
  done
  write .github/workflows/compose.yml 'name: not a Compose file'
  write infra/main.tf 'locals {}'
  write .semgrepignore '*'
  # The files are there before the change too, so that the base has them.
  commit files
  merged
  report head ".Results += [$(config infra terraform)]"
  report base ".Results += [$(config infra terraform)]"
}

compose_repo
tool_scan compose
assert "also in a public repository, where code-rules is false" test "${status}" -eq 0 -a -s "${result}"
assert "it has no errors" no_errors
assert "Compose files at any depth and Terraform files are counted" is '.head.examined' \
  '[{"path":"Compose files","count":4,"unit":"files"},{"path":"Terraform files","count":1,"unit":"files"}]'
assert "it is given each of them by name" called "-- ./.devcontainer/docker-compose.yml ./compose.yaml ./deploy/docker-compose.prod.yml ./infra/main.tf ./roles/x/docker-compose.yml.j2"
assert "with the rules of this action" called "${REPO_ROOT}/security-scan/config-rules.yml:/own/config-rules.yml:ro"
assert "a comment cannot switch a rule off" called "--disable-nosem"
assert "without a network, on a copy it cannot write" test "$(grep -c -e '--network none.*/plain/head:/src:ro.*/own/config-rules.yml' "${TMP}/run/calls")" -eq 1
assert "a committed .semgrepignore does not reach the copy" test ! -s "${TMP}/run/seen/compose-head/.semgrepignore"
assert "it compares with the base" is '[.scanner, .compare, (.base | type)]' '["compose","base","object"]'

compose_repo
EXCLUDE='deploy' tool_scan compose
assert "an exclusion is for the code scanners, not for settings" is '.head.examined[0].count' 4

compose_repo
rules_report head "${COMPOSE_FILES} infra/main.tf" "[$(own_hit compose-privileged compose.yaml 1), $(own_hit compose-privileged compose.yaml 1)]"
tool_scan compose
assert "a finding is high, keyed by path and rule with a count" is \
  '[.head.findings[] | [.key, .severity, .count]]' '[["compose.yaml|compose-privileged","high",2]]'

compose_repo
rules_report head ".devcontainer/docker-compose.yml compose.yaml infra/main.tf roles/x/docker-compose.yml.j2"
tool_scan compose
assert "a tracked Compose file that was not read is an error that names it" error "did not examine 1 file: deploy/docker-compose.prod.yml"

compose_repo
rules_report head "${COMPOSE_FILES} infra/main.tf" '[]' '[{"level": "warn", "type": "Syntax error", "path": "compose.yaml"}]'
tool_scan compose
assert "a Compose file that could not be parsed is an error" error "could not read all of compose.yaml (Syntax error)"

compose_repo
COMPOSE_FAILS_ON='head' tool_scan compose
assert "a status that is not 0 is an error" error "the rules ended with status 2 on the head"

compose_repo
COMPOSE_FAILS_ON='base' tool_scan compose
assert "also on the base" error "the rules ended with status 2 on the base"
assert "and the base is null" is .base null

compose_repo
PULL_FAILS=1 tool_scan compose
assert "an image that cannot be pulled is an error" error "image of Semgrep could not be pulled"

fresh
write compose.yaml 'services: {}'
merged
tool_scan compose
assert "a file that is new with the change has an empty base" is '[.head.examined[0].count, .base.findings, .errors]' '[1,[],[]]'
assert "and the rules are run on the head alone" test "$(grep -c '/own/config-rules.yml:ro' "${TMP}/run/calls")" -eq 1

fresh
merged
tool_scan compose
assert "without such files the rules are not run" not_called "/own/config-rules.yml"
assert "and 0 is stated" is '.head.examined' \
  '[{"path":"Compose files","count":0,"unit":"files"},{"path":"Terraform files","count":0,"unit":"files"}]'
assert "with an empty base, which is not the same as none" is '[.base.findings, .errors]' '[[],[]]'

# --- shell scripts --------------------------------------------------------

section "shell scripts"

# comment FILE LINE LEVEL CODE
comment() {
  printf '{"file": "./%s", "line": %s, "level": "%s", "code": %s, "message": "M"}' "$1" "$2" "$3" "$4"
}

shell_repo() {
  fresh
  write a.sh $'echo $1\n# shellcheck disable=SC2045\nfor f in $(ls); do :; done\n#shellcheck source=x disable=SC1090\n. "$f"'
  write bin/tool $'#!/usr/bin/env bash\necho'
  write old/z.sh 'echo'
  write run.zsh $'#!/bin/zsh\necho'
  write notes.py $'#!/usr/bin/env python3\nprint()'
  ln -s a.sh "${REPO}/link.sh"
  commit files
  merged
}

shell_repo
tool_scan shellcheck
assert "shell scripts are found as the action shellcheck finds them" called "-- ./a.sh ./bin/tool ./old/z.sh"
assert "no link, no zsh and no other script" not_called "./run.zsh"
assert "their number is stated" is '.head.examined' '[{"path":"shell scripts","count":3,"unit":"files"}]'
assert "with the image of the action shellcheck" called "$(sed -n "s/^image='\(.*\)'.*/\1/p" "${REPO_ROOT}/shellcheck/shellcheck.sh")"
assert "no settings file of the repository" called "--norc"
assert "the report as JSON" called "-f json1"
assert "without a network, on a copy it cannot write" test "$(grep -c -e '--network none.*/head:/src:ro.*koalaman' "${TMP}/run/calls")" -eq 1
assert "a comment cannot switch a check off in the copy" test -z "$(grep -E '^ *# *shellcheck [^#]*disable=' "${TMP}/run/seen/shellcheck-head/a.sh")"
assert "the checkout itself is not changed" test -z "$(in_repo status --porcelain)"

shell_repo
jq -n "{comments: [$(comment a.sh 1 error 2045), $(comment a.sh 3 warning 2034), $(comment a.sh 5 info 2086), $(comment bin/tool 2 style 2006)]}" \
  >"${TMP}/run/reports/shellcheck-head.json"
SHELLCHECK_STATUS=1 tool_scan shellcheck
assert "level error is high, warning medium, the rest low" is \
  '[.head.findings[] | [.rule, .severity, .line]]' '[["SC2045","high",1],["SC2034","medium",3],["SC2086","low",5],["SC2006","low",2]]'
assert "the key holds the rule, the path and a hash of the flagged line" is \
  '.head.findings[0].key' "\"SC2045|a.sh|$(line_hash 'echo $1')\""
assert "status 1, which is for findings, is no error" no_errors

shell_repo
EXCLUDE=old tool_scan shellcheck
assert "an excluded folder is left out of shell scripts too" is '[.head.examined[0].count, .excluded]' '[2,["old (1 file)"]]'

shell_repo
SHELLCHECK_STATUS=2 tool_scan shellcheck
assert "a file that shellcheck could not work on is an error" error "shellcheck ended with status 2 on the head"

shell_repo
echo 'no' >"${TMP}/run/reports/shellcheck-head.json"
tool_scan shellcheck
assert "an unreadable report is an error" error "no readable report of the head"
assert "and the line says that the scan failed" is '.head.examined' '[{"path":"shell scripts (the scan failed)","count":0,"unit":"files"}]'

fresh
merged
tool_scan shellcheck
assert "without shell scripts shellcheck is not run" not_called "koalaman"
assert "and 0 is stated" is '.head.examined' '[{"path":"shell scripts","count":0,"unit":"files"}]'

# --- workflows ------------------------------------------------------------

section "workflows"

# zizmor_hit IDENT PATH ROW SEVERITY [IGNORED]
zizmor_hit() {
  printf '{"ident": "%s", "desc": "D", "determinations": {"severity": "%s"}, "ignored": %s, "locations": [{"symbolic": {"kind": "Primary", "key": {"Local": {"verbatim_path": "./%s"}}}, "concrete": {"location": {"start_point": {"row": %s}}}}]}' \
    "$1" "$4" "${5:-false}" "$2" "$3"
}

workflow_files() {
  fresh
  write .github/workflows/ci.yml $'name: ci\non: push\nx: y  # zizmor: ignore[template-injection]'
  write tools/build/action.yml 'name: a'
  write .github/dependabot.yml 'version: 2'
  write docs/action.yaml.md 'not one'
}
workflow_repo() {
  workflow_files
  commit files
  merged
}

workflow_repo
tool_scan zizmor
assert "workflows, actions and the Dependabot settings are read" called "-- ./.github/dependabot.yml ./.github/workflows/ci.yml ./tools/build/action.yml"
assert "their number is stated" is '.head.examined' '[{"path":"workflow and action files","count":3,"unit":"files"}]'
assert "with zizmor fixed by digest" called "ghcr.io/zizmorcore/zizmor@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516"
assert "offline" called "--offline"
assert "a file it cannot read ends the run instead of being passed over" called "--strict-collection"
assert "without a network, on a copy it cannot write" test "$(grep -c -e '--network none.*/head:/src:ro.*zizmorcore' "${TMP}/run/calls")" -eq 1
assert "the owner's shared actions may be named by a tag" grep -q -F '"example-owner/ci-workflows/*": ref-pin' "${TMP}/run/seen/zizmor-head.config"
assert "every other action needs a commit" grep -q -F '"*": hash-pin' "${TMP}/run/seen/zizmor-head.config"
assert "a comment cannot switch an audit off in the copy" test -z "$(grep -F 'zizmor: ignore' "${TMP}/run/seen/zizmor-head/.github/workflows/ci.yml")"
assert "nothing is left out without a file of the repository" is .excluded '[]'

workflow_repo
printf '[%s, %s, %s, %s]\n' "$(zizmor_hit a .github/workflows/ci.yml 0 High)" "$(zizmor_hit b .github/workflows/ci.yml 1 Medium)" \
  "$(zizmor_hit c tools/build/action.yml 0 Low)" "$(zizmor_hit d tools/build/action.yml 0 Informational)" \
  >"${TMP}/run/reports/zizmor-head.json"
ZIZMOR_STATUS=14 tool_scan zizmor
assert "zizmor's high is high, the rest as it names them" is \
  '[.head.findings[] | [.rule, .severity, .line]]' '[["a","high",1],["b","medium",2],["c","low",1],["d","low",1]]'
assert "the key holds the audit, the path and a hash of the flagged line" is \
  '.head.findings[0].key' "\"a|.github/workflows/ci.yml|$(line_hash 'name: ci')\""
assert "a status for findings is no error" no_errors

workflow_files
write .github/zizmor.yml 'rules: {}'
commit files
merged
printf '[%s]\n' "$(zizmor_hit a .github/workflows/ci.yml 0 High true)" >"${TMP}/run/reports/zizmor-head.json"
tool_scan zizmor
assert "a .github/zizmor.yml of the repository is used" test "$(cat "${TMP}/run/seen/zizmor-head.config" 2>/dev/null)" = 'rules: {}'
assert "for both sides" test "$(cat "${TMP}/run/seen/zizmor-base.config" 2>/dev/null)" = 'rules: {}'
assert "and named in what is left out" is .excluded '["the .github/zizmor.yml of the repository replaces the shared zizmor settings"]'
assert "what it ignores is not listed" is .head.findings '[]'

workflow_repo
ZIZMOR_STATUS=1 tool_scan zizmor
assert "a file that zizmor could not audit is an error" error "zizmor ended with status 1 on the head"

workflow_repo
GITHUB_REPOSITORY_OF_TEST='' tool_scan zizmor
assert "without the owner's name it is an error" error "owner of the repository"

fresh
merged
tool_scan zizmor
assert "without workflow files zizmor is not run" not_called "zizmorcore"
assert "and 0 is stated" is '.head.examined' '[{"path":"workflow and action files","count":0,"unit":"files"}]'

fresh
merged
tool_scan zizmor
EVENT=schedule tool_scan zizmor
assert "a scheduled run has no base" is .base null

# --- the action -----------------------------------------------------------

section "the action"

assert "no step uploads anything" test -z "$(grep -F 'upload-artifact' "${ACTION}")"
assert "code-rules has no default" test -z "$(sed -n '/^  code-rules:/,/^  exclude:/p' "${ACTION}" | grep -E '^ *default:')"
assert "the inputs reach the script through env" test "$(grep -c -E 'CODE_RULES: \$\{\{ inputs.code-rules \}\}|EXCLUDE: \$\{\{ inputs.exclude \}\}' "${ACTION}")" -eq 2
# shellcheck disable=SC2016 # the text is looked for as it is written
assert "the folder of the results is its output" grep -q -F 'value: ${{ steps.scan.outputs.results }}' "${ACTION}"

finish
