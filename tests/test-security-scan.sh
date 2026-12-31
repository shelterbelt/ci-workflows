#!/usr/bin/env bash
# Runs security-scan/scan.sh and collect.py on repositories made here, with
# stand-ins for curl, sha256sum, sleep, docker, Trivy, uv, mvn, gh and the
# Python environment of mobsfscan.
# Written for bash 3.2 and later. Needs git, jq and python3.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/security-scan/scan.sh"
ACTION="${REPO_ROOT}/security-scan/action.yml"
LIST="${REPO_ROOT}/security-scan/requirements/mobsfscan.txt"

# The pins are read from the files under test, so that a new version is judged by
# whether the scan works. Their form is asserted in the section "the pins".
# pinned NAME: the value that scan.sh gives to NAME, without quotes and comment.
pinned() {
  sed -n "s/^$1='\{0,1\}\([^' ]*\).*/\1/p" "${SCRIPT}"
}
SHA256="$(pinned SHA256)"
UV_VERSION="$(pinned UV_VERSION)"
UV_SHA256="$(pinned UV_SHA256)"
SEMGREP="$(pinned SEMGREP)"
ZIZMOR="$(pinned ZIZMOR)"
MOBSFSCAN_VERSION="$(sed -n 's/^mobsfscan==//p' "${REPO_ROOT}/security-scan/requirements/mobsfscan.in")"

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

# --- the pins -------------------------------------------------------------

section "the pins"

# line_of_scan PATTERN: scan.sh has exactly one line of this form.
line_of_scan() {
  [ "$(grep -c -E "^$1\$" "${SCRIPT}")" -eq 1 ]
}

number='[0-9]+\.[0-9]+\.[0-9]+'
hex='[0-9a-f]{64}'
assert "Trivy has a version of three numbers" line_of_scan "VERSION=${number}"
assert "and a checksum" line_of_scan "SHA256=${hex}"
assert "uv has a version of three numbers" line_of_scan "UV_VERSION=${number}"
assert "and a checksum" line_of_scan "UV_SHA256=${hex}"
assert "Semgrep is fixed by digest and names its version" \
  line_of_scan "SEMGREP='semgrep/semgrep@sha256:${hex}' # ${number}"
assert "ShellCheck too" line_of_scan "SHELLCHECK='koalaman/shellcheck-alpine@sha256:${hex}' # v${number}"
assert "and zizmor" line_of_scan "ZIZMOR='ghcr\.io/zizmorcore/zizmor@sha256:${hex}' # ${number}"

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
  https://github.com/astral-sh/uv/*) tar -czf "${out}" -C "${RELEASE}" uv-x86_64-unknown-linux-gnu ;;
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
case "${1##*/}" in
  uv*) echo "${UVSUM}  $1" ;;
  *) echo "${SUM}  $1" ;;
esac
EOF

# The uv inside the stand-in release. It writes one "name==1.0" per line of the
# file and of the files that it includes. A file that says "unresolvable" cannot
# be resolved.
mkdir "${TMP}/release/uv-x86_64-unknown-linux-gnu"
cat >"${TMP}/release/uv-x86_64-unknown-linux-gnu/uv" <<'EOF'
#!/usr/bin/env bash
echo "uv $*" >>"${CALLS}"
out=''
file=''
previous=''
for argument in "$@"; do
  [ "${previous}" != -o ] || out="${argument}"
  previous="${argument}"
  file="${argument}"
done
echo "uv-read $(basename "${PWD}") ${file#./}" >>"${CALLS}"
! grep -q unresolvable "${file}" || { echo '::error::no solution found' >&2; exit 1; }
resolve() {
  local line
  while IFS= read -r line || [ -n "${line}" ]; do
    case "${line}" in
      '' | '#'*) ;;
      '-r '*) resolve "$(dirname "$1")/${line#-r }" ;;
      *' @ '*) echo "${line}" ;;
      *) echo "$(printf '%s' "${line}" | sed -E 's/[^A-Za-z0-9._-].*//')==1.0" ;;
    esac
  done <"$1"
}
mkdir -p "$(dirname "${out}")"
resolve "${file}" >"${out}"
EOF

# Maven. It puts a POM file, a JAR file and Maven's own note into the local
# repository that it is given.
cat >"${TMP}/bin/mvn" <<'EOF'
#!/usr/bin/env bash
echo "mvn $*" >>"${CALLS}"
side="$(basename "${PWD}")"
echo "mvn-side ${side}" >>"${CALLS}"
[ "${side}" != "${MVN_FAILS_ON:-}" ] || { echo '::error::BUILD FAILURE'; exit 1; }
for argument in "$@"; do
  case "${argument}" in -Dmaven.repo.local=*) repo="${argument#*=}" ;; esac
done
folder="${repo}/org/example/of-${side}/1.0"
mkdir -p "${folder}"
echo "<project>${side}</project>" >"${folder}/of-${side}-1.0.pom"
echo jar >"${folder}/of-${side}-1.0.jar"
echo note >"${folder}/_remote.repositories"
EOF

# python3 as it is, except that a new environment is a stand-in: its pip and its
# mobsfscan are venv.py. What they need is written into it, because the script
# calls them with an empty environment.
REAL_PYTHON="$(command -v python3)"
cat >"${TMP}/bin/python3" <<EOF
#!/usr/bin/env bash
if [ "\${1:-} \${2:-} \${3:-}" = "-I -m venv" ]; then
  echo "python3 \$*" >>"\${CALLS}"
  mkdir -p "\$4/bin"
  {
    echo '#!/usr/bin/env bash'
    for name in CALLS SEEN PIP_FAILS MOBSF_FAILS MOBSF_STATUS; do
      printf 'export %s=%q\\n' "\${name}" "\${!name:-}"
    done
    printf 'exec %q -I %q %q "\$@"\\n' "${REAL_PYTHON}" "${TMP}/release/venv.py" "\$4"
  } >"\$4/bin/python"
  chmod +x "\$4/bin/python"
  exit 0
fi
exec "${REAL_PYTHON}" "\$@"
EOF

# pip, and mobsfscan as the real one behaves: the status 1 for a finding of the
# level ERROR, and the status 0 with a list of errors for what it cannot parse
# or when Semgrep is not found.
cat >"${TMP}/release/venv.py" <<'EOF'
import json
import os
import re
import shutil
import sys

venv, arguments = sys.argv[1], sys.argv[2:]


def record(line):
    with open(os.environ['CALLS'], 'a') as handle:
        handle.write(line + '\n')


if arguments[1:3] == ['-m', 'pip']:
    record('pip ' + ' '.join(arguments[3:]))
    if os.environ['PIP_FAILS']:
        print('::error::no matching distribution')
        sys.exit(1)
    for name in ('mobsfscan', 'semgrep'):
        full = os.path.join(venv, 'bin', name)
        open(full, 'w').close()
        os.chmod(full, 0o755)
    sys.exit(0)

arguments = arguments[2:]
record('mobsfscan ' + ' '.join(arguments))
record('mobsfscan-env SEMGREP_SEND_METRICS=' + os.environ.get('SEMGREP_SEND_METRICS', ''))
side = os.path.basename(os.getcwd())
shutil.copytree('.', os.path.join(os.environ['SEEN'], 'mobsfscan-' + side))
if os.environ['MOBSF_FAILS'] == side:
    sys.exit(int(os.environ['MOBSF_STATUS'] or 2))
out = arguments[arguments.index('-o') + 1]
files = arguments[arguments.index('-o') + 2:]

RULES = [('ERRORPATTERN', 'ios_error', 'ERROR'), ('WARNPATTERN', 'ios_warn', 'WARNING'),
         ('INFOPATTERN', 'ios_info', 'INFO'), ('SECRETPATTERN', 'ios_hardcoded_secret', 'WARNING')]
results, errors = {}, []


def problem(name, first, last, end):
    errors.append({'code': 3, 'level': 'warn', 'type': ['PartialParsing', []], 'path': name,
                   'spans': [{'file': name, 'start': {'line': first, 'col': 1},
                              'end': {'line': last, 'col': end}}]})


for name in files:
    name = os.path.basename(name)
    with open(name) as handle:
        lines = handle.read().split('\n')
    for number, line in enumerate(lines, 1):
        for marker, rule, severity in RULES:
            if marker not in line or 'mobsf-ignore:' in line or re.search(r'(?i)\bnosem', line):
                continue
            entry = results.setdefault(rule, {'files': [], 'metadata': {
                'severity': severity, 'description': 'D'}})
            entry['files'].append({'file_path': name, 'match_lines': [number, number]})
        word = re.match(r'#(Preview|Playground)', line)
        header = re.match(r'#(Preview|Playground)(\([^)]*\))?', line)
        if 'BROKEN' in line:
            problem(name, number, number, len(line) + 1)
        elif 'WIDE' in line:
            problem(name, number, number, len(line) + 1)
        elif word and not (number > 1 and lines[number - 2].startswith('@available')):
            problem(name, number, number, len(word.group(0)) + 1)
        elif line.startswith('@available') and number < len(lines):
            following = re.match(r'#(Preview|Playground)(\([^)]*\))?', lines[number])
            if following:
                problem(name, number, number + 1, len(following.group(0)) + 1)
if files:
    results['ios_missing'] = {'metadata': {'severity': 'INFO', 'description': 'M'}}
if not shutil.which('semgrep'):
    errors.append({'code': 3, 'level': 'warn', 'message': 'semgrep not found'})
with open(out, 'w') as handle:
    json.dump({'results': results, 'errors': errors}, handle)
sys.exit(1 if any(entry['metadata']['severity'] == 'ERROR' for entry in results.values()) else 0)
EOF

# GitHub, for the file of another job.
cat >"${TMP}/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $* token=${GH_TOKEN:-none}" >>"${CALLS}"
case "$*" in
  *"/artifacts?name="*) cat "${REPORTS}/artifacts.json" ;;
  *"/zip") cat "${REPORTS}/artifact.zip" ;;
  *) exit 1 ;;
esac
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
variables=''
while [ $# -gt 0 ]; do
  [ "$1" = --output ] && out="$2"
  [ "$1" = --tf-vars ] && variables="$2"
  shift
done
side="$(basename "${PWD}")"
echo "trivy-home ${side} ${HOME}" >>"${CALLS}"
[ -z "${variables}" ] || cp "${variables}" "${SEEN}/tfvars-${side}.json"
mkdir -p "${SEEN}/${side}"
cp -R . "${SEEN}/${side}/"
case "${side}" in
  # The resolved Python requirements: every line is a package, and one whose
  # name starts with "vuln" has a finding.
  python-*)
    [ "${side}" != "${TRIVY_FAILS_ON:-}" ] || exit 1
    python3 -I "${RELEASE}/pip-report.py" "${out}"
    ;;
  *) cp "${REPORTS}/${side}.json" "${out}" ;;
esac
EOF
cat >"${TMP}/release/pip-report.py" <<'EOF'
import json
import os
import sys

results = []
for folder, _, files in sorted(os.walk('.')):
    if 'requirements.txt' not in files:
        continue
    path = os.path.relpath(os.path.join(folder, 'requirements.txt'))
    packages, found = [], []
    with open(path) as handle:
        for number, line in enumerate(handle, 1):
            name, _, version = line.strip().partition('==')
            packages.append({'ID': name + '@' + version, 'Name': name,
                             'Locations': [{'StartLine': number}]})
            if name.startswith('vuln'):
                found.append({'VulnerabilityID': 'CVE-' + name, 'PkgName': name,
                              'PkgID': name + '@' + version, 'Severity': 'HIGH', 'Title': 'T'})
    results.append({'Target': path, 'Class': 'lang-pkgs', 'Type': 'pip', 'Packages': packages,
                    'Vulnerabilities': found})
with open(sys.argv[1], 'w') as handle:
    json.dump({'SchemaVersion': 2, 'Results': results}, handle)
EOF
chmod +x "${TMP}/bin/"* "${TMP}/release/trivy" "${TMP}/release/uv-x86_64-unknown-linux-gnu/uv"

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
        PUSH_START="${PUSH_START:-}" PUSH_PASSED="${PUSH_PASSED:-}" PUSH_ERROR="${PUSH_ERROR:-}" \
        PUSH_FIRST="${PUSH_FIRST:-}" AGE_WARNING="${AGE_WARNING:-}" \
        PR_HEAD_SHA="${PR_HEAD_SHA-${head_of_pr:-}}" \
        CODE_RULES="${CODE_RULES-false}" EXCLUDE="${EXCLUDE:-}" \
        ONLY="${ONLY:-}" PYTHON_VERSION="${PYTHON_VERSION:-}" TFVARS="${TFVARS:-}" \
        MAVEN_PACKAGES="${MAVEN_PACKAGES:-}" MAVEN_FILES_HOME="${MAVEN_FILES_HOME:-}" \
        MAVEN_FILES_ERROR="${MAVEN_FILES_ERROR:-}" UVSUM="${UVSUM:-${UV_SHA256}}" \
        GITHUB_REPOSITORY="${GITHUB_REPOSITORY_OF_TEST-example-owner/app}" \
        DEPENDENCY_REVIEW="${DEPENDENCY_REVIEW:-}" \
        DEPENDENCY_REVIEW_EXPECTED="${DEPENDENCY_REVIEW_EXPECTED-false}" \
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

# handed NAME: a line of the file that tells security-report where the push is
# judged from.
handed() {
  sed -n "s/^$1=//p" "${results}/push-start"
}

fresh
start="$(in_repo rev-parse HEAD)"
write version.txt one
commit one
write version.txt two
commit two
EVENT=push PUSH_START="${start}" PUSH_PASSED=true scan
assert "a push compares with where it is judged from, not with the commit before it" seen base/version.txt base
assert "and security-report is told that commit" test "$(handed start)" = "${start}"
assert "and that the job passed there" test "$(handed passed)" = true

for start in '' 1234567890123456789012345678901234567890; do
  fresh
  write version.txt one
  commit one
  EVENT=push PUSH_START="${start}" PUSH_PASSED=true scan
  assert "a push without a usable start has no base: '${start:0:8}'" error "base cannot be determined"
  assert "and the base is null: '${start:0:8}'" is .base null
  assert "and security-report is given no start: '${start:0:8}'" test "$(handed start)$(handed passed)" = false
done

fresh
write version.txt one
commit one
in_repo checkout -q -b other HEAD~1
write version.txt other
commit other
start="$(in_repo rev-parse HEAD)"
in_repo checkout -q main
EVENT=push PUSH_START="${start}" PUSH_PASSED=true scan
assert "a start that is not in the history of the commit is not used" error "base cannot be determined"

fresh
EVENT=push PUSH_ERROR="the runs cannot be listed" scan
assert "why the start cannot be told is an error of the scan" error "the runs cannot be listed"
assert "and security-report is told why" test "$(handed error)" = "the runs cannot be listed"

fresh
start="$(in_repo rev-parse HEAD)"
write version.txt one
commit one
EVENT=push REF_TYPE=tag PUSH_START="${start}" PUSH_PASSED=true scan
assert "a tag compares with where it is judged from too" seen base/version.txt base

fresh
scan
assert "outside a push nothing is said about a start" test ! -e "${results}/push-start"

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
assert "the image is fixed by digest" called "${SEMGREP}"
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
# Not every shared repo has the action shellcheck. Without it there is no second
# pin that could differ.
if [ -f "${REPO_ROOT}/shellcheck/shellcheck.sh" ]; then
  assert "with the image of the action shellcheck" called "$(sed -n "s/^image='\(.*\)'.*/\1/p" "${REPO_ROOT}/shellcheck/shellcheck.sh")"
fi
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
assert "with zizmor fixed by digest" called "${ZIZMOR}"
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

# The settings that judge a change are the ones it is compared with.
# changed_settings CONTENT: the pull request leaves .github/zizmor.yml so; with no
# CONTENT it removes it.
changed_settings() {
  in_repo checkout -q -b change
  if [ -n "$1" ]; then
    write .github/zizmor.yml "$1"
  else
    rm "${REPO}/.github/zizmor.yml"
  fi
  commit change
  head_of_pr="$(in_repo rev-parse HEAD)"
  in_repo checkout -q main
  in_repo merge -q --no-ff change -m merge
}
used() {
  cat "${TMP}/run/seen/zizmor-$1.config" 2>/dev/null
}
waits='["the change of .github/zizmor.yml counts only once it is in the base"]'

workflow_files
commit files
changed_settings 'rules: {}'
tool_scan zizmor
assert "a .github/zizmor.yml that the change adds is not used" grep -q -F '"*": hash-pin' "${TMP}/run/seen/zizmor-head.config"
assert "not on the base either" grep -q -F '"*": hash-pin' "${TMP}/run/seen/zizmor-base.config"
assert "and the report says that it waits" is .excluded "${waits}"

workflow_files
write .github/zizmor.yml 'rules: {}'
commit files
changed_settings 'rules: {off: 1}'
tool_scan zizmor
assert "a change of the file does not judge itself" test "$(used head)" = 'rules: {}'
assert "the report names the file in use and the change" is .excluded \
  '["the .github/zizmor.yml of the repository replaces the shared zizmor settings","the change of .github/zizmor.yml counts only once it is in the base"]'
EVENT=schedule tool_scan zizmor
assert "a scheduled run takes the file that is there" test "$(used head)" = 'rules: {off: 1}'

workflow_files
write .github/zizmor.yml 'rules: {}'
commit files
changed_settings ''
tool_scan zizmor
assert "a removed file still judges the change that removes it" test "$(used head)" = 'rules: {}'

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

# --- Python requirements --------------------------------------------------

section "python: what is resolved"

# readable: security-report takes the result file in "result" as one.
readable() {
  python3 -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import evaluate; evaluate.read_result(sys.argv[2])' \
    "${REPO_ROOT}/security-report" "${result}" 2>/dev/null
}

# python_scan: a run with the Python version that a caller gives.
python_scan() {
  PYTHON_VERSION="${PYTHON_VERSION-3.11}" scan
}

examined() {
  is "[.head.examined[] | select(.path == \"$1\") | .count]" "$2"
}

# A change to the application only; the requirements are the same in both.
python_repo() {
  fresh
  write requirements.txt $'# runtime\nflask>=3\nhttpx>=0.27'
  write requirements-dev.txt $'-r requirements.txt\npytest>=9'
  commit requirements
  merged
}

# changed_repo FILE CONTENT: the change writes FILE anew.
changed_repo() {
  in_repo checkout -q -b change
  write "$1" "$2"
  commit more
  head_of_pr="$(in_repo rev-parse HEAD)"
  in_repo checkout -q main
  in_repo merge -q --no-ff change -m merge
}

python_repo
python_scan
assert "requirements.txt with only >= is resolved, and examined shows the number under its path" \
  examined requirements.txt '[2]'
assert "requirements-dev.txt that includes it is resolved with it" examined requirements-dev.txt '[3]'
assert "without errors" no_errors
assert "security-report can read the result of resolved files" readable
assert "files that are equal in head and base are resolved once" test "$(grep -c '^uv-read' "${TMP}/run/calls")" -eq 2
assert "and used for both" is '[.base.examined[] | select(.path | startswith("requirements")) | .count]' '[3,2]'
assert "no build script of a package is run" called "--no-build"
assert "no settings file of the change takes part" called "--no-config"
assert "no other Python is downloaded" called "--no-python-downloads"
assert "and the runner's own one resolves" called "--system"
assert "for the Python version of the caller" called "--python-version 3.11"
assert "for the glibc of the runner" called "--python-platform x86_64-manylinux_2_39"
assert "with a cache of this run" called "--cache-dir ${TMP}/run/temp/security-scan."
assert "uv is the pinned version" called "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz"
assert "no file of the repository changes" test -z "$(in_repo status --porcelain)"

fresh
write requirements.txt 'flask>=3'
merged
python_scan
assert "a file that is new with the change is resolved for the head only" test "$(grep -c '^uv-read' "${TMP}/run/calls")" -eq 1

fresh
write requirements.txt 'flask>=3'
commit requirements
changed_repo requirements.txt $'flask>=3\nvuln-new>=1'
python_scan
assert "the base is resolved with its own files" called "uv-read base requirements.txt"
assert "so a package that the change adds is not in the base" is \
  '[(.head.findings | length), (.base.findings | length)]' '[1,0]'

fresh
write requirements.txt 'flask>=3'
write requirements-dev.txt '-r requirements.txt'
commit requirements
changed_repo requirements.txt 'flask>=4'
python_scan
assert "a file whose included file changed is resolved again for the base" called "uv-read base requirements-dev.txt"

fresh
write requirements.txt $'vuln-old==1.0\nflask>=3'
commit requirements
merged
report head '.Results += [{"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip",
  "Packages": [{"ID": "vuln-old@1.0", "Name": "vuln-old", "Locations": [{"StartLine": 1}]}],
  "Vulnerabilities": [{"VulnerabilityID": "CVE-vuln-old", "PkgName": "vuln-old", "PkgID": "vuln-old@1.0", "Severity": "HIGH"}]}]'
python_scan
assert "a finding of a resolved file is listed once, under the path of the original file" is \
  '[.head.findings[] | select(.rule == "CVE-vuln-old") | [.key, .path, .count, .line]]' \
  '[["requirements.txt|vuln-old|CVE-vuln-old","requirements.txt",1,0]]'
assert "and the packages of that file are not counted twice" examined requirements.txt '[2]'

fresh
write requirements.txt '# nothing'
merged
python_scan
assert "a file that declares nothing is not resolved" not_called "uv pip compile"
assert "and is listed with no packages" examined requirements.txt '[0]'

section "python: what cannot be resolved"

python_repo
PYTHON_VERSION='' python_scan
assert "python-version missing while such files exist is an error" error "python-version is not given"
assert "that names them" error "requirements-dev.txt"

fresh
merged
PYTHON_VERSION='' python_scan
assert "without such files no version is asked for" no_errors

for value in 3 '3.11;x' latest; do
  python_repo
  PYTHON_VERSION="${value}" python_scan
  assert "python-version \"${value}\" is refused" test "${status}" -ne 0
done

fresh
write requirements.txt 'unresolvable>=1'
merged
python_scan
assert "a resolution that fails is an error naming the file" error "requirements.txt could not be resolved"
assert "and what uv says is not read as a runner command" logged "::stop-commands::"

fresh
write requirements.txt 'flask>=3'
merged
UVSUM=0000 python_scan
assert "uv with a wrong checksum is not run" not_called "uv pip compile"
assert "and that is an error" error "uv does not have the expected checksum"

# refused DESCRIPTION LINE WORD
refused() {
  fresh
  write requirements.txt "$2"$'\nflask>=3'
  merged
  python_scan
  assert "$1" error "$3"
  assert "and is not resolved" not_called "uv pip compile"
}

refused "a file that names its own package index is refused" '--index-url https://example.invalid/simple' "where packages come from"
refused "so is a further index" '--extra-index-url=https://example.invalid/simple' "where packages come from"
refused "and a short option for one" '-ihttps://example.invalid/simple' "where packages come from"
refused "a variable of the job cannot be put into a requirement" 'a @ https://example.invalid/${TOKEN}' "variable"
refused "an included file outside the repository is refused" '-r ../outside.txt' "not a tracked file"
refused "so is an included address" '-c https://example.invalid/constraints.txt' "not a tracked file"
# uv reads each of these as an option that names an index.
refused "a byte-order mark cannot hide an option" $'\xef\xbb\xbf--index-url https://example.invalid/simple' "where packages come from"
refused "nor can a comment that ends in a backslash" $'# note \\\n--index-url https://example.invalid/simple' "where packages come from"

fresh
python3 -c 'import sys; open(sys.argv[1], "wb").write("--index-url https://example.invalid/simple\nflask\n".encode("utf-16"))' \
  "${REPO}/requirements.txt"
commit utf16
merged
python_scan
assert "a file that is not plain UTF-8 text is refused" error "requirements.txt cannot be read"
assert "and is not resolved" not_called "uv pip compile"

fresh
write requirements.txt 'a @ https://example.invalid/a.whl'
merged
python_scan
assert "a package that is named by its address cannot be checked and is an error" error "by an address"

# --- Maven ----------------------------------------------------------------

section "maven: the job that resolves"

pom() {
  printf '<project><dependencies><dependency><artifactId>%s</artifactId></dependency></dependencies></project>' "$1"
}

# maven_job: the run of the job that only resolves.
maven_job() {
  ONLY=maven-packages CODE_RULES='' scan
  files="$(sed -n 's/^maven-files=//p' "${TMP}/run/output")"
}

fresh
write engine/pom.xml "$(pom a)"
write tools/pom.xml "$(pom b)"
commit poms
merged
maven_job
assert "only maven-packages: ends well without the input code-rules" test "${status}" -eq 0
assert "every tracked pom.xml of the head is resolved" test "$(grep -c '^mvn-side head' "${TMP}/run/calls")" -eq 2
assert "with dependency:resolve" called "dependency:resolve"
assert "pom.xml files that are equal in the base are not resolved again" not_called "mvn-side base"
assert "only POM files are handed over" test "$(cd "${files}" && find . -type f)" = ./org/example/of-head/1.0/of-head-1.0.pom
assert "nothing is scanned" test -z "$(grep -E '^(trivy|docker)' "${TMP}/run/calls")"
assert "and no result is written" test -z "$(grep '^results=' "${TMP}/run/output")"

fresh
write engine/pom.xml "$(pom a)"
commit poms
changed_repo engine/pom.xml "$(pom b)"
maven_job
assert "a pom.xml that differs is resolved for the base too" called "mvn-side base"
assert "into the same new local repository" test "$(grep -o 'maven.repo.local=[^ ]*' "${TMP}/run/calls" | sort -u | wc -l | tr -d ' ')" = 1
assert "and both are handed over" test "$(cd "${files}" && find . -type f | wc -l | tr -d ' ')" = 2

fresh
write engine/pom.xml "$(pom a)"
merged
MVN_FAILS_ON=head maven_job
assert "when Maven fails, the step fails" test "${status}" -ne 0
assert "and hands nothing over" test -z "${files}"
assert "what Maven says is not read as a runner command" logged "::stop-commands::"

fresh
merged
maven_job
assert "without a tracked pom.xml the step fails" test "${status}" -ne 0

fresh
merged
ONLY=other scan
assert "another value of only is refused" test "${status}" -ne 0

section "maven: the job with the verdict"

# zip_of NAME...: an artifact of these files, and the digest of it.
zip_of() {
  python3 -I -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as archive:
    for name in sys.argv[2:]:
        archive.writestr(name, "<project/>")' "${TMP}/run/reports/artifact.zip" "$@"
  digest="$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${TMP}/run/reports/artifact.zip")"
  echo '{"artifacts": [{"id": 7, "name": "security-maven", "expired": false}]}' >"${TMP}/run/reports/artifacts.json"
}

# fetch [NAME] [DIGEST]: the step that gets the files, and its two outputs.
fetch() {
  : >"${TMP}/run/fetched"
  env PATH="${TMP}/bin:${PATH}" CALLS="${TMP}/run/calls" REPORTS="${TMP}/run/reports" \
    RUNNER_TEMP="${TMP}/run/temp" GITHUB_OUTPUT="${TMP}/run/fetched" GITHUB_REPOSITORY=example-owner/app \
    GITHUB_RUN_ID=1 GH_TOKEN=the-token NAME="${1:-security-maven}" \
    NEEDS="{\"maven-packages\":{\"result\":\"success\",\"outputs\":{\"security-maven\":\"${2:-${digest}}\"}}}" \
    bash "${REPO_ROOT}/security-scan/maven-files.sh" >"${TMP}/run/fetch-log" 2>&1
  fetch_status=$?
  home="$(sed -n 's/^home=//p' "${TMP}/run/fetched")"
  why="$(sed -n 's/^error=//p' "${TMP}/run/fetched")"
}

maven_scan() {
  MAVEN_PACKAGES=security-maven MAVEN_FILES_HOME="${home}" MAVEN_FILES_ERROR="${why}" scan
}

POMS='{"Target": "engine/pom.xml", "Class": "lang-pkgs", "Type": "pom",
  "Packages": [{"ID": "g:a:1", "Name": "g:a"}, {"ID": "g:b:1", "Name": "g:b"}],
  "Vulnerabilities": [{"VulnerabilityID": "CVE-9", "PkgName": "g:a", "PkgID": "g:a:1", "Severity": "HIGH"}]}'

pom_repo() {
  fresh
  write engine/pom.xml "$(pom a)"
  commit poms
  merged
  report head ".Results += [${POMS}]"
  report base ".Results += [${POMS}]"
  zip_of org/example/a/1.0/a-1.0.pom
  fetch
}

pom_repo
assert "the files are fetched and checked by digest" test "${fetch_status}" -eq 0 -a -n "${home}" -a -z "${why}"
assert "with the token of the job" called "token=the-token"
assert "they are put where Maven keeps them" test -f "${home}/.m2/repository/org/example/a/1.0/a-1.0.pom"
maven_scan
assert "Trivy reads them from a home folder of its own" called "trivy-home head ${home}"
assert "for the base too" called "trivy-home base ${home}"
assert "and asks no server" test "$(grep -c '^trivy fs' "${TMP}/run/calls")" -eq "$(grep '^trivy fs' "${TMP}/run/calls" | grep -c -e '--offline-scan')"
assert "the packages are examined" examined engine/pom.xml '[2]'
assert "without errors" no_errors
assert "with equal pom.xml files the findings of the head are those of the base" \
  is '([.head.findings[].key] == [.base.findings[].key]) and (.head.findings | length) == 1' true

pom_repo
fetch security-maven "$(printf '0%.0s' {1..64})"
assert "a digest that differs gives no files" test "${fetch_status}" -eq 0 -a -z "${home}" -a -n "${why}"
maven_scan
assert "and is an error of the scanner" error "does not have the digest"

pom_repo
echo '{"artifacts": []}' >"${TMP}/run/reports/artifacts.json"
fetch
maven_scan
assert "a missing artifact is an error" error "there is no artifact security-maven"

pom_repo
zip_of org/example/a/1.0/a-1.0.pom org/example/a/1.0/a-1.0.jar
fetch
assert "something other than a POM file in it gives no files" test -z "${home}"
maven_scan
assert "and is an error" error "other than a POM file"

pom_repo
fetch security-xcode
assert "no other artifact is taken for the Maven files" test -z "${home}" -a -n "${why}"

pom_repo
MAVEN_PACKAGES=security-maven scan
assert "files that were not fetched are an error" error "Maven files were not fetched"

fresh
write engine/pom.xml "$(pom a)"
merged
report head ".Results += [${POMS}]"
scan
assert "a tracked pom.xml without the input maven-packages is an error naming the file" \
  error "engine/pom.xml is tracked and the input maven-packages is not given"

fresh
write engine/pom.xml '<project><m:dependencies><m:dependency/></m:dependencies></project>'
merged
MAVEN_PACKAGES=security-maven MAVEN_FILES_HOME="${TMP}/run" scan
assert "a pom.xml with a dependency written in another way is not taken as empty" error "engine/pom.xml"

# --- Terraform variables --------------------------------------------------

section "terraform variables"

VARS=.github/security-scan-variables.json

variables_repo() {
  fresh
  write infra/main.tf 'locals {}'
  write "${VARS}" '{"bucket_name": "made-up", "count": 1}'
  commit infra
  changed_repo "${VARS}" '{"bucket_name": "of-the-change"}'
  report head ".Results += [$(config infra terraform)]"
  report base ".Results += [$(config infra terraform)]"
}

given() {
  [ "$(jq -c . "${TMP}/run/seen/tfvars-$1.json" 2>/dev/null)" = "$2" ]
}

variables_repo
printf '{"bucket_name": "of-the-working-folder"}\n' >"${REPO}/${VARS}"
TFVARS="${VARS}" scan
assert "the JSON file of the scanned commit is passed to Trivy" given head '{"bucket_name":"of-the-change"}'
assert "the file of the change is used for the base too" given base '{"bucket_name":"of-the-change"}'
assert "without errors" no_errors
assert "and the report says so" is .covers "\"dependencies and configuration, Terraform with the variables of ${VARS}\""

# bad DESCRIPTION PATH CONTENT WORD: a settings file that is not used.
bad() {
  variables_repo
  if [ -n "$3" ]; then
    write "$2" "$3"
    commit bad
  fi
  EVENT=push PUSH_START="$(in_repo rev-parse HEAD~1)" TFVARS="$2" scan
  assert "$1" error "$4"
  assert "and Trivy does not get it" not_called "--tf-vars"
}

bad "a path that git does not track is an error" other.json '' "not a tracked file"
bad "a path that leads outside is an error" ../x.json '' "not a tracked file"
bad "a name that does not end in .json is an error" vars.tfvars 'a = 1' "does not end in .json"
bad "a key that looks like a secret is an error" v.json '{"db_password": "x"}' "looks like a secret"
bad "also a nested one" v.json '{"a": [{"API_KEY": "x"}]}' "looks like a secret"
bad "also a token" v.json '{"cloud-token": "x"}' "looks like a secret"
bad "a file that is not JSON is an error" v.json 'no' "cannot be read"

variables_repo
write v.json '{"key_pair_name": "made-up", "ssh_cidrs": [], "static_ip_name": "x"}'
commit names
EVENT=push PUSH_START="$(in_repo rev-parse HEAD~1)" TFVARS=v.json scan
assert "names of keys and addresses are no secrets" no_errors

# --- Objective-C and Swift ------------------------------------------------

section "objective-c and swift: what is read"

mobsf_scan() {
  tool_scan mobsfscan
}

FILES='Objective-C and Swift files'

files_read() {
  is '[.head.examined[] | [.path, .count, .unit]]' "[[\"${FILES}\",$1,\"files\"]]"
}

not_installed() {
  not_called "python3 -I -m venv" && not_called "pip " && not_called "mobsfscan --json"
}

fresh
write tool.py 'x = 1'
merged
mobsf_scan
assert "without Objective-C or Swift files mobsfscan is not installed and not run" not_installed
assert "and the count is 0" files_read 0
assert "without errors" no_errors

fresh
write Pods/a.m 'INFOPATTERN'
commit pods
merged
EXCLUDE=Pods/ mobsf_scan
assert "files that are all excluded do not get it installed" not_installed
assert "and the exclusion is listed" is '.excluded' '["Pods (1 file)"]'

# Three files: one of each severity, and one of each kind of source file.
apple_repo() {
  fresh
  write App/Inspector.swift $'import Foundation\nERRORPATTERN'
  write fixtures/Legacy.M 'WARNPATTERN'
  write spec/Bridge.mm 'INFOPATTERN'
  commit apple
  merged
}

apple_repo
mobsf_scan
assert "ERROR is high, WARNING is medium and INFO is low" is \
  '[.head.findings[] | select(.path != "(no file)") | [.rule, .path, .severity, .line]]' \
  '[["ios_error","App/Inspector.swift","high",2],["ios_warn","fixtures/Legacy.M","medium",1],["ios_info","spec/Bridge.mm","low",1]]'
assert "a finding without a file uses the rule and an empty path as its key" is \
  '[.head.findings[] | select(.path == "(no file)") | [.rule, .key, .severity, .line]]' '[["ios_missing","ios_missing|","low",0]]'
assert "the count is the number of tracked files that were passed to it" files_read 3
assert "without errors, so a path that mobsfscan would skip by its name is read too" no_errors
assert "it gets copies under plain names, and .mm as .m" test \
  "$(cd "${TMP}/run/seen/mobsfscan-head" && echo *)" = "000001.swift 000002.m 000003.m"
assert "the install takes only what is listed with a hash" called "--require-hashes"
assert "and only finished packages, so that no build script runs" called "--only-binary :all:"
assert "from no cache" called "--no-cache-dir"
assert "from the list of the action" called "-r ${REPO_ROOT}/security-scan/requirements/mobsfscan.txt"
assert "once for both sides" test "$(grep -c '^pip ' "${TMP}/run/calls")" -eq 1
assert "Semgrep inside it sends no metrics" called "mobsfscan-env SEMGREP_SEND_METRICS=off"
assert "no file of the repository changes" test -z "$(in_repo status --porcelain)"
assert "the report says what it covers" is .covers '"Objective-C and Swift patterns"'
assert "security-report can read the result, also with a finding that has no file" readable

fresh
write App/a.swift $'ERRORPATTERN // mobsf-ignore: ios_error\nWARNPATTERN // NoSemgrep\nINFOPATTERN // nosem: x'
merged
mobsf_scan
assert "a comment of the change cannot switch a finding off" is \
  '[.head.findings[] | select(.path != "(no file)") | .rule]' '["ios_error","ios_warn","ios_info"]'

fresh
write App/a.swift $'SECRETPATTERN'
merged
mobsf_scan
assert "the secret rule is left out" is '[.head.findings[] | select(.path != "(no file)") | .rule]' '[]'

section "objective-c and swift: what the base has"

fresh
write App/a.swift 'ERRORPATTERN'
commit apple
changed_repo App/a.swift $'// moved\n// down\nERRORPATTERN\nWARNPATTERN'
mobsf_scan
assert "a finding on a moved line is the same in head and base, a new one is not" is \
  '([.base.findings[].key] | sort) as $old | [.head.findings[] | select(.path != "(no file)" and (.key as $k | $old | index($k) | not)) | .rule]' \
  '["ios_warn"]'

fresh
changed_repo App/a.swift 'ERRORPATTERN'
mobsf_scan
assert "without such files in the base, its findings are empty, not unknown" is '.base.findings' '[]'

section "objective-c and swift: what cannot be read"

one_file() {
  fresh
  write App/a.swift "$1"
  merged
}

one_file $'BROKEN\nERRORPATTERN'
mobsf_scan
assert "a file that could not be parsed is an error naming it" error "could not read all of App/a.swift"

one_file $'#Preview {\n}\n#Playground {\n}\n@available(iOS 17, *)\n#Preview(traits: .x) {\n}\nERRORPATTERN'
mobsf_scan
assert "the word of a #Preview or #Playground macro that cannot be parsed is no error" no_errors
assert "and the report says that it was left out" is '.excluded' \
  '["the first words of 3 #Preview or #Playground macros, which cannot be parsed; the code in them is read"]'
assert "the rest of the file is read" is '[.head.findings[] | select(.path != "(no file)") | .rule]' '["ios_error"]'

one_file '#Preview { WIDE }'
mobsf_scan
assert "a part that cannot be parsed and holds more than the word is an error" error "could not read all of App/a.swift"

one_file "$(python3 -c 'print("x" * 1000001)')"
mobsf_scan
assert "a file that is too large for it is an error" error "did not examine 1 file: App/a.swift"
assert "and is not counted" files_read 0

for status_ in 1 2; do
  one_file 'ERRORPATTERN'
  MOBSF_FAILS=head MOBSF_STATUS="${status_}" mobsf_scan
  assert "status ${status_} without a result is an error" error "there is no readable report of the head"
done
assert "a status that no finding explains is named" error "mobsfscan ended with status 2 on the head"

one_file 'ERRORPATTERN'
PIP_FAILS=1 mobsf_scan
assert "an install that fails is an error" error "mobsfscan could not be installed"
assert "and nothing is said to be examined" is '.head.examined[0].path' "\"${FILES} (the scan failed)\""
assert "what pip says is not read as a runner command" logged "::stop-commands::"

section "objective-c and swift: the list of packages"

requirements_are_pinned() {
  python3 -I -c '
import sys
text = open(sys.argv[1]).read().replace("\\\n", " ")
lines = [x for x in text.splitlines() if x.strip() and not x.lstrip().startswith("#")]
sys.exit(0 if lines and all("==" in x and "--hash=sha256:" in x for x in lines)
         and any(x.startswith("mobsfscan==" + sys.argv[2] + " ") for x in lines) else 1)' \
    "${LIST}" "${MOBSFSCAN_VERSION}"
}

# The bot reads the command in the head of the list and runs it again. It refuses
# an option that it does not know, such as --python-platform, and then no longer
# reports new versions.
renewable() {
  grep -q -E '^#    uv pip compile --generate-hashes --python-version=3\.[0-9]+ security-scan/requirements/mobsfscan\.in --output-file=security-scan/requirements/mobsfscan\.txt$' "${LIST}"
}

assert "one version of mobsfscan is asked for, with three numbers" \
  test "$(grep -c -E '^mobsfscan==[0-9]+\.[0-9]+\.[0-9]+$' "${REPO_ROOT}/security-scan/requirements/mobsfscan.in")" -eq 1
assert "every package is fixed by version and hash, and mobsfscan has that version" requirements_are_pinned
assert "the head of the list holds the command that the bot runs again" renewable

# --- GitHub's dependency review -------------------------------------------

section "dependency review"

# change NAME SEVERITY GHSA [MANIFEST] [ECOSYSTEM] [TYPE] [VERSION]: one entry
# of the output vulnerable-changes of actions/dependency-review-action.
change() {
  jq -cn --arg n "$1" --arg s "$2" --arg g "$3" --arg m "${4:-package-lock.json}" \
    --arg e "${5:-npm}" --arg t "${6:-added}" --arg v "${7:-1.0.0}" \
    '{change_type: $t, manifest: $m, ecosystem: $e, name: $n, version: $v, scope: "runtime",
      vulnerabilities: [{severity: $s, advisory_ghsa_id: $g, advisory_summary: "Review title",
        advisory_url: ("https://github.com/advisories/" + $g)}]}'
}
# review CHANGE...: the whole output.
review() {
  printf '%s\n' "$@" | jq -cs .
}
# reviewed OUTPUT: a pull request on which the action expects the output.
reviewed() {
  DEPENDENCY_REVIEW="$1" DEPENDENCY_REVIEW_EXPECTED=true scan
}
# FINDINGS: rule, other ids, key, severity and count of each finding of the head.
FINDINGS='[.head.findings[] | [.rule, .also, .key, .severity, .count]]'

fresh
merged
report head ".Results[0].Vulnerabilities = [$(vulnerability CVE-1 HIGH)]"
reviewed "$(review "$(change a high GHSA-x)")"
assert "dependency review: the scan ends with a result without errors" no_errors
assert "a vulnerability that Trivy and dependency review both report is one finding with both ids" \
  is "${FINDINGS}" '[["CVE-1",["GHSA-x"],"package-lock.json|a|CVE-1","high",1]]'

fresh
merged
report head ".Results[0].Vulnerabilities = [$(vulnerability CVE-1 MEDIUM)]"
reviewed "$(review "$(change a critical GHSA-x)")"
assert "where the two differ, the higher severity counts" \
  is "${FINDINGS}" '[["CVE-1",["GHSA-x"],"package-lock.json|a|CVE-1","critical",1]]'

fresh
merged
reviewed "$(review "$(change b critical GHSA-y)" "$(change c moderate GHSA-z)")"
assert "what only dependency review reports is a finding of its own" \
  is "${FINDINGS}" '[["GHSA-y",[],"package-lock.json|b|GHSA-y","critical",1],["GHSA-z",[],"package-lock.json|c|GHSA-z","medium",1]]'
assert "it names the manifest, the package and the title of the advisory" \
  is '[.head.findings[0] | .path, .package, .title]' '["package-lock.json","b","Review title"]'
assert "it is not in what the change is compared with" is '.base.findings' '[]'

fresh
merged
reviewed "$(review "$(change b high GHSA-y package-lock.json npm added 1.0.0)" \
  "$(change b high GHSA-y package-lock.json npm added 2.0.0)")"
assert "two added versions with one advisory are one finding" \
  is "${FINDINGS}" '[["GHSA-y",[],"package-lock.json|b|GHSA-y","high",1]]'

fresh
merged
report head '.Results += [{Target: "requirements.txt", Class: "lang-pkgs", Type: "pip",
  Packages: [{ID: "Flask_Cors@1", Name: "Flask_Cors"}],
  Vulnerabilities: [{VulnerabilityID: "CVE-9", VendorIDs: ["GHSA-p"], PkgName: "Flask_Cors",
    PkgID: "Flask_Cors@1", Severity: "HIGH", Title: "T"}]}]'
reviewed "$(review "$(change flask-cors high GHSA-p requirements.txt pip)")"
assert "a Python package is the same however its name is written" \
  is "${FINDINGS}" '[["CVE-9",["GHSA-p"],"requirements.txt|Flask_Cors|CVE-9","high",1]]'

fresh
merged
reviewed "$(review "$(change b high GHSA-y package-lock.json npm removed)")"
assert "a removed package is no finding" is "${FINDINGS}" '[]'
assert "and no error" no_errors

fresh
merged
reviewed '[]'
assert "a review that found nothing is no error" no_errors

fresh
merged
reviewed ''
assert "on a pull request, no output of a review that is expected is an error" \
  error "the dependency review gave no output"

fresh
merged
scan
assert "without saying that a review is expected, none is no error" no_errors

fresh
start="$(in_repo rev-parse HEAD)"
write version.txt pushed
commit pushed
EVENT=push PUSH_START="${start}" reviewed ''
assert "a run that is not a pull request has no review and no error" no_errors

fresh
reviewed_output='not a list'
merged
reviewed "${reviewed_output}"
assert "an output that cannot be read is an error" error "the output of the dependency review cannot be read"

fresh
merged
reviewed '[{"change_type": "added"}]'
assert "an entry without its fields is an error" error "the output of the dependency review cannot be read"

fresh
merged
DEPENDENCY_REVIEW_EXPECTED=yes scan
assert "dependency-review-expected must be true or false" test "${status}" -ne 0
assert "and the message says so" logged "dependency-review-expected must be true or false"

section "the Maven packages of a push"

# A change of the pom.xml since the job last passed, and a commit after it.
fresh
write engine/pom.xml "$(pom a)"
commit poms
start="$(in_repo rev-parse HEAD)"
write engine/pom.xml "$(pom b)"
commit changed
write version.txt after
commit after
EVENT=push PUSH_START="${start}" PUSH_PASSED=true maven_job
assert "they are resolved for the head and for where the push is judged from" \
  test "${status}-$(grep -c '^mvn-side base' "${TMP}/run/calls")" = 0-1
EVENT=push PUSH_ERROR="the runs cannot be listed" maven_job
assert "without a start the job fails" test "${status}" -ne 0

section "a base that cannot be read on a push"

# The start moves only when a push passes, so what fails on the commit compared
# with fails on every push that follows.

# warned TEXT: the report is to name it.
warned() {
  grep -q -F -- "$1" "${results}/warnings"
}

# since_base: the run of a push judged from the commit before the checked out one.
since_base() {
  EVENT=push PUSH_START="$(in_repo rev-parse HEAD~1)" PUSH_PASSED=true "$@"
}

# Without a report to copy, the stand-in for Trivy fails on that side.
fresh
merged
rm "${TMP}/run/reports/base.json"
since_base scan
assert "a base that Trivy fails on is no error on a push" no_errors
assert "it is named as a warning" warned "Trivy failed on the base"
assert "and the base is empty, so every finding counts as new" is '.base.findings' '[]'
scan
assert "on a pull request it is an error, as before" error "Trivy failed on the base"
fresh
merged
rm "${TMP}/run/reports/head.json"
since_base scan
assert "and the head has no such leave on a push" error "Trivy failed on the head"

fresh
merged
echo 'not json' >"${TMP}/run/reports/base.json"
since_base scan
assert "an unreadable report of Trivy on the base is a warning on a push" warned "trivy: there is no readable report of the base"
assert "with an empty base" is '.base.findings' '[]'
assert "and no error" no_errors

code_repo
SEMGREP_FAILS_ON=base since_base code_scan
assert "Semgrep failing on the base is a warning on a push" no_errors
assert "named" warned "Semgrep ended with status 2 on the base"
assert "with an empty base, not an absent one" is '.base.findings' '[]'
SEMGREP_FAILS_ON=head since_base code_scan
assert "on the head it stays an error" error "Semgrep ended with status 2 on the head"

code_repo
echo 'not json' >"${TMP}/run/reports/semgrep-base.json"
since_base code_scan
assert "an unreadable report of the base is a warning on a push" no_errors
assert "that names the scanner" warned "semgrep: there is no readable report of the base"
assert "and the base is empty" is '.base.findings' '[]'
code_scan
assert "on a pull request it is an error" error "no readable report of the base"

fresh
write compose.yml 'services: {}'
commit compose
write version.txt after
commit after
COMPOSE_FAILS_ON=base since_base tool_scan compose
assert "the own rules failing on the base are a warning on a push" no_errors
assert "and their base is empty" is '.base.findings' '[]'
COMPOSE_FAILS_ON=head since_base tool_scan compose
assert "not on the head" error "the rules ended with status 2 on the head"

fresh
write requirements.txt 'unresolvable>=1'
commit broken
write requirements.txt 'flask>=3'
commit mended
PYTHON_VERSION=3.12 since_base scan
assert "requirements of the base that cannot be resolved are a warning on a push" no_errors
assert "named with the file" warned "requirements.txt could not be resolved"

fresh
write requirements.txt 'unresolvable>=1'
commit broken
changed_repo requirements.txt 'flask>=3'
PYTHON_VERSION=3.12 scan
assert "on a pull request a base that cannot be resolved is an error, as before" error "requirements.txt could not be resolved"

fresh
write requirements.txt $'--index-url https://example.invalid/simple\nflask'
commit refused
write requirements.txt 'flask>=3'
commit mended
PYTHON_VERSION=3.12 since_base scan
assert "also requirements of the base that are refused unread" no_errors
assert "which are named" warned "has an option that may say where packages come from"

fresh
write requirements.txt 'flask>=3'
commit fine
write requirements.txt 'unresolvable>=1'
commit broken
PYTHON_VERSION=3.12 since_base scan
assert "requirements of the head that cannot be resolved stay an error" error "requirements.txt could not be resolved"

fresh
write engine/pom.xml "$(pom a)"
commit poms
write engine/pom.xml "$(pom b)"
commit changed
MVN_FAILS_ON=base since_base maven_job
assert "Maven failing on the base ends well on a push" test "${status}" -eq 0
assert "with a warning on the run" logged "::warning::security-scan: Maven could not resolve the packages of the commit compared with"
assert "and the head's files handed over" test -n "${files}"
MVN_FAILS_ON=base PR_HEAD_SHA='' EVENT=push PUSH_START="$(in_repo rev-parse HEAD~1)" maven_job
assert "with no pass too" test "${status}" -eq 0
MVN_FAILS_ON=head since_base maven_job
assert "on the head it fails" test "${status}" -ne 0

section "warnings of a weekly run"

fresh
EVENT=schedule AGE_WARNING="the newest push run is old" scan
assert "what push-age.sh says is handed to the report" warned "the newest push run is old"
assert "and shown on the run" logged "::warning::security-scan: the newest push run is old"
assert "it is no error of a scan" no_errors

fresh
write version.txt one
commit one
PUSH_FIRST=true since_base scan
assert "that the start is the first commit is handed on" test "$(handed first)" = true
since_base scan
assert "and not said otherwise" test "$(handed first)" = false

# --- the action -----------------------------------------------------------

section "the action"

# step ID: the lines of one step of the action.
step() {
  awk -v id="$1" '
    function keep() { if (index(block, "id: " id "\n")) printf "%s", block }
    /^    - / { keep(); block = "" }
    /^    - / || block != "" { block = block $0 "\n" }
    END { keep() }' "${ACTION}"
}

in_step() {
  step "$1" | grep -q -F -- "$2"
}

assert "no scan result is uploaded: the only upload is of the Maven files" test \
  "$(grep -c -F 'uses: actions/upload-artifact@' "${ACTION}")" -eq 1
assert "it is security-maven" in_step upload "name: security-maven"
assert "and happens only in the run for the Maven packages" in_step upload "if: inputs.only == 'maven-packages'"
assert "its digest is the output digest" grep -q -F 'value: ${{ steps.upload.outputs.artifact-digest }}' "${ACTION}"
assert "the token is given to three steps" test "$(grep -c -F 'GH_TOKEN' "${ACTION}")" -eq 3
assert "the one that asks about the age of the earlier pushes" in_step age 'GH_TOKEN: ${{ inputs.github-token }}'
assert "which runs on a weekly or manual run only" in_step age \
  "if: inputs.only == '' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')"
assert "and whose warning reaches the scan" in_step scan 'AGE_WARNING: ${{ steps.age.outputs.warning }}'
assert "as does whether the start is the first commit" in_step scan 'PUSH_FIRST: ${{ steps.push.outputs.first }}'
assert "the one that fetches the files" in_step maven 'GH_TOKEN: ${{ inputs.github-token }}'
assert "and the one that asks about the earlier pushes" in_step push 'GH_TOKEN: ${{ inputs.github-token }}'
assert "not the one that runs the scanners" test -z "$(step scan | grep -i token)"
assert "every new input reaches a script through env" test \
  "$(grep -c -E '(ONLY|PYTHON_VERSION|TFVARS|MAVEN_PACKAGES): \$\{\{ inputs\.(only|python-version|tfvars|maven-packages) \}\}' "${ACTION}")" -eq 4
assert "code-rules has no default" test -z "$(sed -n '/^  code-rules:/,/^  exclude:/p' "${ACTION}" | grep -E '^ *default:')"
assert "the inputs reach the script through env" test "$(grep -c -E 'CODE_RULES: \$\{\{ inputs.code-rules \}\}|EXCLUDE: \$\{\{ inputs.exclude \}\}' "${ACTION}")" -eq 2
# shellcheck disable=SC2016 # the text is looked for as it is written
assert "the output of dependency review reaches the script through env" \
  in_step scan 'DEPENDENCY_REVIEW: ${{ inputs.dependency-review }}'
# shellcheck disable=SC2016
assert "and whether it is expected" \
  in_step scan 'DEPENDENCY_REVIEW_EXPECTED: ${{ inputs.dependency-review-expected }}'
assert "no review is expected by default" test \
  "$(sed -n '/^  dependency-review-expected:/,/^  [a-z-]*:$/p' "${ACTION}" | grep -c -F "default: 'false'")" -eq 1
# shellcheck disable=SC2016 # the text is looked for as it is written
assert "the folder of the results is its output" grep -q -F 'value: ${{ steps.scan.outputs.results }}' "${ACTION}"

finish
