#!/usr/bin/env bash
# Builds a small repository with one finding of each kind that security-scan is
# to find, and judges a run of the real scanners on it. The files are written
# here when the script runs, so that no vulnerable manifest is in this
# repository.
#
# Usage: plant-fixtures.sh build DIR
#          DIR gets three commits: the first, safe files, and the planted ones.
#        plant-fixtures.sh base DIR
#          Checks out the safe commit.
#        plant-fixtures.sh drop-lockfile DIR
#          Goes back to the planted commit and removes the npm lockfile, so that
#          package.json declares packages that nothing examines.
#        plant-fixtures.sh check planted|clean|unexamined RESULTS
#          Judges the result files of the folder RESULTS with security-report's
#          evaluate.py, as for a change and without GitHub. "planted": every
#          planted item is a new finding that blocks, and nothing else is wrong.
#          "clean": the verdict passes. "unexamined": the verdict is red for the
#          package.json that nothing examined.
#
# Needs git, python3 and, for "build", nothing else. Written for bash 3.2.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

# One line per planted item: rule, path, what was planted.
PLANTED='CVE-2021-23337 web/package-lock.json npm lockfile with lodash 4.17.20
CVE-2021-33503 requirements.txt Python requirement with an open range
CVE-2024-1135 requirements.txt pinned Python package beside it
CVE-2021-44228 engine/pom.xml Maven package
DS-0002 Dockerfile Dockerfile with user root
compose-privileged compose.yaml privileged Compose service
compose-template-privileged deploy/docker-compose.yml.j2 privileged service in a Compose template
AWS-0107 infra/main.tf security group open on port 22
AWS-0107 optional/main.tf resource that only the variables file switches on
terraform-ssh-open-to-the-world infra/ports.tf port block open on port 22
javascript.lang.security.detect-child-process.detect-child-process code/run.js JavaScript injection
python.lang.security.audit.subprocess-shell-true.subprocess-shell-true code/run.py Python injection
SC2068 script.sh shell error
template-injection .github/workflows/unsafe.yml unsafe workflow
ios_file_no_special App/Store.swift Swift file with an unsafe pattern'

# write FILE: standard input becomes FILE of the repository.
write() {
  mkdir -p "$(dirname "$1")"
  cat >"$1"
}

commit() {
  git add -A
  git -c user.name=fixtures -c user.email=fixtures@example.invalid -c commit.gpgsign=false \
    -c core.hooksPath=/dev/null commit -q -m "$1"
}

lockfile() {
  write web/package.json <<EOF
{"name": "web", "version": "1.0.0", "dependencies": {$1}}
EOF
  write web/package-lock.json <<EOF
{"name": "web", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
 "packages": {"": {"name": "web", "version": "1.0.0", "dependencies": {$1}}, $2}}
EOF
}

pom() {
  write engine/pom.xml <<EOF
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example</groupId>
  <artifactId>engine</artifactId>
  <version>1</version>
$1
</project>
EOF
}

security_group() {
  cat <<EOF
resource "aws_security_group" "$1" {
  name        = "$1"
  description = "$1"
$4
  ingress {
    description = "$1"
    from_port   = $2
    to_port     = $2
    protocol    = "tcp"
    cidr_blocks = ["$3"]
  }
}
EOF
}

safe_files() {
  lockfile '"is-number": "7.0.0"' '"node_modules/is-number": {"version": "7.0.0"}'
  echo 'six==1.17.0' | write requirements.txt
  pom ''
  printf 'FROM alpine:3.22\nUSER nobody\n' | write Dockerfile
  write compose.yaml <<'EOF'
services:
  web:
    image: alpine:3.22
EOF
  security_group web 443 10.0.0.0/8 '' | write infra/main.tf
  echo '{"open_admin": true}' | write .github/security-scan-variables.json
  write script.sh <<'EOF'
#!/usr/bin/env bash
echo ok
EOF
  write .github/workflows/safe.yml <<'EOF'
name: safe
on: pull_request
permissions: {}
jobs:
  say:
    runs-on: ubuntu-24.04
    permissions: {}
    steps:
      - run: echo ok
EOF
  write App/Store.swift <<'EOF'
import Foundation

func store(_ data: Data, at url: URL) throws {
    try data.write(to: url, options: .completeFileProtection)
}
EOF
}

planted_files() {
  lockfile '"is-number": "7.0.0", "lodash": "4.17.20"' \
    '"node_modules/is-number": {"version": "7.0.0"}, "node_modules/lodash": {"version": "4.17.20"}'
  printf 'six==1.17.0\ngunicorn==21.2.0\nurllib3>=1.26,<1.26.5\n' | write requirements.txt
  pom '  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>'
  printf 'FROM alpine:3.22\nUSER root\n' | write Dockerfile
  write compose.yaml <<'EOF'
services:
  web:
    image: alpine:3.22
    privileged: true
EOF
  write deploy/docker-compose.yml.j2 <<'EOF'
services:
  web:
    image: {{ web_image }}
    privileged: true
EOF
  security_group admin 22 0.0.0.0/0 '' >>infra/main.tf
  write infra/ports.tf <<'EOF'
resource "example_public_ports" "web" {
  port_info {
    protocol  = "tcp"
    from_port = 22
    to_port   = 22
    cidrs     = ["0.0.0.0/0"]
  }
}
EOF
  {
    printf 'variable "open_admin" {\n  type    = bool\n  default = false\n}\n\n'
    security_group optional 22 0.0.0.0/0 '  count       = var.open_admin ? 1 : 0'
  } | write optional/main.tf
  write code/run.js <<'EOF'
const cp = require("child_process");
function run(req) {
  cp.exec("ls " + req.query.dir);
}
module.exports = run;
EOF
  write code/run.py <<'EOF'
import subprocess
from flask import request


def run():
    cmd = request.args.get("c")
    subprocess.call(cmd, shell=True)
EOF
  write script.sh <<'EOF'
#!/usr/bin/env bash
say() {
  printf '%s\n' $@
}
say ok
EOF
  # The single quotes matter: the code rules of Semgrep read a run: line as a
  # shell script and cannot parse ${{ }} outside them, which is an error of the
  # scan and not a finding.
  write .github/workflows/unsafe.yml <<'EOF'
name: unsafe
on: pull_request
permissions: {}
jobs:
  say:
    runs-on: ubuntu-24.04
    permissions: {}
    steps:
      - run: echo '${{ github.event.pull_request.title }}'
EOF
  write App/Store.swift <<'EOF'
import Foundation

func store(_ data: Data, at url: URL) throws {
    try data.write(to: url, options: .noFileProtection)
}
EOF
}

build() {
  [ ! -e "$1" ] || { echo "plant-fixtures.sh: $1 is there already" >&2; return 1; }
  mkdir -p "$1"
  cd "$1"
  git -c init.defaultBranch=main init -q .
  echo 'A repository with planted findings.' | write README.md
  commit first
  safe_files
  commit safe
  git tag safe
  planted_files
  commit planted
  git tag planted
  echo "plant-fixtures.sh: built $1"
}

# judge MODE OUTPUT VERDICT
judge() {
  local rule path what severity missed=0
  case "$1" in
    planted)
      while read -r rule path what; do
        severity="$(awk -v rule="${rule}" -v path="${path}:" \
          '$1 == "new" && ($2 == "critical" || $2 == "high" || $2 == "unknown") && $3 == rule && index($4, path) == 1 { print $2; exit }' <<<"$2")"
        if [ -n "${severity}" ]; then
          echo "FOUND ${what}: ${path}, rule ${rule}, ${severity}"
        else
          echo "NOT FOUND ${what}: ${path}, rule ${rule}"
          missed=$((missed + 1))
        fi
      done <<<"${PLANTED}"
      [ "${missed}" -eq 0 ] || { echo "plant-fixtures.sh: ${missed} planted items were not found"; return 1; }
      # One reason only: no scanner failed and nothing went unexamined.
      case "$3" in
        *';'*) ;;
        'security: failed: new findings that block: '*) return 0 ;;
      esac
      echo "plant-fixtures.sh: the verdict has another reason than the planted findings"
      return 1
      ;;
    clean)
      [ "$3" = 'security: passed' ] ||
        { echo "plant-fixtures.sh: the safe commit does not pass"; return 1; }
      echo "The safe commit passes."
      ;;
    unexamined)
      case "$3" in 'security: failed: '*'problems with the scans'*) ;; *)
        echo "plant-fixtures.sh: the verdict is not red for what was not examined"
        return 1
        ;;
      esac
      grep -q -F 'web/package.json declares packages and has no lockfile' <<<"$2" ||
        { echo "plant-fixtures.sh: the package.json without a lockfile is not named"; return 1; }
      echo "Without its lockfile the verdict is red."
      ;;
    *) return 2 ;;
  esac
}

check() {
  local work output verdict
  work="$(mktemp -d "${TMPDIR:-/tmp}/planted-check.XXXXXX")"
  mkdir "${work}/local"
  cp "$2"/*.json "${work}/local/"
  cat >"${work}/context.json" <<'EOF'
{"kind": "change", "errors": [], "results": [], "not_run": [], "changed_files": [],
 "accept_path": ".github/security-accept.json", "baseline_path": ".github/security-baseline.json",
 "guardian": {"state": "not-asked", "reason": "", "detail": "not asked", "url": "", "commits": ""}}
EOF
  echo '{"schema": 1, "accepted": []}' >"${work}/accept.change"
  cp "${work}/accept.change" "${work}/accept.base"
  echo '{"schema": 1, "created": "2026-01-01", "findings": {}, "codeql": []}' >"${work}/baseline.change"
  cp "${work}/baseline.change" "${work}/baseline.base"
  output="$(python3 -I "${HERE}/../security-report/evaluate.py" "${work}")"
  verdict="$(cat "${work}/out/verdict")"
  rm -rf "${work}"
  # The output of evaluate.py switches workflow commands off around the text
  # that comes from the scanned files.
  printf '%s\n%s\n' "${output}" "${verdict}"
  judge "$1" "${output}" "${verdict}"
}

case "${1:-}" in
  build) build "$2" ;;
  base) git -C "$2" -c advice.detachedHead=false checkout -q safe ;;
  drop-lockfile)
    cd "$2"
    git -c advice.detachedHead=false checkout -q main
    git rm -q web/package-lock.json
    commit 'no lockfile'
    ;;
  check) check "$2" "$3" ;;
  *)
    echo "Usage: plant-fixtures.sh build|base|drop-lockfile DIR | check planted|clean|unexamined RESULTS" >&2
    exit 2
    ;;
esac
