#!/usr/bin/env bash
# Runs the parts of security-scan that a stand-in cannot show, on files made
# here: that security-scan/config-rules.yml matches, with the Semgrep that
# scan.sh uses, and that a disarmed comment no longer switches a check off in the
# shell checker and in zizmor. It needs docker and, on the first run, the network to
# pull the images. Without docker it fails: what was not run is not known to work.
# Written for bash 3.2 and later. Needs docker and jq.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RULES="${REPO_ROOT}/security-scan/config-rules.yml"
# The image of scan.sh, read from it so that the two cannot differ.
IMAGE="$(sed -n "s/^SEMGREP='\(.*\)'.*/\1/p" "${REPO_ROOT}/security-scan/scan.sh")"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-security-rules.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT
SRC="${TMP}/src"
mkdir "${SRC}"

checks=0
failures=0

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

# --- the files ------------------------------------------------------------

# write FILE TEXT
write() {
  mkdir -p "$(dirname "${SRC}/$1")"
  printf '%s\n' "$2" >"${SRC}/$1"
}

# service NAME SETTING: the same setting in a Compose file and in a template.
service() {
  write "$1/compose.yaml" "services:
  app:
    image: example
$2"
  write "$1/docker-compose.yml.j2" "{% if enabled %}
services:
  app:
    image: {{ image }}
$2
{% endif %}"
}

service privileged "    privileged: true"
service privileged-quoted '    privileged: "true"'
service host-network "    network_mode: host"
service host-pid "    pid: host"
service host-ipc "    ipc: 'host'"
service socket "    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro"
service socket-variable '    volumes:
      - ${SOCKET:-/var/run/docker.sock}:/var/run/docker.sock'
service socket-long "    volumes:
      - type: bind
        source: /run/docker.sock
        target: /socket"
service socket-inline '    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]'
service capability "    cap_add:
      - CHOWN
      - SYS_ADMIN"
service capability-inline "    cap_add: [CAP_NET_ADMIN]"
# Docker takes a capability name in any case.
service capability-lower "    cap_add:
      - sys_admin"
service capability-lower-inline "    cap_add: [sys_admin]"
service capability-lower-prefix '    cap_add:
      - "cap_sys_ptrace"'
service capability-lower-all "    cap_add: [all]"
service capability-mixed "    cap_add:
      - Cap_Net_Admin"
service privileged-yes "    privileged: Yes"
service privileged-on "    privileged: ON"
service privileged-quoted-yes "    privileged: 'YES'"
service harmless-lower "    cap_drop: [all]
    cap_add:
      - chown
      - net_bind_service"
service unconfined "    security_opt:
      - seccomp:unconfined"
service unconfined-inline '    security_opt: ["apparmor=unconfined"]'
service harmless "    privileged: false
    network_mode: bridge
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
    security_opt:
      - no-new-privileges:true
    volumes:
      - ./run:/run
    # privileged: true"

write anchored/compose.yaml "x-common: &common
  privileged: true
services:
  app:
    <<: *common
    image: example"
write old-style/docker-compose.prod.yml "version: '3.8'
services:
  app:
    privileged: true"
write .devcontainer/docker-compose.yml "services:
  app:
    privileged: true"
write drop-after-add/docker-compose.yml.j2 "services:
  app:
    cap_add:
      - CHOWN
    cap_drop:
      - ALL"

# port FROM TO [RANGE]: a port block.
port() {
  printf '  port_info {\n    protocol  = "tcp"\n    from_port = %s\n    to_port   = %s\n    cidrs     = %s\n  }' \
    "$1" "$2" "${3:-[\"0.0.0.0/0\"]}"
}
ports() {
  write "ports/$1.tf" "resource \"example_public_ports\" \"app\" {
  instance_name = \"app\"

$2
}"
}
ports ssh "$(port 22 22)"
ports range "$(port 1 1024)"
ports other-order '  port_info {
    cidrs     = ["192.0.2.1/32", "0.0.0.0/0"]
    to_port   = 22
    protocol  = "tcp"
    from_port = 22
  }'
ports ipv6 '  port_info {
    protocol   = "tcp"
    from_port  = 22
    to_port    = 22
    ipv6_cidrs = ["::/0"]
  }'
ports web "$(port 80 80)
$(port 443 443)"
ports narrow-ssh "$(port 443 443)
$(port 22 22 '["192.0.2.1/32"]')"
ports variable "$(port 22 22 var.ssh_ranges)"

# --- the run --------------------------------------------------------------

if ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
  docker pull --quiet "${IMAGE}" >/dev/null || { echo "The image ${IMAGE} cannot be pulled" >&2; exit 1; }
fi
targets=()
while IFS= read -r file; do
  targets+=("${file}")
done < <(cd "${SRC}" && find . -type f | sort)
docker run --rm --network none -v "${SRC}:/src:ro" -v "${RULES}:/own/config-rules.yml:ro" -w /src \
  "${IMAGE}" semgrep scan --config /own/config-rules.yml --metrics=off --disable-version-check \
  --disable-nosem --no-git-ignore --json --quiet "${targets[@]}" >"${TMP}/report.json" 2>"${TMP}/errors.txt"
status=$?
[ "${status}" -eq 0 ] || cat "${TMP}/errors.txt" >&2

# found FILE: "rule rule" of the findings in FILE.
found() {
  jq -r --arg f "$1" '[.results[] | select(.path == $f or .path == "./" + $f) | .check_id | sub("^own\\."; "")] | unique | join(" ")' \
    "${TMP}/report.json"
}
# is FILE RULES
is() {
  [ "$(found "$1")" = "$2" ]
}
# both NAME SETTING: the Compose file and the template are found.
both() {
  assert "$3, in a Compose file" is "$1/compose.yaml" "compose-$2"
  assert "$3, in a Jinja template" is "$1/docker-compose.yml.j2" "compose-template-$2"
}

section "the run"
assert "Semgrep ends with status 0" test "${status}" -eq 0
assert "it reports no error" test "$(jq -c '.errors' "${TMP}/report.json")" = '[]'
assert "and reads every file" test "$(jq '.paths.scanned | length' "${TMP}/report.json")" -eq "${#targets[@]}"

section "Compose"
both privileged privileged "privileged"
both privileged-quoted privileged "privileged written as a text"
both host-network host-namespace "the host network"
both host-pid host-namespace "the host's processes"
both host-ipc host-namespace "the host's shared memory"
both socket docker-socket "the Docker socket"
both socket-variable docker-socket "the Docker socket as the default of a variable"
both socket-long docker-socket "the Docker socket in the long form"
both socket-inline docker-socket "the Docker socket in one line"
both capability dangerous-capability "a dangerous capability"
both capability-inline dangerous-capability "a dangerous capability in one line"
both capability-lower dangerous-capability "a capability in lower case"
both capability-lower-inline dangerous-capability "a capability in lower case in one line"
both capability-lower-prefix dangerous-capability "a capability with its prefix in lower case"
both capability-lower-all dangerous-capability "all capabilities in lower case"
both capability-mixed dangerous-capability "a capability in mixed case"
both privileged-yes privileged "privileged written as Yes"
both privileged-on privileged "privileged written as ON"
both privileged-quoted-yes privileged "privileged written as a text YES"
assert "harmless names in lower case give nothing" is harmless-lower/compose.yaml ""
assert "nor in a template, in lower case" is harmless-lower/docker-compose.yml.j2 ""
both unconfined unconfined "a security profile turned off"
both unconfined-inline unconfined "a security profile turned off in one line"
assert "harmless settings give nothing" is harmless/compose.yaml ""
assert "nor in a template" is harmless/docker-compose.yml.j2 ""
assert "a right taken away after one added is not taken for an added one" is drop-after-add/docker-compose.yml.j2 ""
assert "a setting that services share through an anchor is found" is anchored/compose.yaml compose-privileged
assert "a file with a version key, named docker-compose.prod.yml" is old-style/docker-compose.prod.yml compose-privileged
assert "a Compose file under .devcontainer" is .devcontainer/docker-compose.yml compose-privileged

section "port blocks"
assert "SSH open to every address is found" is ports/ssh.tf terraform-ssh-open-to-the-world
assert "so is a range that holds port 22" is ports/range.tf terraform-ssh-open-to-the-world
assert "whatever the order of the values" is ports/other-order.tf terraform-ssh-open-to-the-world
assert "and over IPv6" is ports/ipv6.tf terraform-ssh-open-to-the-world
assert "ports 80 and 443 are not" is ports/web.tf ""
assert "nor SSH for one address beside an open web port" is ports/narrow-ssh.tf ""
assert "a range that a variable gives is not judged" is ports/variable.tf ""

# --- comments that switch a check off --------------------------------------

image_of() {
  sed -n "s/^$1='\(.*\)'.*/\1/p" "${REPO_ROOT}/security-scan/scan.sh"
}
SHELLCHECK="$(image_of SHELLCHECK)"
ZIZMOR="$(image_of ZIZMOR)"
for image in "${SHELLCHECK}" "${ZIZMOR}"; do
  docker image inspect "${image}" >/dev/null 2>&1 || docker pull --quiet "${image}" >/dev/null ||
    { echo "The image ${image} cannot be pulled" >&2; exit 1; }
done

OFF="${TMP}/off"
mkdir -p "${OFF}/.github/workflows"
printf '#!/bin/sh\n# shellcheck disable=SC2045\nfor f in $(ls); do echo "$f"; done\n' >"${OFF}/run.sh"
printf '#!/bin/sh\n#shellcheck source=none disable=SC2045\nfor f in $(ls); do echo "$f"; done\n' >"${OFF}/two.sh"
printf 'name: w\non: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: example/thing@v1 # zizmor: ignore[unpinned-uses]\n' \
  >"${OFF}/.github/workflows/w.yml"
printf './run.sh\0./two.sh\0' >"${TMP}/shell-targets"
printf './.github/workflows/w.yml\0' >"${TMP}/flow-targets"

# shell_codes: the codes of level error that shellcheck gives for the scripts.
shell_codes() {
  docker run --rm --network none -v "${OFF}:/src:ro" -w /src "${SHELLCHECK}" \
    shellcheck --norc -f json1 -- ./run.sh ./two.sh |
    jq -r '[.comments[] | select(.level == "error") | "SC\(.code)"] | join(" ")'
}
# audits: the audits that zizmor does not call ignored.
audits() {
  docker run --rm --network none -v "${OFF}:/src:ro" -w /src "${ZIZMOR}" \
    --offline --format json -- ./.github/workflows/w.yml 2>/dev/null |
    jq -r '[.[] | select(.ignored | not) | .ident] | unique | join(" ")'
}

section "comments that switch a check off"
assert "as written, shellcheck is silenced" test -z "$(shell_codes)"
python3 -I "${REPO_ROOT}/security-scan/collect.py" disarm shellcheck --dir "${OFF}" --targets "${TMP}/shell-targets"
assert "disarmed, it reports what was switched off and nothing else" test "$(shell_codes)" = "SC2045 SC2045"
assert "as written, zizmor is silenced" test -z "$(audits)"
python3 -I "${REPO_ROOT}/security-scan/collect.py" disarm zizmor --dir "${OFF}" --targets "${TMP}/flow-targets"
assert "disarmed, it reports what was switched off" test "$(audits)" = "unpinned-uses"

# zizmor only warns about a file it cannot read and audits the rest, which the
# statuses for findings would hide. scan.sh therefore asks it to fail.
section "a file that zizmor cannot read"
printf 'name: broken\non: push\njobs: [\n' >"${OFF}/.github/workflows/broken.yml"
docker run --rm --network none -v "${OFF}:/src:ro" -w /src "${ZIZMOR}" --offline --strict-collection \
  --format json -- ./.github/workflows/w.yml ./.github/workflows/broken.yml >/dev/null 2>&1
status=$?
assert "it ends with status 1, which scan.sh counts as an error" test "${status}" -eq 1

finish
