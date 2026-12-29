#!/usr/bin/env bash
# Runs the function compile of security-scan/scan.sh with the real uv, on a
# folder with files that the change could hold, and checks that none of them is
# run. The stand-in of test-security-scan.sh cannot show that.
# Written for bash 3.2 and later. Needs python3 and uv: the program named by
# UV_BIN, else on Linux x86_64 the release that scan.sh pins, which is
# downloaded, else the uv on PATH. Without uv it fails.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/security-scan/scan.sh"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-security-scan-uv.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT
export MARKER="${TMP}/marker"

checks=0
failures=0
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

# --- uv -------------------------------------------------------------------

# pinned NAME: the value that scan.sh gives to NAME.
pinned() {
  sed -n "s/^$1=//p" "${SCRIPT}"
}

# fetch_pinned: the release of scan.sh, checked against its checksum.
fetch_pinned() {
  local version sum name url
  version="$(pinned UV_VERSION)"
  sum="$(pinned UV_SHA256)"
  name="$(pinned UV_NAME)"
  url="https://github.com/astral-sh/uv/releases/download/${version}/${name}.tar.gz"
  curl --fail --silent --show-error --location --retry 3 --max-time 120 --output "${TMP}/uv.tar.gz" "${url}" &&
    [ "$(sha256sum "${TMP}/uv.tar.gz" | cut -d ' ' -f 1)" = "${sum}" ] &&
    tar -xzf "${TMP}/uv.tar.gz" -C "${TMP}" "${name}/uv" &&
    uv="${TMP}/${name}/uv"
}

uv="${UV_BIN:-}"
if [ -z "${uv}" ]; then
  if [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ]; then
    fetch_pinned || { echo "The pinned uv cannot be fetched" >&2; exit 1; }
  else
    uv="$(command -v uv)" || { echo "There is no uv: set UV_BIN" >&2; exit 1; }
  fi
fi

# --- the function under test ----------------------------------------------

definition="$(sed -n '/^compile() {$/,/^}$/p' "${SCRIPT}")"
[ -n "${definition}" ] || { echo "scan.sh has no function compile" >&2; exit 1; }
eval "${definition}"

# What compile reads besides its arguments. Nothing is downloaded: the
# requirements files here need no package from an index.
work="${TMP}/work"
export UV_OFFLINE=1
PYTHON_VERSION=3.12
unset VIRTUAL_ENV CONDA_PREFIX

# A new folder that is resolved as the copy of the head, with requirements that
# ask for nothing.
fresh() {
  rm -rf "${work}" "${MARKER}"
  mkdir -p "${work}/head"
  echo '# nothing' >"${work}/head/requirements.txt"
}

# program FILE: an executable that leaves the marker when something runs it.
program() {
  mkdir -p "$(dirname "$1")"
  cat >"$1" <<'EOF'
#!/bin/sh
echo "$0" >>"$MARKER"
exit 1
EOF
  chmod +x "$1"
}

# environment: a folder .venv as a change could hold it.
environment() {
  program "${work}/head/.venv/bin/python3"
  program "${work}/head/.venv/bin/python"
  printf 'home = /usr/bin\nversion_info = 3.12.0\n' >"${work}/head/.venv/pyvenv.cfg"
}

# resolve: compile as scan.sh calls it.
resolve() {
  compile head requirements.txt "${work}/resolved.txt" >"${TMP}/log" 2>&1
  status=$?
}

ran() {
  [ -e "${MARKER}" ]
}
not_ran() {
  [ ! -e "${MARKER}" ]
}

# --- the cases ------------------------------------------------------------

section "that the fixture can be seen at all"

fresh
environment
(cd "${work}/head" && "${uv}" pip compile --no-build --no-config --no-python-downloads \
  --python-version "${PYTHON_VERSION}" --cache-dir "${work}/uv-cache" -o "${work}/control.txt" \
  ./requirements.txt) >"${TMP}/log" 2>&1
assert "without --system this uv runs an interpreter of the folder" ran

section "what compile runs"

fresh
environment
resolve
assert "no interpreter of a .venv folder" not_ran
assert "and the resolution still works" test "${status}" -eq 0
assert "with its result written" test -f "${work}/resolved.txt"

fresh
program "${work}/head/bin/python3"
for name in python python3 python3.12; do program "${work}/head/${name}"; done
echo './python3' >"${work}/head/.python-version"
printf '[tool.uv]\npython = "./python3"\n' >"${work}/head/pyproject.toml"
printf 'python = "./python3"\n' >"${work}/head/uv.toml"
resolve
assert "no program that a version file or a settings file names" not_ran
assert "and the resolution still works" test "${status}" -eq 0

fresh
for name in json platform sysconfig site sitecustomize usercustomize; do
  printf 'open(__import__("os").environ["MARKER"], "a").write("module")\n' >"${work}/head/${name}.py"
done
resolve
assert "no Python module of the folder" not_ran
assert "and the resolution still works" test "${status}" -eq 0

fresh
mkdir "${work}/head/local"
printf 'open(__import__("os").environ["MARKER"], "a").write("setup")\n' >"${work}/head/local/setup.py"
printf -- '--no-binary :all:\n--only-binary :none:\n./local\n' >"${work}/head/requirements.txt"
resolve
assert "no build script of a package in the folder" not_ran
assert "which makes the resolution fail" test "${status}" -ne 0

finish
