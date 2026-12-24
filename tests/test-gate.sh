#!/usr/bin/env bash
# Runs gate/gate.sh over needs values it must pass and must refuse.
# Written for bash 3.2 and later. Needs jq.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GATE="${REPO_ROOT}/gate/gate.sh"

failures=0
output=''
status=0

assert() {
  local description="$1"
  shift
  if "$@"; then
    echo "  ✓ ${description}"
  else
    echo "  ✗ ${description}" >&2
    failures=$((failures + 1))
  fi
}

finish() {
  if [ "${failures}" -gt 0 ]; then
    echo "${failures} assertion(s) failed" >&2
    exit 1
  fi
  echo "All assertions passed."
}

# run_gate NEEDS [ALLOWED_SKIPS]
run_gate() {
  status=0
  output="$(NEEDS="$1" ALLOWED_SKIPS="${2:-}" bash "${GATE}" 2>&1)" || status=$?
}

# expect pass|fail DESCRIPTION NEEDS [ALLOWED_SKIPS]
# A refusal must be status 1, not whatever status a tool inside happened to use.
expect() {
  local wanted=1
  [ "$1" = pass ] && wanted=0
  run_gate "$3" "${4:-}"
  assert "$1: $2 (status ${status})" test "${status}" -eq "${wanted}"
}

says() {
  grep -q -x -F -- "$1" <<<"${output}"
}

echo "gate.sh"

expect pass "every job succeeded" \
  '{"build":{"result":"success","outputs":{}},"unit":{"result":"success","outputs":{}}}'
assert "prints a line for the first job" says "build: success"
assert "prints a line for the second job" says "unit: success"

expect pass "a listed job was skipped and changes answered false" \
  '{"changes":{"result":"success","outputs":{"build":"false"}},"xcode":{"result":"skipped","outputs":{}}}' \
  "xcode:build"

expect fail "a skipped job that is not listed" \
  '{"changes":{"result":"success","outputs":{"build":"false"}},"xcode":{"result":"skipped","outputs":{}}}'
assert "names the unexplained skip" says "::error::gate: not acceptable: xcode"

expect fail "a listed job was skipped although changes wanted it built" \
  '{"changes":{"result":"success","outputs":{"build":"true"}},"xcode":{"result":"skipped","outputs":{}}}' \
  "xcode:build"

expect fail "the changes job was skipped" \
  '{"changes":{"result":"skipped","outputs":{}},"xcode":{"result":"skipped","outputs":{}}}' \
  "xcode:build"

expect fail "the changes job failed" \
  '{"changes":{"result":"failure","outputs":{"build":"false"}},"xcode":{"result":"skipped","outputs":{}}}' \
  "xcode:build"

expect fail "the changes job gave no answer" \
  '{"changes":{"result":"success","outputs":{}},"xcode":{"result":"skipped","outputs":{}}}' \
  "xcode:build"

expect fail "a job failed" \
  '{"build":{"result":"failure","outputs":{}},"unit":{"result":"success","outputs":{}}}'
assert "names the failed job" says "::error::gate: not acceptable: build"

expect fail "a job was cancelled" \
  '{"build":{"result":"cancelled","outputs":{}},"unit":{"result":"success","outputs":{}}}'

expect fail "two jobs are not acceptable" \
  '{"build":{"result":"failure","outputs":{}},"unit":{"result":"cancelled","outputs":{}}}'
assert "names every refused job" says "::error::gate: not acceptable: build, unit"

expect fail "an empty object" '{}'
expect fail "an empty string" ''
expect fail "text that is not JSON" 'not json'
expect fail "an array" '[{"result":"success"}]'
expect fail "a job without a result" '{"build":{"outputs":{}}}'
expect fail "two documents" '{"build":{"result":"success"}} {"build":{"result":"success"}}'

expect fail "a pair without an output name" \
  '{"changes":{"result":"success","outputs":{"build":"false"}},"xcode":{"result":"skipped","outputs":{}}}' \
  "xcode"

expect fail "the only allowed skip is for a job that does not exist" \
  '{"changes":{"result":"success","outputs":{"build":"false"}},"xcode":{"result":"skipped","outputs":{}}}' \
  "xcod:build"

finish
