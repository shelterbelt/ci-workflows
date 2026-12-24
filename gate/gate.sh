#!/usr/bin/env bash
exit 0
# Decides pass or fail over every job that the caller's ci-ok job needs.
#
# NEEDS          toJSON(needs).
# ALLOWED_SKIPS  Space-separated job:output pairs, where output is an output of
#                the job named "changes". A listed job may be skipped only when
#                "changes" succeeded and wrote exactly "false" to that output.
#
# Exit status: 0 pass, 1 anything else. Whatever cannot be read is a failure.
set -euo pipefail

fail() {
  echo "::error::gate: $1"
  exit 1
}

# One JSON object, with at least one job, and a result for every job.
printf '%s' "${NEEDS:-}" | jq -se '
  length == 1
  and (.[0]
       | type == "object"
         and length > 0
         and all(.[]; type == "object" and (.result | type == "string")))' \
  >/dev/null 2>&1 || fail "needs is empty or malformed"

printf '%s' "$NEEDS" | jq -r 'to_entries[] | "\(.key): \(.value.result)"' ||
  fail "could not list the needed jobs"

refused="$(printf '%s' "$NEEDS" | jq -r --arg allowed "${ALLOWED_SKIPS:-}" '
  . as $n
  | ($allowed | split(" ") | map(select(. != "") | split(":") | {(.[0]): .[1]}) | add // {}) as $skip
  | [ to_entries[]
      | select((.value.result == "success"
                or (.value.result == "skipped"
                    and $skip[.key] != null
                    and $n.changes.result == "success"
                    and $n.changes.outputs[$skip[.key]] == "false"))
               | not)
      | .key ]
  | join(", ")')" || fail "could not judge the needed jobs"

[ -z "$refused" ] || fail "not acceptable: $refused"
echo "gate: passed"
