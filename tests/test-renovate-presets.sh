#!/usr/bin/env bash
# Checks the Renovate presets in renovate/, so that a change which would let a
# held update merge itself turns the check red. Reads the JSON only, without
# network. A preset that is changed on purpose needs the same change here.
# Written for bash 3.2 and later. Needs jq.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PRESETS="${REPO_ROOT}/renovate"
TAB="$(printf '\t')"

failures=0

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

# The rules, over all files of the folder. One line per rule: true or false, a
# tab, the name of the rule.
# read ends with status 1 at the end of its input, which is expected here.
IFS= read -r -d '' RULES <<'JQ' || true
def matchers: with_entries(select(.key | startswith("match")));
def having($key): [.. | objects | select(has($key))];
def merging: [having("automerge")[] | select(.automerge != false)];

reduce inputs as $doc ({}; .[input_filename | split("/") | last] = $doc)
| . as $all
| .["base.json"] as $base
| .["safe.json"] as $safe
| .["held.json"] as $held
| ($held.packageRules // []) as $rules
| [
    {matchUpdateTypes: ["patch"]},
    {matchUpdateTypes: ["minor"], matchCurrentVersion: "!/^[^0-9]*0\\./"}
  ] as $safe_updates

# A held kind has its own rule, matching exactly this and nothing narrower.
| def held($match): any($rules[]; matchers == $match and .automerge == false);
  # Not in the group of safe updates: each on its own branch.
  def alone($match):
    any($rules[];
      matchers == $match and .automerge == false
      and has("groupName") and .groupName == null);
  def set_once($key; $value):
    $base[$key] == $value and ($all | having($key) | length) == 1;

{
  "only safe.json turns self-merging on":
    ([to_entries[] | select(.key != "safe.json") | .value | merging[]] == []),
  "safe.json turns it on for patches and minors from 1.0 up only":
    (($safe | merging) == $safe.packageRules
     and all($safe.packageRules[];
       .automerge == true and .rebaseWhen == "behind-base-branch")),
  "base.json and safe.json match the same safe updates":
    ([$safe.packageRules[] | matchers] == $safe_updates
     and [$base.packageRules[] | select(.groupName == "safe updates") | matchers]
       == $safe_updates),
  "no preset brings in another one, except the recommended base":
    ($base.extends == ["config:recommended"]
     and ($all | having("extends") | length) == 1),
  "no automerge setting below vulnerabilityAlerts":
    (all(having("vulnerabilityAlerts")[].vulnerabilityAlerts;
       having("automerge") == [])),
  "no preset ignores the checks": (having("ignoreTests") == []),
  "platformAutomerge is false": set_once("platformAutomerge"; false),
  "the waiting time is 7 days": set_once("minimumReleaseAge"; "7 days"),
  "a version without a date is not proposed":
    (set_once("minimumReleaseAgeBehaviour"; "timestamp-required")
     and set_once("internalChecksFilter"; "strict")),
  "separateMinorPatch is true for 0.x and the runtimes, and for nothing else":
    ([having("separateMinorPatch")[] | [.separateMinorPatch, matchers]] == [
       [true, {matchCurrentVersion: "/^[^0-9]*0\\./"}],
       [true, {matchPackageNames: ["python", "golang", "go"]}]
     ]),
  "every held rule has automerge: false":
    (($rules | length) > 0 and all($rules[]; .automerge == false)),
  "held: majors": held({matchUpdateTypes: ["major"]}),
  "held: minors of 0.x, each alone":
    alone({matchUpdateTypes: ["minor"],
           matchCurrentVersion: "/^[^0-9]*0\\./"}),
  "held: GitHub Actions, each alone":
    alone({matchManagers: ["github-actions"]}),
  "held: Terraform providers, each alone":
    alone({matchDatasources: ["terraform-provider"]}),
  "held: database images and packages, each alone":
    alone({matchDatasources: ["docker", "deb"],
           matchPackageNames: ["/(^|/)(postgres|postgresql|mysql|mariadb|mongo|mongodb|redis|valkey)([-_]server)?$/"]}),
  "held: minors of language runtimes, each alone":
    alone({matchPackageNames: ["python", "golang", "go"],
           matchUpdateTypes: ["minor"]})
}
| to_entries[] | "\(.value)\t\(.key)"
JQ

# check_presets DIR: prints the lines of RULES for the presets in DIR. Fails
# when a file is not one JSON object or the rules cannot be evaluated.
check_presets() {
  local file
  for file in "$1"/*; do
    jq -e -s 'length == 1 and (.[0] | type == "object")' "${file}" >/dev/null 2>&1 || {
      printf 'false\t%s parses\n' "${file##*/}"
      return 1
    }
  done
  jq -n -r "${RULES}" "$1"/*
}

# refused DESCRIPTION FILE FILTER RULE: with FILE changed by the jq FILTER, in a
# copy of the presets, RULE is broken.
refused() {
  local copy="${scratch}/bad" lines
  rm -rf "${copy}"
  cp -R "${PRESETS}" "${copy}"
  jq "$3" "${PRESETS}/$2" >"${copy}/$2"
  lines="$(check_presets "${copy}")"
  assert "refuses $1" grep -q -x -F "false${TAB}$4" <<<"${lines}"
}

echo "renovate presets"

scratch="$(mktemp -d "${TMPDIR:-/tmp}/presets.XXXXXX")" || exit 1
trap 'rm -rf "${scratch}"' EXIT

if results="$(check_presets "${PRESETS}")" && [ -n "${results}" ]; then
  assert "every preset parses" true
else
  assert "every preset parses and the rules can be evaluated" false
fi
while IFS="${TAB}" read -r ok rule; do
  [ -n "${rule}" ] && assert "${rule}" test "${ok}" = true
done <<<"${results}"

# The rules above can fail.
refused "a held.json without the rule for Terraform providers" held.json \
  'del(.packageRules[] | select(.matchDatasources == ["terraform-provider"]))' \
  "held: Terraform providers, each alone"
refused "a held rule that merges itself" held.json \
  '.packageRules[0].automerge = true' \
  "every held rule has automerge: false"
refused "self-merging for security fixes" base.json \
  '.vulnerabilityAlerts.automerge = true' \
  "no automerge setting below vulnerabilityAlerts"

finish
