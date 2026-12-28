#!/usr/bin/env bash
# Runs xcode-analyze/xcode-analyze.sh with a stand-in xcodebuild that writes
# analyzer reports. Nothing is built, so this runs on Linux too.
# Written for bash 3.2 and later. Needs git, jq and python3.
# TEST_FORMAT=tap prints TAP instead of the ticked list.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${REPO_ROOT}/xcode-analyze/xcode-analyze.sh"
ACTION="${REPO_ROOT}/xcode-analyze/action.yml"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/test-xcode-analyze.XXXXXX")" || exit 1
trap 'rm -rf "${TMP}"' EXIT

SIMULATOR='generic/platform=iOS Simulator'
REPO="${TMP}/repo"
OUT="${TMP}/out"
RESULT="${OUT}/xcode-analyzer.json"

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

# --- stand-ins ------------------------------------------------------------

mkdir -p "${TMP}/bin" "${TMP}/runner" "${TMP}/analysis"

# Writes, as clang does, a report and a dependency file for each source that a
# scheme analyzes. A report names files only when it has a finding.
# Spec, one source a line: SOURCE|check@file:line:column:hash|...
# SOURCE may start with "derived:" (generated), "broken:" (unreadable report) or
# "nodeps:" (no dependency file). A file may start with "outside:".
cat >"${TMP}/reports.py" <<'PY'
import os
import plistlib
import sys

derived, spec, repo, outside = sys.argv[1:]
folder = os.path.join(derived, "Build", "Intermediates.noindex", "App.build", "Debug",
                      "App.build", "StaticAnalyzer", "App", "App", "normal", "arm64")
os.makedirs(folder, exist_ok=True)


def place(name):
    if name.startswith("derived:"):
        return os.path.join(derived, "DerivedSources", name[len("derived:"):])
    if name.startswith("outside:"):
        return os.path.join(outside, name[len("outside:"):])
    return os.path.join(repo, name)


def escaped(path):
    return path.replace("$", "$$").replace("#", "\\#").replace(" ", "\\ ")


with open(spec, encoding="utf-8") as handle:
    lines = [line for line in handle.read().splitlines() if line]

for number, line in enumerate(lines):
    source, *found = line.split("|")
    fault = ""
    for prefix in ("broken:", "nodeps:"):
        if source.startswith(prefix):
            fault, source = prefix, source[len(prefix):]
    name = f"{number}-{os.path.splitext(os.path.basename(source))[0]}"
    files, diagnostics = [], []
    for item in found:
        check, rest = item.split("@")
        file, row, column, digest = rest.rsplit(":", 3)
        path = place(file)
        if path not in files:
            files.append(path)
        diagnostics.append({
            "check_name": check,
            "description": "Title with | a pipe\nand ::error::a command",
            "issue_hash_content_of_line_in_context": digest,
            "location": {"line": int(row), "col": int(column), "file": files.index(path)},
        })
    report = os.path.join(folder, name + ".plist")
    if fault == "broken:":
        with open(report, "w", encoding="utf-8") as handle:
            handle.write("not a plist")
    else:
        with open(report, "wb") as handle:
            plistlib.dump({"files": files, "diagnostics": diagnostics}, handle)
    if fault != "nodeps:":
        with open(os.path.join(folder, name + ".d"), "w", encoding="utf-8") as handle:
            handle.write("dependencies: \\\n  /sdk/SDKSettings.json \\\n  "
                         + escaped(place(source)) + " \\\n  "
                         + escaped(os.path.join(repo, "Lib", "Shared.h")) + " \\\n  "
                         + "/sdk/usr/include/module.modulemap\n")
    with open(os.path.join(folder, name + ".plist.scan"), "w", encoding="utf-8") as handle:
        handle.write("not read")
PY

cat >"${TMP}/bin/xcodebuild" <<'FAKE'
#!/usr/bin/env bash
echo call >>"${FAKE_DIR}/calls"
printf '%s\n' "$@" >"${FAKE_DIR}/args"
derived=''
scheme=''
while [ $# -gt 0 ]; do
  case "$1" in
    -derivedDataPath) derived="$2"; shift ;;
    -scheme) scheme="$2"; shift ;;
  esac
  shift
done
printf '%s\n' "${derived}" >>"${FAKE_DIR}/derived"
ls -A "${derived}" >"${FAKE_DIR}/derived-at-start" 2>/dev/null
rm -f "${FAKE_DIR}/result-at-start"
cp "${OUTPUT}/xcode-analyzer.json" "${FAKE_DIR}/result-at-start" 2>/dev/null
if [ -f "${FAKE_DIR}/analysis/${scheme}" ]; then
  python3 -I "${FAKE_DIR}/reports.py" "${derived}" "${FAKE_DIR}/analysis/${scheme}" \
    "${FAKE_REPO}" "${FAKE_DIR}/elsewhere" || exit 99
fi
exit "${FAKE_STATUS:-0}"
FAKE
chmod +x "${TMP}/bin/xcodebuild"

# --- helpers --------------------------------------------------------------

# repo FILE...: a new repository that tracks these files.
repo() {
  rm -rf "${REPO}" "${OUT}"
  mkdir -p "${REPO}/App.xcodeproj" "${REPO}/My Apps/All.xcworkspace"
  : >"${REPO}/App.xcodeproj/project.pbxproj"
  local file
  for file in "$@"; do
    mkdir -p "$(dirname "${REPO}/${file}")"
    echo "// ${file}" >"${REPO}/${file}"
  done
  git -C "${REPO}" init -q && git -C "${REPO}" add -A -f
}

# scheme NAME SPEC...: what a scheme of this name analyzes.
scheme() {
  local name="$1"
  shift
  printf '%s\n' "$@" >"${TMP}/analysis/${name}"
}

# analyze SCHEME [NAME=VALUE...]: one call of the action's script.
analyze() {
  local name="$1"
  shift
  status=0
  rm -f "${TMP}/calls" "${TMP}/args"
  (cd "${REPO}" &&
    env PATH="${TMP}/bin:${PATH}" FAKE_DIR="${TMP}" FAKE_REPO="${REPO}" \
      RUNNER_TEMP="${TMP}/runner" KIND=project PROJ=App.xcodeproj SCHEME="${name}" \
      DEST="${SIMULATOR}" EXCLUDE='' OUTPUT="${OUT}" "$@" \
      bash "${SCRIPT}") >"${TMP}/log" 2>&1 || status=$?
}

calls() {
  if [ -f "${TMP}/calls" ]; then grep -c . "${TMP}/calls"; else echo 0; fi
}

# q FILTER: what jq reads from the result file, strings without quotes.
q() {
  jq -r "$1" "${RESULT}" 2>/dev/null
}

# is FILTER TEXT: the filter gives exactly this text.
is() {
  [ -f "${RESULT}" ] && [ "$(q "$1")" = "$2" ]
}

examined() {
  q '[.head.examined[].path] | join(",")'
}

# severity CHECK: the severity of the one finding with this rule.
severity() {
  q ".head.findings[] | select(.rule == \"$1\") | .severity"
}

has_error() {
  [ -f "${RESULT}" ] && jq -e --arg text "$1" 'any(.errors[]; contains($text))' \
    "${RESULT}" >/dev/null 2>&1
}

no_errors() {
  is '.errors | length' 0
}

logged() {
  grep -q -F -- "$1" "${TMP}/log"
}

not() {
  ! "$@"
}

# --- severity -------------------------------------------------------------

section "severity"

HIGH_CHECKS="core.NullDereference unix.Malloc osx.cocoa.RetainCount security.insecureAPI.strcpy
cplusplus.NewDelete nullability.NullPassedToNonnull nullability.NullReturnedFromNonnull
core.DivideZero"
# A value that may be null is not one that is null, and a name is compared whole.
LOW_CHECKS="deadcode.DeadStores optin.performance.GCDAntipattern
optin.osx.cocoa.localizability.NonLocalizedStringChecker
osx.cocoa.localizability.EmptyLocalizationContextChecker
nullability.NullableReturnedFromNonnull nullability.NullablePassedToNonnull
nullability.NullPassedToNonnullish nullability.NullReturnedFromNonnullish
alpha.core.CastSize valist.Uninitialized unix"

repo Lib/Null.m
spec='Lib/Null.m'
line=0
for check in ${HIGH_CHECKS} ${LOW_CHECKS}; do
  line=$((line + 1))
  spec="${spec}|${check}@Lib/Null.m:${line}:1:h${line}"
done
scheme App "${spec}"
analyze App
assert "a run with findings ends with status 0" test "${status}" = 0
for check in ${HIGH_CHECKS}; do
  assert "${check} is high" test "$(severity "${check}")" = high
done
for check in ${LOW_CHECKS}; do
  assert "${check} is medium" test "$(severity "${check}")" = medium
done

# --- the result file ------------------------------------------------------

section "result file"

repo Lib/Null.m Lib/Clean.m
scheme App 'Lib/Null.m|core.NullDereference@Lib/Null.m:7:3:abc123' 'Lib/Clean.m'
analyze App
assert "has the schema of the shared report" is '.schema' 1
assert "is of the scanner xcode-analyzer" is '.scanner' xcode-analyzer
assert "has no base" is '.base' null
assert "is compared with the baseline" is '.compare' baseline
assert "states how many files of how many were analyzed" \
  is '.covers' '2 of 2 Objective-C and C files analyzed; 0 tracked Swift files not covered by this analyzer'
assert "lists each analyzed file, also one without a finding" \
  test "$(examined)" = "Lib/Clean.m,Lib/Null.m"
assert "a finding has the check name as rule" is '.head.findings[0].rule' core.NullDereference
assert "a finding has its path in the repo" is '.head.findings[0].path' Lib/Null.m
assert "a finding has its line" is '.head.findings[0].line' 7
assert "the key is check name, path and issue hash" \
  is '.head.findings[0].key' 'core.NullDereference|Lib/Null.m|abc123'
assert "a title is one line" is '.head.findings[0].title' 'Title with | a pipe and ::error::a command'
assert "a title is not printed to the log" not logged '::error::a command'
assert "the count of files is printed" logged '2 of 2 Objective-C and C files analyzed'
assert "there are no errors" no_errors

# --- the call of xcodebuild -----------------------------------------------

section "xcodebuild"

analyze App
assert "runs xcodebuild once" test "$(calls)" = 1
data="$(sed -n '/^-derivedDataPath$/{n;p;}' "${TMP}/args")"
assert "analyzes with signing off" test "$(cat "${TMP}/args")" = "$(printf '%s\n' \
  -project App.xcodeproj -scheme App -destination "${SIMULATOR}" \
  -derivedDataPath "${data:-missing}" CODE_SIGNING_ALLOWED=NO analyze)"
assert "derived data is under RUNNER_TEMP" test "${data#"${TMP}/runner/"}" != "${data}"
assert "the derived-data folder is empty before the analysis" test ! -s "${TMP}/derived-at-start"
analyze App
assert "no two calls share a derived-data folder" \
  test "$(sort "${TMP}/derived" | uniq -d | grep -c .)" = 0
analyze App KIND=workspace PROJ='My Apps/All.xcworkspace' SCHEME='Public Release' DEST=platform=macOS
assert "a workspace, spaces and a destination are passed as they are" \
  test "$(sed -n '1p;2p;4p;6p' "${TMP}/args")" = "$(printf '%s\n' \
    -workspace 'My Apps/All.xcworkspace' 'Public Release' platform=macOS)"

# --- exclusions -----------------------------------------------------------

section "exclude"

repo Lib/Null.m Pods/Dep/Dep.m Pods/Dep/Extra.m PodsOwn/Own.m vendor.c
scheme App 'Lib/Null.m' 'PodsOwn/Own.m' \
  'Pods/Dep/Dep.m|core.NullDereference@Pods/Dep/Dep.m:1:1:d1'
analyze App EXCLUDE="$(printf '%s\n' 'Pods/' '' './vendor.c')"
assert "a finding under an excluded path is left out" is '.head.findings | length' 0
assert "a file under an excluded path is not expected, analyzed or not" no_errors
assert "nor counted" test "$(examined)" = "Lib/Null.m,PodsOwn/Own.m"
assert "each exclusion is stated with its number of files" \
  is '.excluded | join(" + ")' 'Pods (2 Objective-C and C files) + vendor.c (1 Objective-C and C file)'
analyze App EXCLUDE=Pods
assert "an exclusion of one call holds for the result, and is stated once" \
  is '.excluded | join(" + ")' 'Pods (2 Objective-C and C files) + vendor.c (1 Objective-C and C file)'
assert "the second call brings no error for it" no_errors
rm -rf "${OUT}"
analyze App EXCLUDE=Pods
assert "a prefix covers that folder and not a longer name" \
  test "$(examined)/$(q '.excluded | join("")')" = \
  "Lib/Null.m,PodsOwn/Own.m/Pods (2 Objective-C and C files)"

# --- several calls --------------------------------------------------------

section "several calls"

repo Lib/Shared.m Lib/One.m 'Other App/Two.mm'
scheme One 'Lib/One.m' 'Lib/Shared.m|unix.Malloc@Lib/Shared.m:4:2:s1'
scheme Two 'Other App/Two.mm' 'Lib/Shared.m|unix.Malloc@Lib/Shared.m:4:2:s1'
analyze One
assert "after the first of two schemes, the other's file is missing" \
  has_error 'Other App/Two.mm is tracked and was not analyzed'
assert "the log says that the count may still grow" \
  logged 'counted over every call with this output folder so far'
analyze Two
assert "the second call completes the count" no_errors
assert "a file that two schemes compile counts once" \
  test "$(examined)" = "Lib/One.m,Lib/Shared.m,Other App/Two.mm"
assert "and so does its finding" \
  test "$(q '[.head.findings[].count] | join(",")')" = 1
assert "the covers line is of all calls" \
  is '.covers' '3 of 3 Objective-C and C files analyzed; 0 tracked Swift files not covered by this analyzer'

repo Lib/Twice.m
scheme App 'Lib/Twice.m|unix.Malloc@Lib/Twice.m:9:2:same|unix.Malloc@Lib/Twice.m:4:2:same'
analyze App
assert "an identical finding that occurs once more in the file is counted" \
  is '.head.findings | map("\(.count) at \(.line)") | join(",")' '2 at 4'

# --- files left out -------------------------------------------------------

section "files left out"

repo Lib/Done.m Lib/Skipped.m Lib/Also.mm Lib/plain.c Lib/Head.h App/View.swift
scheme App 'Lib/Done.m'
analyze App
assert "a tracked .m file without a report is an error that names it" \
  has_error 'Lib/Skipped.m is tracked and was not analyzed'
assert "so is a .mm file" has_error 'Lib/Also.mm is tracked and was not analyzed'
assert "so is a .c file" has_error 'Lib/plain.c is tracked and was not analyzed'
assert "a header is not expected" not has_error 'Head.h'
assert "a Swift file is not expected" not has_error 'View.swift'
assert "the count says how many of how many" \
  is '.covers' '1 of 4 Objective-C and C files analyzed; 1 tracked Swift file not covered by this analyzer'
assert "the action itself does not fail" test "${status}" = 0
assert "the log names the file" logged 'Lib/Skipped.m is tracked and was not analyzed'

section "no Objective-C"

repo App/View.swift App/Model.swift
scheme App
analyze App
assert "states 0 of 0 files and the Swift files as not covered" \
  is '.covers' '0 of 0 Objective-C and C files analyzed; 2 tracked Swift files not covered by this analyzer'
assert "is no error" no_errors
assert "claims no file as examined" is '.head.examined | length' 0

# --- outside the repository -----------------------------------------------

section "outside the repository"

repo Lib/Null.m
scheme App 'Lib/Null.m|core.NullDereference@outside:sdk.h:2:2:o1' \
  'derived:App_vers.c|core.NullDereference@derived:App_vers.c:1:1:g1'
analyze App
analyze App
assert "findings outside the repo are dropped" is '.head.findings | length' 0
assert "a generated source is not counted as analyzed" test "$(examined)" = "Lib/Null.m"
assert "the files outside are stated with their number, once over two calls" \
  is '.excluded | join("")' '2 files outside the repository, such as generated ones'

repo Lib/Null.m
ln -s "${REPO}" "${TMP}/link"
scheme App 'Lib/Null.m|core.NullDereference@Lib/Null.m:1:1:l1'
analyze App FAKE_REPO="${TMP}/link"
assert "a path through a link to the repo is inside it" \
  is '.head.findings[0].path' Lib/Null.m
assert "and its file counts as analyzed" no_errors
rm -f "${TMP}/link"

# --- failed runs ----------------------------------------------------------

section "failed runs"

repo Lib/Null.m
scheme App 'Lib/Null.m'
analyze App FAKE_STATUS=65
assert "a non-zero status of xcodebuild is an error with the status, also with reports" \
  has_error 'ended with status 65'
assert "and names the scheme" has_error 'scheme App'
assert "the action leaves the verdict to the report" test "${status}" = 0
analyze App
assert "a later good call does not remove the error" has_error 'ended with status 65'

repo Lib/Null.m
analyze App
assert "the result already says that the analysis did not finish while it runs" \
  test "$(jq -r 'any(.errors[]; contains("did not finish"))' "${TMP}/result-at-start" 2>/dev/null)" = true
assert "and no longer says so afterwards" not has_error 'did not finish'

repo Lib/Null.m Lib/Bad.m
scheme App 'Lib/Null.m' 'broken:Lib/Bad.m'
analyze App
assert "an unreadable report is an error" has_error 'cannot be read'

repo Lib/Null.m
scheme App 'nodeps:Lib/Null.m'
analyze App
assert "a report whose source is unknown is an error" has_error 'does not say which file'
assert "and its file does not count" has_error 'Lib/Null.m is tracked and was not analyzed'

repo Lib/Null.m
scheme App 'Lib/Null.m'
mkdir -p "${OUT}"
echo '{"schema":1' >"${RESULT}"
analyze App
assert "an earlier result that cannot be read is an error" \
  has_error 'the result of an earlier call cannot be read'

repo Lib/Null.m
: >"${OUT}"
analyze App
assert "a result file that cannot be written fails the action" test "${status}" != 0
assert "before anything is built" test "$(calls)" = 0

# --- bad input ------------------------------------------------------------

section "bad input"

# refused DESCRIPTION NAME=VALUE...
refused() {
  local description="$1"
  shift
  repo Lib/Null.m
  : >"${REPO}/File.xcodeproj"
  analyze App "$@"
  assert "${description}: status 2, no xcodebuild and no result" \
    test "${status}/$(calls)/$([ -e "${RESULT}" ] && echo result)" = "2/0/"
}

refused "another kind" KIND=package
refused "an empty kind" KIND=
refused "an empty scheme" SCHEME=
refused "a missing path" PROJ=Missing.xcodeproj
refused "an empty path" PROJ=
refused "a path that is a file" PROJ=File.xcodeproj
refused "an empty destination" DEST=
refused "an empty output" OUTPUT=
refused "an exclusion of everything" EXCLUDE=.
refused "an exclusion with an absolute path" EXCLUDE=/Pods
refused "an exclusion that leaves the repo" EXCLUDE=../Pods

# --- the action -----------------------------------------------------------

section "action.yml"

for input in kind path scheme destination exclude output; do
  assert "declares the input ${input}" grep -q "^  ${input}:$" "${ACTION}"
done
assert "the destination defaults to the iOS simulator" \
  grep -q -F "default: ${SIMULATOR}" "${ACTION}"
# shellcheck disable=SC2016
assert "runs the script from the action folder" \
  grep -q -F 'run: bash "$GITHUB_ACTION_PATH/xcode-analyze.sh"' "${ACTION}"
for pair in KIND:kind PROJ:path SCHEME:scheme DEST:destination EXCLUDE:exclude OUTPUT:output; do
  assert "${pair#*:} reaches the script through env" \
    grep -q -x -F "        ${pair%:*}: \${{ inputs.${pair#*:} }}" "${ACTION}"
done
assert "no expression is part of a run text" \
  not grep -q -E '^ *(- )?run:.*\$\{\{' "${ACTION}"

finish
