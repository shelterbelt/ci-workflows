#!/usr/bin/env bash
# Scans the commit in the current folder, and the commit it is compared with, for
# vulnerable dependencies and unsafe Dockerfile and Terraform settings (Trivy,
# with Python requirements resolved by uv first),
# unsafe Compose settings and open port blocks (own rules), faults in shell
# scripts (shellcheck) and in workflows (zizmor) and, when asked, unsafe code
# (Semgrep). It writes one result file per scanner for security-report.
#
# EVENT        github.event_name
# REF_TYPE     github.ref_type
# PUSH_START, PUSH_PASSED, PUSH_ERROR, PUSH_FIRST  Pushes only: the outputs of
#              last-pass.sh, which say from which commit the push is judged.
# AGE_WARNING  Weekly and manual runs only: the output of push-age.sh.
# PR_HEAD_SHA  Head commit of the pull request (pull requests only).
# CODE_RULES   true or false: whether Semgrep reads the code with p/default.
# EXCLUDE      Files and folders that the code scanners, Semgrep, shellcheck and
#              mobsfscan, leave out, one per line.
# ONLY         Empty, or maven-packages: resolve the Maven packages and nothing
#              else, for the job that runs apart from the verdict.
# PYTHON_VERSION  Python version that requirements files are resolved for.
# MAVEN_PACKAGES  Name of the artifact with the POM files, when there is one.
# MAVEN_FILES_HOME, MAVEN_FILES_ERROR  What maven-files.sh made of it: a folder
#              with .m2/repository, or why there is none.
# TFVARS       JSON file of the repository with Terraform variables, or empty.
# DEPENDENCY_REVIEW  The output vulnerable-changes of
#              actions/dependency-review-action, or empty. Its findings are
#              added to those of Trivy.
# DEPENDENCY_REVIEW_EXPECTED  true or false: whether a pull request without that
#              output is an error.
# GITHUB_REPOSITORY  owner/name: the owner's shared actions may be named by a tag.
# RETRY_WAIT_SECONDS  Wait between two tries of a download. Default 10.
#
# Needs a checkout with full history (fetch-depth: 0), git, curl, python3,
# docker, RUNNER_TEMP, GITHUB_OUTPUT and a Linux x86_64 runner. It scans
# temporary copies of the two commits, never the folder it is called in. A
# scanner in a container reads its copy only, has no network and gets no variable
# of the job. With ONLY=maven-packages it needs mvn and no docker. For
# Objective-C or Swift files it installs mobsfscan from the list beside it, into
# an environment of its own.
#
# The result folder is written to the output "results". It is not uploaded:
# security-report reads it in the same job, so that no other job of the run can
# write what is judged. Findings and scanner errors are part of the result and
# judged by security-report: the exit status is not 0 only when no result could
# be written.
set -euo pipefail

UV_VERSION=0.14.0
UV_SHA256=5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9
UV_NAME=uv-x86_64-unknown-linux-gnu
UV_URL="https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/${UV_NAME}.tar.gz"

VERSION=0.77.0
SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
URL="https://github.com/aquasecurity/trivy/releases/download/v${VERSION}/trivy_${VERSION}_Linux-64bit.tar.gz"

SEMGREP='semgrep/semgrep@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402' # 1.190.0
# Fetched in every run: the rules may not be kept in this repository, and the
# Actions cache can be written by other jobs.
RULES_URL='https://semgrep.dev/c/p/default'
# The image of the action shellcheck.
SHELLCHECK='koalaman/shellcheck-alpine@sha256:9955be09ea7f0dbf7ae942ac1f2094355bb30d96fffba0ec09f5432207544002' # v0.11.0
ZIZMOR='ghcr.io/zizmorcore/zizmor@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516' # 1.33.1

fail() {
  echo "::error::security-scan: $1"
  exit 1
}

here="$(cd "$(dirname "$0")" && pwd)"

case "${ONLY:-}" in
  '')
    case "${CODE_RULES:-}" in
      true | false) ;;
      *) fail "the input code-rules must be true or false" ;;
    esac
    case "${DEPENDENCY_REVIEW_EXPECTED:-false}" in
      true | false) ;;
      *) fail "the input dependency-review-expected must be true or false" ;;
    esac
    ;;
  maven-packages) ;;
  *) fail "the input only must be empty or maven-packages" ;;
esac
if [ -n "${PYTHON_VERSION:-}" ] && [[ ! "$PYTHON_VERSION" =~ ^3\.[0-9]{1,2}(\.[0-9]{1,3})?$ ]]; then
  fail "the input python-version must be a version such as 3.12"
fi

work="$(mktemp -d "${RUNNER_TEMP:?}/security-scan.XXXXXX")" || fail "no temporary folder"
mkdir "$work/results" "$work/bin" "$work/cache" "$work/code" "$work/rules" ||
  fail "no temporary folder"
# Each scanner has its own errors. What concerns the run as a whole is with
# Trivy's.
: >"$work/errors"
errors_file="$work/errors"

# Checked before anything runs: an exclusion that cannot be used stops the step.
python3 -I "$here/collect.py" exclusions --repo . --exclude "${EXCLUDE:-}" \
  --ignore-file "$work/semgrepignore" || fail "the exclusions cannot be used"

cleanup() {
  local side
  for side in head base; do
    [ ! -d "$work/$side" ] || git worktree remove --force "$work/$side" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

note() {
  printf '%s\n' "$1" >>"$errors_file"
  echo "security-scan: $1"
}

# A warning is named in the report and turns nothing red.
warnings_file="$work/results/warnings"
: >"$warnings_file"
warn() {
  printf '%s\n' "$1" >>"$warnings_file"
  echo "security-scan: warning: $1"
}

# side_note SIDE MESSAGE: what could not be done on the head or on the base. On a
# push the commit compared with stays until a push passes, so a base that cannot
# be read would keep the branch red for ever. It is a warning there: what was not
# read of the base counts as not there, so its findings count as new, and the
# accept list can clear them. The head has no such leave.
side_note() {
  if [ "$1" = base ] && [ "${EVENT:-}" = push ]; then
    warn "$2; what was not read of the commit compared with counts as not there, so its findings count as new"
  else
    note "$2"
  fi
}

# pull IMAGE: anonymous pulls sometimes fail.
pull() {
  local attempt
  for attempt in 1 2 3; do
    docker pull --quiet "$1" >/dev/null && return 0
    [ "$attempt" -lt 3 ] || break
    sleep "${RETRY_WAIT_SECONDS:-10}"
  done
  return 1
}

# have IMAGE NAME: pulls an image once.
pulled=' '
have() {
  case "$pulled" in *" $1 "*) return 0 ;; esac
  pull "$1" || { note "the image of $2 could not be pulled"; return 1; }
  pulled="$pulled$1 "
}

# File names and scanner messages come from the change: stop the runner reading
# them as commands, on both of the output streams.
quietly() {
  local token="security-scan-$$-${RANDOM}${RANDOM}" status=0
  echo "::stop-commands::${token}"
  "$@" 2>&1 || status=$?
  echo "::${token}::"
  return "$status"
}

# --- what is compared with what -------------------------------------------

head_sha="$(git rev-parse -q --verify 'HEAD^{commit}')" || fail "the current folder has no commit"
base_sha=''
compared=1

first_parent() {
  base_sha="$(git rev-parse -q --verify 'HEAD^1^{commit}')" || base_sha=''
  [ -n "$base_sha" ] ||
    note "the base cannot be determined: the commit has no parent here (is the checkout complete?)"
}

case "${EVENT:-}/${REF_TYPE:-}" in
  pull_request/*)
    # The default checkout is the merge of the pull request's head into its base,
    # so the first parent is the base.
    second="$(git rev-parse -q --verify 'HEAD^2^{commit}')" || second=''
    if [ -n "${PR_HEAD_SHA:-}" ] && [ "$second" = "$PR_HEAD_SHA" ]; then
      first_parent
    else
      note "the base cannot be determined: the checkout is not the merge commit of the pull request's head"
    fi
    ;;
  push/*)
    # Not the commit before the push: what a red push brought in would then
    # count as existing. See last-pass.sh.
    if [ -n "${PUSH_ERROR:-}" ]; then
      note "$PUSH_ERROR"
    elif [[ "${PUSH_START:-}" =~ ^[0-9a-f]{40}$ ]] &&
      git merge-base --is-ancestor "$PUSH_START" HEAD 2>/dev/null; then
      base_sha="$PUSH_START"
    else
      note "the base cannot be determined: where this push is judged from is not known"
    fi
    ;;
  schedule/* | workflow_dispatch/*) compared=0 ;;
  *) note "the event ${EVENT:-} is not supported" ;;
esac

# security-report judges the push from the same commit. Not a result file: its
# name does not end in .json.
if [ "${EVENT:-}" = push ]; then
  passed=false
  [ "${PUSH_PASSED:-}" != true ] || [ -z "$base_sha" ] || passed=true
  first=false
  [ "${PUSH_FIRST:-}" != true ] || [ -z "$base_sha" ] || first=true
  printf 'start=%s\npassed=%s\nerror=%s\nfirst=%s\n' "$base_sha" "$passed" "${PUSH_ERROR:-}" "$first" \
    >"$work/results/push-start" || fail "the start of the push cannot be written"
fi

if [ -n "${AGE_WARNING:-}" ]; then
  warn "$AGE_WARNING"
  echo "::warning::security-scan: ${AGE_WARNING}"
fi

# --- the two worktrees ----------------------------------------------------

# A comment in a file can switch a check off. The copies that are scanned lose
# that power.
neutralize() {
  python3 -I - "$1" <<'PY'
import os, re, sys

marker = re.compile(rb'(trivy|tfsec):ignore', re.IGNORECASE)
for folder, folders, files in os.walk(sys.argv[1]):
    folders[:] = [name for name in folders if name != '.git']
    for name in files:
        path = os.path.join(folder, name)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        with open(path, 'rb') as handle:
            data = handle.read()
        changed = marker.sub(rb'\1-ignore-off', data)
        if changed != data:
            os.chmod(path, os.stat(path).st_mode | 0o200)
            with open(path, 'wb') as handle:
                handle.write(changed)
PY
}

# A .lfsconfig of the change names the address that large files are fetched
# from. Nothing here needs them, so git is told not to fetch any.
export GIT_LFS_SKIP_SMUDGE=1

# worktree SIDE COMMIT
worktree() {
  git -c core.hooksPath=/dev/null worktree add --quiet --detach "$work/$1" "$2" &&
    neutralize "$work/$1"
}

sides=()
if worktree head "$head_sha"; then
  sides+=(head)
else
  note "the head could not be checked out"
fi
if [ -n "$base_sha" ]; then
  if worktree base "$base_sha"; then
    sides+=(base)
  else
    side_note base "the base could not be checked out"
  fi
fi

# --- the Maven packages, in a job of their own ----------------------------
#
# A pom.xml, and a .mvn folder, name plugins and extensions that run while Maven
# resolves. This part therefore runs in a job that does nothing else, and hands
# over POM files only.

# maven_resolve SIDE
maven_resolve() {
  local entry
  while IFS= read -r -d '' entry; do
    (cd "$work/$1" && mvn -B -ntp -f "./${entry#*$'\t'}" -Dmaven.repo.local="$work/m2" dependency:resolve) ||
      return 1
  done <"$work/poms-$1"
}

if [ "${ONLY:-}" = maven-packages ]; then
  [ ! -s "$work/errors" ] || fail "the head and the base could not both be checked out"
  for side in ${sides[@]+"${sides[@]}"}; do
    quietly python3 -I "$here/collect.py" inputs maven --repo "$work/$side" --out "$work/poms-$side" ||
      { [ "$side" = base ] && [ "${EVENT:-}" = push ]; } ||
      fail "the pom.xml files of the $side cannot be listed"
  done
  [ -s "$work/poms-head" ] || fail "there is no tracked pom.xml"
  quietly maven_resolve head || fail "Maven could not resolve the packages of the head"
  if [ -f "$work/poms-base" ] && ! cmp -s "$work/poms-head" "$work/poms-base"; then
    # As side_note has it: on a push this base must not hold the branch red.
    if ! quietly maven_resolve base; then
      [ "${EVENT:-}" = push ] || fail "Maven could not resolve the packages of the base"
      echo "::warning::security-scan: Maven could not resolve the packages of the commit compared with, so vulnerabilities of its pom.xml files may count as new"
    fi
  fi
  quietly python3 -I "$here/collect.py" poms --from "$work/m2" --to "$work/maven-files" ||
    fail "there is no POM file to hand over"
  echo "maven-files=$work/maven-files" >>"${GITHUB_OUTPUT:?}"
  exit 0
fi

# --- Python requirements --------------------------------------------------
#
# A requirements file without fixed versions gives Trivy nothing. Each one is
# resolved, with the files that it includes, without building any package.

uv="$work/bin/$UV_NAME/uv"

fetch_uv() {
  local tarball="$work/uv.tar.gz" attempt sum
  for attempt in 1 2 3; do
    if curl --fail --silent --show-error --location --max-time 120 --output "$tarball" "$UV_URL"; then
      break
    fi
    [ "$attempt" -lt 3 ] || { note "uv could not be downloaded"; return 1; }
    sleep "${RETRY_WAIT_SECONDS:-10}"
  done
  sum="$(sha256sum "$tarball")" || { note "the checksum of uv could not be computed"; return 1; }
  [ "${sum%% *}" = "$UV_SHA256" ] ||
    { note "uv does not have the expected checksum, so it is not run"; return 1; }
  tar -xzf "$tarball" -C "$work/bin" "$UV_NAME/uv" || { note "uv could not be unpacked"; return 1; }
}

# compile SIDE PATH OUTPUT
# The platform is the glibc level of ubuntu-24.04: without it uv assumes an older
# one, and a package that ships wheels for newer ones only cannot be resolved.
# --system: the runner's interpreter resolves, whatever the folder holds.
compile() {
  (cd "$work/$1" && "$uv" pip compile --system --no-build --no-config --no-python-downloads \
    --python-version "$PYTHON_VERSION" --python-platform x86_64-manylinux_2_39 \
    --cache-dir "$work/uv-cache" --no-header --no-annotate -o "$3" "./$2")
}

# resolve_side SIDE: writes each resolved file to python-SIDE/PATH/requirements.txt
# and its path to the list resolved-SIDE.
resolve_side() {
  local side="$1" digest path out name
  while IFS=$'\t' read -r -d '' digest path; do
    out="$work/python-$side/$path"
    name="${path//[^[:print:]]/ }"
    mkdir -p "$out" || { side_note "$side" "no folder for the resolved $name"; continue; }
    if [ "$side" = base ] && [ "$(cat "$work/python-head/$path/digest" 2>/dev/null)" = "$digest" ]; then
      cp "$work/python-head/$path/requirements.txt" "$out/requirements.txt" ||
        { side_note "$side" "the resolved $name could not be copied"; continue; }
    else
      echo "security-scan: resolving $name of the $side"
      quietly compile "$side" "$path" "$out/requirements.txt" ||
        { side_note "$side" "$name could not be resolved"; rm -rf "$out"; continue; }
      quietly python3 -I "$here/collect.py" pins --file "$out/requirements.txt" ||
        { side_note "$side" "$name names a package by an address, so it cannot be checked"; rm -rf "$out"; continue; }
      echo "$digest" >"$out/digest"
    fi
    printf '%s\0' "$path" >>"$work/resolved-$side"
  done <"$work/python-inputs-$side"
}

for side in ${sides[@]+"${sides[@]}"}; do
  list_errors="$errors_file"
  [ "$side" != base ] || [ "${EVENT:-}" != push ] || list_errors="$warnings_file"
  quietly python3 -I "$here/collect.py" inputs python --repo "$work/$side" --errors "$list_errors" \
    --out "$work/python-inputs-$side" ||
    side_note "$side" "the requirements files of the $side could not be listed"
done
if [ -s "$work/python-inputs-head" ]; then
  if [ -z "${PYTHON_VERSION:-}" ]; then
    names="$(tr '\0' '\n' <"$work/python-inputs-head" | cut -f2- | tr '\n' ' ')"
    note "python-version is not given, so the Python requirements were not resolved: ${names//[^[:print:]]/ }"
  elif fetch_uv; then
    for side in ${sides[@]+"${sides[@]}"}; do
      [ ! -f "$work/python-inputs-$side" ] || resolve_side "$side"
    done
  fi
fi

# --- what Trivy reads besides the repository ------------------------------

# Trivy reads Java packages from the Maven folder of its home folder. It gets one
# of its own: empty, or with the files of the job maven-packages.
home="$work/home"
mkdir "$home" || fail "no temporary folder"
if [ -n "${MAVEN_PACKAGES:-}" ]; then
  if [ -n "${MAVEN_FILES_ERROR:-}" ]; then
    note "$MAVEN_FILES_ERROR"
  elif [ -n "${MAVEN_FILES_HOME:-}" ] && [ -d "$MAVEN_FILES_HOME/.m2/repository" ]; then
    home="$MAVEN_FILES_HOME"
  else
    note "the Maven files were not fetched"
  fi
fi

# The variables of the change are used for both sides, so that switching a
# resource on does not make an old finding new.
variables=()
variables_path=''
if [ -n "${TFVARS:-}" ]; then
  if why="$(python3 -I "$here/collect.py" tfvars --repo "$work/head" --path "$TFVARS" --out "$work/tfvars.json")"; then
    variables=(--tf-vars "$work/tfvars.json")
    variables_path="$TFVARS"
  else
    note "${why:-the file of the input tfvars cannot be used}"
  fi
fi

# --- Trivy ----------------------------------------------------------------

trivy="$work/bin/trivy"

fetch_trivy() {
  local tarball="$work/trivy.tar.gz" attempt sum
  for attempt in 1 2 3; do
    if curl --fail --silent --show-error --location --max-time 120 --output "$tarball" "$URL"; then
      break
    fi
    [ "$attempt" -lt 3 ] || { note "Trivy could not be downloaded"; return 1; }
    sleep "${RETRY_WAIT_SECONDS:-10}"
  done
  sum="$(sha256sum "$tarball")" || { note "the checksum of Trivy could not be computed"; return 1; }
  [ "${sum%% *}" = "$SHA256" ] ||
    { note "Trivy does not have the expected checksum, so it is not run"; return 1; }
  tar -xzf "$tarball" -C "$work/bin" trivy || { note "Trivy could not be unpacked"; return 1; }
}

# The scanned repository must not steer the scanner, so both files are ours and
# empty.
printf '{}\n' >"$work/trivy.yaml"
: >"$work/trivyignore"
own=(--config "$work/trivy.yaml" --cache-dir "$work/cache" --disable-telemetry --skip-version-check)

fetch_database() {
  local attempt
  for attempt in 1 2 3; do
    (cd "$work" && "$trivy" image --download-db-only "${own[@]}") && return 0
    [ "$attempt" -lt 3 ] || break
    sleep "${RETRY_WAIT_SECONDS:-10}"
  done
  note "the vulnerability database could not be downloaded"
  return 1
}

# trivy_fs FOLDER REPORT ARGUMENT...: no server is asked about a Java package.
trivy_fs() {
  local folder="$1" report="$2"
  shift 2
  (cd "$folder" && env -u MAVEN_HOME -u M2_HOME HOME="$home" "$trivy" fs "${own[@]}" \
    --ignorefile "$work/trivyignore" "$@" --include-dev-deps --list-all-pkgs --skip-db-update \
    --offline-scan --timeout 10m --format json --output "$report" .)
}

if fetch_trivy && quietly fetch_database; then
  for side in ${sides[@]+"${sides[@]}"}; do
    echo "security-scan: scanning the $side"
    quietly trivy_fs "$work/$side" "$work/$side.json" --scanners vuln,misconfig \
      ${variables[@]+"${variables[@]}"} || side_note "$side" "Trivy failed on the $side"
    [ -s "$work/resolved-$side" ] || continue
    quietly trivy_fs "$work/python-$side" "$work/python-$side.json" --scanners vuln ||
      side_note "$side" "Trivy failed on the resolved requirements of the $side"
  done
fi

# collect SCANNER ARGUMENT...: writes the result file of one scanner.
collect() {
  local scanner="$1" result="$work/results/$1.json"
  shift
  quietly python3 -I "$here/collect.py" "$scanner" "$@" --errors "$errors_file" --out "$result" ||
    fail "the result of $scanner could not be written"
  [ -s "$result" ] || fail "the result of $scanner could not be written"
}

# On a push with a start, a base that was not read is empty, not absent.
lenient=()
[ "${EVENT:-}" != push ] || [ -z "$base_sha" ] || lenient=(--warnings "$warnings_file")

args=(--head-dir "$work/head" --head-report "$work/head.json" --variables "$variables_path")
args+=(${lenient[@]+"${lenient[@]}"})
[ -z "${MAVEN_PACKAGES:-}" ] || args+=(--maven-given)
[ ! -s "$work/resolved-head" ] ||
  args+=(--head-python "$work/python-head.json" --head-resolved "$work/resolved-head")
if [ "$compared" = 1 ] && [ -n "$base_sha" ]; then
  args+=(--base-report "$work/base.json")
  [ ! -s "$work/resolved-base" ] ||
    args+=(--base-python "$work/python-base.json" --base-resolved "$work/resolved-base")
fi
if [ -n "${DEPENDENCY_REVIEW:-}" ]; then
  printf '%s' "$DEPENDENCY_REVIEW" >"$work/dependency-review.json"
  args+=(--dependency-review "$work/dependency-review.json")
elif [ "${EVENT:-}" = pull_request ] && [ "${DEPENDENCY_REVIEW_EXPECTED:-false}" = true ]; then
  note "the dependency review gave no output"
fi
collect trivy "${args[@]}"

# --- Semgrep --------------------------------------------------------------

# Reads the fetched rules in the image, which has a YAML reader, and prints how
# many there are and the ids of the secret rules.
LIST_SECRET_RULES='
import sys
from ruamel.yaml import YAML
rules = YAML(typ="safe", pure=True).load(sys.stdin)["rules"]
if not rules:
    sys.exit(1)
print("total", len(rules))
for rule in rules:
    if "generic.secrets" in rule["id"]:
        print(rule["id"])
'

fetch_rules() {
  local attempt
  for attempt in 1 2 3; do
    curl --fail --silent --show-error --location --max-time 120 \
      --output "$work/rules/registry.yml" "$RULES_URL" && [ -s "$work/rules/registry.yml" ] && return 0
    [ "$attempt" -lt 3 ] || break
    sleep "${RETRY_WAIT_SECONDS:-10}"
  done
  return 1
}

# Sets "left_out_rules" to the arguments that switch the secret rules off, and
# "secret_rules" to their number. Secrets are GitGuardian's task.
left_out_rules=()
secret_rules=''
leave_out_secret_rules() {
  local word rest total=''
  docker run --rm -i --network none "$SEMGREP" python3 -I -c "$LIST_SECRET_RULES" \
    <"$work/rules/registry.yml" >"$work/secret-rules" || return 1
  secret_rules=0
  while read -r word rest; do
    if [ "$word" = total ]; then
      total="$rest"
      continue
    fi
    [[ "$word" =~ ^[A-Za-z0-9._+-]+$ ]] || return 1
    left_out_rules+=(--exclude-rule "$word" --exclude-rule "rules.$word")
    secret_rules=$((secret_rules + 1))
  done <"$work/secret-rules"
  [[ "$total" =~ ^[0-9]+$ ]] || return 1
  echo "security-scan: ${secret_rules} secret rules of ${total} are left out"
}

# copy_side SIDE FOLDER: the files of a side, without git data.
copy_side() {
  [ -d "$work/$1" ] &&
    mkdir -p "$work/$2/$1" &&
    tar -C "$work/$1" --exclude=./.git -cf - . | tar -C "$work/$2/$1" -xf -
}

# code_copy SIDE: a copy with an ignore file that holds what the caller excludes
# and nothing else.
code_copy() {
  copy_side "$1" code &&
    find "$work/code/$1" -name .semgrepignore -prune -exec rm -rf {} + &&
    cp "$work/semgrepignore" "$work/code/$1/.semgrepignore"
}

# semgrep_scan SIDE
# The report goes to a file. What the scanner says besides is kept by "quietly"
# from being read as a command.
semgrep_scan() {
  docker run --rm --network none -v "$work/code/$1:/src:ro" -v "$work/rules:/rules:ro" -w /src "$SEMGREP" \
    semgrep scan --config /rules/registry.yml ${left_out_rules[@]+"${left_out_rules[@]}"} \
    --metrics=off --disable-version-check --disable-nosem --no-git-ignore --timeout 30 \
    --json --quiet . >"$work/semgrep-$1.json"
}

semgrep_ready() {
  have "$SEMGREP" Semgrep || return 1
  fetch_rules || { note "the Semgrep rules could not be fetched"; return 1; }
  leave_out_secret_rules || { note "the fetched Semgrep rules cannot be read"; return 1; }
}

if [ "$CODE_RULES" = true ]; then
  errors_file="$work/errors-semgrep"
  : >"$errors_file"
  args=(--head-dir "$work/head" --head-report "$work/semgrep-head.json" --exclude "${EXCLUDE:-}")
  args+=(${lenient[@]+"${lenient[@]}"})
  if semgrep_ready; then
    args+=(--secret-rules "$secret_rules")
    for side in ${sides[@]+"${sides[@]}"}; do
      echo "security-scan: reading the code of the $side"
      status=0
      code_copy "$side" || { side_note "$side" "the $side could not be copied for Semgrep"; continue; }
      quietly semgrep_scan "$side" || status=$?
      [ "$status" = 0 ] || side_note "$side" "Semgrep ended with status $status on the $side"
      # A base that was not read is not handed over. Outside a push it is then null
      # in the result, never empty.
      if [ "$side" = base ] && [ "$status" = 0 ]; then
        args+=(--base-dir "$work/base" --base-report "$work/semgrep-base.json")
      fi
    done
  fi
  collect semgrep "${args[@]}"
fi

# --- files given to a scanner by name -------------------------------------
#
# Compose files and Terraform port blocks, shell scripts, workflows, and
# Objective-C and Swift files. These run in every repository that has them.

# ready_KIND: what has to be there before the scanner runs.
ready_compose() {
  have "$SEMGREP" Semgrep
}

ready_shellcheck() {
  have "$SHELLCHECK" shellcheck
}

# A change must not switch off the audit that judges it, so the settings of the
# repository are those of what it is compared with. A weekly or manual run
# compares nothing and takes the ones that are there. Without a base that could
# be read, the shared ones are used.
settings_from=()
if [ "$compared" != 1 ]; then
  settings_from=(--repo "$work/head")
elif [ -n "$base_sha" ] && [ -d "$work/base" ]; then
  settings_from=(--repo "$work/base")
fi

ready_zizmor() {
  have "$ZIZMOR" zizmor || return 1
  [ -s "$work/zizmor-config/zizmor.yml" ] && return 0
  mkdir -p "$work/zizmor-config" &&
    python3 -I "$here/collect.py" zizmor-config ${settings_from[@]+"${settings_from[@]}"} \
      --owner "${GITHUB_REPOSITORY%%/*}" --out "$work/zizmor-config/zizmor.yml" ||
    { note "the owner of the repository is not known, so zizmor has no settings"; return 1; }
}

# mobsfscan needs a Semgrep package of its own, so it has an environment of its
# own, with every package fixed by version and hash. It gets an empty environment
# and no other programs: the copies that it reads come from the change.
mobsf="$work/mobsfscan-env"

in_mobsf() {
  env -i PATH="$mobsf/bin:/usr/bin:/bin" HOME="$work/mobsfscan-home" \
    SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 "$mobsf/bin/python" -I "$@"
}

install_mobsf() {
  mkdir -p "$work/mobsfscan-home" &&
    python3 -I -m venv "$mobsf" &&
    in_mobsf -m pip --isolated install --require-hashes --only-binary :all: --no-cache-dir \
      --disable-pip-version-check -r "$here/requirements/mobsfscan.txt"
}

ready_mobsfscan() {
  [ -x "$mobsf/bin/mobsfscan" ] && return 0
  quietly install_mobsf || { note "mobsfscan could not be installed"; return 1; }
}

# run_KIND SIDE: reads the files in "targets" and writes the report to a file.
run_compose() {
  copy_side "$1" plain &&
    find "$work/plain/$1" -name .semgrepignore -prune -exec rm -rf {} + &&
    : >"$work/plain/$1/.semgrepignore" || return 125
  docker run --rm --network none -v "$work/plain/$1:/src:ro" \
    -v "$here/config-rules.yml:/own/config-rules.yml:ro" -w /src "$SEMGREP" \
    semgrep scan --config /own/config-rules.yml --metrics=off --disable-version-check \
    --disable-nosem --no-git-ignore --timeout 30 --json --quiet -- "${targets[@]}" >"$work/compose-$1.json"
}

run_shellcheck() {
  copy_side "$1" shell &&
    python3 -I "$here/collect.py" disarm shellcheck --dir "$work/shell/$1" \
      --targets "$work/targets-shellcheck-$1" || return 125
  docker run --rm --network none -v "$work/shell/$1:/src:ro" -w /src "$SHELLCHECK" \
    shellcheck --norc -f json1 -- "${targets[@]}" >"$work/shellcheck-$1.json"
}

# Without --strict-collection zizmor only warns about a file it cannot read, and
# the status for the findings in the other files hides that.
run_zizmor() {
  copy_side "$1" flows &&
    python3 -I "$here/collect.py" disarm zizmor --dir "$work/flows/$1" \
      --targets "$work/targets-zizmor-$1" || return 125
  docker run --rm --network none -v "$work/flows/$1:/src:ro" -v "$work/zizmor-config:/cfg:ro" -w /src \
    "$ZIZMOR" --offline --strict-collection --config /cfg/zizmor.yml --format json -- "${targets[@]}" >"$work/zizmor-$1.json"
}

run_mobsfscan() {
  local copy="$work/mobsf/$1" report="$work/mobsfscan-$1.json" file
  local files=()
  python3 -I "$here/collect.py" mobsf-copy --repo "$work/$1" --targets "$work/targets-mobsfscan-$1" \
    --out "$copy" --map "$report.map" || return 125
  for file in "$copy"/*; do
    [ ! -f "$file" ] || files+=("./${file##*/}")
  done
  # Every file may be too large: then there is nothing to give it.
  if [ "${#files[@]}" -eq 0 ]; then
    echo '{"results": {}, "errors": []}' >"$report"
    return
  fi
  (cd "$copy" && in_mobsf "$mobsf/bin/mobsfscan" --json -o "$report" "${files[@]}")
}

# succeeded KIND STATUS: whether the scanner did its work. shellcheck, zizmor and
# mobsfscan also end with a status for what they found.
succeeded() {
  case "$1/$2" in
    */0 | shellcheck/1 | zizmor/1[0-4] | mobsfscan/1) return 0 ;;
    *) return 1 ;;
  esac
}

# scan_named KIND RESULT: scans both sides with one scanner.
scan_named() {
  local kind="$1" result="$2" side list file status name
  case "$kind" in
    compose) name='the rules' ;;
    *) name="$kind" ;;
  esac
  errors_file="$work/errors-$kind"
  : >"$errors_file"
  args=(--head-dir "$work/head" --head-targets "$work/targets-$kind-head" --exclude "${EXCLUDE:-}")
  args+=(${lenient[@]+"${lenient[@]}"})
  [ "$kind" != zizmor ] || [ "${#settings_from[@]}" -eq 0 ] || args+=(--settings-dir "${settings_from[1]}")
  for side in ${sides[@]+"${sides[@]}"}; do
    list="$work/targets-$kind-$side"
    quietly python3 -I "$here/collect.py" targets "$kind" --repo "$work/$side" \
      --exclude "${EXCLUDE:-}" --out "$list" ||
      { side_note "$side" "the files of the $side could not be listed for $name"; continue; }
    targets=()
    while IFS= read -r -d '' file; do
      targets+=("$file")
    done <"$list"
    if [ "${#targets[@]}" -eq 0 ]; then
      [ "$side" = head ] || args+=(--base-empty)
      continue
    fi
    "ready_$kind" || continue
    echo "security-scan: $name on ${#targets[@]} files of the $side"
    status=0
    quietly "run_$kind" "$side" || status=$?
    succeeded "$kind" "$status" || side_note "$side" "$name ended with status $status on the $side"
    if [ "$side" = head ]; then
      args+=(--head-report "$work/$kind-head.json")
    elif succeeded "$kind" "$status"; then
      args+=(--base-dir "$work/base" --base-report "$work/$kind-base.json")
    fi
  done
  quietly python3 -I "$here/collect.py" "$result" "${args[@]}" --errors "$errors_file" \
    --out "$work/results/$kind.json" || fail "the result of $name could not be written"
  [ -s "$work/results/$kind.json" ] || fail "the result of $name could not be written"
}

scan_named compose rules
scan_named shellcheck shellcheck
scan_named zizmor zizmor
scan_named mobsfscan mobsfscan

echo "results=$work/results" >>"${GITHUB_OUTPUT:?}"
