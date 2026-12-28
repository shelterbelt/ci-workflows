#!/usr/bin/env bash
# Scans the commit in the current folder, and the commit it is compared with, for
# vulnerable dependencies and unsafe Dockerfile and Terraform settings (Trivy)
# and, when asked, for unsafe code (Semgrep), and writes one result file per
# scanner for security-report.
#
# EVENT        github.event_name
# REF_TYPE     github.ref_type
# BEFORE       github.event.before (pushes only)
# PR_HEAD_SHA  Head commit of the pull request (pull requests only).
# CODE_RULES   true or false: whether Semgrep reads the code with p/default.
# EXCLUDE      Files and folders that the code scanners leave out, one per line.
# RETRY_WAIT_SECONDS  Wait between two tries of a download. Default 10.
#
# Needs a checkout with full history (fetch-depth: 0), git, curl, python3,
# docker, RUNNER_TEMP, GITHUB_OUTPUT and a Linux x86_64 runner. It scans
# temporary copies of the two commits, never the folder it is called in. A
# scanner in a container reads its copy only, has no network and gets no variable
# of the job.
#
# The result folder is written to the output "results". It is not uploaded:
# security-report reads it in the same job, so that no other job of the run can
# write what is judged. Findings and scanner errors are part of the result and
# judged by security-report: the exit status is not 0 only when no result could
# be written.
set -euo pipefail

VERSION=0.77.0
SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
URL="https://github.com/aquasecurity/trivy/releases/download/v${VERSION}/trivy_${VERSION}_Linux-64bit.tar.gz"

SEMGREP='semgrep/semgrep@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402' # 1.190.0
# Fetched in every run: the rules may not be kept in this repository, and the
# Actions cache can be written by other jobs.
RULES_URL='https://semgrep.dev/c/p/default'

fail() {
  echo "::error::security-scan: $1"
  exit 1
}

here="$(cd "$(dirname "$0")" && pwd)"

case "${CODE_RULES:-}" in
  true | false) ;;
  *) fail "the input code-rules must be true or false" ;;
esac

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

# File names and scanner messages come from the change: stop the runner reading
# them as commands.
quietly() {
  local token="security-scan-$$-${RANDOM}${RANDOM}" status=0
  echo "::stop-commands::${token}"
  "$@" || status=$?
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
  push/branch)
    # The commit before the push, when the push only added to it.
    if [[ "${BEFORE:-}" =~ ^[0-9a-f]{40}$ ]] && [[ ! "$BEFORE" =~ ^0+$ ]] &&
      git merge-base --is-ancestor "$BEFORE" HEAD 2>/dev/null; then
      base_sha="$BEFORE"
    else
      first_parent
    fi
    ;;
  push/tag) first_parent ;;
  schedule/* | workflow_dispatch/*) compared=0 ;;
  *) note "the event ${EVENT:-} is not supported" ;;
esac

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
    note "the base could not be checked out"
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

# scan SIDE
scan() {
  (cd "$work/$1" && "$trivy" fs "${own[@]}" --ignorefile "$work/trivyignore" \
    --scanners vuln,misconfig --include-dev-deps --list-all-pkgs --skip-db-update \
    --timeout 10m --format json --output "$work/$1.json" .)
}

if fetch_trivy && quietly fetch_database; then
  for side in ${sides[@]+"${sides[@]}"}; do
    echo "security-scan: scanning the $side"
    quietly scan "$side" || note "Trivy failed on the $side"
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

args=(--head-dir "$work/head" --head-report "$work/head.json")
if [ "$compared" = 1 ] && [ -n "$base_sha" ]; then
  args+=(--base-report "$work/base.json")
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

# code_copy SIDE: the files of a side without git data, with an ignore file that
# holds what the caller excludes and nothing else.
code_copy() {
  [ -d "$work/$1" ] &&
    mkdir "$work/code/$1" &&
    tar -C "$work/$1" --exclude=./.git -cf - . | tar -C "$work/code/$1" -xf - &&
    find "$work/code/$1" -name .semgrepignore -prune -exec rm -rf {} + &&
    cp "$work/semgrepignore" "$work/code/$1/.semgrepignore"
}

# semgrep_scan SIDE
semgrep_scan() {
  docker run --rm --network none -v "$work/code/$1:/src:ro" -v "$work/rules:/rules:ro" -w /src "$SEMGREP" \
    semgrep scan --config /rules/registry.yml ${left_out_rules[@]+"${left_out_rules[@]}"} \
    --metrics=off --disable-version-check --disable-nosem --no-git-ignore --timeout 30 \
    --json --quiet . >"$work/semgrep-$1.json"
}

semgrep_ready() {
  pull "$SEMGREP" || { note "the image of Semgrep could not be pulled"; return 1; }
  fetch_rules || { note "the Semgrep rules could not be fetched"; return 1; }
  leave_out_secret_rules || { note "the fetched Semgrep rules cannot be read"; return 1; }
}

if [ "$CODE_RULES" = true ]; then
  errors_file="$work/errors-semgrep"
  : >"$errors_file"
  args=(--head-dir "$work/head" --head-report "$work/semgrep-head.json" --exclude "${EXCLUDE:-}")
  if semgrep_ready; then
    args+=(--secret-rules "$secret_rules")
    for side in ${sides[@]+"${sides[@]}"}; do
      echo "security-scan: reading the code of the $side"
      status=0
      code_copy "$side" || { note "the $side could not be copied for Semgrep"; continue; }
      quietly semgrep_scan "$side" || status=$?
      [ "$status" = 0 ] || note "Semgrep ended with status $status on the $side"
      # A base that was not read is null in the result, never empty.
      if [ "$side" = base ] && [ "$status" = 0 ]; then
        args+=(--base-dir "$work/base" --base-report "$work/semgrep-base.json")
      fi
    done
  fi
  collect semgrep "${args[@]}"
fi

echo "results=$work/results" >>"${GITHUB_OUTPUT:?}"
