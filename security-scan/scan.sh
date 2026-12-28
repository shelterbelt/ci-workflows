#!/usr/bin/env bash
# Scans the commit in the current folder, and the commit it is compared with, for
# vulnerable dependencies and unsafe Dockerfile and Terraform settings (Trivy),
# and writes one result file for security-report.
#
# EVENT        github.event_name
# REF_TYPE     github.ref_type
# BEFORE       github.event.before (pushes only)
# PR_HEAD_SHA  Head commit of the pull request (pull requests only).
# RETRY_WAIT_SECONDS  Wait between two tries of a download. Default 10.
#
# Needs a checkout with full history (fetch-depth: 0), git, curl, python3,
# RUNNER_TEMP, GITHUB_OUTPUT and a Linux x86_64 runner. It scans temporary
# worktrees of the two commits, never the folder it is called in.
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

fail() {
  echo "::error::security-scan: $1"
  exit 1
}

here="$(cd "$(dirname "$0")" && pwd)"

work="$(mktemp -d "${RUNNER_TEMP:?}/security-scan.XXXXXX")" || fail "no temporary folder"
mkdir "$work/results" "$work/bin" "$work/cache" || fail "no temporary folder"
: >"$work/errors"

cleanup() {
  local side
  for side in head base; do
    [ ! -d "$work/$side" ] || git worktree remove --force "$work/$side" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

note() {
  printf '%s\n' "$1" >>"$work/errors"
  echo "security-scan: $1"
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

# --- the result -----------------------------------------------------------

result="$work/results/trivy.json"
args=(--head-dir "$work/head" --head-report "$work/head.json" --errors "$work/errors" --out "$result")
if [ "$compared" = 1 ] && [ -n "$base_sha" ]; then
  args+=(--base-report "$work/base.json")
fi
quietly python3 -I "$here/collect.py" "${args[@]}" || fail "the result could not be written"
[ -s "$result" ] || fail "the result could not be written"
echo "results=$work/results" >>"${GITHUB_OUTPUT:?}"
