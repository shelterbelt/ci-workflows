#!/usr/bin/env bash
# Collects the coverage files that the jobs of this run uploaded, fetches octocov
# and writes its configuration.
#
# PATTERN   Shell pattern for artifact names.
# EXCLUDE   octocov path patterns, one per line. Optional.
# GH_TOKEN  Token that may read the artifacts of the run.
#
# Needs GITHUB_REPOSITORY, GITHUB_RUN_ID, RUNNER_TEMP and a Linux x86_64 runner.
# When there is something to report, found, octocov, config and report are
# written to GITHUB_OUTPUT.
#
# Coverage never decides whether a change is good: every problem is a warning and
# the exit status is always 0.
set -euo pipefail

VERSION=0.83.5
SHA256=3aa6973a8e68036b640dac6ef0c5456dda12289c7abbdaf7b919a036555d8e9c
URL="https://github.com/k1LoW/octocov/releases/download/v${VERSION}/octocov_v${VERSION}_linux_amd64.tar.gz"

finished=0
trap 'if [ "$finished" != 1 ]; then echo "::warning::coverage: stopped early"; fi; exit 0' EXIT

done_here() {
  finished=1
  exit 0
}

warn() {
  echo "::warning::coverage: $1"
  done_here
}

# Artifact and file names are untrusted: stop the runner reading them as commands.
quoted() {
  local token="coverage-$$-${RANDOM}${RANDOM}"
  echo "::stop-commands::${token}"
  sed 's/^/  /' <<<"$1"
  echo "::${token}::"
}

work="$(mktemp -d "${RUNNER_TEMP:?}/coverage.XXXXXX")" || warn "no temporary folder"
mkdir "$work/download" "$work/files" "$work/bin" || warn "no temporary folder"

# gh, not actions/download-artifact: an error of that action would turn the job red.
listing="$(gh api --paginate \
  "repos/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}/artifacts?per_page=100" \
  --jq '.artifacts[] | select(.expired | not) | .name')" ||
  warn "could not list the artifacts of this run"

index=0
while IFS= read -r name; do
  [ -n "$name" ] || continue
  # shellcheck disable=SC2254
  case "$name" in
    ${PATTERN:-coverage-*}) ;;
    *) continue ;;
  esac
  index=$((index + 1))
  echo "coverage: downloading an artifact"
  quoted "$name"
  gh run download "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY" \
    --name "$name" --dir "$work/download/$index" ||
    warn "could not download a coverage artifact"
done <<<"$listing"

# The files are copied under plain names: their own names come from the change
# under test and would be read as patterns or variables in the configuration.
files=()
while IFS= read -r -d '' file; do
  base="$(basename "$file")"
  copy="files/$((${#files[@]} + 1))-$(printf '%s' "$base" | LC_ALL=C tr -c 'A-Za-z0-9._-' '_')"
  cp "$file" "$work/$copy" || warn "could not copy a coverage file"
  files+=("$copy")
done < <(find "$work/download" -type f -size +0 -print0)

if [ "${#files[@]}" -eq 0 ]; then
  echo "Coverage: no data"
  [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "Coverage: no data" >>"$GITHUB_STEP_SUMMARY"
  done_here
fi
echo "coverage: ${#files[@]} file(s)"

tarball="$work/octocov.tar.gz"
fetched=0
for attempt in 1 2 3; do
  if curl --fail --silent --show-error --location --max-time 60 --output "$tarball" "$URL"; then
    fetched=1
    break
  fi
  [ "$attempt" -eq 3 ] || sleep 5
done
[ "$fetched" = 1 ] || warn "could not download octocov"

sum="$(sha256sum "$tarball")" || warn "could not compute the checksum of octocov"
[ "${sum%% *}" = "$SHA256" ] || warn "octocov does not have the expected checksum, so it is not run"
tar -xzf "$tarball" -C "$work/bin" octocov || warn "could not unpack octocov"

# Written here and nowhere else: a configuration in the checkout would let the
# change under test steer octocov. JSON is valid YAML. The coverage paths are
# relative, because octocov reads them from the folder of this file.
# There is deliberately no acceptance level: no figure can fail a run.
config="$work/octocov.yml"
jq -n --arg exclude "${EXCLUDE:-}" '
  ($exclude | split("\n") | map(gsub("^\\s+|\\s+$"; "")) | map(select(. != ""))) as $left_out
  | {
      coverage: ({paths: $ARGS.positional}
                 + (if ($left_out | length) > 0 then {exclude: $left_out} else {} end)),
      testExecutionTime: {if: "false"},
      viewer: "none",
      comment: {if: "is_pull_request", deletePrevious: true, hideFooterLink: true},
      summary: {if: "true", hideFooterLink: true},
      report: {if: "is_default_branch", datastores: ["artifact://${GITHUB_REPOSITORY}"]},
      diff: {datastores: ["artifact://${GITHUB_REPOSITORY}"]}
    }' --args "${files[@]}" >"$config" || warn "could not write the octocov configuration"

{
  echo "found=true"
  echo "octocov=$work/bin/octocov"
  echo "config=$config"
  echo "report=$(cd "$(dirname "$0")" && pwd)/report.js"
} >>"$GITHUB_OUTPUT" || warn "could not write the step outputs"
done_here
