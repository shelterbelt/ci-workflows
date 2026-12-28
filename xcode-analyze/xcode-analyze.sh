#!/usr/bin/env bash
# Runs Xcode's static analyzer on one scheme, without signing, and adds what it
# found to the result file of the security report.
#
# KIND         project or workspace
# PROJ         path of the .xcodeproj or .xcworkspace in the repo
# SCHEME       scheme name, may contain spaces
# DEST         xcodebuild destination
# EXCLUDE      paths to leave out, one per line; may be empty
# OUTPUT       folder of the result file xcode-analyzer.json
# RUNNER_TEMP  where the derived data goes
#
# Run it in the repo. xcodebuild ends with success when the analyzer finds
# something, and says nothing about files it left out, so collect.py reads the
# reports and counts the analyzed files against the tracked ones.
#
# Exit status: 2 for input that cannot be used, 1 when the result file cannot be
# written, otherwise 0. Findings, and a failed or incomplete analysis, are part
# of the result and judged by the security report.
set -euo pipefail

refuse() {
  echo "::error::xcode-analyze: $1"
  exit 2
}

case "${KIND:-}" in
  project|workspace) ;;
  *) refuse "kind must be project or workspace" ;;
esac
[ -n "${SCHEME:-}" ] || refuse "scheme is empty"
[ -n "${DEST:-}" ] || refuse "destination is empty"
[ -n "${OUTPUT:-}" ] || refuse "output is empty"
# Both kinds are folders on disk.
[ -n "${PROJ:-}" ] && [ -d "$PROJ" ] || refuse "path does not exist in the repo"

here="$(cd "$(dirname "$0")" && pwd)"
collect=(python3 -I "$here/collect.py" --out "$OUTPUT" --scheme="$SCHEME" --exclude="${EXCLUDE:-}")

# Written before the build: a run that is stopped must not leave a result that
# looks complete. It also refuses an unusable exclude, and finds out now that
# the file cannot be written.
"${collect[@]}" start

# A folder that nothing else uses: xcodebuild skips what is up to date there, and
# a skipped file is not analyzed.
derived="$(mktemp -d "${RUNNER_TEMP:?}/xcode-analyze.XXXXXX")"

# No pipe: it could hide the status of xcodebuild.
status=0
xcodebuild "-$KIND" "$PROJ" -scheme "$SCHEME" -destination "$DEST" \
  -derivedDataPath "$derived" CODE_SIGNING_ALLOWED=NO analyze || status=$?

"${collect[@]}" --derived "$derived" --status "$status" finish
