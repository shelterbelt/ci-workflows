#!/usr/bin/env bash
# Checks the shell scripts of the repository in the current folder: every tracked
# *.sh file and every tracked file whose first line names sh or bash. Only
# findings of the level "error" fail the check.
#
# PULL_WAIT_SECONDS  Wait between two tries to pull the image. Default 10.
#
# Exit status: that of shellcheck; 1 when no shell file is found or the image
# cannot be pulled.
set -euo pipefail

image='koalaman/shellcheck-alpine@sha256:6c27438a73fe4eefccc8ec6043f212f3fa13c29d7588abc24338ecd11c4245dd' # v0.12.0

shebang='^#![[:space:]]*(/[^[:space:]]*/)?(env[[:space:]]+)?(ba)?sh([[:space:]]|$)'
files=()
while IFS= read -r -d '' file; do
  # A tracked link to a folder is not a file to read.
  [ -f "$file" ] || continue
  first=''
  IFS= read -r first <"$file" || true
  if [[ "$file" == *.sh || "$first" =~ $shebang ]]; then
    # A file named "-" would be read as standard input, even after "--".
    [ "$file" != - ] || file=./-
    files+=("$file")
  fi
done < <(git ls-files -z)
echo "Shell files checked: ${#files[@]}"
[ "${#files[@]}" -gt 0 ] || { echo "No shell file found"; exit 1; }

# Anonymous image pulls sometimes fail.
for attempt in 1 2 3; do
  docker pull --quiet "$image" && break
  [ "$attempt" -lt 3 ] || exit 1
  sleep "${PULL_WAIT_SECONDS:-10}"
done

# A finding quotes the script it is about, so its text is not to be read as a
# runner command.
token="shellcheck-$$-${RANDOM}${RANDOM}"
echo "::stop-commands::${token}"
status=0
docker run --rm --network none -v "$PWD:/src:ro" -w /src "$image" \
  shellcheck -S error -- "${files[@]}" || status=$?
echo "::${token}::"
exit "$status"
