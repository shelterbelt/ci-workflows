#!/usr/bin/env bash
# Tests Go modules of the repository in the current folder and prints only what
# failed.
#
# MODULES      One folder or pattern per line, relative to the current folder.
# RUNNER_TEMP  For each module <name>, its folder name, the script writes
#                $RUNNER_TEMP/tests/<name>.json    events of "go test -json"
#                $RUNNER_TEMP/coverage/<name>.out  coverage profile
#
# GOWORK and the Go version are the caller's. Every module is tested, also after
# one has failed. Nothing is tested unless every line names a module.
#
# Exit status: 0 every module passed, 1 anything else.
set -euo pipefail

token=''

# Folder names, test names and test output come from the change under test, so
# the runner is not to read them as commands.
guard() {
  token="go-test-$$-${RANDOM}${RANDOM}"
  echo "::stop-commands::${token}"
}

unguard() {
  echo "::${token}::"
}

# refuse MESSAGE TEXT: TEXT is a line of the input or a folder name.
refuse() {
  echo "::error::go-test: $1"
  guard
  printf '  %s\n' "$2"
  unguard
  exit 1
}

root="$(pwd -P)"
dirs=()
names=()
folders=()

shopt -s nullglob
while IFS= read -r line || [ -n "$line" ]; do
  line="${line#"${line%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  [ -n "$line" ] || continue
  [[ "$line" != /* ]] || refuse "a path must be relative to the repository" "$line"

  # With IFS empty the line is expanded as a pattern, and never split or run.
  IFS=''
  # shellcheck disable=SC2206
  matches=($line)
  unset IFS

  found=0
  for match in ${matches[@]+"${matches[@]}"}; do
    # A pattern such as plugins/* also matches files, which are no modules.
    [ -d "$match" ] || continue
    while [[ "$match" == */ ]]; do match="${match%/}"; done
    real="$(cd -- "./$match" && pwd -P)"
    [[ "$real/" == "$root"/* ]] || refuse "a path leaves the repository" "$match"
    [ -f "$real/go.mod" ] || refuse "a folder has no go.mod" "$match"
    found=1
    for folder in ${folders[@]+"${folders[@]}"}; do
      [ "$folder" != "$real" ] || continue 2
    done

    name="${match##*/}"
    case "$name" in . | ..) name="${real##*/}" ;; esac
    # A report with a leading dot would not be found by "tests/*.json".
    [[ "$name" != .* ]] || refuse "a folder name starts with a dot" "$match"
    for other in ${names[@]+"${names[@]}"}; do
      [ "$other" != "$name" ] ||
        refuse "two modules have the same folder name, so one report would replace the other" "$match"
    done

    dirs+=("$match")
    names+=("$name")
    folders+=("$real")
  done
  [ "$found" -eq 1 ] || refuse "a line matches no folder" "$line"
done <<<"${MODULES:-}"

if [ "${#dirs[@]}" -eq 0 ]; then
  echo "::error::go-test: no module is named"
  exit 1
fi

mkdir -p "$RUNNER_TEMP/tests" "$RUNNER_TEMP/coverage"
failed=0
for ((i = 0; i < ${#dirs[@]}; i++)); do
  dir="${dirs[i]}"
  name="${names[i]}"
  report="$RUNNER_TEMP/tests/$name.json"
  guard
  echo "Module: $dir"
  if ! (cd -- "./$dir" && go test -json -coverprofile="$RUNNER_TEMP/coverage/$name.out" ./... >"$report"); then
    failed=1
    jq -js '
      [ .[] | select(.Action == "fail") | [.Package, .Test] ] as $failed
      | .[]
      | select(.Action == "build-output"
               or (.Action == "output" and ([.Package, .Test] | IN($failed[]))))
      | .Output' "$report" || cat "$report" || true
    echo
  fi
  unguard
done
[ "$failed" -eq 0 ]
