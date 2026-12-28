#!/usr/bin/env bash
# Gets the POM files that the job maven-packages made, for the scan in the job
# with the verdict. fetch-artifact.sh of security-report takes them only with the
# digest that job handed over.
#
# NAME      The input maven-packages: security-maven.
# NEEDS     toJSON(needs) of the calling job.
# GH_TOKEN  A token with actions: read.
# Needs GITHUB_REPOSITORY, GITHUB_RUN_ID, RUNNER_TEMP, GITHUB_OUTPUT, gh, jq and
# python3.
#
# It writes the output "home", a folder that holds the files in .m2/repository,
# or the output "error" with the reason. The exit status is 0 in both cases: the
# reason goes into the result of the scan, which turns the verdict red.
set -uo pipefail

give() {
  printf '%s=%s\n' "$1" "$2" >>"${GITHUB_OUTPUT:?}"
}

failed() {
  echo "security-scan: $1"
  give error "$1"
  exit 0
}

here="$(cd "$(dirname "$0")" && pwd)"

[ "${NAME:-}" = security-maven ] ||
  failed "the input maven-packages must be security-maven, the artifact of the job maven-packages"
work="$(mktemp -d "${RUNNER_TEMP:?}/security-maven.XXXXXX")" && mkdir -p "$work/home/.m2" ||
  failed "there is no temporary folder for the Maven files"
files="$work/home/.m2/repository"
why="$(bash "$here/../security-report/fetch-artifact.sh" "$NAME" "$files")" ||
  failed "${why:-the artifact ${NAME} cannot be fetched}"
[ -z "$(find "$files" ! -type d ! \( -type f -name '*.pom' \))" ] ||
  failed "the artifact ${NAME} holds something other than a POM file"
[ -n "$(find "$files" -type f -name '*.pom')" ] || failed "the artifact ${NAME} holds no POM file"
give home "$work/home"
