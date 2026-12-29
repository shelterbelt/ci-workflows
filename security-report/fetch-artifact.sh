#!/usr/bin/env bash
# The only way for a file to come from another job. Downloads an artifact of this
# run, compares the SHA-256 of its zip with the digest that the job which made it
# handed over as a job output, and only then unpacks it. Every job of a run can
# write or replace an artifact; none can write the output of another job.
#
#     fetch-artifact.sh NAME FOLDER
#
# NAME    Name of the artifact, and of the job output that holds its digest. The
#         job that makes it uploads with actions/upload-artifact and declares
#         that step's artifact-digest as an output of exactly this name.
# FOLDER  Where the files go. It must not exist yet, or be empty.
#
# NEEDS     toJSON(needs) of the calling job.
# GH_TOKEN  A token with actions: read.
# Needs GITHUB_REPOSITORY, GITHUB_RUN_ID, RUNNER_TEMP, gh, jq and python3.
#
# Exit status 0: FOLDER holds the files. Otherwise 1, with the reason as one line
# on standard output, and nothing is left in FOLDER. The reason holds nothing
# from the artifact.
set -uo pipefail

name="${1:-}"
folder="${2:-}"
unpacking=0

refuse() {
  [ "$unpacking" = 0 ] || rm -rf "${folder:?}"
  echo "$1"
  exit 1
}

# limited SECONDS COMMAND: a call that stalls must end.
limited() {
  if command -v timeout >/dev/null 2>&1; then
    timeout --kill-after=5 "$@"
  else
    shift
    "$@"
  fi
}

[[ "$name" =~ ^[A-Za-z0-9._-]+$ ]] || refuse "the name of an artifact is not valid"
[ -n "$folder" ] || refuse "no folder is given for the artifact ${name}"
if [ -e "$folder" ] || [ -L "$folder" ]; then
  [ -d "$folder" ] && [ ! -L "$folder" ] && [ -z "$(ls -A "$folder" 2>/dev/null)" ] ||
    refuse "the folder for the artifact ${name} is not empty"
fi

# --- the digest -------------------------------------------------------------

# One line per needed job that has an output of this name: job, value.
handed="$(printf '%s' "${NEEDS:-}" | jq -r --arg name "$name" '
  to_entries[]
  | select(.value.outputs | type == "object" and has($name))
  | [.key, (.value.outputs[$name] | tostring)] | @tsv' 2>/dev/null)" ||
  refuse "needs cannot be read, so the artifact ${name} is not read"
[ -n "$handed" ] || refuse "no needed job handed over a digest for the artifact ${name}"
[[ "$handed" != *$'\n'* ]] ||
  refuse "more than one needed job handed over a digest for the artifact ${name}"
job="${handed%%$'\t'*}"
digest="${handed#*$'\t'}"
[[ "$job" =~ ^[A-Za-z0-9_-]+$ ]] || refuse "needs cannot be read, so the artifact ${name} is not read"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]] ||
  refuse "the job ${job} did not hand over a SHA-256 digest for the artifact ${name}"

# --- the download -----------------------------------------------------------

repo="${GITHUB_REPOSITORY:?}"
# The digest says that the job uploaded it, and GitHub can take a moment to list
# it, so a few seconds are given.
for attempt in 1 2 3 4 5 6; do
  listed="$(limited 60 gh api --paginate \
    "repos/${repo}/actions/runs/${GITHUB_RUN_ID:?}/artifacts?name=${name}&per_page=100" 2>/dev/null)" ||
    refuse "the artifacts of this run cannot be listed, so the artifact ${name} is not read"
  # The newest one of this name.
  id="$(printf '%s' "$listed" | jq -s -r --arg name "$name" '
    [.[].artifacts[] | select(.name == $name and (.expired | not))] | max_by(.id) | .id // empty' 2>/dev/null)" ||
    refuse "the artifacts of this run cannot be listed, so the artifact ${name} is not read"
  [ -z "$id" ] || break
  [ "$attempt" = 6 ] || sleep 5
done
[[ "$id" =~ ^[0-9]+$ ]] ||
  refuse "there is no artifact ${name} in this run, although the job ${job} handed over a digest"

work="$(mktemp -d "${RUNNER_TEMP:?}/fetch-artifact.XXXXXX")" || refuse "no temporary folder"
trap 'rm -rf "${work}"' EXIT
limited 120 gh api "repos/${repo}/actions/artifacts/${id}/zip" >"$work/artifact.zip" 2>/dev/null ||
  refuse "the artifact ${name} cannot be downloaded"

# Compared before the file is opened.
actual="$(python3 -I -c '
import hashlib, sys
digest = hashlib.sha256()
with open(sys.argv[1], "rb") as handle:
    while chunk := handle.read(1 << 20):
        digest.update(chunk)
print(digest.hexdigest())' "$work/artifact.zip")" || refuse "the digest of the artifact ${name} cannot be computed"
[ "$actual" = "$digest" ] ||
  refuse "the artifact ${name} does not have the digest that the job ${job} handed over"

# --- unpacking --------------------------------------------------------------

mkdir -p "$folder" || refuse "the folder for the artifact ${name} cannot be made"
unpacking=1
# The job that made it may still run code of the change, so what it packed is
# read with care. Messages of Python could hold names from the zip, so none are
# shown.
python3 -I - "$work/artifact.zip" "$folder" >/dev/null 2>&1 <<'PY' || refuse "the artifact ${name} cannot be unpacked safely"
import os
import stat
import sys
import zipfile

LIMIT = 50 * 1024 * 1024


def check(condition):
    if not condition:
        raise ValueError("refused")


archive_path, folder = sys.argv[1:3]
with zipfile.ZipFile(archive_path) as archive:
    members = []
    for member in archive.infolist():
        parts = member.filename.split("/")
        if member.is_dir():
            parts = parts[:-1]
        # No path that starts at the root or leads out of the folder.
        check(parts and all(part not in ("", ".", "..") for part in parts))
        check("\\" not in member.filename)
        # No link and no other special file.
        check(stat.S_IFMT(member.external_attr >> 16) in (0, stat.S_IFREG, stat.S_IFDIR))
        members.append((member, parts))
    check(sum(member.file_size for member, _ in members) <= LIMIT)
    total = 0
    for member, parts in members:
        target = os.path.join(folder, *parts)
        if member.is_dir():
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with archive.open(member) as source, open(target, "xb") as out:
            while chunk := source.read(1 << 16):
                total += len(chunk)
                check(total <= LIMIT)
                out.write(chunk)
PY
