"""Reads the reports of Xcode's static analyzer and writes the result file of the
security report, xcode-analyzer.json.

    python3 -I collect.py --out DIR --scheme NAME --exclude LINES start
    python3 -I collect.py --out DIR --scheme NAME --exclude LINES
                          --derived DIR --status N finish

Run it in the repository. "start" records that an analysis is under way, "finish"
reads its reports. The result file holds one entry per call under "runs", and
everything else in it is worked out again from all of them, so that several
schemes add up to one count.

A report names a source file only when it has a finding. Which file it is about
is therefore read from the dependency file that clang writes beside it.
"""

import argparse
import glob
import json
import os
import plistlib
import posixpath
import secrets
import subprocess
import sys

NAME = "xcode-analyzer.json"
# What must be analyzed, and what a dependency file may name as the source.
EXPECTED = (".m", ".mm", ".c")
SOURCES = EXPECTED + (".cpp", ".cc", ".cxx")
# Memory, null and security checks. Dead code, optional checks, localizability
# and names that are not known here are only listed.
HIGH_PREFIXES = ("core.", "unix.", "osx.", "security.", "cplusplus.")
# The owner decided that a null return is high: it breaks what the method promises callers.
HIGH_NAMES = ("nullability.NullPassedToNonnull", "nullability.NullReturnedFromNonnull")
RANK = {"high": 1, "medium": 3}


def severity(check):
    if check in HIGH_NAMES:
        return "high"
    if check.startswith(HIGH_PREFIXES) and "localizab" not in check.lower():
        return "high"
    return "medium"


def key_part(text):
    return text.replace("%", "%25").replace("|", "%7C")


def counted(number, what):
    return f"{number} {what}{'' if number == 1 else 's'}"


# --- exclusions -----------------------------------------------------------

def prefixes(text):
    """The excluded paths as written in the result. Ends with status 2 for one
    that could leave out the whole repository or point outside of it."""
    wanted = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        path = posixpath.normpath(line)
        if path == "." or path == ".." or path.startswith(("/", "../")):
            print("::error::xcode-analyze: exclude must name paths inside the repository")
            sys.exit(2)
        wanted.add(path)
    return sorted(wanted)


def under(path, prefix):
    return path == prefix or path.startswith(prefix + "/")


def excluded(path, exclude):
    return any(under(path, prefix) for prefix in exclude)


# --- the reports of one analysis ------------------------------------------

def place(path, root, derived):
    """(the path in the repo, None) or (None, a name for a file outside it that
    is the same in every derived-data folder)."""
    real = os.path.realpath(path)
    if real.startswith(derived + os.sep):
        return None, "derived/" + os.path.relpath(real, derived)
    if real.startswith(root + os.sep):
        return os.path.relpath(real, root), None
    return None, real


def dependencies(path):
    """The paths of a dependency file, written as for make."""
    with open(path, encoding="utf-8", errors="surrogateescape") as handle:
        text = handle.read().replace("\\\n", " ")
    words, word, index = [], "", 0
    while index < len(text):
        here, after = text[index], text[index + 1:index + 2]
        if (here == "\\" and after in (" ", "#", "\\")) or (here == "$" and after == "$"):
            word += after
            index += 2
            continue
        if here.isspace():
            words.append(word)
            word = ""
        else:
            word += here
        index += 1
    return [w for w in words + [word] if w]


def source_of(report):
    """The file a report is about, or None when nothing says."""
    try:
        words = dependencies(report[:-len(".plist")] + ".d")
    except OSError:
        return None
    return next((w for w in words if w.lower().endswith(SOURCES)), None)


def findings_of(report):
    """(check, hash, path, line, column, title) of each finding. Raises when the
    file is not a report of the analyzer."""
    with open(report, "rb") as handle:
        data = plistlib.load(handle)
    files, found = data["files"], []
    for item in data["diagnostics"]:
        check, digest = item["check_name"], item["issue_hash_content_of_line_in_context"]
        where = item["location"]
        line, column, number = where["line"], where["col"], where["file"]
        if not (isinstance(check, str) and check and isinstance(digest, str) and digest
                and isinstance(line, int) and isinstance(column, int)
                and isinstance(number, int) and number >= 0):
            raise ValueError("not a finding")
        title = " ".join(str(item["description"]).split())[:200]
        found.append((check, digest, files[number], line, column, title))
    return found


def read_analysis(root, derived):
    """What one derived-data folder holds: the analyzed files, the findings, the
    files outside the repository and what could not be read."""
    analyzed, found, outside, errors = set(), [], set(), set()
    pattern = os.path.join(glob.escape(derived), "**", "StaticAnalyzer", "**", "*.plist")
    for report in sorted(glob.glob(pattern, recursive=True)):
        name = report.split(os.sep + "StaticAnalyzer" + os.sep, 1)[1]
        try:
            listed = findings_of(report)
        except Exception:  # whatever is wrong with it, it was not read
            errors.add(f"the analyzer report {name} cannot be read")
            continue
        source = source_of(report)
        if source is None:
            errors.add(f"the analyzer report {name} does not say which file it is about")
        else:
            path, other = place(source, root, derived)
            if path is None:
                outside.add(other)
            else:
                analyzed.add(path)
        for check, digest, file, line, column, title in listed:
            path, other = place(file, root, derived)
            if path is None:
                outside.add(other)
            else:
                found.append([check, path, digest, line, column, title])
    return sorted(analyzed), sorted(found), sorted(outside), sorted(errors)


# --- the result file ------------------------------------------------------

def read_runs(out):
    """(the entries of earlier calls, what is wrong with the file there)."""
    try:
        with open(os.path.join(out, NAME), encoding="utf-8") as handle:
            runs = json.load(handle)["runs"]
        for run in runs:
            for field in ("exclude", "analyzed", "findings", "outside", "errors"):
                if not isinstance(run[field], list):
                    raise ValueError(field)
            if not isinstance(run["scheme"], str) or not isinstance(run["done"], bool):
                raise ValueError("run")
    except FileNotFoundError:
        return [], None
    except (OSError, ValueError, KeyError, TypeError):
        return [], "the result of an earlier call cannot be read"
    return runs, None


def tracked_files(root):
    listing = subprocess.run(["git", "-C", root, "ls-files", "-z"], check=True,
                             stdout=subprocess.PIPE).stdout
    return sorted(name for name in listing.decode("utf-8", "surrogateescape").split("\0") if name)


def combine(root, runs):
    """The result file, worked out from the entries of all calls."""
    errors = {error for run in runs for error in run["errors"]}
    errors |= {f"the analysis of the scheme {run['scheme']} did not finish"
               for run in runs if not run["done"]}
    exclude = sorted({prefix for run in runs for prefix in run["exclude"]})
    analyzed = {path for run in runs for path in run["analyzed"]}

    try:
        tracked = tracked_files(root)
    except (OSError, subprocess.CalledProcessError):
        tracked = []
        errors.add("the tracked files could not be listed")
    sources = [name for name in tracked if name.lower().endswith(EXPECTED)]
    expected = [name for name in sources if not excluded(name, exclude)]
    swift = [name for name in tracked
             if name.lower().endswith(".swift") and not excluded(name, exclude)]

    examined = []
    for name in expected:
        if os.path.relpath(os.path.realpath(os.path.join(root, name)), root) in analyzed:
            examined.append({"path": name, "count": 1, "unit": "analyzed"})
        else:
            errors.add(f"{name} is tracked and was not analyzed")

    # One finding per key. It occurs as often as it has places: a file that two
    # schemes compile gives the same places twice.
    found = {}
    for run in runs:
        for check, path, digest, line, column, title in run["findings"]:
            if excluded(path, exclude):
                continue
            entry = found.setdefault((check, path, digest), {"places": set(), "titles": set()})
            entry["places"].add((line, column))
            entry["titles"].add(title)
    findings = [{
        "rule": check,
        "also": [],
        "path": path,
        "package": "",
        "severity": severity(check),
        "title": min(entry["titles"]),
        "line": min(entry["places"])[0],
        "key": "|".join(key_part(part) for part in (check, path, digest)),
        "count": len(entry["places"]),
    } for (check, path, digest), entry in found.items()]
    findings.sort(key=lambda f: (RANK[f["severity"]], f["path"], f["rule"], f["line"], f["key"]))

    left_out = [
        f"{prefix} ({counted(sum(under(n, prefix) for n in sources), 'Objective-C and C file')})"
        for prefix in exclude]
    outside = {name for run in runs for name in run["outside"]}
    if outside:
        left_out.append(f"{counted(len(outside), 'file')} outside the repository, "
                        "such as generated ones")

    return {
        "schema": 1,
        "scanner": "xcode-analyzer",
        "covers": (f"{len(examined)} of {counted(len(expected), 'Objective-C and C file')} "
                   f"analyzed; {counted(len(swift), 'tracked Swift file')} "
                   "not covered by this analyzer"),
        "excluded": left_out,
        "head": {"examined": examined, "findings": findings},
        "base": None,
        "compare": "baseline",
        "errors": sorted(errors),
        "runs": runs,
    }


def write(out, result):
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, NAME)
    with open(path + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
        handle.write("\n")
    os.replace(path + ".tmp", path)


def report(result):
    """The counts in the log. Titles stay in the file; a file name comes from the
    change, so the runner must not read these lines as commands."""
    def plain(text):
        return "".join(c if c.isprintable() else " " for c in text)

    findings = result["head"]["findings"]
    high = sum(f["count"] for f in findings if f["severity"] == "high")
    token = f"xcode-analyze-{secrets.token_hex(16)}"
    print(f"::stop-commands::{token}")
    print("xcode-analyze: counted over every call with this output folder so far")
    print(f"xcode-analyze: {result['covers']}")
    print(f"xcode-analyze: {counted(sum(f['count'] for f in findings), 'finding')}, {high} high")
    for line in result["excluded"]:
        print(plain(f"xcode-analyze: left out: {line}"))
    for line in result["errors"]:
        print(plain(f"xcode-analyze: {line}"))
    print(f"::{token}::")


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("step", choices=("start", "finish"))
    parser.add_argument("--out", required=True)
    parser.add_argument("--scheme", required=True)
    parser.add_argument("--exclude", default="")
    parser.add_argument("--derived")
    parser.add_argument("--status", type=int)
    args = parser.parse_args(argv)

    exclude = prefixes(args.exclude)
    top = subprocess.run(["git", "rev-parse", "--show-toplevel"], stdout=subprocess.PIPE)
    if top.returncode != 0:
        print("::error::xcode-analyze: the current folder is not a git repository")
        sys.exit(1)
    root = os.path.realpath(top.stdout.decode("utf-8", "surrogateescape").rstrip("\n"))

    runs, problem = read_runs(args.out)
    entry = {"scheme": args.scheme, "done": False, "exclude": exclude,
             "analyzed": [], "findings": [], "outside": [], "errors": []}
    if args.step == "start":
        runs.append(entry)
    else:
        # The entry that "start" wrote. Without it, the file was changed meanwhile.
        started = [r for r in runs if r["scheme"] == args.scheme and not r["done"]]
        if started:
            entry = started[-1]
        else:
            entry["errors"].append("the result file was changed while the analysis ran")
            runs.append(entry)
        analyzed, findings, outside, errors = read_analysis(
            root, os.path.realpath(args.derived))
        entry.update(done=True, analyzed=analyzed, findings=findings, outside=outside)
        entry["errors"] += errors
        if args.status != 0:
            entry["errors"].append(
                f"xcodebuild analyze of the scheme {args.scheme} ended with status {args.status}")
    if problem:
        entry["errors"].append(problem)

    result = combine(root, runs)
    try:
        write(args.out, result)
    except OSError as error:
        print(f"::error::xcode-analyze: the result file cannot be written: {error.strerror}")
        sys.exit(1)
    if args.step == "finish":
        report(result)


if __name__ == "__main__":
    main(sys.argv[1:])
