"""Collects what CodeQL found, for the verdict of a public repository, through
GitHub's code scanning API and never from an artifact: every job of a run can
write one.

    python3 -I codeql.py WORKDIR

Run in the checkout of the commit, after report.sh has fetched the baseline on
both sides into WORKDIR. It writes WORKDIR/codeql.json for evaluate.py and adds
what makes the verdict red to WORKDIR/errors. Those lines hold nothing from the
change or from GitHub's answers but the names of the configured languages.

CODEQL_LANGUAGES  Space-separated CodeQL languages of the repository.
EVENT             github.event_name
GH_TOKEN          Token that reads the repository's code scanning results.

Needs GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_REF, GITHUB_BASE_REF on a pull
request, gh and git.
"""

import json
import os
import posixpath
import re
import subprocess
import sys
from urllib.parse import quote

# What counts as a file of a language, where GitHub does not say what CodeQL read.
SUFFIXES = {
    "actions": None,  # workflows and actions, see of_language
    "c-cpp": (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"),
    "csharp": (".cs",),
    "go": (".go",),
    "java-kotlin": (".java", ".kt", ".kts"),
    "javascript-typescript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue"),
    "python": (".py",),
    "ruby": (".rb",),
    "rust": (".rs",),
    "swift": (".swift",),
}
WORKFLOW = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$")
EXTRACTED = "/diagnostics/successfully-extracted-files"
# An upload is read by GitHub after the job that made it, so an analysis may be
# a little late.
TRIES = 6
WAIT_SECONDS = "10"
# Alerts that are asked for one by one, for the numbers that a change adds to the
# baseline.
LOOKUPS = 200


class Unreadable(Exception):
    """An answer of GitHub that cannot be used."""


class NeverAnalysed(Unreadable):
    """GitHub has no analysis of the ref at all."""


def values(text):
    """The JSON values that are written one after another."""
    decoder, found, at = json.JSONDecoder(), [], 0
    text = text.strip()
    while at < len(text):
        value, at = decoder.raw_decode(text, at)
        found.append(value)
        while at < len(text) and text[at].isspace():
            at += 1
    return found


def get(path, pages=False, accept=None):
    """An answer of the code scanning API; with pages, the entries of every page."""
    command = ["gh", "api"]
    if accept:
        command += ["-H", f"Accept: {accept}"]
    if pages:
        command += ["--paginate", "--jq", ".[]"]
    command.append(f"repos/{os.environ['GITHUB_REPOSITORY']}/code-scanning/{path}")
    try:
        done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        if done.returncode != 0:
            said = done.stderr.decode("utf-8", "replace")
            sys.stderr.write(said)
            raise NeverAnalysed() if "no analysis found" in said else Unreadable()
        text = done.stdout.decode("utf-8")
        return values(text) if pages else json.loads(text)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise Unreadable() from error


def listed(kind, ref, extra=""):
    return get(f"{kind}?ref={quote(ref, safe='/')}&tool_name=CodeQL{extra}&per_page=100",
               pages=True)


def wait():
    subprocess.run(["sleep", WAIT_SECONDS], check=False)


def category(language):
    return f"/language:{language}"


def analyses_of(ref, sha, languages):
    """The newest analysis of the commit for each language, as far as there is
    one. Raises Unreadable when GitHub never answered."""
    chosen = {}
    for attempt in range(1, TRIES + 1):
        try:
            found = listed("analyses", ref)
        except NeverAnalysed:
            found = []
        except Unreadable:
            if attempt == TRIES:
                raise
            wait()
            continue
        try:
            for language in languages:
                matching = [a for a in found
                            if a["category"] == category(language) and a["commit_sha"] == sha]
                if matching:
                    chosen[language] = max(matching, key=lambda a: (a["created_at"], a["id"]))
        except (KeyError, TypeError) as error:
            raise Unreadable() from error
        if len(chosen) == len(languages) or attempt == TRIES:
            break
        wait()
    return chosen


def normal(alert):
    """What the verdict needs of an alert."""
    try:
        rule, instance = alert["rule"], alert["most_recent_instance"]
        place = instance["location"]
        number = alert["number"]
        if not isinstance(number, int) or number < 1:
            raise Unreadable()
        if not (isinstance(rule["id"], str) and rule["id"] and isinstance(place["path"], str)
                and place["path"]):
            raise Unreadable()
        line = place.get("start_line")
        return {
            "number": number,
            "rule": rule["id"],
            "security": rule.get("security_severity_level"),
            "level": rule.get("severity"),
            "title": " ".join(str(rule.get("description") or rule["id"]).split())[:200],
            "path": place["path"],
            "line": line if isinstance(line, int) and line > 0 else 0,
            "category": str(instance.get("category") or ""),
            "state": instance.get("state"),
        }
    except (KeyError, TypeError, AttributeError) as error:
        raise Unreadable() from error


def alerts_of(ref):
    """The alerts that are on the ref. A dismissal in GitHub's interface does not
    take one out: only the accept list accepts."""
    found = {}
    for state in ("open", "dismissed"):
        try:
            answer = listed("alerts", ref, f"&state={state}")
        except NeverAnalysed:
            answer = []
        for alert in map(normal, answer):
            if alert["state"] != "fixed":
                found[alert["number"]] = alert
    return [found[number] for number in sorted(found)]


def tracked_files():
    listing = subprocess.run(["git", "-c", "core.fsmonitor=false", "ls-files", "-z"], check=True,
                             stdout=subprocess.PIPE).stdout
    return [name for name in listing.decode("utf-8", "replace").split("\0") if name]


def of_language(language, path):
    if language == "actions":
        return bool(WORKFLOW.match(path)) or posixpath.basename(path) in ("action.yml",
                                                                        "action.yaml")
    return path.lower().endswith(SUFFIXES[language])


def extracted(sarif):
    """The files that CodeQL says it extracted, or None when it does not say."""
    said, files = False, set()
    try:
        for run in sarif["runs"]:
            for invocation in run.get("invocations") or []:
                for note in invocation.get("toolExecutionNotifications") or []:
                    if not str((note.get("descriptor") or {}).get("id")).endswith(EXTRACTED):
                        continue
                    said = True
                    for location in note.get("locations") or []:
                        files.add(location["physicalLocation"]["artifactLocation"]["uri"])
    except (KeyError, TypeError, AttributeError) as error:
        raise Unreadable() from error
    return len(files) if said else None


def counted(language, analysis, problems):
    """How many files of the language the analysis read, and who says so."""
    try:
        files = extracted(get(f"analyses/{int(analysis['id'])}",
                              accept="application/sarif+json"))
        source = "codeql"
        if files is None:
            files = sum(1 for path in tracked_files() if of_language(language, path))
            source = "tracked"
    except (Unreadable, KeyError, TypeError, ValueError):
        problems.append(f"the CodeQL analysis of {language} cannot be read")
        return None, None
    except (OSError, subprocess.CalledProcessError):
        problems.append("the tracked files cannot be listed")
        return None, None
    if files == 0:
        problems.append(f"CodeQL read no {language} file")
    return files, source


def base_of(ref, problems):
    """What the base branch of a pull request has, or None when it cannot be read."""
    try:
        found = listed("analyses", ref)
        categories = sorted({a["category"] for a in found if not a.get("error")})
    except NeverAnalysed:
        categories = []
    except (Unreadable, KeyError, TypeError, AttributeError):
        problems.append("the CodeQL analyses of the base branch cannot be read")
        return None
    numbers = []
    if categories:
        try:
            numbers = [alert["number"] for alert in alerts_of(ref)]
        except Unreadable:
            problems.append("the CodeQL alerts of the base branch cannot be read")
            return None
    return {"categories": categories, "open": numbers}


def baseline_numbers(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return {n for n in json.load(handle)["codeql"] if isinstance(n, int) and n > 0}
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def looked_up(number):
    """The alert of this number, or None when there is no such CodeQL alert."""
    try:
        alert = get(f"alerts/{number}")
        if alert["tool"]["name"] != "CodeQL":
            return None
        found = normal(alert)
    except (Unreadable, KeyError, TypeError):
        return None
    if found["number"] != number:
        return None
    return {"path": found["path"], "category": found["category"]}


def collect(work, languages, problems):
    event = os.environ.get("EVENT", "")
    ref, sha = os.environ["GITHUB_REF"], os.environ["GITHUB_SHA"]
    pull_request = event == "pull_request"
    result = {"pull_request": pull_request, "languages": [], "alerts": [], "base": None,
              "added": {}}

    try:
        chosen = analyses_of(ref, sha, languages)
    except Unreadable:
        problems.append("the CodeQL analyses of this run cannot be read")
        chosen = None
    for language in languages:
        analysis = (chosen or {}).get(language)
        files, source = None, None
        if analysis is None:
            if chosen is not None:
                problems.append(f"CodeQL has no finished analysis of this commit for {language}")
        elif analysis.get("error"):
            problems.append(f"the CodeQL analysis of {language} ended with an error")
        else:
            files, source = counted(language, analysis, problems)
        result["languages"].append({"language": language, "files": files, "source": source})

    try:
        result["alerts"] = alerts_of(ref)
    except Unreadable:
        problems.append("the CodeQL alerts of this run cannot be read")

    if pull_request:
        branch = os.environ.get("GITHUB_BASE_REF", "")
        if branch:
            result["base"] = base_of(f"refs/heads/{branch}", problems)
        else:
            problems.append("the base branch of the pull request is not known")

    if event in ("pull_request", "push"):
        added = (baseline_numbers(os.path.join(work, "baseline.change"))
                 - baseline_numbers(os.path.join(work, "baseline.base")))
        # What the base branch has open needs no further question.
        added -= set((result["base"] or {}).get("open", []))
        if len(added) > LOOKUPS:
            problems.append(f"the baseline adds more than {LOOKUPS} CodeQL alerts at once")
        result["added"] = {str(n): looked_up(n) for n in sorted(added)[:LOOKUPS]}
    return result


def main(work):
    problems = []
    languages = sorted(set(os.environ.get("CODEQL_LANGUAGES", "").split()))
    if any(language not in SUFFIXES for language in languages):
        problems.append("codeql-languages holds a name that is not a CodeQL language")
        languages = [language for language in languages if language in SUFFIXES]
    if languages:
        result = collect(work, languages, problems)
        with open(os.path.join(work, "codeql.json"), "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=1)
            handle.write("\n")
    with open(os.path.join(work, "errors"), "a", encoding="utf-8") as handle:
        handle.write("".join(problem + "\n" for problem in problems))


if __name__ == "__main__":
    main(sys.argv[1])
