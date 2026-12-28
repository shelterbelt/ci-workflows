"""Collects what CodeQL found, for the verdict of a public repository, through
GitHub's code scanning API and never from an artifact: every job of a run can
write one.

    python3 -I codeql.py WORKDIR

Run in the checkout of the commit, after report.sh has fetched the baseline on
both sides into WORKDIR. It writes WORKDIR/codeql.json for evaluate.py and adds
what makes the verdict red to WORKDIR/errors. Those lines hold nothing from the
change or from GitHub's answers but the names of the configured languages.

GitHub can give one finding another alert number on another ref. A finding is
therefore also known by its rule, its path and GitHub's fingerprint of the
flagged lines, which only the SARIF of an analysis holds. The baseline holds
numbers only, so what each number stands for is read here.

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
import traceback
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
# baseline, and for what the numbers of the baseline stand for.
LOOKUPS = 500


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
            # The words of GitHub are not passed on: the log of a public
            # repository is for anyone, and an answer can hold what a finding is.
            status = re.search(r"\(HTTP (\d{3})\)", said)
            print("codeql: GitHub did not answer a code scanning question"
                  + (f" (HTTP {status[1]})" if status else ""), file=sys.stderr)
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


def sarif_of(analysis, cache={}):
    """The SARIF of an analysis, asked for once."""
    number = int(analysis["id"])
    if number not in cache:
        cache[number] = get(f"analyses/{number}", accept="application/sarif+json")
    return cache[number]


def identity(rule, path, fingerprint):
    return json.dumps([rule, path, fingerprint])


def identities(sarif):
    """What each alert number of an analysis stands for."""
    found = {}
    try:
        for run in sarif["runs"]:
            for result in run.get("results") or []:
                number = (result.get("properties") or {}).get("github/alertNumber")
                fingerprint = (result.get("partialFingerprints") or {}).get(
                    "primaryLocationLineHash")
                if not (isinstance(number, int) and fingerprint):
                    continue
                path = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                rule = result.get("ruleId") or result["rule"]["id"]
                found[number] = identity(rule, path, fingerprint)
    except (KeyError, IndexError, TypeError, AttributeError) as error:
        raise Unreadable() from error
    return found


def newest(analyses):
    return max(analyses, key=lambda a: (a["created_at"], a["id"]))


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
        files = extracted(sarif_of(analysis))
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
    keys = set()
    try:
        found = [a for a in listed("analyses", ref) if not a.get("error")]
        categories = sorted({a["category"] for a in found})
        for name in categories:
            latest = newest([a for a in found if a["category"] == name])
            keys |= set(identities(sarif_of(latest)).values())
    except NeverAnalysed:
        categories = []
    except (Unreadable, KeyError, TypeError, AttributeError, ValueError):
        problems.append("the CodeQL analyses of the base branch cannot be read")
        return None
    numbers = []
    if categories:
        try:
            numbers = [alert["number"] for alert in alerts_of(ref)]
        except Unreadable:
            problems.append("the CodeQL alerts of the base branch cannot be read")
            return None
    return {"categories": categories, "open": numbers, "keys": sorted(keys)}


def baseline_numbers(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return {n for n in json.load(handle)["codeql"] if isinstance(n, int) and n > 0}
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def looked_up(number):
    """The alert of this number and what it stands for where GitHub last saw it,
    or None when there is no such CodeQL alert. What it stands for is None when
    the analysis of that place cannot be read."""
    try:
        alert = get(f"alerts/{number}")
        if alert["tool"]["name"] != "CodeQL":
            return None
        found = normal(alert)
    except (Unreadable, KeyError, TypeError):
        return None
    if found["number"] != number:
        return None
    key = None
    try:
        instance = alert["most_recent_instance"]
        there = [a for a in listed("analyses", instance["ref"])
                 if a["category"] == instance["category"]
                 and a["commit_sha"] == instance["commit_sha"]]
        if there:
            key = identities(sarif_of(newest(there))).get(number)
    except (Unreadable, KeyError, TypeError, ValueError):
        pass
    return {"path": found["path"], "category": found["category"], "key": key}


def collect(work, languages, problems):
    event = os.environ.get("EVENT", "")
    ref, sha = os.environ["GITHUB_REF"], os.environ["GITHUB_SHA"]
    pull_request = event == "pull_request"
    result = {"pull_request": pull_request, "languages": [], "alerts": [], "base": None,
              "baseline": {}}
    keys = {}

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
            if source:
                try:
                    keys.update(identities(sarif_of(analysis)))
                except Unreadable:
                    problems.append(f"the CodeQL analysis of {language} cannot be read")
        result["languages"].append({"language": language, "files": files, "source": source})

    try:
        result["alerts"] = [dict(alert, key=keys.get(alert["number"]))
                            for alert in alerts_of(ref)]
    except Unreadable:
        problems.append("the CodeQL alerts of this run cannot be read")

    if pull_request:
        branch = os.environ.get("GITHUB_BASE_REF", "")
        if branch:
            result["base"] = base_of(f"refs/heads/{branch}", problems)
        else:
            problems.append("the base branch of the pull request is not known")

    change = baseline_numbers(os.path.join(work, "baseline.change"))
    before = baseline_numbers(os.path.join(work, "baseline.base"))
    base = result["base"] or {"open": [], "keys": []}
    # A number of the baseline is looked up only where it can matter: for an
    # alert that is not known by its number, and as proof for an added one.
    known = change if event in ("schedule", "workflow_dispatch") else before
    unmatched = any(alert["number"] not in known and alert["number"] not in base["open"]
                    and alert["key"] not in base["keys"] for alert in result["alerts"])
    wanted = set()
    if unmatched:
        wanted |= change | before
    if event in ("pull_request", "push"):
        wanted |= change - before - set(base["open"])
    if len(wanted) > LOOKUPS:
        problems.append(f"more than {LOOKUPS} CodeQL alerts of the baseline would have to be read")
    result["baseline"] = {str(n): looked_up(n) for n in sorted(wanted)[:LOOKUPS]}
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
    try:
        main(sys.argv[1])
    except Exception as error:
        # The message of an error can hold a value of a finding.
        sys.exit(f"codeql.py stopped: {type(error).__name__} at line "
                 f"{traceback.extract_tb(error.__traceback__)[-1].lineno}")
