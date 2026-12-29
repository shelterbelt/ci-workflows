"""Decides which findings are new, accepted or existing, and writes the verdict,
the run summary, the pull request comment and the baseline candidate.

    python3 -I evaluate.py WORKDIR

WORKDIR holds what report.sh collected:
    context.json                     event, problems, changed files, GitGuardian's answer
    local/*.json                     the result files of the scans of this job
    results/<scan>/*.json            the result files that come from other jobs
    accept.change, accept.base       the accept list on both sides
    baseline.change, baseline.base   the baseline on both sides
    codeql.json                      what codeql.py read from GitHub, for a
                                     public repository
and gets the folder out/ with summary.md, comment.md, baseline-candidate.json
and verdict. A file that is missing was missing or unreadable.

A CodeQL finding is written with its rule, file and line only when this run can
tell that it is new. Every other one is its alert number and nothing else, in
everything that is written here: GitHub shows code scanning results to people
with write access only, and the report of a public repository is for anyone.
That is not a setting, and it does not ask whether the repository is public.

A result from another job may have been made next to code of the change, so it
speaks for its one scanner only: see FROM_ANOTHER_JOB. No result file speaks for
CodeQL.

SECURITY_TODAY (YYYY-MM-DD) sets the date in tests; the action leaves it empty.
Everything that cannot be read is a failure.
"""

import datetime
import glob
import json
import os
import posixpath
import re
import secrets
import sys
import traceback
from collections import Counter

BLOCKING = ("critical", "high", "unknown")
RANK = {"critical": 0, "high": 1, "unknown": 2, "medium": 3, "low": 4}
MARKER = "<!-- security-report -->"
DAYS = 90
# The artifacts that may hold a result from another job, and the one scanner that
# each of them stands for. It is here and not an input: a caller has no reason to
# widen it.
FROM_ANOTHER_JOB = {"security-xcode": "xcode-analyzer"}
# The severity of a CodeQL alert whose rule has no security severity, by its
# level: only an error blocks.
CODEQL_LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "low"}
# How a CodeQL rule id starts, and what no id of another scanner does.
CODEQL_RULE = re.compile(r"\b(actions|cpp|cs|go|java|js|py|rb|rust|swift)/[a-z0-9]")
# More alert numbers than this are counted in the report; the log has each.
NUMBERS_LISTED = 500


# --- reading --------------------------------------------------------------

def strict_json(path):
    def pairs(items):
        if len({key for key, _ in items}) != len(items):
            raise ValueError("a key appears twice")
        return dict(items)

    with open(path, encoding="utf-8") as handle:
        return json.load(handle, object_pairs_hook=pairs)


def is_text(value, empty=False):
    return isinstance(value, str) and (empty or bool(value.strip()))


def is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def check(condition):
    if not condition:
        raise ValueError("not a result")


def read_side(side):
    for entry in side["examined"]:
        check(is_text(entry["path"]) and is_count(entry["count"]) and is_text(entry["unit"]))
    for item in side["findings"]:
        check(is_text(item["rule"]) and is_text(item["key"]) and is_text(item["path"]))
        check(is_text(item["package"], True) and is_text(item["title"], True))
        check(isinstance(item["severity"], str) and is_count(item["line"]))
        check(is_count(item["count"]) and item["count"] > 0)
        check(all(is_text(a) for a in item["also"]))
        if item["severity"] not in RANK:
            item["severity"] = "unknown"
    return side


def read_result(path):
    result = strict_json(path)
    check(result["schema"] == 1 and is_text(result["scanner"]) and is_text(result["covers"]))
    check(result["compare"] in ("base", "baseline"))
    check(all(is_text(e) for e in result["errors"]))
    check(all(is_text(e) for e in result["excluded"]))
    read_side(result["head"])
    if result["base"] is not None:
        read_side(result["base"])
    return result


def merge(found, item):
    """Adds one finding of a result to those with the same key."""
    old = found.get(item["key"])
    if old is None:
        found[item["key"]] = dict(item, also=sorted(item["also"]))
        return
    old["count"] += item["count"]
    if RANK[item["severity"]] < RANK[old["severity"]]:
        old["severity"] = item["severity"]
    old["line"] = min(old["line"], item["line"])
    old["title"] = min(old["title"], item["title"])
    old["also"] = sorted(set(old["also"]) | set(item["also"]))


def result_files(work, names, problems):
    """(the artifact, or None for a scan of this job; path) of each result file.
    Those of this job come first: a scanner that ran here cannot be spoken for."""
    found = [(None, path)
             for path in sorted(glob.glob(os.path.join(glob.escape(work), "local", "*.json")))]
    for name in sorted(names):
        if name not in FROM_ANOTHER_JOB:
            problems.append(f"the artifact {name} is not one that may hand over a result")
            continue
        paths = sorted(glob.glob(os.path.join(glob.escape(work), "results", name, "*.json")))
        if not paths:
            problems.append(f"the artifact {name} holds no result file")
        found += [(name, path) for path in paths]
    return found


def refusal(artifact, result, own):
    """Why a result from another job is not merged, or None. The words hold
    nothing from the file."""
    scanner = FROM_ANOTHER_JOB[artifact]
    if (result["scanner"] != scanner or result["base"] is not None
            or result["compare"] != "baseline"):
        return (f"the artifact {artifact} may only hand over a result of the scanner {scanner} "
                "that has no base and is compared with the baseline, so it is not read")
    if scanner in own:
        return (f"the artifact {artifact} holds a result of a scanner that ran in this job, "
                "so it is not read")
    return None


def read_scans(work, names, snapshot, problems):
    scans, own = {}, set()
    for artifact, path in result_files(work, names, problems):
        try:
            result = read_result(path)
        except (OSError, ValueError, KeyError, TypeError):
            what = f"of the artifact {artifact}" if artifact else "of a scan of this job"
            problems.append(f"the result {what} cannot be read")
            continue
        if result["scanner"] == "codeql":
            problems.append("a result file may not speak for CodeQL")
            continue
        # Refused before it is merged: a list under "base" of another scanner
        # would make a new finding look old.
        if artifact is None:
            own.add(result["scanner"])
        else:
            refused = refusal(artifact, result, own)
            if refused:
                problems.append(refused)
                continue
        scan = scans.setdefault(result["scanner"], {
            "covers": set(), "examined": [], "excluded": set(), "head": {},
            "base": Counter(), "has_base": True, "compare": "base",
            "other_job": artifact is not None})
        scan["covers"].add(result["covers"])
        scan["examined"] += result["head"]["examined"]
        scan["excluded"] |= set(result["excluded"])
        for item in result["head"]["findings"]:
            merge(scan["head"], item)
        if result["compare"] == "baseline":
            scan["compare"] = "baseline"
        if result["base"] is None:
            scan["has_base"] = False
            if result["compare"] == "base" and not snapshot:
                problems.append(
                    f"{result['scanner']}: there is no result of what the change is compared with")
        else:
            for item in result["base"]["findings"]:
                scan["base"][item["key"]] += item["count"]
        problems += [f"{result['scanner']}: {error}" for error in result["errors"]]
    return scans


# --- CodeQL ---------------------------------------------------------------

def codeql_severity(alert):
    security = alert["security"]
    if security is None:
        return CODEQL_LEVELS.get(alert["level"], "unknown")
    return security if security in RANK else "unknown"


def codeql_scan(codeql):
    """What GitHub says of CodeQL, as one more scan, keyed by alert number."""
    head = {}
    for alert in codeql["alerts"]:
        key = str(alert["number"])
        head[key] = {"rule": alert["rule"], "also": [], "path": alert["path"], "package": "",
                     "severity": codeql_severity(alert), "title": alert["title"],
                     "line": alert["line"], "key": key, "count": 1}
    examined = []
    for entry in codeql["languages"]:
        unit = {"codeql": "files", "tracked": "tracked files"}.get(entry["source"],
                                                                   "files, as nothing was read")
        examined.append({"path": entry["language"], "count": entry["files"] or 0, "unit": unit})
    covers = ("code, on a pull request only what the change touches"
              if codeql["pull_request"] else "code")
    return {"covers": {covers}, "examined": examined, "excluded": set(), "head": head,
            "base": Counter(), "has_base": False, "compare": "baseline", "other_job": False}


def codeql_counted_by(codeql):
    """Who says how many files were read."""
    by_source = {}
    for entry in codeql["languages"]:
        by_source.setdefault(entry["source"], []).append(entry["language"])
    lines = []
    if "codeql" in by_source:
        lines.append(f"CodeQL, {', '.join(by_source['codeql'])}: the files are counted "
                     "as CodeQL says it read them.")
    if "tracked" in by_source:
        lines.append(f"CodeQL, {', '.join(by_source['tracked'])}: tracked files; "
                     "GitHub does not say how many CodeQL read.")
    return lines


def codeql_proven(number, codeql, changed):
    """Whether an alert number that the change adds to the baseline was there
    before: open on the base branch, or, where that cannot be asked, of a file
    that the change does not touch."""
    if codeql is None:
        return False
    base = codeql["base"]
    if base is not None and number in base["open"]:
        return True
    alert = codeql["baseline"].get(str(number))
    if alert is None:
        return False
    # The base branch may have the finding under another number.
    if base is not None and alert["key"] is not None and alert["key"] in base["keys"]:
        return True
    if changed is None:
        return False
    if codeql["pull_request"]:
        # A base branch with an analysis of the language has no such alert.
        if base is None or alert["category"] in base["categories"]:
            return False
        if base["categories"] and not alert["category"]:
            return False
    return alert["path"] not in changed


# --- the accept list ------------------------------------------------------

FIELDS = ("id", "path", "reason", "expires")
OPTIONAL = ("also", "package")
SUMMARY_LIMIT = 900_000
COMMENT_LIMIT = 60_000
# More examined files than this are listed below the table instead of in it.
LISTED = 20


def parse_date(text):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        raise ValueError(text)
    return datetime.date.fromisoformat(text)


def of_codeql(raw):
    """Whether an accept entry speaks of a CodeQL rule. Its id, path and reason
    then say what a finding is, so the report does not repeat them."""
    return isinstance(raw, dict) and bool(
        CODEQL_RULE.search(json.dumps([raw.get("id"), raw.get("also")])))


def entry_name(raw, index):
    if (not of_codeql(raw) and isinstance(raw, dict) and is_text(raw.get("id"))
            and is_text(raw.get("path"))):
        return f"the entry for {raw['id']} in {raw['path']}"
    return f"entry {index + 1}"


def raw_entries(path):
    """The entries as written, or None when there is no such list."""
    try:
        data = strict_json(path)
        check(isinstance(data, dict) and data["schema"] == 1)
        check(isinstance(data["accepted"], list))
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return data["accepted"]


def entry_problems(raw):
    if not isinstance(raw, dict):
        return ["it is not an object"]
    wrong = [f"{field} is missing or empty" for field in FIELDS if not is_text(raw.get(field))]
    wrong += ["unknown field" if of_codeql(raw) else f"unknown field {field}"
              for field in sorted(set(raw) - set(FIELDS + OPTIONAL))]
    if is_text(raw.get("expires")):
        try:
            parse_date(raw["expires"])
        except ValueError:
            wrong.append("expires is not a date written YYYY-MM-DD")
    if "package" in raw and not is_text(raw["package"]):
        wrong.append("package is empty")
    if "also" in raw and not (isinstance(raw["also"], list) and all(is_text(a) for a in raw["also"])):
        wrong.append("also is not a list of ids")
    return wrong


def valid_entries(raws, errors):
    entries = []
    for index, raw in enumerate(raws):
        wrong = entry_problems(raw)
        errors += [f"{entry_name(raw, index)}: {reason}" for reason in wrong]
        if not wrong:
            entry = dict(raw, until=parse_date(raw["expires"]))
            errors += [f"{entry_name(raw, index)} appears twice"
                       for other in entries if same_finding(entry, other)]
            entries.append(entry)
    return sorted(entries, key=lambda e: (e["path"], e["id"], e.get("package", "")))


def ids_of(entry):
    also = entry.get("also")
    return {entry.get("id")} | set(also if isinstance(also, list) else [])


def same_finding(one, other):
    """Whether two accept entries can name the same finding."""
    packages = {one.get("package"), other.get("package")}
    return (one["path"] == other["path"] and bool(ids_of(one) & ids_of(other))
            and (len(packages) == 1 or None in packages))


def covers(entry, item):
    """Whether an accept entry names this finding."""
    return (entry.get("path") == item["path"]
            and bool(ids_of(entry) & ({item["rule"]} | set(item["also"])))
            and entry.get("package") in (None, item["package"]))


# --- the baseline ---------------------------------------------------------

def read_baseline(path):
    """(findings per scanner as counts, CodeQL alert numbers), or None."""
    try:
        data = strict_json(path)
        check(isinstance(data, dict) and data["schema"] == 1)
        check(set(data) <= {"schema", "created", "findings", "codeql"})
        check(isinstance(data["findings"], dict) and isinstance(data["codeql"], list))
        for keys in data["findings"].values():
            check(isinstance(keys, list) and all(is_text(k) for k in keys))
        check(all(is_count(n) for n in data["codeql"]))
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return {s: Counter(keys) for s, keys in data["findings"].items()}, set(data["codeql"])


def proof(scans, changed, scanner, key, old, added):
    """How many of the added entries the base is shown to have. A scan without a
    result of the base shows it only for a file that the change does not touch."""
    scan = scans.get(scanner)
    if scan is None:
        return 0
    if scan["has_base"]:
        return min(added, max(0, scan["base"][key] - old))
    item = scan["head"].get(key)
    if scan["compare"] != "baseline" or item is None or changed is None or item["path"] in changed:
        return 0
    return min(added, max(0, item["count"] - old))


def codeql_known(codeql, numbers):
    """The alerts of the run that are known: by one of these numbers, or by the
    rule, path and fingerprint that one of them stands for, or because the base
    branch of the pull request has them."""
    if not codeql:
        return Counter(str(number) for number in numbers)
    base = codeql["base"] or {"open": [], "keys": []}
    numbers = set(numbers) | set(base["open"])
    keys = set(base["keys"])
    for number in numbers:
        alert = codeql["baseline"].get(str(number))
        if alert and alert["key"] is not None:
            keys.add(alert["key"])
        keys |= {a["key"] for a in codeql["alerts"] if a["number"] == number and a["key"]}
    return Counter(str(a["number"]) for a in codeql["alerts"]
                   if a["number"] in numbers or (a["key"] is not None and a["key"] in keys))


def names_rule(raw, alert):
    """Whether an entry of an accept list, as written, names this alert."""
    if not isinstance(raw, dict) or raw.get("path") != alert["path"]:
        return False
    also = raw.get("also")
    return alert["rule"] == raw.get("id") or (isinstance(also, list) and alert["rule"] in also)


def codeql_new_for_sure(codeql, change, base, entries, snapshot):
    """The keys of the alerts that this run can tell are new, which alone may be
    written with rule, file and line. change and base are the two baselines, or
    None for one that is missing; entries are those of both accept lists as
    written, or None when a list cannot be read. Whatever keeps the comparison
    from being complete leaves an alert out."""
    if codeql is None or entries is None:
        return set()
    branch = codeql["base"]
    if codeql["pull_request"] and branch is None:
        return set()
    # The baseline that says what was there before this run.
    before = change if snapshot else base
    listed = set().union(*(side[1] for side in (change, base) if side))
    known = codeql_known(codeql, listed)
    # A number that cannot be read may stand for any alert.
    read = set(branch["open"]) if branch else set()
    read |= {alert["number"] for alert in codeql["alerts"] if alert["key"] is not None}
    read |= {int(number) for number, alert in codeql["baseline"].items()
             if alert and alert["key"] is not None}
    found = set()
    for alert in codeql["alerts"]:
        key = str(alert["number"])
        # Without a fingerprint an old finding under a new number looks new.
        if alert["key"] is None or known[key]:
            continue
        # An entry that names it says it was there, whatever else is wrong.
        if any(names_rule(raw, alert) for raw in entries):
            continue
        analysed_on_base = (codeql["pull_request"]
                            and alert["category"] in branch["categories"])
        if analysed_on_base or (before is not None and listed <= read):
            found.add(key)
    return found


def judge_baseline(scans, changed, change, base, codeql):
    """Returns (effective, added, removed, unproven). The version of the base
    counts, plus those added entries for which the base has the finding."""
    new, new_codeql = change
    old, old_codeql = base
    effective, added, removed, unproven = {}, [], [], []
    for scanner in sorted(set(new) | set(old)):
        before = old.get(scanner, Counter())
        after = new.get(scanner, Counter())
        effective[scanner] = Counter(before)
        for key, count in sorted((after - before).items()):
            proven = proof(scans, changed, scanner, key, before[key], count)
            effective[scanner][key] += proven
            added.append((scanner, key, count))
            if proven < count:
                unproven.append((scanner, key))
        for key, count in sorted((before - after).items()):
            removed.append((scanner, key, count))
    known = set(old_codeql)
    for number in sorted(new_codeql - old_codeql):
        added.append(("codeql", str(number), 1))
        if codeql_proven(number, codeql, changed):
            known.add(number)
        else:
            unproven.append(("codeql", str(number)))
    removed += [("codeql", str(number), 1) for number in sorted(old_codeql - new_codeql)]
    effective["codeql"] = codeql_known(codeql, known)
    return effective, added, removed, unproven


# --- judging --------------------------------------------------------------

def judge(scans, entries, baseline, snapshot, today, new_codeql):
    """Splits the findings of the head into new, accepted and existing. A row is
    hidden when it is a CodeQL finding of which only the number may be said."""
    rows = {"new": [], "accepted": [], "existing": []}
    totals = {name: Counter() for name in scans}
    for name, scan in scans.items():
        for key, item in scan["head"].items():
            count = item["count"]
            matching = [e for e in entries if covers(e, item)]
            entry = next((e for e in matching if e["until"] >= today), None)
            expired = None
            if entry:
                parts = {"accepted": count}
            elif matching:
                # It was accepted until a day that has passed: it counts as new,
                # also when the base or the baseline has it.
                parts = {"new": count}
                expired = max(e["expires"] for e in matching)
            else:
                if snapshot or scan["compare"] == "baseline":
                    known = baseline.get(name, Counter())[key]
                else:
                    known = scan["base"][key]
                fresh = max(0, count - known)
                parts = {"new": fresh, "existing": count - fresh}
            for status, number in parts.items():
                if number:
                    hidden = name == "codeql" and not (
                        status == "new" and not expired and key in new_codeql)
                    rows[status].append({"scanner": name, "item": item, "count": number,
                                         "status": status, "entry": entry, "expired": expired,
                                         "hidden": hidden})
                    totals[name][status] += number
    for listed in rows.values():
        listed.sort(key=lambda r: (RANK[r["item"]["severity"]], r["item"]["path"],
                                   r["item"]["rule"], r["item"]["line"], r["item"]["package"],
                                   r["scanner"], r["item"]["key"]))
    return rows, totals


# --- what was made next to the change -------------------------------------

LISTED_FILES = 20


def steers_the_build(path):
    """Whether a file runs, or decides what runs, while the change is built."""
    name = posixpath.basename(path)
    return (name.endswith((".pbxproj", ".xcscheme", ".xcconfig", ".sh")) or name == "Podfile"
            or path.startswith(".github/"))


def about_other_jobs(scans, changed, snapshot):
    """What has to be said when a result comes from a job that runs code of the
    change. No digest helps against that code."""
    names = sorted(name for name, scan in scans.items() if scan["other_job"])
    if not names:
        return []
    lines = [f"The result of {', '.join(names)} was made in the job that builds the change, "
             "so the build of the change could have altered it."]
    if snapshot:
        return lines
    if changed is None:
        lines.append("The list of changed files is cut off or cannot be read, so it cannot be told "
                     "whether the change touches what runs during the analysis.")
        return lines
    touched = sorted({path for path in changed if steers_the_build(path)})
    if touched:
        more = len(touched) - LISTED_FILES
        lines.append("The change touches these files, which run, or decide what runs, while the "
                     "analyzer works: " + ", ".join(path[:200] for path in touched[:LISTED_FILES])
                     + (f" and {more} more" if more > 0 else ""))
    return lines


# --- writing --------------------------------------------------------------

def plain(value):
    """One line without control characters."""
    return "".join(c if c.isprintable() else " " for c in str(value))


def md(value):
    """Text from the change, so that it stays text in Markdown: no table break,
    no HTML, no mention, no reference and no link."""
    text = plain(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]()|~$])", r"\\\1", text)
    for found, written in (("#", "#\u200b"), ("@", "@\u200b"), ("://", ":\u200b//"),
                           ("www.", "www\u200b.")):
        text = text.replace(found, written)
    return text


def safe_id(text):
    return re.sub(r"[^A-Za-z0-9._:/-]", "?", text)[:80]


def alert_number(row):
    return int(row["item"]["key"])


def named(rows):
    """The ids of the findings, for the verdict."""
    ids = sorted({f"CodeQL alert {alert_number(r)}" if r["hidden"] else safe_id(r["item"]["rule"])
                  for r in rows})
    more = f" and {len(ids) - 10} more" if len(ids) > 10 else ""
    return ", ".join(ids[:10]) + more


def block(title, rows, head=(), tail=()):
    return {"title": title, "head": list(head), "rows": list(rows), "tail": list(tail)}


def assemble(header, blocks, limit):
    """The report, with rows left out from the end when it would get too long."""
    def size(lines):
        return sum(len(line.encode("utf-8")) + 1 for line in lines)

    # What stays in every case, with room for the note about what is left out.
    room = limit - size(header) - sum(
        size(["", part["title"], ""] + part["head"] + part["tail"]) + 200 for part in blocks)
    lines = list(header)
    full = False
    for part in blocks:
        kept = 0
        for row in part["rows"]:
            cost = size([row])
            full = full or cost > room
            if full:
                break
            room -= cost
            kept += 1
        lines += ["", part["title"], ""] + part["head"] + part["rows"][:kept] + part["tail"]
        if kept < len(part["rows"]):
            lines += ["", f"{len(part['rows']) - kept} more are left out here, to stay within "
                          "GitHub's size limit. The job log lists every one."]
    return "\n".join(lines) + "\n"


def where(item):
    return md(item["path"]) + (f":{item['line']}" if item["line"] else "")


def note_of(row):
    """What may be said of a hidden finding beside its number."""
    if row["expired"]:
        return f" (blocks: its acceptance expired on {row['expired']})"
    blocks = row["status"] == "new" and row["item"]["severity"] in BLOCKING
    return " (blocks)" if blocks else ""


def numbers_only(rows):
    """The hidden findings of a section, by alert number."""
    rows = sorted(rows, key=alert_number)
    listed = ", ".join(f"alert {alert_number(r)}{note_of(r)}" for r in rows[:NUMBERS_LISTED])
    if len(rows) > NUMBERS_LISTED:
        listed += f" and {len(rows) - NUMBERS_LISTED} more, which the job log lists"
    what = "1 finding" if len(rows) == 1 else f"{len(rows)} findings"
    return [f"CodeQL, {what} without rule, file or line: {listed}.", "",
            "Only a finding that this run can tell is new is described. People with write "
            "access find each of these by its number under Security, Code scanning."]


def finding_table(title, rows, extra_name="", extra=None):
    hidden = [r for r in rows if r["hidden"]]
    head = [f"| Severity | Finding | Where | Package | What |{' ' + extra_name + ' |' if extra else ''}",
            f"|---|---|---|---|---|{'---|' if extra else ''}"]
    lines = []
    for row in rows:
        if row["hidden"]:
            continue
        item = row["item"]
        rule = md(item["rule"]) + (f" ({md(', '.join(item['also']))})" if item["also"] else "")
        times = f" (x{row['count']})" if row["count"] > 1 else ""
        line = (f"| {item['severity']} | {rule} | {where(item)}{times} | {md(item['package'])} "
                f"| {md(item['title'])} |")
        lines.append(line + (f" {extra(row)} |" if extra else ""))
    tail = ([""] if lines else []) + numbers_only(hidden) if hidden else []
    return block(f"### {title} ({sum(r['count'] for r in rows)})",
                 lines or ([] if hidden else ["None."]), head if lines else [], tail)


def paste_entries(rows, today, accept_path):
    expires = (today + datetime.timedelta(days=DAYS)).isoformat()
    lines, seen = [], set()
    for row in rows:
        item = row["item"]
        entry = {"id": item["rule"], "path": item["path"]}
        if item["package"]:
            entry["package"] = item["package"]
        entry.update(reason="", expires=expires)
        line = json.dumps(entry) + ","
        if line not in seen:
            seen.add(line)
            lines.append(line)
    title = (f"To accept a new finding, add its line to `{md(accept_path)}` "
             "and give it a reason. An empty reason is refused.")
    return block(title, lines, ["```json"], ["```"])


def examined_cell(examined):
    if not examined:
        return "nothing to examine"
    if len(examined) > LISTED:
        totals = Counter()
        for entry in examined:
            totals[entry["unit"]] += entry["count"]
        return f"{len(examined)} files, listed below: " + ", ".join(
            f"{count} {md(unit)}" for unit, count in sorted(totals.items()))
    return "<br>".join(examined_lines(examined))


def examined_lines(examined):
    listed = sorted(examined, key=lambda e: (e["path"], e["unit"]))
    return [f"{md(e['path'])}: {e['count']} {md(e['unit'])}" for e in listed]


def covered_by(raw, scans):
    if not isinstance(raw, dict):
        return "matches nothing"
    found = sorted(
        f"CodeQL alert {int(item['key'])}" if name == "codeql" else
        f"{item['severity']} {item['rule']} in {item['path']}"
        + (f" ({item['package']})" if item["package"] else "")
        for name, scan in scans.items() for item in scan["head"].values() if covers(raw, item))
    return md("; ".join(found)) if found else "matches nothing"


def described(raw, field):
    value = raw.get(field) if isinstance(raw, dict) else None
    return md(value) if value is not None else ""


def accept_changes(before, after, scans):
    """The entries that the change adds, changes and removes."""
    def written(raw):
        return json.dumps(raw, sort_keys=True)

    def identity(raw):
        if not isinstance(raw, dict):
            return written(raw)
        return written([raw.get("id"), raw.get("path"), raw.get("package")])

    added = sorted((raw for raw in after if raw not in before), key=written)
    removed = sorted((raw for raw in before if raw not in after), key=written)
    pairs = []
    for raw in added:
        old = next((o for o in removed if identity(o) == identity(raw)), None)
        if old is None:
            pairs.append(("added", None, raw))
        else:
            removed.remove(old)
            pairs.append(("changed", old, raw))
    pairs += [("removed", None, raw) for raw in removed]

    def cell(old, raw, field):
        value = described(raw, field)
        if old is None or described(old, field) == value:
            return value
        return f"{described(old, field)} \u2192 {value}"

    def day(raw):
        value = raw.get("expires") if isinstance(raw, dict) else None
        return value if is_text(value) and re.fullmatch(r"[0-9-]{10}", value) else ""

    def row(what, old, raw):
        if not (of_codeql(raw) or of_codeql(old)):
            return (f"| {what} | {described(raw, 'id')} | {described(raw, 'path')} "
                    f"| {cell(old, raw, 'reason')} | {cell(old, raw, 'expires')} "
                    f"| {covered_by(raw, scans)} |")
        days = day(raw)
        if old is not None and day(old) != days:
            days = f"{day(old)} \u2192 {days}"
        return (f"| {what} | a CodeQL entry | not shown | not shown | {days} "
                f"| {covered_by(raw, scans)} |")

    return sorted(row(*pair) for pair in pairs)


# --- main -----------------------------------------------------------------

def main(work):
    out = os.path.join(work, "out")
    os.makedirs(out, exist_ok=True)
    context = strict_json(os.path.join(work, "context.json"))
    snapshot = context["kind"] == "snapshot"
    today_text = os.environ.get("SECURITY_TODAY")
    today = (parse_date(today_text) if today_text
             else datetime.datetime.now(datetime.timezone.utc).date())

    problems = list(context["errors"])
    scans = read_scans(work, context["results"], snapshot, problems)
    if not scans and not problems and not context["not_run"]:
        problems.append("there is no scan result to judge")
    codeql = None
    if os.path.exists(os.path.join(work, "codeql.json")):
        codeql = strict_json(os.path.join(work, "codeql.json"))
        scans["codeql"] = codeql_scan(codeql)

    accept_errors, notes = [], []
    after = listed_now = raw_entries(os.path.join(work, "accept.change"))
    if after is None:
        accept_errors.append(f"{context['accept_path']} is missing or not a valid accept list")
        after = []
    entries = valid_entries(after, accept_errors)

    baseline_errors = []
    change = read_baseline(os.path.join(work, "baseline.change"))
    if change is None:
        baseline_errors.append(f"{context['baseline_path']} is missing or not a valid baseline")

    accept_rows, baseline_rows, baseline_added, baseline_removed, unproven = [], [], [], [], []
    # For what may be named: the baselines and the accept lists as they were read,
    # None for one that was not.
    read_change, read_base, listed_before = change, None, []
    if change is None:
        change = ({}, set())
    if snapshot:
        effective = dict(change[0], codeql=codeql_known(codeql, change[1]))
    else:
        before = listed_before = raw_entries(os.path.join(work, "accept.base"))
        if before is None:
            notes.append("There is no accept list to compare with, so every entry counts as added.")
            before = []
        accept_rows = accept_changes(before, after, scans)
        base = read_base = read_baseline(os.path.join(work, "baseline.base"))
        if base is None:
            notes.append("There is no baseline to compare with, so every entry counts as added.")
            base = ({}, set())
        changed = context["changed_files"]
        effective, baseline_added, baseline_removed, unproven = judge_baseline(
            scans, None if changed is None else set(changed), change, base, codeql)

    entries_named = (None if listed_now is None or listed_before is None
                     else listed_now + listed_before)
    new_codeql = codeql_new_for_sure(codeql, read_change, read_base, entries_named, snapshot)
    rows, totals = judge(scans, entries, effective, snapshot, today, new_codeql)
    expired = [r for r in rows["new"] if r["expired"]]
    blocking = [r for r in rows["new"] if not r["expired"] and r["item"]["severity"] in BLOCKING]

    unmatched = [
        e for e in entries
        if not any(covers(e, item) for scan in scans.values() for item in scan["head"].values())]
    warnings = [f"the accept list entry for {e['id']} in {e['path']} matches nothing"
                for e in unmatched if not of_codeql(e)]
    stale = sum(1 for e in unmatched if of_codeql(e))
    if stale:
        warnings.append(
            f"accept list entries for CodeQL rules that match no finding of this run: {stale}")
    warnings += sorted(set(context.get("warnings", [])))

    # --- the verdict ------------------------------------------------------
    reasons = []
    if blocking:
        reasons.append(f"new findings that block: {named(blocking)}")
    if expired:
        reasons.append(f"accept entries have expired for: {named(expired)}")
    if accept_errors:
        reasons.append("the accept list is missing or has an invalid entry")
    if baseline_errors:
        reasons.append("the baseline is missing or cannot be read")
    if unproven:
        reasons.append(f"the baseline adds {len(unproven)} entries without proof that the base has them")
    if problems:
        reasons.append(f"{len(set(problems))} problems with the scans or the run")
    guardian = context["guardian"]
    if guardian["state"] not in ("passed", "not-asked"):
        reasons.append(guardian["reason"])
    verdict = "security: passed" if not reasons else f"security: failed: {'; '.join(reasons)}"

    # --- the report -------------------------------------------------------
    header = [f"## Security: {'passed' if not reasons else 'failed'}", ""]
    header += [f"- {md(reason)}" for reason in reasons]
    header += ["", "| Scan | Examined | New | Accepted | Existing |", "|---|---|---|---|---|"]
    for name in sorted(scans):
        scan, total = scans[name], totals[name]
        header.append(
            f"| {md(name)}: {md(', '.join(sorted(scan['covers'])))} "
            f"| {examined_cell(scan['examined'])} "
            f"| {total['new']} | {total['accepted']} | {total['existing']} |")
    asked = f"{md(guardian['commits'])} commits scanned" if guardian["commits"] else "see below"
    header.append(f"| Secrets: GitGuardian | {asked} | - | - | - |")

    # Only the scans of this job can say which dependencies were examined.
    manifests = sum(1 for s in scans.values() if not s["other_job"]
                    for e in s["examined"] if e["unit"] == "packages")
    header += ["", f"Dependency manifests: {manifests}", "",
               f"Secrets: {md(guardian['detail'])}" + (f" {guardian['url']}" if guardian["url"] else "")]
    if codeql:
        for line in codeql_counted_by(codeql):
            header += ["", md(line)]
    about = about_other_jobs(scans, context["changed_files"], snapshot)
    for line in about:
        header += ["", md(line)]
    excluded = sorted({e for s in scans.values() for e in s["excluded"]})
    if excluded:
        header.append(f"Excluded: {md(', '.join(excluded))}")
    if context["not_run"]:
        header.append(
            f"Not run, because nothing it reads changed: {md(', '.join(sorted(context['not_run'])))}")

    blocks = []
    failures = sorted(set(problems)) + sorted(set(accept_errors)) + sorted(baseline_errors)
    failures += [f"the baseline adds {key} ({scanner}) without proof that the base has the finding"
                 for scanner, key in unproven]
    if failures:
        blocks.append(block("### Problems", [f"- {md(f)}" for f in failures]))
    if not snapshot:
        if accept_rows:
            blocks.append(block(
                "### Accept list changed", accept_rows,
                ["| Change | Id | Path | Reason | Expires | Covers |", "|---|---|---|---|---|---|"]))
        else:
            blocks.append(block("### Accept list: unchanged", []))
        baseline_rows = [f"- added: {md(s)}: {md(k)}" + (f" (x{n})" if n > 1 else "")
                         for s, k, n in baseline_added]
        baseline_rows += [f"- removed: {md(s)}: {md(k)}" + (f" (x{n})" if n > 1 else "")
                          for s, k, n in baseline_removed]
        blocks.append(block("### Baseline changed", baseline_rows) if baseline_rows
                      else block("### Baseline: unchanged", []))
    def why(row):
        if row["expired"]:
            return f"yes: its acceptance expired on {md(row['expired'])}, so change that entry"
        return "yes" if row["item"]["severity"] in BLOCKING else "no"

    blocks.append(finding_table("New findings", rows["new"], "Blocks", why))
    unaccepted = [r for r in rows["new"] if not r["expired"] and not r["hidden"]]
    if unaccepted:
        blocks.append(paste_entries(unaccepted, today, context["accept_path"]))
    blocks.append(finding_table(
        "Accepted", rows["accepted"], "Accepted until, and why",
        lambda r: f"{md(r['entry']['expires'])}: {md(r['entry']['reason'])}"))
    blocks.append(finding_table("Existing", rows["existing"]))
    for name in sorted(scans):
        if len(scans[name]["examined"]) > LISTED:
            blocks.append(block(f"### Examined by {md(name)}",
                                [f"- {line}" for line in examined_lines(scans[name]["examined"])]))
    if warnings or notes:
        blocks.append(block("### Notes", [f"- {md(w)}" for w in sorted(warnings)]
                            + [f"- {md(n)}" for n in notes]))

    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as handle:
        handle.write(assemble(header, blocks, SUMMARY_LIMIT))
    with open(os.path.join(out, "comment.md"), "w", encoding="utf-8") as handle:
        handle.write(assemble([MARKER] + header, blocks, COMMENT_LIMIT))

    # On a pull request CodeQL reports on changed code only, so what the base
    # branch has open is part of the list too. The whole list is that of a run
    # outside a pull request.
    numbers = set()
    if codeql:
        base = codeql["base"] or {"open": [], "keys": []}
        numbers = set(base["open"]) | {
            alert["number"] for alert in codeql["alerts"]
            if alert["key"] is None or alert["key"] not in base["keys"]}
    candidate = {
        "schema": 1,
        "created": today.isoformat(),
        "findings": {name: sorted(key for key, item in scan["head"].items()
                                  for _ in range(item["count"]))
                     for name, scan in sorted(scans.items()) if name != "codeql"},
        "codeql": sorted(numbers),
    }
    with open(os.path.join(out, "baseline-candidate.json"), "w", encoding="utf-8") as handle:
        json.dump(candidate, handle, indent=2)
        handle.write("\n")
    with open(os.path.join(out, "verdict"), "w", encoding="utf-8") as handle:
        handle.write(verdict + "\n")

    # --- the log ------------------------------------------------------------
    # The text comes from the change: the runner must not read it as commands.
    token = f"security-{secrets.token_hex(16)}"
    print(f"::stop-commands::{token}")
    for name in sorted(scans):
        total = totals[name]
        print(f"{plain(name)}: new {total['new']}, accepted {total['accepted']}, "
              f"existing {total['existing']}")
        for entry in sorted(scans[name]["examined"], key=lambda e: (e["path"], e["unit"])):
            print(f"  examined {plain(entry['path'])}: {entry['count']} {plain(entry['unit'])}")
    for status in ("new", "accepted", "existing"):
        for row in rows[status]:
            item = row["item"]
            if row["hidden"]:
                print(f"{status} codeql alert {alert_number(row)}{note_of(row)}")
                continue
            print(plain(f"{status} {item['severity']} {item['rule']} {item['path']}:{item['line']} "
                        f"{item['package']} (x{row['count']}): {item['title']}"))
    for line in about + failures + sorted(warnings) + accept_rows + baseline_rows:
        print(plain(line))
    print(plain(f"Secrets: {guardian['detail']} {guardian['url']}"))
    print(f"::{token}::")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception as error:
        # The message of an error can hold a value of a finding.
        sys.exit(f"evaluate.py stopped: {type(error).__name__} at line "
                 f"{traceback.extract_tb(error.__traceback__)[-1].lineno}")
