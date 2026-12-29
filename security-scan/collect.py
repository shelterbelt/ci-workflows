"""Turns the reports of the scanners, of the head and the base, into the result
files that security-report reads, and records every tracked file that a scanner
should have examined and did not.

    python3 -I collect.py trivy --head-dir DIR --head-report FILE
                          [--head-python FILE --head-resolved FILE] [--base-report FILE]
                          [--base-python FILE --base-resolved FILE] [--maven-given]
                          [--variables PATH] [--errors FILE] --out FILE
    python3 -I collect.py semgrep --head-dir DIR --head-report FILE
                          [--base-dir DIR --base-report FILE] [--exclude LINES]
                          [--secret-rules N] [--errors FILE] --out FILE
    python3 -I collect.py rules|shellcheck|zizmor|mobsfscan --head-dir DIR --head-targets FILE
                          [--head-report FILE] [--base-dir DIR --base-report FILE | --base-empty]
                          [--exclude LINES] [--errors FILE] --out FILE
    python3 -I collect.py exclusions --repo DIR --exclude LINES --ignore-file FILE
    python3 -I collect.py targets compose|shellcheck|zizmor|mobsfscan --repo DIR [--exclude LINES]
                          --out FILE
    python3 -I collect.py mobsf-copy --repo DIR --targets FILE --out DIR --map FILE
    python3 -I collect.py disarm shellcheck|zizmor --dir DIR --targets FILE
    python3 -I collect.py zizmor-config --repo DIR --owner NAME --out FILE
    python3 -I collect.py inputs python|maven --repo DIR [--errors FILE] --out FILE
    python3 -I collect.py pins --file FILE
    python3 -I collect.py poms --from DIR --to DIR
    python3 -I collect.py tfvars --repo DIR --path PATH --out FILE

A report that was asked for and cannot be read is an error in the result, and a
base that cannot be read is null, never empty.

"exclusions" checks what the caller excludes, writes the ignore file that
Semgrep gets, and warns about an exclusion that matches nothing. "targets" lists
the tracked files that a scanner is given, "disarm" takes from comments of the
copy the power to switch a check off, and "zizmor-config" writes the settings
that zizmor gets.

"inputs" lists the manifests that have to be resolved, each with a hash of the
files that say what it asks for, and refuses a Python requirements file that
says where packages come from. "pins" checks that what was resolved names every
package by name and version, "poms" copies the POM files and nothing else, and
"tfvars" checks the file with Terraform variables.
"""

import argparse
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys

SEVERITIES = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
RANK = {"critical": 0, "high": 1, "unknown": 2, "medium": 3, "low": 4}

NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
             "bun.lock", "bun.lockb")
LOCKFILES = NPM_LOCKS + (
    "go.mod", "pom.xml", "gradle.lockfile", "Podfile.lock", "Gemfile.lock", "Cargo.lock",
    "composer.lock", "poetry.lock", "uv.lock", "Pipfile.lock", "Package.resolved")
# Manifests whose packages are read from a lockfile beside them.
DECLARATIONS = {
    "package.json": NPM_LOCKS,
    "pyproject.toml": ("poetry.lock", "uv.lock"),
    "Pipfile": ("Pipfile.lock",),
    "Podfile": ("Podfile.lock",),
    "Gemfile": ("Gemfile.lock",),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
    "Package.swift": ("Package.resolved",),
    "build.gradle": ("gradle.lockfile",),
    "build.gradle.kts": ("gradle.lockfile",),
}
NPM_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
DOCKERFILE = re.compile(r"^((docker|container)file(\..+)?|.+\.(docker|container)file)$", re.I)
NOT_DOCKERFILE = (".dockerignore", ".md", ".txt", ".sh")
COMPOSE = re.compile(r"^(.*[._-])?compose([._-].*)?\.ya?ml(\.j2)?$", re.I)


def relative(path):
    return path[2:] if path.startswith("./") else path


def key_part(text):
    return text.replace("%", "%25").replace("|", "%7C")


# --- Trivy's report -------------------------------------------------------

def add_finding(found, finding):
    """One entry per key. A further occurrence raises the count."""
    old = found.get(finding["key"])
    if old is None:
        found[finding["key"]] = finding
        return
    old["count"] += 1
    if RANK[finding["severity"]] < RANK[old["severity"]]:
        old["severity"] = finding["severity"]
    old["line"] = min(old["line"], finding["line"])
    old["title"] = min(old["title"], finding["title"])
    old["also"] = sorted(set(old["also"]) | set(finding["also"]))


def finding(rule, also, path, package, severity, title, line, key):
    return {
        "rule": rule,
        "also": sorted({str(a) for a in also if a and a != rule}),
        "path": path,
        "package": package,
        "severity": SEVERITIES.get(severity, "unknown"),
        "title": " ".join(str(title).split())[:200],
        "line": line if isinstance(line, int) else 0,
        "key": key,
        "count": 1,
    }


def read_report(path):
    """Returns (packages, configs, findings): the number of packages per
    manifest, (type, checks) per scanned setting target, and findings by key.
    Raises when the file is not a report of Trivy."""
    with open(path, encoding="utf-8") as handle:
        report = json.load(handle)
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
        raise ValueError("not a report of Trivy")

    packages, configs, found = {}, {}, {}
    for result in report.get("Results") or []:
        target = relative(result["Target"])
        kind = result.get("Class")
        if kind in ("lang-pkgs", "os-pkgs"):
            listed = result.get("Packages") or []
            packages[target] = packages.get(target, 0) + len(listed)
            lines = {}
            for package in listed:
                places = package.get("Locations") or [{}]
                lines[package.get("ID")] = places[0].get("StartLine", 0)
            for item in result.get("Vulnerabilities") or []:
                rule, name = item["VulnerabilityID"], item["PkgName"]
                add_finding(found, finding(
                    rule, item.get("VendorIDs") or [], target, name, item.get("Severity"),
                    item.get("Title") or item.get("Description") or "",
                    lines.get(item.get("PkgID"), 0),
                    "|".join(key_part(part) for part in (target, name, rule))))
        elif kind == "config":
            summary = result.get("MisconfSummary") or {}
            checks = sum(summary.get(n, 0) for n in ("Successes", "Failures", "Exceptions"))
            category = result.get("Type", "")
            configs[target] = (category, configs.get(target, (category, 0))[1] + checks)
            for item in result.get("Misconfigurations") or []:
                if item.get("Status", "FAIL") != "FAIL":
                    continue
                rule = item["ID"]
                add_finding(found, finding(
                    rule, [item.get("AVDID")], target, "", item.get("Severity"),
                    item.get("Title") or item.get("Message") or "",
                    (item.get("CauseMetadata") or {}).get("StartLine", 0),
                    "|".join(key_part(part) for part in (target, rule))))
    return packages, configs, found


# --- GitHub's dependency review -------------------------------------------

REVIEW_SEVERITIES = {"critical": "CRITICAL", "high": "HIGH", "moderate": "MEDIUM", "low": "LOW"}


def read_review(path):
    """(ecosystem, manifest, package, advisory, severity, title) for each
    vulnerability of an added package in the output vulnerable-changes of
    actions/dependency-review-action. Raises when the file is not that output."""
    with open(path, encoding="utf-8") as handle:
        changes = json.load(handle)
    if not isinstance(changes, list):
        raise ValueError("not a list of changes")
    listed = []
    for change in changes:
        if change["change_type"] != "added":
            continue
        for item in change["vulnerabilities"]:
            row = (change["ecosystem"], change["manifest"], change["name"],
                   item["advisory_ghsa_id"], item["severity"], item["advisory_summary"])
            if not all(isinstance(value, str) for value in row) or not all(row[1:4]):
                raise ValueError("not a change")
            listed.append(row)
    return listed


def written(ecosystem, name):
    """A Python package has one name, however it is written."""
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pip" else name


def with_review(found, review):
    """Adds what dependency review found to the findings of Trivy. What both
    report stays one finding, with the higher of the two severities."""
    for ecosystem, manifest, name, advisory, severity, title in review:
        severity = REVIEW_SEVERITIES.get(severity, "UNKNOWN")
        key = "|".join(key_part(part) for part in (manifest, name, advisory))
        new = finding(advisory, [], manifest, name, severity, title, 0, key)
        same = [item for item in found.values()
                if item["path"] == manifest and advisory in [item["rule"], *item["also"]]
                and written(ecosystem, item["package"]) == written(ecosystem, name)]
        for item in same:
            if RANK[new["severity"]] < RANK[item["severity"]]:
                item["severity"] = new["severity"]
        if not same:
            found[key] = new


# --- what should have been examined ---------------------------------------

def tracked_files(root):
    listing = subprocess.run(["git", "-C", root, "ls-files", "-z"], check=True,
                             stdout=subprocess.PIPE).stdout
    return sorted(name for name in listing.decode("utf-8", "replace").split("\0") if name)


def read_text(root, path):
    full = os.path.join(root, path)
    if os.path.islink(full):
        return None
    try:
        with open(full, encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeError):
        return None


def is_requirements(path):
    folder, name = posixpath.split(path)
    return name.endswith(".txt") and (
        name.startswith("requirements") or posixpath.basename(folder) == "requirements")


def declares_nothing(root, path):
    """True only when the file surely declares no package."""
    name = posixpath.basename(path)
    text = read_text(root, path)
    if text is None:
        return False
    try:
        if name == "package.json":
            data = json.loads(text)
            return not any(data.get(key) for key in NPM_KEYS)
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            data = json.loads(text)
            listed = data.get("packages")
            if isinstance(listed, dict):
                return set(listed) <= {""} and not any(
                    (listed.get("") or {}).get(key) for key in NPM_KEYS)
            return data.get("lockfileVersion") == 1 and not data.get("dependencies")
        if name in ("yarn.lock", "pnpm-lock.yaml"):
            sibling = read_text(root, posixpath.join(posixpath.dirname(path), "package.json"))
            data = json.loads(sibling)
            return not any(data.get(key) for key in NPM_KEYS + ("workspaces",))
        if name == "go.mod":
            return re.search(r"^\s*require\b", text, re.M) is None
        if name == "pom.xml":
            return re.search(r"<([A-Za-z0-9_.-]+:)?(dependency|parent)\b", text) is None
        if name == "Podfile":
            return re.search(r"^\s*pod\s", text, re.M) is None
        if name == "composer.json":
            data = json.loads(text)
            wanted = list(data.get("require") or {}) + list(data.get("require-dev") or {})
            return all(n == "php" or n.startswith(("ext-", "lib-")) for n in wanted)
        if name in ("pyproject.toml", "Pipfile", "Cargo.toml"):
            import tomllib
            data = tomllib.loads(text)
            if name == "Pipfile":
                return not (data.get("packages") or data.get("dev-packages"))
            if name == "Cargo.toml":
                return not any(data.get(key) for key in (
                    "dependencies", "dev-dependencies", "build-dependencies", "workspace",
                    "target"))
            project = data.get("project") or {}
            poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
            return not (project.get("dependencies") or project.get("optional-dependencies")
                        or data.get("dependency-groups")
                        or "dependencies" in (project.get("dynamic") or [])
                        or set(poetry) - {"python"})
        if is_requirements(path):
            return not list(requirement_lines(text))
    except (ValueError, TypeError, AttributeError, ImportError):
        return False
    return False


def unexamined(root, files, packages, configs, maven_given):
    """Returns (errors, empty): what is tracked and nothing examined, and the
    lockfiles that declare nothing."""
    errors, empty = [], []
    tracked = set(files)
    for path in files:
        if "node_modules" in path.split("/"):
            continue
        folder, name = posixpath.split(path)
        kind = configs.get(path, ("", 0))[0]
        if name == "pom.xml" and not maven_given:
            # Read without its packages resolved, it gives only a part of them.
            errors.append(f"{path} is tracked and the input maven-packages is not given, "
                          "so its packages were not resolved")
        elif name in LOCKFILES or is_requirements(path):
            if packages.get(path, 0) > 0:
                continue
            if declares_nothing(root, path):
                empty.append(path)
            elif path in packages:
                errors.append(f"{path} declares packages and none were found in it")
            else:
                errors.append(f"{path} is tracked and was not examined")
        elif name in DECLARATIONS:
            if any(posixpath.join(folder, lock) in tracked for lock in DECLARATIONS[name]):
                continue  # the lockfile is judged on its own
            if not declares_nothing(root, path):
                errors.append(f"{path} declares packages and has no lockfile, so it was not examined")
        elif DOCKERFILE.match(name) and not name.lower().endswith(NOT_DOCKERFILE):
            if kind != "dockerfile":
                errors.append(f"{path} is tracked and was not examined")

    targets = [t for t, (kind, _) in configs.items() if kind == "terraform"]
    covered = {(posixpath.dirname(t) if t.endswith(".tf") else t) or "." for t in targets}
    for folder in sorted({posixpath.dirname(p) or "." for p in files if p.endswith(".tf")}):
        if folder not in covered:
            errors.append(f"the Terraform folder {folder} was not examined")
    return errors, empty


# --- what has to be resolved first ----------------------------------------

# A token of a requirements line that may stay: none of them chooses where a
# package comes from.
REQUIREMENT_OPTIONS = ("--hash", "--require-hashes", "--pre", "--prefer-binary", "--only-binary",
                       "--no-binary")
INCLUDE = re.compile(r"^(?:(?:--requirement|--constraint)(?:=|\s+)|-[rc]\s*)(\S+)$")
PIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?==[A-Za-z0-9.!+*_-]+(\s*;.*)?$")


def shown(text):
    """A name from the change, fit for one line of the log."""
    return "".join(c if c.isprintable() else " " for c in text)[:200]


def requirement_lines(text):
    """The lines without comments. Continued lines are not joined: uv does not
    continue a comment that ends in a backslash, and a line that is read on its
    own is checked more strictly. uv drops a byte-order mark."""
    for line in text.removeprefix("\ufeff").splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip().rstrip("\\").strip()
        if line:
            yield line


def python_closure(root, tracked, path, seen):
    """What a requirements file asks for, as (path, content) of it and of every
    file that it includes. Raises ValueError with the reason when it cannot be
    resolved safely."""
    if path in seen:
        return []
    seen.add(path)
    text = read_text(root, path)
    if text is None:
        raise ValueError(f"{shown(path)} cannot be read")
    found = [(path, text)]
    if "${" in "".join(requirement_lines(text)):
        raise ValueError(f"{shown(path)} uses a variable of the job, so it is not resolved")
    for line in requirement_lines(text):
        include = INCLUDE.match(line)
        if include:
            target = include.group(1)
            name = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
            if "://" in target or target.startswith("/") or name not in tracked:
                raise ValueError(f"{shown(path)} includes {shown(target)}, which is not a tracked "
                                 "file of the repository")
            found += python_closure(root, tracked, name, seen)
            continue
        for token in line.split():
            if token.startswith("-") and token.split("=")[0] not in REQUIREMENT_OPTIONS:
                raise ValueError(f"{shown(path)} has an option that may say where packages come "
                                 "from, so it is not resolved")
    return found


def note_errors(path, errors):
    for error in errors:
        print(f"security-scan: {error}")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("".join(error + "\n" for error in errors))


def inputs(args):
    files = regular_files(args.repo)
    tracked = set(files)
    listed, errors = [], []
    for path in files:
        if "node_modules" in path.split("/"):
            continue
        if args.kind == "maven":
            if posixpath.basename(path) != "pom.xml":
                continue
            with open(os.path.join(args.repo, path), "rb") as handle:
                listed.append((hashlib.sha256(handle.read()).hexdigest(), path))
            continue
        if not is_requirements(path) or declares_nothing(args.repo, path):
            continue
        try:
            closure = python_closure(args.repo, tracked, path, set())
        except ValueError as error:
            errors.append(str(error))
            continue
        digest = hashlib.sha256(json.dumps(closure).encode("utf-8")).hexdigest()
        listed.append((digest, path))
    with open(args.out, "wb") as handle:
        for digest, path in listed:
            handle.write(f"{digest}\t{path}".encode("utf-8", "surrogateescape") + b"\0")
    note_errors(args.errors, errors)


def pins(args):
    """Ends with status 1 when a package is not named by name and version:
    the scanner would pass over such a line."""
    with open(args.file, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#") and not PIN.match(line):
                sys.exit(1)


def poms(args):
    count = 0
    for folder, _, files in os.walk(args.source):
        for name in files:
            full = os.path.join(folder, name)
            if not name.endswith(".pom") or os.path.islink(full):
                continue
            target = os.path.join(args.target, os.path.relpath(full, args.source))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copyfile(full, target)
            count += 1
    print(f"security-scan: {count} POM files are handed over")
    if not count:
        sys.exit(1)


SECRET_KEY = re.compile(r"pass(word|wd|phrase)|secret|token|credential"
                        r"|(private|api|access|auth)[_-]?key", re.I)


def keys_of(value):
    if isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from keys_of(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from keys_of(inner)


def tfvars(args):
    """Copies the file with Terraform variables, or ends with status 1 and the
    reason as one line."""
    def refuse(reason):
        print(f"the file {shown(args.path)} of the input tfvars {reason}")
        sys.exit(1)

    if args.path not in regular_files(args.repo):
        refuse("is not a tracked file of the scanned commit")
    if not args.path.endswith(".json"):
        refuse("does not end in .json")
    try:
        with open(os.path.join(args.repo, args.path), encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            raise ValueError("not an object")
    except (OSError, ValueError):
        refuse("cannot be read as a JSON object")
    for key in keys_of(data):
        if SECRET_KEY.search(key):
            refuse(f"has the key {shown(key)}, which looks like a secret")
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(data, handle)


# --- what the caller excludes ---------------------------------------------

def under(path, prefix):
    return path == prefix or path.startswith(prefix + "/")


def excluded(path, exclude):
    return any(under(path, prefix) for prefix in exclude)


def prefixes(text):
    """The excluded files and folders, one per line. Ends with status 2 for one
    that could leave out the whole repository or point outside of it."""
    wanted = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        path = posixpath.normpath(line)
        if path in (".", "..") or path.startswith(("/", "../")):
            print("::error::security-scan: exclude must name paths inside the repository")
            sys.exit(2)
        wanted.add(path)
    return sorted(wanted)


def regular_files(root):
    """The tracked files that are files: no link and no submodule."""
    listing = subprocess.run(["git", "-C", root, "ls-files", "-s", "-z"], check=True,
                             stdout=subprocess.PIPE).stdout
    found = set()
    for entry in listing.decode("utf-8", "replace").split("\0"):
        meta, _, path = entry.partition("\t")
        if path and meta.startswith("100"):
            found.add(path)
    return sorted(found)


def left_out(files, exclude):
    """What the report says is left out on purpose."""
    lines = []
    for prefix in exclude:
        count = sum(under(path, prefix) for path in files)
        if count:
            lines.append(f"{prefix} ({count} file{'' if count == 1 else 's'})")
        else:
            lines.append(f"{prefix} (0 files: it matches nothing)")
    return lines


def exclusions(args):
    exclude = prefixes(args.exclude)
    files = regular_files(args.repo)
    for prefix in exclude:
        if not any(under(path, prefix) for path in files):
            shown = "".join(c if c.isprintable() and c != "%" else " " for c in prefix)
            print(f"::warning::security-scan: the exclusion {shown} matches no tracked file")
    # In an ignore file a path is a pattern: the characters of one are taken literally.
    with open(args.ignore_file, "w", encoding="utf-8") as handle:
        for prefix in exclude:
            handle.write("/" + re.sub(r"([\\*?\[\]])", r"\\\1", prefix) + "\n")


# --- code -----------------------------------------------------------------

def extensions(words):
    return frozenset("." + word for word in words.split())


# Code that Semgrep reads with rules of p/default. Objective-C has the analyzer of
# Xcode; Lua and zsh have no scanner.
CODE = extensions("bash c cjs clj cljc cljs cs go java js jsx kt kts mjs ml mli php phtml py "
                  "pyi rb rs scala sh sol swift tf ts tsx")
# Code that Semgrep lists as scanned although no rule of p/default reads it.
NO_RULES = extensions("cc cpp cts cxx dart ex exs mts vue")
LISTED_PATHS = 20


def extension(path):
    return posixpath.splitext(path)[1].lower()


def named_files(paths, what):
    """"3 tracked code files: a, b, c", cut when there are many."""
    shown = ", ".join(paths[:LISTED_PATHS])
    more = len(paths) - LISTED_PATHS
    return (f"{len(paths)} {what}{'' if len(paths) == 1 else 's'}: {shown}"
            + (f" and {more} more" if more > 0 else ""))


def line_of(root, path, number):
    """One line of a file of a copy, or None. A link does not lead outside."""
    full = os.path.realpath(os.path.join(root, path))
    if not full.startswith(os.path.realpath(root) + os.sep):
        return None
    try:
        with open(full, "rb") as handle:
            for index, line in enumerate(handle, 1):
                if index == number:
                    return line
    except OSError:
        return None
    return None


def code_key(rule, root, path, number):
    """Rule, path and a hash of the flagged line, so that a moved line is the
    same finding. The line is read here: Semgrep gives none without a login."""
    line = line_of(root, path, number)
    if line is None:
        raise ValueError("a finding names a line that cannot be read")
    digest = hashlib.sha256(line.strip()).hexdigest()[:16]
    return "|".join((key_part(rule), key_part(path), digest))


SEMGREP_SEVERITIES = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
# The ids of rules read from a file start with the folder it was read from.
RULE_FOLDERS = ("rules.", "own.")


def line_key(root):
    """The key of a finding about code: see code_key."""
    return lambda rule, path, number: code_key(rule, root, path, number)


def read_semgrep(report_path, key):
    """Returns (scanned paths, findings by key, parts that were not read).
    Raises when the file is not a report of Semgrep."""
    with open(report_path, encoding="utf-8") as handle:
        report = json.load(handle)
    scanned = {relative(path) for path in report["paths"]["scanned"]}

    found = {}
    for item in report["results"]:
        rule = item["check_id"]
        for folder in RULE_FOLDERS:
            if rule.startswith(folder):
                rule = rule[len(folder):]
                break
        if "generic.secrets" in rule:
            continue  # secrets are GitGuardian's task
        path, number = relative(item["path"]), item["start"]["line"]
        severity = item["extra"]["severity"]
        add_finding(found, finding(
            rule, [], path, "", SEMGREP_SEVERITIES.get(severity, severity),
            item["extra"].get("message", ""), number, key(rule, path, number)))

    unread = set()
    for error in report["errors"]:
        if error.get("level") == "info":
            continue
        kind = error.get("type", "error")
        kind = str(kind[0] if isinstance(kind, list) and kind else kind)
        unread.add((relative(str(error.get("path") or "")), kind))
    return scanned, found, sorted(unread)


def unread_errors(unread):
    errors = [f"could not read all of {path} ({kind})" if path
              else f"the scan was not complete ({kind})" for path, kind in unread]
    if len(errors) > LISTED_PATHS:
        errors[LISTED_PATHS:] = [f"and {len(errors) - LISTED_PATHS} more parts were not read"]
    return errors


def one_line_each(examined_name, count):
    return [{"path": examined_name, "count": count, "unit": "files"}]


def write_result(args, scanner, covers, exclude_lines, head, base, errors):
    result = {
        "schema": 1,
        "scanner": scanner,
        "covers": covers,
        "excluded": exclude_lines,
        "head": head,
        "base": base,
        "compare": "base",
        "errors": sorted(set(errors)),
    }
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
        handle.write("\n")

    counted = ", ".join(f"{e['count']} {e['unit']}" for e in head["examined"]
                        if e["unit"] == "files")
    print(f"security-scan: {scanner}: examined {counted or len(head['examined'])}, "
          f"{len(head['findings'])} findings in the head, "
          + (f"{len(base['findings'])} in the base" if base else "no base")
          + f", {len(result['errors'])} errors")
    for line in exclude_lines:
        print(f"security-scan: {scanner}: left out {line}")
    for error in result["errors"]:
        print(f"security-scan: {scanner}: {error}")


def sorted_findings(found):
    return sorted(found.values(), key=lambda f: (
        RANK[f["severity"]], f["path"], f["rule"], f["line"], f["package"], f["key"]))


def read_errors(path):
    if not path:
        return []
    with open(path, encoding="utf-8", errors="replace") as handle:
        return [line.strip() for line in handle if line.strip()]


def base_failure(args, scanner, errors):
    """A base that cannot be read is an error, except where the caller lets it
    be (--warnings, on a push): then it is a warning and the base is empty."""
    text = "there is no readable report of the base"
    if args.warnings:
        with open(args.warnings, "a", encoding="utf-8") as handle:
            handle.write(f"{scanner}: {text}, so every finding counts as new\n")
    else:
        errors.append(text)


def stand_in(args, base):
    """An empty base where one that was not read may not stay absent. Nothing is
    in it, so no finding of the head counts as there before."""
    if base is None and args.warnings:
        return {"examined": [], "findings": []}
    return base


def semgrep(args):
    errors = read_errors(args.errors)
    exclude = prefixes(args.exclude)
    files, expected, unreadable_kind = [], [], []
    try:
        files = regular_files(args.head_dir)
        kept = [path for path in files if not excluded(path, exclude)]
        expected = [path for path in kept if extension(path) in CODE]
        unreadable_kind = [path for path in kept if extension(path) in NO_RULES]
    except (OSError, subprocess.CalledProcessError):
        errors.append("the tracked files of the head could not be listed")
    if unreadable_kind:
        errors.append("Semgrep has no rules for "
                      + named_files(unreadable_kind, "tracked code file"))

    head = None
    try:
        scanned, found, unread = read_semgrep(args.head_report, line_key(args.head_dir))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        errors.append("there is no readable report of the head")
        # Not "nothing to examine": nothing is known.
        head = {"examined": one_line_each("code files (the scan failed)", 0), "findings": []}
    if head is None:
        missed = [path for path in expected if path not in scanned]
        if missed:
            errors.append("did not examine " + named_files(missed, "tracked code file"))
        errors += unread_errors(unread)
        head = {"examined": one_line_each("code files", len(expected) - len(missed)),
                "findings": sorted_findings(found)}

    base = None
    if args.base_report:
        # What the base does not give makes findings of the head new, never old,
        # so a part of it that could not be read is not held against the change.
        try:
            _, found, _ = read_semgrep(args.base_report, line_key(args.base_dir))
            base = {"examined": [], "findings": sorted_findings(found)}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            base_failure(args, "semgrep", errors)
    base = stand_in(args, base)

    covers = "code"
    if args.secret_rules is not None:
        covers += (f", p/default without its {args.secret_rules} secret rules; "
                   "not Objective-C, Lua or zsh")
    write_result(args, "semgrep", covers, left_out(files, exclude), head, base, errors)


# --- files given to a scanner by name -------------------------------------
#
# The settings and scripts that a scanner is given are listed here, so that what
# was not read can be told from what was not there.

# The first line of a shell script, as the action shellcheck reads it.
SHELL_LINE = re.compile(rb"^#![ \t]*(/[^ \t]*/)?(env[ \t]+)?(ba)?sh([ \t\r\n]|$)")
WORKFLOW = re.compile(r"^\.github/(workflows/[^/]+|dependabot)\.ya?ml$|(^|/)action\.ya?ml$")
ZIZMOR_SETTINGS = ".github/zizmor.yml"


def is_compose(path):
    # A workflow that is about Compose is not a Compose file.
    return bool(COMPOSE.match(posixpath.basename(path))) and not path.startswith(".github/workflows/")


def is_shell_script(root, path):
    if path.endswith(".sh"):
        return True
    with open(os.path.join(root, path), "rb") as handle:
        return bool(SHELL_LINE.match(handle.readline(200)))


# Objective-C and Swift, for mobsfscan.
APPLE_CODE = extensions("m mm swift")


def targets(args):
    exclude = prefixes(args.exclude)
    files = regular_files(args.repo)
    if args.kind == "compose":
        # Port blocks of Terraform are read by the same rules. An exclusion is
        # for code, so it does not reach settings.
        wanted = [p for p in files if is_compose(p) or p.endswith(".tf")]
    elif args.kind == "shellcheck":
        wanted = [p for p in files
                  if not excluded(p, exclude) and is_shell_script(args.repo, p)]
    elif args.kind == "mobsfscan":
        wanted = [p for p in files if not excluded(p, exclude) and extension(p) in APPLE_CODE]
    else:
        wanted = [p for p in files if WORKFLOW.search(p)]
    with open(args.out, "wb") as handle:
        for path in wanted:
            # "./" keeps a file name from being read as an option.
            handle.write(("./" + path).encode("utf-8", "surrogateescape") + b"\0")


def read_targets(path):
    with open(path, "rb") as handle:
        return [relative(part.decode("utf-8", "replace"))
                for part in handle.read().split(b"\0") if part]


# A comment that switches a check off, and what it is turned into.
DISARM = {
    "shellcheck": (re.compile(rb"(#[ \t]*)shellcheck(?=[ \t][^\n]*\bdisable=)"), rb"\1shell-check"),
    "zizmor": (re.compile(rb"zizmor:(?=[ \t]*ignore)"), rb"zizmor-off:"),
}


def disarm(args):
    marker, replacement = DISARM[args.kind]
    with open(args.targets, "rb") as handle:
        names = [part for part in handle.read().split(b"\0") if part]
    for name in names:
        path = os.path.join(os.fsencode(args.dir), name)
        with open(path, "rb") as handle:
            data = handle.read()
        changed = marker.sub(replacement, data)
        if changed != data:
            os.chmod(path, os.stat(path).st_mode | 0o200)
            with open(path, "wb") as handle:
                handle.write(changed)


def own_settings(repo):
    """The zizmor settings that the repository has in this folder, or None."""
    if not repo or ZIZMOR_SETTINGS not in regular_files(repo):
        return None
    with open(os.path.join(repo, ZIZMOR_SETTINGS), "rb") as handle:
        return handle.read()


def zizmor_config(args):
    """The repository's own settings when it has some, else: actions are pinned
    by commit, except the owner's shared ones, which may be named by a tag."""
    data = own_settings(args.repo)
    if data is not None:
        pass
    elif re.match(r"^[A-Za-z0-9][A-Za-z0-9-]*$", args.owner):
        data = ("rules:\n  unpinned-uses:\n    config:\n      policies:\n"
                f'        "{args.owner}/ci-workflows/*": ref-pin\n'
                '        "*": hash-pin\n').encode()
    else:
        sys.exit(2)
    with open(args.out, "wb") as handle:
        handle.write(data)


def read_rules(report_path, root):
    """The own rules: a finding is its file and its rule, counted."""
    return read_semgrep(report_path, lambda rule, path, number:
                        "|".join((key_part(path), key_part(rule))))


SHELL_SEVERITIES = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "LOW"}


def read_shellcheck(report_path, root):
    with open(report_path, encoding="utf-8", errors="replace") as handle:
        report = json.load(handle)
    found = {}
    for item in report["comments"]:
        rule, path, number = f"SC{item['code']}", relative(item["file"]), item["line"]
        add_finding(found, finding(
            rule, [], path, "", SHELL_SEVERITIES.get(item["level"], item["level"]),
            item.get("message", ""), number, code_key(rule, root, path, number)))
    return None, found, []


ZIZMOR_SEVERITIES = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Informational": "LOW"}


def read_zizmor(report_path, root):
    with open(report_path, encoding="utf-8") as handle:
        report = json.load(handle)
    found = {}
    for item in report:
        if item.get("ignored"):
            continue  # by the settings of the repository, which are named
        place = [part for part in item["locations"] if part["symbolic"]["kind"] == "Primary"][0]
        path = relative(place["symbolic"]["key"]["Local"]["verbatim_path"])
        number = place["concrete"]["location"]["start_point"]["row"] + 1
        rule = item["ident"]
        severity = item["determinations"]["severity"]
        add_finding(found, finding(
            rule, [], path, "", ZIZMOR_SEVERITIES.get(severity, severity),
            item.get("desc", ""), number, code_key(rule, root, path, number)))
    return None, found, []


# --- mobsfscan ------------------------------------------------------------
#
# It passes over a file whose path merely contains a word such as "spec", does
# not know ".mm", and honors comments that switch a rule off. It is therefore
# given copies with plain names and without the power of those comments.

NO_FILE = "(no file)"
# Semgrep inside it passes over a larger file without a word.
MOBSF_MAX_BYTES = 1000000
MOBSF_DISARM = ((re.compile(rb"mobsf-ignore:"), rb"mobsf-ignore-off:"),
                (re.compile(rb"(?i)(?<![A-Za-z0-9_])no(sem(grep)?)(?![A-Za-z0-9_])"), rb"no-\1"))
# The words of a Swift macro that Semgrep cannot parse. It reads the code that
# follows them, so only these words are unread.
MACRO_HEADER = re.compile(r"(@available\([^()]*\)\s*)*#(Preview|Playground)(\([^\n{}]*\))?\s*\Z")
PARSE_ERRORS = ("Syntax error", "PartialParsing")


def mobsf_copy(args):
    """Writes the copies and, as --map, which copy is which file. A file that is
    too large gets no copy, so it is reported as not examined."""
    names = {}
    os.makedirs(args.out, exist_ok=True)
    for path in read_targets(args.targets):
        full = os.path.join(args.repo, path)
        if os.path.getsize(full) > MOBSF_MAX_BYTES:
            continue
        with open(full, "rb") as handle:
            data = handle.read()
        for marker, replacement in MOBSF_DISARM:
            data = marker.sub(replacement, data)
        name = f"{len(names) + 1:06d}" + (".swift" if extension(path) == ".swift" else ".m")
        with open(os.path.join(args.out, name), "wb") as handle:
            handle.write(data)
        names[name] = path
    with open(args.map, "w", encoding="utf-8") as handle:
        json.dump(names, handle)


def span_text(root, path, span):
    """The text that a part of a report names, or None."""
    first, last = span["start"], span["end"]
    lines = []
    for number in range(first["line"], last["line"] + 1):
        line = line_of(root, path, number)
        if line is None:
            return None
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        if number == last["line"]:
            text = text[:last["col"] - 1]
        if number == first["line"]:
            text = text[first["col"] - 1:]
        lines.append(text)
    return "\n".join(lines)


def only_macro_words(root, path, error):
    kind = error.get("type")
    kind = str(kind[0] if isinstance(kind, list) and kind else kind)
    spans = error.get("spans") or []
    if kind not in PARSE_ERRORS or error.get("level") != "warn" or not spans:
        return False
    texts = [span_text(root, path, span) for span in spans]
    return all(text is not None and MACRO_HEADER.match(text.strip()) for text in texts)


def read_mobsfscan(report_path, root):
    """Returns (files that were passed to it, findings by key, parts that were
    not read, notes about what is left out)."""
    with open(report_path, encoding="utf-8") as handle:
        report = json.load(handle)
    with open(report_path + ".map", encoding="utf-8") as handle:
        names = json.load(handle)
    found = {}
    for rule, item in report["results"].items():
        if "hardcoded_secret" in rule:
            continue  # secrets are GitGuardian's task
        about = item["metadata"]
        severity = SEMGREP_SEVERITIES.get(about["severity"], about["severity"])
        title = about.get("description", "")
        places = item.get("files") or []
        if not places:
            # Something the app lacks: no file to name. The key has the rule and
            # an empty path; security-report and the accept list want a path.
            add_finding(found, finding(rule, [], NO_FILE, "", severity, title, 0,
                                       key_part(rule) + "|"))
        for place in places:
            path = names[posixpath.basename(place["file_path"])]
            number = place["match_lines"][0]
            add_finding(found, finding(rule, [], path, "", severity, title, number,
                                       code_key(rule, root, path, number)))

    unread, macros = set(), 0
    for error in report["errors"]:
        if error.get("level") == "info":
            continue
        path = names.get(posixpath.basename(str(error.get("path") or "")), "")
        if path and only_macro_words(root, path, error):
            macros += len(error["spans"])
            continue
        kind = error.get("type") or error.get("message") or "error"
        kind = str(kind[0] if isinstance(kind, list) and kind else kind)
        unread.add((path, shown(kind)))
    notes = []
    if macros:
        notes.append(f"the first words of {macros} #Preview or #Playground macro"
                     f"{'' if macros == 1 else 's'}, which cannot be parsed; the code in them is read")
    return set(names.values()), found, sorted(unread), notes


def rules_counts(paths):
    return [("Compose files", [p for p in paths if is_compose(p)]),
            ("Terraform files", [p for p in paths if p.endswith(".tf")])]


# Per scanner: how its report is read, what the report says it covers, and the
# lines that state what was examined.
NAMED = {
    "rules": ("compose", read_rules, "Compose files, Compose templates and port blocks of Terraform",
              rules_counts),
    "shellcheck": ("shellcheck", read_shellcheck, "shell scripts",
                   lambda paths: [("shell scripts", paths)]),
    "zizmor": ("zizmor", read_zizmor, "workflows, actions and Dependabot settings",
               lambda paths: [("workflow and action files", paths)]),
    "mobsfscan": ("mobsfscan", read_mobsfscan, "Objective-C and Swift patterns",
                  lambda paths: [("Objective-C and Swift files", paths)]),
}


def named(args):
    scanner, read, covers, counts = NAMED[args.tool]
    errors = read_errors(args.errors)
    exclude = prefixes(args.exclude)
    files, expected = [], None
    try:
        expected = read_targets(args.head_targets)
        files = regular_files(args.head_dir)
    except (OSError, subprocess.CalledProcessError):
        errors.append("the tracked files of the head could not be listed")

    scanned, found, unread, more, read_it = None, {}, [], [], expected == []
    if expected:
        try:
            # A reader may add what it leaves out on purpose.
            scanned, found, unread, *more = read(args.head_report, args.head_dir)
            read_it = True
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
            errors.append("there is no readable report of the head")
    if read_it:
        missed = [p for p in expected if scanned is not None and p not in scanned]
        if missed:
            errors.append("did not examine " + named_files(missed, "file"))
        errors += unread_errors(unread)
        examined = [one_line_each(name, len([p for p in paths if p not in missed]))[0]
                    for name, paths in counts(expected)]
    else:
        # Not "nothing to examine": nothing is known.
        examined = [one_line_each(f"{name} (the scan failed)", 0)[0] for name, _ in counts([])]
    head = {"examined": examined, "findings": sorted_findings(found)}

    base = None
    if args.base_empty:
        base = {"examined": [], "findings": []}
    elif args.base_report:
        try:
            found = read(args.base_report, args.base_dir)[1]
            base = {"examined": [], "findings": sorted_findings(found)}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
            base_failure(args, scanner, errors)
    base = stand_in(args, base)

    notes = left_out(files, exclude) if scanner in ("shellcheck", "mobsfscan") else []
    notes += more[0] if more else []
    if scanner == "zizmor":
        used = own_settings(args.settings_dir)
        notes = []
        if used is not None:
            notes.append(f"the {ZIZMOR_SETTINGS} of the repository replaces the shared zizmor settings")
        if own_settings(args.head_dir) != used:
            notes.append(f"the change of {ZIZMOR_SETTINGS} counts only once it is in the base")
    write_result(args, scanner, covers, notes, head, base, errors)


# --- the result file ------------------------------------------------------

def side(packages, configs, found, empty=()):
    examined = [{"path": p, "count": n, "unit": "packages"} for p, n in packages.items()]
    examined += [{"path": p, "count": 0, "unit": "packages"} for p in empty if p not in packages]
    examined += [{"path": p, "count": n, "unit": "checks"} for p, (_, n) in configs.items()]
    return {
        "examined": sorted(examined, key=lambda e: (e["path"], e["unit"])),
        "findings": sorted(found.values(), key=lambda f: (
            RANK[f["severity"]], f["path"], f["rule"], f["line"], f["package"])),
    }


def with_resolved(report, python_report, resolved_list):
    """A requirements file was scanned in a resolved copy: its packages and
    findings stand for those of the file itself."""
    packages, configs, found = report
    resolved = set(read_targets(resolved_list)) if resolved_list else set()
    if not resolved:
        return report
    others, _, extra = read_report(python_report)
    found = {key: item for key, item in found.items() if item["path"] not in resolved}
    suffix = "/requirements.txt"
    for path in resolved:
        packages[path] = others.get(path + suffix, 0)
    for item in extra.values():
        path = item["path"][:-len(suffix)]
        if item["path"].endswith(suffix) and path in resolved:
            key = "|".join(key_part(part) for part in (path, item["package"], item["rule"]))
            # The line is one of the resolved copy, which nobody can open.
            add_finding(found, dict(item, path=path, line=0, key=key))
    return packages, configs, found


def trivy(args):
    errors = read_errors(args.errors)

    packages, configs, found = {}, {}, {}
    try:
        packages, configs, found = read_report(args.head_report)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        errors.append("there is no readable report of the head")
    try:
        packages, configs, found = with_resolved(
            (packages, configs, found), args.head_python, args.head_resolved)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        errors.append("there is no readable report of the resolved requirements of the head")
    if args.dependency_review:
        try:
            with_review(found, read_review(args.dependency_review))
        except (OSError, ValueError, KeyError, TypeError):
            errors.append("the output of the dependency review cannot be read")

    empty = []
    try:
        missed, empty = unexamined(args.head_dir, tracked_files(args.head_dir), packages, configs,
                                   args.maven_given)
        errors += missed
    except (OSError, subprocess.CalledProcessError):
        errors.append("the tracked files of the head could not be listed")

    base = None
    if args.base_report:
        try:
            base = side(*with_resolved(read_report(args.base_report), args.base_python,
                                       args.base_resolved))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            base_failure(args, "trivy", errors)
    base = stand_in(args, base)

    covers = "dependencies and configuration"
    if args.variables:
        covers += f", Terraform with the variables of {args.variables}"
    result = {
        "schema": 1,
        "scanner": "trivy",
        "covers": covers,
        "excluded": [],
        "head": side(packages, configs, found, empty),
        "base": base,
        "compare": "base",
        "errors": sorted(set(errors)),
    }
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
        handle.write("\n")

    print(f"security-scan: examined {len(result['head']['examined'])} targets, "
          f"{len(result['head']['findings'])} findings in the head, "
          + (f"{len(base['findings'])} in the base" if base else "no base")
          + f", {len(result['errors'])} errors")
    for error in result["errors"]:
        print(f"security-scan: {error}")


def main(argv):
    parser = argparse.ArgumentParser()
    tools = parser.add_subparsers(dest="tool", required=True)

    def tool(name, run):
        added = tools.add_parser(name)
        added.set_defaults(run=run)
        return added

    for name, run in (("trivy", trivy), ("semgrep", semgrep)):
        added = tool(name, run)
        added.add_argument("--head-dir", required=True)
        added.add_argument("--head-report", required=True)
        added.add_argument("--base-report")
        added.add_argument("--warnings")
        added.add_argument("--errors")
        added.add_argument("--out", required=True)
    for flag in ("--head-python", "--head-resolved", "--base-python", "--base-resolved",
                 "--variables", "--dependency-review"):
        tools.choices["trivy"].add_argument(flag)
    tools.choices["trivy"].add_argument("--maven-given", action="store_true")
    tools.choices["semgrep"].add_argument("--base-dir")
    tools.choices["semgrep"].add_argument("--exclude", default="")
    tools.choices["semgrep"].add_argument("--secret-rules", type=int)

    for name in NAMED:
        added = tool(name, named)
        added.add_argument("--head-dir", required=True)
        added.add_argument("--head-targets", required=True)
        added.add_argument("--head-report")
        added.add_argument("--base-dir")
        added.add_argument("--base-report")
        added.add_argument("--base-empty", action="store_true")
        added.add_argument("--settings-dir")
        added.add_argument("--warnings")
        added.add_argument("--exclude", default="")
        added.add_argument("--errors")
        added.add_argument("--out", required=True)

    added = tool("targets", targets)
    added.add_argument("kind", choices=("compose", "shellcheck", "zizmor", "mobsfscan"))
    added.add_argument("--repo", required=True)
    added.add_argument("--exclude", default="")
    added.add_argument("--out", required=True)

    added = tool("mobsf-copy", mobsf_copy)
    added.add_argument("--repo", required=True)
    added.add_argument("--targets", required=True)
    added.add_argument("--out", required=True)
    added.add_argument("--map", required=True)

    added = tool("disarm", disarm)
    added.add_argument("kind", choices=sorted(DISARM))
    added.add_argument("--dir", required=True)
    added.add_argument("--targets", required=True)

    added = tool("zizmor-config", zizmor_config)
    added.add_argument("--repo")
    added.add_argument("--owner", default="")
    added.add_argument("--out", required=True)

    added = tool("inputs", inputs)
    added.add_argument("kind", choices=("python", "maven"))
    added.add_argument("--repo", required=True)
    added.add_argument("--errors")
    added.add_argument("--out", required=True)

    added = tool("pins", pins)
    added.add_argument("--file", required=True)

    added = tool("poms", poms)
    added.add_argument("--from", dest="source", required=True)
    added.add_argument("--to", dest="target", required=True)

    added = tool("tfvars", tfvars)
    added.add_argument("--repo", required=True)
    added.add_argument("--path", required=True)
    added.add_argument("--out", required=True)

    added = tool("exclusions", exclusions)
    added.add_argument("--repo", required=True)
    added.add_argument("--exclude", default="")
    added.add_argument("--ignore-file", required=True)

    args = parser.parse_args(argv)
    args.run(args)


if __name__ == "__main__":
    main(sys.argv[1:])
