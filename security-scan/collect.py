"""Turns Trivy's reports of the head and the base into the result file that
security-report reads, and records every tracked manifest that nothing examined.

    python3 -I collect.py --head-dir DIR --head-report FILE [--base-report FILE]
                          [--errors FILE] --out FILE

A report that was asked for and cannot be read is an error in the result, and a
base that cannot be read is null, never empty.
"""

import argparse
import json
import os
import posixpath
import re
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
            return "<dependency>" not in text and "<parent>" not in text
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
            return all(not line.strip() or line.strip().startswith("#")
                       for line in text.splitlines())
    except (ValueError, TypeError, AttributeError, ImportError):
        return False
    return False


def unexamined(root, files, packages, configs):
    """Returns (errors, empty): what is tracked and nothing examined, and the
    lockfiles that declare nothing."""
    errors, empty = [], []
    tracked = set(files)
    for path in files:
        if "node_modules" in path.split("/"):
            continue
        folder, name = posixpath.split(path)
        kind = configs.get(path, ("", 0))[0]
        if name in LOCKFILES or is_requirements(path):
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
        elif COMPOSE.match(name) and not path.startswith(".github/workflows/"):
            errors.append(f"{path} is tracked and was not examined (no scanner for Compose yet)")

    targets = [t for t, (kind, _) in configs.items() if kind == "terraform"]
    covered = {(posixpath.dirname(t) if t.endswith(".tf") else t) or "." for t in targets}
    for folder in sorted({posixpath.dirname(p) or "." for p in files if p.endswith(".tf")}):
        if folder not in covered:
            errors.append(f"the Terraform folder {folder} was not examined")
    return errors, empty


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


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--head-dir", required=True)
    parser.add_argument("--head-report", required=True)
    parser.add_argument("--base-report")
    parser.add_argument("--errors")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    errors = []
    if args.errors:
        with open(args.errors, encoding="utf-8", errors="replace") as handle:
            errors = [line.strip() for line in handle if line.strip()]

    packages, configs, found = {}, {}, {}
    try:
        packages, configs, found = read_report(args.head_report)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        errors.append("there is no readable report of the head")

    empty = []
    try:
        missed, empty = unexamined(args.head_dir, tracked_files(args.head_dir), packages, configs)
        errors += missed
    except (OSError, subprocess.CalledProcessError):
        errors.append("the tracked files of the head could not be listed")

    base = None
    if args.base_report:
        try:
            base = side(*read_report(args.base_report))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            errors.append("there is no readable report of the base")

    result = {
        "schema": 1,
        "scanner": "trivy",
        "covers": "dependencies and configuration",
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


if __name__ == "__main__":
    main(sys.argv[1:])
