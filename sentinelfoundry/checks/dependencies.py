from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from typing import Any

from ..models import Finding, SourceFile
from .common import make_finding

_ADVISORIES = (
    {
        "id": "CVE-2024-35195",
        "ecosystem": "pypi",
        "name": "requests",
        "affected": "<2.32.0",
        "fixed": "2.32.0",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-35195",
    },
    {
        "id": "CVE-2021-23337",
        "ecosystem": "npm",
        "name": "lodash",
        "affected": "<4.17.21",
        "fixed": "4.17.21",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
    },
    {
        "id": "CVE-2021-44228",
        "ecosystem": "maven",
        "name": "org.apache.logging.log4j:log4j-core",
        "affected": ">=2.0-beta9, <2.15.0",
        "fixed": "2.15.0",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
    },
)
_EXACT_NPM = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def _canonical_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    key: list[tuple[int, int | str]] = []
    for part in re.findall(r"\d+|[A-Za-z]+", version.lstrip("v")):
        if part.isdigit():
            key.append((1, int(part)))
        else:
            key.append((0, part.lower()))
    return tuple(key)


def _compare_versions(left: str, right: str) -> int:
    left_key = _version_key(left)
    right_key = _version_key(right)
    if left_key < right_key:
        return -1
    if left_key > right_key:
        return 1
    return 0


def _matches_affected(version: str, affected: str) -> bool:
    for clause in affected.split(","):
        clause = clause.strip()
        match = re.match(r"^(<=|>=|<|>|==)?\s*(.+)$", clause)
        if not match:
            return False
        operator = match.group(1) or "=="
        comparison = _compare_versions(version, match.group(2).strip())
        if operator == "<" and comparison >= 0:
            return False
        if operator == "<=" and comparison > 0:
            return False
        if operator == ">" and comparison <= 0:
            return False
        if operator == ">=" and comparison < 0:
            return False
        if operator == "==" and comparison != 0:
            return False
    return True


def _matching_advisories(ecosystem: str, name: str, version: str) -> list[dict[str, str]]:
    canonical = _canonical_name(name)
    matches = []
    for advisory in _ADVISORIES:
        if advisory["ecosystem"] != ecosystem:
            continue
        if _canonical_name(advisory["name"]) != canonical:
            continue
        if _matches_affected(version, advisory["affected"]):
            matches.append(advisory)
    return matches


def _line_for(source: SourceFile, needle: str) -> int:
    for line_number, line in enumerate(source.lines, start=1):
        if needle in line:
            return line_number
    return 1


def _vulnerable_finding(
    source: SourceFile,
    line_number: int,
    name: str,
    version: str,
    advisory: dict[str, str],
) -> Finding:
    return make_finding(
        "dependency.vulnerable",
        source,
        line_number,
        f"{name}=={version} ({advisory['id']})",
        title=f"Vulnerable dependency: {name} ({advisory['id']})",
        description=(
            f"{name} {version} matches {advisory['id']} in the offline advisory snapshot "
            f"(affected range {advisory['affected']})."
        ),
        remediation=f"Upgrade {name} to {advisory['fixed']} or later and regenerate lockfiles.",
        references=(advisory["url"],),
    )


def _unpinned_finding(source: SourceFile, line_number: int, name: str) -> Finding:
    return make_finding(
        "dependency.unpinned",
        source,
        line_number,
        f"{name} uses a floating or ranged version",
        title=f"Dependency is not exactly pinned: {name}",
        description=f"The dependency {name} uses a floating or ranged version without a lockfile in the same directory.",
    )


def _check_requirements(source: SourceFile, lockfile_present: bool) -> list[Finding]:
    findings: list[Finding] = []
    for line_number, line in enumerate(source.lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)\s*(.*)$", stripped)
        if not match:
            continue
        name = match.group(1).split("[", 1)[0]
        requirement = match.group(2).strip()
        if requirement.startswith("@"):
            continue
        exact = re.match(r"^(?:===|==)\s*([0-9A-Za-z._+-]+)", requirement)
        if exact:
            version = exact.group(1)
            for advisory in _matching_advisories("pypi", name, version):
                findings.append(_vulnerable_finding(source, line_number, name, version, advisory))
        elif not lockfile_present:
            findings.append(_unpinned_finding(source, line_number, name))
    return findings


def _check_package_json(source: SourceFile, lockfile_present: bool) -> list[Finding]:
    try:
        data: Any = json.loads(source.text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    dependencies: dict[str, str] = {}
    for section in ("dependencies", "devDependencies"):
        values = data.get(section)
        if isinstance(values, dict):
            dependencies.update({name: value for name, value in values.items() if isinstance(value, str)})
    findings: list[Finding] = []
    for name, version in dependencies.items():
        line_number = _line_for(source, f'"{name}"')
        if _EXACT_NPM.fullmatch(version):
            for advisory in _matching_advisories("npm", name, version):
                findings.append(_vulnerable_finding(source, line_number, name, version, advisory))
        elif not lockfile_present:
            findings.append(_unpinned_finding(source, line_number, name))
    return findings


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _check_pom_xml(source: SourceFile) -> list[Finding]:
    try:
        root = ET.fromstring(source.text)
    except ET.ParseError:
        return []
    findings: list[Finding] = []
    for element in root.iter():
        if _local_name(element.tag) != "dependency":
            continue
        values: dict[str, str] = {}
        for child in element:
            name = _local_name(child.tag)
            if name in {"groupId", "artifactId", "version"} and child.text:
                values[name] = child.text.strip()
        group = values.get("groupId")
        artifact = values.get("artifactId")
        version = values.get("version")
        if not group or not artifact or not version or version.startswith("${"):
            continue
        if not re.fullmatch(r"[0-9A-Za-z._+-]+", version):
            continue
        name = f"{group}:{artifact}"
        line_number = _line_for(source, artifact)
        for advisory in _matching_advisories("maven", name, version):
            findings.append(_vulnerable_finding(source, line_number, name, version, advisory))
    return findings


def check_dependencies(source: SourceFile, lockfile_present: bool = False) -> list[Finding]:
    name = PurePosixPath(source.relative_path).name
    if name.startswith("requirements") and name.endswith(".txt"):
        return _check_requirements(source, lockfile_present)
    if name == "package.json":
        return _check_package_json(source, lockfile_present)
    if name == "pom.xml":
        return _check_pom_xml(source)
    return []
