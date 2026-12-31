from __future__ import annotations

import re
from pathlib import PurePosixPath

from ..models import Finding, SourceFile
from .common import make_finding
from .containers import image_is_mutable

_IMAGE = re.compile(r"(?i)^\s*(?:-\s*)?image\s*:\s*[\"']?([^\s\"'#]+)")


def _looks_like_kubernetes(source: SourceFile) -> bool:
    if PurePosixPath(source.relative_path).suffix not in {".yaml", ".yml"}:
        return False
    has_api_version = any(re.match(r"^\s*apiVersion\s*:", line) for line in source.lines)
    has_kind = any(re.match(r"^\s*kind\s*:", line) for line in source.lines)
    return has_api_version and has_kind


def check_kubernetes(source: SourceFile) -> list[Finding]:
    if not _looks_like_kubernetes(source):
        return []
    findings: list[Finding] = []
    for index, line in enumerate(source.lines):
        line_number = index + 1
        if re.search(r"(?i)\bprivileged\s*:\s*true\b", line):
            findings.append(make_finding("kubernetes.privileged_container", source, line_number))
        if re.search(r"(?i)\brunAsNonRoot\s*:\s*false\b", line):
            findings.append(make_finding("kubernetes.root_allowed", source, line_number))
        image_match = _IMAGE.match(line)
        if image_match and image_is_mutable(image_match.group(1)):
            findings.append(make_finding("kubernetes.latest_tag", source, line_number))
        if re.search(r"(?i)\bhostPath\s*:", line):
            path_line_number = line_number
            path_value = ""
            for following_line_number, following in enumerate(
                source.lines[index + 1 : index + 9], start=index + 2
            ):
                path_match = re.match(r"^\s*path\s*:\s*[\"']?([^\"'\s#]+)", following)
                if path_match:
                    path_value = path_match.group(1)
                    path_line_number = following_line_number
                    break
            if "docker.sock" in path_value:
                findings.append(make_finding("kubernetes.docker_socket", source, path_line_number))
            else:
                findings.append(make_finding("kubernetes.host_path", source, line_number))
    return findings
