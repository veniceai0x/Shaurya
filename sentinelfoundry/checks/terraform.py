from __future__ import annotations

import re
from pathlib import PurePosixPath

from ..models import Finding, SourceFile
from .common import make_finding

_DATABASE_PORTS = {25, 53, 1433, 1521, 3306, 5432, 6379, 9200, 27017}


def _ingress_blocks(text: str) -> list[tuple[int, str]]:
    blocks: list[tuple[int, str]] = []
    for match in re.finditer(r"\bingress\s*\{", text):
        depth = 1
        index = match.end()
        while index < len(text) and depth:
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
            index += 1
        if depth == 0:
            line_number = text.count("\n", 0, match.start()) + 1
            blocks.append((line_number, text[match.start() : index]))
    return blocks


def _port_range(block: str) -> tuple[int, int] | None:
    from_match = re.search(r"\bfrom_port\s*=\s*(\d+)", block)
    to_match = re.search(r"\bto_port\s*=\s*(\d+)", block)
    if not from_match or not to_match:
        return None
    start = int(from_match.group(1))
    end = int(to_match.group(1))
    return (start, end) if start <= end else (end, start)


def _world_open(block: str) -> bool:
    return "0.0.0.0/0" in block or "::/0" in block


def _evidence_line(source: SourceFile, block: str, fallback: int) -> tuple[int, str]:
    for offset, line in enumerate(block.splitlines()):
        if "0.0.0.0/0" in line or "::/0" in line:
            return fallback + offset, line
    return fallback, block.splitlines()[0] if block.splitlines() else "ingress"


def check_terraform(source: SourceFile) -> list[Finding]:
    if PurePosixPath(source.relative_path).suffix != ".tf":
        return []
    findings: list[Finding] = []
    for line_number, line in enumerate(source.lines, start=1):
        if re.search(r"(?i)\bacl\s*=\s*[\"']public-read(?:-write)?[\"']", line):
            findings.append(make_finding("iac.public_s3_acl", source, line_number))
    for block_line, block in _ingress_blocks(source.text):
        if not _world_open(block):
            continue
        port_range = _port_range(block)
        if port_range is None:
            continue
        start, end = port_range
        line_number, evidence = _evidence_line(source, block, block_line)
        if start <= 22 <= end:
            findings.append(make_finding("iac.unrestricted_ssh", source, line_number, evidence))
        if any(start <= port <= end for port in _DATABASE_PORTS):
            findings.append(make_finding("iac.unrestricted_database", source, line_number, evidence))
    return findings
