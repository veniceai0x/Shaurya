from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {severity: rank for rank, severity in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    confidence: str
    description: str
    remediation: str
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceFile:
    path: str
    relative_path: str
    text: str
    lines: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    rule: Rule
    file: str
    line: int
    evidence: str
    title: str | None = None
    description: str | None = None
    remediation: str | None = None
    references: tuple[str, ...] = ()

    @property
    def rule_id(self) -> str:
        return self.rule.id

    @property
    def fingerprint(self) -> str:
        title = self.title or self.rule.title
        normalized_evidence = " ".join(self.evidence.split())
        payload = "\0".join((self.rule.id, self.file, title, normalized_evidence))
        return sha256(payload.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule.id,
            "title": self.title or self.rule.title,
            "severity": self.rule.severity,
            "confidence": self.rule.confidence,
            "category": self.rule.category,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
            "description": self.description or self.rule.description,
            "remediation": self.remediation or self.rule.remediation,
            "references": list(self.references or self.rule.references),
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True)
class ScanMetadata:
    target: str
    files_scanned: int
    bytes_scanned: int
    skipped_files: int
    suppressed_findings: int = 0


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...]
    metadata: ScanMetadata
