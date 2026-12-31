from __future__ import annotations

from collections.abc import Iterable

from ..models import Finding, SourceFile
from ..redaction import redact_text
from ..rules import RULES


def make_finding(
    rule_id: str,
    source: SourceFile,
    line_number: int,
    evidence: str | None = None,
    *,
    title: str | None = None,
    description: str | None = None,
    remediation: str | None = None,
    references: Iterable[str] = (),
) -> Finding:
    line_number = max(1, min(line_number, max(1, len(source.lines))))
    if evidence is None:
        evidence = source.lines[line_number - 1] if source.lines else ""
    evidence = redact_text(evidence.strip())[:240]
    return Finding(
        rule=RULES[rule_id],
        file=source.relative_path,
        line=line_number,
        evidence=evidence,
        title=title,
        description=description,
        remediation=remediation,
        references=tuple(references),
    )
