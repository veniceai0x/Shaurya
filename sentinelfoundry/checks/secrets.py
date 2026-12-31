from __future__ import annotations

from ..models import Finding, SourceFile
from ..redaction import GENERIC_QUOTED, GENERIC_UNQUOTED, SPECIFIC_PATTERNS
from .common import make_finding

_PLACEHOLDERS = {
    "password",
    "password123",
    "changeme",
    "change_me",
    "secret",
    "secret123",
    "example",
    "sample",
    "dummy",
    "test",
    "testing",
    "redacted",
    "null",
    "none",
    "true",
    "false",
}
_PLACEHOLDER_MARKERS = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "redacted",
    "changeme",
    "change_me",
    "your_",
    "your-",
    "xxxx",
)
_CODE_MARKERS = ("os.environ", "process.env", "os.getenv", "process.env")


def _is_placeholder(value: str, quoted: bool) -> bool:
    normalized = value.strip().lower()
    if len(normalized) < 12 or normalized in _PLACEHOLDERS:
        return True
    if any(marker in normalized for marker in _PLACEHOLDER_MARKERS):
        return True
    if any(marker in normalized for marker in _CODE_MARKERS):
        return True
    if normalized.startswith(("<", "{{", "${", "env(", "http://", "https://", "/", "./", "../")):
        return True
    if not quoted and (any(character in normalized for character in "()[]{}") or "$" in normalized):
        return True
    return not any(character.isalnum() for character in normalized)


def check_secrets(source: SourceFile) -> list[Finding]:
    findings: list[Finding] = []
    for line_number, line in enumerate(source.lines, start=1):
        matched_specific = False
        for rule_id, pattern in SPECIFIC_PATTERNS:
            for _ in pattern.finditer(line):
                matched_specific = True
                findings.append(make_finding(rule_id, source, line_number, line))
        if matched_specific:
            continue
        for pattern, quoted in ((GENERIC_QUOTED, True), (GENERIC_UNQUOTED, False)):
            for match in pattern.finditer(line):
                if _is_placeholder(match.group("value"), quoted):
                    continue
                findings.append(
                    make_finding("secret.generic_credential", source, line_number, line)
                )
    return findings
