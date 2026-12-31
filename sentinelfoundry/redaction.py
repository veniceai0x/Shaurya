from __future__ import annotations

import re

SPECIFIC_PATTERNS = (
    (
        "secret.private_key",
        re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----"),
    ),
    (
        "secret.aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "secret.github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
    ),
    (
        "secret.slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,72}\b"),
    ),
    (
        "secret.stripe_live_key",
        re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,99}\b"),
    ),
)

_CREDENTIAL_NAME = r"(?:api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|secret[_-]?key)"
GENERIC_QUOTED = re.compile(
    rf"(?i)\b{_CREDENTIAL_NAME}\b\s*[:=]\s*[\"'](?P<value>[^\"'\r\n]{{8,200}})[\"']"
)
GENERIC_UNQUOTED = re.compile(
    rf"(?i)\b{_CREDENTIAL_NAME}\b\s*[:=]\s*(?P<value>[^\s#;,\"']{{8,200}})"
)


def _merged_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def redact_text(text: str) -> str:
    spans: list[tuple[int, int]] = []
    for _, pattern in SPECIFIC_PATTERNS:
        spans.extend(match.span() for match in pattern.finditer(text))
    for pattern in (GENERIC_QUOTED, GENERIC_UNQUOTED):
        spans.extend(match.span("value") for match in pattern.finditer(text))
    redacted = text
    for start, end in reversed(_merged_spans(spans)):
        redacted = f"{redacted[:start]}[REDACTED]{redacted[end:]}"
    return redacted
