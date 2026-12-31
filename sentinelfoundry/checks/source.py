from __future__ import annotations

import re

from ..models import Finding, SourceFile
from .common import make_finding

_PATTERNS = (
    (
        "source.debug_enabled",
        (
            re.compile(r"\bDEBUG\s*=\s*True\b"),
            re.compile(r"\bdebug\s*=\s*True\b"),
            re.compile(r"(?i)\bdebug[\"']?\s*:\s*true\b"),
        ),
    ),
    (
        "source.tls_verification_disabled",
        (
            re.compile(r"\bverify\s*=\s*False\b"),
            re.compile(r"\bCERT_NONE\b"),
            re.compile(r"\bcheck_hostname\s*=\s*False\b"),
            re.compile(r"(?i)\bInsecureSkipVerify[\"']?\s*:\s*true\b"),
            re.compile(r"(?i)\brejectUnauthorized[\"']?\s*:\s*false\b"),
            re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0"),
        ),
    ),
    (
        "source.weak_cryptographic_hash",
        (
            re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
            re.compile(r"\bMessageDigest\.getInstance\(\s*[\"'](?:MD5|SHA-?1)[\"']"),
            re.compile(r"\bCrypto\.Hash\.(?:MD5|SHA1)\b"),
        ),
    ),
    (
        "source.wildcard_cors",
        (
            re.compile(r"(?i)Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']?\*"),
        ),
    ),
)


def check_source(source: SourceFile) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for line_number, line in enumerate(source.lines, start=1):
        for rule_id, patterns in _PATTERNS:
            if (rule_id, line_number) in seen:
                continue
            if any(pattern.search(line) for pattern in patterns):
                findings.append(make_finding(rule_id, source, line_number))
                seen.add((rule_id, line_number))
    return findings
