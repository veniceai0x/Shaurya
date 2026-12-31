from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from sentinelfoundry.models import ScanResult
from sentinelfoundry.scanner import AuditScanner


def scan_files(files: dict[str, str | bytes], config: dict[str, Any] | None = None) -> ScanResult:
    with TemporaryDirectory() as temporary_directory:
        root = Path(temporary_directory)
        for relative_path, content in files.items():
            path = root / relative_path
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content, encoding="utf-8")
        return AuditScanner(config).scan(root)


def rule_ids(result: ScanResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}
