from __future__ import annotations

import os
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath
from typing import Any

from .checks import run_checks
from .models import SEVERITY_RANK, Finding, ScanMetadata, ScanResult, SourceFile

DEFAULT_EXCLUDES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
        ".next",
        ".nuxt",
        ".terraform",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "__pycache__",
        "node_modules",
        "vendor",
        "venv",
        ".venv",
        "env",
        "dist",
        "build",
        "target",
        "coverage",
        "site-packages",
    }
)
LOCKFILES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "Pipfile.lock",
        "uv.lock",
        "go.sum",
        "Cargo.lock",
    }
)


class AuditScanner:
    def __init__(self, config: dict[str, Any] | None = None) -> None:
        config = config or {}
        self.max_file_size = int(config.get("max_file_size", 1_000_000))
        configured_excludes = config.get("exclude", [])
        self.exclude_patterns = tuple(DEFAULT_EXCLUDES) + tuple(configured_excludes)

    def _excluded(self, relative_path: str) -> bool:
        path = PurePosixPath(relative_path)
        parts = relative_path.split("/")
        for pattern in self.exclude_patterns:
            if fnmatch(relative_path, pattern) or fnmatch(path.name, pattern):
                return True
            if any(fnmatch(part, pattern) for part in parts):
                return True
        return False

    def _discover_directory(self, target: Path) -> tuple[list[Path], set[Path]]:
        files: list[Path] = []
        lockfile_directories: set[Path] = set()
        for root, directories, names in os.walk(target):
            root_path = Path(root)
            kept_directories = []
            for directory in directories:
                candidate = root_path / directory
                if candidate.is_symlink():
                    continue
                relative = candidate.relative_to(target).as_posix()
                if not self._excluded(relative):
                    kept_directories.append(directory)
            directories[:] = kept_directories
            if any(name in LOCKFILES for name in names):
                lockfile_directories.add(root_path)
            for name in names:
                path = root_path / name
                if path.is_symlink():
                    continue
                relative = path.relative_to(target).as_posix()
                if not self._excluded(relative):
                    files.append(path)
        return files, lockfile_directories

    def scan(self, target: str | Path) -> ScanResult:
        target_path = Path(target).expanduser().resolve()
        if not target_path.exists():
            raise ValueError(f"Scan target does not exist: {target_path}")
        if target_path.is_file():
            files = [target_path]
            base = target_path.parent
            lockfile_directories = {
                target_path.parent
                for name in LOCKFILES
                if (target_path.parent / name).is_file()
            }
        elif target_path.is_dir():
            base = target_path
            files, lockfile_directories = self._discover_directory(target_path)
        else:
            raise ValueError(f"Scan target is not a file or directory: {target_path}")
        findings: list[Finding] = []
        files_scanned = 0
        bytes_scanned = 0
        skipped_files = 0
        for path in sorted(files, key=lambda item: item.as_posix()):
            relative = path.relative_to(base).as_posix()
            try:
                data = path.read_bytes()
            except OSError:
                skipped_files += 1
                continue
            if len(data) > self.max_file_size or b"\x00" in data:
                skipped_files += 1
                continue
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                skipped_files += 1
                continue
            source = SourceFile(
                path=str(path),
                relative_path=relative,
                text=text,
                lines=tuple(text.splitlines()),
            )
            files_scanned += 1
            bytes_scanned += len(data)
            findings.extend(run_checks(source, path.parent in lockfile_directories))
        unique: dict[str, Finding] = {}
        for finding in findings:
            unique.setdefault(finding.fingerprint, finding)
        ordered = tuple(
            sorted(
                unique.values(),
                key=lambda finding: (
                    SEVERITY_RANK[finding.rule.severity],
                    finding.file,
                    finding.line,
                    finding.rule.id,
                ),
            )
        )
        metadata = ScanMetadata(
            target=str(target_path),
            files_scanned=files_scanned,
            bytes_scanned=bytes_scanned,
            skipped_files=skipped_files,
        )
        return ScanResult(findings=ordered, metadata=metadata)
