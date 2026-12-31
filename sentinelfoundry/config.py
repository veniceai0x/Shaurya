from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "max_file_size": 1_000_000,
    "exclude": [],
}


def _candidate(target: Path) -> Path | None:
    directory = target if target.is_dir() else target.parent
    candidate = directory / ".sentinelfoundry.json"
    return candidate if candidate.is_file() else None


def load_config(config_path: str | None, target: Path) -> dict[str, Any]:
    selected = Path(config_path) if config_path else _candidate(target)
    if selected is None:
        return dict(DEFAULT_CONFIG)
    if not selected.is_file():
        raise ValueError(f"Configuration file does not exist: {selected}")
    try:
        data = json.loads(selected.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON configuration: {selected}: {error}") from error
    if not isinstance(data, dict):
        raise ValueError("Configuration must be a JSON object")
    exclude = data.get("exclude", [])
    if not isinstance(exclude, list) or not all(isinstance(item, str) for item in exclude):
        raise ValueError("Configuration field 'exclude' must be a list of strings")
    max_file_size = data.get("max_file_size", DEFAULT_CONFIG["max_file_size"])
    if isinstance(max_file_size, bool) or not isinstance(max_file_size, int) or max_file_size < 1:
        raise ValueError("Configuration field 'max_file_size' must be a positive integer")
    return {"max_file_size": max_file_size, "exclude": exclude}


def default_config_text() -> str:
    return json.dumps(
        {
            "max_file_size": 1_000_000,
            "exclude": [
                "*.min.js",
                "*.min.css",
                "fixtures/**",
            ],
        },
        indent=2,
    ) + "\n"
