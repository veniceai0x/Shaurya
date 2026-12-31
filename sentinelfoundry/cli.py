from __future__ import annotations

import argparse
import sys
from dataclasses import replace
from pathlib import Path

from . import __version__
from .config import default_config_text, load_config
from .models import SEVERITIES, SEVERITY_RANK, ScanResult
from .reporting import (
    build_report,
    load_baseline,
    render_report,
    save_baseline,
)
from .rules import RULE_LIST
from .scanner import AuditScanner


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelfoundry",
        description="Local-first defensive security audits with evidence-backed findings.",
    )
    parser.add_argument("--version", action="version", version=f"SentinelFoundry {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="Scan a file or directory")
    scan.add_argument("target", help="File or directory to scan")
    scan.add_argument("-o", "--output", help="Write the report to a file")
    scan.add_argument(
        "-f",
        "--format",
        choices=("console", "json", "markdown", "sarif", "html"),
        default="console",
        help="Report format",
    )
    scan.add_argument("--config", help="Path to .sentinelfoundry.json")
    scan.add_argument("--baseline", help="Suppress findings listed in a baseline file")
    scan.add_argument("--update-baseline", help="Write all current finding fingerprints to a baseline file")
    scan.add_argument(
        "--fail-on",
        choices=SEVERITIES + ("never",),
        default="never",
        help="Return exit code 1 when findings meet this severity",
    )
    scan.add_argument("--quiet", action="store_true", help="Do not print the report to stdout")
    init = subparsers.add_parser("init", help="Create a default configuration file")
    init.add_argument("path", nargs="?", default=".", help="Directory for .sentinelfoundry.json")
    init.add_argument("--force", action="store_true", help="Overwrite an existing configuration")
    subparsers.add_parser("rules", help="List available audit rules")
    return parser


def _scan(args: argparse.Namespace) -> int:
    target = Path(args.target)
    config = load_config(args.config, target)
    result = AuditScanner(config).scan(target)
    if args.update_baseline:
        save_baseline(args.update_baseline, result.findings)
    suppressed = 0
    if args.baseline:
        fingerprints = load_baseline(args.baseline)
        retained = tuple(finding for finding in result.findings if finding.fingerprint not in fingerprints)
        suppressed = len(result.findings) - len(retained)
        result = ScanResult(
            findings=retained,
            metadata=replace(result.metadata, suppressed_findings=suppressed),
        )
    report = build_report(result)
    rendered = render_report(args.format, report)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        if not args.quiet:
            print(f"Report written to {args.output}", file=sys.stderr)
    elif not args.quiet:
        sys.stdout.write(rendered)
    if args.fail_on != "never":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[finding.rule.severity] <= threshold for finding in result.findings):
            return 1
    return 0


def _init(args: argparse.Namespace) -> int:
    directory = Path(args.path)
    if not directory.is_dir():
        raise ValueError(f"Initialization directory does not exist: {directory}")
    destination = directory / ".sentinelfoundry.json"
    if destination.exists() and not args.force:
        raise ValueError(f"Configuration already exists: {destination}")
    destination.write_text(default_config_text(), encoding="utf-8")
    print(f"Created {destination}")
    return 0


def _rules() -> int:
    for rule in RULE_LIST:
        print(f"{rule.severity.upper():8} {rule.id:38} {rule.title}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "scan":
            return _scan(args)
        if args.command == "init":
            return _init(args)
        if args.command == "rules":
            return _rules()
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 2
