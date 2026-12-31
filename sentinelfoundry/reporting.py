from __future__ import annotations

import json
from html import escape
from pathlib import Path
from typing import Any

from . import __version__
from .models import SEVERITIES, Finding, ScanResult


def build_report(result: ScanResult) -> dict[str, Any]:
    severity_counts = {severity: 0 for severity in SEVERITIES}
    category_counts: dict[str, int] = {}
    for finding in result.findings:
        severity_counts[finding.rule.severity] += 1
        category_counts[finding.rule.category] = category_counts.get(finding.rule.category, 0) + 1
    return {
        "schema_version": "1.0",
        "tool": {"name": "SentinelFoundry", "version": __version__},
        "target": result.metadata.target,
        "summary": {
            "files_scanned": result.metadata.files_scanned,
            "bytes_scanned": result.metadata.bytes_scanned,
            "skipped_files": result.metadata.skipped_files,
            "suppressed_findings": result.metadata.suppressed_findings,
            "total_findings": len(result.findings),
            "severity_counts": severity_counts,
            "category_counts": category_counts,
        },
        "findings": [finding.to_dict() for finding in result.findings],
    }


def render_console(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"SentinelFoundry {report['tool']['version']}",
        f"Target: {report['target']}",
        f"Files scanned: {summary['files_scanned']} | Findings: {summary['total_findings']}",
    ]
    if not report["findings"]:
        lines.append("No findings.")
    for finding in report["findings"]:
        lines.extend(
            [
                "",
                f"[{finding['severity'].upper()}] {finding['rule_id']} {finding['file']}:{finding['line']}",
                f"  {finding['title']}",
                f"  Evidence: {finding['evidence']}",
            ]
        )
    counts = summary["severity_counts"]
    lines.extend(
        [
            "",
            "Severity summary: "
            + " | ".join(f"{severity}: {counts[severity]}" for severity in SEVERITIES),
        ]
    )
    return "\n".join(lines) + "\n"


def _markdown_text(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# SentinelFoundry Security Audit",
        "",
        f"Target: `{report['target']}`",
        "",
        f"Scanned **{summary['files_scanned']}** files and found **{summary['total_findings']}** findings.",
        "",
        "| Critical | High | Medium | Low | Info |",
        "| ---: | ---: | ---: | ---: | ---: |",
        "| "
        + " | ".join(str(summary["severity_counts"][severity]) for severity in SEVERITIES)
        + " |",
        "",
    ]
    if not report["findings"]:
        lines.append("No findings.")
    for finding in report["findings"]:
        lines.extend(
            [
                f"## [{finding['severity'].upper()}] {finding['title']}",
                "",
                f"- **Rule:** `{finding['rule_id']}`",
                f"- **Location:** `{finding['file']}:{finding['line']}`",
                f"- **Confidence:** {finding['confidence']}",
                f"- **Category:** {finding['category']}",
                "",
                finding["description"],
                "",
                "**Evidence**",
                "",
                "```text",
                finding["evidence"],
                "```",
                "",
                f"**Remediation:** {finding['remediation']}",
            ]
        )
        if finding["references"]:
            lines.extend(["", "**References:**"])
            lines.extend(f"- {reference}" for reference in finding["references"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def render_sarif(report: dict[str, Any]) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for finding in report["findings"]:
        rule_id = finding["rule_id"]
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": finding["title"]},
                "help": {"text": finding["remediation"]},
                "properties": {
                    "category": finding["category"],
                    "severity": finding["severity"],
                    "confidence": finding["confidence"],
                },
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(finding["severity"]),
                "message": {"text": finding["description"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding["file"]},
                            "region": {"startLine": finding["line"]},
                        }
                    }
                ],
                "partialFingerprints": {"sentinelFoundry/v1": finding["fingerprint"]},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SentinelFoundry",
                        "version": report["tool"]["version"],
                        "informationUri": "https://github.com/veniceai0x/Shaurya",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render_html(report: dict[str, Any]) -> str:
    summary = report["summary"]
    rows = []
    for finding in report["findings"]:
        rows.append(
            "<article class='finding'>"
            f"<div class='badge {escape(finding['severity'])}'>{escape(finding['severity'].upper())}</div>"
            f"<h2>{escape(finding['title'])}</h2>"
            f"<p class='location'>{escape(finding['file'])}:{finding['line']} · {escape(finding['rule_id'])}</p>"
            f"<p>{escape(finding['description'])}</p>"
            f"<details><summary>Evidence and remediation</summary>"
            f"<pre>{escape(finding['evidence'])}</pre>"
            f"<p><strong>Remediation:</strong> {escape(finding['remediation'])}</p>"
            "</details></article>"
        )
    if not rows:
        rows.append("<p class='empty'>No findings.</p>")
    counts = "".join(
        f"<div class='count {severity}'><strong>{summary['severity_counts'][severity]}</strong><span>{severity}</span></div>"
        for severity in SEVERITIES
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelFoundry Security Audit</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 1100px; padding: 0 1rem; color: #172033; }}
header {{ border-bottom: 1px solid #d9e0ea; margin-bottom: 1.5rem; }}
.counts {{ display: flex; gap: .75rem; flex-wrap: wrap; }}
.count {{ border: 1px solid #d9e0ea; border-radius: .5rem; padding: .75rem 1rem; min-width: 5rem; text-align: center; }}
.count span {{ display: block; text-transform: capitalize; }}
.finding {{ border: 1px solid #d9e0ea; border-radius: .6rem; padding: 1rem; margin: 1rem 0; }}
.finding h2 {{ margin: .5rem 0; font-size: 1.1rem; }}
.badge {{ display: inline-block; border-radius: 1rem; padding: .2rem .6rem; font-size: .75rem; font-weight: 700; }}
.critical, .high {{ background: #fee2e2; color: #991b1b; }}
.medium {{ background: #fef3c7; color: #92400e; }}
.low, .info {{ background: #dbeafe; color: #1e40af; }}
.location {{ color: #526077; font-family: monospace; }}
pre {{ background: #f3f4f6; padding: .75rem; overflow: auto; white-space: pre-wrap; }}
.empty {{ padding: 2rem; text-align: center; }}
</style>
</head>
<body>
<header><h1>SentinelFoundry Security Audit</h1><p>Target: {escape(report['target'])}</p></header>
<p>Scanned {summary['files_scanned']} files. Total findings: {summary['total_findings']}.</p>
<div class="counts">{counts}</div>
{''.join(rows)}
</body>
</html>
"""


def render_report(report_format: str, report: dict[str, Any]) -> str:
    if report_format == "console":
        return render_console(report)
    if report_format == "json":
        return json.dumps(report, indent=2) + "\n"
    if report_format == "markdown":
        return render_markdown(report)
    if report_format == "sarif":
        return render_sarif(report)
    if report_format == "html":
        return render_html(report)
    raise ValueError(f"Unsupported report format: {report_format}")


def load_baseline(path: str | Path) -> set[str]:
    baseline_path = Path(path)
    if not baseline_path.is_file():
        raise ValueError(f"Baseline file does not exist: {baseline_path}")
    try:
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid baseline JSON: {error}") from error
    if isinstance(data, dict):
        fingerprints = data.get("fingerprints", [])
    elif isinstance(data, list):
        fingerprints = data
    else:
        raise ValueError("Baseline must be a JSON object or list")
    if not isinstance(fingerprints, list) or not all(isinstance(item, str) for item in fingerprints):
        raise ValueError("Baseline fingerprints must be a list of strings")
    return set(fingerprints)


def save_baseline(path: str | Path, findings: tuple[Finding, ...]) -> None:
    payload = {
        "schema_version": 1,
        "fingerprints": sorted({finding.fingerprint for finding in findings}),
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
