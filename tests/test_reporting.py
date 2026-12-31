from __future__ import annotations

import json
import unittest

from sentinelfoundry.reporting import (
    build_report,
    load_baseline,
    render_html,
    render_markdown,
    render_sarif,
    save_baseline,
)
from tests.helpers import scan_files


class ReportingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.result = scan_files({"app.py": "DEBUG = True <script>alert(1)</script>\n"})
        self.report = build_report(self.result)

    def test_json_report_shape(self) -> None:
        encoded = json.dumps(self.report)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["tool"]["name"], "SentinelFoundry")
        self.assertEqual(decoded["summary"]["total_findings"], 1)
        self.assertEqual(decoded["findings"][0]["rule_id"], "source.debug_enabled")

    def test_markdown_and_html_reports(self) -> None:
        markdown = render_markdown(self.report)
        html = render_html(self.report)
        self.assertIn("source.debug_enabled", markdown)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)

    def test_sarif_report(self) -> None:
        sarif = json.loads(render_sarif(self.report))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "SentinelFoundry")
        self.assertEqual(run["results"][0]["level"], "warning")

    def test_baseline_round_trip(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "baseline.json"
            save_baseline(path, self.result.findings)
            self.assertEqual(load_baseline(path), {finding.fingerprint for finding in self.result.findings})


if __name__ == "__main__":
    unittest.main()
