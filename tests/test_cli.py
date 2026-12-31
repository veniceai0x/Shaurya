from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from sentinelfoundry.cli import main


class CliTests(unittest.TestCase):
    def test_scan_json_and_fail_on(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "app.py").write_text("DEBUG = True\n", encoding="utf-8")
            output = root / "report.json"
            exit_code = main(
                [
                    "scan",
                    str(root),
                    "--format",
                    "json",
                    "--output",
                    str(output),
                    "--fail-on",
                    "medium",
                    "--quiet",
                ]
            )
            self.assertEqual(exit_code, 1)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total_findings"], 1)
            quiet_exit = main(
                [
                    "scan",
                    str(root / "app.py"),
                    "--format",
                    "json",
                    "--output",
                    str(root / "second.json"),
                    "--fail-on",
                    "high",
                    "--quiet",
                ]
            )
            self.assertEqual(quiet_exit, 0)

    def test_baseline_suppresses_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "app.py").write_text("DEBUG = True\n", encoding="utf-8")
            baseline = root / "baseline.json"
            first_report = root / "first.json"
            second_report = root / "second.json"
            self.assertEqual(
                main(
                    [
                        "scan",
                        str(root / "app.py"),
                        "--format",
                        "json",
                        "--output",
                        str(first_report),
                        "--update-baseline",
                        str(baseline),
                        "--quiet",
                    ]
                ),
                0,
            )
            self.assertEqual(
                main(
                    [
                        "scan",
                        str(root / "app.py"),
                        "--format",
                        "json",
                        "--output",
                        str(second_report),
                        "--baseline",
                        str(baseline),
                        "--quiet",
                    ]
                ),
                0,
            )
            report = json.loads(second_report.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total_findings"], 0)
            self.assertEqual(report["summary"]["suppressed_findings"], 1)

    def test_init_creates_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["init", str(root)]), 0)
                self.assertTrue((root / ".sentinelfoundry.json").is_file())
                self.assertEqual(main(["init", str(root)]), 2)


if __name__ == "__main__":
    unittest.main()
