"""Unit tests for ExposureWatch baseline diffing and local file exposure checks."""

import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC_DIR))

from baseline import diff_findings  # noqa: E402
from checks import check_repo_exposed_files  # noqa: E402
from exposure_watch import render_markdown_report  # noqa: E402


class TestExposureWatch(unittest.TestCase):
    """Verify baseline diffing, secret-file detection, and report rendering."""

    def test_diff_findings_identifies_new_unchanged_and_resolved(self) -> None:
        baseline = [
            {"id": "f-1", "category": "Headers", "target": "https://a.test", "severity": "Low", "summary": "Missing CSP"},
            {"id": "f-2", "category": "TLS", "target": "a.test", "severity": "Medium", "summary": "Expiring"},
        ]
        current = [
            {"id": "f-1", "category": "Headers", "target": "https://a.test", "severity": "Low", "summary": "Missing CSP"},
            {"id": "f-3", "category": "Exposed File", "target": ".", "severity": "High", "summary": ".env present"},
        ]
        new_f, unchanged_f, resolved_f = diff_findings(current, baseline)
        self.assertEqual([f["id"] for f in new_f], ["f-3"])
        self.assertEqual([f["id"] for f in unchanged_f], ["f-1"])
        self.assertEqual([f["id"] for f in resolved_f], ["f-2"])

    def test_repo_check_detects_env_and_key_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / ".env").write_text("SECRET=demo\n", encoding="utf-8")
            (tmp_path / "safe.py").write_text("print('ok')\n", encoding="utf-8")
            findings = check_repo_exposed_files(tmp_path)
            ids = [f["id"] for f in findings]
            self.assertIn("exposed-file:.env", ids)

    def test_render_markdown_report_contains_sections(self) -> None:
        md = render_markdown_report(
            new_findings=[{"id": "f-3", "category": "Exposed File", "target": ".", "severity": "High", "summary": ".env present"}],
            unchanged_findings=[],
            resolved_findings=[],
        )
        self.assertIn("## New Exposures (Action Required)", md)
        self.assertIn(".env present", md)


if __name__ == "__main__":
    unittest.main(verbosity=2)
