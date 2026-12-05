"""Calibration tests running deterministic labeled fixtures to track false positives and false negatives."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from skill_scanner.pipeline import scan_target

_CORPUS_DIR = Path(__file__).resolve().parent / "fixtures" / "corpus"


class TestCalibrationCorpus(unittest.TestCase):
    def test_labeled_corpus_matches_expected_verdicts_and_rules(self) -> None:
        manifest_path = _CORPUS_DIR / "manifest.json"
        self.assertTrue(manifest_path.is_file(), "Corpus manifest.json must exist")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        fixtures = manifest.get("fixtures", [])
        self.assertGreaterEqual(len(fixtures), 10)

        for item in fixtures:
            name = item["name"]
            fixture_dir = _CORPUS_DIR / name
            with self.subTest(fixture=name):
                self.assertTrue(fixture_dir.is_dir(), f"Missing fixture dir: {fixture_dir}")
                report = scan_target(str(fixture_dir), write_receipt_file=False, strict=False)
                observed_rules = {f.rule_id for f in report.findings}

                self.assertEqual(
                    str(report.verdict),
                    item["expected_verdict"],
                    f"{name}: expected {item['expected_verdict']}, got {report.verdict} ({observed_rules})",
                )
                self.assertGreaterEqual(report.score, item["min_score"], name)
                self.assertLessEqual(report.score, item["max_score"], name)

                for required in item.get("required_rules", []):
                    self.assertIn(
                        required,
                        observed_rules,
                        f"{name}: missing required rule {required} in {observed_rules}",
                    )
                for forbidden in item.get("forbidden_rules", []):
                    self.assertNotIn(
                        forbidden,
                        observed_rules,
                        f"{name}: false positive rule {forbidden} fired in {observed_rules}",
                    )

                strict_report = scan_target(str(fixture_dir), write_receipt_file=False, strict=True)
                self.assertEqual(
                    str(strict_report.verdict),
                    item["expected_strict_verdict"],
                    f"{name} (strict): expected {item['expected_strict_verdict']}, got {strict_report.verdict}",
                )


if __name__ == "__main__":
    unittest.main()
