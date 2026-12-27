import csv
import tempfile
import unittest
from pathlib import Path

from kevlar.export import export_to_csv


class TestExport(unittest.TestCase):

    def test_exports_matches_to_csv(self):
        matches = [
            {
                "software": "TestApp",
                "installed_version": "1.5",
                "cve_id": "CVE-2026-1234",
                "cvss_score": 9.8,
                "severity": "Critical",
                "known_exploited": True,
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "reports" / "results.csv"

            result = export_to_csv(matches, output_path)

            self.assertTrue(result.exists())

            with result.open(
                encoding="utf-8-sig",
                newline="",
            ) as csv_file:
                rows = list(csv.DictReader(csv_file))

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["software"], "TestApp")
            self.assertEqual(rows[0]["severity"], "Critical")

    def test_empty_matches_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "results.csv"

            with self.assertRaises(ValueError):
                export_to_csv([], output_path)


if __name__ == "__main__":
    unittest.main()