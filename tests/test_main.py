import unittest
from unittest.mock import patch

from kevlar.main import main


class TestMain(unittest.TestCase):

    @patch("sys.argv", ["kevlar", "--help"])
    def test_help_flag(self):
        with self.assertRaises(SystemExit) as result:
            main()

        self.assertEqual(result.exception.code, 0)

    @patch("sys.argv", ["kevlar", "--version"])
    def test_version_flag(self):
        with self.assertRaises(SystemExit) as result:
            main()

        self.assertEqual(result.exception.code, 0)

    @patch("sys.argv", ["kevlar"])
    def test_missing_software_argument(self):
        with self.assertRaises(SystemExit) as result:
            main()

        self.assertEqual(result.exception.code, 2)

    @patch("kevlar.main.get_installed_software")
    @patch("sys.argv", ["kevlar", "--software", "MissingApp"])
    def test_software_not_found(self, mock_inventory):
        mock_inventory.return_value = []

        result = main()

        self.assertEqual(result, 1)

    @patch("kevlar.main.export_to_csv")
    @patch("kevlar.main.match_cves")
    @patch("kevlar.main.get_kev_vulnerabilities")
    @patch("kevlar.main.get_cves")
    @patch("kevlar.main.get_installed_software")
    @patch("kevlar.main.check_reports_directory")
    @patch("kevlar.main.check_python_version")
    @patch("kevlar.main.check_operating_system")
    @patch("sys.argv", ["kevlar", "--software", "TestApp"])
    def test_successful_scan(
        self,
        mock_os,
        mock_python,
        mock_reports,
        mock_inventory,
        mock_nvd,
        mock_cisa,
        mock_matching,
        mock_export,
    ):
        mock_inventory.return_value = [
            {"name": "TestApp", "version": "1.0"}
        ]
        mock_nvd.return_value = [{"cve": {"id": "CVE-2026-1234"}}]
        mock_cisa.return_value = []
        mock_matching.return_value = [
            {
                "software": "TestApp",
                "installed_version": "1.0",
                "cve_id": "CVE-2026-1234",
                "cvss_score": 9.8,
                "severity": "Critical",
                "known_exploited": False,
            }
        ]
        mock_export.return_value = "reports/results.csv"

        result = main()

        self.assertEqual(result, 0)
        mock_export.assert_called_once()


if __name__ == "__main__":
    unittest.main()