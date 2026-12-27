import unittest
from unittest.mock import patch, MagicMock

from kevlar.nvd import get_cves


class TestNVD(unittest.TestCase):

    def test_empty_keyword_is_rejected(self):
        with self.assertRaises(ValueError):
            get_cves("")

    def test_invalid_results_per_page_is_rejected(self):
        with self.assertRaises(ValueError):
            get_cves("7-Zip", 0)

    @patch("kevlar.nvd.urllib.request.urlopen")
    def test_returns_cve_results(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.read.return_value = (
            b'{"vulnerabilities": [{"cve": {"id": "CVE-2025-1234"}}]}'
        )

        mock_urlopen.return_value.__enter__.return_value = mock_response

        results = get_cves("7-Zip", 5)

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["cve"]["id"],
            "CVE-2025-1234",
        )

    @patch("kevlar.nvd.urllib.request.urlopen")
    def test_handles_network_error(self, mock_urlopen):
        from urllib.error import URLError

        mock_urlopen.side_effect = URLError("Connection failed")

        with self.assertRaises(RuntimeError):
            get_cves("7-Zip")


if __name__ == "__main__":
    unittest.main()