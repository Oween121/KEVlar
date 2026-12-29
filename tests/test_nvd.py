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
        mock_response.__enter__.return_value = mock_response
        mock_response.read.return_value = (
            b'{"totalResults": 1, "vulnerabilities": '
            b'[{"cve": {"id": "CVE-2025-1234"}}]}'
        )

        mock_urlopen.return_value = mock_response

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

    @patch("kevlar.nvd.urllib.request.urlopen")
    def test_fetches_multiple_pages(self, mock_urlopen):
        first_response = MagicMock()
        first_response.__enter__.return_value = first_response
        first_response.read.return_value = (
            b'{"totalResults": 2, "vulnerabilities": '
            b'[{"cve": {"id": "CVE-2025-1111"}}]}'
        )

        second_response = MagicMock()
        second_response.__enter__.return_value = second_response
        second_response.read.return_value = (
            b'{"totalResults": 2, "vulnerabilities": '
            b'[{"cve": {"id": "CVE-2025-2222"}}]}'
        )

        mock_urlopen.side_effect = [
            first_response,
            second_response,
        ]

        results = get_cves("7-Zip", 1)

        self.assertEqual(len(results), 2)
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(
            [item["cve"]["id"] for item in results],
            ["CVE-2025-1111", "CVE-2025-2222"],
        )

    @patch("kevlar.nvd.urllib.request.urlopen")
    def test_fetches_only_available_results(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.__enter__.return_value = mock_response
        mock_response.read.return_value = (
            b'{"totalResults": 1, "vulnerabilities": '
            b'[{"cve": {"id": "CVE-2025-3333"}}]}'
        )

        mock_urlopen.return_value = mock_response

        results = get_cves("7-Zip", 10)

        self.assertEqual(len(results), 1)
        self.assertEqual(mock_urlopen.call_count, 1)

    @patch("kevlar.nvd.time.sleep")
    @patch("kevlar.nvd.urllib.request.urlopen")
    def test_retries_after_rate_limit(
        self,
        mock_urlopen,
        mock_sleep,
    ):
        from urllib.error import HTTPError

        mock_response = MagicMock()
        mock_response.__enter__.return_value = mock_response
        mock_response.read.return_value = (
            b'{"totalResults": 1, "vulnerabilities": '
            b'[{"cve": {"id": "CVE-2025-1234"}}]}'
        )

        mock_urlopen.side_effect = [
            HTTPError(
                "https://example.com",
                429,
                "Too Many Requests",
                {},
                None,
            ),
            mock_response,
        ]

        results = get_cves("7-Zip", 10)

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["cve"]["id"],
            "CVE-2025-1234",
        )
        self.assertEqual(mock_urlopen.call_count, 2)
        mock_sleep.assert_called_once_with(2)


if __name__ == "__main__":
    unittest.main()