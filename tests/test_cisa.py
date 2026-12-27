import unittest
from unittest.mock import patch, MagicMock

from urllib.error import URLError

from kevlar.cisa import get_kev_vulnerabilities


class TestCISA(unittest.TestCase):

    @patch("kevlar.cisa.urllib.request.urlopen")
    def test_returns_kev_vulnerabilities(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.read.return_value = (
            b'{"vulnerabilities": [{"cveID": "CVE-2026-1234"}]}'
        )

        mock_urlopen.return_value.__enter__.return_value = mock_response

        result = get_kev_vulnerabilities()

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["cveID"], "CVE-2026-1234")

    @patch("kevlar.cisa.urllib.request.urlopen")
    def test_handles_network_error(self, mock_urlopen):
        mock_urlopen.side_effect = URLError("Connection failed")

        with self.assertRaises(RuntimeError):
            get_kev_vulnerabilities()

    @patch("kevlar.cisa.urllib.request.urlopen")
    def test_handles_invalid_json(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.read.return_value = b"invalid json"

        mock_urlopen.return_value.__enter__.return_value = mock_response

        with self.assertRaises(RuntimeError):
            get_kev_vulnerabilities()


if __name__ == "__main__":
    unittest.main()
