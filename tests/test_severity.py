import unittest

from kevlar.severity import get_cvss_score, get_severity


class TestSeverity(unittest.TestCase):

    def test_extracts_cvss_score(self):
        cve = {
            "metrics": {
                "cvssMetricV31": [
                    {
                        "cvssData": {
                            "baseScore": 9.8
                        }
                    }
                ]
            }
        }

        self.assertEqual(get_cvss_score(cve), 9.8)

    def test_missing_cvss_returns_none(self):
        self.assertIsNone(get_cvss_score({"metrics": {}}))

    def test_critical_severity(self):
        self.assertEqual(get_severity(9.8), "Critical")

    def test_high_severity(self):
        self.assertEqual(get_severity(8.0), "High")

    def test_medium_severity(self):
        self.assertEqual(get_severity(5.5), "Medium")

    def test_low_severity(self):
        self.assertEqual(get_severity(2.0), "Low")

    def test_no_severity(self):
        self.assertEqual(get_severity(0), "None")


if __name__ == "__main__":
    unittest.main()