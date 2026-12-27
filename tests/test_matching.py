import unittest

from kevlar.matching import is_version_affected, match_cves


class TestMatching(unittest.TestCase):

    def test_version_inside_affected_range(self):
        version_data = {
            "versionStartIncluding": "1.0",
            "versionEndExcluding": "2.0",
        }

        self.assertTrue(
            is_version_affected("1.5", version_data)
        )

    def test_version_outside_affected_range(self):
        version_data = {
            "versionStartIncluding": "1.0",
            "versionEndExcluding": "2.0",
        }

        self.assertFalse(
            is_version_affected("2.0", version_data)
        )

    def test_exact_version_match(self):
        version_data = {"version": "1.5"}

        self.assertTrue(
            is_version_affected("1.5", version_data)
        )

    def test_match_cve_and_kev(self):
        installed_software = [
            {"name": "TestApp", "version": "1.5"}
        ]

        cve_records = [
            {
                "cve": {
                    "id": "CVE-2026-1234",
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "criteria": "cpe:2.3:a:vendor:testapp:*:*:*:*:*:*:*:*",
                                            "vulnerable": True,
                                            "versionStartIncluding": "1.0",
                                            "versionEndExcluding": "2.0",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]

        kev_entries = [
            {"cveID": "CVE-2026-1234"}
        ]

        result = match_cves(
            installed_software,
            cve_records,
            kev_entries,
        )

        self.assertEqual(len(result), 1)
        self.assertTrue(result[0]["known_exploited"])


if __name__ == "__main__":
    unittest.main()
