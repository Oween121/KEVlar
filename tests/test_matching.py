import unittest

from kevlar.matching import (
    is_version_affected,
    match_cves,
)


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
        version_data = {
            "version": "1.5",
        }

        self.assertTrue(
            is_version_affected("1.5", version_data)
        )

        self.assertFalse(
            is_version_affected("1.6", version_data)
        )

    def test_match_cve_and_kev(self):
        installed_software = [
            {"name": "TestApp", "version": "1.5"}
        ]

        cve_records = [
            {
                "cve": {
                    "id": "CVE-2025-1234",
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "criteria": (
                                                "cpe:2.3:a:vendor:testapp:"
                                                "*:*:*:*:*:*:*:*"
                                            ),
                                            "vulnerable": True,
                                            "versionStartIncluding": "1.0",
                                            "versionEndExcluding": "2.0",
                                        }
                                    ],
                                }
                            ]
                        }
                    ],
                }
            }
        ]

        kev_entries = [
            {"cveID": "CVE-2025-1234"}
        ]

        result = match_cves(
            installed_software,
            cve_records,
            kev_entries,
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0]["cve_id"],
            "CVE-2025-1234",
        )
        self.assertTrue(result[0]["known_exploited"])

    def test_match_7zip_with_version_and_architecture(self):
        installed_software = [
            {"name": "7-Zip 24.09 (x64)", "version": "24.09"}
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
                                            "criteria": (
                                                "cpe:2.3:a:7-zip:7-zip:"
                                                "*:*:*:*:*:*:*:*"
                                            ),
                                            "vulnerable": True,
                                            "versionEndIncluding": "24.09",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]

        result = match_cves(installed_software, cve_records, [])

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0]["cve_id"],
            "CVE-2026-1234",
        )

    def test_does_not_match_similar_product_name(self):
        installed_software = [
            {"name": "Git", "version": "2.0"}
        ]

        cve_records = [
            {
                "cve": {
                    "id": "CVE-2026-5678",
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "criteria": (
                                                "cpe:2.3:a:vendor:gitlab:"
                                                "*:*:*:*:*:*:*:*"
                                            ),
                                            "vulnerable": True,
                                            "version": "2.0",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]

        result = match_cves(installed_software, cve_records, [])

        self.assertEqual(len(result), 0)

    def test_matches_nested_cpe_nodes(self):
        installed_software = [
            {"name": "7-Zip 24.09 (x64)", "version": "24.09"}
        ]

        cve_records = [
            {
                "cve": {
                    "id": "CVE-2026-9999",
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "operator": "OR",
                                    "children": [
                                        {
                                            "cpeMatch": [
                                                {
                                                    "criteria": (
                                                        "cpe:2.3:a:7-zip:7-zip:"
                                                        "24.09:*:*:*:*:*:*:*"
                                                    ),
                                                    "vulnerable": True,
                                                }
                                            ]
                                        }
                                    ],
                                }
                            ]
                        }
                    ],
                }
            }
        ]

        result = match_cves(
            installed_software,
            cve_records,
            [],
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0]["cve_id"],
            "CVE-2026-9999",
        )


if __name__ == "__main__":
    unittest.main()