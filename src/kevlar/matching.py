from kevlar.severity import get_cvss_score, get_severity


def is_version_affected(installed_version, version_data):
    """Check whether an installed version is in an affected range."""

    if not installed_version or not version_data:
        return False

    try:
        from packaging.version import Version

        installed = Version(installed_version)

        start = version_data.get("versionStartIncluding")
        end = version_data.get("versionEndExcluding")
        exact = version_data.get("version")

        if exact and installed == Version(exact):
            return True

        if start and installed < Version(start):
            return False

        if end and installed >= Version(end):
            return False

        return bool(start or end)

    except Exception:
        return False


def match_cves(installed_software, cve_records, kev_entries):
    """Match installed software against CVE records and CISA KEV."""

    matches = []

    kev_ids = {
        entry.get("cveID")
        for entry in kev_entries
        if entry.get("cveID")
    }

    for software in installed_software:
        software_name = software.get("name", "").lower()
        software_version = software.get("version", "")

        for record in cve_records:
            cve = record.get("cve", {})
            cve_id = cve.get("id")

            if not cve_id:
                continue

            configurations = cve.get("configurations", [])

            for configuration in configurations:
                for node in configuration.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        criteria = match.get("criteria", "").lower()

                        if software_name not in criteria:
                            continue

                        version_data = {
                            "version": match.get("version"),
                            "versionStartIncluding": match.get(
                                "versionStartIncluding"
                            ),
                            "versionEndExcluding": match.get(
                                "versionEndExcluding"
                            ),
                        }

                        if not is_version_affected(
                            software_version, version_data
                        ):
                            continue

                        cvss_score = get_cvss_score(cve)

                        matches.append({
                            "software": software.get("name"),
                            "installed_version": software_version,
                            "cve_id": cve_id,
                            "cvss_score": cvss_score,
                            "severity": get_severity(cvss_score),
                            "known_exploited": cve_id in kev_ids,
                        })

    return matches