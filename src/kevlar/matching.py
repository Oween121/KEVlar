import re
from packaging.version import Version, InvalidVersion

from kevlar.severity import get_cvss_score, get_severity


def normalize_product_name(name):
    """Normalize installed software and CPE product names."""

    if not name:
        return ""

    name = str(name).lower()
    name = re.sub(r"\s*\((?:x64|x86|32-bit|64-bit)\)", "", name)
    name = re.sub(
        r"\s+\d+(?:\.\d+)+(?:[-+._]?[a-z0-9]+)*$",
        "",
        name,
    )
    name = name.replace("_", " ")
    name = name.replace("-", " ")

    return " ".join(name.split())


def is_version_affected(installed_version, version_data):
    """Check whether an installed version is in an affected range."""

    if not installed_version or not version_data:
        return False

    try:
        installed = Version(str(installed_version))

        start = version_data.get("versionStartIncluding")
        start_excluding = version_data.get("versionStartExcluding")
        end = version_data.get("versionEndIncluding")
        end_excluding = version_data.get("versionEndExcluding")
        exact = version_data.get("version")

        if exact:
            return installed == Version(str(exact))

        if start and installed < Version(str(start)):
            return False

        if start_excluding and installed <= Version(str(start_excluding)):
            return False

        if end and installed > Version(str(end)):
            return False

        if end_excluding and installed >= Version(str(end_excluding)):
            return False

        return bool(start or start_excluding or end or end_excluding)

    except (InvalidVersion, TypeError, ValueError):
        return False


def iter_cpe_matches(node):
    """Recursively yield CPE matches from an NVD configuration node."""

    for match in node.get("cpeMatch", []):
        yield match

    for child in node.get("children", []):
        yield from iter_cpe_matches(child)


def match_cves(installed_software, cve_records, kev_entries):
    """Match installed software against CVE records and CISA KEV."""

    matches = []

    kev_ids = {
        entry.get("cveID")
        for entry in kev_entries
        if entry.get("cveID")
    }

    for software in installed_software:
        software_name = normalize_product_name(
            software.get("name", "")
        )
        software_version = software.get("version", "")

        if not software_name:
            continue

        for record in cve_records:
            cve = record.get("cve", {})
            cve_id = cve.get("id")

            if not cve_id:
                continue

            for configuration in cve.get("configurations", []):
                for node in configuration.get("nodes", []):
                    for match in iter_cpe_matches(node):
                        if not match.get("vulnerable", False):
                            continue

                        criteria = match.get("criteria", "").lower()
                        cpe_parts = criteria.split(":")

                        if len(cpe_parts) < 6:
                            continue

                        cpe_product = normalize_product_name(cpe_parts[4])

                        if software_name != cpe_product:
                            continue

                        cpe_version = cpe_parts[5]

                        version_data = {
                            "version": (
                                match.get("version")
                                or (
                                    cpe_version
                                    if cpe_version not in ("*", "-")
                                    else None
                                )
                            ),
                            "versionStartIncluding": match.get(
                                "versionStartIncluding"
                            ),
                            "versionStartExcluding": match.get(
                                "versionStartExcluding"
                            ),
                            "versionEndIncluding": match.get(
                                "versionEndIncluding"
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