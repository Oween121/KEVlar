def get_cvss_score(cve):
    """Extract the CVSS score from an NVD CVE record."""

    metrics = cve.get("metrics", {})

    for metric_name in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ):
        metric_list = metrics.get(metric_name, [])

        if metric_list:
            score = metric_list[0].get("cvssData", {}).get("baseScore")
            if score is not None:
                return score

    return None


def get_severity(score):
    """Convert a CVSS score into a severity label."""

    if score is None:
        return "Unknown"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"

    return "None"