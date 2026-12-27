import csv
from pathlib import Path


def export_to_csv(matches, output_path):
    """Export vulnerability matches to a CSV file."""

    if not matches:
        raise ValueError("No vulnerability matches to export.")

    output_file = Path(output_path)

    try:
        output_file.parent.mkdir(parents=True, exist_ok=True)

        fieldnames = [
            "software",
            "installed_version",
            "cve_id",
            "cvss_score",
            "severity",
            "known_exploited",
        ]

        with output_file.open(
            "w",
            newline="",
            encoding="utf-8-sig",
        ) as csv_file:
            writer = csv.DictWriter(
                csv_file,
                fieldnames=fieldnames,
                extrasaction="ignore",
            )

            writer.writeheader()
            writer.writerows(matches)

    except OSError as error:
        raise RuntimeError(
            f"Could not export CSV file: {error}"
        ) from error

    return output_file