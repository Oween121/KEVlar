import argparse
import sys

from kevlar.environment import (
    check_operating_system,
    check_python_version,
    check_reports_directory,
)
from kevlar.inventory import get_installed_software
from kevlar.nvd import get_cves
from kevlar.cisa import get_kev_vulnerabilities
from kevlar.matching import match_cves, normalize_product_name
from kevlar.export import export_to_csv


VERSION = "1.0.0"


def create_parser():
    """Create command-line arguments."""

    parser = argparse.ArgumentParser(
        description="KEVlar - Windows Vulnerability Scanner"
    )

    parser.add_argument(
        "--software",
        help="Name of an installed program to scan.",
    )

    parser.add_argument(
        "--output",
        default="reports/kevlar-results.csv",
        help="Path for the CSV report.",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"KEVlar {VERSION}",
    )

    return parser


def main():
    """Run the KEVlar vulnerability scan."""

    parser = create_parser()
    args = parser.parse_args()

    if not args.software:
        parser.error(
            "--software is required. Example: --software 7-Zip"
        )

    try:
        check_operating_system()
        check_python_version()
        check_reports_directory()

        print("KEVlar starting...")
        print("Checking installed software...")

        installed_software = get_installed_software()

        selected_software = [
            software
            for software in installed_software
            if args.software.lower() in software["name"].lower()
        ]

        if not selected_software:
            print(
                f"Error: {args.software} was not found "
                "among installed programs.",
                file=sys.stderr,
            )
            return 1

        software = selected_software[0]

        print(
            f"Scanning {software['name']} "
            f"(version {software['version']})..."
        )

        search_name = normalize_product_name(software["name"])

        print("Fetching vulnerability data from NVD...")
        cve_records = get_cves(search_name)

        print("Fetching CISA KEV data...")
        kev_entries = get_kev_vulnerabilities()

        print("Matching vulnerabilities...")

        matches = match_cves(
            selected_software,
            cve_records,
            kev_entries,
        )

        if not matches:
            print("No matching vulnerabilities found.")
            return 0

        print(
            f"Found {len(matches)} potential vulnerability matches."
        )

        output_file = export_to_csv(matches, args.output)

        print(f"Report saved to: {output_file}")

        return 0

    except (RuntimeError, ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())