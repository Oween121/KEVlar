KEVlar – Windows Vulnerability Scanner

KEVlar is a Python-based vulnerability scanner for Windows 10 and Windows 11.

Purpose

The purpose of KEVlar is to identify known vulnerabilities in installed Windows applications and help users understand which applications may need updates.

How it works
![KEVlar Flowchart](images/kevlar-flowchart.png)

Checks the system environment.

Detects installed applications and their versions.

Retrieves vulnerability information from the NVD.

Checks the CISA Known Exploited Vulnerabilities (KEV) catalog.

Compares installed software versions with affected versions.

Uses CVSS scores and KEV status to help prioritize vulnerabilities.

Displays results in the terminal and can export matches to CSV.

Requirements

Windows 10 or Windows 11

Python 3.10 or newer

Internet connection

Installation

Clone the repository:

git clone https://github.com/Oween121/KEVlar.git
cd KEVlar

Install the required packages:

python -m pip install -r requirements.txt

Set the Python source path:

$env:PYTHONPATH = "src"

Usage

Scan an installed application:

python -m kevlar.main --software "7-Zip"

Save the report to a specific location:

python -m kevlar.main --software "7-Zip" --output "reports/7zip.csv"

Command-line flags

Flag

Description

--help

Shows help information

--version

Shows the current version

--software

Selects the installed application to scan

--output

Sets the CSV report location

Testing

Run the automated tests:

python -m unittest discover -s tests -v

Important limitations

KEVlar uses vulnerability data and software matching to identify potential vulnerabilities. Product and version matching is not perfect, so some vulnerabilities may not be detected.

A result showing no matching vulnerabilities does not guarantee that the software is secure.

KEVlar does not automatically update or modify installed applications.

Project structure

KEVlar/
├── src/
│   └── kevlar/
├── tests/
├── reports/
├── skills/
├── .github/
│   └── workflows/
├── README.md
├── AGENTS.md
├── VISION.md
├── requirements.txt
└── .gitignore

Project status

KEVlar is under development. The scanner, vulnerability matching, severity prioritization and CSV export have been implemented and are being tested.

Example output

Add a screenshot here showing KEVlar running in PowerShell.