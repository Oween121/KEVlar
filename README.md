KEVlar – Windows Vulnerability Scanner

KEVlar is a lightweight Python-based vulnerability scanner for Windows 10 and Windows 11.

Purpose

The purpose of KEVlar is to identify known vulnerabilities in installed Windows applications and help users prioritize which applications should be updated first.

KEVlar uses vulnerability information from the National Vulnerability Database (NVD) and the CISA Known Exploited Vulnerabilities (KEV) catalog.

How it works

KEVlar follows these steps:

Checks the operating system and Python environment.

Finds installed software and its versions.

Retrieves vulnerability information from NVD and CISA KEV.

Compares installed software versions with known affected versions.

Displays potential vulnerability matches and exports results to CSV.



Requirements

Windows 10 or Windows 11.

Python 3.10 or later.

Internet connection to retrieve vulnerability information.

Required Python packages listed in requirements.txt.

Installation

Clone the repository:

git clone https://github.com/Oween121/KEVlar.git
cd KEVlar

Install the required dependencies:

python -m pip install -r requirements.txt

Set the Python source path in PowerShell:

$env:PYTHONPATH = "src"

Usage

To scan an installed application, run:

python -m kevlar.main --software 7-Zip

Replace 7-Zip with the name of the installed application you want to scan.

If the reports directory is missing, KEVlar asks whether it should be created.

Enter Y to create the directory and continue the scan.

Enter N to cancel the operation.

The scan results are exported to a CSV file when vulnerability matches are found.

Command-line arguments

Argument

Description

--help

Displays help information.

--version

Displays the current version.

--software

Specifies the installed application to scan.

--output

Specifies the path for the CSV report.

Example:

python -m kevlar.main --software 7-Zip --output reports/results.csv

Example output

The screenshot below shows KEVlar running in PowerShell, including the prompt to create the missing reports directory.



Important limitations

KEVlar currently targets Windows 10 and Windows 11.

Software and vulnerability matching may not identify every vulnerability.

NVD data and software product names do not always match perfectly.

A scan that finds no matching vulnerabilities does not guarantee that the software is secure.

KEVlar does not automatically install updates or fix vulnerabilities.

Testing

Run the automated unit tests with:

$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v

Run the Bandit security check with:

python -m bandit -r src

Project structure

KEVlar/
├── .github/
│   └── workflows/
│       └── security.yml
├── images/
│   ├── kevlar-flowchart.png
│   └── kevlar-scan.png
├── reports/
├── skills/
│   ├── security-review/
│   │   └── SKILL.md
│   └── test-verification/
│       └── SKILL.md
├── src/
│   └── kevlar/
│       ├── environment.py
│       ├── inventory.py
│       ├── nvd.py
│       ├── cisa.py
│       ├── matching.py
│       ├── severity.py
│       ├── export.py
│       └── main.py
├── tests/
├── AGENTS.md
├── VISION.md
├── README.md
└── requirements.txt

Project status

KEVlar is an ongoing programming project. The current version includes Windows software inventory, NVD and CISA KEV integration, vulnerability matching, CVSS severity prioritization, CSV export and automated tests.

Future improvements may include more accurate software matching, additional security checks and improved reporting.