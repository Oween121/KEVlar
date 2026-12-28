# KEVlar -- Windows Vulnerability Scanner

KEVlar is a lightweight Python-based vulnerability scanner for Windows
10 and Windows 11.

## Purpose

The purpose of KEVlar is to identify known vulnerabilities in installed
Windows applications and help users prioritize which applications should
be updated first.

KEVlar uses vulnerability information from the National Vulnerability
Database (NVD) and the CISA Known Exploited Vulnerabilities (KEV)
catalog.

## How it works

KEVlar follows these steps:

1.  **Check the system:** Verify the operating system and Python
    environment.
2.  **Find installed software:** Identify installed applications and
    their versions.
3.  **Check for risks:** Retrieve vulnerability information from NVD and
    CISA KEV and compare installed software versions with affected
    versions.
4.  **Show results:** Display potential vulnerability matches and export
    results to CSV.

![KEVlar Flowchart](images/kevlar-flowchart.png)

## Requirements

-   Windows 10 or Windows 11.
-   Python 3.10 or later.
-   Internet connection to retrieve vulnerability information.
-   Required Python packages listed in `requirements.txt`.

## Installation

Clone the repository:

``` powershell
git clone https://github.com/Oween121/KEVlar.git
cd KEVlar
```

Install the required dependencies:

``` powershell
python -m pip install -r requirements.txt
```

Set the Python source path in PowerShell:

``` powershell
$env:PYTHONPATH = "src"
```

## Usage

To scan an installed application, run:

``` powershell
python -m kevlar.main --software 7-Zip
```

Replace `7-Zip` with the name of the installed application you want to
scan.

If the `reports` directory is missing, KEVlar asks whether it should be
created:

-   Enter `Y` to create the directory and continue the scan.
-   Enter `N` to cancel the operation.

When vulnerability matches are found, KEVlar exports the results to a
CSV report.

The default report location is `reports/kevlar-results.csv`.

## Command-line arguments

  Argument       Description
  -------------- ----------------------------------------------
  `--help`       Displays help information.
  `--version`    Displays the current version.
  `--software`   Specifies the installed application to scan.
  `--output`     Specifies the path for the CSV report.

Example:

``` powershell
python -m kevlar.main --software 7-Zip --output reports/results.csv
```

## Example output

The screenshot below shows KEVlar running in PowerShell, including the
prompt to create the missing reports directory.

![KEVlar running in PowerShell](images/kevlar-scan.png)

## Important limitations

-   KEVlar currently targets Windows 10 and Windows 11.
-   Software and vulnerability matching may not identify every
    vulnerability.
-   NVD data and software product names do not always match perfectly.
-   A scan that finds no matching vulnerabilities does not guarantee
    that the software is secure.
-   KEVlar does not automatically install updates or fix
    vulnerabilities.

## Testing

Run the automated unit tests with:

``` powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```

Run the Bandit security check with:

``` powershell
python -m bandit -r src
```

## Project structure

``` text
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
│       ├── __init__.py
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
├── requirements.txt
└── .gitignore
```

## Project status

KEVlar is an ongoing programming project.

The current version includes:

-   Windows software inventory.
-   NVD and CISA KEV integration.
-   Vulnerability matching.
-   CVSS severity prioritization.
-   CSV export.
-   Environment validation.
-   Automated unit tests.
-   Automated GitHub security checks.
-   Two reusable Agent Skills.

Future improvements may include more accurate software matching,
additional security checks and improved reporting.
