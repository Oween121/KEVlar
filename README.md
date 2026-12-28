# KEVlar – Windows Vulnerability Scanner

KEVlar is a lightweight Python-based vulnerability scanner for Windows 10 and Windows 11.

## Purpose

The purpose of KEVlar is to identify known vulnerabilities in installed Windows applications and help users prioritize which applications should be updated first.

KEVlar uses vulnerability information from the National Vulnerability Database (NVD) and the CISA Known Exploited Vulnerabilities (KEV) catalog.

## How it works

KEVlar follows these steps:

1. **Check the system:** Verify the operating system and Python environment.
2. **Find installed software:** Identify installed applications and their versions.
3. **Check for risks:** Retrieve vulnerability information from NVD and CISA KEV and compare installed software versions with affected versions.
4. **Show results:** Display potential vulnerability matches and export results to CSV.

![KEVlar Flowchart](images/kevlar-flowchart.png)

## Requirements

- Windows 10 or Windows 11.
- Python 3.10 or later.
- Internet connection to retrieve vulnerability information.
- Required Python packages listed in `requirements.txt`.

## Installation

Clone the repository:

```powershell
git clone https://github.com/Oween121/KEVlar.git
cd KEVlar