KEVlar – Windows Vulnerability Scanner

KEVlar is a lightweight Python-based vulnerability scanner for Windows 10 and Windows 11.

Purpose

The purpose of KEVlar is to identify known vulnerabilities in installed Windows applications and help users prioritize which applications should be updated first.

Planned functionality

Detect installed applications and their versions.

Retrieve vulnerability information from the NVD.

Check whether vulnerabilities are listed in the CISA Known Exploited Vulnerabilities (KEV) catalog.

Compare installed application versions with affected versions.

Prioritize identified vulnerabilities.

Display results in the terminal and export them to CSV.

Project structure

KEVlar/
├── src/
│   └── kevlar/
├── tests/
├── reports/
├── .github/
│   └── workflows/
├── README.md
├── AGENTS.md
├── VISION.md
├── requirements.txt
└── .gitignore

Requirements

Windows 10 or Windows 11

Python 3

Internet connection for vulnerability data

Status

Project in development. Features will be implemented and tested incrementally.