Security Review Skill

Purpose

Review Python code in KEVlar to identify security weaknesses and recommend safe, practical improvements.

KEVlar is a Windows vulnerability scanner that reads installed software information and retrieves vulnerability data from NVD and CISA.

When to use this skill

Use this skill when:

New Python code is added or existing code is changed.

Network requests or external data sources are modified.

Dependencies are added or updated.

Input validation or file handling is changed.

A pull request needs a security review.

Review checklist

Input validation

Check that user input is validated.

Reject missing or invalid values with clear errors.

Avoid trusting external API data without checking its structure.

Network security

Use HTTPS for external API requests.

Set reasonable request timeouts.

Handle HTTP and connection errors.

Do not expose API keys, passwords or other secrets.

File handling

Check output paths and file permissions where relevant.

Handle file errors safely.

Avoid writing outside intended project locations without a clear reason.

Dependencies

Review newly added packages.

Check dependencies for known vulnerabilities using pip-audit.

Python security

Look for unsafe functions and unnecessary broad exception handling.

Check for hardcoded secrets and unsafe command execution.

Run Bandit against the source code.

Verification

Run the following checks from the project root:

python -m bandit -r src/kevlar -f txt
python -m pip_audit -r requirements.txt
python -m unittest discover -s tests -v

If pip-audit is not installed, install it with:

python -m pip install pip-audit

Review all findings. Do not automatically suppress security warnings. Any justified suppression must include a clear explanation.

Reporting

Provide:

Files reviewed.

Security issues found.

Severity and explanation of each issue.

Changes recommended or made.

Commands executed and their results.

Any remaining risks or limitations.

Never claim that KEVlar is completely secure just because automated checks pass.