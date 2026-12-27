AGENTS.md

Project Overview

KEVlar is a Python-based Windows vulnerability scanner for Windows 10 and Windows 11.

The project aims to identify known vulnerabilities in installed applications and help users prioritize security updates.

Project Structure

src/kevlar/ – Main application source code.

tests/ – Automated tests.

reports/ – Generated scan reports.

.github/workflows/ – GitHub Actions workflows.

skills/ – Reusable AI Agent Skills.

README.md – Project documentation.

VISION.md – Long-term project goals.

requirements.txt – Python dependencies.

Coding Standards

Use Python 3.

Follow PEP 8 style guidelines.

Use clear and descriptive names for variables and functions.

Keep functions small and focused on one task.

Add comments when they help explain non-obvious logic.

Handle errors and invalid input gracefully.

Avoid unnecessary dependencies.

Security Rules

Never hardcode API keys, passwords, or other secrets.

Never execute downloaded data as code.

Validate external data before using it.

Use safe methods when reading Windows registry information.

Do not modify or uninstall applications automatically.

Do not claim that a vulnerability is confirmed without a verified product and version match.

Testing Requirements

Add or update tests when functionality changes.

Test normal cases and error cases.

Run relevant tests before creating a pull request.

Run python -m unittest discover -s tests -v.

Run Bandit and pip-audit security checks.

Review GitHub Actions results before merging.

Do not claim tests passed unless they were actually executed.

AI Agent Guidelines

Read relevant files before making changes.

Follow the existing project structure and coding standards.

Make only changes related to the requested task.

Explain important changes clearly.

Do not overwrite existing work without checking it first.

Never commit directly to the main branch.

Use feature branches and pull requests for changes.

Report any assumptions or limitations.

Use the relevant Agent Skills when reviewing security or verifying tests.

Document which Agent Skills were used and how their recommendations were verified in each pull request.

Agent Skills

KEVlar contains two reusable Agent Skills:

Security Review

Location: skills/security-review/SKILL.md

Use this skill when:

Reviewing Python code for security weaknesses.

Changing network requests or external data handling.

Adding or updating dependencies.

Reviewing security-related pull requests.

Test Verification

Location: skills/test-verification/SKILL.md

Use this skill when:

Implementing new functionality.

Fixing bugs.

Changing existing functionality.

Verifying tests, CLI flags and error handling before a pull request.

Agents should read the relevant SKILL.md file and follow its instructions.

Project Guardrails

The initial target platform is Windows 10 and Windows 11.

Keep the MVP focused on vulnerability detection and reporting.

Do not implement automatic patching.

Prefer simple, maintainable solutions over unnecessary complexity.

Clearly document known limitations of vulnerability matching.

Automated security checks do not guarantee that the application is completely secure.