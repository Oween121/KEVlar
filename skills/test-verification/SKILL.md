Test Verification Skill

Purpose

Verify that changes to KEVlar work as intended and do not break existing functionality.

KEVlar is a Windows vulnerability scanner that checks installed software against vulnerability information from NVD and CISA.

When to use this skill

Use this skill when:

A new feature is implemented.

Existing code is modified.

A bug is fixed.

A pull request is prepared for review.

An AI agent has generated or changed code.

Verification checklist

1. Automated tests

Run all tests:

python -m unittest discover -s tests -v

Check that:

All tests pass.

No unexpected errors occur.

Existing functionality still works.

2. CLI arguments

Verify the command-line flags:

python -m kevlar.main --help
python -m kevlar.main --version

Check that:

Help information is displayed.

Version information is displayed.

Missing required arguments produce a clear error.

3. Error handling

Check that the application handles:

Empty or invalid software names.

Missing installed software.

NVD connection errors.

CISA connection errors.

Invalid API responses.

CSV export errors.

4. Version matching

Verify that:

Exact affected versions are detected.

Versions inside affected ranges are detected.

Versions outside affected ranges are rejected.

Invalid version strings do not crash the application.

5. Security checks

Run:

python -m bandit -r src/kevlar -f txt
python -m pip_audit -r requirements.txt

Review any findings before approving the changes.

Acceptance criteria

A change is ready for pull request review when:

Relevant automated tests pass.

CLI flags work as expected.

Invalid input produces understandable errors.

Existing functionality is not broken.

Security checks have been reviewed.

Any known limitations are documented.

Reporting

Document:

What was tested.

Which commands were executed.

Test results.

Acceptance criteria that passed or failed.

Known problems or limitations.

Whether the change is ready for review.

Never report a test as successful unless it was actually executed and passed.