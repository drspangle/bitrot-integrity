# Contributing to Bitrot Integrity

The most valuable contribution right now is **a fresh installation on a Windows machine we did not develop on**. A passing report is just as useful as a failed one. No coding experience is required.

## Test a preview

1. Pick the build linked in the [pinned testing call](https://github.com/drspangle/bitrot-integrity/issues?q=is%3Aissue+label%3A%22help+wanted%22). Use its tag throughout your test.
2. Follow the [Windows test plan](docs/windows-testing.md). A quick check covers installation. An extended check follows a file through a restart, a clean verification and a simulated silent change.
3. [Submit a Windows test report](https://github.com/drspangle/bitrot-integrity/issues/new?template=windows-test.yml). Use one report per environment and build. Update it as you complete later steps. Report failures and blocked steps even if you never reach the dashboard.

Use disposable data on a spare system or a snapshot of a Windows VM. Review the scripts first. Installation creates privileged tasks. Do not install over a live deployment or change storage protection settings for a test.

## Share evidence safely

Reports are public. Include the tag, Windows version, Python version, storage type, steps performed, expected result and observed outcome. A short description of the counters and alerts is enough. Screenshots are optional.

Omit usernames, local paths, addresses, device and pool IDs, machine names and private filenames. Do not upload credentials, configuration, SQLite files, archives, raw reports, dumps or unredacted logs. Privately contact the maintainer before disclosing a security issue. Do not post sensitive details in a public issue.

## Propose a change

- Search [existing issues](https://github.com/drspangle/bitrot-integrity/issues) and describe the problem before a large change. For a defect, include minimal reproduction steps with synthetic data.
- Fork the repository, branch from main and keep the change focused. Follow the existing Python and Windows PowerShell conventions. Document changes to settings, storage behavior and the upgrade path.
- Keep monitored files read-only. Preserve original digests on a mismatch, honor exclusions, and keep dashboard failures isolated from scanning. Explain how changes to the database handle interruption and rollback.
- Add a regression test. Run the following in the checkout with 64-bit Windows Python and include the interpreter version, result and any untested areas in the pull request.

~~~powershell
python -B tests\run_tests.py
git diff --check
git status --short
~~~

Use temporary fixtures, mocked delivery and no real credentials. Review your staged diff before pushing. The repository uses an allowlist in .gitignore, so confirm new source files are included and generated state is absent.

## How reports inform a release

The maintainer links each reviewed report from the testing tracker. The [release checklist](docs/windows-testing.md#release-checklist) separates fresh installation, end-to-end verification and unresolved defects. Evidence follows a tested revision. A checklist is a review aid, not an automatic promotion to stable.
