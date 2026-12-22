# Bitrot Integrity

**Find silent changes in long-lived files while you still have time to recover a good copy.** A Windows file integrity monitor for local NTFS volumes, including Storage Spaces.

> **Windows testers wanted.** Can you try a [clean installation](docs/windows-testing.md) on a spare PC or VM? We need results on standalone NTFS and Storage Spaces. [Report a pass, failure or partial result](https://github.com/drspangle/bitrot-integrity/issues/new?template=windows-test.yml). The [contributor guide](CONTRIBUTING.md) explains how your evidence informs a stable release.

## Why we built it

**Windows does not provide this kind of bitrot detection by default on NTFS.** On an ordinary NTFS volume, Windows does not automatically keep a checksum of every file's contents and periodically reread those files to compare them with a saved reference. Putting NTFS on a redundant Storage Spaces pool still leaves that gap.

Imagine opening an archive you last used two years ago. Windows can still read the file. The storage pool reports healthy. Every backup from the last six months contains the same damaged bytes. When did they change, and which copy can you trust?

That gap is why we built Bitrot Integrity. Disk health, redundancy and file history answer different questions. Parity can help a pool survive a failed drive. A healthy status alone cannot tell you whether the contents of an old file still match what you saved. Synchronization can faithfully copy a damaged version to another location. By the time someone notices, the last good backup might have expired.

The goal is to **shorten the time between silent corruption and discovery**. Record a reference while the data is believed to be good. Revisit every stable file on a predictable rotation. If a block changes without an ordinary edit, read it again, retain the reference and tell the operator exactly where to investigate.

A large collection can take days to read. Nobody should have to launch a manual checksum job every weekend or review a successful report every morning. A configurable scan window spreads the work out. Checkpoints survive restarts. The dashboard shows whether the rotation is keeping up. A single slow night stays quiet.

**Detection is the protection this tool provides.** It cannot prevent a bit from flipping, prove the first copy was sound or reconstruct missing data. Keep independent, versioned backups with retention longer than your verification interval plus time to investigate. Test a restore.

### What about built-in Windows protection?

Windows has other integrity features. [Microsoft's filesystem comparison](https://learn.microsoft.com/en-us/windows-server/storage/refs/refs-overview) describes how ReFS can detect corruption and use redundant copies from Storage Spaces for repair. ReFS checksums metadata automatically. For file contents, [ReFS integrity streams](https://learn.microsoft.com/en-us/windows-server/storage/refs/integrity-streams) are optional and disabled by default. Check what is enabled on your storage before choosing a tool.

Bitrot Integrity is for people who want recurring file-content checks on an existing NTFS library without reformatting it or migrating to another filesystem.

## What happens to a file

| Observation | Monitor behavior |
| --- | --- |
| A new file has settled | Records SHA-256 checksums in 64 MiB blocks |
| A later read matches | Advances verification coverage |
| A block differs with unchanged size and write time | Rereads it, alerts on the discrepancy and keeps the reference |
| The file was edited normally | Tracks a new version after a quiet period |
| A file moves on the same volume | Follows its identity where Windows preserves it |
| A folder disappears | Reconciles inventory without treating deletion as bitrot |
| Storage health is uncertain | Pauses content reads and retries transient queries |

A changed timestamp or size can hide damage by starting a new baseline. Conversely, an intentional edit that preserves both can cause an alert. This is best suited to stable collections. See [how verification works](docs/design.md) for the precise boundaries.

## Get started

**Preview release.** One local directory or data volume per installation. Use 64-bit Windows, Windows PowerShell 5.1, the Windows Storage and ScheduledTasks modules, and an all-users installation of 64-bit CPython 3.12 or newer under Program Files. The tests run with Python 3.14. No pip dependencies. Start with disposable files and verify the behavior before relying on it.

1. Download or clone the source and review the scripts. Open Windows PowerShell as administrator in the checkout. Use your own account for desktop notifications.
2. Create a private configuration and set the actual Python path on your machine.

   ~~~powershell
   Copy-Item settings.example.json settings.local.json
   notepad settings.local.json
   $python = Join-Path $env:ProgramFiles 'Python314\python.exe'
   ~~~

3. Replace the null scan_root with an existing folder, for example `"E:/Archive"`. Use forward slashes in JSON or escape each backslash. Review the [configuration reference](docs/settings.md). The defaults read up to 100 MB/s from 01:00 to 07:00 local time and aim for a 30-day rotation.
4. Check the volume and storage identities first. This creates a temporary working directory and reads Windows health data. It does not register tasks or hash your files.

   ~~~powershell
   .\Install.ps1 -Python $python -CheckOnly
   ~~~

5. If the report shows the expected storage and safe_to_scan is true, install.

   ~~~powershell
   .\Install.ps1 -Python $python
   ~~~

6. Open the [local dashboard](http://127.0.0.1:8765/) or the configured port. Inventory starts during the scheduled window. The first pass establishes baselines. Later reads establish verification coverage.

The installer copies reviewed application files to Program Files, creates local state, and registers scan, monitoring, dashboard and desktop tasks. It refuses to overwrite an installation. The first three tasks run as SYSTEM. Use only trusted source and a Python installation writable solely by administrators. The dashboard listens on IPv4 loopback. Anyone on the same PC who can reach that port can view paths and use alert controls. Use a trusted single-user machine and keep the dashboard private.

## Day-to-day use

- **Overview** shows health, expected finish, required throughput, verification age and 30 days of nightly repeat reads against target.
- **Coverage** separates saved baselines from files compared against a reference.
- **Alerts & history** shows discrepancies, health retries, acknowledgments and recoveries. Email is opt-in.
- **Scan details** lists inventory progress, exclusions, schedule and snapshot status.

See [operations and recovery](docs/operations.md) for email, an optional accelerated first pass, handling a mismatch, restoring state, updates and removal.

## Development

Run the isolated Windows test suite from the checkout with a standard Python installation.

~~~powershell
& $python -B tests\run_tests.py
~~~

Tests exercise real temporary files and SQLite databases, simulated faults and mocked email. They do not require access to an existing installation. Installation and Task Scheduler behavior should also be tested on a spare Windows host.

Before sharing diagnostics, remove paths, machine and volume IDs, email addresses and credential material. Never attach a live database, a backup archive or a populated configuration to a public issue.
