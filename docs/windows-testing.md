# Windows preview test plan

**Purpose.** Prove that a new user can install the monitor, leave it unattended and get a useful warning when an apparently unchanged file has different bytes. The quick test takes roughly 15 to 30 minutes with prerequisites installed. The extended test needs at least two 24-hour waits.

[Download the preview](https://github.com/drspangle/bitrot-integrity/releases/tag/v0.1.0-preview.1) | [Report a result](https://github.com/drspangle/bitrot-integrity/issues/new?template=windows-test.yml)

## A. Clean installation

1. Start with a spare trusted Windows PC or VM with no previous installation. Record Windows edition/build, Python version and whether you use a standalone fixed NTFS disk or NTFS on Storage Spaces. Use an existing test volume. Do not create, reconfigure or degrade a real pool. Take a VM snapshot if possible.
2. Extract the tagged source. Review the [requirements and installer](../README.md#get-started). Use Windows PowerShell 5.1 as administrator in the extracted folder. Choose an existing local, non-synced test parent on the volume you intend to test. The following creates a unique folder containing one synthetic file. Keep this folder location private.

~~~powershell
$parent = Read-Host 'Existing disposable NTFS test directory'
$lab = Join-Path $parent ('BitrotLab-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $lab -ErrorAction Stop | Out-Null
$file = Join-Path $lab 'sample.txt'
[IO.File]::WriteAllText($file, 'bitrot-test-A', [Text.Encoding]::ASCII)
$cfg = Get-Content settings.example.json -Raw | ConvertFrom-Json
$cfg.scan_root = $lab
$cfg.quiet_seconds = 0
$cfg | ConvertTo-Json | Set-Content settings.local.json -Encoding UTF8
~~~

3. Optionally set a convenient local scan window in settings.local.json before installation. Use the zero quiet period only for this disposable test. Leave email and snapshots off. Set the correct all-users Python path below.

~~~powershell
$python = Join-Path $env:ProgramFiles 'Python314\python.exe'
.\Install.ps1 -Python $python -CheckOnly
~~~

4. Expect the correct storage type, a successful query and safe_to_scan true. If blocked, stop and report what happened. Do not bypass health checks. Otherwise run the installer.

~~~powershell
.\Install.ps1 -Python $python
Get-ScheduledTask -TaskName 'Bitrot Integrity - *' | Select-Object TaskName, State
~~~

5. Expect Scan, Monitor, Dashboard and Desktop. Open the [dashboard](http://127.0.0.1:8765/) and visit all four views. Verify the selected scope privately. The first scheduled scan may still be pending.
6. While the scanner is idle, run an inventory. Check that exactly one file is in scope with no unreadable folders. Exit 75 means another worker is active. Wait and retry.

~~~powershell
$root = Join-Path $env:ProgramFiles 'BitrotIntegrity'
& $python -E -s -S -B "$root\scanner.py" --root $root --mode inventory
$LASTEXITCODE
~~~

**You can report now.** Mark the remaining stages untested if you stop here. An inventory alone does not prove that any file was verified.

## B. Unattended baseline and restart

Leave Windows awake through the chosen window. Check the Scan task's last run time and result. Expect one file baselined, no unreadable entries and no content alarm. An idle task can show Ready after it finishes. A baseline is a saved reference, not a completed comparison.

After the scan finishes, restart the test machine normally when convenient. Verify the dashboard returns without manually launching it and the baseline count stays at one. Reopen Windows PowerShell in the same source directory when needed. Report whether any manual intervention was required.

## C. Clean comparison

Leave the file untouched. A comparison becomes eligible **24 hours after baseline completion**. If the next run starts before eligibility, allow another scheduled window. Expect one fully verified file in Coverage with no mismatch warning. Note the result before continuing.

## D. Simulated silent change

Optional for individual volunteers. Run only on the generated sample after stage C, while the scanner is idle. This deliberately changes one byte in the test file while restoring its last-write time. It does not simulate a physical disk failure. Do not substitute a real file or edit the database.

~~~powershell
$lab = (Get-Content settings.local.json -Raw | ConvertFrom-Json).scan_root
if ((Split-Path $lab -Leaf) -notmatch '^BitrotLab-[a-f0-9]{32}$') { throw 'Unexpected test folder' }
$file = Join-Path $lab 'sample.txt'
foreach ($item in @($lab,$file)) {
    if ((Get-Item -LiteralPath $item -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked path' }
}
if ([IO.File]::ReadAllText($file) -cne 'bitrot-test-A' -or (Get-Item -LiteralPath $file).Length -ne 13) { throw 'Unexpected sample' }
$stamp = [IO.File]::GetLastWriteTimeUtc($file)
[IO.File]::WriteAllText($file, 'bitrot-test-B', [Text.Encoding]::ASCII)
[IO.File]::SetLastWriteTimeUtc($file, $stamp)
if ([IO.File]::GetLastWriteTimeUtc($file) -ne $stamp) { throw 'Timestamp changed' }
~~~

Wait for a scheduled scan at least 24 hours after the clean comparison. Look for an unexplained content difference at byte offset zero in Alerts & history. The sample must still contain bitrot-test-B. Verify that acknowledging the alert leaves it visible as an unresolved issue. Record desktop notification behavior separately. If verification silently accepts the changed file, report a failure and preserve the disposable environment for investigation.

## E. Cleanup and reporting

Follow [removal instructions](operations.md#maintenance-and-removal) or revert the disposable VM. Confirm the four tasks are gone and the sample has not been modified by the monitor. Remove only the disposable folder you created. Report any cleanup problems. Submit one [structured report](https://github.com/drspangle/bitrot-integrity/issues/new?template=windows-test.yml) per build and environment, including partial results. Never post raw logs, private paths, IDs, secrets or databases.

## Release checklist

Proposed minimum evidence for a stable release. Link reports and test runs in the pinned tracker.

- [ ] Automated suite passes on the candidate under the minimum supported Python and a newer version. Record versions and counts.
- [ ] Two independent volunteers report fresh installs on separate machines or VMs, collectively covering standalone NTFS and NTFS on Storage Spaces. Both complete A through C and E. At least one completes D.
- [ ] Confirm a normal scheduled run, restart persistence, a successful unchanged comparison, detection of the simulated change and no unexpected modifications. Record untested Windows versions and optional features explicitly.
- [ ] Investigate every failure. No unresolved data safety, missed mismatch, privilege, privacy or installation blocker. Link fixes and independent retests. Recheck affected scenarios on the final candidate after behavior changes.
- [ ] Publish a release decision with exact commit, evidence links, scope, limitations and remaining risks. Keep preview status if evidence is missing.

A quick pass, duplicate reports on one machine and maintainer-only tests cannot satisfy the independent testing requirement.
