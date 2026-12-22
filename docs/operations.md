# Operations and recovery

## Scheduled tasks

Use an elevated Windows PowerShell session. Set the interpreter to the same trusted executable used at installation.

~~~powershell
$root = Join-Path $env:ProgramFiles 'BitrotIntegrity'
$python = (Get-ScheduledTask -TaskName 'Bitrot Integrity - Monitor').Actions[0].Execute
Get-ScheduledTask -TaskName 'Bitrot Integrity - *' | Select-Object TaskName, State
~~~

| Task | Trigger and purpose |
| --- | --- |
| Scan | Daily and at startup. Works only in the configured window. Resumes from committed blocks. |
| Monitor | Every 15 minutes. Checks health, evaluates stale work and delivers queued alerts when it can acquire the worker lock. |
| Desktop | At logon and every 15 minutes for the installing user. Windows notification settings may suppress balloons. |
| Dashboard | At startup and launched by the installer. Serves the local status page. Closing the browser does not stop scans. |

The computer needs to be awake and have the data volume mounted. The installer does not change sleep policy. A restart outside the window waits until the next window. The scanner and monitor share a mutex. A health recheck can report that a scan is already active.

### Verify a new installation

Check the scope, exclusions, health and task state before trusting the report. To inventory immediately without hashing data, run the following while the worker is idle.

~~~powershell
& $python -E -s -S -B "$root\scanner.py" --root $root --mode inventory
~~~

This updates the inventory database, including retiring absent records after a readable walk. The normal scan will do this automatically. Exit code 75 means a worker already holds the lock. Code 2 indicates a blocked or failed operation. Code 3 indicates an incomplete inventory. Check the dashboard, Windows Task Scheduler history and the private worker-error.txt file if present.

### Optional accelerated first pass

Normally let the scheduled task build the baseline. For a new installation on an idle, healthy computer with adequate cooling, these commands request and run an uncapped, parallel initial pass. They can saturate storage and run outside normal hours.

~~~powershell
& $python -E -s -S -B "$root\scanner.py" --root $root --mode prepare-initial
if ($LASTEXITCODE -eq 0) {
    & $python -E -s -S -B "$root\scanner.py" --root $root --mode initial
}
~~~

Leave the terminal open. If interrupted, run the initial command again with the same worker count. This optional command has no dedicated startup task. The usual schedule continues to process eligible files. Files still changing are deferred. Completing a baseline alone establishes no proof of prior integrity.

## Email and privacy

Email is optional. Run Set-Email.ps1 from the source checkout after installation. Use an SMTP provider supporting implicit TLS, password authentication and a sender matching the login address. Replace these fictional values.

~~~powershell
.\Set-Email.ps1 -Server 'smtp.example.org' -Sender 'monitor@example.org' -Recipient 'operator@example.org'
~~~

Enter the app password at the local prompt. The script saves the settings and sends a test. Confirm receipt separately. A failed test leaves the settings in place for correction. Run setup again to replace them. Do not pass the password on the command line. To disable delivery, move email.json and email-password.dpapi out of Private while the monitor is stopped and revoke the app password. Unresolved incidents may be delivered when email is enabled again.

Email contains incident details, potentially including full paths. The password is protected with Windows machine-scope DPAPI and an administrator/SYSTEM-only folder. Protect that folder. Public reports and the loopback dashboard may expose paths and health information to other users of the computer. Do not proxy or forward the dashboard. The UI checks local request origin and action tokens but has no per-user login.

## When a checksum differs

1. Record the path, byte offset, time and whether the reread was consistent. Pause synchronization or backup pruning if it might overwrite clean versions.
2. Preserve the suspect file and the saved checksums. Check for legitimate timestamp-preserving edits, hardware errors and recent application activity.
3. Compare with an independently trusted version. Restore to another path first and validate it. Avoid overwriting the only copy.
4. Resolve the underlying cause before choosing which version to retain. Acknowledge marks an incident as reviewed. Clearing resolved items only changes the history view. Neither action repairs data, accepts a new checksum or bypasses a health hold.

## Backup and restore

The optional snapshot destination must already exist and be writable by SYSTEM. Use a dedicated, trusted folder that ordinary users cannot modify. Snapshots are unencrypted ZIPs containing config.json, audit.sqlite, a manifest and recovery notes. They contain paths and disk identifiers. Do not post them publicly. Each archive is checked before publication. Retention applies to recognized archives in that directory. A local snapshot on the monitored disk still shares its failure domain. Arrange and verify independent copies separately.

These archives contain checksum state, not your files or email password. For recovery on the original storage layout:

1. Disable scheduled tasks and let active scans exit. Stop the dashboard. Confirm no workers have the databases open. Keep a complete copy of the installation and its state.
2. Extract a trusted archive into a separate protected folder. Compare SHA-256 hashes of audit.sqlite and config.json with manifest.json using Get-FileHash. The manifest alone cannot authenticate an untrusted archive.
3. Verify the archive version, scan root, physical identities and policy. Move the current audit.sqlite and any matching -wal and -shm files aside together. Restore the saved database to Private and the matching configuration to the install root. Never pair a restored database with old sidecars. Keep the original directory ACLs.
4. Run the monitor command below, review the report, then enable tasks and start the dashboard. Older snapshots lose subsequent progress. A replacement volume or changed pool membership requires deliberate identity review before reuse.

~~~powershell
& $python -E -s -S -B "$root\scanner.py" --root $root --mode monitor
~~~

## Maintenance and removal

The installer is for fresh installs. It refuses an existing directory or task set. For a policy change, preserve a stopped backup first. Non-identity settings such as the rate can be edited in the installed configuration using a text editor that preserves large integer values. Avoid rewriting it with Windows PowerShell JSON round-trips. Schedule changes also require updating Task Scheduler. Restart the dashboard after port changes. For scope or hardware changes, preserve the old state and perform a fresh setup after confirming the new layout. Do not simply discard the old baseline when investigating a mismatch.

To uninstall, disable the four named tasks in Task Scheduler. Let active scans finish, stop the dashboard, then unregister only those four tasks. Preserve the installation directory if you need the checksum history. After validating backups, remove the program directory and the installing user's BitrotIntegrity folder under LocalAppData. Remove unused SMTP credentials and review separately retained archives. Monitored files need no changes. A failed preflight or partial install can leave a temporary BitrotCheck directory or application files. Inspect those paths before cleanup.
