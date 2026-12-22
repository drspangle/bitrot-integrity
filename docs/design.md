# How verification works

## Two separate clocks

Inventory answers which files are present. Verification answers when their bytes last matched a saved reference. A newly discovered file can appear in inventory long before it has passed an independent comparison.

Each scheduled run starts at the configured root. Parallel directory readers stage metadata in memory. One SQLite writer merges identities and versions in a transaction. Missing records are deactivated only after a readable inventory. A failed walk gets one retry. Unreadable subtrees can still leave gaps. Root walks consume memory proportional to file count.

Identity combines the Windows device number, file index and creation time. A rename that keeps this identity can retain its baseline. Hard links share an identity. Copying to a different volume normally creates a new identity. A changed size or last-write time starts a new generation, with a stability delay before reading. A deletion is not a corruption alarm.

## Reading and comparing

The Windows reader validates the final path of the open handle, rejects reparse points, requests unbuffered reads and checks metadata before and after a block. SHA-256 covers the actual bytes in each 64 MiB block. The last block may be shorter. Each committed block has a saved cursor. A restart may redo the current block. The scanner never writes recovered bytes to the monitored file.

A matching pass updates the last verification time. On mismatch, a second read distinguishes a repeatable discrepancy from inconsistent reads. Both warrant investigation. A missing digest in a completed baseline is an error. Automatically trusting a new digest would destroy evidence.

## Interpreting the dashboard

- **Baselined** means a reference exists for the current file version. A first independent comparison normally becomes eligible one day later.
- **Nightly progress** counts repeat reads and work on new data. It resets by local date. When the byte budget is met, a scan can finish before the end of the window.
- **Rolling coverage** counts bytes in active file versions whose last full comparison falls inside the configured interval. New versions awaiting their first comparison are shown separately.
- **Verification trend** records repeat reads only. Each target starts with total included bytes divided by the interval in days, plus one seventh of overdue bytes for catch-up. The graph retains 30 calendar dates. No record means missing history, not zero verified bytes.
- **Forecasts** assume current or recent throughput and a healthy volume. The daily plan reserves up to one extra quarter of the repeat budget for new data. While both queues have work, the scanner aims for an approximate four-to-one byte ratio. Either queue can borrow spare capacity. The projected rate is an estimate, not a guarantee.

## Fault handling

The health worker checks pinned volume and disk identity, Windows health and, for Storage Spaces, pool membership. Active storage jobs can pause work. A recent matching storage event can hold scans for up to a day. This guard is intentionally host-wide. A warning on another drive can cause a pause without causing that drive to be scanned. Query failures receive up to two retries within a bounded time. Confirmed faults do not wait for repeated missed nights.

After the window, the monitor evaluates coverage once per local date. Three consecutive sampled days with overdue files or repeat reads below 95% of the basic daily pace open one incident. Recovery resets it. Inventory failures on two separate nights without a successful walk also trigger an incident. A single missed target alone does not send mail. Other alerts cover read failures, interrupted workers that miss their recovery window, stale progress and failed snapshots.

## Source map

| Component | Responsibility |
| --- | --- |
| Install.ps1, app/configure.py | Validate policy, discover hardware, install tasks |
| app/native.py, app/stability.py | Windows handles, volume boundaries, read budgets, change timing |
| app/scanner.py, app/database.py | Inventory, worker lifecycle, checksum transactions |
| app/rolling.py, app/policy.py, app/progress.py | Coverage, scheduling, estimates and trend counters |
| app/Read-StorageHealth.ps1, app/health.py | Storage queries, health gates and retries |
| app/notifications.py, app/activity.py, app/Show-DesktopAlerts.ps1 | Incident state, history, delivery and desktop notifications |
| app/dashboard.py, app/alert_controls.py | Loopback UI, request checks and alert controls |
| app/independent_backup.py | Snapshot validation and retention |

The protected SQLite databases are operational state. The monitor does not defend against a malicious administrator who can replace the database or the executable. A compromised machine, faulty memory or an already corrupted initial copy can invalidate assumptions. Keep recovery copies in a separate trust domain.
