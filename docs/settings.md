# Settings

Copy settings.example.json to settings.local.json. The example has no selected drive. All fields must be present. JSON numbers below are integers. Paths must be absolute local Windows paths. A root like E:/Archive is illustrative.

| Field | Default | Meaning |
| --- | --- | --- |
| scan_root | null | Required existing directory on fixed local NTFS. Whole data volumes are supported. A whole Windows system volume is refused. |
| exclude | [] | Exact paths to omit beneath the root, including descendants. No globs. |
| exclude_extensions | [] | Case-insensitive suffixes including the dot, such as [".tmp", ".part"]. |
| scan_start_hour | 1 | Local start hour, 0 through 22. |
| scan_end_hour | 7 | Exclusive local end hour, 1 through 23, later than start on the same day. |
| bytes_per_second | 100000000 | Read ceiling from 1 to 1000000000 bytes/s. Pick a realistic rate. A block must fit within a window to commit progress. |
| verification_days | 30 | Rolling coverage goal from 3 to 365 days. The history chart always displays 30 dates. |
| quiet_seconds | 86400 | Wait after modification, from 0 to 2592000 seconds. Future timestamps use first observation. |
| inventory_workers | 4 | Parallel directory readers, 1 to 16. These collect metadata. |
| initial_workers | 2 | Readers for the optional uncapped first pass, 1 to 16. Keep unchanged during that pass. |
| background_io | true | Request Windows background priority for regular scans. |
| pause_when_busy | false | When enabled, pause under high disk latency and queue depth. If counters fail to initialize, limit reads to 50 MB/s. |
| dashboard_port | 8765 | Free loopback TCP port from 1024 to 65535. |
| independent_backup_dir | null | Optional existing, dedicated and access-controlled folder for checksum state. Prefer separate storage. A directory inside the scan tree is automatically excluded. |
| backup_keep | 14 | Retain 1 to 365 recognized snapshot archives in that destination. |

Whole-volume inventories skip the Windows recycle bin and System Volume Information. Reparse points, including junctions and many cloud placeholders, are skipped. Only the default data stream of ordinary files is checked. There is no network share support.

## Sizing the rotation

Divide included bytes by verification days, then divide by available seconds per night. For a synthetic 12 TB collection with 30 days and six hours per night, the minimum sustained repeat-read rate is about 18.5 MB/s. At 80% of read time allocated to repeat checks, allow at least 23.2 MB/s of total throughput. Leave additional headroom for small files, new arrivals, maintenance and missed windows.

Use the dashboard's measured rate. The configured cap is a ceiling. Metadata traversal and database work take time too. Avoid raising concurrency on a busy disk without measuring its effect.

## What gets discovered locally

Installation captures the NTFS volume identity, disk ID and Python volume serial. For Storage Spaces it also records the pool ID and the set of member IDs. It does not assume a disk count, controller model, user SID or time zone. It binds the desktop task to the installing account. The generated config.json stays on the machine. Never publish that file.

Editing settings.local.json does not change an installed copy. See the [maintenance procedure](operations.md) before changing policy. Never edit the stored scope, block size or hardware IDs just to silence an alert.
