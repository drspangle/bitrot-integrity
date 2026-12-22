"""Back up and migrate alert metadata only; preserve checksums and settings."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from notifications import Outbox,load_json,snapshot
from scanner import render_report


def prepare(root,backup):
    root=Path(root).resolve();backup=Path(backup).resolve()
    if not backup.is_relative_to(root/'Private') or not backup.is_dir():raise ValueError('Expected a private backup directory')
    source=root/'Private/notifications.sqlite';target=backup/'notifications-before.sqlite'
    if target.exists():raise ValueError('Refusing to overwrite an earlier alert backup')
    with closing(sqlite3.connect(source.as_uri()+'?mode=ro',uri=True)) as original:
        count=original.execute('SELECT COUNT(*) FROM messages').fetchone()[0]
        with closing(sqlite3.connect(target)) as saved:
            original.backup(saved)
            if saved.execute('PRAGMA quick_check').fetchone()[0]!='ok':raise RuntimeError('Alert backup verification failed')
            if saved.execute('SELECT COUNT(*) FROM messages').fetchone()[0]!=count:raise RuntimeError('Alert backup count differs')
    box=Outbox(root)
    try:
        if box.db.execute('SELECT COUNT(*) FROM messages').fetchone()[0]!=count:raise RuntimeError('Migration changed the message count')
        box.publish()
        status=load_json(root/'Public/status.json');status['alerts']=snapshot(box.db)
        render_report(root,status)
    finally:box.close()
    return dict(backup_verified=True,alert_records_preserved=count,checksum_database_accessed=False)
