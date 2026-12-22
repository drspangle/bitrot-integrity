from pathlib import Path
from contextlib import closing
import json,sqlite3,uuid
import native
from notifications import write_json

def apply(root,destination):
    root=Path(root);cfg=json.loads((root/'config.json').read_text(encoding='utf-8-sig'))
    updated=dict(cfg);updated.update(verification_days=30,independent_backup_dir=destination,backup_keep=14)
    updated['exclude']=list(cfg['exclude'])
    if native.canonical(destination) not in {native.canonical(p) for p in updated['exclude']}:updated['exclude'].append(destination)
    backup=root/'Private'/('before-rolling-'+uuid.uuid4().hex);backup.mkdir()
    (backup/'config.json').write_bytes((root/'config.json').read_bytes())
    with closing(sqlite3.connect(root/'Private/audit.sqlite')) as db:
        value=db.execute("SELECT value FROM state WHERE key='scope'").fetchone()
        if not value or value[0] not in (native.scope(cfg),native.scope(updated)):raise RuntimeError('Unexpected scope')
        with closing(sqlite3.connect(backup/'audit.sqlite')) as dest:
            db.backup(dest)
            if dest.execute('PRAGMA quick_check').fetchall()!=[('ok',)]:raise RuntimeError('Backup integrity failed')
        hashes=db.execute('SELECT COUNT(*) FROM hashes').fetchone()[0]
        ids=[r[0] for r in db.execute('SELECT id,path FROM files') if native.within(r[1],destination)]
        with db:
            for identity in ids:
                db.execute('UPDATE files SET active=0 WHERE id=?',(identity,))
                db.execute("UPDATE initial_queue SET state='exempt' WHERE file_id=?",(identity,))
            db.execute("UPDATE state SET value=? WHERE key='scope'",(native.scope(updated),))
        write_json(root/'config.json',updated)
        if hashes!=db.execute('SELECT COUNT(*) FROM hashes').fetchone()[0]:raise RuntimeError('Hash count changed')
    return dict(backup=str(backup),hashes_preserved=hashes,backup_directory=destination,excluded_existing_records=len(ids))
