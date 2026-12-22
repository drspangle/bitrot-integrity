"""Daily verified snapshots, published atomically for external sync."""
from pathlib import Path
from contextlib import closing
import datetime as dt,hashlib,json,os,sqlite3,tempfile,time,uuid,zipfile
import native

def plain(path):
    path=Path(path).absolute()
    for p in (path,*path.parents):
        if p.exists() and getattr(p.lstat(),'st_file_attributes',0)&native.REPARSE:
            raise RuntimeError('Backup path contains a reparse point')
    return path

def create(audit):
    target=plain(audit.cfg['independent_backup_dir'])
    if audit.policy.allowed(target) or native.within(audit.cfg['scan_root'],target):
        raise RuntimeError('Backup destination must be outside the scan scope')
    if 'volume_serial' in audit.cfg and os.stat(audit.cfg['scan_root']).st_dev!=audit.cfg['volume_serial']:
        raise RuntimeError('Backup volume identity changed')
    if 'backup_serial' in audit.cfg and not target.is_dir():raise RuntimeError('Backup destination unavailable')
    target.mkdir(parents=True,exist_ok=True);plain(target)
    if target.stat().st_dev!=audit.cfg.get('backup_serial',target.stat().st_dev):raise RuntimeError('Backup volume identity changed')
    created=dt.datetime.now(dt.timezone.utc);tag=created.strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8]
    final=target/('BitrotIntegrity-'+tag+'.zip');partial=target/(final.name+'.partial')
    with tempfile.TemporaryDirectory(prefix='backup-stage-',dir=audit.root/'Private') as temp:
        snap=Path(temp)/'audit.sqlite'
        with closing(sqlite3.connect(snap)) as dest:
            audit.db.backup(dest)
            if dest.execute('PRAGMA quick_check').fetchall()!=[('ok',)]:raise RuntimeError('Backup SQLite check failed')
            counts={table:dest.execute('SELECT COUNT(*) FROM '+table).fetchone()[0] for table in ('files','hashes')}
        with snap.open('rb') as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
        config=(audit.root/'config.json').read_bytes()
        manifest=dict(format='BitrotIntegrity-backup-v1',created_utc=created.isoformat(),
            sha256={'audit.sqlite':digest,'config.json':hashlib.sha256(config).hexdigest()},counts=counts)
        try:
            with zipfile.ZipFile(partial,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=1) as z:
                z.write(snap,'audit.sqlite');z.writestr('config.json',config)
                z.writestr('manifest.json',json.dumps(manifest,indent=2))
                z.writestr('RESTORE.txt','Stop all Bitrot Integrity tasks before restoration. Keep a copy of the current database and configuration. Verify SHA-256 values against manifest.json. Restore audit.sqlite and config.json together to the installed Private/audit.sqlite and config.json locations. Do not copy live -wal or -shm files over this snapshot. Use a compatible monitor version, check database integrity and volume identities before resuming. Email credentials are not in this archive. Restoring an older snapshot loses verification progress and baselines created since its date; it never restores media files.\n')
            with zipfile.ZipFile(partial) as z:
                for name,expected in manifest['sha256'].items():
                    with z.open(name) as stream:
                        if hashlib.file_digest(stream,'sha256').hexdigest()!=expected:raise RuntimeError('Archive verification failed')
            os.replace(partial,final)
        finally:partial.unlink(missing_ok=True)
    # Only our explicitly identified, valid archives are eligible for retention.
    owned=[]
    for path in target.glob('BitrotIntegrity-*.zip'):
        if path.is_symlink() or getattr(path.lstat(),'st_file_attributes',0)&native.REPARSE:continue
        try:
            with zipfile.ZipFile(path) as z:m=json.loads(z.read('manifest.json'))
            if m.get('format')=='BitrotIntegrity-backup-v1':owned.append((m['created_utc'],path))
        except (OSError,ValueError,KeyError,zipfile.BadZipFile):continue
    for _,path in sorted(owned,reverse=True)[int(audit.cfg.get('backup_keep',14)):]:path.unlink()
    return dict(created_utc=created.isoformat(),path=str(final),sha256=digest,counts=counts,
                verified=True,offsite_verified=False,retained=min(len(owned),int(audit.cfg.get('backup_keep',14))))

def maintain(audit,health):
    if not audit.cfg.get('independent_backup_dir'):return False
    now=time.time();last=float(audit.get('independent_backup_epoch',0))
    if now-last<86400:return False
    if not health or health.get('safe_to_scan') is not True:
        if now-last>3*86400:audit.alerts.issue('independent-backup','Independent checksum backup needs attention','No verified independent backup in the last three days. Storage health currently prevents a safe backup.')
        return False
    if now-float(audit.get('independent_backup_attempt',0))<3600:return False
    audit.put('independent_backup_attempt',now)
    try:
        result=create(audit)
        audit.put('independent_backup',json.dumps(result));audit.put('independent_backup_epoch',now)
        audit.alerts.resolve('independent-backup')
        return True
    except Exception as exc:
        audit.alerts.issue('independent-backup','Independent checksum backup needs attention',type(exc).__name__+': '+str(exc)[:400]+'. Existing backups and saved checksums were retained.')
        return False
