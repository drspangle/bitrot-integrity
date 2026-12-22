"""Resumable, read-only file-content audit."""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import html
import hashlib
import json
import logging
import os
from pathlib import Path
import sqlite3
import subprocess
import time
import threading
import traceback
import uuid

import database
import native
from policy import nightly, window_end, recovery_deadline
from stability import ready_at, migrate as migrate_stability
from progress import panel as progress_panel, CSS as progress_css
from health import check as check_storage_health
from activity import retry_history, render as render_activity, CSS as activity_css
from notifications import Outbox, load_json, stamp, write_json, snapshot, replace_with_retry
import alert_controls
import rolling
import independent_backup
INITIAL_WORKERS = 8


class Audit:
    def __init__(self, root, cfg):
        self.root, self.cfg = Path(root), cfg
        self.policy = native.Policy(cfg['scan_root'], cfg['exclude'],cfg.get('exclude_extensions',[]))
        self.block = int(cfg.get('block_bytes', 64 * 1024 * 1024))
        if self.block < native.ALIGNMENT or self.block % native.ALIGNMENT:
            raise ValueError('Block size must be aligned')
        marker = self.root / 'Private' / 'baseline-created.json'
        if marker.exists() and not (self.root / 'Private' / 'audit.sqlite').exists():
            raise RuntimeError('The existing checksum database is missing; refusing to silently start over')
        self.db = database.connect(self.root / 'Private' / 'audit.sqlite')
        self.db.executescript('''
          CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS files(
            id TEXT PRIMARY KEY,path TEXT NOT NULL,size INTEGER NOT NULL,mtime INTEGER NOT NULL,
            generation INTEGER NOT NULL DEFAULT 1,cursor INTEGER NOT NULL DEFAULT 0,
            complete INTEGER NOT NULL DEFAULT 0,baseline_bytes INTEGER NOT NULL DEFAULT 0,
            baseline_finished REAL NOT NULL DEFAULT 0,last_verified REAL NOT NULL DEFAULT 0,
            seen INTEGER NOT NULL,active INTEGER NOT NULL DEFAULT 1,next_due REAL NOT NULL DEFAULT 0,
            failures INTEGER NOT NULL DEFAULT 0,last_error TEXT);
          CREATE INDEX IF NOT EXISTS files_due ON files(active,next_due,complete,last_verified);
          CREATE INDEX IF NOT EXISTS files_order ON files(active,complete,last_verified,baseline_finished,id,next_due);
          CREATE TABLE IF NOT EXISTS hashes(
            file_id TEXT NOT NULL,generation INTEGER NOT NULL,block INTEGER NOT NULL,
            digest TEXT NOT NULL,PRIMARY KEY(file_id,generation,block),
            FOREIGN KEY(file_id) REFERENCES files(id));
          CREATE TABLE IF NOT EXISTS directories(path TEXT PRIMARY KEY,after_name TEXT NOT NULL DEFAULT '');
          CREATE TABLE IF NOT EXISTS discovery_errors(path TEXT PRIMARY KEY,error TEXT NOT NULL,first_seen REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS versions(file_id TEXT,generation INTEGER,reason TEXT,changed REAL,
            PRIMARY KEY(file_id,generation));
          CREATE TABLE IF NOT EXISTS initial_queue(
            file_id TEXT PRIMARY KEY,slot INTEGER NOT NULL,state TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS initial_slots ON initial_queue(slot,state,file_id);
          CREATE INDEX IF NOT EXISTS files_rolling_old ON files(last_verified,complete,baseline_finished,id,next_due) WHERE active=1 AND last_verified>0;
          CREATE INDEX IF NOT EXISTS files_rolling_new ON files(last_verified,complete,baseline_finished,id,next_due) WHERE active=1 AND last_verified=0;
        ''')
        self.alerts = Outbox(self.root)
        existing = self.get('block_bytes')
        if existing and int(existing) != self.block:
            raise ValueError('Cannot change block size for an existing baseline')
        self.put('block_bytes', self.block)
        scope = native.scope(cfg)
        if self.get('scope') and self.get('scope') != scope:
            raise RuntimeError('The saved scan scope differs from the installed configuration')
        self.put('scope',scope)
        migrate_stability(self.db,self.cfg.get('quiet_seconds',86400))
        if not marker.exists(): write_json(marker, {'created_utc':stamp()})

    def close(self):
        self.alerts.close()
        self.db.close()

    def get(self, key, default=None):
        row = self.db.execute('SELECT value FROM state WHERE key=?', (key,)).fetchone()
        return row[0] if row else default

    def put(self, key, value):
        with self.db:
            self.db.execute('INSERT OR REPLACE INTO state VALUES(?,?)', (key, str(value)))

    def adopt(self, path, st, epoch, now):
        if not self.policy.allowed_file(path):return None
        identity = native.key(st)
        old = self.db.execute('SELECT * FROM files WHERE id=?', (identity,)).fetchone()
        changed = old and (old['size'], old['mtime']) != native.version(st)
        # Rename/hard-link handling follows file identity, not its display name.
        # Size/last-write changes establish a new version after a quiet period.
        # This intentionally does not detect incorrect application writes.
        with self.db:
            if old:
                self.db.execute('UPDATE files SET path=?,seen=?,active=1 WHERE id=?',
                                (str(path), epoch, identity))
                if changed:
                    self.db.execute('INSERT OR REPLACE INTO versions VALUES(?,?,?,?)',
                        (identity, old['generation'], 'size or last-write metadata changed', now))
                    self.db.execute('UPDATE files SET size=?,mtime=?,generation=generation+1,cursor=0,'
                        'complete=0,baseline_bytes=0,baseline_finished=0,last_verified=0,next_due=0,'
                        'failures=0,last_error=NULL,observed_since=? WHERE id=?', (st.st_size, st.st_mtime_ns, now, identity))
            else:
                self.db.execute('INSERT INTO files(id,path,size,mtime,seen,observed_since) VALUES(?,?,?,?,?,?)',
                                (identity, str(path), st.st_size, st.st_mtime_ns, epoch, now))
        if changed:
            self.alerts.resolve('content:' + identity, now)
            self.alerts.resolve('read:' + identity, now)
        return identity

    def confirmed_missing(self, path):
        """Require a healthy root and a readable parent missing the entry."""
        root = Path(self.cfg['scan_root'])
        child = Path(path)
        if not self.policy.allowed(path) or child == root:
            return False
        try:
            if not root.is_dir():
                return False
            if 'volume_serial' in self.cfg and root.stat().st_dev != self.cfg['volume_serial']:
                return False
            while child != root and native.within(child.parent, root):
                try:
                    with native.Reader(str(child.parent), self.policy, directory=True):
                        with os.scandir(child.parent) as entries:
                            return all(entry.name.casefold() != child.name.casefold() for entry in entries)
                except FileNotFoundError:
                    child = child.parent
        except (OSError, native.FileBusy, native.ExcludedPath):
            return False
        return False

    def reconcile_missing_folders(self):
        # Older versions recorded a vanished queued folder as an access error.
        if self.db.execute('SELECT 1 FROM directories LIMIT 1').fetchone():
            return
        paths = self.db.execute("SELECT path FROM discovery_errors WHERE error='FileNotFoundError'").fetchall()
        missing = [(row[0],) for row in paths if self.confirmed_missing(row[0])]
        if not missing:
            return
        with self.db:
            self.db.executemany("DELETE FROM discovery_errors WHERE path=? AND error='FileNotFoundError'", missing)
            self.db.execute("INSERT OR REPLACE INTO state VALUES('next_inventory','0')")
        if not self.db.execute('SELECT 1 FROM discovery_errors LIMIT 1').fetchone():
            self.alerts.resolve('inventory')

    def read_folder(self,path):
        children,files,errors=[],[],[]
        try:
            with native.Reader(path,self.policy,directory=True), os.scandir(path) as entries:
                for entry in entries:
                    child=entry.path
                    if not self.policy.allowed(child):continue
                    try:
                        st=os.stat(child,follow_symlinks=False)
                        if st.st_file_attributes & native.REPARSE:continue
                        if st.st_file_attributes & 0x10:children.append(child)
                        elif self.policy.allowed_file(child):
                            files.append((native.key(st),child,*native.version(st)))
                    except FileNotFoundError:
                        continue
                    except OSError as exc:errors.append((child,type(exc).__name__))
        except FileNotFoundError:
            if not self.confirmed_missing(path):errors.append((path,'FileNotFoundError'))
        except (OSError,native.FileBusy,native.ExcludedPath) as exc:
            errors.append((path,type(exc).__name__))
        return children,files,errors

    def inventory_outcome(self,ok,day=None):
        day=day or dt.date.today().isoformat()
        failures=int(self.get('inventory_failed_nights',0))
        if ok:
            failures=0
            self.alerts.resolve('inventory')
            self.alerts.resolve('inventory-stalled')
        elif self.get('inventory_failure_day')!=day:
            failures+=1
        self.put('inventory_failure_day','' if ok else day)
        self.put('inventory_failed_nights',failures)
        if failures>=2:
            self.alerts.issue('inventory','Folder inventory repeatedly incomplete',
                'Discovery failed on at least two separate nights. Previous checksums are retained. See inventory status.')

    def nightly_inventory(self,budget,health):
        # A new root walk every run, independent of rolling byte targets.
        # Only this thread writes SQLite. Workers collect metadata only.
        base=self.cfg['scan_root']
        serial=self.cfg.get('volume_serial')
        def guard():
            if serial is not None and os.stat(base).st_dev!=serial:
                raise RuntimeError('Unexpected inventory volume')
        guard()
        start=time.time()
        pending=deque([base])
        scanned=0
        errors=[]
        staged={}
        def publish():
            self.walk_progress=(scanned,len(pending),len(errors))
            self.report('Discovering folders',health)
        if float(self.get('inventory_started',0)) and self.get('walk_day') and self.get('walk_day')!=dt.date.today().isoformat():
            self.inventory_outcome(False,self.get('walk_day'))
        self.put('walk_day',dt.date.today().isoformat())
        self.put('inventory_started',start)
        publish()
        tick=time.monotonic()
        try:
            with ThreadPoolExecutor(max_workers=int(self.cfg.get("inventory_workers",4))) as pool:
                for attempt in range(2):
                    if attempt:
                        # Rewalk from the root so even a locked parent is retried
                        # with all its descendants. Discard partial observations.
                        pending.append(base)
                        staged.clear()
                        errors.clear()
                        scanned=0
                    while pending:
                        budget.check()
                        batch=[pending.popleft() for _ in range(min(100,len(pending)))]
                        for children,files,failed in pool.map(self.read_folder,batch):
                            pending.extend(children)
                            for item in files:staged[item[0]]=item
                            errors.extend(failed)
                            scanned+=1
                        if scanned==1 or time.monotonic()-tick>=15:
                            publish()
                            tick=time.monotonic()
                    if not errors:break
            guard()
            budget.check()
            self.merge_inventory(staged,errors,start,scanned)
            self.inventory_outcome(not errors)
            return not errors
        except native.BudgetExpired:
            self.put('inventory_pending',len(pending) or 1)
            self.put('inventory_started',0)
            self.inventory_outcome(False)
            raise
        finally:
            self.walk_progress=None

    def merge_inventory(self,staged,errors,start,scanned):
        epoch=int(self.get('inventory_epoch',0))+1
        db=self.db
        with db:
            db.execute('CREATE TEMP TABLE walk(id TEXT PRIMARY KEY,path TEXT,size INTEGER,mtime INTEGER)')
            db.executemany('INSERT INTO walk VALUES(?,?,?,?)',staged.values())
            changed=[row[0] for row in db.execute('SELECT f.id FROM files f JOIN walk w ON f.id=w.id WHERE f.size<>w.size OR f.mtime<>w.mtime')]
            db.execute("INSERT OR REPLACE INTO versions SELECT f.id,f.generation,'size or last-write metadata changed',? FROM files f JOIN walk w ON f.id=w.id WHERE f.size<>w.size OR f.mtime<>w.mtime",(start,))
            db.execute('''UPDATE files AS f SET size=w.size,mtime=w.mtime,generation=generation+1,
                cursor=0,complete=0,baseline_bytes=0,baseline_finished=0,last_verified=0,next_due=0,
                failures=0,last_error=NULL,observed_since=? FROM walk w
                WHERE f.id=w.id AND (f.size<>w.size OR f.mtime<>w.mtime)''',(start,))
            db.execute('''UPDATE files AS f SET path=w.path,active=1 FROM walk w
                WHERE f.id=w.id AND (f.path<>w.path OR f.active=0)''')
            added=db.execute('''INSERT INTO files(id,path,size,mtime,seen,observed_since)
                SELECT id,path,size,mtime,?,? FROM walk w WHERE NOT EXISTS
                (SELECT 1 FROM files f WHERE f.id=w.id)''',(epoch,start)).rowcount
            if not errors:
                db.execute('UPDATE files SET active=0 WHERE active=1 AND NOT EXISTS (SELECT 1 FROM walk w WHERE w.id=files.id)')
            db.execute('DROP TABLE walk')
            db.execute('DELETE FROM directories')
            db.execute('DELETE FROM discovery_errors')
            db.executemany('INSERT OR REPLACE INTO discovery_errors VALUES(?,?,?)',[(p,e,start) for p,e in errors])
            state=dict(inventory_epoch=epoch,inventory_started=0,inventory_scanned=scanned,
                inventory_pending=0,inventory_added=added,inventory_attempt=start,next_inventory=0)
            if not errors:state['last_complete_inventory']=time.time()
            db.executemany('INSERT OR REPLACE INTO state VALUES(?,?)',state.items())
        for identity in changed:
            self.alerts.resolve('content:'+identity,start)
            self.alerts.resolve('read:'+identity,start)

    def inventory(self, seconds, overall_budget):
        now = time.time()
        pending = self.db.execute('SELECT COUNT(*) FROM directories').fetchone()[0]
        if not pending:
            if now < float(self.get('next_inventory', 0)):
                return
            epoch = int(self.get('inventory_epoch', 0)) + 1
            self.put('inventory_epoch', epoch)
            self.put('inventory_started', now)
            with self.db:
                self.db.execute('DELETE FROM discovery_errors')
                self.db.execute('INSERT INTO directories(path) VALUES(?)', (self.cfg['scan_root'],))
        epoch = int(self.get('inventory_epoch'))
        deadline = min(overall_budget.deadline, time.monotonic() + seconds)
        while time.monotonic() < deadline:
            overall_budget.check()
            directory = self.db.execute('SELECT * FROM directories ORDER BY path LIMIT 1').fetchone()
            if not directory:
                # Missing-file bookkeeping is valid only after a complete, readable walk.
                failed = self.db.execute('SELECT COUNT(*) FROM discovery_errors').fetchone()[0]
                if not failed:
                    with self.db:
                        self.db.execute('UPDATE files SET active=0 WHERE seen<>?', (epoch,))
                    self.put('last_complete_inventory', now)
                    self.alerts.resolve('inventory', now)
                else:
                    self.alerts.issue('inventory', 'Some folders could not be inventoried',
                        str(failed) + ' folders were not readable. Coverage is incomplete; '
                        'previous records and checksums have been retained.', now)
                self.put('next_inventory', now + 86400)
                self.put('inventory_started', 0)
                return
            path = directory['path']
            try:
                # Hold the directory against renaming; verify its final location before
                # enumeration. Excluded directories never enter this queue.
                with native.Reader(path, self.policy, directory=True):
                    names = []
                    with os.scandir(path) as entries:
                        for entry in entries:
                            if time.monotonic() >= deadline:
                                return
                            if self.policy.allowed(entry.path):
                                names.append(entry.name)
                    names.sort(key=lambda v: (v.casefold(), v))
                    last = directory['after_name']
                    for name in names:
                        if last and (name.casefold(), name) <= (last.casefold(), last):
                            continue
                        if time.monotonic() >= deadline:
                            return
                        overall_budget.check()
                        child = os.path.join(path, name)
                        try:
                            st = os.stat(child, follow_symlinks=False)
                            if not (st.st_file_attributes & native.REPARSE):
                                if st.st_file_attributes & 0x10:
                                    with self.db:
                                        self.db.execute('INSERT OR IGNORE INTO directories(path) VALUES(?)', (child,))
                                else:
                                    self.adopt(child, st, epoch, now)
                        except FileNotFoundError:
                            pass  # Ordinary rename/deletion during discovery.
                        except OSError as exc:
                            with self.db:
                                self.db.execute('INSERT OR REPLACE INTO discovery_errors VALUES(?,?,?)',
                                                (child, type(exc).__name__, now))
                        with self.db:
                            self.db.execute('UPDATE directories SET after_name=? WHERE path=?', (name, path))
                with self.db:
                    self.db.execute('DELETE FROM directories WHERE path=?', (path,))
            except native.ExcludedPath:
                with self.db:
                    self.db.execute('DELETE FROM directories WHERE path=?', (path,))
            except native.FileBusy:
                # Retry this directory on a later run; do not turn a transient
                # sharing conflict into a deletion or a claimed complete walk.
                return
            except OSError as exc:
                if not os.path.isdir(self.cfg['scan_root']):
                    raise OSError('The monitored volume is unavailable') from exc
                if isinstance(exc, FileNotFoundError) and self.confirmed_missing(path):
                    # A later walk discovers moved entries by stable file ID.
                    with self.db:
                        self.db.execute('DELETE FROM directories WHERE path=?', (path,))
                    continue
                with self.db:
                    self.db.execute('INSERT OR REPLACE INTO discovery_errors VALUES(?,?,?)',
                                    (path, type(exc).__name__, now))
                    self.db.execute('DELETE FROM directories WHERE path=?', (path,))

    def process_one(self, budget, now=None, initial_slot=None):
        now = time.time() if now is None else now
        budget.check()
        self.last_candidate = None
        if getattr(self,'rolling_enabled',False) and initial_slot is None:
            selected=rolling.candidate(self,now)
            if selected is None:return False
            self.current_file=selected['id']
        selector=''
        parameters=[now]
        if initial_slot is not None:
            selector=" AND id IN(SELECT file_id FROM initial_queue WHERE slot=? AND state='pending') "
            parameters.append(initial_slot)
        current=getattr(self,'current_file',None)
        row=None
        if current:
            row=self.db.execute('SELECT * FROM files WHERE active=1 AND next_due<=? AND id=? '+selector,
                [now,current]+parameters[1:]).fetchone()
        if row is None:
            if initial_slot is not None:
                row=self.db.execute("SELECT f.* FROM initial_queue q JOIN files f ON f.id=q.file_id "
                    "WHERE q.slot=? AND q.state='pending' AND f.active=1 AND f.next_due<=? ORDER BY q.file_id LIMIT 1",
                    (initial_slot,now)).fetchone()
            else:
                row = self.db.execute('SELECT * FROM files INDEXED BY files_order WHERE active=1 AND next_due<=? '+
                    'ORDER BY complete,last_verified,baseline_finished,id LIMIT 1', parameters).fetchone()
        if row is None:
            return False
        identity = row['id']
        self.last_candidate = identity
        self.current_file = identity
        eligible_at=ready_at(row,self.cfg.get('quiet_seconds',86400),now)
        if now<eligible_at:
            with self.db:
                self.db.execute('UPDATE files SET next_due=? WHERE id=?',
                    (max(now+3600,eligible_at), identity))
            return True
        try:
            with native.Reader(row['path'], self.policy) as reader:
                if native.key(reader.stat) != identity:
                    with self.db:
                        self.db.execute('UPDATE files SET active=0 WHERE id=?', (identity,))
                    self.adopt(row['path'], reader.stat, int(self.get('inventory_epoch', 1)), now)
                    return True
                if native.version(reader.stat) != (row['size'], row['mtime']):
                    self.adopt(row['path'], reader.stat, int(self.get('inventory_epoch', 1)), now)
                    return True
                if 'volume_serial' in self.cfg and reader.stat.st_dev != self.cfg['volume_serial']:
                    raise RuntimeError('The opened file is on a different volume')
                block_index = row['cursor']
                offset = block_index * self.block
                length = min(self.block, row['size'] - offset)
                digest = reader.digest(offset, length, budget)
                old = self.db.execute('SELECT digest FROM hashes WHERE file_id=? AND generation=? AND block=?',
                    (identity, row['generation'], block_index)).fetchone()
                if old and old['digest'] != digest:
                    confirm = reader.digest(offset, length, budget)
                    if confirm != old['digest']:
                        wording = ('Repeated reads disagree with the saved checksum.' if confirm == digest
                                   else 'Repeated reads are inconsistent with each other and the saved checksum.')
                        self.alerts.issue('content:' + identity, 'A file has an unexplained content difference',
                            row['path'] + '\n' + wording + '\nBlock starts at byte ' + str(offset) +
                            '. No size or last-write change was recorded. The original checksum is preserved; '
                            'the file has not been changed. Restore or replace it from a trusted copy if needed.', now)
                        with self.db:
                            self.db.execute('UPDATE files SET next_due=?,last_error=? WHERE id=?',
                                (now + 86400, 'Unexplained content mismatch', identity))
                        return True
                    # A transient mismatch is still worth surfacing: it can indicate
                    # an unstable read path. Do not overwrite the original checksum.
                    self.alerts.issue('unstable:' + identity, 'A file read was inconsistent',
                        row['path'] + '\nAn initial read differed; a second uncached read matched. '
                        'The baseline was retained. Check the storage path if this recurs.', now)
                count = max(1, (row['size'] + self.block - 1) // self.block)
                complete_pass = block_index + 1 >= count
                with self.db:
                    if getattr(self,'rolling_enabled',False) and initial_slot is None:
                        rolling.checkpoint(self,length)
                    if old is None:
                        if row['complete']:
                            raise RuntimeError('A baseline checksum is missing; refusing to recreate it silently')
                        self.db.execute('INSERT INTO hashes VALUES(?,?,?,?)',
                                        (identity, row['generation'], block_index, digest))
                        self.db.execute('UPDATE files SET baseline_bytes=baseline_bytes+? WHERE id=?', (length, identity))
                    if complete_pass:
                        self.db.execute('UPDATE files SET cursor=0,complete=1,next_due=?,failures=0,last_error=NULL,'
                            'baseline_finished=CASE WHEN complete=0 THEN ? ELSE baseline_finished END,'
                            'last_verified=CASE WHEN complete=1 THEN ? ELSE last_verified END WHERE id=?',
                            (now + 86400, now, now, identity))
                        # Retain the current generation and one previous baseline.
                        self.db.execute('DELETE FROM hashes WHERE file_id=? AND generation<?',
                                        (identity, row['generation'] - 1))
                        self.db.execute('DELETE FROM versions WHERE file_id=? AND generation<?',
                                        (identity, row['generation'] - 1))
                    else:
                        self.db.execute('UPDATE files SET cursor=cursor+1,failures=0,last_error=NULL WHERE id=?', (identity,))
                self.alerts.resolve('read:' + identity, now)
                self.alerts.resolve('content:' + identity, now)
                self.put('last_progress', now)
                return True
        except native.ExcludedPath:
            with self.db:
                self.db.execute('UPDATE files SET active=0 WHERE id=?', (identity,))
            return True
        except native.FileBusy:
            with self.db:
                self.db.execute('UPDATE files SET next_due=? WHERE id=?', (now + 86400, identity))
            return True
        except FileNotFoundError:
            if not os.path.isdir(self.cfg['scan_root']):
                raise OSError('The monitored volume is unavailable')
            with self.db:
                self.db.execute('UPDATE files SET active=0 WHERE id=?', (identity,))
            self.alerts.resolve('content:' + identity, now)
            self.alerts.resolve('read:' + identity, now)
            return True
        except OSError as exc:
            with self.db:
                self.db.execute('UPDATE files SET failures=failures+1,next_due=?,last_error=? WHERE id=?',
                                (now + 86400, type(exc).__name__, identity))
            if row['failures'] >= 1:
                self.alerts.issue('read:' + identity, 'A file could not be read on repeated checks',
                    row['path'] + '\n' + type(exc).__name__ + '. Coverage for this file is incomplete. '
                    'No repair or modification was attempted.', now)
            return True

    def report(self, phase, health=None, budget=None):
        self.last_report_phase=phase
        try:
            result=self._report(phase,health,budget)
        except sqlite3.Error:
            raise  # Never hide corruption or failure to save checksum state.
        except Exception as exc:
            logging.getLogger(__name__).exception('Dashboard refresh failed; checksum scanning continues')
            failures=int(self.get('dashboard_publish_failures',0))+1
            self.put('dashboard_publish_failures',failures)
            self.put('dashboard_publish_error',type(exc).__name__+': '+str(exc)[:600])
            if failures>=3:
                self.alerts.issue('dashboard-publication','The status page is not refreshing',
                    'Repeated dashboard refresh attempts failed. Checksum work continues independently; the displayed progress may be stale.')
            return {'phase':phase,'report_error':str(exc)}
        if int(self.get('dashboard_publish_failures',0)):
            self.put('dashboard_publish_failures',0)
            self.put('dashboard_publish_error','')
        self.alerts.resolve('dashboard-publication')
        return result

    def _report(self, phase, health=None, budget=None):
        totals = dict(self.db.execute('SELECT COUNT(*) AS files,COALESCE(SUM(size),0) AS bytes,'
            'COALESCE(SUM(baseline_bytes),0) AS baseline_bytes,COALESCE(SUM(complete),0) AS baseline_files,'
            'COALESCE(SUM(CASE WHEN last_verified>0 THEN 1 ELSE 0 END),0) AS verified_files,'
            'COALESCE(SUM(CASE WHEN last_verified>0 THEN size WHEN complete=1 THEN MIN(size,cursor*?) ELSE 0 END),0) AS verified_bytes,'
            'MIN(CASE WHEN last_verified>0 THEN last_verified END) AS oldest_verified '
            'FROM files WHERE active=1',(self.block,)).fetchone())
        alerts_published=self.alerts.publish()
        alerts = snapshot(self.alerts.db)
        result = dict(email_enabled=(self.root/'Private/email.json').exists(),updated_utc=stamp(), phase=phase, dashboard_url='http://127.0.0.1:%d/'%int(self.cfg.get('dashboard_port',8765)), scope=self.cfg['scan_root'],
            excluded=self.cfg['exclude']+['*'+x+' (all folders)' for x in self.cfg.get('exclude_extensions',[])], totals=totals,
            last_complete_inventory=self.get('last_complete_inventory'),
            directories_remaining=self.db.execute('SELECT COUNT(*) FROM directories').fetchone()[0],
            unreadable_inventory_entries=self.db.execute('SELECT COUNT(*) FROM discovery_errors').fetchone()[0],
            last_run_utc=self.get('last_run_utc'), last_finish_utc=self.get('last_finish_utc'),
            last_run_bytes=self.get('last_run_bytes'), last_progress=self.get('last_progress'),
            health=health, scan_enabled=True, alerts=alerts,retry_history=retry_history(self.root,health),nightly_policy=nightly(self.cfg),
            last_run_seconds=self.get('last_run_seconds'),
            last_run_MBps=self.get('last_run_MBps'),
            throughput_probe=json.loads(self.get('throughput_probe','null')))
        walk=getattr(self,'walk_progress',None)
        result['inventory_scanned']=int(self.get('inventory_scanned',0))
        result['inventory_added']=int(self.get('inventory_added',0))
        result['inventory_failed_nights']=int(self.get('inventory_failed_nights',0))
        result['directories_remaining']+=int(self.get('inventory_pending',0))
        if walk:
            result['inventory_scanned'],result['directories_remaining'],result['unreadable_inventory_entries']=walk
        if self.cfg.get('verification_days'):
            result['rolling']=rolling.status(self)
        result['independent_backup']=json.loads(self.get('independent_backup','null'))
        if self.get('initial_state'):
            initial=dict(self.db.execute('SELECT COUNT(*) AS files,COALESCE(SUM(f.size),0) AS bytes,'
                "COALESCE(SUM(CASE WHEN q.state='done' THEN 1 ELSE 0 END),0) AS completed_files,"
                "COALESCE(SUM(CASE WHEN q.state='deferred' THEN 1 ELSE 0 END),0) AS deferred_files,"
                "COALESCE(SUM(CASE WHEN q.state='exempt' THEN 1 ELSE 0 END),0) AS exempt_files,"
                "COALESCE(SUM(CASE WHEN q.state='pending' THEN MAX(0,f.size-f.baseline_bytes) ELSE 0 END),0) AS bytes_remaining "
                'FROM initial_queue q JOIN files f ON f.id=q.file_id').fetchone())
            initial.update(state=self.get('initial_state'), started_utc=self.get('initial_started_utc'),
                finished_utc=self.get('initial_finished_utc'),
                measured_MBps=float(self.get('initial_MBps',0)),
                runtime_seconds=float(self.get('initial_runtime_seconds',0)),
                worker_active=bool(getattr(self,'initial_active',False)),
                last_interruption=self.get('initial_interruption'),
                last_interrupted_utc=self.get('initial_interrupted_utc'))
            rate=initial['measured_MBps']*1e6
            initial['estimated_hours_remaining']=initial['bytes_remaining']/rate/3600 if rate>0 and initial['worker_active'] else None
            result['initial']=initial
        if budget:
            result['current_run_bytes'] = budget.bytes
            result['busy_pause_seconds'] = round(budget.paused, 1)
            elapsed=max(.001,time.monotonic()-self.run_started) if hasattr(self,'run_started') else 0
            result['current_run_seconds']=elapsed
            result['current_run_MBps']=budget.bytes/elapsed/1e6 if elapsed else 0
            result['current_run_active']=phase in ('Scanning','Short throughput check')
        errors=[]
        for publish in (lambda:write_json(self.root / 'Public' / 'status.json', result),lambda:render_report(self.root,result)):
            try:publish()
            except Exception as exc:errors.append(type(exc).__name__+': '+str(exc))
        if alerts_published is False:errors.append('Public alert snapshot unavailable')
        if errors:raise RuntimeError('; '.join(errors))
        return result


def report_html(status,interactive=False,token='',recheck=None):
    esc = html.escape
    totals = status['totals']
    def tb(value): return '%.3f TB' % (float(value) / 1e12)
    cards = [('Status', status['phase']), ('Files discovered', f"{totals['files']:,}"),
        ('Data discovered', tb(totals['bytes'])), ('Baseline recorded', tb(totals['baseline_bytes'])),
        ('Files verified against a prior baseline', f"{totals['verified_files']:,}"),
        ('Folders left in this inventory', str(status['directories_remaining'])),
        ('Last complete inventory (UTC)', stamp(float(status['last_complete_inventory'])) if status['last_complete_inventory'] else 'Not completed yet'),
        ('Unreadable inventory entries', str(status['unreadable_inventory_entries'])),
        ('Last scheduled run (UTC)', status['last_run_utc'] or 'Not run yet'),
        ('Last run finished (UTC)', status['last_finish_utc'] or 'Not completed yet')]
    initial=status.get('initial')
    schedule=status['nightly_policy']
    cards += [('Nightly schedule (local)',schedule['label']),
        ('Read ceiling',f"{schedule['bytes_per_second']/1e6:.0f} MB/s")]
    if status.get('last_run_MBps'):
        cards.append(('Last nightly average',f"{float(status['last_run_MBps']):.1f} MB/s"))
    if status.get('throughput_probe'):
        probe=status['throughput_probe']
        cards.append(('Latest short throughput check',f"{probe['effective_MBps']:.1f} MB/s"))
    if initial:
        initial_label=initial['state']
        if initial_label in ('running','inventory') and not initial['worker_active']:
            initial_label='Interrupted; saved progress retained'
        cards += [('Initial baseline',initial_label),('Initial files completed',f"{initial['completed_files']:,} / {initial['files']:,}"),
            ('Initial files deferred',str(initial['deferred_files'])),('Initial bytes remaining',tb(initial['bytes_remaining'])),
            ('Measured initial read rate' if initial['worker_active'] else 'Last measured initial read rate',f"{initial['measured_MBps']:.1f} MB/s")]
        cards.append(('Initial worker currently running','Yes' if initial['worker_active'] else 'No'))
        if initial.get('exempt_files'):cards.append(('Initial files subsequently exempted',str(initial['exempt_files'])))
        if initial['estimated_hours_remaining'] is not None and initial['state']=='running':
            cards.append(('Estimated initial time remaining',f"{initial['estimated_hours_remaining']:.1f} hours (current run rate)"))
    rows = ''.join('<tr><th>' + esc(k) + '</th><td>' + esc(str(v)) + '</td></tr>' for k,v in cards)
    issues = alert_controls.incidents(status,interactive)
    mail_error = status['alerts'].get('email_problem')
    if mail_error: issues += '<article><h3>Email delivery needs attention</h3><p>' + esc(mail_error) + '</p></article>'
    excluded = ''.join('<li>' + esc(p) + '</li>' for p in status['excluded'])
    document = '''<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="refresh" content="60">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Volume Integrity Status</title>
<style>'''+progress_css+activity_css+alert_controls.CSS+'''</style><body><main><p class="eyebrow">Storage integrity</p><h1>Volume Integrity Status</h1>'''
    try:
        document+=rolling.panel(status)
        document+=progress_panel(status)
    except Exception:
        # Keep display failures separate from scan/health/database failures.
        logging.getLogger(__name__).exception('Progress display unavailable')
        document+='<p>Progress and ETC display temporarily unavailable. Integrity checks can continue; storage health safeguards still apply.</p>'
    try:
        last=float(status.get('last_complete_inventory') or 0)
        when=('<time datetime="'+stamp(last)+'">'+stamp(last)+'</time>') if last else 'Never'
        state=('In progress' if status['phase']=='Discovering folders' else
            'Incomplete' if status.get('inventory_failed_nights') or status['directories_remaining'] or status['unreadable_inventory_entries'] else
            'Overdue' if time.time()-last>36*3600 else 'Current')
        document+=f"""<section><h2>Folder inventory · {state}</h2>
        <p>Last complete inventory <strong>{when}</strong></p>
        <p>{int(status.get('inventory_scanned',0)):,} folders visited · {int(status['directories_remaining']):,} queued ·
        {int(status['unreadable_inventory_entries']):,} unresolved entries · {int(status.get('inventory_added',0)):,} files added on the last pass</p>
        <p>{int(totals['files'])-int(totals['baseline_files']):,} files awaiting a baseline · {int(status.get('inventory_failed_nights',0))} unsuccessful nights since completion</p></section>"""
    except Exception:
        logging.getLogger(__name__).exception('Inventory panel unavailable')
    if initial and initial['state'] in ('inventory','running','requested'):
        document += '<p>Initial baseline: continuous, parallel reads, normal priority, no speed cap or busy-disk pauses. The configured nightly policy resumes automatically afterward.</p>'
    else:
        document += ('<p>Nightly window: '+esc(schedule['label'])+' local time. Reads only; up to '+
            str(int(schedule['bytes_per_second']/1e6))+' MB/s. Scanning pauses if storage needs attention.</p>')
    document += alert_controls.toolbar(status,interactive,token,recheck)+issues+render_activity(status)+'<details><summary>Scan details and history</summary><table>' + rows + '</table></details>'
    backup=status.get('independent_backup')
    if backup:document+='<p>Independent checksum backup: '+esc(backup['created_utc'])+' · '+esc(backup['path'])+'. Local archive verified; offsite delivery is handled by your sync software.</p>'
    document += '<details><summary>Coverage and exclusions</summary><p>The first pass records a baseline; later passes check for changes. '
    document += 'Creating a baseline cannot prove that existing files were originally correct. Recently modified files wait for the configured quiet period. '
    document += 'For future-dated files, the quiet period uses the first observation of the unchanged size and modification time. '
    document += 'Normal size/last-write changes start a new baseline automatically; timestamp-preserving application edits may be reported as unexplained differences. '
    document += 'Checks cover ordinary file data, not alternate data streams, filesystem metadata, or excluded/reparse-point paths.</p>'
    document += '<ul>' + excluded + '</ul><p>Incomplete or inaccessible coverage is reported separately. '
    document += 'A checksum mismatch does not authorize automatic repair. Important data still needs independent, versioned backups.</p>'
    document += '</details><p class="footer">Updated <time datetime="' + esc(status['updated_utc'],quote=True)+'">'+esc(status['updated_utc'])+'</time>. Page refreshes every minute; scan progress is saved in the background.</p>'
    document += '''</main><script>document.querySelectorAll('time[datetime]').forEach(function(t){var d=new Date(t.dateTime);if(!isNaN(d))t.textContent=d.toLocaleString();});</script>'''
    if interactive:document+=alert_controls.SCRIPT
    return document+'</body></html>'


def render_report(root,status):
    document=report_html(status)
    path = Path(root) / 'Public' / 'status.html'
    temp = path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    try:
        temp.write_text(document, encoding='utf-8')
        replace_with_retry(temp, path)
    finally:
        try:temp.unlink(missing_ok=True)
        except OSError:logging.getLogger(__name__).warning('Could not remove abandoned HTML temporary file',exc_info=True)


def health_check(root):
    return check_storage_health(root)


def apply_health(audit, health):
    problems = health.get('problems', [])
    if problems:
        audit.alerts.issue('storage-health', 'Windows storage health needs attention', '\n'.join(problems))
    else:
        audit.alerts.resolve('storage-health')
    audit.put('last_health_utc', stamp())


class InitialBudget(native.Budget):
    def __init__(self, stop, health_pause=None):
        super().__init__(float('inf'),0,None)
        self.stop=stop
        self.health_pause=health_pause
    def check(self):
        if self.stop.is_set(): raise native.BudgetExpired()
        while self.health_pause is not None and self.health_pause.is_set():
            if self.stop.wait(.1):raise native.BudgetExpired()


def initial_worker(root,cfg,slot,budget):
    audit=Audit(root,cfg)
    try:
        # Reconcile a possible interruption between committing the last block
        # and marking this cohort item complete, once at worker startup.
        with audit.db:
            audit.db.execute("UPDATE initial_queue SET state='done' WHERE slot=? AND state='pending' "
                'AND file_id IN(SELECT id FROM files WHERE complete=1)',(slot,))
        while True:
            budget.check()
            if not audit.process_one(budget,initial_slot=slot):
                with audit.db:
                    audit.db.execute("UPDATE initial_queue SET state='deferred' WHERE slot=? AND state='pending'",(slot,))
                return
            row=audit.db.execute('SELECT complete,active,next_due FROM files WHERE id=?',(audit.last_candidate,)).fetchone()
            state='done' if row['complete'] else ('deferred' if not row['active'] or row['next_due']>time.time() else None)
            if state:
                with audit.db:
                    audit.db.execute('UPDATE initial_queue SET state=? WHERE file_id=?',(state,audit.last_candidate))
    except native.BudgetExpired:
        return
    finally:
        audit.close()


def run_initial(audit,health):
    state=audit.get('initial_state')
    if state not in ('requested','inventory','running'):
        return 0
    if not health['safe_to_scan']:
        audit.alerts.deliver()
        raise RuntimeError('Storage is not ready for the initial baseline')
    audit.initial_active=True
    stop=threading.Event()
    inventory_budget=InitialBudget(stop)
    audit.put('initial_heartbeat',time.time())
    workers=int(audit.cfg.get('initial_workers',INITIAL_WORKERS))
    if state in ('requested','inventory'):
        if state=='requested':
            audit.put('next_inventory',0)
            audit.put('initial_started_utc',stamp())
        audit.put('initial_state','inventory')
        audit.report('Initial baseline: inventorying included folders',health)
        next_health=time.monotonic()+900
        while True:
            audit.inventory(30,inventory_budget)
            audit.put('initial_heartbeat',time.time())
            audit.report('Initial baseline: inventorying included folders',health)
            if not audit.db.execute('SELECT COUNT(*) FROM directories').fetchone()[0]:break
            if time.monotonic()>=next_health:
                health=health_check(audit.root);apply_health(audit,health)
                audit.alerts.deliver()
                if not health['safe_to_scan']:raise RuntimeError('Storage health changed during inventory')
                next_health=time.monotonic()+900
        # Freeze the cohort once. Later arrivals belong to the ordinary nightly
        # queue, so continuous imports cannot move this completion target.
        with audit.db:
            audit.db.execute('DELETE FROM initial_queue')
            rows=audit.db.execute('SELECT id,complete,mtime,observed_since FROM files WHERE active=1 ORDER BY id').fetchall()
            for index,row in enumerate(rows):
                now=time.time()
                state='done' if row['complete'] else ('deferred' if now<ready_at(row,audit.cfg.get('quiet_seconds',86400),now) else 'pending')
                audit.db.execute('INSERT INTO initial_queue VALUES(?,?,?)',(row['id'],index%workers,state))
            audit.db.execute("UPDATE files SET next_due=0 WHERE id IN(SELECT file_id FROM initial_queue WHERE state='pending')")
            audit.db.execute("INSERT OR REPLACE INTO state VALUES('initial_state','running')")
    health_pause=threading.Event()
    budgets=[InitialBudget(stop,health_pause) for _ in range(workers)]
    started=time.monotonic()
    resume_epoch=time.time()
    previous_runtime=float(audit.get('initial_runtime_seconds',0))
    pool=ThreadPoolExecutor(max_workers=workers,thread_name_prefix='IntegrityInitial')
    futures=[pool.submit(initial_worker,audit.root,audit.cfg,slot,budgets[slot]) for slot in range(workers)]
    next_report=0
    next_health=time.monotonic()+900
    try:
        while True:
            now=time.monotonic()
            for future in futures:
                if future.done() and future.exception():raise future.exception()
            if now>=next_report:
                elapsed=max(0.001,now-started)
                audit.put('initial_MBps',sum(b.bytes for b in budgets)/elapsed/1e6)
                audit.put('initial_runtime_seconds',previous_runtime+elapsed)
                audit.put('initial_heartbeat',time.time())
                # Resolve the prior failure only after resumed workers have
                # actually read and committed additional file data.
                if sum(b.bytes for b in budgets)>0 and float(audit.get('last_progress',0))>resume_epoch:
                    audit.alerts.resolve('initial-stalled')
                    audit.alerts.resolve('worker-failure')
                audit.report('Initial baseline running at full speed',health)
                next_report=now+30
            if all(f.done() for f in futures):break
            if now>=next_health:
                health_pause.set()
                try:
                    health=health_check(audit.root);apply_health(audit,health)
                    audit.alerts.deliver()
                    if not health['safe_to_scan']:raise RuntimeError('Storage health changed during the initial baseline')
                except BaseException:
                    stop.set()
                    raise
                finally:health_pause.clear()
                next_health=now+900
            time.sleep(1)
        audit.put('initial_state','complete')
        audit.initial_active=False
        audit.put('initial_finished_utc',stamp())
        elapsed=max(0.001,time.monotonic()-started)
        audit.put('initial_MBps',sum(b.bytes for b in budgets)/elapsed/1e6)
        audit.put('initial_runtime_seconds',previous_runtime+elapsed)
        audit.alerts.resolve('initial-stalled')
        audit.alerts.resolve('worker-failure')
        audit.report('Initial baseline finished; nightly verification resumes automatically',health)
        audit.alerts.deliver()
        return 0
    except Exception as exc:
        stop.set()
        audit.initial_active=False
        pool.shutdown(wait=True,cancel_futures=True)
        audit.put('initial_interrupted_utc',stamp())
        audit.put('initial_interruption',type(exc).__name__+': '+str(exc)[:600])
        audit.alerts.issue('worker-failure','The initial baseline was interrupted',
            type(exc).__name__+': '+str(exc)[:600]+'. Saved block progress is retained.')
        audit.report('Initial baseline interrupted; progress retained',health)
        audit.alerts.deliver()
        raise
    finally:
        stop.set()
        pool.shutdown(wait=True,cancel_futures=True)


def pending_interruption(audit):
    finished=float(audit.get('last_finish',0))
    original=float(audit.get('recovery_started',0))
    last=float(audit.get('last_run_started',0))
    return original if original>finished else (last if last>finished else 0)


def check_rotation(audit,now):
    local=dt.datetime.fromtimestamp(now)
    day=local.date()
    if local.hour<nightly(audit.cfg)['end_hour']:return
    prior=json.loads(audit.get('rotation_history','[]'))
    if prior and prior[-1]['date']==day.isoformat():return
    c=rolling.coverage(audit,now)
    goal=c['total_bytes']/c['days']
    actual=int(audit.get('rolling_old_bytes',0)) if audit.get('rolling_day')==day.isoformat() else 0
    # First verification can also be overdue. Fresh baselines do not count
    # against the rotation just because they haven't had a second read yet.
    waiting=audit.db.execute('SELECT COUNT(*) FROM files WHERE active=1 AND complete=1 '
        'AND last_verified=0 AND baseline_finished>0 AND baseline_finished<?',
        (now-c['days']*86400,)).fetchone()[0]
    late=c['overdue_files']+waiting
    slow=c['oldest_age_days'] is not None and actual<goal*.95
    if prior and prior[-1]['date']!=(day-dt.timedelta(days=1)).isoformat():prior=[]
    history=(prior+[dict(date=day.isoformat(),late=late,slow=slow,actual=actual,goal=goal)])[-3:]
    if not late and not slow:
        audit.alerts.resolve('coverage-age',now)
    elif (len(history)==3 and all(sample['late'] or sample['slow'] for sample in history)
          and not audit.alerts.db.execute(
              "SELECT 1 FROM incidents WHERE key='coverage-age' AND active=1").fetchone()):
        audit.alerts.issue('coverage-age',f"{c['days']}-day verification is falling behind",
            f"Three consecutive daily checks found overdue files or repeat reads below 95% of the required pace. "
            f"At the first alert on {day}, {late:,} files were overdue. Repeat reads totaled "
            f"{actual/1e12:.2f} TB against a daily pace of {goal/1e12:.2f} TB. "
            "Check the dashboard for current coverage and storage health.",now)
    audit.put('rotation_history',json.dumps(history))


def run(root, mode):
    root = Path(root)
    cfg = load_json(root / 'config.json')
    lock = native.SingleInstance('Global\\BitrotIntegrityWorker')
    if not lock.acquired:
        lock.close()
        # Make Task Scheduler retry an initial-pass launch that overlapped a
        # short health check, rather than treating the missed start as success.
        return 75 if mode in ('initial','prepare-initial','probe','resume','scan','inventory') else 0
    audit = None
    gate = None
    try:
        audit = Audit(root, cfg)
        if mode=='prepare-initial':
            if not audit.get('initial_state'):
                audit.put('initial_state','requested')
            print(json.dumps({'initial_state':audit.get('initial_state')}))
            return 0
        if mode=='initial' and audit.get('initial_state')=='complete':
            return 0
        health = health_check(root)
        apply_health(audit, health)
        now = time.time()
        if mode=='initial':return run_initial(audit,health)
        if mode=='inventory':
            if not health['safe_to_scan']:return 2
            ok=audit.nightly_inventory(native.Budget(3600,0),health)
            audit.report('Waiting for the next nightly run',health)
            return 0 if ok else 3
        if mode in ('scan','probe','resume'):
            probe=mode=='probe'
            resume=mode=='resume'
            schedule=nightly(cfg)
            local = dt.datetime.now()
            end=window_end(schedule,local)
            if not probe and not resume and end is None:
                audit.report('Waiting for the '+schedule['label']+' window', health)
                return 0
            if not probe and not resume and (end-local).total_seconds()<=30:
                return 0
            if not health['safe_to_scan']:
                audit.report('Paused: storage needs attention or maintenance is active', health)
                audit.alerts.deliver()
                return 2
            if schedule['background_io'] and not native.background_mode():
                raise RuntimeError('Could not enable Windows background I/O priority')
            seconds=120 if probe else (schedule['hours']*3600-30 if resume else
                min(schedule['hours']*3600-30,(end-local).total_seconds()-15))
            gate=native.LoadGate(Path(cfg['scan_root']).drive) if schedule['pause_when_busy'] else None
            rate=schedule['bytes_per_second']
            if gate and not gate.available:rate=min(rate,50_000_000)
            budget=native.Budget(seconds,rate,gate,stop_check=None if probe or resume else
                lambda: window_end(schedule,dt.datetime.now()) is None)
            audit.rolling_enabled=bool(cfg.get('verification_days')) and not probe
            if not probe:
                # Keep the first interrupted start across retries. A failed
                # recovery attempt must not indefinitely extend the deadline.
                audit.put('recovery_started',pending_interruption(audit) or now)
                audit.put('last_run_utc', stamp())
                audit.put('last_run_started', now)
            run_started=time.monotonic()
            audit.run_started=run_started
            audit.report('Short throughput check' if probe else 'Scanning', health, budget)
            last_report = time.monotonic()
            last_health = time.monotonic()
            phase = 'Nightly time budget completed'
            try:
                if not probe:
                    audit.nightly_inventory(budget,health)
                    audit.report('Scanning',health,budget)
                if audit.rolling_enabled:rolling.refresh_plan(audit)
                while audit.process_one(budget):
                    if time.monotonic() - last_report > 60:
                        audit.report('Short throughput check' if probe else 'Scanning', health, budget)
                        if not probe and budget.bytes>0:
                            # A saved content checkpoint and successful report
                            # demonstrate recovery; a later failure reopens it.
                            audit.alerts.resolve('worker-failure')
                        last_report = time.monotonic()
                    if time.monotonic() - last_health > 900:
                        health = health_check(root)
                        apply_health(audit, health)
                        last_health = time.monotonic()
                        if not health['safe_to_scan']:
                            phase = 'Paused: storage health changed or maintenance started'
                            break
                else:
                    phase = 'Nightly rolling budget met or eligible work exhausted; waiting for the next run' if audit.rolling_enabled else 'Current eligible files checked; waiting for the next run'
            except native.BudgetExpired:
                pass
            if not probe and not health['safe_to_scan']:
                audit.report(phase,health,budget)
                audit.alerts.deliver()
                return 2
            elapsed=max(.001,time.monotonic()-run_started)
            if probe:
                result=dict(finished_utc=stamp(),read_bytes=budget.bytes,elapsed_seconds=elapsed,
                    effective_MBps=budget.bytes/elapsed/1e6,policy=schedule,
                    note='Short read/checksum sample; nightly speed also depends on inventory and other activity.')
                audit.put('throughput_probe',json.dumps(result))
                write_json(root/'Public'/'throughput-check.json',result)
                phase='Throughput check finished; waiting for the nightly window'
            else:
                audit.put('last_finish_utc', stamp())
                audit.put('last_finish', time.time())
                audit.put('last_run_bytes', budget.bytes)
                audit.put('last_run_seconds',elapsed)
                audit.put('last_run_MBps',budget.bytes/elapsed/1e6)
            audit.alerts.resolve('worker-failure')
            if not probe:audit.alerts.resolve('aborted-run')
            audit.report(phase, health, budget)
        else:
            if health['safe_to_scan']:
                if not audit.get('walk_day'):audit.reconcile_missing_folders()
            initial_state=audit.get('initial_state')
            heartbeat=float(audit.get('initial_heartbeat',cfg['installed_epoch']))
            # This worker owns the process mutex, so the initial worker is
            # absent even if its persisted state still says "running".
            initial_pending=initial_state in ('requested','inventory','running')
            if initial_pending and now-heartbeat>3600:
                audit.alerts.issue('initial-stalled','The initial baseline is not running',
                    'Initial progress has not updated for more than an hour. Its saved checksums '
                    'are retained; check the Initial Baseline scheduled task.')
            last = float(audit.get('last_run_started', cfg['installed_epoch']))
            interrupted=pending_interruption(audit)
            if interrupted and now>=recovery_deadline(nightly(cfg),interrupted):
                audit.alerts.issue('aborted-run', 'The integrity scan could not recover automatically',
                    'The interrupted scan has no completion record after the next full nightly window. '
                    'Saved checksum progress is retained. Check the nightly task and storage health.')
            elif not interrupted:
                audit.alerts.resolve('aborted-run')
            if now - max(last,float(audit.get('initial_heartbeat',0))) > 3 * 86400:
                audit.alerts.issue('stale-run', 'The nightly integrity check has not run recently',
                    'No nightly scan has started for more than three days. Check that the machine '
                    'is awake during '+nightly(cfg)['label']+' and that the scheduled task is enabled.')
            else:
                audit.alerts.resolve('stale-run')
            progress = float(audit.get('last_progress', cfg['installed_epoch']))
            active = audit.db.execute('SELECT COUNT(*) FROM files WHERE active=1 AND size>0').fetchone()[0]
            if active and now - progress > 7 * 86400:
                audit.alerts.issue('stale-progress', 'The integrity check has stopped making progress',
                    'Files remain in scope, but no block has completed for more than seven days. '
                    'Coverage is incomplete; inspect the local report and recent task results.')
            else:
                audit.alerts.resolve('stale-progress')
            inventory_started=float(audit.get('inventory_started',0))
            if inventory_started and now-inventory_started > 7*86400:
                audit.alerts.issue('inventory-stalled','The folder inventory has not completed',
                    'An inventory has remained incomplete for more than seven days. '
                    'Some files may not yet be covered. Existing checksums are retained.')
            else:
                audit.alerts.resolve('inventory-stalled')
            age_limit=int(cfg.get('verification_days',177))+3
            old = audit.db.execute('SELECT COUNT(*) FROM files WHERE active=1 AND complete=1 '
                'AND MAX(last_verified,baseline_finished)<?', (now-age_limit*86400,)).fetchone()[0]
            if cfg.get('verification_days'):
                check_rotation(audit,now)
            elif old:
                audit.alerts.issue('coverage-age', 'Some data is overdue for verification',
                    str(old) + ' files have exceeded '+str(age_limit)+' days without a check. Consider allowing more '
                    'nightly time or throughput; the monitor has not silently declared them verified.')
            else:
                audit.alerts.resolve('coverage-age')
            if now-float(audit.get('database_checked',0)) > 7*86400:
                check = audit.db.execute('PRAGMA quick_check').fetchall()
                if [r[0] for r in check] != ['ok']:
                    raise RuntimeError('The checksum database failed its consistency check')
                backup_path=root/'Private'/'audit-backup.sqlite.tmp'
                backup=sqlite3.connect(backup_path)
                try: audit.db.backup(backup)
                finally: backup.close()
                final=root/'Private'/'audit-backup.sqlite'
                os.replace(backup_path,final)
                with final.open('rb') as stream: digest=hashlib.file_digest(stream,'sha256').hexdigest()
                write_json(root/'Private'/'audit-backup.json',{'sha256':digest,'created_utc':stamp()})
                audit.put('database_checked',now)
            phase='Waiting for the next nightly run'
            if interrupted:phase='Scan interrupted; saved progress will resume in the nightly window'
            if initial_pending:phase='Initial baseline interrupted; saved progress retained'
            audit.report(phase, health)
        if independent_backup.maintain(audit,health):
            audit.report(getattr(audit,'last_report_phase','Waiting for the next nightly run'),health)
        audit.alerts.deliver()
        audit.alerts.publish()
        return 0
    except Exception as exc:
        if audit:
            audit.initial_active=False
            audit.alerts.issue('worker-failure', 'The integrity monitor needs attention',
                type(exc).__name__ + ': ' + str(exc)[:600] + '\nNo file repair was attempted.')
            try:
                audit.report('Check incomplete: monitor error')
                audit.alerts.deliver()
            except Exception:
                pass
        else:
            # An unavailable/corrupt baseline must also produce an alert. The
            # email outbox deliberately uses a different database.
            try:
                alerts=Outbox(root)
                alerts.issue('worker-failure','The integrity monitor needs attention',
                    type(exc).__name__+': '+str(exc)[:600]+'\nExisting baselines have not been replaced.')
                alerts.publish(); alerts.deliver(); alerts.close()
                (root/'Public'/'status.html').write_text('<!doctype html><meta charset="utf-8">'
                    '<title>Volume Integrity Status</title><h1>Integrity check incomplete</h1><p>'+
                    html.escape(str(exc))+'</p><p>Existing baselines have not been replaced. '
                    'No file repair was attempted.</p>',encoding='utf-8')
            except Exception:
                pass
        # Private local trace; no credentials are passed to this worker.
        (root / 'Private' / 'worker-error.txt').write_text(traceback.format_exc(), encoding='utf-8')
        return 2
    finally:
        if gate: gate.close()
        if audit: audit.close()
        lock.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--mode', choices=['scan', 'monitor','initial','prepare-initial','probe','resume','inventory'], required=True)
    args = parser.parse_args()
    raise SystemExit(run(args.root, args.mode))
