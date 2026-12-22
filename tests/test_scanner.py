import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import native
from scanner import Audit


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.base = Path(self.temp.name).resolve()
        self.data = self.base / 'data'
        self.root = self.base / 'state'
        for p in (self.data, self.root / 'Private', self.root / 'Public'):
            p.mkdir(parents=True, exist_ok=True)
        self.cfg = dict(scan_root=str(self.data), exclude=[str(self.data/'ignored'), str(self.data/'Transient')],
                        block_bytes=65536, quiet_seconds=0)
        self.audit = Audit(self.root, self.cfg)
        self.now = time.time() + 3

    def tearDown(self):
        self.audit.close()
        self.temp.cleanup()

    def inventory(self):
        self.audit.put('next_inventory', 0)
        self.audit.inventory(10, native.Budget(10,0))

    def drain(self, day=0, limit=100):
        count = 0
        while self.audit.process_one(native.Budget(10,0), self.now + day*86400):
            count += 1
            if count > limit: self.fail('Worker did not become idle')

    def rows(self): return self.audit.db.execute('SELECT * FROM files').fetchall()
    def incidents(self):
        return self.audit.alerts.db.execute('SELECT * FROM incidents WHERE active=1').fetchall()

    def test_baseline_resume_then_verify(self):
        path = self.data/'large [file] café.bin'
        path.write_bytes(os.urandom(170_013))
        self.inventory()
        self.audit.process_one(native.Budget(5,0), self.now)
        self.assertEqual(self.rows()[0]['cursor'], 1)
        self.audit.close()
        self.audit = Audit(self.root, self.cfg)
        self.drain()
        row = self.rows()[0]
        self.assertEqual(row['complete'], 1)
        self.assertEqual(row['baseline_bytes'], path.stat().st_size)
        self.assertEqual(row['last_verified'], 0)
        self.drain(day=2)
        self.assertGreater(self.rows()[0]['last_verified'], 0)
        self.assertEqual(len(self.incidents()), 0)

    def test_silent_corruption_preserves_baseline_and_alert_is_deduplicated(self):
        path = self.data/'stable.bin'
        path.write_bytes(b'a'*100_019)
        self.inventory(); self.drain()
        original = self.audit.db.execute('SELECT digest FROM hashes ORDER BY block').fetchall()
        stat = path.stat()
        with path.open('r+b') as f: f.seek(100); f.write(b'b'); f.flush(); os.fsync(f.fileno())
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        self.drain(day=2)
        self.assertEqual(len(self.incidents()), 1)
        self.assertEqual(original, self.audit.db.execute('SELECT digest FROM hashes ORDER BY block').fetchall())
        self.drain(day=4)
        self.assertEqual(self.audit.alerts.db.execute('SELECT COUNT(*) FROM messages').fetchone()[0], 1)

    def test_normal_update_new_generation_and_old_hash_retained(self):
        path = self.data/'updated.bin'
        path.write_bytes(b'old content')
        self.inventory(); self.drain()
        previous = self.audit.db.execute('SELECT digest FROM hashes').fetchone()[0]
        path.write_bytes(b'new content with a changed size')
        self.inventory(); self.drain(day=2)
        self.assertEqual(self.rows()[0]['generation'], 2)
        self.assertEqual(len(self.incidents()), 0)
        self.assertEqual(self.audit.db.execute('SELECT digest FROM hashes WHERE generation=1').fetchone()[0], previous)

    def test_rename_keeps_baseline(self):
        path = self.data/'before.bin'; path.write_bytes(b'unchanged')
        self.inventory(); self.drain()
        identity = self.rows()[0]['id']
        path.rename(self.data/'after.bin')
        self.inventory()
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual(self.rows()[0]['id'], identity)
        self.assertEqual(self.rows()[0]['generation'], 1)
        self.drain(day=2)
        self.assertEqual(len(self.incidents()), 0)

    def test_exclusions_are_pruned_before_descent(self):
        for name in ('ignored','Transient'):
            folder = self.data/name; folder.mkdir(); (folder/'secret.bin').write_bytes(b'never read')
        (self.data/'ignored-other').mkdir()
        (self.data/'ignored-other'/'allowed.bin').write_bytes(b'included')
        original = os.scandir
        calls = []
        def guarded(path):
            calls.append(str(path))
            self.assertTrue(self.audit.policy.allowed(path))
            return original(path)
        with patch('os.scandir', side_effect=guarded): self.inventory()
        self.assertEqual(len(self.rows()), 1)
        self.assertTrue(self.rows()[0]['path'].endswith('allowed.bin'))
        self.drain()

    def test_expired_budget_cannot_commit_partial_block(self):
        (self.data/'long.bin').write_bytes(os.urandom(100_000))
        self.inventory()
        with self.assertRaises(native.BudgetExpired): self.audit.process_one(native.Budget(-1,0),self.now)
        self.assertEqual(self.rows()[0]['cursor'], 0)
        self.assertEqual(self.audit.db.execute('SELECT COUNT(*) FROM hashes').fetchone()[0], 0)

    def test_empty_file_and_unaligned_tail(self):
        (self.data/'empty').write_bytes(b'')
        (self.data/'tail').write_bytes(b'abc')
        self.inventory(); self.drain(); self.drain(day=2)
        hashes = {row[0] for row in self.audit.db.execute('SELECT digest FROM hashes')}
        self.assertEqual(hashes, {hashlib.sha256(b'').hexdigest(),hashlib.sha256(b'abc').hexdigest()})
        self.assertEqual(len(self.incidents()),0)

    def test_incomplete_inventory_does_not_mark_unseen_data_deleted(self):
        (self.data/'original').write_bytes(b'keep')
        self.inventory(); self.drain()
        (self.data/'new').write_bytes(b'new')
        self.audit.put('next_inventory', 0)
        self.audit.inventory(0, native.Budget(10,0))
        self.assertEqual(self.rows()[0]['active'], 1)
        self.assertGreater(self.audit.db.execute('SELECT COUNT(*) FROM directories').fetchone()[0],0)

    def test_queued_folder_renamed_between_runs_keeps_reference(self):
        old = self.data/'original'
        old.mkdir()
        (old/'video').write_bytes(b'original')
        self.inventory()
        self.drain()
        before = self.rows()[0]
        self.audit.put('inventory_epoch', int(self.audit.get('inventory_epoch')) + 1)
        with self.audit.db:
            self.audit.db.execute('INSERT INTO directories(path) VALUES(?)', (str(old),))
        old.rename(self.data/'renamed')
        self.inventory()
        self.assertFalse(self.incidents())
        self.assertEqual(self.audit.db.execute('SELECT COUNT(*) FROM discovery_errors').fetchone()[0], 0)
        self.inventory()
        after = self.rows()[0]
        self.assertEqual(after['id'], before['id'])
        self.assertEqual(after['complete'], 1)
        self.assertEqual(after['active'], 1)
        self.assertEqual(after['path'], str(self.data/'renamed'/'video'))

    def test_confirmed_deletion_clears_only_missing_folder_errors(self):
        gone = str(self.data/'removed')
        denied = str(self.data/'restricted')
        self.audit.alerts.issue('inventory','Inventory error','Two folders')
        with self.audit.db:
            self.audit.db.executemany('INSERT INTO discovery_errors VALUES(?,?,?)',
                [(gone,'FileNotFoundError',self.now),(denied,'PermissionError',self.now)])
        self.audit.reconcile_missing_folders()
        self.assertEqual([r[0] for r in self.audit.db.execute('SELECT path FROM discovery_errors')],[denied])
        self.assertTrue(self.incidents())
        with self.audit.db:
            self.audit.db.execute('DELETE FROM discovery_errors')
            self.audit.db.execute('INSERT INTO discovery_errors VALUES(?,?,?)',(gone,'FileNotFoundError',self.now))
        with patch('os.scandir', side_effect=PermissionError('blocked')):
            self.audit.reconcile_missing_folders()
        self.assertTrue(self.incidents())
        self.audit.reconcile_missing_folders()
        self.assertFalse(self.incidents())
        self.assertFalse(self.audit.confirmed_missing(self.data))

    def test_deleted_file_is_not_a_corruption_alert(self):
        p=self.data/'removed'; p.write_bytes(b'old')
        self.inventory(); self.drain(); p.unlink(); self.inventory()
        self.assertEqual(self.rows()[0]['active'],0)
        self.assertEqual(len(self.incidents()),0)

    def test_missing_saved_hash_is_never_silently_rebaselined(self):
        (self.data/'file').write_bytes(b'old')
        self.inventory(); self.drain()
        with self.audit.db: self.audit.db.execute('DELETE FROM hashes')
        with self.assertRaisesRegex(RuntimeError,'baseline checksum is missing'): self.drain(day=2)

    def test_report_does_not_call_baseline_verification(self):
        (self.data/'file').write_bytes(b'baseline')
        self.inventory(); self.drain()
        report=self.audit.report('Testing')
        self.assertEqual(report['totals']['baseline_files'],1)
        self.assertEqual(report['totals']['verified_files'],0)
        self.assertIn('cannot prove', (self.root/'Public/status.html').read_text(encoding='utf-8'))

    def test_nightly_candidate_selection_uses_ordered_index_without_sort(self):
        query='SELECT * FROM files INDEXED BY files_order WHERE active=1 AND next_due<=? ORDER BY complete,last_verified,baseline_finished,id LIMIT 1'
        plan=' '.join(r[3] for r in self.audit.db.execute('EXPLAIN QUERY PLAN '+query,(self.now,)))
        self.assertIn('files_order',plan)
        self.assertNotIn('TEMP B-TREE',plan)

    def test_byte_progress_counts_verified_blocks_not_just_file_counts(self):
        large=self.data/'large';large.write_bytes(b'x'*170013)
        small=self.data/'small';small.write_bytes(b'y'*19)
        self.inventory();self.drain()
        self.assertEqual(self.audit.report('Testing')['totals']['verified_bytes'],0)
        self.audit.current_file=native.key(large.stat())
        self.audit.process_one(native.Budget(5,0),self.now+2*86400)
        totals=self.audit.report('Testing')['totals']
        self.assertEqual(totals['verified_files'],0)
        self.assertEqual(totals['verified_bytes'],65536)
        self.drain(day=2)
        self.assertEqual(self.audit.report('Testing')['totals']['verified_bytes'],170032)
        large.write_bytes(b'a new version');self.inventory()
        self.assertEqual(self.audit.report('Testing')['totals']['verified_bytes'],19)
        small.unlink();self.inventory()
        self.assertEqual(self.audit.report('Testing')['totals']['verified_bytes'],0)

    def test_busy_writer_is_deferred_without_alert(self):
        p=self.data/'busy';p.write_bytes(b'busy')
        self.inventory()
        handle=native.K.CreateFileW(str(p),0x40000000,3,None,3,0,None)
        self.assertNotEqual(handle,native.BAD_HANDLE)
        try: self.drain()
        finally: native.K.CloseHandle(handle)
        self.assertEqual(self.rows()[0]['baseline_bytes'],0)
        self.assertEqual(len(self.incidents()),0)

    def test_budget_expires_mid_block_without_saving_partial_hash(self):
        (self.data/'file').write_bytes(b'a'*100_000)
        self.inventory()
        with self.assertRaises(native.BudgetExpired):
            self.audit.process_one(native.Budget(0.01,1),self.now)
        self.assertEqual(self.audit.db.execute('SELECT COUNT(*) FROM hashes').fetchone()[0],0)
        self.drain()
        self.assertEqual(self.rows()[0]['complete'],1)

    def test_junction_into_excluded_folder_is_never_followed(self):
        excluded=self.data/'ignored';excluded.mkdir()
        (excluded/'secret').write_bytes(b'never read')
        junction=self.data/'shortcut'
        command="New-Item -ItemType Junction -Path '"+str(junction)+"' -Target '"+str(excluded)+"' | Out-Null"
        result=subprocess.run(['powershell.exe','-NoProfile','-Command',command],capture_output=True)
        self.assertEqual(result.returncode,0)
        try:
            self.inventory()
            self.assertEqual(len(self.rows()),0)
            with self.assertRaises(native.ExcludedPath):
                native.Reader(junction/'secret',self.audit.policy)
        finally:
            # Remove the junction itself, never its target contents.
            os.rmdir(junction)


    def fast(self):
        result=self.audit.nightly_inventory(native.Budget(60,0),{})
        self.audit.report('Waiting for the next nightly run',{})
        return result

    def test_fast_discovery_rename_and_delete(self):
        original=self.data/'old'
        original.mkdir()
        (original/'file').write_bytes(b'hello')
        self.assertTrue(self.fast())
        self.drain()
        original.rename(self.data/'new')
        (self.data/'Transient').mkdir()
        (self.data/'Transient'/'excluded').touch()
        self.assertTrue(self.fast())
        self.assertEqual(len(self.rows()),1)
        self.assertEqual(self.rows()[0]['complete'],1)
        self.assertEqual(self.rows()[0]['path'],str(self.data/'new'/'file'))
        (self.data/'new'/'file').unlink()
        self.assertTrue(self.fast())
        self.assertEqual(self.rows()[0]['active'],0)
        self.assertIn('Folder inventory',(self.root/'Public/status.html').read_text(encoding='utf8'))

    def test_fast_retries_and_defers_alerts(self):
        (self.data/'sample').touch()
        self.fast()
        with patch.object(self.audit,'read_folder',return_value=([],[],[(str(self.data),'PermissionError')])) as read:
            self.assertFalse(self.fast())
            self.assertEqual(read.call_count,2)
            self.assertFalse(self.fast())
            self.assertEqual(self.rows()[0]['active'],1)
            self.assertFalse(self.incidents())
            self.audit.put('inventory_failure_day','2000-01-01')
            self.assertFalse(self.fast())
            self.assertEqual(len(self.incidents()),1)
        self.assertTrue(self.fast())
        self.assertFalse(self.incidents())

    def test_fast_interruption_and_changed_version(self):
        p=self.data/'file'
        p.write_bytes(b'first')
        self.fast()
        self.drain()
        p.write_bytes(b'changed')
        with self.assertRaises(native.BudgetExpired):
            self.audit.nightly_inventory(native.Budget(0,0),{})
        self.assertEqual(self.rows()[0]['complete'],1)
        self.assertTrue(self.fast())
        self.assertEqual(self.rows()[0]['generation'],2)
        self.assertEqual(self.rows()[0]['complete'],0)
        self.assertEqual(self.audit.db.execute('select count(*) from hashes').fetchone()[0],1)

    def test_fast_transient_root_and_subtree(self):
        (self.data/'sub').mkdir()
        (self.data/'sub'/'a').touch()
        read=self.audit.read_folder
        with patch.object(self.audit,'read_folder',side_effect=[([],[],[(str(self.data),'FileBusy')]),read(str(self.data)),read(str(self.data/'sub'))]):
            self.assertTrue(self.fast())
        self.assertEqual(len(self.rows()),1)
        self.assertFalse(self.incidents())

if __name__=='__main__': unittest.main(verbosity=2)
