import datetime as dt
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import native
from scanner import Audit
from stability import migrate, ready_at


FUTURE=dt.datetime(2098,1,1,tzinfo=dt.timezone.utc).timestamp()


class StabilityTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.base=Path(self.temp.name).resolve();self.root=self.base/'state';self.data=self.base/'data'
        for p in (self.root/'Private',self.root/'Public',self.data):p.mkdir(parents=True)
        self.cfg=dict(scan_root=str(self.data),exclude=[],block_bytes=65536,quiet_seconds=86400)
        self.audit=Audit(self.root,self.cfg);self.now=time.time()
        self.path=self.data/'future.bin';self.path.write_bytes(b'future-dated content')
        os.utime(self.path,(FUTURE,FUTURE))
        self.identity=self.audit.adopt(self.path,self.path.stat(),1,self.now)

    def tearDown(self):
        self.audit.close();self.temp.cleanup()

    def row(self):return self.audit.db.execute('SELECT * FROM files WHERE id=?',(self.identity,)).fetchone()

    def make_legacy(self,finished=None,generation=1,changed=None,next_due=FUTURE+86400):
        with self.audit.db:
            self.audit.db.execute("DELETE FROM state WHERE key='stability_policy_v1'")
            self.audit.db.execute('ALTER TABLE files DROP COLUMN observed_since')
            self.audit.db.execute('UPDATE files SET generation=?,next_due=?',(generation,next_due))
            if finished:
                self.audit.db.execute("INSERT INTO initial_queue VALUES(?,0,'deferred')",(self.identity,))
                self.audit.db.execute("INSERT OR REPLACE INTO state VALUES('initial_state','complete')")
                self.audit.db.execute("INSERT OR REPLACE INTO state VALUES('initial_finished_utc',?)",
                    (dt.datetime.fromtimestamp(finished,dt.timezone.utc).isoformat(),))
            if changed:
                self.audit.db.execute('INSERT INTO versions VALUES(?,?,?,?)',
                    (self.identity,generation-1,'size or last-write metadata changed',changed))

    def test_new_future_file_waits_one_day_then_hashes_without_timestamp_changes(self):
        before=self.path.stat().st_mtime_ns
        self.assertTrue(self.audit.process_one(native.Budget(5,0),self.now+10))
        self.assertEqual(self.row()['baseline_bytes'],0)
        self.assertEqual(self.row()['next_due'],self.now+86400)
        self.assertTrue(self.audit.process_one(native.Budget(5,0),self.now+86401))
        self.assertEqual(self.row()['complete'],1)
        self.assertEqual(self.path.stat().st_mtime_ns,before)

    def test_unchanged_inventory_keeps_clock_but_new_version_resets_it(self):
        self.audit.adopt(self.path,self.path.stat(),2,self.now+80000)
        self.assertEqual(self.row()['observed_since'],self.now)
        self.audit.process_one(native.Budget(5,0),self.now+86401)
        original=self.audit.db.execute('SELECT digest FROM hashes').fetchone()[0]
        self.path.write_bytes(b'a changed size for the next version')
        os.utime(self.path,(FUTURE,FUTURE))
        self.audit.adopt(self.path,self.path.stat(),3,self.now+90000)
        self.assertEqual(self.row()['generation'],2)
        self.assertEqual(self.row()['observed_since'],self.now+90000)
        self.audit.process_one(native.Budget(5,0),self.now+90001)
        self.assertEqual(self.row()['baseline_bytes'],0)
        self.assertEqual(self.audit.db.execute('SELECT digest FROM hashes WHERE generation=1').fetchone()[0],original)

    def test_legacy_completed_cohort_clears_2098_retry_and_can_hash_now(self):
        self.make_legacy(finished=self.now-3*86400)
        migrate(self.audit.db,86400,self.now)
        # ISO timestamps preserve microseconds, while time.time() may carry
        # finer precision. The migrated observation must agree within 1 us.
        self.assertAlmostEqual(self.row()['observed_since'],self.now-3*86400,places=5)
        self.assertLess(self.row()['next_due'],self.now)
        self.audit.process_one(native.Budget(5,0),self.now)
        self.assertEqual(self.row()['complete'],1)

    def test_legacy_without_history_waits_day_from_migration_and_is_idempotent(self):
        self.make_legacy()
        migrate(self.audit.db,86400,self.now)
        first=tuple(self.row())
        migrate(self.audit.db,86400,self.now+100)
        self.assertEqual(tuple(self.row()),first)
        self.assertEqual(self.row()['next_due'],self.now+86400)
        self.assertEqual(ready_at(self.row(),86400,self.now+1),self.now+86400)

    def test_changed_generation_uses_last_observed_change_not_old_cohort(self):
        changed=self.now-100
        self.make_legacy(finished=self.now-5*86400,generation=2,changed=changed)
        migrate(self.audit.db,86400,self.now)
        self.assertEqual(self.row()['observed_since'],changed)
        self.assertEqual(self.row()['next_due'],changed+86400)

    def test_reasonable_existing_busy_retry_is_preserved(self):
        due=self.now+30000
        self.make_legacy(finished=self.now-3*86400,next_due=due)
        migrate(self.audit.db,86400,self.now)
        self.assertEqual(self.row()['next_due'],due)

    def test_ordinary_timestamps_keep_original_quiet_policy(self):
        for age in (100,90000):
            modified=self.now-age
            row=dict(mtime=int(modified*1e9),observed_since=self.now)
            self.assertAlmostEqual(ready_at(row,86400,self.now),modified+86400,places=5)

    def test_file_changed_after_inventory_cannot_use_old_stability_clock(self):
        self.path.write_bytes(b'changed without an intervening inventory')
        os.utime(self.path,(FUTURE,FUTURE))
        now=self.now+86401
        self.audit.process_one(native.Budget(5,0),now)
        self.assertEqual(self.row()['generation'],2)
        self.assertEqual(self.row()['observed_since'],now)
        self.assertEqual(self.row()['baseline_bytes'],0)
        self.assertGreater(ready_at(self.row(),86400,now),now)


if __name__=='__main__':unittest.main(verbosity=2)
