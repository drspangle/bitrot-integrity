import datetime as dt
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import native
import scanner
from notifications import load_json, write_json


class InitialTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.base=Path(self.temp.name).resolve()
        self.root=self.base/'state'; self.data=self.base/'data'
        for p in (self.root/'Private',self.root/'Public',self.data):p.mkdir(parents=True,exist_ok=True)
        self.cfg=dict(scan_root=str(self.data),exclude=[str(self.data/'ignored'),str(self.data/'Transient')],
            block_bytes=65536,quiet_seconds=0,bytes_per_second=1,installed_epoch=time.time())
        write_json(self.root/'config.json',self.cfg)
        self.health=dict(query_ok=True,safe_to_scan=True,problems=[])

    def tearDown(self):self.temp.cleanup()

    def execute(self,mode):
        class Noon(dt.datetime):
            @classmethod
            def now(cls,tz=None):return super().now(tz).replace(hour=12)
        with patch.object(scanner,'health_check',return_value=self.health), \
             patch.object(scanner.dt,'datetime',Noon), \
             patch.object(native,'background_mode',side_effect=AssertionError('Initial must use normal priority')), \
             patch.object(native,'LoadGate',side_effect=AssertionError('Initial must not pause for workload')), \
             patch.object(scanner.Outbox,'deliver',return_value=0):
            return scanner.run(self.root,mode)

    def prepare(self):self.assertEqual(self.execute('prepare-initial'),0)

    def test_eight_readers_uncapped_outside_window_and_exclusions(self):
        for index in range(16):(self.data/('file'+str(index))).write_bytes(b'a'*140019)
        for folder in ('ignored','Transient'):
            (self.data/folder).mkdir();(self.data/folder/'excluded').write_bytes(b'excluded')
        self.prepare()
        barrier=threading.Barrier(8,timeout=15)
        threads=set(); lock=threading.Lock(); original=native.Reader.digest
        def digest(reader,offset,length,budget):
            self.assertEqual(budget.rate,0);self.assertIsNone(budget.gate)
            self.assertEqual(budget.deadline,float('inf'))
            with lock:
                first=threading.get_ident() not in threads
                threads.add(threading.get_ident())
            if first:barrier.wait()
            self.assertNotIn('excluded',reader.final_path)
            return original(reader,offset,length,budget)
        with patch.object(native.Reader,'digest',digest):self.assertEqual(self.execute('initial'),0)
        report=load_json(self.root/'Public/status.json')
        self.assertEqual(len(threads),8)
        self.assertEqual(report['initial']['state'],'complete')
        self.assertEqual(report['initial']['completed_files'],16)
        self.assertEqual(report['initial']['deferred_files'],0)
        self.assertEqual(report['totals']['baseline_bytes'],16*140019)
        self.assertEqual(report['totals']['verified_files'],0)
        with closing(sqlite3.connect(self.root/'Private/audit.sqlite')) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM hashes').fetchone()[0],48)
        self.assertEqual(load_json(self.root/'config.json')['bytes_per_second'],1)

    def test_saved_partial_cohort_resumes_without_reinventory_or_new_arrivals(self):
        (self.data/'old').write_bytes(b'b'*170013)
        audit=scanner.Audit(self.root,self.cfg)
        audit.inventory(10,native.Budget(10,0))
        audit.process_one(native.Budget(10,0),time.time()+1)
        first=audit.db.execute('SELECT digest FROM hashes WHERE block=0').fetchone()[0]
        with audit.db:audit.db.execute("INSERT INTO initial_queue SELECT id,0,'pending' FROM files")
        audit.put('initial_state','running');audit.put('initial_started_utc','test-resume')
        audit.close()
        (self.data/'new-arrival').write_bytes(b'new')
        offsets=[]; original=native.Reader.digest
        def digest(reader,offset,length,budget):
            offsets.append(offset);return original(reader,offset,length,budget)
        with patch.object(scanner.Audit,'inventory',side_effect=AssertionError('Cohort must remain frozen')), \
             patch.object(native.Reader,'digest',digest):self.assertEqual(self.execute('initial'),0)
        self.assertEqual(offsets,[65536,131072])
        with closing(sqlite3.connect(self.root/'Private/audit.sqlite')) as db:
            self.assertEqual(db.execute('SELECT digest FROM hashes WHERE block=0').fetchone()[0],first)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM files').fetchone()[0],1)
        self.assertEqual(load_json(self.root/'Public/status.json')['initial']['completed_files'],1)

    def test_recent_and_writer_locked_files_are_deferred_not_claimed_complete(self):
        self.cfg['quiet_seconds']=86400;write_json(self.root/'config.json',self.cfg)
        recent=self.data/'recent';recent.write_bytes(b'recent')
        stable=self.data/'stable';stable.write_bytes(b'stable')
        busy=self.data/'busy';busy.write_bytes(b'busy')
        old=time.time()-172800
        for p in (stable,busy):os.utime(p,(old,old))
        self.prepare()
        with busy.open('r+b') as writer:self.assertEqual(self.execute('initial'),0)
        report=load_json(self.root/'Public/status.json')
        self.assertEqual(report['initial']['state'],'complete')
        self.assertEqual(report['initial']['completed_files'],1)
        self.assertEqual(report['initial']['deferred_files'],2)
        self.assertEqual(report['totals']['baseline_files'],1)
        self.assertEqual(report['totals']['files'],3)

    def test_completed_initial_does_not_scan_again(self):
        (self.data/'one').write_bytes(b'one');self.prepare()
        self.assertEqual(self.execute('initial'),0)
        with patch.object(scanner.Audit,'inventory',side_effect=AssertionError('Already finished')), \
             patch.object(native.Reader,'digest',side_effect=AssertionError('Already finished')):
            self.assertEqual(self.execute('initial'),0)

    def test_storage_health_still_gates_initial(self):
        self.prepare();self.health.update(safe_to_scan=False,problems=['Pool unhealthy'])
        with patch.object(scanner.Audit,'inventory',side_effect=AssertionError('Unsafe inventory')):
            self.assertEqual(self.execute('initial'),2)
        self.assertEqual(load_json(self.root/'Public/status.json')['initial']['state'],'requested')

    def test_no_throttling_but_explicit_health_stop_works(self):
        stop=threading.Event();budget=scanner.InitialBudget(stop)
        with patch.object(native.time,'sleep',side_effect=AssertionError('Rate-limit sleep')):
            budget.account(100_000_000_000);budget.check()
        self.assertEqual(budget.bytes,100_000_000_000)
        stop.set()
        with self.assertRaises(native.BudgetExpired):budget.check()


if __name__=='__main__':unittest.main(verbosity=2)
