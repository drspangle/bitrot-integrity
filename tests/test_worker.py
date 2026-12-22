import datetime as dt
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import native
import scanner
from notifications import load_json, write_json
from configure_schedule import EXPANDED


class FakeGate:
    available=True
    def __init__(self,*args): pass
    def is_busy(self): return False
    def close(self): pass


class WorkerTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.base=Path(self.temp.name).resolve()
        self.root=self.base/'state';self.data=self.base/'data'
        for p in (self.root/'Private',self.root/'Public',self.data):p.mkdir(parents=True,exist_ok=True)
        self.cfg=dict(scan_root=str(self.data),exclude=[str(self.data/'excluded')],block_bytes=65536,
            quiet_seconds=0,bytes_per_second=100_000_000,installed_epoch=time.time())
        write_json(self.root/'config.json',self.cfg)
        self.health={'query_ok':True,'safe_to_scan':True,'problems':[]}

    def tearDown(self): self.temp.cleanup()

    def test_interruption_waits_for_next_window_then_alerts_and_resolves(self):
        from policy import recovery_deadline,nightly
        started=(dt.datetime.now()-dt.timedelta(days=1)).replace(hour=3).timestamp()
        deadline=recovery_deadline(nightly(self.cfg),started)
        audit=scanner.Audit(self.root,self.cfg)
        audit.put('recovery_started',started)
        audit.put('last_run_started',started+3600)
        audit.close()
        for clock,expected in ((deadline-1,False),(deadline+1,True)):
            with patch.object(scanner.time,'time',return_value=clock):
                self.assertEqual(self.run_worker('monitor'),0)
            keys={i['key'] for i in load_json(self.root/'Public/notifications.json')['incidents']}
            self.assertEqual('aborted-run' in keys,expected)
        (self.data/'stable.bin').write_bytes(b'checkpoint fixture')
        with patch.object(scanner.time,'time',return_value=deadline+3600):
            self.assertEqual(self.run_worker('scan'),0)
        audit=scanner.Audit(self.root,self.cfg)
        try:self.assertEqual(scanner.pending_interruption(audit),0)
        finally:audit.close()
        self.assertNotIn('aborted-run',{i['key'] for i in load_json(self.root/'Public/notifications.json')['incidents']})

    def test_scan_mutex_collision_requests_scheduler_retry(self):
        from unittest.mock import Mock
        with patch.object(native,'SingleInstance',return_value=Mock(acquired=False)):
            self.assertEqual(scanner.run(self.root,'scan'),75)
            self.assertEqual(scanner.run(self.root,'monitor'),0)

    def run_worker(self,mode='scan',hour=3):
        class Clock(dt.datetime):
            @classmethod
            def now(cls,tz=None):return super().now(tz).replace(hour=hour,minute=0,second=0)
        with patch.object(scanner,'health_check',return_value=self.health), \
             patch.object(scanner.dt,'datetime',Clock), \
             patch.object(native,'background_mode',return_value=True), \
             patch.object(native,'LoadGate',FakeGate), \
             patch.object(scanner.Outbox,'deliver',return_value=0):
            return scanner.run(self.root,mode)

    def test_resume_outside_window_keeps_limits_and_resolves_only_after_work(self):
        (self.data/'example').write_bytes(b'consistent')
        audit=scanner.Audit(self.root,self.cfg)
        audit.alerts.issue('worker-failure','Previous error','ETC overflow');audit.close()
        with patch.object(native,'Budget',wraps=native.Budget) as budget:
            self.assertEqual(self.run_worker(mode='resume',hour=12),0)
        args,kwargs=budget.call_args
        self.assertEqual(args[0],2*3600-30)
        self.assertEqual(args[1],100_000_000)
        self.assertIsNone(kwargs['stop_check'])
        status=load_json(self.root/'Public/status.json')
        self.assertEqual(status['totals']['baseline_files'],1)
        self.assertFalse(load_json(self.root/'Public/notifications.json')['incidents'])
        self.assertEqual(load_json(self.root/'config.json'),self.cfg)

    def test_resume_obeys_unhealthy_storage_gate(self):
        self.health.update(safe_to_scan=False,problems=['Pool degraded'])
        with patch('os.scandir',side_effect=AssertionError('Unsafe enumeration')):
            self.assertEqual(self.run_worker(mode='resume',hour=12),2)

    def test_estimator_and_entire_progress_display_failures_do_not_stop_checks(self):
        for target in ('progress._completion','scanner.progress_panel'):
            with self.subTest(target=target):
                (self.data/target).write_bytes(b'consistent data')
                audit=scanner.Audit(self.root,self.cfg)
                audit.put('next_inventory',0);audit.close()
                with patch(target,side_effect=OverflowError('Injected date failure')), self.assertLogs(level='ERROR'):
                    self.assertEqual(self.run_worker(mode='resume',hour=12),0)
                self.assertFalse(load_json(self.root/'Public/notifications.json')['incidents'])
        self.assertEqual(load_json(self.root/'Public/status.json')['totals']['baseline_files'],2)

    def test_outside_window_does_not_enumerate_data(self):
        (self.data/'untouched').write_bytes(b'data')
        with patch('os.scandir',side_effect=AssertionError('Outside-window enumeration')):
            self.assertEqual(self.run_worker(hour=12),0)
        report=load_json(self.root/'Public/status.json')
        self.assertEqual(report['totals']['files'],0)
        self.assertIsNone(report['last_run_utc'])

    def test_background_baseline_and_corruption_end_to_end(self):
        p=self.data/'example';p.write_bytes(b'good data')
        self.assertEqual(self.run_worker(),0)
        report=load_json(self.root/'Public/status.json')
        self.assertEqual(report['totals']['baseline_files'],1)
        st=p.stat()
        p.write_bytes(b'bad! data');os.utime(p,ns=(st.st_atime_ns,st.st_mtime_ns))
        db=sqlite3.connect(self.root/'Private/audit.sqlite')
        with db:db.execute('UPDATE files SET next_due=0')
        db.close()
        self.assertEqual(self.run_worker(),0)
        alerts=load_json(self.root/'Public/notifications.json')
        self.assertEqual(len(alerts['incidents']),1)
        self.assertIn('unexplained',alerts['incidents'][0]['title'])

    def test_unhealthy_pool_prevents_content_reads(self):
        self.health={'query_ok':True,'safe_to_scan':False,'problems':['Pool degraded']}
        with patch('os.scandir',side_effect=AssertionError('Unsafe enumeration')):
            self.assertEqual(self.run_worker(),2)
        self.assertEqual(load_json(self.root/'Public/status.json')['totals']['files'],0)

    def test_missing_baseline_is_alerted_without_recreation(self):
        self.run_worker(mode='monitor')
        (self.root/'Private/audit.sqlite').unlink()
        self.assertEqual(self.run_worker(mode='monitor'),2)
        self.assertFalse((self.root/'Private/audit.sqlite').exists())
        alerts=load_json(self.root/'Public/notifications.json')
        self.assertEqual(alerts['incidents'][0]['key'],'worker-failure')

    def test_interrupted_initial_is_not_reported_as_waiting_for_night(self):
        audit=scanner.Audit(self.root,self.cfg)
        audit.put('initial_state','running');audit.put('initial_MBps',333)
        audit.put('initial_heartbeat',time.time()-7200);audit.close()
        self.assertEqual(self.run_worker(mode='monitor'),0)
        report=load_json(self.root/'Public/status.json')
        self.assertIn('interrupted',report['phase'])
        self.assertFalse(report['initial']['worker_active'])
        self.assertIsNone(report['initial']['estimated_hours_remaining'])

    def test_expanded_window_uses_normal_io_without_busy_gate(self):
        self.cfg.update(EXPANDED);write_json(self.root/'config.json',self.cfg)
        (self.data/'example').write_bytes(b'data')
        with patch.object(native,'background_mode',side_effect=AssertionError('Background priority enabled')), \
             patch.object(native,'LoadGate',side_effect=AssertionError('Busy gate enabled')), \
             patch.object(scanner,'health_check',return_value=self.health), \
             patch.object(scanner.Outbox,'deliver',return_value=0):
            class Morning(dt.datetime):
                @classmethod
                def now(cls,tz=None):return super().now(tz).replace(hour=7,minute=0,second=0)
            with patch.object(scanner.dt,'datetime',Morning):self.assertEqual(scanner.run(self.root,'scan'),0)
        report=load_json(self.root/'Public/status.json')
        self.assertEqual(report['totals']['baseline_files'],1)
        self.assertEqual(report['nightly_policy']['label'],'00:00–08:00')
        self.assertFalse(report['nightly_policy']['pause_when_busy'])
        with patch('os.scandir',side_effect=AssertionError('Read after cutoff')):
            self.assertEqual(self.run_worker(hour=8),0)

    def test_probe_preserves_nightly_history_and_saved_hashes(self):
        self.cfg.update(EXPANDED);write_json(self.root/'config.json',self.cfg)
        (self.data/'example').write_bytes(b'consistent')
        self.assertEqual(self.run_worker(hour=3),0)
        before=load_json(self.root/'Public/status.json')
        db=sqlite3.connect(self.root/'Private/audit.sqlite')
        hashes=db.execute('SELECT * FROM hashes').fetchall()
        with db:db.execute('UPDATE files SET next_due=0')
        db.close()
        with patch.object(scanner.Audit,'inventory',side_effect=AssertionError('Probe reinventory')):
            self.assertEqual(self.run_worker(mode='probe',hour=12),0)
        after=load_json(self.root/'Public/status.json')
        self.assertEqual(after['last_run_utc'],before['last_run_utc'])
        self.assertEqual(after['last_finish_utc'],before['last_finish_utc'])
        self.assertEqual(after['totals']['verified_files'],1)
        self.assertGreater(after['throughput_probe']['read_bytes'],0)
        db=sqlite3.connect(self.root/'Private/audit.sqlite')
        self.assertEqual(db.execute('SELECT * FROM hashes').fetchall(),hashes);db.close()


if __name__=='__main__':unittest.main(verbosity=2)
