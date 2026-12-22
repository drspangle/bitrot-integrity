import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import health
import native
import scanner
from notifications import load_json, write_json


class Clock:
    def __init__(self):self.now=0;self.waits=[]
    def __call__(self):return self.now
    def sleep(self,seconds):self.waits.append(seconds);self.now+=seconds


class HealthTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.root=Path(self.temp.name).resolve()
        for name in ('Private','Public','data'):(self.root/name).mkdir()
        self.clock=Clock()
        self.good=dict(query_ok=True,safe_to_scan=True,problems=[])
        self.bad=dict(query_ok=False,safe_to_scan=False,confirmed_problems=[],
                      problems=['Windows storage health could not be verified: CimJobException'],
                      query_error_type='CimJobException',query_error_stage='Read X: volume')
        self.cfg=dict(scan_root=str(self.root/'data'),exclude=[],block_bytes=65536,quiet_seconds=0,
            bytes_per_second=250000000,scan_start_hour=0,scan_end_hour=8,
            background_io=False,pause_when_busy=False,installed_epoch=1700000000)
        write_json(self.root/'config.json',self.cfg)

    def tearDown(self):self.temp.cleanup()

    def run_checks(self,results):
        with patch.object(health,'query_once',side_effect=results) as query:
            result=health.check(self.root,sleep=self.clock.sleep,clock=self.clock)
        return result,query.call_count

    def test_successful_first_query_does_not_wait_or_write_retry_history(self):
        result,count=self.run_checks([self.good])
        self.assertEqual(count,1);self.assertEqual(self.clock.waits,[])
        self.assertTrue(result['safe_to_scan'])
        self.assertFalse((self.root/'Private/health-retries.json').exists())

    def test_transient_failure_recovers_quietly_and_retains_diagnostic_history(self):
        result,count=self.run_checks([self.bad,self.good])
        self.assertEqual(count,2);self.assertEqual(self.clock.waits,[10])
        self.assertTrue(result['recovered_after_retry'])
        audit=scanner.Audit(self.root,self.cfg)
        try:
            scanner.apply_health(audit,result)
            self.assertEqual(audit.alerts.db.execute('SELECT COUNT(*) FROM messages').fetchone()[0],0)
        finally:audit.close()
        history=load_json(self.root/'Private/health-retries.json')
        self.assertEqual(len(history),1)
        self.assertTrue(history[0]['recovered_after_retry'])
        self.assertEqual(history[0]['attempts'][0]['query_error_type'],'CimJobException')

    def test_three_failed_queries_generate_one_persistent_alert_and_block_reads(self):
        def checked(root):return health.check(root,query=lambda *_:self.bad,
                                             sleep=self.clock.sleep,clock=self.clock)
        with patch.object(scanner,'check_storage_health',side_effect=checked), \
             patch.object(scanner.Outbox,'deliver',return_value=0), \
             patch.object(native.Reader,'__init__',side_effect=AssertionError('Unsafe content read')):
            self.assertEqual(scanner.run(self.root,'probe'),2)
        status=load_json(self.root/'Public/status.json')
        self.assertEqual(status['health']['query_attempts'],3)
        self.assertEqual(self.clock.waits,[10,30])
        self.assertEqual(len(status['alerts']['incidents']),1)
        self.assertIn('3 attempts over 40 seconds',status['alerts']['incidents'][0]['body'])
        self.assertFalse(status['health']['safe_to_scan'])

    def test_confirmed_disk_fault_or_maintenance_returns_without_retry(self):
        for problems in (['Pool degraded'],[]):
            fault=dict(query_ok=True,safe_to_scan=False,problems=problems)
            result,count=self.run_checks([fault])
            self.assertEqual(count,1)
            self.assertFalse(result['safe_to_scan'])
            self.assertEqual(self.clock.waits,[])

    def test_partial_query_preserves_confirmed_fault_without_waiting(self):
        fault=dict(self.bad,confirmed_problems=['X: volume is unhealthy'],
                   problems=['X: volume is unhealthy','Later storage-job query failed'])
        result,count=self.run_checks([fault])
        self.assertEqual(count,1);self.assertEqual(self.clock.waits,[])
        self.assertIn('X: volume is unhealthy',result['problems'])
        self.assertFalse(result['safe_to_scan'])

    def test_real_fault_discovered_on_retry_is_not_suppressed(self):
        fault=dict(query_ok=True,safe_to_scan=False,problems=['Disk identity changed'])
        result,count=self.run_checks([self.bad,fault])
        self.assertEqual(count,2)
        self.assertFalse(result['recovered_after_retry'])
        self.assertEqual(result['problems'],['Disk identity changed'])

    def test_long_queries_obey_total_budget_and_shrink_last_timeout(self):
        timeouts=[]
        def query(root,timeout):
            timeouts.append(timeout);self.clock.now+=timeout;return self.bad
        result=health.check(self.root,query=query,sleep=self.clock.sleep,clock=self.clock)
        self.assertEqual(timeouts,[90,50])
        self.assertEqual(self.clock.now,150)
        self.assertEqual(result['query_attempts'],2)
        self.assertFalse(result['safe_to_scan'])

    def test_transport_and_invalid_response_fail_closed(self):
        for completed in (subprocess.CompletedProcess([],1,b'',b'failure'),
                          subprocess.CompletedProcess([],0,b'not json',b''),
                          subprocess.CompletedProcess([],0,b'{"query_ok":true}',b'')):
            with patch.object(health.subprocess,'run',return_value=completed):
                result=health.validate(health.query_once(self.root,12))
            self.assertFalse(result['query_ok']);self.assertFalse(result['safe_to_scan'])
        with patch.object(health.subprocess,'run',side_effect=subprocess.TimeoutExpired('query',12)):
            self.assertEqual(health.query_once(self.root,12)['query_error_type'],'TimeoutExpired')

    def test_retry_history_is_bounded_and_failed_log_write_keeps_fault(self):
        write_json(self.root/'Private/health-retries.json',[dict(old=i) for i in range(50)])
        self.run_checks([self.bad,self.good])
        history=load_json(self.root/'Private/health-retries.json')
        self.assertEqual(len(history),50);self.assertEqual(history[0]['old'],1)
        with patch.object(health,'record_retry',side_effect=PermissionError('denied')):
            result,count=self.run_checks([self.bad,self.bad,self.bad])
        self.assertFalse(result['safe_to_scan']);self.assertEqual(result['retry_history_error'],'PermissionError')

    def test_recovered_query_allows_fixture_scan_without_warning(self):
        path=self.root/'data'/'fixture';path.write_bytes(b'stable fixture')
        audit=scanner.Audit(self.root,self.cfg)
        audit.inventory(5,native.Budget(5,0));audit.close()
        replies=iter([self.bad,self.good])
        def checked(root):return health.check(root,query=lambda *_:next(replies),
                                             sleep=self.clock.sleep,clock=self.clock)
        with patch.object(scanner,'check_storage_health',side_effect=checked), \
             patch.object(scanner.Outbox,'deliver',return_value=0):
            self.assertEqual(scanner.run(self.root,'probe'),0)
        status=load_json(self.root/'Public/status.json')
        self.assertTrue(status['health']['recovered_after_retry'])
        self.assertEqual(status['totals']['baseline_files'],1)
        self.assertEqual(status['alerts']['incidents'],[])

    def test_initial_readers_wait_during_health_recheck_and_obey_stop(self):
        stop=threading.Event();pause=threading.Event();pause.set();done=threading.Event();entered=threading.Event()
        budget=scanner.InitialBudget(stop,pause)
        def check():
            entered.set()
            try:budget.check()
            finally:done.set()
        worker=threading.Thread(target=check);worker.start()
        self.assertTrue(entered.wait(2));self.assertFalse(done.wait(.05))
        pause.clear();worker.join(2);self.assertTrue(done.is_set())
        pause.set();stop.set()
        with self.assertRaises(native.BudgetExpired):budget.check()


if __name__=='__main__':unittest.main(verbosity=2)
