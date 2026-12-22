from contextlib import closing
from pathlib import Path
import datetime as dt,json,sqlite3,time,zipfile
from unittest.mock import patch
import test_worker as helpers
import scanner,rolling,independent_backup
from enable_rolling import apply
from notifications import load_json,write_json

class RollingTest(helpers.WorkerTest):
    def test_age_distribution_and_daily_progress_are_distinct_from_milestones(self):
        audit=self.prepare()
        try:
            with audit.db:audit.db.execute('UPDATE files SET last_verified=?',(time.time()-10*86400,))
            c=rolling.status(audit)
            self.assertEqual(sum(b['bytes'] for b in c['age_bands']),c['total_bytes'])
            self.assertEqual(c['age_bands'][1]['bytes'],100000)
            c['processed_bytes']=c['target_bytes']/2
            s=dict(rolling=c,phase='Waiting for the next nightly run',last_run_MBps=100,
                   health={'safe_to_scan':True},nightly_policy={'start_hour':0,'end_hour':8})
            rendered=rolling.panel(s)
            self.assertIn('50.0% of this daily target',rendered)
            self.assertIn('All inventoried data is within target',rendered)
            self.assertIn('This bar resets each day',rendered)
            self.assertIn('Estimated target completion',rendered)
            report=audit.report('Waiting for the next nightly run',{'safe_to_scan':True})
            from progress import panel
            initial=panel(report)
            self.assertTrue(initial.startswith('<details><summary>Initial coverage milestones · complete'))
            self.assertNotIn('Checked against saved checksums',initial)
        finally:audit.close()

    def test_chart_rollover(self):
        import dashboard
        audit=self.prepare()
        try:
            yesterday=(dt.date.today()-dt.timedelta(days=1)).isoformat()
            audit.put('rolling_day',yesterday)
            audit.put('rolling_old_bytes',120)
            audit.put('rolling_old_target',100)
            audit.put('rolling_new_bytes',999)
            audit.put('nightly_repeat:2001-01-01','22,33')
            c=rolling.status(audit)
            self.assertEqual(c['repeat_history'],{yesterday:[120,100]})
            self.assertEqual(c['old_bytes'],0)
            page=dashboard.nightly_chart(dict(rolling=c,current_run_active=True))
            self.assertEqual(page.count('<button'),30)
            self.assertEqual(page.count('night unknown'),28)
            self.assertIn('1 of 1 recorded',page)
        finally:audit.close()

    def prepare(self):
        (self.data/'stable.bin').write_bytes(b'a'*100000)
        self.assertEqual(self.run_worker(mode='resume',hour=12),0)
        destination=self.data/'Snapshots'/'BitrotIntegrity'
        apply(self.root,str(destination))
        return scanner.Audit(self.root,load_json(self.root/'config.json'))

    def test_freshness_counts_only_comparisons_not_baselines(self):
        audit=self.prepare()
        try:
            c=rolling.coverage(audit)
            self.assertEqual(c['fresh_bytes'],0);self.assertEqual(c['new_bytes'],100000)
            s=rolling.status(audit)
            self.assertEqual(s['pending_bytes'],100000)
            self.assertEqual(s['new_bytes'],0)
            with audit.db:audit.db.execute('UPDATE files SET last_verified=?',(time.time()-31*86400,))
            c=rolling.coverage(audit)
            self.assertEqual(c['overdue_bytes'],100000);self.assertEqual(c['overdue_files'],1)
        finally:audit.close()

    def test_daily_plan_survives_restart_and_increases_for_overdue_work(self):
        audit=self.prepare()
        try:
            with audit.db:audit.db.execute('UPDATE files SET last_verified=?',(time.time()-31*86400,))
            p=rolling.plan(audit)
            self.assertGreater(p['old_target'],100000/30)
            audit.put('rolling_old_bytes',123)
        finally:audit.close()
        audit=scanner.Audit(self.root,load_json(self.root/'config.json'))
        try:self.assertEqual(rolling.plan(audit)['old_bytes'],123)
        finally:audit.close()

    def test_byte_fairness_oldest_first_and_no_early_target_stop(self):
        audit=self.prepare()
        try:
            for name in ('old.bin','older.bin'):
                p=self.data/name;p.write_bytes(b'b'*1000);audit.adopt(p,p.stat(),1,time.time())
            with audit.db:
                audit.db.execute("UPDATE files SET complete=1,last_verified=?,next_due=0 WHERE path LIKE '%old.bin'",(time.time()-5*86400,))
                audit.db.execute("UPDATE files SET complete=1,last_verified=?,next_due=0 WHERE path LIKE '%older.bin'",(time.time()-10*86400,))
                audit.db.execute('UPDATE files SET next_due=0')
            rolling.plan(audit)
            audit.put('rolling_old_target',800);audit.put('rolling_new_target',200)
            first=rolling.candidate(audit,time.time());self.assertEqual(first['last_verified'],0)
            audit.rolling_kind='new'
            with audit.db:rolling.checkpoint(audit,100)
            second=rolling.candidate(audit,time.time());self.assertTrue(second['path'].endswith('older.bin'))
            audit.put('rolling_old_bytes',800);audit.put('rolling_new_bytes',200)
            self.assertIsNone(rolling.candidate(audit,time.time()))
        finally:audit.close()

    def test_backup_restores_checksums_and_preserves_large_integer(self):
        audit=self.prepare()
        try:
            audit.cfg['example_integer']=18446744073709551610
            write_json(self.root/'config.json',audit.cfg)
            result=independent_backup.create(audit)
            with zipfile.ZipFile(result['path']) as z:
                self.assertEqual(json.loads(z.read('config.json'))['example_integer'],18446744073709551610)
                z.extract('audit.sqlite',self.base/'restore')
            with closing(sqlite3.connect(self.base/'restore/audit.sqlite')) as db:
                self.assertEqual(db.execute('PRAGMA quick_check').fetchall(),[('ok',)])
                self.assertEqual(db.execute('SELECT COUNT(*) FROM hashes').fetchone()[0],result['counts']['hashes'])
            self.assertFalse(result['offsite_verified'])
        finally:audit.close()

    def test_backup_retention_only_removes_owned_archives(self):
        audit=self.prepare()
        try:
            audit.cfg['backup_keep']=2
            target=Path(audit.cfg['independent_backup_dir']);target.mkdir(parents=True)
            unrelated=target/'other.zip';unrelated.write_bytes(b'keep')
            for i in range(3):independent_backup.create(audit)
            self.assertEqual(len(list(target.glob('BitrotIntegrity-*.zip'))),2)
            self.assertEqual(unrelated.read_bytes(),b'keep')
        finally:audit.close()

    def test_backup_failure_is_alerted_without_stopping_scan_or_deleting_prior(self):
        audit=self.prepare()
        try:
            prior=independent_backup.create(audit)
            with patch.object(independent_backup,'create',side_effect=OSError('offline destination')):
                self.assertFalse(independent_backup.maintain(audit,{'safe_to_scan':True}))
            self.assertTrue(Path(prior['path']).exists())
            self.assertTrue(audit.alerts.db.execute("SELECT active FROM incidents WHERE key='independent-backup'").fetchone()[0])
        finally:audit.close()

    def test_rolling_run_stops_at_budget_and_preserves_scope(self):
        audit=self.prepare()
        with audit.db:
            audit.db.execute('UPDATE files SET next_due=0,last_verified=?',(time.time()-2*86400,))
        audit.close()
        self.assertEqual(self.run_worker(mode='resume',hour=12),0)
        status=load_json(self.root/'Public/status.json')
        self.assertIn('rolling',status);self.assertGreater(status['rolling']['processed_bytes'],0)
        self.assertIsNotNone(status['independent_backup'])
        self.assertTrue(status['health']['safe_to_scan'])
