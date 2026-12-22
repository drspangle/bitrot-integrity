from contextlib import closing
from pathlib import Path
import json,sqlite3,threading,time
from unittest.mock import patch
import test_worker as helpers
import notifications,scanner

def conflict():
    error=PermissionError('Temporary Windows replacement conflict');error.winerror=5
    return error

class PublicationTest(helpers.WorkerTest):
    def test_temporary_replace_conflicts_retry_without_partial_json(self):
        target=self.base/'status.json';target.write_text('{"old":true}')
        replace=notifications.os.replace;calls=[]
        def busy_then_ok(source,destination):
            calls.append(1)
            self.assertEqual(json.loads(target.read_text()),{'old':True})
            if len(calls)<3:raise conflict()
            return replace(source,destination)
        with patch.object(notifications.os,'replace',side_effect=busy_then_ok),patch.object(notifications.time,'sleep') as delay:
            notifications.write_json(target,{'new':True})
        self.assertEqual(len(calls),3);self.assertEqual(delay.call_count,2)
        self.assertEqual(json.loads(target.read_text()),{'new':True})

    def test_real_windows_read_handle_conflict_recovers(self):
        target=self.base/'status.json';target.write_text('{"old":true}')
        handle=target.open('rb')
        release=threading.Timer(.25,handle.close);release.start()
        try:notifications.write_json(target,{'new':True})
        finally:release.join();handle.close()
        self.assertEqual(json.loads(target.read_text()),{'new':True})

    def test_persistent_conflict_is_bounded_and_keeps_old_file(self):
        target=self.base/'config.json';original=b'{"preserve":true}';target.write_bytes(original)
        with patch.object(notifications.os,'replace',side_effect=conflict()) as replace,patch.object(notifications.time,'sleep'):
            with self.assertRaises(PermissionError):notifications.write_json(target,{'new':True})
        self.assertEqual(replace.call_count,8)
        self.assertEqual(target.read_bytes(),original)
        self.assertEqual(list(self.base.glob('config.json.*.tmp')),[])

    def test_unrelated_replace_errors_are_not_retried(self):
        with patch.object(notifications.os,'replace',side_effect=OSError('disk full')),patch.object(notifications.time,'sleep') as delay:
            with self.assertRaises(OSError):notifications.write_json(self.base/'config.json',{})
        delay.assert_not_called()

    def test_public_json_and_html_failures_cannot_stop_saved_comparisons(self):
        (self.data/'example').write_bytes(b'good data')
        self.assertEqual(self.run_worker(mode='resume',hour=12),0)
        with closing(sqlite3.connect(self.root/'Private/audit.sqlite')) as db:
            db.execute('UPDATE files SET next_due=0');db.commit()
        real_write=notifications.write_json
        def failing_public(path,value):
            if Path(path).parent.name=='Public':raise conflict()
            return real_write(path,value)
        with patch.object(notifications,'write_json',side_effect=failing_public),patch.object(scanner,'write_json',side_effect=failing_public),patch.object(scanner,'render_report',side_effect=RuntimeError('Injected dashboard error')),self.assertLogs(level='ERROR'):
            self.assertEqual(self.run_worker(mode='resume',hour=12),0)
            self.assertEqual(self.run_worker(mode='monitor',hour=12),0)
        with closing(sqlite3.connect(self.root/'Private/audit.sqlite')) as db:
            self.assertGreater(db.execute('SELECT last_verified FROM files').fetchone()[0],0)
        with closing(sqlite3.connect(self.root/'Private/notifications.sqlite')) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM incidents WHERE key='worker-failure' AND active=1").fetchone())
            self.assertIsNotNone(db.execute("SELECT 1 FROM incidents WHERE key='dashboard-publication' AND active=1").fetchone())
        self.assertEqual(self.run_worker(mode='monitor',hour=12),0)
        with closing(sqlite3.connect(self.root/'Private/notifications.sqlite')) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM incidents WHERE key='dashboard-publication' AND active=1").fetchone())

    def test_database_failures_are_not_hidden_as_display_errors(self):
        with patch.object(scanner.Audit,'_report',side_effect=sqlite3.DatabaseError('Database fault')):
            self.assertEqual(self.run_worker(mode='resume',hour=12),2)
