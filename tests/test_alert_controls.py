import hashlib
from contextlib import closing
import http.client
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import activity
import dashboard
import scanner
import prepare_dashboard
from notifications import Outbox,incident_revision,load_json,snapshot


class AlertControlsTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.root=Path(self.temp.name).resolve()
        for name in ('Private','Public'):(self.root/name).mkdir()
        cfg=dict(scan_root=str(self.root/'data'),exclude=[],quiet_seconds=0,block_bytes=65536,installed_epoch=time.time())
        audit=scanner.Audit(self.root,cfg)
        audit.alerts.issue('storage-health','Storage warning','Disk reset',now=100)
        audit.report('Paused',dict(query_ok=True,safe_to_scan=False,problems=['Disk reset']))
        audit.close()
        self.box=Outbox(self.root)
        self.row=snapshot(self.box.db)['incidents'][0]
        self.baseline=(self.root/'Private/audit.sqlite').read_bytes()
        self.app=dashboard.Dashboard(self.root,runner=lambda:'Fixture check completed.')

    def tearDown(self):
        self.assertEqual(self.baseline,(self.root/'Private/audit.sqlite').read_bytes())
        self.box.close();self.temp.cleanup()

    def ack(self,undo=False):
        return self.app.action(dict(action='unacknowledge' if undo else 'acknowledge',occurrence=self.row['occurrence'],revision=self.row['revision']))

    def test_acknowledgment_persists_without_resolving_or_cancelling_email(self):
        self.ack();self.box.close();self.box=Outbox(self.root)
        data=snapshot(self.box.db)
        self.assertIsNotNone(data['incidents'][0]['acknowledged'])
        self.assertEqual(data['email_pending'],1)
        self.assertEqual(data['recent_alerts'][0]['state'],'active')
        self.assertFalse(self.app.status()['health']['safe_to_scan'])
        html=scanner.report_html(self.app.status(),True,self.app.token)
        self.assertIn('Acknowledged issues (1)',html)
        self.assertIn('Scanning remains paused',html)
        self.ack(True);self.assertIsNone(snapshot(self.box.db)['incidents'][0]['acknowledged'])

    def test_changed_details_and_recurrence_require_new_acknowledgment(self):
        self.ack();self.box.issue('storage-health','Storage warning','Another disk reset',now=120)
        self.assertIsNone(snapshot(self.box.db)['incidents'][0]['acknowledged'])
        with self.assertRaises(ValueError):self.ack()
        self.box.resolve('storage-health',now=130)
        self.box.issue('storage-health','Storage warning','Disk reset',now=140)
        with self.assertRaises(ValueError):self.ack()
        self.assertNotEqual(snapshot(self.box.db)['incidents'][0]['occurrence'],self.row['occurrence'])

    def test_unchanged_report_keeps_acknowledgment(self):
        self.ack();self.box.issue('storage-health','Storage warning','Disk reset',now=120)
        self.assertIsNotNone(snapshot(self.box.db)['incidents'][0]['acknowledged'])

    def test_clear_only_resolved_keeps_evidence_and_can_be_undone(self):
        self.box.issue('old','Earlier warning','details',now=90);self.box.resolve('old',now=110)
        before=self.box.db.execute('SELECT COUNT(*) FROM messages').fetchone()[0]
        self.ack();self.app.action(dict(action='clear_resolved'))
        data=snapshot(self.box.db)
        self.assertEqual(data['archived_count'],1)
        self.assertEqual(len(data['recent_alerts']),1)
        self.assertEqual(data['recent_alerts'][0]['state'],'active')
        self.assertEqual(self.box.db.execute('SELECT COUNT(*) FROM messages').fetchone()[0],before)
        self.assertEqual(len(snapshot(self.box.db,True)['recent_alerts']),2)
        self.app.action(dict(action='restore_history'))
        self.assertEqual(len(snapshot(self.box.db)['recent_alerts']),2)

    def test_clear_cannot_hide_current_active_incident_even_with_inconsistent_old_fields(self):
        with self.box.db:self.box.db.execute('UPDATE messages SET resolved=105 WHERE id=?',(self.row['occurrence'],))
        self.assertEqual(self.box.clear_resolved(),0)

    def test_legacy_resolved_occurrence_can_be_cleared_without_fake_recovery_time(self):
        self.box.deliver(lambda *args:None,now=105)
        self.box.resolve('storage-health',now=110);self.box.issue('storage-health','Warning','new occurrence',now=120)
        with self.box.db:self.box.db.execute('UPDATE messages SET resolved=NULL WHERE id=?',(self.row['occurrence'],))
        self.assertEqual(self.box.clear_resolved(),1)
        old=[r for r in activity.recent_alerts(self.box.db,True) if r['id']==self.row['occurrence']][0]
        self.assertIsNone(old['resolved_utc']);self.assertIsNotNone(old['cleared_utc'])

    def test_status_get_is_read_only_and_does_not_expose_private_state(self):
        with self.box.db:self.box.set_state('secret-fixture','not-for-the-browser')
        before=self.box.db.total_changes
        data=self.app.status()
        self.assertNotIn('not-for-the-browser',json.dumps(data))
        self.assertEqual(self.box.db.total_changes,before)

    def test_old_database_migrates_without_changing_prior_messages(self):
        self.box.close()
        with closing(sqlite3.connect(self.root/'Private/notifications.sqlite')) as db:
            db.execute('ALTER TABLE messages DROP COLUMN acknowledged');db.execute('ALTER TABLE messages DROP COLUMN archived')
        self.box=Outbox(self.root)
        row=snapshot(self.box.db)['recent_alerts'][0]
        self.assertEqual(row['body'],'Disk reset');self.assertIsNone(row['acknowledged_utc'])

    def test_installer_backups_alerts_and_preserves_checksum_database(self):
        backup=self.root/'Private'/'ui-backup';backup.mkdir()
        result=prepare_dashboard.prepare(self.root,backup)
        self.assertTrue(result['backup_verified']);self.assertFalse(result['checksum_database_accessed'])
        with closing(sqlite3.connect(backup/'notifications-before.sqlite')) as saved:
            self.assertEqual(saved.execute('SELECT body FROM messages').fetchone()[0],'Disk reset')
        with self.assertRaises(ValueError):prepare_dashboard.prepare(self.root,backup)

    def test_recheck_is_bounded_and_does_not_run_concurrent_workers(self):
        entered=threading.Event();release=threading.Event();calls=[]
        def check():calls.append(1);entered.set();release.wait(5);return 'Checks passed.'
        self.app.runner=check
        self.assertEqual(self.app.action(dict(action='recheck'))[0],202)
        self.assertTrue(entered.wait(2));self.app.action(dict(action='recheck'))
        self.assertEqual(len(calls),1);release.set()
        for _ in range(50):
            if not self.app.job_status()['running']:break
            time.sleep(.01)
        self.assertEqual(self.app.job_status()['message'],'Checks passed.')
        with self.assertRaises(ValueError):self.app.action(dict(action='recheck'))

    def test_recheck_uses_only_fixed_health_monitor_command(self):
        self.app.runner=self.app.run_monitor
        with patch.object(dashboard.subprocess,'run') as run:
            run.return_value.returncode=0;self.app.run_monitor()
            command=run.call_args.args[0]
            self.assertEqual(command[-2:],['--mode','monitor'])
            self.assertEqual(command[1:5],['-E','-s','-S','-B'])
            self.assertEqual(Path(command[5]),self.root/'scanner.py')
            self.assertNotIn('shell',run.call_args.kwargs)

    def test_injected_actions_paths_and_unknown_fields_are_rejected(self):
        for payload in ({'action':'repair'},{'action':'clear_resolved','root':'C:/'},
                        {'action':'recheck','command':'calc.exe'},{'action':'acknowledge','occurrence':'../x','revision':'a'*64},[]):
            with self.subTest(payload=payload),self.assertRaises(ValueError):self.app.action(payload)

    def test_http_security_and_persistent_action_end_to_end(self):
        server=dashboard.Server(('127.0.0.1',0),dashboard.Handler);server.app=self.app
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        port=server.server_port;origin=f'http://127.0.0.1:{port}'
        def request(method,path,body=None,headers=None):
            connection=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
            try:
                connection.request(method,path,body=body,headers=headers or {})
                response=connection.getresponse();return response.status,response.read().decode(),dict(response.getheaders())
            finally:connection.close()
        try:
            code,html,headers=request('GET','/')
            self.assertEqual(code,200);self.assertIn('Clear resolved alerts',html);self.assertIn(self.app.token,html)
            self.assertIn("frame-ancestors 'none'",headers['Content-Security-Policy'])
            self.assertEqual(headers['Cache-Control'],'no-store')
            self.assertEqual(request('GET','/Private/email.json')[0],404)
            self.assertEqual(request('GET','/',headers={'Host':'attacker.example'})[0],403)
            body=json.dumps(dict(action='acknowledge',occurrence=self.row['occurrence'],revision=self.row['revision']))
            valid={'Content-Type':'application/json','Origin':origin,'X-BitrotIntegrity-Token':self.app.token}
            self.assertEqual(request('POST','/api/actions',body,{'Content-Type':'application/json'})[0],403)
            for change in ({'Origin':'https://attacker.example'},{'Origin':'null'},{'X-BitrotIntegrity-Token':'wrong'},
                           {'Sec-Fetch-Site':'cross-site'},{'Host':'attacker.example'}):
                self.assertEqual(request('POST','/api/actions',body,dict(valid,**change))[0],403)
            self.assertEqual(request('POST','/api/actions','x'*4097,valid)[0],400)
            self.assertEqual(request('POST','/api/actions',body,dict(valid,**{'Content-Type':'text/plain'}))[0],415)
            self.assertEqual(request('POST','/api/actions',body,valid)[0],200)
            code,html,_=request('GET','/')
            self.assertIn('Acknowledged issues (1)',html);self.assertIn('Scanning remains paused',html)
            self.assertIsNotNone(self.app.status()['alerts']['incidents'][0]['acknowledged'])
        finally:server.shutdown();server.server_close();thread.join(5)


if __name__=='__main__':unittest.main(verbosity=2)
