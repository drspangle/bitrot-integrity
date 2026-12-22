import datetime as dt
import json
from pathlib import Path
import tempfile
import unittest

import activity
import health
from notifications import Outbox, load_json, write_json


class ActivityTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.root=Path(self.temp.name)
        for folder in ('Private','Public'):(self.root/folder).mkdir()
        self.out=Outbox(self.root)

    def tearDown(self):
        self.out.close();self.temp.cleanup()

    def test_resolved_occurrence_keeps_time_when_warning_recurs(self):
        self.out.issue('storage','Health unavailable','First warning',now=100)
        self.out.deliver(lambda *args:None,now=110)
        self.out.resolve('storage',now=200)
        self.out.issue('storage','Health unavailable','Second warning',now=300)
        self.out.publish();rows=load_json(self.root/'Public/notifications.json')['recent_alerts']
        self.assertEqual([r['state'] for r in rows],['active','resolved'])
        self.assertEqual(rows[1]['resolved_utc'],activity.utc(200))
        self.assertEqual(rows[1]['body'],'First warning')
        self.assertEqual(rows[1]['email_sent_utc'],activity.utc(110))
        self.assertIsNone(rows[0]['resolved_utc'])

    def test_legacy_migration_preserves_messages_and_does_not_invent_old_clear_time(self):
        self.out.issue('storage','Old warning','original text',now=100)
        self.out.deliver(lambda *args:None,now=101);self.out.resolve('storage',now=110)
        self.out.issue('storage','Latest warning','latest text',now=200)
        self.out.deliver(lambda *args:None,now=4000);self.out.resolve('storage',now=5000)
        before=[tuple(r) for r in self.out.db.execute('SELECT id,title,body,created,sent FROM messages ORDER BY id')]
        with self.out.db:self.out.db.execute('ALTER TABLE messages DROP COLUMN resolved')
        self.out.close();self.out=Outbox(self.root)
        after=[tuple(r) for r in self.out.db.execute('SELECT id,title,body,created,sent FROM messages ORDER BY id')]
        self.assertEqual(before,after)
        rows=activity.recent_alerts(self.out.db)
        self.assertEqual(rows[0]['resolved_utc'],activity.utc(5000))
        self.assertEqual(rows[1]['state'],'resolved');self.assertIsNone(rows[1]['resolved_utc'])

    def test_cancelled_email_is_shown_as_resolved_without_delivery(self):
        self.out.issue('one','Temporary problem','details',now=100);self.out.resolve('one',now=120)
        row=activity.recent_alerts(self.out.db)[0]
        self.assertEqual(row['delivery'],'cancelled');self.assertEqual(row['state'],'resolved')
        self.assertEqual(row['resolved_utc'],activity.utc(120));self.assertIsNone(row['email_sent_utc'])

    def test_public_history_is_bounded_read_only_and_does_not_expose_state(self):
        with self.out.db:self.out.set_state('private-test-key','do-not-publish')
        for i in range(25):self.out.issue(str(i),'Warning '+str(i),'body',now=100+i)
        before=self.out.db.total_changes;self.out.publish()
        self.assertEqual(self.out.db.total_changes,before)
        public=load_json(self.root/'Public/notifications.json')
        self.assertEqual(len(public['recent_alerts']),20)
        self.assertEqual(public['recent_alerts'][0]['title'],'Warning 24')
        self.assertNotIn('do-not-publish',json.dumps(public))

    def retry_record(self):
        return dict(checked_utc='2020-04-09T01:00:40+00:00',query_ok=False,safe_to_scan=False,
            recovered_after_retry=False,elapsed_seconds=40,problems=['query failed'],
            attempts=[dict(attempt=1,checked_utc='2020-04-09T01:00:00+00:00',
                           query_ok=False,safe_to_scan=False,problems=['query failed'])])

    def test_later_recovery_is_retained_when_another_failure_occurs(self):
        path=self.root/'Private/health-retries.json';first=self.retry_record();write_json(path,[first])
        good=dict(query_ok=True,safe_to_scan=True,checked_utc='2020-04-09T01:15:00+00:00')
        health.record_recovery(self.root,good)
        records=load_json(path);records.append(dict(first,checked_utc='2020-04-09T02:00:40+00:00'))
        write_json(path,records)
        rows=activity.retry_history(self.root)['entries']
        self.assertEqual(rows[0]['state'],'query_failed')
        self.assertEqual(rows[1]['state'],'recovered_later')
        self.assertEqual(rows[1]['recovery_confirmed_utc'],good['checked_utc'])
        health.record_recovery(self.root,dict(query_ok=False,safe_to_scan=False,checked_utc='2020-04-09T03:00:00+00:00'))
        self.assertIsNone(activity.retry_history(self.root)['entries'][0]['recovery_confirmed_utc'])

    def test_retry_recovery_without_email_and_legacy_confirmation(self):
        first=self.retry_record()
        quiet=dict(first,checked_utc='2020-04-09T02:00:10+00:00',query_ok=True,safe_to_scan=True,recovered_after_retry=True)
        write_json(self.root/'Private/health-retries.json',[first,quiet])
        history=activity.retry_history(self.root,dict(query_ok=True,safe_to_scan=True,checked_utc='2020-04-09T03:00:00+00:00'))
        self.assertEqual(history['entries'][0]['state'],'recovered_on_retry')
        self.assertEqual(history['entries'][1]['state'],'recovered_later')
        html=activity.render(dict(alerts={},retry_history=history))
        self.assertIn('no warning email was queued',html)
        self.assertIn('Recovery confirmed:',html)

    def test_unreadable_retry_history_is_distinct_from_empty_history(self):
        empty=activity.retry_history(self.root)
        self.assertIsNone(empty['error'])
        (self.root/'Private/health-retries.json').write_text('bad json')
        failed=activity.retry_history(self.root)
        self.assertIn('could not be read',failed['error'])
        self.assertNotIn('No health-check retries',activity.render(dict(alerts={},retry_history=failed)))
        write_json(self.root/'Private/health-retries.json',[dict(self.retry_record(),elapsed_seconds='invalid')])
        self.assertIn('could not be read',activity.retry_history(self.root)['error'])

    def test_render_escapes_alert_text_and_keeps_local_time_markup(self):
        self.out.issue('one','<img src=x onerror=alert(1)>','<script>secret()</script>',now=100)
        self.out.resolve('one',now=120)
        html=activity.render(dict(alerts=dict(recent_alerts=activity.recent_alerts(self.out.db))))
        self.assertNotIn('<script>',html);self.assertNotIn('<img',html)
        self.assertIn('Resolved',html);self.assertIn('<time datetime=',html)
        self.assertIn('Recent alerts',html);self.assertIn('Health-check retry history',html)


if __name__=='__main__':unittest.main(verbosity=2)
