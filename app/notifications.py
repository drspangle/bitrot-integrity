"""Durable email alerts for Volume integrity checks. No disk scanning in this module.

Secrets use Windows DPAPI machine scope inside an administrators/SYSTEM-only
directory. All network calls require TLS with normal certificate validation.
The desktop worker will consume Public/notifications.json independently.
"""
import argparse
import ctypes
from ctypes import wintypes
import datetime as dt
from email.message import EmailMessage
from email.utils import format_datetime
import hashlib
import json
import logging
import os
from pathlib import Path
import smtplib
import socket
import sqlite3
import ssl
import time
import uuid

import database
from activity import recent_alerts

def stamp(now=None):
    return dt.datetime.fromtimestamp(time.time() if now is None else now,
                                     dt.timezone.utc).isoformat()


def incident_revision(title,body):
    return hashlib.sha256((title+'\0'+body).encode('utf-8')).hexdigest()


def snapshot(db,include_archived=False):
    def state(key):
        row=db.execute('SELECT value FROM state WHERE key=?',(key,)).fetchone()
        return row[0] if row else None
    active=[dict(r) for r in db.execute('SELECT i.key,i.title,i.body,i.opened,i.updated,i.occurrence,m.acknowledged '
        'FROM incidents i LEFT JOIN messages m ON m.id=i.occurrence WHERE i.active=1 ORDER BY i.opened')]
    for row in active:row['revision']=incident_revision(row['title'],row['body'])
    return dict(updated_utc=stamp(),incidents=active,recent_alerts=recent_alerts(db,include_archived),
        archived_count=db.execute('SELECT COUNT(*) FROM messages WHERE archived IS NOT NULL').fetchone()[0],
        showing_archived=include_archived,
        email_pending=db.execute('SELECT COUNT(*) FROM messages WHERE sent IS NULL AND cancelled IS NULL').fetchone()[0],
        email_last_success_utc=state('last_success_utc'),email_problem=state('delivery_error'),setup_test=False)


def replace_with_retry(source, destination):
    # Windows readers/AV can briefly deny replacement even to SYSTEM. Keep
    # the previous complete file visible and retry only recognized conflicts.
    delays=(.05,.1,.2,.4,.8,1.6,2.0)
    for attempt in range(len(delays)+1):
        try:
            os.replace(source,destination)
            return
        except OSError as exc:
            if getattr(exc,'winerror',None) not in (5,32,33) or attempt==len(delays):raise
            time.sleep(delays[attempt])


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        with temporary.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(value, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        replace_with_retry(temporary, path)
    finally:
        try:temporary.unlink(missing_ok=True)
        except OSError:logging.getLogger(__name__).warning('Could not remove abandoned JSON temporary file',exc_info=True)


def load_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def valid_address(value):
    # This installation intentionally accepts a single plain mailbox, no lists
    # or display names, so a config typo cannot silently add more recipients.
    if not isinstance(value, str) or len(value) > 254:
        raise ValueError('Invalid email address')
    if value.count('@') != 1 or any(c.isspace() or c in '<>,;\r\n' for c in value):
        raise ValueError('Use one plain email address')
    local, domain = value.split('@')
    if not local or '.' not in domain:
        raise ValueError('Invalid email address')
    return value


def load_mail(root):
    cfg = load_json(Path(root) / 'Private' / 'email.json')
    if not cfg.get('server') or not 1<=int(cfg.get('port',0))<=65535:
        raise ValueError('Specify an implicit TLS SMTP server and port')
    for key in ('sender', 'recipient', 'username'):
        valid_address(cfg.get(key))
    if cfg['sender'] != cfg['username']:
        raise ValueError('Sender must match the authenticated SMTP account')
    return cfg


def unprotect_password(root):
    class Blob(ctypes.Structure):
        _fields_ = [('cbData', wintypes.DWORD),
                    ('pbData', ctypes.POINTER(ctypes.c_ubyte))]

    protected = (Path(root) / 'Private' / 'email-password.dpapi').read_bytes()
    buf = (ctypes.c_ubyte * len(protected)).from_buffer_copy(protected)
    incoming = Blob(len(protected), buf)
    outgoing = Blob()
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    crypt.CryptUnprotectData.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(Blob)]
    crypt.CryptUnprotectData.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if not crypt.CryptUnprotectData(ctypes.byref(incoming), None, None, None,
                                   None, 1, ctypes.byref(outgoing)):
        raise OSError('Windows could not unlock the local email credential')
    try:
        return ctypes.string_at(outgoing.pbData, outgoing.cbData).decode('utf-8')
    finally:
        ctypes.memset(outgoing.pbData, 0, outgoing.cbData)
        kernel.LocalFree(outgoing.pbData)


def transmit(root, subject, body, message_id):
    cfg = load_mail(root)
    message = EmailMessage()
    message['From'] = cfg['sender']
    message['To'] = cfg['recipient']
    message['Subject'] = subject
    message['Date'] = format_datetime(dt.datetime.now(dt.timezone.utc))
    message['Message-ID'] = '<' + message_id + '@bitrot-integrity.local>'
    message.set_content(body)
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    password = unprotect_password(root)
    try:
        with smtplib.SMTP_SSL(cfg['server'], cfg['port'], timeout=30,
                              context=context) as connection:
            connection.login(cfg['username'], password)
            refused = connection.send_message(message)
            if refused:
                raise smtplib.SMTPRecipientsRefused(refused)
    finally:
        password = None


def safe_error(exc):
    # Do not serialize server replies, config values, or exception arguments.
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return 'SMTP server rejected the app password. Run email setup again.'
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return 'The receiving mailbox was rejected.'
    if isinstance(exc, ssl.SSLError):
        return 'The encrypted email connection could not be verified.'
    if isinstance(exc, (TimeoutError, ConnectionError, socket.gaierror)):
        return 'The email service could not be reached. Delivery will be retried.'
    if isinstance(exc, FileNotFoundError):
        return 'Email setup is incomplete.'
    return 'Email could not be sent (' + type(exc).__name__ + ').'


class Outbox:
    def __init__(self, root):
        self.root = Path(root)
        self.db = database.connect(self.root / 'Private' / 'notifications.sqlite')
        self.db.executescript('''
          CREATE TABLE IF NOT EXISTS incidents(
            key TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL,
            opened REAL NOT NULL, updated REAL NOT NULL, active INTEGER NOT NULL,
            occurrence TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS messages(
            id TEXT PRIMARY KEY, incident_key TEXT NOT NULL, title TEXT NOT NULL,
            body TEXT NOT NULL, created REAL NOT NULL, next_try REAL NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0, sent REAL, cancelled REAL);
          CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
        ''')
        with self.db:
            columns={r[1] for r in self.db.execute('PRAGMA table_info(messages)')}
            if 'resolved' not in columns:
                self.db.execute('ALTER TABLE messages ADD COLUMN resolved REAL')
                self.db.execute('UPDATE messages SET resolved=cancelled WHERE cancelled IS NOT NULL')
                self.db.execute('UPDATE messages SET resolved=(SELECT updated FROM incidents WHERE occurrence=messages.id AND active=0) '
                                'WHERE resolved IS NULL AND id IN(SELECT occurrence FROM incidents WHERE active=0)')
            for column in ('acknowledged','archived'):
                if column not in columns:self.db.execute('ALTER TABLE messages ADD COLUMN '+column+' REAL')
            self.db.execute('CREATE INDEX IF NOT EXISTS messages_created ON messages(created DESC)')

    def close(self):
        self.db.close()

    def issue(self, key, title, body, now=None):
        now = time.time() if now is None else now
        if not key or not title or not body:
            raise ValueError('An incident needs an identity and explanation')
        with self.db:
            old = self.db.execute('SELECT * FROM incidents WHERE key=?',
                                  (key,)).fetchone()
            if old and old['active']:
                if old['title']!=title or old['body']!=body:
                    # Acknowledgment covers only the details the user reviewed.
                    self.db.execute('UPDATE messages SET acknowledged=NULL WHERE id=?',(old['occurrence'],))
                self.db.execute('UPDATE incidents SET title=?,body=?,updated=? WHERE key=?',
                                (title, body, now, key))
                # Keep an undelivered message current without resetting backoff.
                self.db.execute('UPDATE messages SET title=?,body=? WHERE id=? AND sent IS NULL',
                                (title, body, old['occurrence']))
                return False
            event_id = uuid.uuid4().hex
            self.db.execute('INSERT OR REPLACE INTO incidents VALUES(?,?,?,?,?,?,?)',
                            (key, title, body, now, now, 1, event_id))
            self.db.execute('INSERT INTO messages(id,incident_key,title,body,created,next_try) '
                            'VALUES(?,?,?,?,?,?)',
                            (event_id, key, title, body, now, now))
        return True

    def resolve(self, key, now=None):
        now = time.time() if now is None else now
        # Most successful blocks have never had an incident. Avoid generating
        # two write statements/commits for each nonexistent incident.
        current=self.db.execute('SELECT occurrence FROM incidents WHERE key=? AND active=1',(key,)).fetchone()
        if not current:
            return
        with self.db:
            self.db.execute('UPDATE incidents SET active=0,updated=? WHERE key=?', (now, key))
            self.db.execute('UPDATE messages SET resolved=? WHERE id=? AND resolved IS NULL',(now,current[0]))
            self.db.execute('UPDATE messages SET cancelled=? WHERE incident_key=? '
                            'AND sent IS NULL AND cancelled IS NULL', (now, key))

    def state(self, key, default=None):
        row = self.db.execute('SELECT value FROM state WHERE key=?', (key,)).fetchone()
        return row[0] if row else default

    def set_state(self, key, value):
        self.db.execute('INSERT OR REPLACE INTO state VALUES(?,?)', (key, str(value)))

    def acknowledge(self,occurrence,revision,undo=False,now=None):
        now=time.time() if now is None else now
        with self.db:
            row=self.db.execute('SELECT title,body FROM incidents WHERE occurrence=? AND active=1',(occurrence,)).fetchone()
            if not row or incident_revision(row['title'],row['body'])!=revision:
                raise ValueError('This alert has changed. Refresh the page and review its current details.')
            self.db.execute('UPDATE messages SET acknowledged=? WHERE id=?',(None if undo else now,occurrence))

    def clear_resolved(self,now=None):
        now=time.time() if now is None else now
        with self.db:
            return self.db.execute('UPDATE messages SET archived=? WHERE archived IS NULL '
                'AND NOT EXISTS(SELECT 1 FROM incidents WHERE active=1 AND occurrence=messages.id) '
                'AND (resolved IS NOT NULL OR cancelled IS NOT NULL OR EXISTS('
                'SELECT 1 FROM incidents i WHERE i.key=messages.incident_key AND '
                '(i.active=0 OR (i.occurrence<>messages.id AND i.opened>=messages.created))))',(now,)).rowcount

    def restore_history(self):
        with self.db:return self.db.execute('UPDATE messages SET archived=NULL WHERE archived IS NOT NULL').rowcount

    def publish(self):
        value=snapshot(self.db)  # Database failures must remain fatal.
        try:
            write_json(self.root / 'Public' / 'notifications.json',value)
            return True
        except Exception:
            logging.getLogger(__name__).exception('Public alert snapshot could not be published')
            return False

    def deliver(self, sender=transmit, now=None):
        if sender is transmit and not (self.root/'Private/email.json').exists():return 0
        with self.db:
            return self._deliver_locked(sender,now)

    def _deliver_locked(self, sender, now):
        now = time.time() if now is None else now
        # A lock held only during sending prevents overlapping scheduler workers
        # from sending the same batch. SMTP timeouts bound the lock duration.
        try:
            last = float(self.state('last_success', '-1000000000'))
            if now - last < 3600:
                self.db.commit()
                return 0
            rows = self.db.execute('SELECT * FROM messages WHERE sent IS NULL '
                'AND cancelled IS NULL AND next_try<=? ORDER BY created LIMIT 20',
                (now,)).fetchall()
            if not rows:
                self.db.commit()
                return 0
            ids = [r['id'] for r in rows]
            message_id = hashlib.sha256(('|'.join(ids)).encode()).hexdigest()
            subject = '[Volume integrity] ' + (rows[0]['title'] if len(rows) == 1
                                           else str(len(rows)) + ' issues need attention')
            body = 'Bitrot Integrity' + '\n\n'
            body += '\n\n'.join(r['title'] + '\n' + r['body'] for r in rows)
            body += ('\n\nOpen Volume Integrity Status on this PC for current details.\n'
                     'This monitor does not alter or repair your files.\n')
            try:
                sender(self.root, subject, body, message_id)
            except Exception as exc:
                reason = safe_error(exc)
                for row in rows:
                    delay = min(21600, 300 * (2 ** min(row['attempts'], 7)))
                    self.db.execute('UPDATE messages SET attempts=attempts+1,next_try=? WHERE id=?',
                                    (now + delay, row['id']))
                self.set_state('delivery_error', reason)
                self.db.commit()
                self.publish()
                return -1
            for event_id in ids:
                self.db.execute('UPDATE messages SET sent=? WHERE id=?', (now, event_id))
            self.set_state('last_success', now)
            self.set_state('last_success_utc', stamp(now))
            self.db.execute("DELETE FROM state WHERE key='delivery_error'")
            # Delivery history is bounded; open incidents are retained separately.
            self.db.execute('DELETE FROM messages WHERE '
                            'COALESCE(sent,cancelled)>0 AND COALESCE(sent,cancelled)<? '
                            'AND id NOT IN(SELECT occurrence FROM incidents WHERE active=1)',
                            (now - 180 * 86400,))
            self.db.commit()
            self.publish()
            return len(ids)
        except BaseException:
            self.db.rollback()
            raise


def test_email(root, sender=transmit):
    root = Path(root)
    result = {'attempted_utc': stamp(), 'smtp_accepted': False,
              'inbox_receipt_confirmed': False,
              'scan_enabled': False, 'credential_identity': 'Windows machine protection'}
    try:
        sender(root, '[Volume integrity] Email delivery test',
            'This is the requested Volume integrity notification setup test.\n\n'
            'Email alerts will be reserved for problems that need attention.\n'
            'This test does not read monitored files.\n\n'
            'Check your inbox to confirm delivery.\n', uuid.uuid4().hex)
        result['smtp_accepted'] = True
    except Exception as exc:
        result['error'] = safe_error(exc)
    write_json(root / 'Public' / 'email-setup-result.json', result)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--test-email', action='store_true')
    parser.add_argument('--deliver', action='store_true')
    args = parser.parse_args()
    if args.test_email:
        result = test_email(args.root)
        print(json.dumps(result))
        return 0 if result['smtp_accepted'] else 2
    if args.deliver:
        outbox = Outbox(args.root)
        try:
            result = outbox.deliver()
            outbox.publish()
            return 2 if result < 0 else 0
        finally:
            outbox.close()
    parser.error('Choose --test-email or --deliver')


if __name__ == '__main__':
    raise SystemExit(main())
