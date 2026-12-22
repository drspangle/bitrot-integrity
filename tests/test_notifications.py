import ctypes
from ctypes import wintypes
import importlib.util
import json
from pathlib import Path
import smtplib
import ssl
import tempfile
import unittest
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / 'app/notifications.py'
spec = importlib.util.spec_from_file_location('notifications', MODULE)
n = importlib.util.module_from_spec(spec)
spec.loader.exec_module(n)


class NotificationsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.root = Path(self.temp.name)
        (self.root / 'Private').mkdir()
        (self.root / 'Public').mkdir()
        self.out = n.Outbox(self.root)
        self.sent = []

    def tearDown(self):
        self.out.close()
        self.temp.cleanup()

    def send(self, *args):
        self.sent.append(args)

    def test_persistent_deduplication_and_recurrence(self):
        self.assertTrue(self.out.issue('one', 'Mismatch', 'File A', now=100))
        self.assertFalse(self.out.issue('one', 'Mismatch', 'File A', now=110))
        self.assertEqual(self.out.deliver(self.send, now=120), 1)
        self.out.close()
        self.out = n.Outbox(self.root)
        self.assertFalse(self.out.issue('one', 'Mismatch', 'File A', now=5000))
        self.assertEqual(self.out.deliver(self.send, now=6000), 0)
        self.out.resolve('one', now=7000)
        self.assertTrue(self.out.issue('one', 'Mismatch', 'File A', now=8000))
        self.assertEqual(self.out.deliver(self.send, now=8001), 1)
        self.assertEqual(len(self.sent), 2)
        self.assertNotEqual(self.sent[0][-1], self.sent[1][-1])

    def test_failed_delivery_survives_restart_and_retries(self):
        self.out.issue('one', 'Read failed', 'File A', now=100)
        attempts = []
        def fail(*args):
            attempts.append(args)
            raise TimeoutError('sensitive server text')
        self.assertEqual(self.out.deliver(fail, now=101), -1)
        self.out.close()
        self.out = n.Outbox(self.root)
        self.assertEqual(self.out.deliver(self.send, now=200), 0)
        self.assertEqual(self.out.deliver(self.send, now=401), 1)
        self.assertEqual(attempts[0][-1], self.sent[0][-1])
        public = n.load_json(self.root / 'Public/notifications.json')
        self.assertIsNone(public['email_problem'])
        self.assertEqual(public['email_pending'], 0)

    def test_resolved_undelivered_problem_does_not_send_stale_alarm(self):
        self.out.issue('one', 'Temporary failure', 'File A', now=100)
        self.out.resolve('one', now=110)
        self.assertEqual(self.out.deliver(self.send, now=120), 0)
        self.out.publish()
        self.assertEqual(n.load_json(self.root / 'Public/notifications.json')['incidents'], [])

    def test_batching_and_rate_limit(self):
        for index in range(3):
            self.out.issue(str(index), 'Mismatch ' + str(index), 'File ' + str(index), now=100)
        self.assertEqual(self.out.deliver(self.send, now=101), 3)
        self.out.issue('another', 'Another issue', 'File X', now=102)
        self.assertEqual(self.out.deliver(self.send, now=103), 0)
        self.assertEqual(self.out.deliver(self.send, now=3701), 1)
        self.assertEqual(len(self.sent), 2)

    def test_authentication_details_never_published(self):
        self.out.issue('one', 'Mismatch', 'File A', now=100)
        def fail(*args):
            raise smtplib.SMTPAuthenticationError(535, b'secret-and-address@example.test')
        self.out.deliver(fail, now=101)
        text = (self.root / 'Public/notifications.json').read_text()
        self.assertIn('app password', text)
        self.assertNotIn('secret-and-address', text)

    def test_mail_test_distinguishes_server_acceptance_from_receipt(self):
        result = n.test_email(self.root, self.send)
        self.assertTrue(result['smtp_accepted'])
        self.assertFalse(result['inbox_receipt_confirmed'])
        self.assertFalse(result['scan_enabled'])
        self.assertIn('This test does not read monitored files', self.sent[0][2])
        self.assertEqual(len(self.sent), 1)

    def test_dpapi_roundtrip_without_real_credentials(self):
        class Blob(ctypes.Structure):
            _fields_ = [('cbData', wintypes.DWORD),
                        ('pbData', ctypes.POINTER(ctypes.c_ubyte))]
        value = b'fake-test-secret'
        incoming_buf = (ctypes.c_ubyte * len(value)).from_buffer_copy(value)
        incoming = Blob(len(value), incoming_buf)
        outgoing = Blob()
        crypt = ctypes.WinDLL('crypt32', use_last_error=True)
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        crypt.CryptProtectData.argtypes = [ctypes.POINTER(Blob), wintypes.LPCWSTR,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(Blob)]
        crypt.CryptProtectData.restype = wintypes.BOOL
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        self.assertTrue(crypt.CryptProtectData(ctypes.byref(incoming), None, None,
            None, None, 5, ctypes.byref(outgoing)))
        try:
            (self.root / 'Private/email-password.dpapi').write_bytes(
                ctypes.string_at(outgoing.pbData, outgoing.cbData))
        finally:
            ctypes.memset(outgoing.pbData, 0, outgoing.cbData)
            kernel.LocalFree(outgoing.pbData)
        self.assertEqual(n.unprotect_password(self.root), value.decode())

    def test_tls_is_mandatory_and_recipient_is_exact(self):
        route = dict(server='smtp.example.test', port=465, sender='sender@example.test',
                     username='sender@example.test', recipient='recipient@example.test')
        n.write_json(self.root / 'Private/email.json', route)
        calls = {}
        class FakeSMTP:
            def __init__(self, host, port, timeout, context):
                calls.update(host=host, port=port, timeout=timeout, context=context)
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def login(self, user, password): calls['login'] = (user, password)
            def send_message(self, message): calls['message'] = message; return {}
        with patch.object(n.smtplib, 'SMTP_SSL', FakeSMTP), \
             patch.object(n, 'unprotect_password', return_value='fake-password'):
            n.transmit(self.root, 'test', 'body', 'fixed-id')
        self.assertEqual(calls['host'], 'smtp.example.test')
        self.assertEqual(calls['port'], 465)
        self.assertEqual(calls['context'].verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(calls['context'].check_hostname)
        self.assertGreaterEqual(calls['context'].minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(str(calls['message']['To']), 'recipient@example.test')
        self.assertIsNone(calls['message']['Cc'])
        self.assertIsNone(calls['message']['Bcc'])

    def test_address_and_host_injection_rejected(self):
        for address in ('ok@example.test\nBcc: bad@example.test',
                        'a@example.test,b@example.test', 'not-an-address'):
            with self.assertRaises(ValueError): n.valid_address(address)
        n.write_json(self.root / 'Private/email.json', dict(server='other.example', port=465))
        with self.assertRaises(ValueError): n.load_mail(self.root)


if __name__ == '__main__':
    unittest.main(verbosity=2)
