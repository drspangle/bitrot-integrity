import tempfile
import unittest
from pathlib import Path
from notifications import load_json
from configure import configure
import native


class SettingsTest(unittest.TestCase):
    def setUp(self):
        self.directory=tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base=Path(self.directory.name)
        self.data=self.base/'data'
        self.data.mkdir()
        self.cfg=load_json(Path(__file__).parents[1]/'settings.example.json')
        self.cfg['scan_root']=str(self.data)

    def setup_config(self):
        return configure(self.cfg.copy(),{},self.base/'app')

    def test_identity_and_backup(self):
        dest=self.data/'snapshots'
        dest.mkdir()
        self.cfg['independent_backup_dir']=str(dest)
        settings=self.setup_config()
        self.assertEqual(settings['volume_serial'],self.data.stat().st_dev)
        self.assertIn(str(dest),settings['exclude'])
        self.assertFalse(native.Policy(settings['scan_root'],settings['exclude']).allowed(dest))

    def test_reject_invalid_settings(self):
        for key,value in [('scan_root',None),('scan_root','relative'),
                          ('exclude',[str(self.base)]),('exclude_extensions',['*.log']),
                          ('verification_days',0),('inventory_workers',False),
                          ('bytes_per_second',-1),('dashboard_port',99999),
                          ('scan_end_hour',0),('volume_serial',123)]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                configure({**self.cfg,key:value},{},self.base/'app')

    def test_sibling_backup_and_nondefault_policy(self):
        dest=self.base/'versions'
        dest.mkdir()
        self.cfg.update(independent_backup_dir=str(dest),verification_days=45,
                        dashboard_port=9211,exclude_extensions=['.tmp'])
        cfg=self.setup_config()
        self.assertEqual(cfg['dashboard_port'],9211)
        self.assertEqual(cfg['verification_days'],45)
        self.assertFalse(native.Policy(cfg['scan_root'],cfg['exclude'],cfg['exclude_extensions']).allowed_file(self.data/'item.TMP'))
