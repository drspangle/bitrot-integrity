from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import uuid

here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'app'))
sys.path.insert(0,str(here))
import native
real_lock=native.SingleInstance
test_lock_name='Local\\BitrotIntegrityTests-'+uuid.uuid4().hex
suite=unittest.defaultTestLoader.discover(str(here),pattern='test_*.py')
# Keep real mutex semantics without touching the running monitor's SYSTEM lock.
with patch.object(native,'SingleInstance',side_effect=lambda name:real_lock(test_lock_name)):
    result=unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(not result.wasSuccessful())
