"""Runs the tests against config.example.py and a temporary database, never your own config.py or data."""

import importlib.util
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_TEMP = tempfile.mkdtemp(prefix='cyberthreatx-tests-')

os.environ['CYBERTHREATX_DB'] = str(Path(_TEMP) / 'test.db')
os.environ['CYBERTHREATX_LOGS'] = str(Path(_TEMP) / 'logs')
os.environ['CYBERTHREATX_SECRET'] = 'test-only-secret'
os.environ['OTX_API_KEY'] = ''

sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location('config', ROOT / 'config.example.py')
_config = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_config)
sys.modules['config'] = _config
