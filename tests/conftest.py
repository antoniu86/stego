import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FIXTURES = Path(__file__).resolve().parent / 'fixtures'

# The password of every file in fixtures/.
FIXTURE_PASSWORD = 'correct horse battery staple'


@pytest.fixture
def core():
    from cli.core import StegoCore
    return StegoCore()


@pytest.fixture
def fast_core():
    """A core that writes with cheap Argon2 settings, for tests that make many files."""
    from cli.core import StegoCore

    class Fast(StegoCore):
        KDF_DEFAULTS = {'memory_kib': 64, 'passes': 1, 'lanes': 1}

    return Fast()
