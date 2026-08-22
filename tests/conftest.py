import os
import tempfile

import pytest

# Every path the app touches must point at a throwaway dir BEFORE the package
# is imported — config.py resolves them at import time.
_TMP = tempfile.mkdtemp(prefix='nexussso-test-')
os.environ['NEXUSSSO_DATA_DIR'] = _TMP
os.environ['NEXUSSSO_AUTH_FILE'] = os.path.join(_TMP, 'auth.json')
os.environ['NEXUSSSO_AUDIENCES_FILE'] = os.path.join(_TMP, 'audiences.json')
os.environ['NEXUSSSO_CODES_FILE'] = os.path.join(_TMP, 'enroll-codes.json')
os.environ['NEXUSSSO_INVITES_FILE'] = os.path.join(_TMP, 'invites.json')
os.environ['NEXUSSSO_TLS'] = '0'
os.environ['NEXUSSSO_ADMIN_PASSWORD'] = 'test-password-123'
os.environ['NEXUSSSO_ISSUER_URL'] = 'https://sso.example.com:8450'

from nexussso import create_app                      # noqa: E402
from nexussso.core import audiences, auth            # noqa: E402


@pytest.fixture(autouse=True)
def clean_state():
    """Each test starts with no registered applications and no outstanding
    enrollment codes. Without this the cap test's 32 codes leak into whatever
    runs next, and failures depend on file order."""
    from nexussso.core import enroll, invites
    audiences.save([])
    enroll._save([])
    invites._save([])
    yield


@pytest.fixture
def app():
    app = create_app()
    app.config['TESTING'] = True
    return app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def signed_in(client):
    r = client.post('/api/login', json={'username': 'admin',
                                        'password': 'test-password-123'})
    assert r.status_code == 200
    return client


@pytest.fixture
def registered():
    """One registered relying party, reset for each test."""
    audiences.save([{'id': 'node1', 'name': 'Dashboard — node1',
                     'callback': 'https://192.168.10.46:8443/sso/callback',
                     'enabled': True}])
    yield 'node1'
    audiences.save([])


@pytest.fixture
def seed():
    return auth.signing_seed()
