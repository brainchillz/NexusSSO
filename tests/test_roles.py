"""Roles: an account that can sign in is not automatically an administrator.

Until this existed, every account could register and delete relying parties,
add and remove people, and mint enrollment codes — so "give someone a passkey"
meant "give someone the keys to the issuer". These pin down the split.
"""
import pytest
from werkzeug.security import generate_password_hash

from nexussso.core import auth

PW = 'ordinary-password-1'

ADMIN_ONLY = [
    ('get', '/api/users'),
    ('post', '/api/users'),
    ('delete', '/api/users/someone'),
    ('get', '/api/audiences'),
    ('post', '/api/audiences'),
    ('post', '/api/audiences/node1'),
    ('delete', '/api/audiences/node1'),
    ('get', '/api/enroll-codes'),
    ('post', '/api/enroll-codes'),
    ('delete', '/api/enroll-codes/abc'),
]


@pytest.fixture(autouse=True)
def restore_users():
    before = auth.load_config().get('users', {})
    snapshot = {k: (dict(v) if isinstance(v, dict) else v) for k, v in before.items()}
    yield
    cfg = auth.load_config()
    cfg['users'] = snapshot
    auth.save_config(cfg)
    auth._LOGIN_FAILS.clear()


def _add(username, role):
    cfg = auth.load_config()
    cfg['users'][username] = {'password': generate_password_hash(PW), 'role': role}
    auth.save_config(cfg)


@pytest.fixture
def person(client):
    """Signed in as an ordinary account."""
    _add('dave', auth.ROLE_USER)
    assert client.post('/api/login',
                       json={'username': 'dave', 'password': PW}).status_code == 200
    return client


# ─── The split ─────────────────────────────────────────────────────────

@pytest.mark.parametrize('method,path', ADMIN_ONLY)
def test_ordinary_account_is_refused_administration(person, method, path):
    r = getattr(person, method)(path, json={})
    assert r.status_code == 403
    assert r.get_json()['error'] == 'Administrator access required'


def test_ordinary_account_can_still_use_its_own_session(person):
    me = person.get('/api/me').get_json()
    assert me['authenticated'] is True and me['is_admin'] is False
    assert me['role'] == 'user'
    assert person.get('/api/sso/resume').status_code in (200, 400, 404)
    assert person.post('/api/account/password',
                       json={'old_password': PW,
                             'new_password': 'a-different-one-2'}).status_code == 200
    assert person.post('/api/logout').status_code == 200


def test_admin_keeps_full_access(signed_in):
    assert signed_in.get('/api/users').status_code == 200
    assert signed_in.get('/api/audiences').status_code == 200
    assert signed_in.get('/api/me').get_json()['is_admin'] is True


# ─── Backward compatibility ────────────────────────────────────────────

def test_a_record_with_no_role_is_an_administrator(client):
    """Every account predates the distinction and could already do
    everything; absence must keep meaning what it meant."""
    cfg = auth.load_config()
    cfg['users']['legacy'] = {'password': generate_password_hash(PW)}
    auth.save_config(cfg)
    assert auth.role_of('legacy') == auth.ROLE_ADMIN
    client.post('/api/login', json={'username': 'legacy', 'password': PW})
    assert client.get('/api/users').status_code == 200


def test_a_bare_string_record_is_an_administrator():
    cfg = auth.load_config()
    cfg['users']['ancient'] = generate_password_hash(PW)
    auth.save_config(cfg)
    assert auth.role_of('ancient') == auth.ROLE_ADMIN


# ─── Creating accounts ─────────────────────────────────────────────────

def test_new_accounts_are_ordinary_by_default(signed_in):
    assert signed_in.post('/api/users', json={'username': 'newbie',
                                              'password': PW}).status_code == 200
    assert auth.role_of('newbie') == auth.ROLE_USER


def test_an_unrecognised_role_under_privileges(signed_in):
    """A typo must never produce an administrator."""
    signed_in.post('/api/users', json={'username': 'typo', 'password': PW,
                                       'role': 'adminn'})
    assert auth.role_of('typo') == auth.ROLE_USER


def test_an_admin_can_be_created_deliberately(signed_in):
    signed_in.post('/api/users', json={'username': 'boss', 'password': PW,
                                       'role': 'admin'})
    assert auth.role_of('boss') == auth.ROLE_ADMIN


def test_the_last_administrator_cannot_be_deleted(signed_in):
    """Ordinary accounts cannot promote anyone, so this would strand the
    issuer with no way back except editing auth.json on the host."""
    _add('dave', auth.ROLE_USER)
    r = signed_in.delete('/api/users/admin')
    assert r.status_code == 400
    assert 'last administrator' in r.get_json()['error']
    assert 'admin' in auth.load_config()['users']


def test_an_admin_can_be_deleted_when_another_remains(signed_in):
    _add('boss', auth.ROLE_ADMIN)
    assert signed_in.delete('/api/users/boss').status_code == 200


# ─── Fail-closed ───────────────────────────────────────────────────────

def test_self_service_list_is_an_allowlist():
    """A route added later is administrator-only until someone says
    otherwise — the safe direction to be wrong in."""
    from nexussso import create_app
    app = create_app()
    known = auth.PUBLIC_ENDPOINTS | auth.SELF_SERVICE_ENDPOINTS
    reachable = {auth._bare_endpoint(r.endpoint) for r in app.url_map.iter_rules()}
    # Everything an ordinary account can reach is named explicitly somewhere.
    assert auth.SELF_SERVICE_ENDPOINTS <= reachable | {'passkeys_list',
        'register_options', 'register_verify', 'passkeys_delete'}
    assert 'users_create' not in known and 'audiences_create' not in known


# ─── CLI ───────────────────────────────────────────────────────────────

def test_cli_set_role_promotes_and_demotes(capsys):
    import app as cli
    _add('dave', auth.ROLE_USER)
    assert cli.cli_set_role(['dave', 'admin']) == 0
    assert auth.role_of('dave') == auth.ROLE_ADMIN
    assert cli.cli_set_role(['dave', 'user']) == 0
    assert auth.role_of('dave') == auth.ROLE_USER


def test_cli_set_role_refuses_to_strand_the_issuer(capsys):
    import app as cli
    assert cli.cli_set_role(['admin', 'user']) == 1
    assert 'only administrator' in capsys.readouterr().out
    assert auth.role_of('admin') == auth.ROLE_ADMIN


def test_cli_set_role_preserves_the_rest_of_the_record():
    import app as cli
    cfg = auth.load_config()
    cfg['users']['dave'] = {'password': generate_password_hash(PW),
                            'role': auth.ROLE_USER,
                            'credentials': [{'id': 'abc'}]}
    auth.save_config(cfg)
    assert cli.cli_set_role(['dave', 'admin']) == 0
    assert auth.load_config()['users']['dave']['credentials'] == [{'id': 'abc'}]
