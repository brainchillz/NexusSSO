"""Passkeys: the operator gate, and the behaviour around the ceremony.

The WebAuthn signature check itself belongs to the library and is not
re-tested here. What is tested is everything this repo is responsible for:
that the feature is genuinely absent until an operator asks for it, that
sign-in goes through the same session-fixation dance as the password path,
that turning it off destroys nothing, and that the login endpoints cannot be
used to find out whether an account exists.
"""
import pytest

import nexussso
from nexussso.core import auth, passkeys


class _FakeRegistration:
    def __init__(self, cred_id=b'cred-one', key=b'public-key-bytes', count=0):
        self.credential_id = cred_id
        self.credential_public_key = key
        self.sign_count = count


class _FakeAuthentication:
    def __init__(self, count=7):
        self.new_sign_count = count


@pytest.fixture
def enabled(monkeypatch):
    """An app with passkeys switched on. create_app() reads the flag through
    the package namespace, so flipping it there exercises the real branch."""
    monkeypatch.setattr(nexussso, 'PASSKEYS_ENABLED', True)
    monkeypatch.setattr(auth, 'PASSKEYS_ENABLED', True)
    app = nexussso.create_app()
    app.config['TESTING'] = True
    return app


@pytest.fixture(autouse=True)
def restore_users():
    before = auth.load_config().get('users', {})
    snapshot = {k: (dict(v) if isinstance(v, dict) else v) for k, v in before.items()}
    yield
    cfg = auth.load_config()
    cfg['users'] = snapshot
    auth.save_config(cfg)
    auth._LOGIN_FAILS.clear()


def _sign_in(client):
    r = client.post('/api/login', json={'username': 'admin',
                                        'password': 'test-password-123'})
    assert r.status_code == 200
    return client


# ─── The gate ──────────────────────────────────────────────────────────

def test_routes_do_not_exist_when_disabled(client):
    """Off means the route is absent, not merely refused.

    Checked signed in, because require_login runs ahead of Flask's 404 and
    turns every unmatched path into a 401 for a signed-out caller — so a
    signed-out probe cannot distinguish a missing route from any other
    unauthenticated request either way.
    """
    _sign_in(client)
    assert client.post('/api/passkeys/login/options').status_code == 404
    assert client.post('/api/passkeys/register/options').status_code == 404
    assert client.get('/api/passkeys').status_code == 404


def test_disabled_app_registers_no_passkey_routes(app):
    assert [r for r in app.url_map.iter_rules() if 'passkey' in str(r)] == []


def test_login_screen_is_not_told_about_passkeys_when_disabled(client):
    body = client.get('/api/me').get_json()
    assert body['passkeys'] is False


def test_routes_exist_when_enabled(enabled):
    c = enabled.test_client()
    r = c.post('/api/passkeys/login/options')
    assert r.status_code == 200
    assert 'challenge' in r.get_json()
    assert c.get('/api/me').get_json()['passkeys'] is True


def test_enabled_without_a_resolvable_rp_id_refuses_to_start(monkeypatch):
    """Rather than falling back to the request's Host header."""
    monkeypatch.setattr(nexussso, 'PASSKEYS_ENABLED', True)
    monkeypatch.setattr(nexussso, 'passkey_config_error',
                        lambda: 'unresolvable relying-party identity')
    with pytest.raises(RuntimeError, match='unresolvable'):
        nexussso.create_app()


def test_registration_requires_a_session(enabled):
    """You prove who you are before you may add a key to an account."""
    c = enabled.test_client()
    assert c.post('/api/passkeys/register/options').status_code == 401
    assert c.get('/api/passkeys').status_code == 401


# ─── Sign-in reveals nothing ───────────────────────────────────────────

def test_login_options_takes_no_username_and_varies(enabled):
    c = enabled.test_client()
    first = c.post('/api/passkeys/login/options').get_json()
    second = c.post('/api/passkeys/login/options').get_json()
    assert first['challenge'] != second['challenge']


def test_unknown_credential_is_rejected_and_counts_against_the_throttle(enabled):
    c = enabled.test_client()
    c.post('/api/passkeys/login/options')
    r = c.post('/api/passkeys/login/verify',
               json={'credential': {'id': 'not-a-registered-credential'}})
    assert r.status_code == 401
    assert r.get_json()['error'] == 'Invalid credentials'
    assert auth._LOGIN_FAILS


def test_verify_without_a_challenge_is_refused(enabled):
    c = enabled.test_client()
    r = c.post('/api/passkeys/login/verify', json={'credential': {'id': 'x'}})
    assert r.status_code == 400


# ─── Registration and storage ──────────────────────────────────────────

def _register(client, monkeypatch, cred_id=b'cred-one', name='laptop'):
    monkeypatch.setattr(passkeys, 'verify_registration_response',
                        lambda **kw: _FakeRegistration(cred_id=cred_id))
    client.post('/api/passkeys/register/options')
    return client.post('/api/passkeys/register/verify',
                       json={'credential': {}, 'name': name})


def test_registration_stores_a_credential(enabled, monkeypatch):
    c = _sign_in(enabled.test_client())
    assert _register(c, monkeypatch).status_code == 200
    listed = c.get('/api/passkeys').get_json()['passkeys']
    assert len(listed) == 1 and listed[0]['name'] == 'laptop'
    # The public listing must not leak key material.
    assert 'public_key' not in listed[0]


def test_registration_keeps_the_password(enabled, monkeypatch):
    """Additive, never exclusive — the password path must still work."""
    c = _sign_in(enabled.test_client())
    _register(c, monkeypatch)
    c.post('/api/logout')
    assert c.post('/api/login', json={'username': 'admin',
                                      'password': 'test-password-123'}).status_code == 200


def test_credential_survives_a_password_change(enabled, monkeypatch):
    c = _sign_in(enabled.test_client())
    _register(c, monkeypatch)
    assert c.post('/api/account/password',
                  json={'old_password': 'test-password-123',
                        'new_password': 'a-new-password-456'}).status_code == 200
    assert len(passkeys.credentials_for('admin')) == 1


def test_the_same_credential_cannot_be_registered_twice(enabled, monkeypatch):
    c = _sign_in(enabled.test_client())
    _register(c, monkeypatch)
    assert _register(c, monkeypatch).status_code == 409


def test_removing_a_credential(enabled, monkeypatch):
    c = _sign_in(enabled.test_client())
    cred_id = _register(c, monkeypatch).get_json()['passkey']['id']
    assert c.delete(f'/api/passkeys/{cred_id}').status_code == 200
    assert passkeys.credentials_for('admin') == []


def test_turning_the_feature_off_does_not_delete_credentials(enabled, monkeypatch):
    """The switch is reversible: off hides the routes, it does not destroy
    enrolled authenticators."""
    c = _sign_in(enabled.test_client())
    _register(c, monkeypatch)
    assert len(passkeys.credentials_for('admin')) == 1

    # Now flip the operator switch back off and rebuild the app, the way a
    # restart with the env var removed would.
    monkeypatch.setattr(nexussso, 'PASSKEYS_ENABLED', False)
    off = nexussso.create_app()
    assert [r for r in off.url_map.iter_rules() if 'passkey' in str(r)] == []
    assert len(passkeys.credentials_for('admin')) == 1


# ─── Sign-in establishes the same session the password path does ───────

def test_passkey_login_signs_in(enabled, monkeypatch):
    c = _sign_in(enabled.test_client())
    _register(c, monkeypatch)
    c.post('/api/logout')

    monkeypatch.setattr(passkeys, 'verify_authentication_response',
                        lambda **kw: _FakeAuthentication())
    c.post('/api/passkeys/login/options')
    cred_id = passkeys.credentials_for('admin')[0]['id']
    r = c.post('/api/passkeys/login/verify', json={'credential': {'id': cred_id}})
    assert r.status_code == 200 and r.get_json()['user'] == 'admin'
    assert c.get('/api/me').get_json()['authenticated'] is True


def test_passkey_login_preserves_a_pending_sso_handoff(enabled, monkeypatch):
    """The bounced-from-node1 flow. A path that sets session['user'] without
    carrying pending_sso breaks this silently, and only for passkey users."""
    c = _sign_in(enabled.test_client())
    _register(c, monkeypatch)
    c.post('/api/logout')

    with c.session_transaction() as sess:
        sess['pending_sso'] = {'aud': 'node1', 'next': '/dashboard'}

    monkeypatch.setattr(passkeys, 'verify_authentication_response',
                        lambda **kw: _FakeAuthentication())
    c.post('/api/passkeys/login/options')
    cred_id = passkeys.credentials_for('admin')[0]['id']
    assert c.post('/api/passkeys/login/verify',
                  json={'credential': {'id': cred_id}}).status_code == 200

    with c.session_transaction() as sess:
        assert sess['user'] == 'admin'
        assert sess['pending_sso'] == {'aud': 'node1', 'next': '/dashboard'}


def test_passkey_login_advances_the_signature_counter(enabled, monkeypatch):
    """A stored counter that never moves would let a cloned authenticator
    replay an old assertion."""
    c = _sign_in(enabled.test_client())
    _register(c, monkeypatch)
    c.post('/api/logout')

    monkeypatch.setattr(passkeys, 'verify_authentication_response',
                        lambda **kw: _FakeAuthentication(count=42))
    c.post('/api/passkeys/login/options')
    cred_id = passkeys.credentials_for('admin')[0]['id']
    c.post('/api/passkeys/login/verify', json={'credential': {'id': cred_id}})
    assert passkeys.credentials_for('admin')[0]['sign_count'] == 42


# ─── CLI recovery path ─────────────────────────────────────────────────

def test_cli_set_password_keeps_passkeys(enabled, monkeypatch):
    """`app.py set-password` is the drawer-key recovery route. It must not
    take the account's passkeys with it."""
    import app as cli
    c = _sign_in(enabled.test_client())
    _register(c, monkeypatch)

    monkeypatch.setattr(cli.getpass, 'getpass', lambda *a: 'cli-set-password-1')
    assert cli.cli_set_password(['admin']) == 0
    assert len(passkeys.credentials_for('admin')) == 1


def test_cli_remove_passkey(enabled, monkeypatch, capsys):
    import app as cli
    c = _sign_in(enabled.test_client())
    cred_id = _register(c, monkeypatch).get_json()['passkey']['id']

    assert cli.cli_list_passkeys(['admin']) == 0
    assert cred_id in capsys.readouterr().out
    assert cli.cli_remove_passkey(['admin', cred_id]) == 0
    assert passkeys.credentials_for('admin') == []
    # Removing the last passkey must leave the password working.
    c.post('/api/logout')
    assert c.post('/api/login', json={'username': 'admin',
                                      'password': 'test-password-123'}).status_code == 200
