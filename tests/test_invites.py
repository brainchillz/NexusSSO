"""Invitations: setting up an account without an administrator in the loop.

The invitee sets their own password — the operator never chooses or transmits
one, which was the actual property worth keeping — and may add a passkey on
the device they are holding. The password is what lets them sign in from the
next device, since a passkey lives only on the one that made it.

So the tests care about: that the invitee cannot choose who they are or what
they may do, that a failed or abandoned ceremony does not cost them their one
code, and that the account is always reachable from a second machine.
"""
import time

import pytest

import nexussso
from nexussso.core import auth, invites, passkeys


class _FakeRegistration:
    def __init__(self, cred_id=b'joined-cred'):
        self.credential_id = cred_id
        self.credential_public_key = b'public-key-bytes'
        self.sign_count = 0


@pytest.fixture
def enabled(monkeypatch):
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


def _admin(app):
    c = app.test_client()
    assert c.post('/api/login', json={'username': 'admin',
                                      'password': 'test-password-123'}).status_code == 200
    return c


def _mint(client, username='dave', role='user'):
    r = client.post('/api/invites', json={'username': username, 'role': role})
    assert r.status_code == 200, r.get_json()
    return r.get_json()['code']


JOIN_PW = 'their-own-password-1'


def _redeem(client, code, monkeypatch, cred_id=b'joined-cred', passkey=True,
            password=JOIN_PW):
    """The whole flow: open the invitation, optionally register a passkey,
    set a password, get signed in."""
    assert client.post('/api/join/begin', json={'code': code}).status_code == 200
    body = {'password': password}
    if passkey:
        monkeypatch.setattr(passkeys, 'verify_registration_response',
                            lambda **kw: _FakeRegistration(cred_id=cred_id))
        assert client.post('/api/join/options').status_code == 200
        body.update({'credential': {}, 'name': 'phone'})
    return client.post('/api/join/verify', json=body)


# ─── Minting is administration ─────────────────────────────────────────

def test_only_an_admin_can_invite(enabled):
    cfg = auth.load_config()
    from werkzeug.security import generate_password_hash
    cfg['users']['dave'] = {'password': generate_password_hash('ordinary-pw-1'),
                            'role': auth.ROLE_USER}
    auth.save_config(cfg)
    c = enabled.test_client()
    c.post('/api/login', json={'username': 'dave', 'password': 'ordinary-pw-1'})
    assert c.post('/api/invites', json={'username': 'x'}).status_code == 403
    assert c.get('/api/invites').status_code == 403


def test_cannot_invite_a_name_that_already_exists(enabled):
    c = _admin(enabled)
    assert c.post('/api/invites', json={'username': 'admin'}).status_code == 409


def test_invalid_usernames_are_refused(enabled):
    c = _admin(enabled)
    assert c.post('/api/invites', json={'username': '../etc'}).status_code == 400


def test_the_code_is_shown_once_and_stored_only_as_a_hash(enabled):
    c = _admin(enabled)
    code = _mint(c)
    stored = invites._load()[0]
    assert code not in str(stored)
    assert stored['hash'] == invites._hash(code)
    # The listing never carries it either.
    assert code not in str(c.get('/api/invites').get_json())


# ─── Redeeming ─────────────────────────────────────────────────────────

def test_redeeming_creates_the_account_and_signs_in(enabled, monkeypatch):
    c = _admin(enabled)
    code = _mint(c, 'dave')
    guest = enabled.test_client()

    r = _redeem(guest, code, monkeypatch)
    assert r.status_code == 200 and r.get_json()['user'] == 'dave'
    assert guest.get('/api/me').get_json()['authenticated'] is True
    assert len(passkeys.credentials_for('dave')) == 1


def test_they_can_sign_in_from_a_second_device(enabled, monkeypatch):
    """The reason a password exists at all. A passkey lives on the device that
    made it; without this, machine number two needs an administrator."""
    c = _admin(enabled)
    _redeem(enabled.test_client(), _mint(c, 'dave'), monkeypatch)
    other_device = enabled.test_client()
    assert other_device.post('/api/login',
                             json={'username': 'dave',
                                   'password': JOIN_PW}).status_code == 200
    # And from there they can add a passkey to this device too.
    monkeypatch.setattr(passkeys, 'verify_registration_response',
                        lambda **kw: _FakeRegistration(cred_id=b'second-device'))
    other_device.post('/api/passkeys/register/options')
    assert other_device.post('/api/passkeys/register/verify',
                             json={'credential': {}, 'name': 'desktop'}).status_code == 200
    assert len(passkeys.credentials_for('dave')) == 2


def test_the_operator_never_learns_the_password(enabled, monkeypatch):
    """It is chosen by the invitee and stored only as a hash."""
    c = _admin(enabled)
    _redeem(enabled.test_client(), _mint(c, 'dave'), monkeypatch)
    rec = auth.load_config()['users']['dave']
    assert JOIN_PW not in str(rec)
    assert rec['password'].startswith(('pbkdf2:', 'scrypt:'))


def test_a_password_is_required(enabled, monkeypatch):
    c = _admin(enabled)
    guest = enabled.test_client()
    guest.post('/api/join/begin', json={'code': _mint(c, 'dave')})
    r = guest.post('/api/join/verify', json={'password': 'short'})
    assert r.status_code == 400 and 'at least' in r.get_json()['error']
    assert 'dave' not in auth.load_config()['users']


def test_a_passkey_is_optional(enabled, monkeypatch):
    """Someone on a machine with no authenticator still gets an account."""
    c = _admin(enabled)
    r = _redeem(enabled.test_client(), _mint(c, 'dave'), monkeypatch, passkey=False)
    assert r.status_code == 200
    assert passkeys.credentials_for('dave') == []
    assert enabled.test_client().post(
        '/api/login', json={'username': 'dave', 'password': JOIN_PW}).status_code == 200


def test_the_invitee_cannot_choose_their_own_name_or_role(enabled, monkeypatch):
    """Both are fixed at mint time. Anything the client sends is ignored."""
    c = _admin(enabled)
    code = _mint(c, 'dave', role='user')
    guest = enabled.test_client()
    monkeypatch.setattr(passkeys, 'verify_registration_response',
                        lambda **kw: _FakeRegistration())
    guest.post('/api/join/begin', json={'code': code})
    guest.post('/api/join/options')
    guest.post('/api/join/verify', json={'credential': {}, 'password': JOIN_PW,
                                         'username': 'root', 'role': 'admin'})
    assert 'root' not in auth.load_config()['users']
    assert auth.role_of('dave') == auth.ROLE_USER


def test_an_invited_admin_really_is_one(enabled, monkeypatch):
    c = _admin(enabled)
    _redeem(enabled.test_client(), _mint(c, 'boss', role='admin'), monkeypatch)
    assert auth.role_of('boss') == auth.ROLE_ADMIN


def test_a_code_works_only_once(enabled, monkeypatch):
    c = _admin(enabled)
    code = _mint(c, 'dave')
    assert _redeem(enabled.test_client(), code, monkeypatch).status_code == 200
    second = enabled.test_client()
    r = second.post('/api/join/begin', json={'code': code})
    assert r.status_code == 400
    assert 'already been used' in r.get_json()['error']


def test_an_abandoned_ceremony_does_not_burn_the_code(enabled, monkeypatch):
    """Someone dismisses the platform prompt. They must be able to try again."""
    c = _admin(enabled)
    code = _mint(c, 'dave')
    guest = enabled.test_client()
    assert guest.post('/api/join/begin', json={'code': code}).status_code == 200
    assert guest.post('/api/join/options').status_code == 200
    # …and never completes. The code is untouched.
    assert invites._load()[0]['used'] is False
    assert _redeem(enabled.test_client(), code, monkeypatch).status_code == 200


def test_a_failed_ceremony_does_not_burn_the_code(enabled, monkeypatch):
    c = _admin(enabled)
    code = _mint(c, 'dave')
    guest = enabled.test_client()
    guest.post('/api/join/begin', json={'code': code})
    guest.post('/api/join/options')

    def _boom(**kw):
        raise ValueError('bad signature')
    monkeypatch.setattr(passkeys, 'verify_registration_response', _boom)
    assert guest.post('/api/join/verify',
                      json={'credential': {}, 'password': JOIN_PW}).status_code == 400
    assert invites._load()[0]['used'] is False
    assert 'dave' not in auth.load_config()['users']


def test_an_expired_invitation_is_refused(enabled):
    c = _admin(enabled)
    code = _mint(c, 'dave')
    items = invites._load()
    items[0]['expires'] = int(time.time()) - 1
    invites._save(items)
    r = enabled.test_client().post('/api/join/begin', json={'code': code})
    assert r.status_code == 400 and 'expired' in r.get_json()['error']


def test_a_revoked_invitation_is_refused(enabled):
    c = _admin(enabled)
    code = _mint(c, 'dave')
    listed = c.get('/api/invites').get_json()['invites'][0]
    assert c.delete(f"/api/invites/{listed['id']}").status_code == 200
    assert enabled.test_client().post('/api/join/begin',
                                      json={'code': code}).status_code == 400


def test_a_garbage_code_is_refused_and_throttled(enabled):
    r = enabled.test_client().post('/api/join/begin', json={'code': 'nxu_nonsense'})
    assert r.status_code == 400
    assert auth._LOGIN_FAILS


def test_verify_without_beginning_first_is_refused(enabled):
    """The code lives in the session, so a verify that did not come through
    begin has nothing to redeem."""
    assert enabled.test_client().post(
        '/api/join/verify', json={'password': JOIN_PW}).status_code == 400


def test_the_code_cannot_be_swapped_between_options_and_verify(enabled, monkeypatch):
    """Verify uses the code the challenge was minted for, not one supplied
    later — otherwise a valid ceremony could be pointed at someone else's
    invitation."""
    c = _admin(enabled)
    dave = _mint(c, 'dave')
    boss = _mint(c, 'boss', role='admin')
    guest = enabled.test_client()
    guest.post('/api/join/begin', json={'code': dave})
    guest.post('/api/join/options')
    monkeypatch.setattr(passkeys, 'verify_registration_response',
                        lambda **kw: _FakeRegistration())
    r = guest.post('/api/join/verify', json={'credential': {}, 'password': JOIN_PW,
                                             'code': boss})
    assert r.status_code == 200 and r.get_json()['user'] == 'dave'
    assert 'boss' not in auth.load_config()['users']


# ─── The gate ──────────────────────────────────────────────────────────

def test_invitations_do_not_exist_when_passkeys_are_off(signed_in):
    assert signed_in.get('/api/invites').status_code == 404
    assert signed_in.post('/api/join/begin', json={'code': 'x'}).status_code == 404
