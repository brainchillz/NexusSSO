"""Password changes must not discard the rest of the user record.

`change_password` used to replace the whole record with a fresh dict, which
was harmless while `password` and `must_change` were the only keys. Anything
else stored against a user — a credential list, say — vanished on the next
password change. These pin the behaviour down before there is something to
lose.
"""
from nexussso.core import auth

import pytest


@pytest.fixture(autouse=True)
def restore_users():
    """These tests rewrite the admin record and its password. auth.json is not
    reset between tests, so without this every later test signs in with the
    wrong password and trips the per-IP lockout."""
    before = auth.load_config().get('users', {})
    snapshot = {k: (dict(v) if isinstance(v, dict) else v) for k, v in before.items()}
    yield
    cfg = auth.load_config()
    cfg['users'] = snapshot
    auth.save_config(cfg)
    auth._LOGIN_FAILS.clear()


def _set_record(username, rec):
    cfg = auth.load_config()
    cfg.setdefault('users', {})[username] = rec
    auth.save_config(cfg)


def test_change_password_keeps_other_keys(signed_in):
    cfg = auth.load_config()
    rec = dict(cfg['users']['admin'])
    rec['credentials'] = [{'id': 'abc', 'name': 'laptop'}]
    _set_record('admin', rec)

    r = signed_in.post('/api/account/password',
                       json={'old_password': 'test-password-123',
                             'new_password': 'a-new-password-456'})
    assert r.status_code == 200

    after = auth.load_config()['users']['admin']
    assert after['credentials'] == [{'id': 'abc', 'name': 'laptop'}]


def test_change_password_clears_must_change(signed_in):
    cfg = auth.load_config()
    rec = dict(cfg['users']['admin'])
    rec['must_change'] = True
    _set_record('admin', rec)

    r = signed_in.post('/api/account/password',
                       json={'old_password': 'test-password-123',
                             'new_password': 'a-new-password-456'})
    assert r.status_code == 200
    assert 'must_change' not in auth.load_config()['users']['admin']


def test_change_password_upgrades_legacy_string_record(client):
    """A pre-dict record is a bare hash string. Changing its password must
    produce a dict, not crash and not leave a string behind."""
    from werkzeug.security import generate_password_hash
    _set_record('legacy', generate_password_hash('legacy-password-1'))
    assert client.post('/api/login', json={'username': 'legacy',
                                           'password': 'legacy-password-1'}).status_code == 200
    r = client.post('/api/account/password',
                    json={'old_password': 'legacy-password-1',
                          'new_password': 'legacy-password-2'})
    assert r.status_code == 200
    after = auth.load_config()['users']['legacy']
    assert isinstance(after, dict)
    assert client.post('/api/login', json={'username': 'legacy',
                                           'password': 'legacy-password-2'}).status_code == 200


def test_wrong_current_password_changes_nothing(signed_in):
    before = auth.load_config()['users']['admin']
    r = signed_in.post('/api/account/password',
                       json={'old_password': 'not-the-password',
                             'new_password': 'a-new-password-456'})
    assert r.status_code == 403
    assert auth.load_config()['users']['admin'] == before


def test_an_account_with_no_password_can_set_a_first_one(signed_in):
    """An account created by an invitation before passwords were part of that
    flow has nothing to prove, and check_password_hash against '' can only
    fail — so demanding a current password would strand them on passkeys."""
    cfg = auth.load_config()
    cfg['users']['passkey_only'] = {'role': 'user', 'credentials': []}
    auth.save_config(cfg)

    with signed_in.session_transaction() as sess:
        sess['user'] = 'passkey_only'

    r = signed_in.post('/api/account/password',
                       json={'new_password': 'a-first-password-1'})
    assert r.status_code == 200
    assert signed_in.get('/api/me').get_json()['has_password'] is True


def test_an_account_with_a_password_still_must_prove_it(signed_in):
    r = signed_in.post('/api/account/password',
                       json={'new_password': 'no-old-password-given-1'})
    assert r.status_code == 403
