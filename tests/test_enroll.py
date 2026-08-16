"""Enrollment codes — the credential that lets an application register itself
without an operator hand-copying three values into a config file."""
import time

from nexussso.core import audiences, enroll


CB = 'https://node9.example.com:8443/sso/callback'


def _mint(signed_in, aud='node9', **kw):
    body = {'audience_id': aud}
    body.update(kw)
    r = signed_in.post('/api/enroll-codes', json=body)
    return r


# ─── minting ───────────────────────────────────────────────────────────

def test_minting_requires_a_session(client):
    assert client.post('/api/enroll-codes', json={'audience_id': 'node9'}
                       ).status_code == 401
    assert client.get('/api/enroll-codes').status_code == 401


def test_mint_returns_the_secret_exactly_once(signed_in):
    r = _mint(signed_in)
    assert r.status_code == 200
    code = r.get_json()['code']
    assert code.startswith('nxe_')
    # The listing must never carry it again — only the hash is stored.
    listed = signed_in.get('/api/enroll-codes').get_json()['codes']
    assert code not in str(listed)
    assert all('hash' not in c and 'code' not in c for c in listed)


def test_bad_audience_ids_refused(signed_in):
    for bad in ('1node', 'Node', 'no de', '', '../etc', 'x' * 80):
        assert _mint(signed_in, bad).status_code == 400


def test_bad_pinned_callback_refused(signed_in):
    assert _mint(signed_in, 'node9', callback='javascript:alert(1)').status_code == 400
    assert _mint(signed_in, 'node9', callback='ftp://h/x').status_code == 400


def test_absurd_lifetimes_refused(signed_in):
    assert _mint(signed_in, 'node9', ttl=1).status_code == 400
    assert _mint(signed_in, 'node9', ttl=10 ** 9).status_code == 400
    assert _mint(signed_in, 'node9', ttl='soon').status_code == 400


# ─── redeeming ─────────────────────────────────────────────────────────

def test_redeem_registers_the_application(client, signed_in):
    audiences.save([])
    code = _mint(signed_in).get_json()['code']
    r = client.post('/sso/enroll', json={'code': code, 'callback': CB})
    assert r.status_code == 200
    body = r.get_json()
    assert body['audience'] == 'node9'
    assert body['issuer'] == 'https://sso.example.com:8450'
    assert len(body['key']) > 20 and body['kid']
    assert [a['id'] for a in audiences.load()] == ['node9']
    assert audiences.load()[0]['callback'] == CB


def test_redeem_needs_no_session(client, signed_in):
    """The application redeeming has no account here — the code is the
    credential, which is the whole point."""
    audiences.save([])
    code = _mint(signed_in).get_json()['code']
    assert client.post('/sso/enroll', json={'code': code, 'callback': CB}
                       ).status_code == 200


def test_code_is_single_use(client, signed_in):
    code = _mint(signed_in).get_json()['code']
    assert client.post('/sso/enroll', json={'code': code, 'callback': CB}
                       ).status_code == 200
    second = client.post('/sso/enroll', json={'code': code, 'callback': CB})
    assert second.status_code == 403
    assert 'already been used' in second.get_json()['error']


def test_expired_code_refused(client, signed_in):
    code = _mint(signed_in, ttl=60).get_json()['code']
    rec, e = enroll.redeem(code, now=time.time() + 3600)
    assert rec is None and 'expired' in e


def test_unknown_and_malformed_codes_refused(client):
    for bad in ('nxe_totallymadeup', 'not-even-prefixed', '', None, 12345):
        r = client.post('/sso/enroll', json={'code': bad, 'callback': CB})
        assert r.status_code == 403


def test_redeem_cannot_choose_its_own_audience(client, signed_in):
    """The operator fixes the audience when minting. An application that asks
    for a different one must not get it — otherwise it could enroll under a
    name another node's assertions are addressed to."""
    audiences.save([])
    code = _mint(signed_in, 'node9').get_json()['code']
    r = client.post('/sso/enroll', json={'code': code, 'callback': CB,
                                         'audience': 'some-other-node',
                                         'audience_id': 'some-other-node'})
    assert r.get_json()['audience'] == 'node9'
    assert [a['id'] for a in audiences.load()] == ['node9']


def test_pinned_callback_beats_the_one_supplied(client, signed_in):
    audiences.save([])
    pinned = 'https://pinned.example.com:8443/sso/callback'
    code = _mint(signed_in, 'node9', callback=pinned).get_json()['code']
    client.post('/sso/enroll', json={'code': code,
                                     'callback': 'https://attacker.example/x'})
    assert audiences.load()[0]['callback'] == pinned


def test_hostile_callback_refused_at_redeem(client, signed_in):
    audiences.save([])
    code = _mint(signed_in).get_json()['code']
    r = client.post('/sso/enroll', json={'code': code,
                                         'callback': 'javascript:alert(1)'})
    assert r.status_code == 400
    assert audiences.load() == []


def test_re_enrolling_updates_rather_than_duplicates(client, signed_in):
    audiences.save([])
    for cb in (CB, 'https://node9.example.com:9443/sso/callback'):
        code = _mint(signed_in).get_json()['code']
        client.post('/sso/enroll', json={'code': code, 'callback': cb})
    items = audiences.load()
    assert len(items) == 1
    assert items[0]['callback'].endswith(':9443/sso/callback')


def test_revoked_code_cannot_be_redeemed(client, signed_in):
    r = _mint(signed_in).get_json()
    assert signed_in.delete('/api/enroll-codes/' + r['id']).status_code == 200
    assert client.post('/sso/enroll', json={'code': r['code'], 'callback': CB}
                       ).status_code == 403


def test_spent_and_expired_codes_are_swept(signed_in, client):
    code = _mint(signed_in).get_json()['code']
    client.post('/sso/enroll', json={'code': code, 'callback': CB})
    assert signed_in.get('/api/enroll-codes').get_json()['codes'] == []


def test_outstanding_codes_are_capped(signed_in):
    for _ in range(enroll.MAX_OUTSTANDING):
        _mint(signed_in)
    r = _mint(signed_in)
    assert r.status_code == 400
    assert 'Too many' in r.get_json()['error']
