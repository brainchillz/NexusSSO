"""The /sso/authorize flow, /sso/jwks, and the registry that keeps authorize
from becoming an open redirect."""
from urllib.parse import parse_qs, urlsplit

from nexussso.core.assertion import verify_assertion
from nexussso.core.audiences import safe_next
from nexussso.core.keys import key_id, public_bytes

ISS = 'https://sso.example.com:8450'


def _token_from(location):
    return parse_qs(urlsplit(location).query)['a'][0]


# ─── jwks ──────────────────────────────────────────────────────────────

def test_jwks_is_public_and_matches_the_signing_key(client, seed):
    r = client.get('/sso/jwks')
    assert r.status_code == 200
    body = r.get_json()
    assert body['alg'] == 'EdDSA'
    assert body['kid'] == key_id(seed)
    assert body['issuer'] == ISS


def test_jwks_never_exposes_the_seed(client):
    body = client.get('/sso/jwks').get_data(as_text=True)
    from nexussso.core import auth
    assert auth.signing_seed() not in body


# ─── authorize ─────────────────────────────────────────────────────────

def test_signed_in_authorize_redirects_with_a_valid_assertion(
        signed_in, registered, seed):
    r = signed_in.get(f'/sso/authorize?aud={registered}&next=/storage')
    assert r.status_code == 302
    loc = r.headers['Location']
    assert loc.startswith('https://192.168.10.46:8443/sso/callback?')

    payload = verify_assertion(_token_from(loc), public_bytes(seed), ISS,
                               registered, kid=key_id(seed))
    assert payload is not None
    assert payload['sub'] == 'admin'
    assert parse_qs(urlsplit(loc).query)['next'] == ['/storage']


def test_unknown_audience_is_refused_not_redirected(signed_in):
    r = signed_in.get('/sso/authorize?aud=nope&next=/')
    assert r.status_code == 400
    assert 'Location' not in r.headers


def test_disabled_audience_is_refused(signed_in, registered):
    from nexussso.core import audiences
    items = audiences.load()
    items[0]['enabled'] = False
    audiences.save(items)
    r = signed_in.get(f'/sso/authorize?aud={registered}')
    assert r.status_code == 400


def test_signed_out_authorize_renders_login_rather_than_401(client, registered):
    r = client.get(f'/sso/authorize?aud={registered}&next=/storage')
    assert r.status_code == 200
    assert b'<html' in r.get_data().lower()


def test_pending_request_resumes_after_sign_in(client, registered, seed):
    r = client.get(f'/sso/authorize?aud={registered}&next=/disks')
    assert r.status_code == 200
    client.post('/api/login', json={'username': 'admin',
                                    'password': 'test-password-123'})
    r = client.get('/api/sso/resume')
    target = r.get_json()['redirect']
    assert target.startswith('https://192.168.10.46:8443/sso/callback?')
    assert verify_assertion(_token_from(target), public_bytes(seed), ISS,
                            registered) is not None
    # Consumed — a second call has nothing to resume.
    assert client.get('/api/sso/resume').get_json()['redirect'] is None


def test_each_authorize_mints_a_distinct_assertion(signed_in, registered):
    a = _token_from(signed_in.get(f'/sso/authorize?aud={registered}')
                    .headers['Location'])
    b = _token_from(signed_in.get(f'/sso/authorize?aud={registered}')
                    .headers['Location'])
    assert a != b


# ─── the open-redirect surface ─────────────────────────────────────────

def test_next_cannot_leave_the_site(signed_in, registered):
    for hostile in ('https://evil.example.com/', '//evil.example.com/',
                    '\\\\evil.example.com/', '/\\evil.example.com',
                    'javascript:alert(1)', 'http:/evil', '/x\r\nSet-Cookie: a=b'):
        loc = signed_in.get(f'/sso/authorize?aud={registered}&next={hostile}'
                            ).headers['Location']
        nxt = parse_qs(urlsplit(loc).query)['next'][0]
        assert nxt == '/' or (nxt.startswith('/') and not nxt.startswith('//')), nxt


def test_safe_next_unit():
    assert safe_next('/disks') == '/disks'
    assert safe_next('/a/b?c=d#e') == '/a/b?c=d#e'
    assert safe_next('//evil.com') == '/'
    assert safe_next('\\\\evil.com') == '/'
    assert safe_next('https://evil.com') == '/'
    assert safe_next('') == '/'
    assert safe_next(None) == '/'
    assert safe_next('/x' * 400) == '/'
    assert safe_next('/a\nb') == '/'


def test_destination_never_comes_from_the_query(signed_in, registered):
    """Even naming a callback explicitly cannot redirect anywhere but the
    registered URL."""
    loc = signed_in.get(f'/sso/authorize?aud={registered}'
                        '&callback=https://evil.example.com/x'
                        '&redirect_uri=https://evil.example.com/x'
                        ).headers['Location']
    assert loc.startswith('https://192.168.10.46:8443/sso/callback?')


# ─── registry management ───────────────────────────────────────────────

def test_registry_requires_a_session(client):
    assert client.get('/api/audiences').status_code == 401
    assert client.post('/api/audiences', json={'id': 'x'}).status_code == 401


def test_register_and_delete(signed_in):
    r = signed_in.post('/api/audiences',
                       json={'id': 'node2', 'name': 'Dashboard — node2',
                             'callback': 'https://10.0.0.2:8443/sso/callback'})
    assert r.status_code == 200
    assert any(a['id'] == 'node2' for a in
               signed_in.get('/api/audiences').get_json()['audiences'])
    assert signed_in.delete('/api/audiences/node2').status_code == 200


def test_bad_ids_and_callbacks_refused(signed_in):
    bad_ids = ['1node', 'Node', 'no de', '', 'x' * 80, '../etc']
    for bad in bad_ids:
        r = signed_in.post('/api/audiences',
                           json={'id': bad, 'callback': 'https://a/b'})
        assert r.status_code == 400, bad
    for bad in ['', 'javascript:alert(1)', 'ftp://h/x', 'not-a-url',
                'https://h/x?a=b']:
        r = signed_in.post('/api/audiences',
                           json={'id': 'okid', 'callback': bad})
        assert r.status_code == 400, bad


def test_duplicate_id_refused(signed_in, registered):
    r = signed_in.post('/api/audiences',
                       json={'id': registered, 'callback': 'https://a/b'})
    assert r.status_code == 409
