"""The OpenID Connect face: discovery, authorize → code → token → userinfo,
RS256 verified against the published JWKS, PKCE, exact redirect matching,
single-use codes, client authentication, and the SCIM push shapes."""
import json
import base64
import hashlib
import secrets
from urllib.parse import urlsplit, parse_qs

import pytest

from nexussso import oidc, scim
from nexussso.core import audiences, rsakey
from nexussso.core.keys import b64u_decode

REDIRECT = 'https://vc.example.net/federation/t/CUSTOMER/auth/response/oauth2'


def _client(signed_in, enabled=True):
    audiences.save([{'id': 'vcenter', 'name': 'vCenter', 'enabled': True,
                     'callback': 'https://vc.example.net/sso/callback'}])
    r = signed_in.post('/api/audiences/vcenter/oidc',
                       json={'redirect_uris': [REDIRECT], 'regenerate_secret': True, 'enabled': enabled})
    assert r.status_code == 200, r.json
    assert r.json['secret'].startswith('nxo_') and r.json['oidc']['has_secret']
    return r.json['secret']


def _jwt_parts(tok):
    h, p, s = tok.split('.')
    return json.loads(b64u_decode(h)), json.loads(b64u_decode(p)), b64u_decode(s), (h + '.' + p).encode()


def test_discovery_and_jwks(client, signed_in):
    _client(signed_in)
    d = client.get('/.well-known/openid-configuration').json
    assert d['issuer'] == 'https://sso.example.com:8450'
    assert d['authorization_endpoint'].endswith('/oidc/authorize')
    assert d['id_token_signing_alg_values_supported'] == ['RS256']
    assert 'S256' in d['code_challenge_methods_supported']
    k = client.get('/oidc/jwks').json['keys'][0]
    assert k['kty'] == 'RSA' and k['alg'] == 'RS256' and k['n'] and k['e'] and k['kid']
    # public, no session needed
    c2 = client.__class__(client.application)
    assert c2.get('/.well-known/openid-configuration').status_code == 200
    assert c2.get('/oidc/jwks').status_code == 200


def test_full_code_flow_with_pkce_and_rs256(client, signed_in):
    secret = _client(signed_in)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    r = signed_in.get('/oidc/authorize', query_string={
        'client_id': 'vcenter', 'redirect_uri': REDIRECT, 'response_type': 'code',
        'scope': 'openid profile email groups', 'state': 'xyz', 'nonce': 'n0nce',
        'code_challenge': challenge, 'code_challenge_method': 'S256'})
    assert r.status_code == 302, r.data
    loc = r.headers['Location']
    assert loc.startswith(REDIRECT + '?')
    q = parse_qs(urlsplit(loc).query)
    assert q['state'] == ['xyz'] and q['code']
    code = q['code'][0]

    # wrong verifier → refused, and the code is spent by that attempt
    bad = client.post('/oidc/token', data={'grant_type': 'authorization_code', 'code': code,
                                          'redirect_uri': REDIRECT, 'client_id': 'vcenter',
                                          'client_secret': secret, 'code_verifier': 'nope'})
    assert bad.status_code == 400 and bad.json['error'] == 'invalid_grant'

    # fresh code, good verifier, basic auth
    loc = signed_in.get('/oidc/authorize', query_string={
        'client_id': 'vcenter', 'redirect_uri': REDIRECT, 'response_type': 'code',
        'scope': 'openid', 'nonce': 'n0nce', 'code_challenge': challenge,
        'code_challenge_method': 'S256'}).headers['Location']
    code = parse_qs(urlsplit(loc).query)['code'][0]
    basic = 'Basic ' + base64.b64encode(('vcenter:' + secret).encode()).decode()
    r = client.post('/oidc/token', data={'grant_type': 'authorization_code', 'code': code,
                                        'redirect_uri': REDIRECT, 'code_verifier': verifier},
                    headers={'Authorization': basic})
    assert r.status_code == 200, r.json
    tok = r.json
    assert tok['token_type'] == 'Bearer' and tok['access_token'] and tok['id_token']

    header, payload, sig, signing_input = _jwt_parts(tok['id_token'])
    assert header == {'alg': 'RS256', 'typ': 'JWT', 'kid': client.get('/oidc/jwks').json['keys'][0]['kid']}
    jwk = client.get('/oidc/jwks').json['keys'][0]
    assert rsakey.verify_rs256(jwk, signing_input, sig)          # validates with the PUBLISHED key
    assert not rsakey.verify_rs256(jwk, signing_input + b'x', sig)
    assert payload['iss'] == 'https://sso.example.com:8450' and payload['aud'] == 'vcenter'
    assert payload['sub'] == 'admin' and payload['preferred_username'] == 'admin'
    assert payload['nonce'] == 'n0nce' and payload['groups'] == [oidc.GROUP_ADMIN]
    assert payload['exp'] > payload['iat'] and payload['auth_time'] <= payload['iat']
    assert payload['at_hash'] == oidc.b64u(hashlib.sha256(tok['access_token'].encode()).digest()[:16])

    # the code is single-use
    r = client.post('/oidc/token', data={'grant_type': 'authorization_code', 'code': code,
                                        'redirect_uri': REDIRECT, 'code_verifier': verifier},
                    headers={'Authorization': basic})
    assert r.status_code == 400 and r.json['error'] == 'invalid_grant'

    # userinfo with the access token, from a session-less client
    c2 = client.__class__(client.application)
    u = c2.get('/oidc/userinfo', headers={'Authorization': 'Bearer ' + tok['access_token']})
    assert u.status_code == 200 and u.json['sub'] == 'admin' and u.json['groups'] == [oidc.GROUP_ADMIN]
    assert c2.get('/oidc/userinfo', headers={'Authorization': 'Bearer nope'}).status_code == 401


def test_authorize_refuses_unknown_client_and_unregistered_redirect(client, signed_in):
    _client(signed_in)
    r = signed_in.get('/oidc/authorize', query_string={'client_id': 'nope', 'redirect_uri': REDIRECT,
                                                       'response_type': 'code', 'scope': 'openid'})
    assert r.status_code == 400
    r = signed_in.get('/oidc/authorize', query_string={'client_id': 'vcenter', 'response_type': 'code',
                                                       'redirect_uri': 'https://evil.example/cb', 'scope': 'openid'})
    assert r.status_code == 400 and 'redirect_uri' in r.json['error']
    # a registered redirect with a bad response_type is an OAuth error redirect, not a code
    r = signed_in.get('/oidc/authorize', query_string={'client_id': 'vcenter', 'redirect_uri': REDIRECT,
                                                       'response_type': 'token', 'scope': 'openid', 'state': 's'})
    assert r.status_code == 302 and 'error=unsupported_response_type' in r.headers['Location']
    assert 'state=s' in r.headers['Location']
    # disabled client is refused
    signed_in.post('/api/audiences/vcenter/oidc', json={'enabled': False})
    r = signed_in.get('/oidc/authorize', query_string={'client_id': 'vcenter', 'redirect_uri': REDIRECT,
                                                       'response_type': 'code', 'scope': 'openid'})
    assert r.status_code == 400


def test_signed_out_visitor_gets_login_then_resumes_to_the_client(client, signed_in):
    secret = _client(signed_in)
    c = client.__class__(client.application)                     # no session
    r = c.get('/oidc/authorize', query_string={'client_id': 'vcenter', 'redirect_uri': REDIRECT,
                                               'response_type': 'code', 'scope': 'openid', 'state': 'st'})
    assert r.status_code == 200 and b'login-screen' in r.data       # the login page, not a bounce
    assert c.post('/api/login', json={'username': 'admin', 'password': 'test-password-123'}).status_code == 200
    r = c.get('/api/sso/resume')
    assert r.json['redirect'].startswith(REDIRECT + '?code=') and 'state=st' in r.json['redirect']
    code = parse_qs(urlsplit(r.json['redirect']).query)['code'][0]
    r = client.post('/oidc/token', data={'grant_type': 'authorization_code', 'code': code,
                                        'redirect_uri': REDIRECT, 'client_id': 'vcenter',
                                        'client_secret': secret})
    assert r.status_code == 200 and r.json['id_token']


def test_token_endpoint_authenticates_the_client(client, signed_in):
    _client(signed_in)
    loc = signed_in.get('/oidc/authorize', query_string={'client_id': 'vcenter', 'redirect_uri': REDIRECT,
                                                         'response_type': 'code', 'scope': 'openid'}).headers['Location']
    code = parse_qs(urlsplit(loc).query)['code'][0]
    r = client.post('/oidc/token', data={'grant_type': 'authorization_code', 'code': code,
                                        'redirect_uri': REDIRECT, 'client_id': 'vcenter',
                                        'client_secret': 'wrong'})
    assert r.status_code == 401 and r.json['error'] == 'invalid_client'
    r = client.post('/oidc/token', data={'grant_type': 'client_credentials'})
    assert r.status_code == 400 and r.json['error'] == 'unsupported_grant_type'


def test_oidc_config_validation_and_secret_hidden_from_listing(client, signed_in):
    audiences.save([{'id': 'pve', 'name': 'Proxmox', 'enabled': True, 'callback': 'https://pve/sso/callback'}])
    r = signed_in.post('/api/audiences/pve/oidc', json={'enabled': True})
    assert r.status_code == 400 and 'redirect' in r.json['error'].lower()
    r = signed_in.post('/api/audiences/pve/oidc', json={'redirect_uris': ['ftp://x']})
    assert r.status_code == 400
    r = signed_in.post('/api/audiences/pve/oidc', json={'redirect_uris': 'https://pve:8006/api2/json/access/openid/login\n'})
    assert r.status_code == 200 and r.json['oidc']['redirect_uris'] == ['https://pve:8006/api2/json/access/openid/login']
    r = signed_in.post('/api/audiences/pve/oidc', json={'enabled': True})
    assert r.status_code == 400 and 'secret' in r.json['error'].lower()
    r = signed_in.post('/api/audiences/pve/oidc', json={'regenerate_secret': True, 'enabled': True})
    assert r.status_code == 200 and r.json['oidc']['enabled']
    listing = signed_in.get('/api/audiences').json['audiences'][0]
    assert listing['oidc'] == {'enabled': True, 'has_secret': True, 'client_id': 'pve',
                               'redirect_uris': ['https://pve:8006/api2/json/access/openid/login']}
    assert 'secret_hash' not in json.dumps(listing)
    # non-admin cannot configure it
    signed_in.post('/api/users', json={'username': 'daver', 'password': 'passw0rd-long', 'role': 'user'})
    c = client.__class__(client.application)
    c.post('/api/login', json={'username': 'daver', 'password': 'passw0rd-long'})
    assert c.post('/api/audiences/pve/oidc', json={'enabled': False}).status_code == 403


def test_email_claim_only_with_a_domain(monkeypatch):
    monkeypatch.setattr(oidc, 'EMAIL_DOMAIN', '')
    assert 'email' not in oidc.claims_for('admin')
    monkeypatch.setattr(oidc, 'EMAIL_DOMAIN', 'lab.example')
    c = oidc.claims_for('admin')
    assert c['email'] == 'admin@lab.example' and c['email_verified'] is True


# ─── SCIM push ────────────────────────────────────────────────────────

class FakeScim:
    """A minimal SCIM 2.0 server: filter by userName/externalId/displayName,
    create, replace, delete. Records every call for the assertions."""
    def __init__(self):
        self.users, self.groups, self.calls = {}, {}, []
        self.n = 0
    def __call__(self, cfg, method, path, body=None):
        self.calls.append((method, path.split('?')[0]))
        kind = 'users' if '/Users' in path else 'groups'
        store = getattr(self, kind)
        if method == 'GET':
            from urllib.parse import unquote
            attr, _, val = unquote(path.split('filter=')[1]).partition(' eq ')
            val = val.strip('"')
            hits = [r for r in store.values() if r.get(attr) == val]
            return 200, {'Resources': hits, 'totalResults': len(hits)}
        if method == 'POST':
            self.n += 1
            rec = {**body, 'id': 'id%d' % self.n}
            store[rec['id']] = rec
            return 201, rec
        if method == 'PUT':
            rid = path.rsplit('/', 1)[1]
            store[rid] = {**body, 'id': rid}
            return 200, store[rid]
        if method == 'DELETE':
            store.pop(path.rsplit('/', 1)[1], None)
            return 204, {}
        return 500, {}


def test_scim_sync_is_idempotent_and_groups_follow_roles(client, signed_in, monkeypatch):
    fake = FakeScim()
    monkeypatch.setattr(scim, '_req', fake)
    monkeypatch.setattr(oidc, 'EMAIL_DOMAIN', 'lab.example')
    signed_in.post('/api/users', json={'username': 'daver', 'password': 'passw0rd-long', 'role': 'user'})
    audiences.save([{'id': 'vcenter', 'name': 'vCenter', 'enabled': True, 'callback': 'https://vc/sso/callback',
                     'scim': {'base_url': 'https://vc/usergroup/t/CUSTOMER/scim/v2', 'token': 't', 'verify': False}}])
    r = signed_in.post('/api/audiences/vcenter/scim/sync', json={})
    assert r.status_code == 200 and r.json['ok'], r.json
    assert r.json['users'] == {'admin': 'created admin@lab.example', 'daver': 'created daver@lab.example'}
    users = {u['userName']: u for u in fake.users.values()}
    assert users['admin@lab.example']['externalId'] == 'admin'
    assert users['admin@lab.example']['schemas'] == [scim.SCHEMA_USER]
    assert users['daver@lab.example']['emails'][0]['value'] == 'daver@lab.example'
    groups = {g['displayName']: g for g in fake.groups.values()}
    assert [m['value'] for m in groups[oidc.GROUP_ADMIN]['members']] == [users['admin@lab.example']['id']]
    assert [m['value'] for m in groups[oidc.GROUP_USER]['members']] == [users['daver@lab.example']['id']]
    # second sync: updates, no duplicates
    r = signed_in.post('/api/audiences/vcenter/scim/sync', json={})
    assert r.json['users']['admin'] == 'updated admin@lab.example'
    assert len(fake.users) == 2 and len(fake.groups) == 2
    # the listing shows state, never the token
    a = signed_in.get('/api/audiences').json['audiences'][0]
    assert a['scim']['has_token'] and 'token' not in a['scim'] and a['scim']['last_sync']['ok']
    # removing a user removes it downstream
    ok, detail = scim.remove_user(a and {'base_url': 'https://vc', 'token': 't'}, 'daver')
    assert ok and detail == 'deleted' and len(fake.users) == 1


def test_scim_config_route(signed_in):
    audiences.save([{'id': 'vcenter', 'name': 'vCenter', 'enabled': True, 'callback': 'https://vc/sso/callback'}])
    r = signed_in.post('/api/audiences/vcenter/scim', json={'base_url': 'ftp://x', 'token': 't'})
    assert r.status_code == 400
    r = signed_in.post('/api/audiences/vcenter/scim', json={'base_url': 'https://vc/scim/v2/', 'token': 'tok', 'verify': False})
    assert r.status_code == 200 and r.json['scim'] == {'base_url': 'https://vc/scim/v2', 'has_token': True,
                                                        'verify': False, 'last_sync': None}
    assert signed_in.post('/api/audiences/vcenter/scim/sync', json={}).status_code in (200, 502)
    r = signed_in.post('/api/audiences/vcenter/scim', json={'clear': True})
    assert r.json['scim']['has_token'] is False
    assert signed_in.post('/api/audiences/vcenter/scim/sync', json={}).status_code == 400
