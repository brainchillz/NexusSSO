"""OpenID Connect provider face — for relying parties that speak the standard
and nothing else (vCenter's identity federation, Proxmox realms).

The suite's own apps keep the small Ed25519 assertion; this is a second door
into the SAME session, so a passkey touch at the issuer opens vCenter just as
it opens a dashboard. Authorization-code flow only, with PKCE accepted,
RS256 ID tokens, and a client registry that lives on the audience record:

    aud['oidc'] = {'enabled': True, 'secret_hash': <sha256>,
                   'redirect_uris': ['https://vc/federation/t/CUSTOMER/auth/response/oauth2']}

The audience id is the client_id. Redirect URIs are matched EXACTLY against
the registered list — same rule as the assertion callback — so this endpoint
cannot be turned into an open redirect either. Codes are single-use, short-
lived and bound to client, redirect URI, nonce and PKCE challenge.

Claims are deliberately few: `sub` and `preferred_username` are the issuer
username (stable, and what SCIM provisions as externalId/userName), `email`
only when a domain is configured, `groups` is the issuer role — enough for a
relying party to map a role, no more.
"""
import os
import json
import time
import base64
import hashlib
import secrets
import threading
from urllib.parse import urlencode, urlsplit

from flask import Blueprint, jsonify, request, redirect, send_from_directory, session

from .core import audiences
from .core.auth import (current_user, load_config, save_config, role_of,
                        ROLE_ADMIN, _users)
from .core.config import TEMPLATES_DIR
from .core.keys import b64u
from .core import rsakey

bp = Blueprint('oidc', __name__)

CODE_TTL = 120
ACCESS_TTL = 3600
ID_TOKEN_TTL = 3600
# Optional: makes `email` = <username>@<domain>, which vCenter's Okta-style
# provisioning likes as the SCIM userName. Empty = no email claim.
EMAIL_DOMAIN = os.environ.get('NEXUSSSO_OIDC_EMAIL_DOMAIN', '').strip().lower()
GROUP_ADMIN = os.environ.get('NEXUSSSO_OIDC_GROUP_ADMIN', 'nexus-admins')
GROUP_USER = os.environ.get('NEXUSSSO_OIDC_GROUP_USER', 'nexus-users')

_codes = {}
_tokens = {}
_lock = threading.Lock()


def issuer_url():
    from .sso import issuer_url as _iss
    return _iss()


# ─── Key ──────────────────────────────────────────────────────────────

def rsa_pem():
    """The RSA key, generated on first need and persisted."""
    cfg = load_config()
    pem = cfg.get(rsakey.KEY_FIELD)
    if not pem:
        pem = rsakey.generate_pem()
        cfg[rsakey.KEY_FIELD] = pem
        save_config(cfg)
    return pem


# ─── Clients (on the audience record) ─────────────────────────────────

def _hash(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def client(client_id):
    """The enabled audience with OIDC turned on, or None."""
    aud = audiences.get(client_id)
    if not aud or not (aud.get('oidc') or {}).get('enabled'):
        return None
    return aud


def check_secret(aud, secret):
    h = (aud.get('oidc') or {}).get('secret_hash') or ''
    return bool(secret) and bool(h) and secrets.compare_digest(_hash(secret), h)


def validate_redirect(uri):
    if not uri or not isinstance(uri, str):
        return 'Redirect URI is required'
    p = urlsplit(uri)
    if p.scheme not in ('http', 'https') or not p.netloc:
        return 'Redirect URI must be an absolute http(s) URL'
    if p.fragment:
        return 'Redirect URI must not carry a fragment'
    if any(ord(c) < 0x20 for c in uri):
        return 'Redirect URI contains control characters'
    return None


def configure(aud_id, data):
    """Admin: enable/disable OIDC on an audience, set redirect URIs, mint a
    new client secret. Returns (result, error)."""
    items = audiences.load()
    aud = next((a for a in items if a.get('id') == aud_id), None)
    if not aud:
        return None, 'No such application'
    o = dict(aud.get('oidc') or {})
    if 'enabled' in data:
        o['enabled'] = bool(data['enabled'])
    if 'redirect_uris' in data:
        raw = data['redirect_uris']
        if isinstance(raw, str):
            raw = raw.split()
        if not isinstance(raw, list):
            return None, 'redirect_uris must be a list'
        uris = []
        for u in raw:
            u = str(u).strip()
            if not u:
                continue
            problem = validate_redirect(u)
            if problem:
                return None, problem
            uris.append(u)
        o['redirect_uris'] = uris
    secret = None
    if data.get('regenerate_secret'):
        secret = 'nxo_' + secrets.token_urlsafe(32)
        o['secret_hash'] = _hash(secret)
    if o.get('enabled') and not o.get('redirect_uris'):
        return None, 'At least one redirect URI is needed before enabling'
    if o.get('enabled') and not o.get('secret_hash'):
        return None, 'Generate a client secret before enabling'
    aud['oidc'] = o
    audiences.save(items)
    if o.get('enabled'):
        rsa_pem()                      # make sure the key exists before the first login
    return {'oidc': public_oidc(aud), 'secret': secret}, None


def public_oidc(aud):
    o = aud.get('oidc') or {}
    return {'enabled': bool(o.get('enabled')), 'redirect_uris': list(o.get('redirect_uris') or []),
            'has_secret': bool(o.get('secret_hash')), 'client_id': aud['id']}


# ─── Claims ───────────────────────────────────────────────────────────

def claims_for(username):
    role = role_of(username)
    c = {'sub': username, 'preferred_username': username, 'name': username,
         'groups': [GROUP_ADMIN if role == ROLE_ADMIN else GROUP_USER]}
    if EMAIL_DOMAIN:
        c['email'] = '%s@%s' % (username, EMAIL_DOMAIN)
        c['email_verified'] = True
    return c


def _compact(obj):
    return json.dumps(obj, separators=(',', ':'), sort_keys=True).encode()


def mint_id_token(username, client_id, nonce=None, auth_time=None, access_token=None, now=None):
    now = int(now if now is not None else time.time())
    pem = rsa_pem()
    header = {'alg': 'RS256', 'typ': 'JWT', 'kid': rsakey.key_id(pem)}
    payload = {'iss': issuer_url(), 'aud': client_id, 'iat': now, 'exp': now + ID_TOKEN_TTL,
               'auth_time': int(auth_time or now), **claims_for(username)}
    if nonce:
        payload['nonce'] = nonce
    if access_token:
        digest = hashlib.sha256(access_token.encode()).digest()
        payload['at_hash'] = b64u(digest[:16])
    signing_input = (b64u(_compact(header)) + '.' + b64u(_compact(payload))).encode()
    return signing_input.decode() + '.' + b64u(rsakey.sign_rs256(pem, signing_input))


# ─── Code / token stores (in memory; codes live seconds, tokens an hour) ──

def _prune(now):
    for store in (_codes, _tokens):
        for k in [k for k, v in store.items() if v['exp'] <= now]:
            del store[k]


def issue_code(rec):
    code = secrets.token_urlsafe(32)
    with _lock:
        _prune(time.time())
        _codes[code] = {**rec, 'exp': time.time() + CODE_TTL}
    return code


def redeem_code(code):
    with _lock:
        _prune(time.time())
        return _codes.pop(code, None)


def issue_access(username, client_id, scope):
    tok = secrets.token_urlsafe(32)
    with _lock:
        _tokens[tok] = {'user': username, 'client_id': client_id, 'scope': scope,
                        'exp': time.time() + ACCESS_TTL}
    return tok


def access_record(tok):
    with _lock:
        _prune(time.time())
        rec = _tokens.get(tok)
    return rec


def _pkce_ok(rec, verifier):
    ch = rec.get('code_challenge')
    if not ch:
        return True
    if not verifier:
        return False
    if rec.get('code_challenge_method', 'S256') == 'plain':
        return secrets.compare_digest(ch, verifier)
    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    return secrets.compare_digest(ch, digest)


# ─── Endpoints ────────────────────────────────────────────────────────

@bp.route('/.well-known/openid-configuration')
def oidc_discovery():
    iss = issuer_url()
    return jsonify({
        'issuer': iss,
        'authorization_endpoint': iss + '/oidc/authorize',
        'token_endpoint': iss + '/oidc/token',
        'userinfo_endpoint': iss + '/oidc/userinfo',
        'jwks_uri': iss + '/oidc/jwks',
        'response_types_supported': ['code'],
        'grant_types_supported': ['authorization_code'],
        'subject_types_supported': ['public'],
        'id_token_signing_alg_values_supported': ['RS256'],
        'scopes_supported': ['openid', 'profile', 'email', 'groups'],
        'token_endpoint_auth_methods_supported': ['client_secret_basic', 'client_secret_post'],
        'code_challenge_methods_supported': ['S256', 'plain'],
        'claims_supported': ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce',
                             'preferred_username', 'name', 'email', 'email_verified', 'groups'],
    })


@bp.route('/oidc/jwks')
def oidc_jwks():
    return jsonify({'keys': [rsakey.jwk(rsa_pem())]})


def _err_redirect(redirect_uri, state, error, desc):
    q = {'error': error, 'error_description': desc}
    if state:
        q['state'] = state
    sep = '&' if '?' in redirect_uri else '?'
    return redirect(redirect_uri + sep + urlencode(q), code=302)


@bp.route('/oidc/authorize')
def oidc_authorize():
    a = request.args
    client_id = (a.get('client_id') or '').strip()
    redirect_uri = (a.get('redirect_uri') or '').strip()
    aud = client(client_id)
    # Client and redirect URI are validated BEFORE anything is redirected —
    # an unknown pair is a rendered error, never a bounce.
    if not aud:
        return jsonify({'success': False, 'error': 'Unknown or disabled client'}), 400
    if redirect_uri not in (aud['oidc'].get('redirect_uris') or []):
        return jsonify({'success': False, 'error': 'redirect_uri is not registered for this client'}), 400
    state = a.get('state') or ''
    if a.get('response_type') != 'code':
        return _err_redirect(redirect_uri, state, 'unsupported_response_type', 'only code is supported')
    scope = a.get('scope') or 'openid'
    if 'openid' not in scope.split():
        return _err_redirect(redirect_uri, state, 'invalid_scope', 'openid scope is required')
    method = a.get('code_challenge_method') or 'S256'
    if a.get('code_challenge') and method not in ('S256', 'plain'):
        return _err_redirect(redirect_uri, state, 'invalid_request', 'unsupported code_challenge_method')
    pending = {'kind': 'oidc', 'client_id': client_id, 'redirect_uri': redirect_uri,
               'state': state, 'nonce': a.get('nonce') or '', 'scope': scope,
               'code_challenge': a.get('code_challenge') or '', 'code_challenge_method': method}
    if not current_user():
        session['pending_sso'] = pending
        return send_from_directory(TEMPLATES_DIR, 'index.html')
    return redirect(code_redirect(pending, current_user()), code=302)


def code_redirect(pending, username):
    """Where to send the browser once the user is known: back to the client
    with a fresh single-use code. Shared with /api/sso/resume."""
    code = issue_code({'client_id': pending['client_id'], 'redirect_uri': pending['redirect_uri'],
                       'user': username, 'nonce': pending.get('nonce') or '',
                       'scope': pending.get('scope') or 'openid',
                       'code_challenge': pending.get('code_challenge') or '',
                       'code_challenge_method': pending.get('code_challenge_method') or 'S256',
                       'auth_time': int(time.time())})
    q = {'code': code}
    if pending.get('state'):
        q['state'] = pending['state']
    sep = '&' if '?' in pending['redirect_uri'] else '?'
    return pending['redirect_uri'] + sep + urlencode(q)


def _client_credentials():
    auth = request.authorization
    if auth and auth.type == 'basic':
        return auth.username or '', auth.password or ''
    return (request.form.get('client_id') or '', request.form.get('client_secret') or '')


@bp.route('/oidc/token', methods=['POST'])
def oidc_token():
    f = request.form
    if f.get('grant_type') != 'authorization_code':
        return jsonify({'error': 'unsupported_grant_type'}), 400
    client_id, secret = _client_credentials()
    aud = client(client_id)
    if not aud or not check_secret(aud, secret):
        return jsonify({'error': 'invalid_client'}), 401
    rec = redeem_code(f.get('code') or '')
    if not rec or rec['client_id'] != client_id:
        return jsonify({'error': 'invalid_grant', 'error_description': 'code is unknown, used or expired'}), 400
    if (f.get('redirect_uri') or '') != rec['redirect_uri']:
        return jsonify({'error': 'invalid_grant', 'error_description': 'redirect_uri mismatch'}), 400
    if not _pkce_ok(rec, f.get('code_verifier')):
        return jsonify({'error': 'invalid_grant', 'error_description': 'PKCE verification failed'}), 400
    if _users().get(rec['user']) is None:
        return jsonify({'error': 'invalid_grant', 'error_description': 'user no longer exists'}), 400
    access = issue_access(rec['user'], client_id, rec['scope'])
    id_token = mint_id_token(rec['user'], client_id, nonce=rec.get('nonce'),
                             auth_time=rec.get('auth_time'), access_token=access)
    return jsonify({'access_token': access, 'token_type': 'Bearer', 'expires_in': ACCESS_TTL,
                    'id_token': id_token, 'scope': rec['scope']})


@bp.route('/oidc/userinfo', methods=['GET', 'POST'])
def oidc_userinfo():
    auth = request.headers.get('Authorization', '')
    tok = auth[7:].strip() if auth.startswith('Bearer ') else ''
    rec = access_record(tok) if tok else None
    if not rec or _users().get(rec['user']) is None:
        return jsonify({'error': 'invalid_token'}), 401
    return jsonify(claims_for(rec['user']))


# ─── Admin: per-application OIDC settings ─────────────────────────────

@bp.route('/api/audiences/<aud_id>/oidc', methods=['POST'])
def oidc_configure(aud_id):
    data = request.get_json(silent=True) or {}
    result, e = configure(aud_id, data)
    if e:
        return jsonify({'success': False, 'error': e}), 400
    body = {'success': True, **result, 'discovery': issuer_url() + '/.well-known/openid-configuration'}
    return jsonify(body)
