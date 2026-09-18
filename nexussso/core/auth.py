"""Users, session login and the app-wide guard.

Adapted from Nexus Dashboard core/auth.py so an operator sees the same
behaviour they already know — same PBKDF2 hashes, same per-IP throttle, same
timing equalisation for unknown users, same auth.json layout.

One deliberate simplification, because this app issues identity rather than
managing a machine:
  * No API tokens. There is no automation surface worth exposing here; the one
    thing this service does for machines is publish a public key, which needs
    no credential at all.

Two roles, and only two. Per-app authorisation still happens at each relying
party — that part of the original design stands. What changed is that signing
in here and administering this issuer used to be the same privilege, which
made "let someone sign in with a passkey" mean "hand someone the registry".
An `admin` may manage the registry, accounts and enrollment codes; a `user`
may only sign in and manage their own credentials. A record with no role is
an administrator, because every account predates the distinction.
"""
import os
import re
import time
import json
import socket
import secrets
from flask import Blueprint, jsonify, request, session, g
from werkzeug.security import generate_password_hash, check_password_hash

from .config import (AUTH_FILE, APP_VERSION, PASSKEYS_ENABLED,
                     write_json_atomic)
from . import keys

bp = Blueprint('auth', __name__)

RE_USERNAME = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]*$')
MIN_PASSWORD_LEN = 8

_DUMMY_HASH = generate_password_hash('nexus-sso-dummy')

_LOGIN_FAILS = {}
LOCKOUT_MAX = 5
LOCKOUT_WINDOW = 300

# Reachable without a session. `sso_authorize` is public because that is the
# entry point a signed-out visitor arrives at — it renders the login screen
# itself rather than 401-ing. `sso_jwks` is public by design: it serves a
# public key.
# sso_enroll is public because the application redeeming a code has no session
# here — the one-time code is the credential, checked inside the handler.
PUBLIC_ENDPOINTS = {'api_login', 'api_me', 'index', 'static',
                    'sso_authorize', 'sso_jwks', 'sso_enroll',
                    # The OpenID Connect face: discovery and the JWKS are
                    # public by nature; authorize renders the login screen;
                    # token and userinfo authenticate with the client secret
                    # and the access token respectively, inside the handler.
                    'oidc_discovery', 'oidc_jwks', 'oidc_authorize',
                    'oidc_token', 'oidc_userinfo',
                    # Passkey sign-in only. Registration stays behind a
                    # session: you prove who you are before adding a key.
                    'login_options', 'login_verify',
                    # Redeeming an invitation: the person has no
                    # account yet, so the code is the credential.
                    'join_begin', 'join_options', 'join_verify'}
# What an ordinary account may reach once signed in: its own session, its own
# credentials, and the sign-on handoff. Everything else — the registry, the
# user list, enrollment codes — is administration.
#
# Deliberately a list of what IS allowed rather than what is forbidden: a route
# added later is administrator-only until someone decides otherwise, which is
# the safe direction to be wrong in.
SELF_SERVICE_ENDPOINTS = {'api_logout', 'change_password', 'sso_resume',
                          'passkeys_list', 'register_options',
                          'register_verify', 'passkeys_delete',
                          # The launcher is the page everyone lands on: the
                          # tiles are the applications a person may sign in
                          # to anyway, and status is what the wallboard shows
                          # anonymously. Editing a tile stays administration.
                          'launcher_get', 'launcher_status'}

ROLE_ADMIN = 'admin'
ROLE_USER = 'user'


def load_config():
    try:
        with open(AUTH_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_config(cfg):
    write_json_atomic(AUTH_FILE, cfg, 0o600)


def _users():
    return load_config().get('users', {})


def _user_hash(rec):
    return rec if isinstance(rec, str) else (rec or {}).get('password', '')


def signing_seed():
    return load_config().get('signing_seed', '')


def _bare_endpoint(endpoint):
    return (endpoint or '').rsplit('.', 1)[-1]


def current_user():
    """The signed-in user, or None. Unlike the relying parties this has no
    token tier, so the session cookie is the only identity source."""
    user = session.get('user')
    if not user:
        return None
    # A session naming a user who no longer exists is not a valid session.
    if _users().get(user) is None:
        return None
    return user


def role_of(username):
    """A record with no role is an administrator.

    Every account predates the distinction and could already do everything, so
    absence has to keep meaning what it used to mean. Only an explicit
    'user' is restricted.
    """
    rec = _users().get(username)
    if not isinstance(rec, dict):
        return ROLE_ADMIN
    return ROLE_USER if rec.get('role') == ROLE_USER else ROLE_ADMIN


def is_admin(username):
    return role_of(username) == ROLE_ADMIN


def require_login():
    endpoint = _bare_endpoint(request.endpoint)
    if endpoint in PUBLIC_ENDPOINTS:
        return None
    user = current_user()
    if not user:
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    g.identity_name = user
    if endpoint not in SELF_SERVICE_ENDPOINTS and not is_admin(user):
        return jsonify({'success': False,
                        'error': 'Administrator access required'}), 403
    return None


def ensure_bootstrap():
    """Ensure a session secret, a signing key and at least one user exist."""
    cfg = load_config()
    changed = False
    if not cfg.get('secret_key'):
        cfg['secret_key'] = secrets.token_hex(32)
        changed = True
    if not cfg.get('signing_seed'):
        cfg['signing_seed'] = keys.generate_seed()
        changed = True
    if not cfg.get('users'):
        pw = os.environ.get('NEXUSSSO_ADMIN_PASSWORD')
        generated = not pw
        if not pw:
            pw = secrets.token_urlsafe(12)
        cfg.setdefault('users', {})['admin'] = {
            'password': generate_password_hash(pw), 'must_change': generated,
            'role': ROLE_ADMIN}
        changed = True
        if generated:
            print('=' * 64, flush=True)
            print('Nexus SSO: created initial admin account', flush=True)
            print('  username: admin', flush=True)
            print(f'  password: {pw}', flush=True)
            print('  Change it from the UI, or: python app.py set-password admin',
                  flush=True)
            print('=' * 64, flush=True)
    if changed:
        save_config(cfg)
    return cfg


# ─── Routes ────────────────────────────────────────────────────────────

def login_throttled(ip):
    """Whether this address has spent its attempts inside the window."""
    cnt, first = _LOGIN_FAILS.get(ip, (0, 0))
    if time.time() - first > LOCKOUT_WINDOW:
        return False
    return cnt >= LOCKOUT_MAX


def note_login_failure(ip):
    cnt, first = _LOGIN_FAILS.get(ip, (0, 0))
    now = time.time()
    if now - first > LOCKOUT_WINDOW:
        cnt, first = 0, now
    _LOGIN_FAILS[ip] = (cnt + 1, first or now)


def clear_login_failures(ip):
    _LOGIN_FAILS.pop(ip, None)


def establish_session(username):
    """Sign `username` in and return the standard login response body.

    Every authentication path must go through here. A pending /sso/authorize
    has to survive the session reset: carrying it is safe, because the
    audience is re-resolved against the registry and the path re-sanitised
    when it is redeemed, so nothing here is trusted on the way out. A path
    that sets session['user'] without replicating this breaks the
    "bounced from node1, sign in, land back at node1" flow — silently, and
    only for whoever used that path.
    """
    rec = _users().get(username)
    pending = session.get('pending_sso')
    session.clear()              # session fixation: never reuse the pre-login id
    if pending:
        session['pending_sso'] = pending
    session['user'] = username
    session.permanent = True
    return {'success': True, 'user': username,
            'must_change': bool(isinstance(rec, dict) and rec.get('must_change')),
            'role': role_of(username), 'is_admin': is_admin(username),
            'fqdn': socket.getfqdn(), 'version': APP_VERSION}


@bp.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    ip = request.remote_addr or '?'

    if login_throttled(ip):
        return jsonify({'success': False,
                        'error': 'Too many attempts; try again later'}), 429

    rec = _users().get(username)
    if rec and check_password_hash(_user_hash(rec), password):
        clear_login_failures(ip)
        return jsonify(establish_session(username))

    # One real hash on both paths, so response time never reveals whether the
    # username exists.
    if not rec:
        check_password_hash(_DUMMY_HASH, password)
    note_login_failure(ip)
    return jsonify({'success': False, 'error': 'Invalid credentials'}), 401


@bp.route('/api/logout', methods=['POST'])
def api_logout():
    session.clear()
    return jsonify({'success': True})


@bp.route('/api/me')
def api_me():
    user = current_user()
    if not user:
        # The signed-out body carries the passkey flag too: it is what tells
        # the login screen whether to offer the button at all.
        return jsonify({'authenticated': False,
                        'passkeys': PASSKEYS_ENABLED}), 401
    rec = _users().get(user)
    return jsonify({'authenticated': True, 'user': user,
                    'must_change': bool(isinstance(rec, dict)
                                        and rec.get('must_change')),
                    'passkeys': PASSKEYS_ENABLED,
                    'role': role_of(user), 'is_admin': is_admin(user),
                    'has_password': bool(_user_hash(rec)),
                    'fqdn': socket.getfqdn(), 'version': APP_VERSION})


@bp.route('/api/account/password', methods=['POST'])
def change_password():
    user = current_user()
    data = request.get_json(silent=True) or {}
    new = data.get('new_password') or ''
    cfg = load_config()
    rec = cfg.get('users', {}).get(user)
    if not rec:
        return jsonify({'success': False, 'error': 'Current password is incorrect'}), 403
    # An account can exist with no password at all — one created from an
    # invitation before passwords were part of that flow. Such a user has no
    # current password to prove, and check_password_hash against '' can only
    # ever fail, so demanding one would strand them on passkeys forever. The
    # authenticated session is the authority here: they are already signed in.
    if _user_hash(rec) and not check_password_hash(_user_hash(rec),
                                                   data.get('old_password') or ''):
        return jsonify({'success': False, 'error': 'Current password is incorrect'}), 403
    if len(new) < MIN_PASSWORD_LEN:
        return jsonify({'success': False,
                        'error': f'Password must be at least {MIN_PASSWORD_LEN} characters'}), 400
    # Rewrite the password in place rather than replacing the record, so
    # anything else stored against the user survives a password change.
    # `must_change` is the one key that deliberately does not: setting a
    # password is exactly what clears it.
    updated = dict(rec) if isinstance(rec, dict) else {}
    updated['password'] = generate_password_hash(new)
    updated.pop('must_change', None)
    cfg['users'][user] = updated
    save_config(cfg)
    return jsonify({'success': True})


@bp.route('/api/users')
def users_list():
    return jsonify({'success': True, 'users': sorted(_users().keys()),
                    'roles': {u: role_of(u) for u in _users()}})


@bp.route('/api/users', methods=['POST'])
def users_create():
    data = request.get_json(silent=True) or {}
    name = (data.get('username') or '').strip()
    pw = data.get('password') or ''
    # Anything that is not explicitly 'admin' makes an ordinary account. A
    # typo in the role should under-privilege, never over-privilege.
    role = ROLE_ADMIN if data.get('role') == ROLE_ADMIN else ROLE_USER
    if not RE_USERNAME.match(name or ''):
        return jsonify({'success': False, 'error': 'Invalid username'}), 400
    if len(pw) < MIN_PASSWORD_LEN:
        return jsonify({'success': False,
                        'error': f'Password must be at least {MIN_PASSWORD_LEN} characters'}), 400
    cfg = load_config()
    if name in cfg.get('users', {}):
        return jsonify({'success': False, 'error': 'User already exists'}), 409
    cfg.setdefault('users', {})[name] = {'password': generate_password_hash(pw),
                                         'role': role, 'must_change': True}
    save_config(cfg)
    from ..scim import on_user_changed
    on_user_changed(name)
    return jsonify({'success': True, 'role': role})


@bp.route('/api/users/<username>', methods=['DELETE'])
def users_delete(username):
    cfg = load_config()
    users = cfg.get('users', {})
    if username not in users:
        return jsonify({'success': False, 'error': 'No such user'}), 404
    if len(users) == 1:
        return jsonify({'success': False,
                        'error': 'Cannot delete the last account'}), 400
    # Ordinary accounts cannot promote anyone, so removing the last
    # administrator would leave the issuer with no way to register a relying
    # party or add a user ever again — recoverable only by editing auth.json
    # on the host.
    if is_admin(username) and sum(1 for u in users if is_admin(u)) == 1:
        return jsonify({'success': False,
                        'error': 'Cannot delete the last administrator'}), 400
    del users[username]
    save_config(cfg)
    from ..scim import on_user_changed
    on_user_changed(username, removed=True)
    return jsonify({'success': True})
