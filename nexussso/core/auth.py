"""Users, session login and the app-wide guard.

Adapted from Nexus Dashboard core/auth.py so an operator sees the same
behaviour they already know — same PBKDF2 hashes, same per-IP throttle, same
timing equalisation for unknown users, same auth.json layout.

Two deliberate simplifications, because this app issues identity rather than
managing a machine:
  * No API tokens. There is no automation surface worth exposing here; the one
    thing this service does for machines is publish a public key, which needs
    no credential at all.
  * No RBAC tiers. Everyone who can sign in here is a person the SSO domain
    trusts; per-app authorisation happens at each relying party.
"""
import os
import re
import time
import json
import socket
import secrets
from flask import Blueprint, jsonify, request, session, g
from werkzeug.security import generate_password_hash, check_password_hash

from .config import AUTH_FILE, APP_VERSION, write_json_atomic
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
                    'sso_authorize', 'sso_jwks', 'sso_enroll'}
RBAC_EXEMPT = {'api_logout', 'change_password'}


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


def require_login():
    if _bare_endpoint(request.endpoint) in PUBLIC_ENDPOINTS:
        return None
    user = current_user()
    if not user:
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    g.identity_name = user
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
            'password': generate_password_hash(pw), 'must_change': generated}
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

@bp.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    ip = request.remote_addr or '?'

    cnt, first = _LOGIN_FAILS.get(ip, (0, 0))
    now = time.time()
    if now - first > LOCKOUT_WINDOW:
        cnt, first = 0, now
    if cnt >= LOCKOUT_MAX:
        return jsonify({'success': False,
                        'error': 'Too many attempts; try again later'}), 429

    rec = _users().get(username)
    if rec and check_password_hash(_user_hash(rec), password):
        _LOGIN_FAILS.pop(ip, None)
        # A pending /sso/authorize has to survive the session reset below.
        # Carrying it is safe: the audience is re-resolved against the
        # registry and the path re-sanitised when it is redeemed, so nothing
        # here is trusted on the way out.
        pending = session.get('pending_sso')
        session.clear()          # session fixation: never reuse the pre-login id
        if pending:
            session['pending_sso'] = pending
        session['user'] = username
        session.permanent = True
        return jsonify({'success': True, 'user': username,
                        'must_change': bool(isinstance(rec, dict)
                                            and rec.get('must_change')),
                        'fqdn': socket.getfqdn(), 'version': APP_VERSION})

    # One real hash on both paths, so response time never reveals whether the
    # username exists.
    if not rec:
        check_password_hash(_DUMMY_HASH, password)
    _LOGIN_FAILS[ip] = (cnt + 1, first or now)
    return jsonify({'success': False, 'error': 'Invalid credentials'}), 401


@bp.route('/api/logout', methods=['POST'])
def api_logout():
    session.clear()
    return jsonify({'success': True})


@bp.route('/api/me')
def api_me():
    user = current_user()
    if not user:
        return jsonify({'authenticated': False}), 401
    rec = _users().get(user)
    return jsonify({'authenticated': True, 'user': user,
                    'must_change': bool(isinstance(rec, dict)
                                        and rec.get('must_change')),
                    'fqdn': socket.getfqdn(), 'version': APP_VERSION})


@bp.route('/api/account/password', methods=['POST'])
def change_password():
    user = current_user()
    data = request.get_json(silent=True) or {}
    new = data.get('new_password') or ''
    cfg = load_config()
    rec = cfg.get('users', {}).get(user)
    if not rec or not check_password_hash(_user_hash(rec),
                                          data.get('old_password') or ''):
        return jsonify({'success': False, 'error': 'Current password is incorrect'}), 403
    if len(new) < MIN_PASSWORD_LEN:
        return jsonify({'success': False,
                        'error': f'Password must be at least {MIN_PASSWORD_LEN} characters'}), 400
    cfg['users'][user] = {'password': generate_password_hash(new)}
    save_config(cfg)
    return jsonify({'success': True})


@bp.route('/api/users')
def users_list():
    return jsonify({'success': True, 'users': sorted(_users().keys())})


@bp.route('/api/users', methods=['POST'])
def users_create():
    data = request.get_json(silent=True) or {}
    name = (data.get('username') or '').strip()
    pw = data.get('password') or ''
    if not RE_USERNAME.match(name or ''):
        return jsonify({'success': False, 'error': 'Invalid username'}), 400
    if len(pw) < MIN_PASSWORD_LEN:
        return jsonify({'success': False,
                        'error': f'Password must be at least {MIN_PASSWORD_LEN} characters'}), 400
    cfg = load_config()
    if name in cfg.get('users', {}):
        return jsonify({'success': False, 'error': 'User already exists'}), 409
    cfg.setdefault('users', {})[name] = {'password': generate_password_hash(pw)}
    save_config(cfg)
    return jsonify({'success': True})


@bp.route('/api/users/<username>', methods=['DELETE'])
def users_delete(username):
    cfg = load_config()
    users = cfg.get('users', {})
    if username not in users:
        return jsonify({'success': False, 'error': 'No such user'}), 404
    if len(users) == 1:
        return jsonify({'success': False,
                        'error': 'Cannot delete the last account'}), 400
    del users[username]
    save_config(cfg)
    return jsonify({'success': True})
