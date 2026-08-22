"""Passkey (WebAuthn) registration and sign-in.

Additive by design. A passkey is a second way into the same session the
password already produces: `session['user']` ends up set either way, and
everything downstream — `/api/sso/resume`, the assertion, every relying party
— cannot tell which was used. Nothing here changes the assertion format, so
the fleet never learns passkeys exist.

Three rules this module exists to keep:

  * **The relying-party identity comes from configuration, never the
    request.** `config.RP_ID` / `config.RP_ORIGIN` are resolved from
    NEXUSSSO_ISSUER_URL at import time. Deriving them from a Host header
    would defeat WebAuthn's origin binding, which is the whole point.

  * **Passwords stay.** Registering a passkey never removes one. The issuer
    is a single point of failure for browser access to the whole fleet, and
    an authenticator left in a drawer must not be able to lock anyone out.

  * **Turning the feature off must not destroy anything.** This blueprint is
    only registered when NEXUSSSO_PASSKEYS is on; with it off the routes do
    not exist and stored credentials sit untouched in auth.json, ready for
    the operator to turn it back on. Deleting a credential is an explicit
    act, never a side effect of a config change.

Credentials live on the user record beside `password`:

    "admin": {"password": "...", "credentials": [
        {"id": "<b64url>", "public_key": "<b64url>",
         "sign_count": 0, "name": "laptop", "created": 1690000000}]}
"""
import time

from flask import Blueprint, jsonify, request, session
from werkzeug.security import generate_password_hash
from webauthn import (generate_authentication_options,
                      generate_registration_options, options_to_json,
                      verify_authentication_response,
                      verify_registration_response)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
                                      PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement,
                                      UserVerificationRequirement)

from . import auth, invites
from .config import APP_VERSION, RP_ID, RP_ORIGIN

bp = Blueprint('passkeys', __name__)

RP_NAME = 'Nexus SSO'
MAX_CREDENTIALS = 10
MAX_NAME_LEN = 64

# Where the in-flight challenge lives between the options call and the verify
# call. Flask's session cookie is signed, so the browser cannot forge one, and
# scoping it to the session means a challenge minted for one browser is
# useless in another.
_REG_CHALLENGE = 'webauthn_register_challenge'
_AUTH_CHALLENGE = 'webauthn_auth_challenge'
_JOIN_CHALLENGE = 'webauthn_join_challenge'
_JOIN_CODE = 'webauthn_join_code'


# ─── Storage ───────────────────────────────────────────────────────────

def _record(cfg, username):
    """The user's record as a dict. Legacy records are a bare hash string;
    normalising here is what lets a credential be added to one without a
    migration pass."""
    rec = cfg.get('users', {}).get(username)
    if rec is None:
        return None
    return dict(rec) if isinstance(rec, dict) else {'password': rec}


def credentials_for(username):
    rec = _record(auth.load_config(), username)
    if not rec:
        return []
    creds = rec.get('credentials')
    return creds if isinstance(creds, list) else []


def _save_credentials(username, creds):
    cfg = auth.load_config()
    rec = _record(cfg, username)
    if rec is None:
        return False
    rec['credentials'] = creds
    cfg['users'][username] = rec
    auth.save_config(cfg)
    return True


def _find_by_credential_id(cred_id_b64):
    """Which user owns this credential id. Returns (username, credential) or
    (None, None)."""
    for username in auth.load_config().get('users', {}):
        for c in credentials_for(username):
            if c.get('id') == cred_id_b64:
                return username, c
    return None, None


def _public(cred):
    """The half of a credential record that is safe to show a signed-in user."""
    return {'id': cred.get('id'), 'name': cred.get('name') or 'passkey',
            'created': cred.get('created')}


# ─── Registration (requires an existing session) ───────────────────────

@bp.route('/api/passkeys')
def passkeys_list():
    user = auth.current_user()
    return jsonify({'success': True,
                    'passkeys': [_public(c) for c in credentials_for(user)]})


@bp.route('/api/passkeys/register/options', methods=['POST'])
def register_options():
    user = auth.current_user()
    existing = credentials_for(user)
    if len(existing) >= MAX_CREDENTIALS:
        return jsonify({'success': False,
                        'error': f'At most {MAX_CREDENTIALS} passkeys per account'}), 400

    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name=RP_NAME,
        user_name=user,
        user_id=user.encode(),
        user_display_name=user,
        # Discoverable, so signing in needs no username field at all — which
        # is also why the login options endpoint cannot be used to probe
        # whether an account exists.
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED),
        # Stops the same authenticator enrolling twice for one account.
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(c['id']))
            for c in existing if c.get('id')],
    )
    session[_REG_CHALLENGE] = bytes_to_base64url(options.challenge)
    return options_to_json(options), 200, {'Content-Type': 'application/json'}


@bp.route('/api/passkeys/register/verify', methods=['POST'])
def register_verify():
    user = auth.current_user()
    challenge = session.pop(_REG_CHALLENGE, None)
    if not challenge:
        return jsonify({'success': False, 'error': 'No registration in progress'}), 400

    data = request.get_json(silent=True) or {}
    credential = data.get('credential')
    name = (data.get('name') or '').strip()[:MAX_NAME_LEN] or 'passkey'

    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=RP_ID,
            expected_origin=RP_ORIGIN)
    except Exception as e:
        return jsonify({'success': False, 'error': f'Registration failed: {e}'}), 400

    cred_id = bytes_to_base64url(verified.credential_id)
    creds = credentials_for(user)
    if any(c.get('id') == cred_id for c in creds):
        return jsonify({'success': False, 'error': 'That passkey is already registered'}), 409
    if len(creds) >= MAX_CREDENTIALS:
        return jsonify({'success': False,
                        'error': f'At most {MAX_CREDENTIALS} passkeys per account'}), 400

    creds.append({'id': cred_id,
                  'public_key': bytes_to_base64url(verified.credential_public_key),
                  'sign_count': verified.sign_count,
                  'name': name,
                  'created': int(time.time())})
    if not _save_credentials(user, creds):
        return jsonify({'success': False, 'error': 'No such account'}), 404
    return jsonify({'success': True, 'passkey': _public(creds[-1])})


@bp.route('/api/passkeys/<path:cred_id>', methods=['DELETE'])
def passkeys_delete(cred_id):
    user = auth.current_user()
    creds = credentials_for(user)
    remaining = [c for c in creds if c.get('id') != cred_id]
    if len(remaining) == len(creds):
        return jsonify({'success': False, 'error': 'No such passkey'}), 404
    _save_credentials(user, remaining)
    return jsonify({'success': True})


# ─── Sign-in (public) ──────────────────────────────────────────────────

@bp.route('/api/passkeys/login/options', methods=['POST'])
def login_options():
    """Deliberately takes no username and reveals nothing. Credentials are
    discoverable, so the authenticator decides which account it holds; this
    endpoint is a challenge dispenser and nothing more."""
    options = generate_authentication_options(
        rp_id=RP_ID, user_verification=UserVerificationRequirement.PREFERRED)
    session[_AUTH_CHALLENGE] = bytes_to_base64url(options.challenge)
    return options_to_json(options), 200, {'Content-Type': 'application/json'}


@bp.route('/api/passkeys/login/verify', methods=['POST'])
def login_verify():
    ip = request.remote_addr or '?'
    if auth.login_throttled(ip):
        return jsonify({'success': False,
                        'error': 'Too many attempts; try again later'}), 429

    challenge = session.pop(_AUTH_CHALLENGE, None)
    if not challenge:
        return jsonify({'success': False, 'error': 'No sign-in in progress'}), 400

    data = request.get_json(silent=True) or {}
    credential = data.get('credential') or {}
    cred_id = credential.get('id') if isinstance(credential, dict) else None
    if not cred_id:
        auth.note_login_failure(ip)
        return jsonify({'success': False, 'error': 'Invalid credentials'}), 401

    username, stored = _find_by_credential_id(cred_id)
    if not username:
        auth.note_login_failure(ip)
        return jsonify({'success': False, 'error': 'Invalid credentials'}), 401

    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=RP_ID,
            expected_origin=RP_ORIGIN,
            credential_public_key=base64url_to_bytes(stored['public_key']),
            credential_current_sign_count=int(stored.get('sign_count') or 0))
    except Exception:
        auth.note_login_failure(ip)
        return jsonify({'success': False, 'error': 'Invalid credentials'}), 401

    # Record the counter before touching the session, so a cloned authenticator
    # cannot replay an old assertion even if the write below races.
    creds = credentials_for(username)
    for c in creds:
        if c.get('id') == cred_id:
            c['sign_count'] = verified.new_sign_count
    _save_credentials(username, creds)

    auth.clear_login_failures(ip)
    return jsonify(auth.establish_session(username))


# ─── Invitations: an account whose first credential is a passkey ───────
#
# Administration side. Minting is administration; redeeming is not, because
# the person redeeming has no account yet — the code is the credential, the
# same shape /sso/enroll uses for applications.

@bp.route('/api/invites')
def invites_list():
    return jsonify({'success': True, 'invites': invites.list_invites()})


@bp.route('/api/invites', methods=['POST'])
def invites_create():
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    # Fixed here, by the operator. Whoever redeems the code chooses neither
    # their name nor their privileges.
    role = auth.ROLE_ADMIN if data.get('role') == auth.ROLE_ADMIN else auth.ROLE_USER

    if not auth.RE_USERNAME.match(username or ''):
        return jsonify({'success': False, 'error': 'Invalid username'}), 400
    if username in auth.load_config().get('users', {}):
        return jsonify({'success': False,
                        'error': f'{username} already has an account'}), 409

    code, rec = invites.create(username, role, data.get('ttl', invites.DEFAULT_TTL))
    if not code:
        return jsonify({'success': False, 'error': rec}), 400
    return jsonify({'success': True, 'code': code, 'id': rec['id'],
                    'username': rec['username'], 'role': rec['role'],
                    'expires': rec['expires']})


@bp.route('/api/invites/<invite_id>', methods=['DELETE'])
def invites_revoke(invite_id):
    if not invites.revoke(invite_id):
        return jsonify({'success': False, 'error': 'No such invitation'}), 404
    return jsonify({'success': True})


# Redemption side, reachable without a session.

@bp.route('/api/join/begin', methods=['POST'])
def join_begin():
    """Open a redemption. Says who the invitation is for, consumes nothing.

    Separate from the ceremony because the invitee sets a password too, and
    they should see whose account they are setting up before touching an
    authenticator.
    """
    ip = request.remote_addr or '?'
    if auth.login_throttled(ip):
        return jsonify({'success': False,
                        'error': 'Too many attempts; try again later'}), 429

    code = (request.get_json(silent=True) or {}).get('code') or ''
    rec, err = invites.peek(code)
    if err:
        auth.note_login_failure(ip)
        return jsonify({'success': False, 'error': err}), 400

    # Held in the signed session cookie from here on. Every later step reads
    # the code from here rather than from the request, so a ceremony cannot be
    # pointed at an invitation other than the one it was opened for.
    session[_JOIN_CODE] = code
    return jsonify({'success': True, 'username': rec['username'],
                    'role': rec['role'],
                    'min_password_len': auth.MIN_PASSWORD_LEN})


@bp.route('/api/join/options', methods=['POST'])
def join_options():
    """Registration options for an invited person.

    Deliberately consumes nothing: the ceremony can fail, be dismissed, or hit
    an authenticator that already holds a credential, and none of those should
    cost someone their one-time code.
    """
    code = session.get(_JOIN_CODE)
    if not code:
        return jsonify({'success': False, 'error': 'No sign-up in progress'}), 400
    rec, err = invites.peek(code)
    if err:
        return jsonify({'success': False, 'error': err}), 400

    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name=RP_NAME,
        user_name=rec['username'],
        user_id=rec['username'].encode(),
        user_display_name=rec['username'],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED),
    )
    session[_JOIN_CHALLENGE] = bytes_to_base64url(options.challenge)
    return options_to_json(options), 200, {'Content-Type': 'application/json'}


@bp.route('/api/join/verify', methods=['POST'])
def join_verify():
    """Create the account.

    A password is required and a passkey is not, which is the opposite of
    where this started. The reason is devices: a passkey lives on the one that
    made it, and a homelab crowd on Linux desktops mostly has no syncing
    keychain. Without a password, signing in from a second machine would need
    an administrator every time — so the password is what makes this
    self-service, and the passkey is what makes it pleasant.

    The operator still never chooses or transmits it. The invitee sets it
    themselves, over TLS, and nobody else ever sees it.
    """
    ip = request.remote_addr or '?'
    if auth.login_throttled(ip):
        return jsonify({'success': False,
                        'error': 'Too many attempts; try again later'}), 429

    code = session.get(_JOIN_CODE)
    if not code:
        return jsonify({'success': False, 'error': 'No sign-up in progress'}), 400

    data = request.get_json(silent=True) or {}
    password = data.get('password') or ''
    if len(password) < auth.MIN_PASSWORD_LEN:
        return jsonify({'success': False,
                        'error': f'Password must be at least {auth.MIN_PASSWORD_LEN} characters'}), 400

    # `is not None` rather than truthiness: an empty credential is a broken
    # ceremony, and failing loudly beats silently creating a password-only
    # account for someone who thinks they registered a passkey.
    credential = data.get('credential')
    name = (data.get('name') or '').strip()[:MAX_NAME_LEN] or 'passkey'
    verified = None
    if credential is not None:
        challenge = session.get(_JOIN_CHALLENGE)
        if not challenge:
            return jsonify({'success': False,
                            'error': 'No passkey registration in progress'}), 400
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(challenge),
                expected_rp_id=RP_ID,
                expected_origin=RP_ORIGIN)
        except Exception as e:
            auth.note_login_failure(ip)
            return jsonify({'success': False,
                            'error': f'Registration failed: {e}'}), 400

    # Consume only now, once everything that can fail has succeeded, and
    # before the account is written so two redemptions racing each other
    # cannot both create it.
    rec, err = invites.redeem(code)
    if err:
        return jsonify({'success': False, 'error': err}), 400
    session.pop(_JOIN_CHALLENGE, None)
    session.pop(_JOIN_CODE, None)

    cfg = auth.load_config()
    username = rec['username']
    if username in cfg.get('users', {}):
        return jsonify({'success': False,
                        'error': f'{username} already has an account'}), 409

    record = {'password': generate_password_hash(password), 'role': rec['role']}
    if verified:
        record['credentials'] = [
            {'id': bytes_to_base64url(verified.credential_id),
             'public_key': bytes_to_base64url(verified.credential_public_key),
             'sign_count': verified.sign_count,
             'name': name,
             'created': int(time.time())}]
    cfg.setdefault('users', {})[username] = record
    auth.save_config(cfg)

    auth.clear_login_failures(ip)
    return jsonify(auth.establish_session(username))
