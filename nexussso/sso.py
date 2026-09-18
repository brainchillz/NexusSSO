"""The issuing endpoints.

  GET  /sso/authorize?aud=<id>&next=<path>   the single sign-on entry point
  GET  /sso/jwks                             the public key, for relying parties
  GET/POST/DELETE /api/audiences             the relying-party registry (UI)

The authorize flow, and why each step is where it is:

  1. Resolve `aud` against the server-side registry FIRST. An unknown or
     disabled audience is a rendered error, never a redirect — resolving the
     destination before doing anything else is what keeps this from being an
     open redirect.
  2. If the visitor has no issuer session, render the login screen. No 401:
     this is a browser landing here after being bounced from another app, and
     a JSON error would be a dead end.
  3. Only then mint, and only for the resolved audience. The assertion goes to
     the registry's callback URL — never to anything from the query string.
"""
from urllib.parse import urlencode

from flask import (Blueprint, jsonify, request, redirect, send_from_directory,
                   session)

from .core import audiences, enroll
from .core.assertion import mint
from .core.auth import current_user, signing_seed
from .core.config import (ASSERTION_TTL, ISSUER_URL, TEMPLATES_DIR, APP_VERSION)
from .core.keys import key_id, public_b64

bp = Blueprint('sso', __name__)


def issuer_url():
    """The `iss` claim. Configured value wins; otherwise derive it from the
    request so a single-node install works with no configuration at all."""
    if ISSUER_URL:
        return ISSUER_URL
    return request.host_url.rstrip('/')


@bp.route('/sso/authorize')
def sso_authorize():
    aud_id = (request.args.get('aud') or '').strip()
    nxt = audiences.safe_next(request.args.get('next'))

    aud = audiences.get(aud_id)
    if not aud:
        # Deliberately not a redirect and deliberately vague about which of
        # "unknown" or "disabled" applies.
        return jsonify({'success': False,
                        'error': 'Unknown or disabled application'}), 400

    if not current_user():
        # Stash the pending request in the session and show the login page.
        # Kept server-side so the post-login redirect target cannot be
        # influenced by whatever the browser sends back.
        session['pending_sso'] = {'aud': aud_id, 'next': nxt}
        return send_from_directory(TEMPLATES_DIR, 'index.html')

    return redirect(_callback_redirect(aud, nxt), code=302)


def _callback_redirect(aud, nxt):
    token, _jti = mint(signing_seed(), issuer_url(), current_user(),
                       aud['id'], ASSERTION_TTL)
    sep = '&' if '?' in aud['callback'] else '?'
    return aud['callback'] + sep + urlencode({'a': token, 'next': nxt})


@bp.route('/api/sso/resume')
def sso_resume():
    """Called by the login page after a successful sign-in. Returns where to
    go next: back to the pending relying party, or nowhere in particular."""
    pending = session.pop('pending_sso', None)
    if not pending or not current_user():
        return jsonify({'success': True, 'redirect': None})
    if pending.get('kind') == 'oidc':
        from .oidc import client, code_redirect
        aud = client(pending.get('client_id'))
        if not aud or pending.get('redirect_uri') not in (aud['oidc'].get('redirect_uris') or []):
            return jsonify({'success': True, 'redirect': None})
        return jsonify({'success': True, 'redirect': code_redirect(pending, current_user())})
    aud = audiences.get(pending.get('aud'))
    if not aud:
        return jsonify({'success': True, 'redirect': None})
    return jsonify({'success': True,
                    'redirect': _callback_redirect(aud, audiences.safe_next(
                        pending.get('next')))})


@bp.route('/api/enroll-codes')
def enroll_codes_list():
    return jsonify({'success': True, 'codes': enroll.list_codes()})


@bp.route('/api/enroll-codes', methods=['POST'])
def enroll_codes_create():
    """Mint a one-time code for an application to redeem.

    The audience id is fixed HERE, by the operator, not chosen by whatever
    redeems the code — so an application cannot enroll itself under a name
    someone else's assertions are addressed to.
    """
    data = request.get_json(silent=True) or {}
    aud_id = (data.get('audience_id') or '').strip()
    if not audiences.RE_AUD_ID.match(aud_id):
        return jsonify({'success': False,
                        'error': 'Id must be lowercase letters, digits and '
                                 'hyphens, starting with a letter'}), 400
    callback = (data.get('callback') or '').strip()
    if callback:
        problem = audiences.validate_callback(callback)
        if problem:
            return jsonify({'success': False, 'error': problem}), 400
    code, rec = enroll.create(aud_id, (data.get('name') or '').strip(),
                              callback, data.get('ttl', enroll.DEFAULT_TTL))
    if code is None:
        return jsonify({'success': False, 'error': rec}), 400
    # The secret appears here and nowhere else — only its hash is stored.
    return jsonify({'success': True, 'code': code, 'id': rec['id'],
                    'audience_id': rec['audience_id'],
                    'expires': rec['expires'],
                    'expires_in': rec['expires'] - rec['created']})


@bp.route('/api/enroll-codes/<code_id>', methods=['DELETE'])
def enroll_codes_revoke(code_id):
    if not enroll.revoke(code_id):
        return jsonify({'success': False, 'error': 'No such code'}), 404
    return jsonify({'success': True})


@bp.route('/sso/enroll', methods=['POST'])
def sso_enroll():
    """Redeem an enrollment code. Public by necessity — the application
    calling this has no issuer session; the code IS the credential.

    Returns everything the application needs to start verifying: the issuer
    URL, the public key, its key id and the audience it was registered under.
    Nothing secret crosses this boundary — the response is the same public
    material /sso/jwks already serves, plus the audience name.
    """
    data = request.get_json(silent=True) or {}
    # Coerced with str(), not just `or ''` — a JSON number reaches here as an
    # int and .strip() would raise before any of the checks below run.
    code = str(data.get('code') or '').strip()
    callback = str(data.get('callback') or '').strip()

    rec, e = enroll.redeem(code)
    if e:
        return jsonify({'success': False, 'error': e}), 403

    # A callback pinned at code creation wins; otherwise the enrolling app
    # supplies its own, which the operator then sees in the applications list.
    callback = rec.get('callback') or callback
    problem = audiences.validate_callback(callback)
    if problem:
        return jsonify({'success': False, 'error': problem}), 400

    items = audiences.load()
    existing = next((a for a in items if a.get('id') == rec['audience_id']), None)
    if existing:
        existing['callback'] = callback
        existing['enabled'] = True
        existing['name'] = existing.get('name') or rec.get('name') or rec['audience_id']
    else:
        items.append({'id': rec['audience_id'],
                      'name': rec.get('name') or rec['audience_id'],
                      'callback': callback, 'enabled': True})
    audiences.save(items)

    seed = signing_seed()
    return jsonify({'success': True, 'issuer': issuer_url(),
                    'key': public_b64(seed), 'kid': key_id(seed),
                    'audience': rec['audience_id']})


@bp.route('/sso/jwks')
def sso_jwks():
    """The public half. Served without authentication on purpose — a relying
    party fetches this once at install time to copy the key out, and nothing
    here is secret."""
    seed = signing_seed()
    if not seed:
        return jsonify({'success': False, 'error': 'No signing key'}), 503
    return jsonify({'alg': 'EdDSA', 'typ': 'nxa',
                    'kid': key_id(seed), 'key': public_b64(seed),
                    'issuer': issuer_url(), 'version': APP_VERSION})


# ─── Registry management (session-gated by require_login) ──────────────

@bp.route('/api/audiences')
def audiences_list():
    # Secrets never leave: the OIDC client secret and the SCIM bearer token
    # are reduced to booleans.
    from .oidc import public_oidc
    from .scim import public_scim
    out = []
    for a in audiences.load():
        pub = {k: v for k, v in a.items() if k not in ('oidc', 'scim')}
        if a.get('oidc'):
            pub['oidc'] = public_oidc(a)
        if a.get('scim'):
            pub['scim'] = public_scim(a)
        out.append(pub)
    return jsonify({'success': True, 'audiences': out})


@bp.route('/api/audiences', methods=['POST'])
def audiences_create():
    data = request.get_json(silent=True) or {}
    aud_id = (data.get('id') or '').strip()
    name = (data.get('name') or '').strip() or aud_id
    callback = (data.get('callback') or '').strip()

    if not audiences.RE_AUD_ID.match(aud_id):
        return jsonify({'success': False,
                        'error': 'Id must be lowercase letters, digits and '
                                 'hyphens, starting with a letter'}), 400
    problem = audiences.validate_callback(callback)
    if problem:
        return jsonify({'success': False, 'error': problem}), 400

    items = audiences.load()
    if any(a.get('id') == aud_id for a in items):
        return jsonify({'success': False, 'error': 'That id is already registered'}), 409
    items.append({'id': aud_id, 'name': name, 'callback': callback,
                  'enabled': True})
    audiences.save(items)
    return jsonify({'success': True})


@bp.route('/api/audiences/<aud_id>', methods=['POST'])
def audiences_update(aud_id):
    data = request.get_json(silent=True) or {}
    items = audiences.load()
    for a in items:
        if a.get('id') != aud_id:
            continue
        if 'enabled' in data:
            a['enabled'] = bool(data['enabled'])
        if 'name' in data:
            a['name'] = (data.get('name') or '').strip() or aud_id
        if 'callback' in data:
            callback = (data.get('callback') or '').strip()
            problem = audiences.validate_callback(callback)
            if problem:
                return jsonify({'success': False, 'error': problem}), 400
            a['callback'] = callback
        # Launcher presentation: group, icon, tagline, controller host, hidden,
        # launch URL. Validated by the launcher module; empty clears a pin.
        from .launcher import validate_tile_fields
        delta, problem = validate_tile_fields(data)
        if problem:
            return jsonify({'success': False, 'error': problem}), 400
        for k, v in delta.items():
            if v in ('', False, None):
                a.pop(k, None)
            else:
                a[k] = v
        audiences.save(items)
        return jsonify({'success': True})
    return jsonify({'success': False, 'error': 'No such application'}), 404


@bp.route('/api/audiences/<aud_id>', methods=['DELETE'])
def audiences_delete(aud_id):
    items = audiences.load()
    remaining = [a for a in items if a.get('id') != aud_id]
    if len(remaining) == len(items):
        return jsonify({'success': False, 'error': 'No such application'}), 404
    audiences.save(remaining)
    return jsonify({'success': True})
