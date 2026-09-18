"""SCIM 2.0 push — this issuer as the provisioning CLIENT.

vCenter's identity federation (the Okta/Entra/Ping shape) expects the
identity provider to PUSH users and groups into vCenter's SCIM endpoint with
a bearer token vCenter mints; only provisioned users can be granted roles
and only they can sign in. This module does that push for any audience with
a `scim` block:

    aud['scim'] = {'base_url': 'https://vc/usergroup/t/CUSTOMER/scim/v2',
                   'token': '<bearer from vCenter>', 'verify': False}

Every user here becomes a SCIM user (userName = <user>@<domain> when
NEXUSSSO_OIDC_EMAIL_DOMAIN is set, else the bare username; externalId = the
username, which is also the OIDC `sub`), and the two roles become two groups.
Best-effort and idempotent: look up, then create or update; a failed push is
logged and retried by the next sync, never raised into the caller.
"""
import ssl
import json
import threading
import urllib.error
import urllib.request

from flask import Blueprint, jsonify, request

from .core import audiences
from .core.auth import _users, role_of, ROLE_ADMIN
from . import oidc

bp = Blueprint('scim', __name__)

TIMEOUT = 10
SCHEMA_USER = 'urn:ietf:params:scim:schemas:core:2.0:User'
SCHEMA_GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group'
SCHEMA_PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp'


def _ctx(verify):
    return ssl.create_default_context() if verify else ssl._create_unverified_context()


def _req(cfg, method, path, body=None):
    url = cfg['base_url'].rstrip('/') + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={'Authorization': 'Bearer ' + cfg['token'],
                                          'Accept': 'application/scim+json, application/json',
                                          **({'Content-Type': 'application/scim+json'} if data else {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=_ctx(cfg.get('verify'))) as r:
            text = r.read().decode('utf-8', errors='replace')
            return r.status, (json.loads(text) if text.strip() else {})
    except urllib.error.HTTPError as e:
        text = e.read().decode('utf-8', errors='replace')
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, {'detail': text[:300]}


def user_name(username):
    return '%s@%s' % (username, oidc.EMAIL_DOMAIN) if oidc.EMAIL_DOMAIN else username


def user_body(username):
    body = {'schemas': [SCHEMA_USER], 'userName': user_name(username), 'externalId': username,
            'name': {'givenName': username, 'familyName': username}, 'displayName': username,
            'active': True}
    if oidc.EMAIL_DOMAIN:
        body['emails'] = [{'value': user_name(username), 'primary': True, 'type': 'work'}]
    return body


def _find(cfg, kind, attr, value):
    q = '%s eq "%s"' % (attr, value.replace('"', ''))
    status, d = _req(cfg, 'GET', '/%s?filter=%s' % (kind, urllib.request.quote(q, safe='')))
    if status != 200:
        return None
    res = d.get('Resources') or []
    return res[0] if res else None


def push_user(cfg, username):
    """Create or update one user. Returns (ok, detail)."""
    body = user_body(username)
    existing = _find(cfg, 'Users', 'userName', body['userName']) or _find(cfg, 'Users', 'externalId', username)
    if existing and existing.get('id'):
        status, d = _req(cfg, 'PUT', '/Users/%s' % existing['id'], {**body, 'id': existing['id']})
    else:
        status, d = _req(cfg, 'POST', '/Users', body)
    ok = status in (200, 201)
    return ok, ('%s %s' % ('updated' if existing else 'created', body['userName']) if ok
                else 'HTTP %s %s' % (status, (d.get('detail') or d)))


def remove_user(cfg, username):
    body = user_body(username)
    existing = _find(cfg, 'Users', 'userName', body['userName']) or _find(cfg, 'Users', 'externalId', username)
    if not existing or not existing.get('id'):
        return True, 'absent'
    status, d = _req(cfg, 'DELETE', '/Users/%s' % existing['id'])
    return status in (200, 204), 'deleted' if status in (200, 204) else 'HTTP %s' % status


def push_group(cfg, name, member_ids):
    body = {'schemas': [SCHEMA_GROUP], 'displayName': name,
            'members': [{'value': m} for m in member_ids]}
    existing = _find(cfg, 'Groups', 'displayName', name)
    if existing and existing.get('id'):
        status, d = _req(cfg, 'PUT', '/Groups/%s' % existing['id'], {**body, 'id': existing['id']})
    else:
        status, d = _req(cfg, 'POST', '/Groups', body)
    ok = status in (200, 201)
    return ok, ('%s %s' % ('updated' if existing else 'created', name) if ok
                else 'HTTP %s %s' % (status, (d.get('detail') or d)))


def sync_all(cfg):
    """Every issuer user and both role groups. Returns a summary dict."""
    out = {'users': {}, 'groups': {}, 'ok': True}
    ids = {}
    for u in sorted(_users()):
        ok, detail = push_user(cfg, u)
        out['users'][u] = detail
        out['ok'] &= ok
        rec = _find(cfg, 'Users', 'userName', user_name(u))
        if rec and rec.get('id'):
            ids[u] = rec['id']
    admins = [ids[u] for u in ids if role_of(u) == ROLE_ADMIN]
    users = [ids[u] for u in ids if role_of(u) != ROLE_ADMIN]
    for name, members in ((oidc.GROUP_ADMIN, admins), (oidc.GROUP_USER, users)):
        ok, detail = push_group(cfg, name, members)
        out['groups'][name] = detail
        out['ok'] &= ok
    return out


def targets():
    return [a for a in audiences.load() if (a.get('scim') or {}).get('base_url')
            and (a.get('scim') or {}).get('token')]


def on_user_changed(username, removed=False):
    """Hook from the user routes: push one change to every SCIM target in a
    background thread. Never blocks or fails the request."""
    def run():
        for a in targets():
            try:
                if removed:
                    remove_user(a['scim'], username)
                else:
                    push_user(a['scim'], username)
                sync_groups(a['scim'])
            except Exception as e:
                print('scim push to %s failed: %s' % (a.get('id'), e), flush=True)
    if targets():
        threading.Thread(target=run, daemon=True).start()


def sync_groups(cfg):
    ids = {}
    for u in _users():
        rec = _find(cfg, 'Users', 'userName', user_name(u))
        if rec and rec.get('id'):
            ids[u] = rec['id']
    push_group(cfg, oidc.GROUP_ADMIN, [ids[u] for u in ids if role_of(u) == ROLE_ADMIN])
    push_group(cfg, oidc.GROUP_USER, [ids[u] for u in ids if role_of(u) != ROLE_ADMIN])


def public_scim(aud):
    s = aud.get('scim') or {}
    return {'base_url': s.get('base_url') or '', 'has_token': bool(s.get('token')),
            'verify': bool(s.get('verify')), 'last_sync': s.get('last_sync')}


@bp.route('/api/audiences/<aud_id>/scim', methods=['POST'])
def scim_configure(aud_id):
    data = request.get_json(silent=True) or {}
    items = audiences.load()
    aud = next((a for a in items if a.get('id') == aud_id), None)
    if not aud:
        return jsonify({'success': False, 'error': 'No such application'}), 404
    s = dict(aud.get('scim') or {})
    if 'base_url' in data:
        u = str(data.get('base_url') or '').strip().rstrip('/')
        if u and not u.startswith(('https://', 'http://')):
            return jsonify({'success': False, 'error': 'SCIM base URL must be http(s)'}), 400
        s['base_url'] = u
    if data.get('token'):
        s['token'] = str(data['token']).strip()
    if 'verify' in data:
        s['verify'] = bool(data['verify'])
    if data.get('clear'):
        s = {}
    aud['scim'] = s
    audiences.save(items)
    return jsonify({'success': True, 'scim': public_scim(aud)})


@bp.route('/api/audiences/<aud_id>/scim/sync', methods=['POST'])
def scim_sync(aud_id):
    items = audiences.load()
    aud = next((a for a in items if a.get('id') == aud_id), None)
    if not aud:
        return jsonify({'success': False, 'error': 'No such application'}), 404
    cfg = aud.get('scim') or {}
    if not cfg.get('base_url') or not cfg.get('token'):
        return jsonify({'success': False, 'error': 'SCIM base URL and token are not set'}), 400
    try:
        summary = sync_all(cfg)
    except Exception as e:
        return jsonify({'success': False, 'error': 'SCIM sync failed: %s' % e}), 502
    import time
    aud['scim']['last_sync'] = {'ts': int(time.time()), 'ok': summary['ok']}
    audiences.save(items)
    return jsonify({'success': True, **summary})
