"""One-time enrollment codes.

The problem this solves: an application needs to learn the issuer's public key
and its own audience id, and the issuer needs to learn the application's
callback URL. Doing that by hand means copying three values into a config file
— fine on bare metal, tedious for a container, where it also means editing
`.env` and recreating.

The code is the trust anchor for that exchange. It requires **admin on both
sides**: an operator signs in here to mint one, and signs in at the
application to redeem it. Neither side can enroll unilaterally, which is what
stops an application registering itself.

Codes are single-use, short-lived, and stored only as SHA-256 — same treatment
as the API tokens elsewhere in the suite. A leaked code is worth little: it
can register one application at one callback, and the operator sees the result
in the applications list immediately.
"""
import hashlib
import hmac
import json
import secrets
import time

from .config import DATA_DIR, write_json_atomic

import os

CODES_FILE = os.environ.get('NEXUSSSO_CODES_FILE',
                            os.path.join(DATA_DIR, 'enroll-codes.json'))

CODE_PREFIX = 'nxe_'
DEFAULT_TTL = 900          # 15 minutes
MAX_TTL = 86400
MAX_OUTSTANDING = 32


def _load():
    try:
        with open(CODES_FILE) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []
    items = data.get('codes', []) if isinstance(data, dict) else []
    return items if isinstance(items, list) else []


def _save(items):
    write_json_atomic(CODES_FILE, {'codes': items}, 0o600)


def _hash(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def _prune(items, now):
    """Drop expired and spent codes. Called on every read, so the file cannot
    grow without bound and an expired code leaves no trace."""
    return [c for c in items
            if not c.get('used') and int(c.get('expires', 0)) > now]


def list_codes(now=None):
    """Outstanding codes, without the secrets — those exist only in the
    response to the call that created them."""
    now = int(now if now is not None else time.time())
    items = _prune(_load(), now)
    return [{'id': c['id'], 'audience_id': c['audience_id'],
             'name': c.get('name', ''), 'expires': c['expires'],
             'expires_in': c['expires'] - now,
             'callback': c.get('callback', '')} for c in items]


def create(audience_id, name='', callback='', ttl=DEFAULT_TTL, now=None):
    """Mint a code. Returns (code, record) or (None, error)."""
    now = int(now if now is not None else time.time())
    try:
        ttl = int(ttl)
    except (TypeError, ValueError):
        return None, 'Invalid lifetime'
    if ttl < 60 or ttl > MAX_TTL:
        return None, 'Lifetime must be between 60 and %d seconds' % MAX_TTL

    items = _prune(_load(), now)
    if len(items) >= MAX_OUTSTANDING:
        return None, 'Too many outstanding codes; revoke some first'

    secret = CODE_PREFIX + secrets.token_urlsafe(24)
    rec = {'id': secrets.token_hex(6), 'hash': _hash(secret),
           'audience_id': audience_id, 'name': name or audience_id,
           'callback': callback, 'created': now, 'expires': now + ttl,
           'used': False}
    items.append(rec)
    _save(items)
    return secret, rec


def revoke(code_id):
    items = _load()
    remaining = [c for c in items if c.get('id') != code_id]
    if len(remaining) == len(items):
        return False
    _save(remaining)
    return True


def redeem(secret, now=None):
    """Consume a code. Returns (record, None) or (None, error).

    The code is marked used before the caller acts on it, so a redeem that
    races with itself cannot register twice.
    """
    now = int(now if now is not None else time.time())
    if not secret or not isinstance(secret, str) or not secret.startswith(CODE_PREFIX):
        return None, 'Invalid enrollment code'
    h = _hash(secret)
    items = _load()
    for c in items:
        # Constant-time compare, same as the API-token path elsewhere.
        if not hmac.compare_digest(c.get('hash', ''), h):
            continue
        if c.get('used'):
            return None, 'That enrollment code has already been used'
        if int(c.get('expires', 0)) <= now:
            return None, 'That enrollment code has expired'
        c['used'] = True
        c['used_at'] = now
        _save(items)
        return c, None
    return None, 'Invalid enrollment code'
