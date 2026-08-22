"""One-time invitations for people.

The companion to `enroll.py`, and deliberately its mirror: that one lets an
operator register an *application* without hand-copying config, this one lets
an operator give a *person* an account without ever choosing, sending, or
storing a password for them.

The problem it solves: a passkey can only be registered by someone already
signed in, because the authenticator has to be physically present. So without
this, giving someone passkey access means first giving them a password — the
credential the passkey was supposed to replace, handed over on the least
secure channel available.

The invitation is the trust anchor instead. **The operator fixes the username
and the role at mint time**; the person redeeming it chooses neither. That is
the same rule `enroll.py` follows for audience ids, for the same reason: an
enrollee must not be able to name itself something someone else's trust is
addressed to.

Codes are single-use, short-lived and stored only as SHA-256. A leaked one is
worth one account at the role the operator already decided on, and the
operator sees the result in the people list immediately.
"""
import hashlib
import hmac
import json
import os
import secrets
import time

from .config import DATA_DIR, write_json_atomic

INVITES_FILE = os.environ.get('NEXUSSSO_INVITES_FILE',
                              os.path.join(DATA_DIR, 'invites.json'))

CODE_PREFIX = 'nxu_'
DEFAULT_TTL = 3600         # an hour: long enough to walk to someone's desk
MAX_TTL = 604800           # a week
MAX_OUTSTANDING = 32


def _load():
    try:
        with open(INVITES_FILE) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []
    items = data.get('invites', []) if isinstance(data, dict) else []
    return items if isinstance(items, list) else []


def _save(items):
    write_json_atomic(INVITES_FILE, {'invites': items}, 0o600)


def _hash(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def _prune(items, now):
    return [c for c in items
            if not c.get('used') and int(c.get('expires', 0)) > now]


def list_invites(now=None):
    """Outstanding invitations, without the secrets — those exist only in the
    response to the call that created them."""
    now = int(now if now is not None else time.time())
    items = _prune(_load(), now)
    return [{'id': c['id'], 'username': c['username'], 'role': c['role'],
             'expires': c['expires'], 'expires_in': c['expires'] - now}
            for c in items]


def create(username, role, ttl=DEFAULT_TTL, now=None):
    """Mint an invitation. Returns (code, record) or (None, error)."""
    now = int(now if now is not None else time.time())
    try:
        ttl = int(ttl)
    except (TypeError, ValueError):
        return None, 'Invalid lifetime'
    if ttl < 60 or ttl > MAX_TTL:
        return None, 'Lifetime must be between 60 and %d seconds' % MAX_TTL

    items = _prune(_load(), now)
    if len(items) >= MAX_OUTSTANDING:
        return None, 'Too many outstanding invitations; revoke some first'
    if any(c['username'] == username for c in items):
        return None, f'There is already an outstanding invitation for {username}'

    secret = CODE_PREFIX + secrets.token_urlsafe(24)
    rec = {'id': secrets.token_hex(6), 'hash': _hash(secret),
           'username': username, 'role': role,
           'created': now, 'expires': now + ttl, 'used': False}
    items.append(rec)
    _save(items)
    return secret, rec


def revoke(invite_id):
    items = _load()
    remaining = [c for c in items if c.get('id') != invite_id]
    if len(remaining) == len(items):
        return False
    _save(remaining)
    return True


def _match(secret, now):
    if not secret or not isinstance(secret, str) or not secret.startswith(CODE_PREFIX):
        return None, None, 'Invalid invitation'
    h = _hash(secret)
    items = _load()
    for c in items:
        # Constant-time compare, same as the enrollment-code path.
        if not hmac.compare_digest(c.get('hash', ''), h):
            continue
        if c.get('used'):
            return None, None, 'That invitation has already been used'
        if int(c.get('expires', 0)) <= now:
            return None, None, 'That invitation has expired'
        return c, items, None
    return None, None, 'Invalid invitation'


def peek(secret, now=None):
    """Who an invitation is for, without consuming it.

    Separate from redeem() on purpose: the WebAuthn ceremony needs the
    username before the authenticator is touched, and a person who dismisses
    the platform prompt must not lose their one shot.
    """
    now = int(now if now is not None else time.time())
    rec, _, err = _match(secret, now)
    return (None, err) if err else (rec, None)


def redeem(secret, now=None):
    """Consume an invitation. Returns (record, None) or (None, error).

    Marked used before the caller acts on it, so two redemptions racing each
    other cannot both create the account.
    """
    now = int(now if now is not None else time.time())
    rec, items, err = _match(secret, now)
    if err:
        return None, err
    rec['used'] = True
    rec['used_at'] = now
    _save(items)
    return rec, None
