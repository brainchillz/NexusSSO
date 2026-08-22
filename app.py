#!/usr/bin/env python3
"""Nexus SSO — entrypoint and CLI.

    python app.py                      run the server
    python app.py set-password <user>  set a password (prompts)
    python app.py show-key             print what a relying party needs
    python app.py add-app <id> <url>   register a relying party
    python app.py list-users           list accounts and their roles
    python app.py set-role <user> <role>       admin | user
    python app.py list-passkeys <user> list a user's registered passkeys
    python app.py remove-passkey <user> <id>   remove one

`show-key` is the one an operator uses most: it prints the exact environment
variables to drop into a relying party's config file.
"""

import sys
import getpass

from nexussso import create_app
from nexussso.core import audiences, auth, tls
from nexussso.core.config import (APP_VERSION, BIND, PORT, TLS_ENABLED,
                                  ISSUER_URL)
from nexussso.core.keys import key_id, public_b64


def cli_set_password(args):
    if not args:
        print('usage: app.py set-password <username>')
        return 2
    user = args[0]
    cfg = auth.load_config()
    if user not in cfg.get('users', {}):
        print(f'No such user: {user}')
        return 1
    pw = getpass.getpass('New password: ')
    if len(pw) < auth.MIN_PASSWORD_LEN:
        print(f'Password must be at least {auth.MIN_PASSWORD_LEN} characters')
        return 1
    if pw != getpass.getpass('Repeat: '):
        print('Passwords do not match')
        return 1
    from werkzeug.security import generate_password_hash
    # Rewrite in place. Replacing the record here would silently discard
    # anything else held against the user — their passkeys, for instance.
    rec = cfg['users'][user]
    updated = dict(rec) if isinstance(rec, dict) else {}
    updated['password'] = generate_password_hash(pw)
    updated.pop('must_change', None)
    cfg['users'][user] = updated
    auth.save_config(cfg)
    print(f'Password updated for {user}')
    return 0


def cli_show_key(_args):
    cfg = auth.ensure_bootstrap()
    seed = cfg['signing_seed']
    issuer = ISSUER_URL or f'https://<this-host>:{PORT}'
    print('Relying-party configuration — put these in the app\'s env file:')
    print()
    print(f'  <PREFIX>_SSO_ISSUER={issuer}')
    print(f'  <PREFIX>_SSO_PUBKEY={public_b64(seed)}')
    print(f'  <PREFIX>_SSO_KID={key_id(seed)}')
    print('  <PREFIX>_SSO_AUDIENCE=<the id you registered for that app>')
    print()
    print('e.g. for Nexus Dashboard, /etc/nexus-dashboard.env:')
    print(f'  DASHBOARD_SSO_ISSUER={issuer}')
    print(f'  DASHBOARD_SSO_PUBKEY={public_b64(seed)}')
    print(f'  DASHBOARD_SSO_KID={key_id(seed)}')
    print('  DASHBOARD_SSO_AUDIENCE=node1')
    return 0


def cli_add_app(args):
    if len(args) < 2:
        print('usage: app.py add-app <id> <callback-url> [name]')
        return 2
    aud_id, callback = args[0], args[1]
    name = args[2] if len(args) > 2 else aud_id
    if not audiences.RE_AUD_ID.match(aud_id):
        print('Id must be lowercase letters, digits and hyphens, starting with a letter')
        return 1
    problem = audiences.validate_callback(callback)
    if problem:
        print(problem)
        return 1
    items = audiences.load()
    if any(a.get('id') == aud_id for a in items):
        print(f'Already registered: {aud_id}')
        return 1
    items.append({'id': aud_id, 'name': name, 'callback': callback,
                  'enabled': True})
    audiences.save(items)
    print(f'Registered {aud_id} -> {callback}')
    return 0


def cli_set_role(args):
    """The recovery path if the last administrator is ever lost, and the way
    to promote someone without hand-editing auth.json."""
    if len(args) < 2 or args[1] not in (auth.ROLE_ADMIN, auth.ROLE_USER):
        print(f'usage: app.py set-role <username> <{auth.ROLE_ADMIN}|{auth.ROLE_USER}>')
        return 2
    user, role = args[0], args[1]
    cfg = auth.load_config()
    rec = cfg.get('users', {}).get(user)
    if rec is None:
        print(f'No such user: {user}')
        return 1
    if role == auth.ROLE_USER and auth.is_admin(user) and \
            sum(1 for u in cfg['users'] if auth.is_admin(u)) == 1:
        print(f'{user} is the only administrator; promote someone else first')
        return 1
    updated = dict(rec) if isinstance(rec, dict) else {'password': rec}
    updated['role'] = role
    cfg['users'][user] = updated
    auth.save_config(cfg)
    print(f'{user} is now {role}')
    return 0


def cli_list_users(_args):
    users = auth.load_config().get('users', {})
    if not users:
        print('No users')
        return 0
    for name in sorted(users):
        print(f'  {name:<24} {auth.role_of(name)}')
    return 0


def _passkeys():
    """Imported lazily: the webauthn dependency is only needed by the ceremony,
    so `set-password` still works on a host that has not installed it."""
    from nexussso.core import passkeys
    return passkeys


def cli_list_passkeys(args):
    if not args:
        print('usage: app.py list-passkeys <username>')
        return 2
    user = args[0]
    if user not in auth.load_config().get('users', {}):
        print(f'No such user: {user}')
        return 1
    creds = _passkeys().credentials_for(user)
    if not creds:
        print(f'{user} has no passkeys registered')
        return 0
    for c in creds:
        print(f"  {c.get('name') or 'passkey':<24} {c.get('id')}")
    return 0


def cli_remove_passkey(args):
    """The recovery path for a device that is lost, or in a drawer. Removing
    a passkey never touches the password, so an account can always still be
    signed in to."""
    if len(args) < 2:
        print('usage: app.py remove-passkey <username> <credential-id>')
        return 2
    user, cred_id = args[0], args[1]
    if user not in auth.load_config().get('users', {}):
        print(f'No such user: {user}')
        return 1
    pk = _passkeys()
    creds = pk.credentials_for(user)
    remaining = [c for c in creds if c.get('id') != cred_id]
    if len(remaining) == len(creds):
        print(f'No such passkey for {user}: {cred_id}')
        return 1
    pk._save_credentials(user, remaining)
    print(f'Removed passkey from {user} ({len(remaining)} remaining)')
    return 0


COMMANDS = {'set-password': cli_set_password, 'show-key': cli_show_key,
            'add-app': cli_add_app, 'list-passkeys': cli_list_passkeys,
            'remove-passkey': cli_remove_passkey, 'set-role': cli_set_role,
            'list-users': cli_list_users}


def main():
    if len(sys.argv) > 1 and sys.argv[1] in COMMANDS:
        sys.exit(COMMANDS[sys.argv[1]](sys.argv[2:]) or 0)

    app = create_app()
    ssl_context = None
    if TLS_ENABLED:
        pair = tls.ensure_cert()
        if pair:
            ssl_context = pair
        else:
            print('WARNING: openssl unavailable — serving plain HTTP', flush=True)
    scheme = 'https' if ssl_context else 'http'
    print(f'Nexus SSO {APP_VERSION} on {scheme}://{BIND}:{PORT}', flush=True)
    app.run(host=BIND, port=PORT, ssl_context=ssl_context, threaded=True)


if __name__ == '__main__':
    main()
