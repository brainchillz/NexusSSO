"""The relying-party registry.

Every app allowed to receive an assertion is registered here with its callback
URL. This registry is the reason /sso/authorize cannot be turned into an open
redirect: the destination is looked up server-side from the audience id, and
the only thing taken from the request is a relative path.

An audience id doubles as the `aud` claim, so a relying party's configured
NEXUSSSO audience value must match its id here exactly.
"""
import re
from urllib.parse import urlsplit

from .config import AUDIENCES_FILE, write_json_atomic

# Same shape as the plugin-id rule in the dashboard, for the same reason:
# ids end up in URLs, filenames and config keys.
RE_AUD_ID = re.compile(r'^[a-z][a-z0-9-]{1,63}$')


def load():
    import json
    try:
        with open(AUDIENCES_FILE) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []
    out = data.get('audiences', []) if isinstance(data, dict) else []
    return out if isinstance(out, list) else []


def save(items):
    write_json_atomic(AUDIENCES_FILE, {'audiences': items}, 0o600)


def get(aud_id):
    """The enabled audience with this id, or None. A disabled entry resolves
    to None so turning one off is as complete as deleting it."""
    for a in load():
        if a.get('id') == aud_id and a.get('enabled', True):
            return a
    return None


def validate_callback(url):
    """A callback must be an absolute http(s) URL with a host. Returns an
    error string, or None when acceptable."""
    if not url or not isinstance(url, str):
        return 'Callback URL is required'
    parts = urlsplit(url)
    if parts.scheme not in ('http', 'https'):
        return 'Callback URL must be http:// or https://'
    if not parts.netloc:
        return 'Callback URL must include a host'
    if parts.query or parts.fragment:
        return 'Callback URL must not carry a query string or fragment'
    return None


def safe_next(value):
    """Reduce a caller-supplied `next` to a same-site relative path.

    Anything that could send the browser somewhere else collapses to '/'.
    Rejected: absolute URLs, protocol-relative '//evil', backslash variants
    that some browsers normalise to '/', and control characters.
    """
    if not value or not isinstance(value, str):
        return '/'
    if len(value) > 512:
        return '/'
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        return '/'
    value = value.replace('\\', '/')
    if not value.startswith('/') or value.startswith('//'):
        return '/'
    return value
