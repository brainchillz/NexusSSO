"""Core configuration: paths, env helpers, atomic JSON writes.

Adapted from DNSMAQ-MGR core/config.py so the whole suite keeps one shape.
All knobs are NEXUSSSO_* environment variables; the installer and the Docker
image set them, so names and defaults are load-bearing once released.
"""
import os
import json
import tempfile
from datetime import timedelta

APP_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATIC_DIR = os.path.join(APP_DIR, 'static')
TEMPLATES_DIR = os.path.join(APP_DIR, 'templates')

APP_VERSION = '0.1.0'

# All mutable state: auth.json (users + session secret + signing key),
# audiences.json, certs/. Same as APP_DIR on bare metal, a volume in Docker.
DATA_DIR = os.environ.get('NEXUSSSO_DATA_DIR', APP_DIR)
AUTH_FILE = os.environ.get('NEXUSSSO_AUTH_FILE', os.path.join(DATA_DIR, 'auth.json'))
AUDIENCES_FILE = os.environ.get('NEXUSSSO_AUDIENCES_FILE',
                                os.path.join(DATA_DIR, 'audiences.json'))


def env_bool(name, default):
    v = os.environ.get(name)
    if v is None:
        return default
    return v.lower() in ('1', 'true', 'yes', 'on')


TLS_ENABLED = env_bool('NEXUSSSO_TLS', True)
PORT = int(os.environ.get('NEXUSSSO_PORT', 8450 if TLS_ENABLED else 8080))
BIND = os.environ.get('NEXUSSSO_BIND', '0.0.0.0')
TLS_DIR = os.environ.get('NEXUSSSO_TLS_DIR', os.path.join(DATA_DIR, 'certs'))
TLS_CERT = os.environ.get('NEXUSSSO_TLS_CERT', os.path.join(TLS_DIR, 'sso.crt'))
TLS_KEY = os.environ.get('NEXUSSSO_TLS_KEY', os.path.join(TLS_DIR, 'sso.key'))

# Trust X-Forwarded-* from exactly one hop. Only ever set this with BIND on
# loopback behind a reverse proxy — otherwise the headers are spoofable
# (same rule as DASHBOARD_PROXY_FIX).
PROXY_FIX = env_bool('NEXUSSSO_PROXY_FIX', False)

# The issuer's own public URL. It goes into every assertion's `iss` claim and
# has to match what relying parties are configured to expect, so it must be
# the externally reachable URL, not the bind address.
ISSUER_URL = os.environ.get('NEXUSSSO_ISSUER_URL', '').rstrip('/')

# How long a minted assertion is valid. Deliberately tiny: it is used once,
# immediately, to cross one redirect. Anything longer is a replay window.
ASSERTION_TTL = int(os.environ.get('NEXUSSSO_ASSERTION_TTL', 120))

# How long the issuer's OWN browser session lasts — i.e. how long "signed in
# to the homelab" means not being prompted again.
SESSION_HOURS = int(os.environ.get('NEXUSSSO_SESSION_HOURS', 12))

SESSION_COOKIE_CONFIG = dict(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=env_bool('NEXUSSSO_COOKIE_SECURE', TLS_ENABLED),
    SESSION_COOKIE_NAME='nexussso_session',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_HOURS),
)


def ensure_dirs():
    for d in (DATA_DIR, TLS_DIR):
        os.makedirs(d, mode=0o700, exist_ok=True)


def write_json_atomic(path, data, mode=0o600):
    """Serialize into a temp file in the same directory, fsync, then
    os.replace() over the target. A crash mid-write leaves the original
    intact rather than a truncated file."""
    d = os.path.dirname(path) or '.'
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.tmp-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
