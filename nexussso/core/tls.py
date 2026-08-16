"""Self-signed certificate generation, via the openssl CLI.

Same approach as Nexus Dashboard core/tls.py: openssl only ever touches this
app's own certs dir, runs with no sudo, and takes an argument list (never a
shell string). Replace the generated pair with a real certificate — for the
homelab that means the wildcard, which matters here more than elsewhere: the
SSO flow bounces a browser through this origin, so a certificate warning on
the issuer is a warning on every sign-in.
"""
import os
import socket
import subprocess

from .config import TLS_CERT, TLS_KEY, TLS_DIR


def ensure_cert():
    """Generate a self-signed pair if none exists. Returns (cert, key) or None
    when openssl is unavailable — the caller then serves plain HTTP."""
    if os.path.exists(TLS_CERT) and os.path.exists(TLS_KEY):
        return TLS_CERT, TLS_KEY
    os.makedirs(TLS_DIR, mode=0o700, exist_ok=True)
    fqdn = socket.getfqdn() or 'nexus-sso'
    try:
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', TLS_KEY, '-out', TLS_CERT, '-days', '3650',
             '-subj', f'/CN={fqdn}',
             '-addext', f'subjectAltName=DNS:{fqdn},DNS:localhost,IP:127.0.0.1'],
            check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    os.chmod(TLS_KEY, 0o600)
    os.chmod(TLS_CERT, 0o644)
    return TLS_CERT, TLS_KEY
