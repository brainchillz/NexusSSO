"""The issuer's Ed25519 signing key.

Signing is the one operation in the suite that touches secret key material, so
it uses the real `cryptography` package rather than the hand-rolled verifier in
ed25519.py. That asymmetry is deliberate and is the whole reason the split
exists: this is one standalone service where a dependency costs nothing, while
the relying parties — twelve dashboard nodes among them — stay dependency-free
and only ever verify.

The private seed lives in auth.json (mode 0600) beside the session secret,
generated on first run exactly like `secret_key` is. Only the PUBLIC key ever
leaves the process, via /sso/jwks.
"""
import base64
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def b64u(raw):
    """Unpadded base64url, the encoding used throughout the assertion format."""
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


def b64u_decode(s):
    if isinstance(s, str):
        s = s.encode()
    return base64.urlsafe_b64decode(s + b'=' * (-len(s) % 4))


def generate_seed():
    """A fresh 32-byte Ed25519 seed, base64url-encoded for JSON storage."""
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(encoding=serialization.Encoding.Raw,
                            format=serialization.PrivateFormat.Raw,
                            encryption_algorithm=serialization.NoEncryption())
    return b64u(raw)


def _private(seed_b64):
    return Ed25519PrivateKey.from_private_bytes(b64u_decode(seed_b64))


def public_bytes(seed_b64):
    return _private(seed_b64).public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)


def public_b64(seed_b64):
    """The public key as relying parties configure it (NEXUSSSO pubkey value)."""
    return b64u(public_bytes(seed_b64))


def key_id(seed_b64):
    """Short stable identifier for this keypair, carried in the assertion
    header so a relying party can tell 'wrong key' from 'bad signature' — and
    so a future key rotation is expressible."""
    return hashlib.sha256(public_bytes(seed_b64)).hexdigest()[:16]


def sign(seed_b64, message):
    return _private(seed_b64).sign(message)
