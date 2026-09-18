"""The issuer's RSA key, for the OpenID Connect face only.

The suite's own assertions stay Ed25519 (keys.py). vCenter, Proxmox and
most OIDC clients verify RS256 and nothing else, so the OIDC layer signs
with RSA-2048. Generated on first use, stored PEM-encoded in auth.json
beside the Ed25519 seed (same file, same 0600, same HA sync), and only the
public half ever leaves the process via the JWKS.
"""
import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .keys import b64u

KEY_FIELD = 'oidc_rsa_key'


def generate_pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(encoding=serialization.Encoding.PEM,
                             format=serialization.PrivateFormat.PKCS8,
                             encryption_algorithm=serialization.NoEncryption()).decode()


def _private(pem):
    return serialization.load_pem_private_key(pem.encode(), password=None)


def _int_b64u(n):
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return b64u(raw)


def jwk(pem):
    """The public key as a JWK, with a kid derived from the modulus."""
    pub = _private(pem).public_key().public_numbers()
    return {'kty': 'RSA', 'use': 'sig', 'alg': 'RS256', 'kid': key_id(pem),
            'n': _int_b64u(pub.n), 'e': _int_b64u(pub.e)}


def key_id(pem):
    pub = _private(pem).public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(pub).hexdigest()[:16]


def sign_rs256(pem, message):
    return _private(pem).sign(message, padding.PKCS1v15(), hashes.SHA256())


def verify_rs256(pem_or_jwk, message, signature):
    """Used by tests (and by nothing else in the issuer): verify with the
    public half so the tests prove the JWKS actually validates the tokens."""
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
    from .keys import b64u_decode
    if isinstance(pem_or_jwk, dict):
        n = int.from_bytes(b64u_decode(pem_or_jwk['n']), 'big')
        e = int.from_bytes(b64u_decode(pem_or_jwk['e']), 'big')
        pub = RSAPublicNumbers(e, n).public_key()
    else:
        pub = _private(pem_or_jwk).public_key()
    try:
        pub.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False
