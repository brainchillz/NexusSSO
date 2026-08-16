"""The assertion format — mint and verify.

Shape is JWT-compatible so it reads like something familiar, but the verifier
is written by hand and accepts exactly one algorithm:

    base64url(header) '.' base64url(payload) '.' base64url(signature)

    header  {"alg": "EdDSA", "typ": "nxa", "kid": "<16 hex>"}
    payload {"iss", "sub", "aud", "iat", "exp", "jti"}

Deliberate omissions and refusals, each of which is a known JWT footgun:

  * `alg` is checked against the literal "EdDSA" and nothing else. There is no
    algorithm agility, so "alg": "none" and HMAC-key-confusion cannot happen.
  * No `kid`-directed key lookup. The relying party already knows the one key
    it trusts; `kid` is compared to it, never used to fetch anything.
  * No role, group or permission claims. Authenticate centrally, authorise
    locally — see the design doc. The only identity claim is `sub`.
  * `aud` is mandatory and compared exactly. An assertion minted for one app
    is inert at another.

verify_assertion() below is the reference implementation. The relying-party
copies (nexusdash/core/sso.py and its siblings) reimplement this same check
against ed25519.py, and tests/test_assertion.py pins them to identical
behaviour using real issuer output.
"""
import json
import time
import secrets

from . import ed25519
from .keys import b64u, b64u_decode, key_id, sign

ALG = 'EdDSA'
TYP = 'nxa'
# Tolerance for clock skew between the issuer and a relying party. Fleet nodes
# are not NTP-synchronised by policy, so a small window is realistic; it is
# applied to iat only, never to exp.
CLOCK_SKEW = 30


def mint(seed_b64, issuer, subject, audience, ttl, now=None):
    """Sign a fresh assertion. Returns (token, jti)."""
    now = int(now if now is not None else time.time())
    jti = secrets.token_urlsafe(12)
    header = {'alg': ALG, 'typ': TYP, 'kid': key_id(seed_b64)}
    payload = {'iss': issuer, 'sub': subject, 'aud': audience,
               'iat': now, 'exp': now + int(ttl), 'jti': jti}
    signing_input = (b64u(_compact(header)) + '.' + b64u(_compact(payload))).encode()
    return signing_input.decode() + '.' + b64u(sign(seed_b64, signing_input)), jti


def _compact(obj):
    return json.dumps(obj, separators=(',', ':'), sort_keys=True).encode()


def verify_assertion(token, public_key, issuer, audience, kid=None, now=None,
                     seen=None):
    """Verify and return the payload dict, or None.

    Never raises on malformed input — every rejection path returns None, so a
    caller can hand it whatever arrived in a query string.

    `seen` is an optional set-like used for single-use enforcement: the jti is
    added on success and an already-present jti is refused.
    """
    now = int(now if now is not None else time.time())
    if not token or not isinstance(token, str) or token.count('.') != 2:
        return None
    h_b64, p_b64, s_b64 = token.split('.')
    try:
        header = json.loads(b64u_decode(h_b64))
        payload = json.loads(b64u_decode(p_b64))
        sig = b64u_decode(s_b64)
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    if header.get('alg') != ALG or header.get('typ') != TYP:
        return None
    if kid is not None and header.get('kid') != kid:
        return None

    signing_input = (h_b64 + '.' + p_b64).encode()
    if not ed25519.verify(public_key, signing_input, sig):
        return None

    # Claims are only trusted after the signature checks out.
    if payload.get('iss') != issuer:
        return None
    if payload.get('aud') != audience:
        return None
    exp, iat = payload.get('exp'), payload.get('iat')
    if not isinstance(exp, int) or not isinstance(iat, int):
        return None
    if now >= exp:
        return None
    if iat > now + CLOCK_SKEW:
        return None
    sub = payload.get('sub')
    if not isinstance(sub, str) or not sub:
        return None
    jti = payload.get('jti')
    if seen is not None:
        if not isinstance(jti, str) or not jti or jti in seen:
            return None
        seen.add(jti)
    return payload
