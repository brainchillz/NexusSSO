"""Assertion mint/verify — the claim checks and the ways a token must fail."""
import json
import time

import pytest

from nexussso.core.assertion import mint, verify_assertion, CLOCK_SKEW
from nexussso.core.keys import b64u, b64u_decode, generate_seed, key_id, public_bytes

ISS = 'https://sso.example.com:8450'
AUD = 'node1'


@pytest.fixture
def kp():
    seed = generate_seed()
    return seed, public_bytes(seed)


def test_round_trip(kp):
    seed, pub = kp
    token, jti = mint(seed, ISS, 'admin', AUD, 120)
    payload = verify_assertion(token, pub, ISS, AUD)
    assert payload['sub'] == 'admin'
    assert payload['aud'] == AUD
    assert payload['iss'] == ISS
    assert payload['jti'] == jti


def test_kid_is_checked_when_supplied(kp):
    seed, pub = kp
    token, _ = mint(seed, ISS, 'admin', AUD, 120)
    assert verify_assertion(token, pub, ISS, AUD, kid=key_id(seed))
    assert verify_assertion(token, pub, ISS, AUD, kid='0' * 16) is None


def test_wrong_audience_refused(kp):
    """The core containment property: an assertion for one app is inert at
    another, even though both trust the same issuer key."""
    seed, pub = kp
    token, _ = mint(seed, ISS, 'admin', AUD, 120)
    assert verify_assertion(token, pub, ISS, 'other-node') is None


def test_wrong_issuer_refused(kp):
    seed, pub = kp
    token, _ = mint(seed, ISS, 'admin', AUD, 120)
    assert verify_assertion(token, pub, 'https://evil.example.com', AUD) is None


def test_wrong_key_refused(kp):
    seed, _pub = kp
    other_pub = public_bytes(generate_seed())
    token, _ = mint(seed, ISS, 'admin', AUD, 120)
    assert verify_assertion(token, other_pub, ISS, AUD) is None


def test_expired_refused(kp):
    seed, pub = kp
    token, _ = mint(seed, ISS, 'admin', AUD, 120, now=time.time() - 300)
    assert verify_assertion(token, pub, ISS, AUD) is None


def test_expiry_boundary_is_exclusive(kp):
    seed, pub = kp
    now = int(time.time())
    token, _ = mint(seed, ISS, 'admin', AUD, 120, now=now)
    assert verify_assertion(token, pub, ISS, AUD, now=now + 119) is not None
    assert verify_assertion(token, pub, ISS, AUD, now=now + 120) is None


def test_future_issued_beyond_skew_refused(kp):
    seed, pub = kp
    now = int(time.time())
    token, _ = mint(seed, ISS, 'admin', AUD, 600, now=now + CLOCK_SKEW + 60)
    assert verify_assertion(token, pub, ISS, AUD, now=now) is None
    # ...but a little skew is tolerated, because fleet clocks drift.
    token, _ = mint(seed, ISS, 'admin', AUD, 600, now=now + 5)
    assert verify_assertion(token, pub, ISS, AUD, now=now) is not None


def test_tampered_payload_refused(kp):
    """Re-encoding a modified payload invalidates the signature — the check
    that stops someone promoting themselves by editing `sub`."""
    seed, pub = kp
    token, _ = mint(seed, ISS, 'admin', AUD, 120)
    h, p, s = token.split('.')
    payload = json.loads(b64u_decode(p))
    payload['sub'] = 'someone-else'
    forged = h + '.' + b64u(json.dumps(payload, separators=(',', ':'),
                                       sort_keys=True).encode()) + '.' + s
    assert verify_assertion(forged, pub, ISS, AUD) is None


def test_alg_none_refused(kp):
    """The classic JWT attack: swap the algorithm and drop the signature."""
    seed, pub = kp
    token, _ = mint(seed, ISS, 'admin', AUD, 120)
    _h, p, _s = token.split('.')
    header = b64u(json.dumps({'alg': 'none', 'typ': 'nxa', 'kid': key_id(seed)},
                             separators=(',', ':'), sort_keys=True).encode())
    assert verify_assertion(header + '.' + p + '.', pub, ISS, AUD) is None
    assert verify_assertion(header + '.' + p + '.' + b64u(b'x' * 64),
                            pub, ISS, AUD) is None


def test_hmac_confusion_refused(kp):
    """Signing HS256-style with the public key as the shared secret must not
    verify — the algorithm is pinned, so this never reaches a hash."""
    import hashlib
    import hmac as hmaclib
    seed, pub = kp
    _t, _ = mint(seed, ISS, 'admin', AUD, 120)
    header = b64u(json.dumps({'alg': 'HS256', 'typ': 'nxa'},
                             separators=(',', ':'), sort_keys=True).encode())
    payload = b64u(json.dumps({'iss': ISS, 'sub': 'admin', 'aud': AUD,
                               'iat': int(time.time()),
                               'exp': int(time.time()) + 120, 'jti': 'x'},
                              separators=(',', ':'), sort_keys=True).encode())
    sig = hmaclib.new(pub, (header + '.' + payload).encode(),
                      hashlib.sha256).digest()
    assert verify_assertion(header + '.' + payload + '.' + b64u(sig),
                            pub, ISS, AUD) is None


def test_single_use_enforced(kp):
    seed, pub = kp
    token, _ = mint(seed, ISS, 'admin', AUD, 120)
    seen = set()
    assert verify_assertion(token, pub, ISS, AUD, seen=seen) is not None
    assert verify_assertion(token, pub, ISS, AUD, seen=seen) is None


def test_garbage_never_raises(kp):
    _seed, pub = kp
    for junk in ('', 'a', 'a.b', 'a.b.c', '...', 'x' * 5000, None, 12345,
                 'not.base64.at-all!!'):
        assert verify_assertion(junk, pub, ISS, AUD) is None
