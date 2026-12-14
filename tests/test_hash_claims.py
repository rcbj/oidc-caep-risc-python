# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""at_hash / c_hash / s_hash: the hash for every alg, from iya-sts's table, one test per row."""

import base64
import hashlib
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ed448, mldsa

from oidc_caep_risc import ASYMMETRIC_JWS_ALGS, OidcError, hash_claim, validate_id_token

ACCESS_TOKEN = "ya29.access-token-for-at-hash"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _left(digest: bytes) -> str:
    return _b64(digest[: len(digest) // 2])


def _sha(name):
    return lambda value: hashlib.new(name, value).digest()


SHA256, SHA384, SHA512 = _sha("sha256"), _sha("sha384"), _sha("sha512")

# One entry per row of SPEC.md's addendum.
ROWS = [
    (("RS256", "PS256", "ES256", "HS256", "ES256K"), SHA256),
    (("RS384", "PS384", "ES384", "HS384"), SHA384),
    (("RS512", "PS512", "ES512", "HS512"), SHA512),
    (("EdDSA",), SHA512),
    (("ML-DSA-44",), SHA256),
    (("ML-DSA-65",), SHA384),
    (("ML-DSA-87",), SHA512),
    (("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"), SHA256),
    (("ML-DSA-44-ES256", "ML-DSA-65-ES256"), SHA256),
    (("ML-DSA-65-ES384", "ML-DSA-87-ES384"), SHA384),
    (("ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519"), SHA512),
    (("ML-DSA-87-Ed448",), lambda value: hashlib.shake_256(value).digest(114)),
    (("PS999", "none-of-these"), SHA256),
]


@pytest.mark.parametrize("algs, digest", ROWS, ids=lambda row: row[0] if isinstance(row, tuple) else "")
def test_each_row_of_the_hash_table(algs, digest):
    expected = _left(digest(ACCESS_TOKEN.encode("ascii")))
    for alg in algs:
        assert hash_claim(ACCESS_TOKEN, alg) == expected, alg


def test_the_shake256_row_is_57_octets():
    raw = base64.urlsafe_b64decode(hash_claim(ACCESS_TOKEN, "ML-DSA-87-Ed448") + "==")
    assert len(raw) == 57


def test_every_algorithm_the_client_verifies_is_in_the_table():
    from oidc_caep_risc.id_token import HASH_CLAIM_ALGORITHMS

    missing = [alg for alg in list(ASYMMETRIC_JWS_ALGS) + ["HS256", "HS384", "HS512"] if alg not in HASH_CLAIM_ALGORITHMS]
    assert not missing


def _id_token(alg, key, jwk, at_hash):
    now = int(time.time())
    header = _b64(json.dumps({"typ": "JWT", "alg": alg, "kid": "k1"}).encode())
    payload = _b64(json.dumps({
        "iss": "https://op", "aud": "client", "sub": "u", "iat": now, "exp": now + 60, "at_hash": at_hash,
    }).encode())
    signature = _b64(key.sign(f"{header}.{payload}".encode("ascii")))
    return f"{header}.{payload}.{signature}", [dict(jwk, kid="k1", use="sig")]


def _checks(alg, jwks):
    return {
        "issuer": "https://op", "clientId": "client", "jwks": jwks, "algorithms": [alg],
        "accessToken": ACCESS_TOKEN, "requireAtHash": True, "requireTyp": True,
    }


@pytest.mark.parametrize("alg, make", [
    ("ML-DSA-65", lambda: _mldsa65()),
    ("EdDSA", lambda: _ed448()),
])
def test_an_id_token_at_hash_uses_the_table(alg, make):
    key, jwk = make()
    token, jwks = _id_token(alg, key, jwk, hash_claim(ACCESS_TOKEN, alg))
    assert validate_id_token(token, _checks(alg, jwks))["sub"] == "u"
    # The digits-in-the-name hash (SHA-256 for ML-DSA-65; SHAKE256 for Ed448) is refused.
    wrong = _left(SHA256(ACCESS_TOKEN.encode())) if alg == "ML-DSA-65" else _left(hashlib.shake_256(ACCESS_TOKEN.encode()).digest(114))
    token, jwks = _id_token(alg, key, jwk, wrong)
    with pytest.raises(OidcError, match="at_hash does not match"):
        validate_id_token(token, _checks(alg, jwks))


def _mldsa65():
    key = mldsa.MLDSA65PrivateKey.generate()
    return key, {"kty": "AKP", "alg": "ML-DSA-65", "pub": _b64(key.public_key().public_bytes_raw())}


def _ed448():
    key = ed448.Ed448PrivateKey.generate()
    return key, {"kty": "OKP", "crv": "Ed448", "x": _b64(key.public_key().public_bytes_raw())}
