# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Every JWS algorithm iya-sts signs, from the interop vectors.

Each vector goes through the Security Event Token verifier and through the ID token validator's
signature step. The vectors are SETs, so the ID token's claim checks (exp, sub, typ) are not run.
"""

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from oidc_caep_risc import ASYMMETRIC_JWS_ALGS, OidcError
from oidc_caep_risc.ssf import verify_compact_jws
from oidc_caep_risc.discovery import id_token_algorithms
from oidc_caep_risc.id_token import _signature_ok
from oidc_caep_risc.sigalgs import composite_message
from oidc_caep_risc.ssf.jws import SUPPORTED_JWS_ALGS

VECTORS = Path(__file__).parent / "fixtures" / "sig-interop"
INDEX = json.loads((VECTORS / "index.json").read_text())["vectors"]
JWS = [entry for entry in INDEX if entry["kind"] == "jws"]
HMAC = ("HS256", "HS384", "HS512")


def _load(entry):
    return json.loads((VECTORS / entry["file"]).read_text())


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _secret(vector) -> bytes:
    k = vector["jwks"]["keys"][0]["k"]
    return base64.urlsafe_b64decode(k + "=" * (-len(k) % 4))


def _id_token_signature(vector) -> bool:
    secret = _secret(vector) if vector["alg"] in HMAC else ""
    return _signature_ok(vector["token"], vector["alg"], vector["jwks"]["keys"], secret)


def _by(expect, hmac):
    return [e for e in JWS if e["expect"] == expect and (e["alg"] in HMAC) == hmac]


@pytest.mark.parametrize("entry", _by("valid", False), ids=lambda e: e["file"])
def test_a_valid_vector_verifies_as_a_set(entry):
    vector = _load(entry)
    verified = verify_compact_jws(vector["token"], vector["jwks"]["keys"])
    assert verified["header"]["alg"] == vector["alg"]
    assert verified["payload"] == vector["payload"]


@pytest.mark.parametrize("entry", _by("invalid", False), ids=lambda e: e["file"])
def test_an_invalid_vector_is_refused_as_a_set(entry):
    vector = _load(entry)
    with pytest.raises(OidcError, match="does not verify") as caught:
        verify_compact_jws(vector["token"], vector["jwks"]["keys"])
    assert caught.value.code == "signature"


@pytest.mark.parametrize("entry", [e for e in JWS if e["alg"] in HMAC], ids=lambda e: e["file"])
def test_an_hmac_set_is_refused(entry):
    vector = _load(entry)
    with pytest.raises(OidcError, match="does not verify"):
        verify_compact_jws(vector["token"], vector["jwks"]["keys"])


@pytest.mark.parametrize("entry", [e for e in JWS if e["expect"] == "valid"], ids=lambda e: e["file"])
def test_a_valid_vector_passes_the_id_token_signature_check(entry):
    assert _id_token_signature(_load(entry)) is True


@pytest.mark.parametrize("entry", [e for e in JWS if e["expect"] == "invalid"], ids=lambda e: e["file"])
def test_an_invalid_vector_fails_the_id_token_signature_check(entry):
    assert _id_token_signature(_load(entry)) is False


@pytest.mark.parametrize(
    "entry", [e for e in JWS if e["expect"] == "valid" and "composite" in _load(e)], ids=lambda e: e["file"]
)
def test_the_composite_message_representative_matches(entry):
    vector = _load(entry)
    head, body, _sig = vector["token"].split(".")
    built = composite_message(vector["alg"], f"{head}.{body}".encode("ascii"))
    assert built.hex() == vector["composite"]["message_representative_hex"].lower()


def _ed25519_token():
    """iya-sts never puts the RFC 9864 name Ed25519 on a JWS, so this case is signed here."""
    key = ed25519.Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    header = _b64(json.dumps({"typ": "secevent+jwt", "alg": "Ed25519", "kid": "local-ed25519"}).encode())
    payload = _b64(json.dumps({"jti": "local"}).encode())
    signature = _b64(key.sign(f"{header}.{payload}".encode("ascii")))
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64(raw), "kid": "local-ed25519", "use": "sig"}
    return {"alg": "Ed25519", "token": f"{header}.{payload}.{signature}", "jwks": {"keys": [jwk]}}


def test_ed25519_names_only_an_ed25519_key():
    vector = _ed25519_token()
    assert verify_compact_jws(vector["token"], vector["jwks"]["keys"])["payload"] == {"jti": "local"}
    ed448 = _load({"file": "jws/EdDSA-ed448.json"})
    swapped = [dict(ed448["jwks"]["keys"][0], kid="local-ed25519")]
    with pytest.raises(OidcError, match="no OKP signing key"):
        verify_compact_jws(vector["token"], swapped)


def test_eddsa_takes_the_curve_from_the_key():
    both = _load({"file": "jws/EdDSA-ed25519.json"})["jwks"]["keys"] + _load({"file": "jws/EdDSA-ed448.json"})["jwks"]["keys"]
    for name in ("jws/EdDSA-ed25519.json", "jws/EdDSA-ed448.json"):
        vector = _load({"file": name})
        assert verify_compact_jws(vector["token"], both)["payload"] == vector["payload"]
    ed448 = _load({"file": "jws/EdDSA-ed448.json"})
    lying = [dict(ed448["jwks"]["keys"][0], crv="Ed25519")]
    with pytest.raises(OidcError, match="cannot be read"):
        verify_compact_jws(ed448["token"], lying)


def test_an_akp_key_for_another_algorithm_is_not_used():
    vector = _load({"file": "jws/ML-DSA-65.json"})
    other = [dict(vector["jwks"]["keys"][0], alg="ML-DSA-44")]
    with pytest.raises(OidcError, match="no AKP signing key"):
        verify_compact_jws(vector["token"], other)
    with pytest.raises(OidcError, match="no applicable key"):
        _signature_ok(vector["token"], "ML-DSA-65", other, "")


def test_the_id_token_allow_list_takes_every_algorithm():
    every = list(ASYMMETRIC_JWS_ALGS) + list(HMAC)
    assert id_token_algorithms(every, None, every) == every


def test_every_listed_algorithm_has_a_passing_case():
    set_passing, id_token_passing = set(), set()
    vectors = [_load(e) for e in JWS if e["expect"] == "valid"] + [_ed25519_token()]
    for vector in vectors:
        if vector["alg"] not in HMAC:
            verify_compact_jws(vector["token"], vector["jwks"]["keys"])
            set_passing.add(vector["alg"])
        if _id_token_signature(vector):
            id_token_passing.add(vector["alg"])
    missing = [alg for alg in SUPPORTED_JWS_ALGS if alg not in set_passing]
    assert not missing, f"SET algorithms listed but never verified: {missing}"
    missing = [alg for alg in list(ASYMMETRIC_JWS_ALGS) + list(HMAC) if alg not in id_token_passing]
    assert not missing, f"ID token algorithms listed but never verified: {missing}"
