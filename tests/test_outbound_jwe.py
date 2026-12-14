# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""JWE decryption: every iya-sts vector in tests/fixtures/outbound/jwe, the KMAC256 and HPKE
details, the CBC opt-in, the uniform error, and the guard that every alg and enc the library
decrypts has a passing vector."""

import base64
import json
from pathlib import Path

import pytest

from oidc_caep_risc import jwe
from oidc_caep_risc.id_token import validate_id_token
from oidc_caep_risc.pqkem import MlKemKey, cshake256, kmac256, mlkem_expand

VECTORS = Path(__file__).parent / "fixtures" / "outbound" / "jwe"
FILES = sorted(VECTORS.glob("*.json"))
VALID = [f for f in FILES if "--wrong-key" not in f.name]
WRONG = [f for f in FILES if "--wrong-key" in f.name]


def _load(path):
    return json.loads(path.read_text())


def _b64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@pytest.mark.parametrize("path", VALID, ids=lambda p: p.stem)
def test_every_valid_vector_decrypts(path):
    vector = _load(path)
    cbc = vector.get("enc") in jwe.CBC_ENCS
    header, plaintext = jwe.decrypt(vector["jwe"], [vector["recipient_private_jwk"]], allow_cbc=cbc)
    assert plaintext.decode() == vector["plaintext"]
    assert header["alg"] == vector["alg"]


@pytest.mark.parametrize("path", WRONG, ids=lambda p: p.stem)
def test_every_wrong_key_vector_fails_with_the_uniform_error(path):
    vector = _load(path)
    with pytest.raises(jwe.JweError) as caught:
        jwe.decrypt(vector["jwe"], [vector["recipient_private_jwk"]], allow_cbc=True)
    assert str(caught.value) == jwe.DECRYPT_FAILED


@pytest.mark.parametrize("path", [f for f in VALID if _load(f).get("enc") in jwe.CBC_ENCS], ids=lambda p: p.stem)
def test_cbc_content_is_refused_unless_allowed(path):
    vector = _load(path)
    with pytest.raises(jwe.JweError, match="refused unless CBC is allowed"):
        jwe.decrypt(vector["jwe"], [vector["recipient_private_jwk"]])


def test_a_tampered_token_fails_with_the_same_error_as_a_wrong_key():
    vector = _load(VECTORS / "ML-KEM-768__A256GCM.json")
    head, ek, iv, ct, tag = vector["jwe"].split(".")
    for altered in (f"{head}.{ek}.{iv}.{ct[:-2]}AA.{tag}", f"{head}.{ek}.{iv}.{ct}.{tag[:-2]}AA",
                    f"{head}.{ek}.AAAAAAAAAAAAAAAA.{ct}.{tag}"):
        with pytest.raises(jwe.JweError) as caught:
            jwe.decrypt(altered, [vector["recipient_private_jwk"]])
        assert str(caught.value) == jwe.DECRYPT_FAILED
    cbc = _load(VECTORS / "ML-KEM-768__A128CBC-HS256.json")
    head, ek, iv, ct, tag = cbc["jwe"].split(".")
    with pytest.raises(jwe.JweError) as caught:
        jwe.decrypt(f"{head}.{ek}.{iv}.{ct[:-2]}AA.{tag}", [cbc["recipient_private_jwk"]], allow_cbc=True)
    assert str(caught.value) == jwe.DECRYPT_FAILED


def test_zip_and_unknown_algs_are_refused():
    vector = _load(VECTORS / "ECDH-ES__A256GCM.json")
    header = dict(vector["protected_header"], zip="DEF")
    head = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    with pytest.raises(jwe.JweError, match="zip"):
        jwe.decrypt(head + vector["jwe"][vector["jwe"].index("."):], [vector["recipient_private_jwk"]])
    for alg in ("RSA1_5", "RSA-OAEP", "dir", "A256KW", "PBES2-HS256+A128KW", "HPKE-4-KE", "HPKE-6-KE"):
        header = dict(vector["protected_header"], alg=alg)
        head = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
        with pytest.raises(jwe.JweError, match="not one this client decrypts"):
            jwe.decrypt(head + vector["jwe"][vector["jwe"].index("."):], [vector["recipient_private_jwk"]])


def test_no_fitting_key_is_its_own_error():
    vector = _load(VECTORS / "ML-KEM-768__A256GCM.json")
    other = _load(VECTORS / "ML-KEM-1024__A256GCM.json")["recipient_private_jwk"]
    with pytest.raises(jwe.JweError, match="no decryption key for ML-KEM-768"):
        jwe.decrypt(vector["jwe"], [other])


@pytest.mark.parametrize("path", [f for f in VALID if "intermediate" in _load(f)], ids=lambda p: p.stem)
def test_the_ml_kem_kdf_matches_the_intermediate_values(path):
    vector = _load(path)
    inter = vector["intermediate"]
    alg = vector["alg"]
    key = MlKemKey(jwe.MLKEM_ALGS[alg][0], _b64(vector["recipient_private_jwk"]["priv"]),
                   _b64(vector["recipient_private_jwk"]["pub"]))
    ss = key.decapsulate(_b64(vector["protected_header"]["ek"]))
    assert ss.hex() == inter["kem_shared_secret_hex"]
    algorithm_id = vector["enc"] if jwe.MLKEM_ALGS[alg][1] is None else alg
    length = inter["kmac_output_octets"]
    x = len(algorithm_id).to_bytes(4, "big") + algorithm_id.encode() + (8 * length).to_bytes(4, "big")
    assert x.hex() == inter["kmac_input_x_hex"]
    assert kmac256(ss, x, length).hex() == inter["derived_key_hex"]


def test_kmac256_and_cshake256_match_the_nist_samples():
    # NIST SP 800-185 KMAC samples 4 and 6, cSHAKE256 sample 3.
    key = bytes(range(0x40, 0x60))
    assert kmac256(key, bytes([0, 1, 2, 3]), 64, b"My Tagged Application").hex().upper().startswith("20C570C31346F703C9AC36C61C03CB64")
    assert kmac256(key, bytes(range(200)), 64, b"My Tagged Application").hex().upper().startswith("B58618F71F92E1D56C1B8C55DDD7CD18")
    assert cshake256(bytes([0, 1, 2, 3]), 64, b"", b"Email Signature").hex().upper().startswith("D008828E2B80AC9D2218FFEE1D070C48")


def test_the_ml_kem_512_expansion_reproduces_the_public_key():
    for path in VALID:
        vector = _load(path)
        if vector["alg"] in ("ML-KEM-512", "ML-KEM-512+A128KW", "HPKE-14", "HPKE-14-KE"):
            jwk = vector["recipient_private_jwk"]
            ek, dk = mlkem_expand(_b64(jwk["priv"]), 2, 3)
            assert ek == _b64(jwk["pub"]) and len(dk) == 1632


def test_the_nested_id_token_decrypts_and_its_signature_verifies(monkeypatch):
    vector = _load(VECTORS / "HPKE-10-KE__A256GCM--nested-id-token.json")
    header, plaintext = jwe.decrypt(vector["jwe"], [vector["recipient_private_jwk"]])
    assert header["cty"] == "JWT"
    inner = plaintext.decode()
    payload = json.loads(_b64(inner.split(".")[1]))
    monkeypatch.setattr("oidc_caep_risc.id_token.time.time", lambda: payload["iat"] + 10)
    claims = validate_id_token(inner, {
        "issuer": payload["iss"], "clientId": payload["aud"], "algorithms": ["ML-DSA-65"],
        "jwks": [vector["as_signing_jwk"]], "nonce": payload["nonce"], "requireTyp": True,
    })
    assert claims["sub"] == "user-1"


def test_every_decrypted_alg_and_enc_has_a_passing_vector():
    algs = {_load(f)["alg"] for f in VALID}
    encs = {_load(f)["enc"] for f in VALID if _load(f)["enc"]}
    assert set(jwe.KEY_MANAGEMENT_ALGS) <= algs, set(jwe.KEY_MANAGEMENT_ALGS) - algs
    assert set(jwe.ENCS) <= encs, set(jwe.ENCS) - encs


@pytest.mark.parametrize("alg", jwe.KEY_MANAGEMENT_ALGS)
def test_a_generated_key_loads_and_publishes_no_private_member(alg):
    private = jwe.generate_key(alg)
    key = jwe.DecryptionKey(private)
    assert key.fits(alg) and private["use"] == "enc" and private["alg"] == alg
    public = jwe.public_jwk(private)
    assert not {"d", "p", "q", "dp", "dq", "qi", "priv"} & set(public)
    assert public["kid"] == private["kid"]
