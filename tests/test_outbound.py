# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""What the relying party signs and decrypts, against the stub provider and its own verifier.

* DPoP proofs and private_key_jwt client assertions with every algorithm the library offers
  (signer.SIGNING_ALGS, plus EdDSA on Ed448 for assertions), each verified by sigalgs.
* The alg checks: privateKeyAlg / dpopAlg against the key and the provider's advertised lists,
  DPoP Ed448 refused until rcbj/iya-sts#2708, RSA under 2048 refused (#68).
* Encrypted ID tokens and UserInfo JWTs (RSA-OAEP-256, ECDH-ES, ML-KEM-768) opened with
  encryptionKeys, the inner JWS verified; an encrypted but unsigned token refused.

With OUTBOUND_ARTIFACTS=<dir>, every DPoP proof and client assertion is also written there in
the input format of sig-interop-vectors/outbound/tools/sts-verify.mjs.
"""

import base64
import json
import os
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, rsa, x25519

from oidc_caep_risc import OidcError, RelyingParty, resolve_config
from oidc_caep_risc.cli import main as cli_main
from oidc_caep_risc.client_auth import apply_client_auth
from oidc_caep_risc.dpop import DPoPKey, load_dpop_key
from oidc_caep_risc.jwe import generate_key, public_jwk
from oidc_caep_risc.keys import load_private_key
from oidc_caep_risc.sigalgs import jws_key
from oidc_caep_risc.signer import PQ_ALGS, SIGNING_ALGS, generate_signer, load_signer, private_pem

import jwe_encrypt
import test_rp
from test_rp import CLIENT, _sign_in, _start_provider

ISSUER = "https://as.example.test"
TOKEN = f"{ISSUER}/oauth2/token"


def _b64json(part):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _sig(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _write(name, artifact):
    out = os.environ.get("OUTBOUND_ARTIFACTS")
    if out:
        Path(out).mkdir(parents=True, exist_ok=True)
        (Path(out) / f"{name}.json").write_text(json.dumps(artifact, indent=1))


def _verify(token, jwk):
    head, body, sig = token.split(".")
    alg = _b64json(head)["alg"]
    assert jws_key(jwk, alg).verify(f"{head}.{body}".encode(), _sig(sig)), alg
    return _b64json(head), _b64json(body)


def _es256k(artifact):
    if artifact.get("alg") == "ES256K":  # product accepts ES256K only where the realm lists it
        artifact["expect_by_mode"] = {"development": "accepted", "product": "refused"}
        artifact.pop("expect", None)
    return artifact


DPOP_ALGS = list(SIGNING_ALGS)
ASSERTION_CASES = [(alg, alg, lambda alg=alg: generate_signer(alg)) for alg in SIGNING_ALGS] + [
    ("EdDSA-Ed448", "EdDSA", lambda: load_signer(ed448.Ed448PrivateKey.generate())),
]


@pytest.mark.parametrize("alg", DPOP_ALGS)
def test_a_dpop_proof_signs_with_every_offered_algorithm(alg):
    key = DPoPKey(generate_signer(alg))
    assert key.alg == alg
    token = "access-token-1"
    proof = key.proof("POST", TOKEN)
    resource = key.proof("GET", f"{ISSUER}/userinfo?x=1", access_token=token)
    for item in (proof, resource):
        head, body = _verify(item, key.public_jwk)
        assert head["typ"] == "dpop+jwt" and head["alg"] == alg and head["jwk"] == key.public_jwk
        assert not {"d", "priv", "p", "q"} & set(head["jwk"])
    assert _b64json(resource.split(".")[1])["htu"] == f"{ISSUER}/userinfo"
    if alg in PQ_ALGS:
        assert key.public_jwk["kty"] == "AKP" and key.public_jwk["alg"] == alg
    now = _b64json(proof.split(".")[1])["iat"]
    _write(f"dpop--{alg}", _es256k({"kind": "dpop", "alg": alg, "now": now, "proof": proof, "htm": "POST",
                                    "htu": TOKEN, "expect": "accepted",
                                    "description": f"oidc-caep-risc-python DPoP proof, {alg}"}))
    _write(f"dpop--{alg}--ath", _es256k({"kind": "dpop", "alg": alg, "now": now, "proof": resource, "htm": "GET",
                                         "htu": f"{ISSUER}/userinfo", "access_token": token, "expect": "accepted",
                                         "description": f"oidc-caep-risc-python DPoP proof with ath, {alg}"}))


def test_every_offered_algorithm_has_a_signing_case():
    assert set(DPOP_ALGS) == set(SIGNING_ALGS)
    assert {alg for _c, alg, _m in ASSERTION_CASES} == set(SIGNING_ALGS)


def test_dpop_ed448_is_refused_until_iya_sts_2708():
    pem = private_pem(load_signer(ed448.Ed448PrivateKey.generate()))
    with pytest.raises(OidcError, match="rcbj/iya-sts#2708") as caught:
        load_dpop_key(pem)
    assert caught.value.code == "config"
    with pytest.raises(OidcError, match="rcbj/iya-sts#2708"):
        DPoPKey(pem)


@pytest.mark.parametrize("case,alg,make", ASSERTION_CASES, ids=[c for c, _a, _m in ASSERTION_CASES])
def test_a_client_assertion_signs_with_every_offered_algorithm(case, alg, make):
    signer = make()
    key = load_private_key(private_pem(signer), alg)
    body, headers = {}, {}
    apply_client_auth({"tokenEndpointAuthMethod": "private_key_jwt", "clientId": "outbound-client"},
                      key, body, headers, ISSUER)
    assertion = body["client_assertion"]
    head, claims = _verify(assertion, signer.public_jwk)
    assert head["alg"] == alg and claims["iss"] == claims["sub"] == "outbound-client" and claims["aud"] == ISSUER
    public = dict(signer.public_jwk, kid=f"client-{case.lower()}", use="sig")
    _write(f"client-assertion--{case}", _es256k({
        "kind": "client_assertion", "alg": alg, "now": claims["iat"], "assertion": assertion,
        "client_id": "outbound-client", "client_jwks": {"keys": [public]}, "audiences": [ISSUER, TOKEN],
        "expect": "accepted", "description": f"oidc-caep-risc-python private_key_jwt assertion, {case}"}))


# --- the checks around the keys -----------------------------------------------------------

def _pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def test_an_rsa_private_key_under_2048_bits_is_refused():
    with pytest.raises(OidcError, match="1024 bits") as caught:
        load_private_key(_pem(rsa.generate_private_key(65537, 1024)), "RS256")
    assert caught.value.code == "config"


def test_the_curve_comes_from_the_oid_and_other_curves_are_refused():
    assert load_private_key(_pem(ec.generate_private_key(ec.SECP256K1()))).alg == "ES256K"
    with pytest.raises(OidcError, match="ES256K"):
        load_private_key(_pem(ec.generate_private_key(ec.SECP256K1())), "ES256")
    for curve in (ec.BrainpoolP256R1(), ec.SECP224R1()):
        with pytest.raises(OidcError, match="has no JWS algorithm"):
            load_private_key(_pem(ec.generate_private_key(curve)))
    with pytest.raises(OidcError, match="key-agreement"):
        load_private_key(_pem(x25519.X25519PrivateKey.generate()))


def test_ed25519_as_private_key_alg_signs_eddsa():
    signer = generate_signer("EdDSA")
    key = load_private_key(private_pem(signer), "Ed25519")
    body = {}
    apply_client_auth({"tokenEndpointAuthMethod": "private_key_jwt", "clientId": "c", "privateKeyAlg": "Ed25519"},
                      key, body, {}, ISSUER)
    assert _b64json(body["client_assertion"].split(".")[0])["alg"] == "EdDSA"


@pytest.fixture(scope="module")
def provider():
    running = _start_provider()
    yield running
    running["close"]()


@pytest.fixture()
def stub(provider):
    saved = {name: provider[name] for name in ("dpop_algs", "encrypt", "userinfo_jwt", "client_jwks", "assertion_algs")}
    provider["assertions"] = []
    yield provider
    provider.update(saved)
    test_rp._DPOP_CHECK_ALGS["algs"] = ("ES256",)


def _config(stub, **over):
    doc = {
        "metadataUrl": f"{stub['url']}/.well-known/openid-configuration",
        "clientId": CLIENT, "clientSecret": test_rp.SECRET, "tokenEndpointAuthMethod": "client_secret_basic",
        "redirectUri": "http://127.0.0.1/callback", "scopes": "openid profile email offline_access",
        "allowInsecure": True, "signals": False,
    }
    doc.update(over)
    return doc


@pytest.mark.parametrize("alg", ["ML-DSA-65", "ML-DSA-44-ES256", "PS384", "ES256K", "SLH-DSA-SHA2-128s"])
def test_signs_in_with_a_post_quantum_or_classical_assertion_and_dpop_key(stub, alg):
    signer = generate_signer(alg)
    dpop = generate_signer("ML-DSA-44")
    stub["client_jwks"] = [signer.public_jwk]
    stub["dpop_algs"] = ["ES256", "ML-DSA-44"]
    test_rp._DPOP_CHECK_ALGS["algs"] = ("ML-DSA-44",)
    rp = RelyingParty.create(_config(stub, tokenEndpointAuthMethod="private_key_jwt", clientSecret=None,
                                     privateKeyPem=json.dumps(signer.private_jwk()), dpopKey=dpop.private_jwk()))
    assert rp.dpop.alg == "ML-DSA-44"
    login = _sign_in(rp)["login"]
    assert login["subject"] == "user-1" and login["token_type"] == "DPoP"
    assert stub["assertions"] and set(stub["assertions"]) == {alg}


def test_private_key_alg_must_be_advertised_and_fit_the_key(stub):
    signer = generate_signer("ML-DSA-65")
    stub["assertion_algs"] = ["RS256", "ES256"]
    with pytest.raises(OidcError, match="does not advertise ML-DSA-65 for client assertions"):
        RelyingParty.create(_config(stub, tokenEndpointAuthMethod="private_key_jwt", clientSecret=None,
                                    privateKeyPem=json.dumps(signer.private_jwk())))
    stub["assertion_algs"] = None
    with pytest.raises(OidcError, match="cannot sign ML-DSA-87"):
        RelyingParty.create(_config(stub, tokenEndpointAuthMethod="private_key_jwt", clientSecret=None,
                                    privateKeyPem=json.dumps(signer.private_jwk()), privateKeyAlg="ML-DSA-87"))
    with pytest.raises(OidcError, match="privateKeyAlg must be one of"):
        RelyingParty.create(_config(stub, tokenEndpointAuthMethod="private_key_jwt", clientSecret=None,
                                    privateKeyPem=json.dumps(signer.private_jwk()), privateKeyAlg="HS256"))


def test_dpop_alg_makes_a_key_of_that_algorithm(stub):
    stub["dpop_algs"] = ["ES256", "ML-DSA-87"]
    rp = RelyingParty.create(_config(stub, dpopAlg="ML-DSA-87"))
    assert rp.dpop.alg == "ML-DSA-87" and rp.dpop.public_jwk["kty"] == "AKP"
    with pytest.raises(OidcError, match="does not advertise SLH-DSA-SHA2-128s for DPoP"):
        RelyingParty.create(_config(stub, dpopAlg="SLH-DSA-SHA2-128s", dpop="always"))


# --- encrypted ID tokens and UserInfo -------------------------------------------------------

@pytest.mark.parametrize("alg", ["RSA-OAEP-256", "ECDH-ES", "ML-KEM-768"])
def test_an_encrypted_id_token_and_userinfo_are_opened_and_verified(stub, alg):
    private = generate_key(alg)
    stub["encrypt"] = lambda token: jwe_encrypt.encrypt(token, public_jwk(private), alg)
    stub["userinfo_jwt"] = True
    rp = RelyingParty.create(_config(stub, encryptionKeys=[private]))
    login = _sign_in(rp)["login"]
    assert login["subject"] == "user-1"
    assert login["id_token"].count(".") == 2  # the signed inner token is what is kept (id_token_hint)
    info = rp.userinfo(login["access_token"], login["subject"])
    assert info["sub"] == "user-1"
    assert rp.encryption_jwks() == {"keys": [public_jwk(private)]}


def test_an_encrypted_but_unsigned_id_token_is_refused(stub):
    private = generate_key("ML-KEM-768")
    stub["encrypt"] = lambda token: jwe_encrypt.encrypt(
        base64.urlsafe_b64decode(token.split(".")[1] + "==").decode(), public_jwk(private), "ML-KEM-768", cty=None)
    rp = RelyingParty.create(_config(stub, encryptionKeys=[private]))
    with pytest.raises(OidcError, match="encrypted but not signed"):
        _sign_in(rp)


def test_an_encrypted_id_token_without_encryption_keys_is_refused(stub):
    private = generate_key("RSA-OAEP-256")
    stub["encrypt"] = lambda token: jwe_encrypt.encrypt(token, public_jwk(private), "RSA-OAEP-256")
    rp = RelyingParty.create(_config(stub))
    with pytest.raises(OidcError, match="no encryptionKeys"):
        _sign_in(rp)
    other = generate_key("RSA-OAEP-256")
    rp = RelyingParty.create(_config(stub, encryptionKeys=[other]))
    with pytest.raises(OidcError, match="the JWE cannot be decrypted"):
        _sign_in(rp)


def test_encryption_keys_from_a_jwks_file_and_the_cli(tmp_path, capsys):
    out = tmp_path / "enc.jwks"
    assert cli_main(["generate-encryption-keys", "--out", str(out), "--alg", "ML-KEM-768", "--alg", "HPKE-10-KE"]) == 0
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    printed = json.loads(capsys.readouterr().out)
    assert [key["alg"] for key in printed["keys"]] == ["ML-KEM-768", "HPKE-10-KE"]
    assert all("priv" not in key and key["use"] == "enc" for key in printed["keys"])
    assert cli_main(["generate-encryption-keys", "--out", str(out)]) == 1  # never overwrites
    doc = {"clientId": "c", "clientSecret": "s" * 64, "redirectUri": "http://127.0.0.1/cb",
           "metadataUrl": "https://as.example.test/.well-known/openid-configuration", "encryptionKeys": "file:enc.jwks"}
    resolved = resolve_config(doc, str(tmp_path))
    assert [key["alg"] for key in resolved["encryptionKeys"]] == ["ML-KEM-768", "HPKE-10-KE"]
    with pytest.raises(OidcError, match="allowCbcJwe must be true or false"):
        resolve_config(dict(doc, allowCbcJwe="yes"), str(tmp_path))
