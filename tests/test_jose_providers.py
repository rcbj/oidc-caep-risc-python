# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The JOSE provider table (jose.JWS_PROVIDERS, jose.JWE_PROVIDERS).

* Every algorithm the library verifies, signs or decrypts has exactly one row, and nothing else
  does.
* Every iya row names what has to happen before it moves to joserfc, and the installed joserfc
  does not already have it: when a joserfc release adds one, this test fails, and the fix is to
  flip the row to standard and run the vectors.
* Every standard row is one the installed joserfc has.
* Verification and decryption with standard and iya algorithms mixed, started together on a
  barrier from many threads, all succeed, and a tampered token still fails in every thread.
"""

import json
import sys
import threading
from pathlib import Path

import pytest

from oidc_caep_risc import jose, jwe
from oidc_caep_risc.sigalgs import JWS_ALGS
from oidc_caep_risc.signer import SIGNING_ALGS
from oidc_caep_risc.ssf import verify_compact_jws

FIXTURES = Path(__file__).parent / "fixtures"
HMAC = ("HS256", "HS384", "HS512")


def test_every_jws_algorithm_has_exactly_one_row():
    assert set(jose.JWS_PROVIDERS) == set(JWS_ALGS) | set(HMAC)
    assert set(SIGNING_ALGS) <= set(jose.JWS_PROVIDERS)


def test_every_jwe_algorithm_and_enc_has_exactly_one_row():
    assert set(jose.JWE_PROVIDERS) == set(jwe.KEY_MANAGEMENT_ALGS) | set(jwe.ENCS)


@pytest.mark.parametrize("table,native", [
    (jose.JWS_PROVIDERS, jose.NATIVE_JWS_ALGS),
    (jose.JWE_PROVIDERS, jose.NATIVE_JWE_ALGS | jose.NATIVE_JWE_ENCS),
], ids=["jws", "jwe"])
def test_iya_rows_name_their_expected_release_and_joserfc_lacks_them(table, native):
    for alg, (provider, expected) in table.items():
        assert provider in (jose.STANDARD, jose.IYA), alg
        if provider == jose.IYA:
            assert expected and "joserfc" in expected, f"{alg} names no expected joserfc release"
            assert alg not in native, f"joserfc now has {alg}: flip its row to standard and run the vectors"
        else:
            assert expected is None, alg
            assert alg in native, f"{alg} is a standard row and joserfc does not have it"


def test_the_iya_jws_rows_are_registered_with_joserfc_once():
    from joserfc.jws import JWSRegistry

    for alg, (provider, _why) in jose.JWS_PROVIDERS.items():
        if provider == jose.IYA:
            assert JWSRegistry.algorithms[alg].name == alg
            assert alg not in JWSRegistry.recommended
    before = dict(JWSRegistry.algorithms)
    jose._register_once()
    assert JWSRegistry.algorithms == before


def test_the_allow_list_is_the_one_alg():
    vector = json.loads((FIXTURES / "sig-interop" / "jws" / "ML-DSA-65.json").read_text())
    from oidc_caep_risc.sigalgs import jws_key

    key = jws_key(vector["jwks"]["keys"][0], "ML-DSA-65")
    assert jose.verify_compact(vector["token"], key) is True
    other = jws_key(json.loads((FIXTURES / "sig-interop" / "jws" / "ES256.json").read_text())["jwks"]["keys"][0],
                    "ES256")
    assert jose.verify_compact(vector["token"], other) is False


def _jws(name):
    return json.loads((FIXTURES / "sig-interop" / "jws" / name).read_text())


def _jwe(name):
    return json.loads((FIXTURES / "outbound" / "jwe" / name).read_text())


@pytest.fixture
def _switch_often():
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(before)


def test_mixed_providers_verify_and_decrypt_concurrently(_switch_often):
    signed = [_jws(name) for name in (
        "RS256.json", "PS384.json", "ES256.json", "ES256K.json", "EdDSA-ed448.json",
        "ML-DSA-44.json", "ML-DSA-87-ES384-draft07.json", "SLH-DSA-SHA2-128s.json",
    )]
    tampered = [_jws(name) for name in ("ES256--sig-flipped.json", "ML-DSA-44--sig-flipped.json")]
    encrypted = [_jwe(name) for name in (
        "RSA-OAEP-256__A256GCM.json", "ECDH-ES+A128KW__A256GCM.json", "ECDH-ES__A128CBC-HS256.json",
        "ML-KEM-768__A256GCM.json", "HPKE-0.json", "HPKE-10-KE__A256GCM.json",
    )]
    threads, rounds = 12, 3
    barrier = threading.Barrier(threads)
    failures = []

    def work(index):
        try:
            barrier.wait()
            for turn in range(rounds):
                vector = signed[(index + turn) % len(signed)]
                assert verify_compact_jws(vector["token"], vector["jwks"]["keys"])["payload"] == vector["payload"]
                bad = tampered[(index + turn) % len(tampered)]
                try:
                    verify_compact_jws(bad["token"], bad["jwks"]["keys"])
                    failures.append(f"{bad['alg']} tampered verified")
                except Exception as err:
                    assert "does not verify" in str(err)
                box = encrypted[(index + turn) % len(encrypted)]
                cbc = box.get("enc") in jwe.CBC_ENCS
                _header, plaintext = jwe.decrypt(box["jwe"], [box["recipient_private_jwk"]], allow_cbc=cbc)
                assert plaintext.decode() == box["plaintext"]
        except Exception as err:  # collected and asserted below
            failures.append(f"thread {index}: {err!r}")

    workers = [threading.Thread(target=work, args=(n,)) for n in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert failures == []
