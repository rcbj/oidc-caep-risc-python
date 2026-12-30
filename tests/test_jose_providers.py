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

import base64
import json
import sys
import threading
import warnings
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


def test_the_iya_jws_rows_stay_out_of_joserfcs_own_table():
    from joserfc.jws import JWSRegistry

    for alg, (provider, _why) in jose.JWS_PROVIDERS.items():
        if provider == jose.IYA:
            assert alg not in JWSRegistry.algorithms
            assert alg not in JWSRegistry.recommended
            assert jose.jws_model(alg).name == alg
    assert set(JWSRegistry.algorithms) == jose.NATIVE_JWS_ALGS


_JOSERFC_PROBE = """
import json, sys, warnings
warnings.simplefilter("ignore")
if sys.argv[1] == "with":
    import oidc_caep_risc  # noqa: F401
from joserfc import jws
from joserfc.jwk import JWKRegistry
from joserfc.jws import JWSRegistry
keys = json.load(sys.stdin)
out = {}
for name, jwk in keys.items():
    key = JWKRegistry.import_key(jwk)
    for strategy in (JWSRegistry.Strategy.SECURITY, JWSRegistry.Strategy.RECOMMENDED):
        found = JWSRegistry.guess_algorithm(key, strategy)
        out[name + str(strategy)] = found.name if found else None
    out[name + "filter"] = [m.name for m in JWSRegistry.filter_algorithms(key)]
    alg = {"RSA": "RS256", "EC": "ES256", "OKP": "EdDSA", "oct": "HS256"}[jwk["kty"]]
    token = jws.serialize_compact({"alg": alg}, b"probe", key, algorithms=[alg])
    out[name + "decode"] = jws.deserialize_compact(token, key, algorithms=[alg]).payload.decode()
    out[name + "sorted"] = sorted(JWSRegistry.algorithms)
print(json.dumps(out, sort_keys=True))
"""


def test_importing_the_library_leaves_joserfc_as_it_ships():
    import subprocess

    from joserfc.jwk import ECKey, OctKey, OKPKey, RSAKey

    keys = {
        "rsa": RSAKey.generate_key(2048).as_dict(private=True),
        "ec": ECKey.generate_key("P-256").as_dict(private=True),
        "okp": OKPKey.generate_key("Ed25519").as_dict(private=True),
        "oct": OctKey.generate_key(256).as_dict(private=True),
    }
    runs = {}
    for mode in ("without", "with"):
        done = subprocess.run([sys.executable, "-c", _JOSERFC_PROBE, mode], input=json.dumps(keys),
                              capture_output=True, text=True, check=True)
        runs[mode] = json.loads(done.stdout)
    assert runs["with"] == runs["without"]
    assert runs["with"]["rsaStrategy.SECURITY"] is not None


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


# --- the refusals the joserfc route keeps or adds ------------------------------------------------

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _non_canonical(segment):
    """The same octets with a spare low bit set in the last character, or None when the segment
    has no spare bits (its length is a multiple of four)."""
    spare = {2: 4, 3: 2}.get(len(segment) % 4)
    if not spare:
        return None
    index = _ALPHABET.index(segment[-1])
    changed = segment[:-1] + _ALPHABET[index ^ 1]
    pad = "=" * (-len(changed) % 4)
    assert base64.urlsafe_b64decode(changed + pad) == base64.urlsafe_b64decode(segment + pad)
    return changed


def _variants(token):
    parts = token.split(".")
    for at, part in enumerate(parts):
        changed = _non_canonical(part) if part else None
        if changed is not None:
            yield at, ".".join(parts[:at] + [changed] + parts[at + 1:])


@pytest.mark.parametrize("name", ["ES256.json", "EdDSA-ed448.json", "ML-DSA-44.json",
                                  "ML-DSA-87-ES384-draft07.json"])
def test_a_jws_segment_with_spare_bits_set_is_refused(name):
    from oidc_caep_risc import OidcError

    vector = _jws(name)
    tried = 0
    for _at, token in _variants(vector["token"]):
        tried += 1
        with pytest.raises(OidcError) as caught:
            verify_compact_jws(token, vector["jwks"]["keys"])
        assert caught.value.code == "signature"
    assert tried


@pytest.mark.parametrize("name", ["RSA-OAEP-256__A256GCM.json", "ECDH-ES+A128KW__A256GCM.json",
                                  "ML-KEM-768__A256GCM.json", "HPKE-10-KE__A256GCM.json", "HPKE-0.json"])
def test_a_jwe_segment_with_spare_bits_set_is_refused(name):
    vector = _jwe(name)
    tried = 0
    for _at, token in _variants(vector["jwe"]):
        tried += 1
        with pytest.raises(jwe.JweError):
            jwe.decrypt(token, [vector["recipient_private_jwk"]], allow_cbc=True)
    assert tried


def test_a_jwk_member_with_spare_bits_set_is_refused():
    from oidc_caep_risc import OidcError

    for name, member in (("ML-DSA-44.json", "pub"), ("ES256.json", "x"), ("EdDSA-ed25519.json", "x")):
        vector = _jws(name)
        key = dict(vector["jwks"]["keys"][0])
        changed = _non_canonical(key[member])
        if changed is None:
            continue
        key[member] = changed
        with pytest.raises(OidcError):
            verify_compact_jws(vector["token"], [key])


def _replicated_iss_jwe(alg):
    from jwe_encrypt import encrypt

    jwk = jwe.generate_key(alg)
    token = encrypt("payload", jwe.public_jwk(jwk), alg, cty=None, extra={"iss": "https://op.example"})
    return token, jwk


@pytest.mark.parametrize("alg", ["RSA-OAEP-256", "ECDH-ES", "ML-KEM-768"])
def test_a_jwe_header_with_a_replicated_claim_decrypts_on_both_routes(alg):
    token, jwk = _replicated_iss_jwe(alg)
    header, plaintext = jwe.decrypt(token, [jwk])
    assert header["iss"] == "https://op.example"
    assert plaintext == b"payload"


def test_eddsa_verifies_with_warnings_as_errors():
    for name in ("EdDSA-ed25519.json", "EdDSA-ed448.json"):
        vector = _jws(name)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert verify_compact_jws(vector["token"], vector["jwks"]["keys"])["payload"] == vector["payload"]


def _with_header(token, header):
    _head, body, sig = token.split(".")
    head = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    return f"{head}.{body}.{sig}"


@pytest.mark.parametrize("crit", [None, [], ["exp"], "b64", 7])
def test_any_crit_member_is_refused(crit):
    from oidc_caep_risc import OidcError, validate_id_token

    vector = _jws("ES256.json")
    header = dict(json.loads(base64.urlsafe_b64decode(vector["token"].split(".")[0] + "==")), crit=crit)
    token = _with_header(vector["token"], header)
    with pytest.raises(OidcError, match="crit"):
        verify_compact_jws(token, vector["jwks"]["keys"])
    with pytest.raises(OidcError, match="crit"):
        validate_id_token(token, {"algorithms": ["ES256"], "jwks": vector["jwks"]["keys"]})


@pytest.mark.parametrize("member,value", [("kid", 5), ("kid", None), ("b64", "no"), ("jwk", 7),
                                          ("x5c", "one"), ("typ", 3), ("alg", ["ES256"])])
def test_a_header_member_of_the_wrong_type_is_an_oidc_error(member, value):
    from oidc_caep_risc import OidcError, validate_id_token

    vector = _jws("ES256.json")
    header = dict(json.loads(base64.urlsafe_b64decode(vector["token"].split(".")[0] + "==")))
    header[member] = value
    token = _with_header(vector["token"], header)
    with pytest.raises(OidcError):
        verify_compact_jws(token, vector["jwks"]["keys"])
    with pytest.raises(OidcError):
        validate_id_token(token, {"algorithms": ["ES256"], "jwks": vector["jwks"]["keys"], "issuer": "x",
                                  "clientId": "y"})


def test_an_oversized_token_is_refused_with_its_own_message():
    from oidc_caep_risc import OidcError, validate_id_token

    vector = _jws("ES256.json")
    head, body, sig = vector["token"].split(".")
    big = f"{head}.{body}.{'A' * (jose.JWS_MAX_SIGNATURE + 1)}"
    with pytest.raises(OidcError, match="the SET is larger than this receiver accepts"):
        verify_compact_jws(big, vector["jwks"]["keys"])
    with pytest.raises(OidcError, match="the ID token is larger than this client accepts"):
        validate_id_token(big, {"algorithms": ["ES256"], "jwks": vector["jwks"]["keys"]})
    box = _jwe("RSA-OAEP-256__A256GCM.json")
    parts = box["jwe"].split(".")
    parts[3] = "A" * (jose.JWE_MAX_CIPHERTEXT + 1)
    with pytest.raises(jwe.JweError, match="the JWE is larger than this client accepts"):
        jwe.decrypt(".".join(parts), [box["recipient_private_jwk"]])


def test_a_post_quantum_token_fits_the_limits():
    for name in ("SLH-DSA-SHA2-128s.json", "ML-DSA-87.json", "ML-DSA-87-Ed448-draft03.json"):
        assert not jose.jws_oversized(_jws(name)["token"])


def test_an_unreadable_composite_key_gets_the_fixed_message(caplog):
    import logging

    from oidc_caep_risc import OidcError

    vector = _jws("ML-DSA-44-ES256-draft07.json")
    key = dict(vector["jwks"]["keys"][0])
    raw = bytearray(base64.urlsafe_b64decode(key["pub"] + "=" * (-len(key["pub"]) % 4)))
    raw[-1] ^= 0x01  # y no longer on P-256
    key["pub"] = base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
    with caplog.at_level(logging.DEBUG, logger="oidc_caep_risc.sigalgs"):
        with pytest.raises(OidcError) as caught:
            verify_compact_jws(vector["token"], [key])
    assert caught.value.code == "signature"
    assert str(caught.value).endswith("cannot be read: the ML-DSA-44-ES256 key is not a valid public key")
    assert any("could not be loaded" in record.getMessage() for record in caplog.records)
