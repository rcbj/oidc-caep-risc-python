# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The JOSE provider table and the one wrapper every JWS and JWE goes through.

Two providers stand behind this module:

* ``standard``: joserfc (https://jose.authlib.org), which parses the compact serialization,
  checks the header, enforces the per-call algorithm allow-list and runs the algorithm.
* ``iya``: this library's own code, for the algorithms joserfc does not have: ML-DSA, SLH-DSA
  and the composite ML-DSA signatures (no AKP key type in joserfc), and the ML-KEM and HPKE
  key management of draft-ietf-jose-pqc-kem and draft-ietf-jose-hpke-encrypt. The signature
  algorithms are ``JWSAlgModel`` objects built once, at import, and held in this module's own
  table (never joserfc's class-level one, which every other joserfc caller in the process
  walks); this library's registry subclass finds them there, so joserfc still parses those
  tokens and applies the allow-list; the JWE ones are dispatched on ``alg``
  before joserfc is called, because joserfc's compact JWE has no place for Integrated HPKE (no
  ``enc``) or the ``ek`` header.

``JWS_PROVIDERS`` and ``JWE_PROVIDERS`` are the only place a provider is chosen. Moving an
algorithm to joserfc once a released joserfc supports it is a change of its row from ``iya``
to ``standard``; the second member of an ``iya`` row names what has to happen first, and
``tests/test_jose_providers.py`` fails when the installed joserfc already has the algorithm.

The policy (RSA of 2048 bits or more, the HMAC secret length, no HMAC on a SET, the key by
``kid`` from the JWKS only, the refusals, the uniform JWE error, the at_hash table) stays in the
callers, above both providers, and is unchanged.
"""

from __future__ import annotations

import base64
import json
import logging

from joserfc import jwe as _jwe
from joserfc import jws as _jws
from joserfc.jwk import ECKey, JWKRegistry, OKPKey, RSAKey
from joserfc.errors import InvalidKeyTypeError, UnsupportedAlgorithmError
from joserfc.jws import JWSRegistry
from joserfc.util import urlsafe_b64decode

_log = logging.getLogger(__name__)

# Size limits, in octets of the ENCODED (base64url) segments, applied before anything is
# decoded, on both providers. Wide enough for an ML-DSA-87 x5c chain or jwk in a header, an ID
# Token or SET with many claims, an SLH-DSA signature (7856 octets, 10475 encoded), and a nested
# JWS of that size inside a JWE. joserfc's own defaults (a 512-octet header, a 1024-octet
# signature) are for the classical algorithms and would refuse every post-quantum token.
JWS_MAX_HEADER = 64 * 1024
JWS_MAX_PAYLOAD = 1024 * 1024
JWS_MAX_SIGNATURE = 16 * 1024
JWE_MAX_HEADER = 64 * 1024
JWE_MAX_ENCRYPTED_KEY = 16 * 1024
JWE_MAX_IV = 64
JWE_MAX_CIPHERTEXT = 2 * 1024 * 1024
JWE_MAX_TAG = 128


class JoseFailure(ValueError):
    """A provider failed. The message is fixed; joserfc's own text is logged at debug only."""


def _fail(message: str, err: BaseException) -> JoseFailure:
    _log.debug("%s: %s: %s", message, type(err).__name__, err)
    return JoseFailure(message)


def jws_oversized(token) -> bool:
    """True when a compact JWS segment is over its limit (the caller refuses it with its own
    fixed message). A token that is not three segments is not judged here."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        return False
    return (len(parts[0]) > JWS_MAX_HEADER or len(parts[1]) > JWS_MAX_PAYLOAD
            or len(parts[2]) > JWS_MAX_SIGNATURE)


def jwe_oversized(token) -> bool:
    """True when a compact JWE segment is over its limit."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 5:
        return False
    limits = (JWE_MAX_HEADER, JWE_MAX_ENCRYPTED_KEY, JWE_MAX_IV, JWE_MAX_CIPHERTEXT, JWE_MAX_TAG)
    return any(len(part) > limit for part, limit in zip(parts, limits))

STANDARD = "standard"
IYA = "iya"

# What joserfc itself offers. Nothing here is registered with it.
NATIVE_JWS_ALGS = frozenset(JWSRegistry.algorithms)
NATIVE_JWE_ALGS = frozenset(_jwe.JWERegistry.algorithms["alg"])
NATIVE_JWE_ENCS = frozenset(_jwe.JWERegistry.algorithms["enc"])

_NO_AKP = "joserfc: no release has ML-DSA, SLH-DSA or the AKP key type (RFC 9964) as of 1.8.0"
_NO_COMPOSITE = "joserfc: no release has draft-ietf-jose-pq-composite-sigs as of 1.8.0; a draft"
_NO_PQ_KEM = "joserfc: no release has draft-ietf-jose-pqc-kem (ML-KEM JWE) as of 1.8.0; a draft"
_NO_HPKE = "joserfc: no release has draft-ietf-jose-hpke-encrypt as of 1.8.0; a draft"

# JWS alg -> (provider, what has to happen before an iya row moves; None for standard).
JWS_PROVIDERS = {
    **{alg: (STANDARD, None) for alg in (
        "HS256", "HS384", "HS512",
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
        "ES256", "ES384", "ES512", "ES256K",
        "EdDSA", "Ed25519",
    )},
    **{alg: (IYA, _NO_AKP) for alg in (
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
    )},
    **{alg: (IYA, _NO_COMPOSITE) for alg in (
        "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
        "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
    )},
}

# JWE alg or enc -> (provider, what has to happen first). An iya key management alg still has
# its content (enc) decrypted by joserfc's content-encryption model.
JWE_PROVIDERS = {
    "RSA-OAEP-256": (STANDARD, None),
    "ECDH-ES": (STANDARD, None),
    "ECDH-ES+A128KW": (STANDARD, None),
    "ECDH-ES+A192KW": (STANDARD, None),
    "ECDH-ES+A256KW": (STANDARD, None),
    **{enc: (STANDARD, None) for enc in (
        "A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512",
    )},
    **{alg: (IYA, _NO_PQ_KEM) for alg in (
        "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
        "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW",
    )},
    **{f"HPKE-{n}": (IYA, _NO_HPKE) for n in range(17)},
    **{f"HPKE-{n}-KE": (IYA, _NO_HPKE) for n in range(17) if n not in (4, 6)},
}


def jws_provider(alg: str) -> str | None:
    row = JWS_PROVIDERS.get(alg)
    return row[0] if row else None


def jwe_provider(alg: str) -> str | None:
    row = JWE_PROVIDERS.get(alg)
    return row[0] if row else None


class _IyaJwsAlgorithm(_jws.JWSAlgModel):
    """An ``iya`` signature algorithm as joserfc sees it.

    The key is this library's own: a ``sigalgs.JwsKey`` to verify, a ``signer.Signer`` to sign,
    each already bound to this algorithm. joserfc never builds one, because it has no AKP key.
    """

    key_type = "AKP"

    def __init__(self, name: str):
        self.name = name
        self.description = f"{name} (this library's implementation)"
        self.recommended = False

    def check_key(self, key) -> None:
        if getattr(key, "alg", None) != self.name:
            raise InvalidKeyTypeError(f"the key is not a {self.name} key")

    def sign(self, msg: bytes, key) -> bytes:
        return key.sign(msg)

    def verify(self, msg: bytes, sig: bytes, key) -> bool:
        return bool(key.verify(msg, sig))


# The iya signature models, built once at import and never changed. They are NOT put in
# joserfc's class-level JWSRegistry.algorithms: that table is walked by every joserfc caller in
# the process (guess_algorithm, filter_algorithms), which must see joserfc as it ships.
_IYA_JWS_MODELS = {
    alg: _IyaJwsAlgorithm(alg) for alg, (provider, _why) in JWS_PROVIDERS.items() if provider == IYA
}


class _Registry(JWSRegistry):
    """A per-call JWS registry. Its allow-list is the one alg being verified or signed.

    get_alg applies the allow-list itself and finds an iya row in this module's own table. It
    emits no SecurityWarning: the alg was chosen by this library's configuration (iya-sts signs
    EdDSA, which joserfc warns about since RFC 9864), and a caller running with warnings as
    errors must still verify it.

    The size limits are wide enough for SLH-DSA signatures and an ML-DSA-87 public key in a DPoP
    header; joserfc's defaults (a 1024-octet signature) are for the classical algorithms.
    """

    max_header_length = JWS_MAX_HEADER
    max_payload_length = JWS_MAX_PAYLOAD
    max_signature_length = JWS_MAX_SIGNATURE

    def get_alg(self, name: str):
        if not self.allowed or name not in self.allowed:
            raise UnsupportedAlgorithmError(f"Algorithm of '{name}' is not allowed")
        model = _IYA_JWS_MODELS.get(name) if jws_provider(name) == IYA else None
        if model is None and jws_provider(name) == STANDARD:
            model = JWSRegistry.algorithms.get(name)
        if model is None:
            raise UnsupportedAlgorithmError(f"Algorithm of '{name}' is not supported")
        return model


class _JweRegistry(_jwe.JWERegistry):
    max_protected_header_length = JWE_MAX_HEADER
    max_encrypted_key_length = JWE_MAX_ENCRYPTED_KEY
    max_initialization_vector_length = JWE_MAX_IV
    max_ciphertext_length = JWE_MAX_CIPHERTEXT
    max_auth_tag_length = JWE_MAX_TAG
    max_aad_length = JWE_MAX_HEADER


def jws_registry(alg: str) -> JWSRegistry:
    """A registry that allows alg and nothing else. Headers are checked, crit included."""
    return _Registry(algorithms=[alg], strict_check_header=False)


def jws_model(alg: str):
    """joserfc's model for alg, through the allow-list (UnsupportedAlgorithmError otherwise)."""
    return jws_registry(alg).get_alg(alg)


def import_public_jwk(jwk: dict):
    """A joserfc key from a public RSA, EC or OKP JWK (the members joserfc reads)."""
    kty = jwk.get("kty")
    members = {"RSA": ("kty", "n", "e"), "EC": ("kty", "crv", "x", "y"), "OKP": ("kty", "crv", "x")}.get(kty)
    if members is None:
        raise JoseFailure(f"a {kty} key is not one the standard provider reads")
    try:
        return JWKRegistry.import_key({name: jwk[name] for name in members if name in jwk})
    except Exception as err:
        raise _fail(f"the {kty} key's members are not a valid {kty} public key", err) from None


def import_native_key(key):
    """A joserfc key wrapping a cryptography RSA, EC or Ed25519/Ed448 key object."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        cls = RSAKey
    elif isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        cls = ECKey
    elif isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey,
                          ed448.Ed448PrivateKey, ed448.Ed448PublicKey)):
        cls = OKPKey
    else:
        raise JoseFailure(f"a {type(key).__name__} is not a key the standard provider reads")
    try:
        return cls.import_key(key)
    except Exception as err:
        raise _fail(f"the {cls.key_type} key cannot be read by the standard provider", err) from None


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def verify_compact(token: str, key) -> bool:
    """True when the compact JWS verifies with key (a ``sigalgs.JwsKey``), False otherwise.

    joserfc parses the token, checks the header and applies the allow-list (the key's alg); the
    signature runs on the key's provider. Never raises.
    """
    try:
        registry = jws_registry(key.alg)
        obj = _jws.extract_compact(token.encode("ascii"), registry=registry)
        headers = obj.headers()
        registry.check_header(headers)
        if headers.get("alg") != key.alg:
            return False
        model = registry.get_alg(headers["alg"])
        if key.provider == STANDARD:
            model.check_key(key.native)
            return bool(_jws.validate_compact(obj, key.native, registry=registry))
        model.check_key(key)
        signing_input = obj.segments["header"] + b"." + obj.segments["payload"]
        signature = urlsafe_b64decode(obj.segments["signature"])
        return bool(model.verify(signing_input, signature, key))
    except Exception as err:
        _log.debug("JWS verification failed: %s: %s", type(err).__name__, err)
        return False


def sign_bytes(alg: str, data: bytes, native) -> bytes:
    """The signature of data by joserfc's model for a standard alg with a joserfc key."""
    try:
        return jws_model(alg).sign(data, native)
    except Exception as err:
        raise _fail(f"the {alg} signature could not be made", err) from None


def sign_compact(header: dict, payload: dict, signer) -> str:
    """A compact JWS of payload (a JSON object) signed by signer (a ``signer.Signer``).

    header["alg"] must be the signer's alg. joserfc checks the header and the allow-list; a
    standard alg is serialized and signed by joserfc, an iya alg by its registered model.
    """
    alg = header.get("alg")
    try:
        registry = jws_registry(alg)
        registry.check_header(header)
        model = registry.get_alg(alg)
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if jws_provider(alg) == STANDARD:
            return _jws.serialize_compact(dict(header), body, signer.native_key(), registry=registry)
        model.check_key(signer)
        signing_input = (_b64u(json.dumps(header, separators=(",", ":")).encode("utf-8")) + "." + _b64u(body))
        return signing_input + "." + _b64u(model.sign(signing_input.encode("ascii"), signer))
    except Exception as err:
        raise _fail(f"the {alg} JWS could not be made", err) from None


# --- JWE --------------------------------------------------------------------------------------

def jwe_registry(alg: str, enc: str) -> _jwe.JWERegistry:
    """Allows alg and enc only. Header members joserfc does not register (RFC 7519 section 5.3's
    replicated claims, say) are accepted, as on the iya route and on the JWS side."""
    return _JweRegistry(algorithms=[alg, enc], strict_check_header=False)


def jwe_decrypt_standard(token: str, alg: str, enc: str, native_key) -> bytes:
    """The plaintext of a compact JWE whose alg and enc are both standard rows. Raises on any
    failure; the caller turns every one into its one uniform error."""
    if jwe_provider(alg) != STANDARD or jwe_provider(enc) != STANDARD:
        raise ValueError("not a standard JWE row")
    key = import_native_key(native_key)
    obj = _jwe.decrypt_compact(token, key, registry=jwe_registry(alg, enc))
    return obj.plaintext


def content_decrypt(enc: str, cek: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    """Content decryption (enc) by joserfc's model, for a CEK an iya key management alg made."""
    if jwe_provider(enc) != STANDARD:
        raise ValueError("not a standard enc")
    model = _jwe.JWERegistry.algorithms["enc"][enc]
    if len(cek) * 8 != model.cek_size:
        raise ValueError("CEK length")
    model.check_iv(iv)
    tag_size = 16 if enc.endswith("GCM") else model.key_len
    if len(tag) != tag_size:
        raise ValueError("tag length")
    return model.decrypt(ciphertext, tag, cek, iv, aad)
