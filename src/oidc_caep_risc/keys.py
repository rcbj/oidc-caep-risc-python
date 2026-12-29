# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""JWS key import and verify/sign. HMAC is only used when an ID token names it.

Verification of every asymmetric algorithm goes through sigalgs. Signing (client assertions,
DPoP) goes through signer: every algorithm iya-sts accepts from a client (signer.SIGNING_ALGS).
HMAC, and a bare cryptography key object, run on joserfc's model for the alg (jose).
"""

from joserfc.jwk import OctKey

from . import jose
from .errors import OidcError
from .sigalgs import JWS_ALGS, JwsKey, jws_key
from .signer import SIGNING_ALGS, Signer, load_signer  # noqa: F401 (re-exported)

# alg -> (kty, hash, kind); the kty is what an ID token's or a SET's key must be.
_ALG = {
    "RS256": ("RSA", "sha256", "pkcs1"),
    "RS384": ("RSA", "sha384", "pkcs1"),
    "RS512": ("RSA", "sha512", "pkcs1"),
    "PS256": ("RSA", "sha256", "pss"),
    "PS384": ("RSA", "sha384", "pss"),
    "PS512": ("RSA", "sha512", "pss"),
    "ES256": ("EC", "sha256", "p1363"),
    "ES384": ("EC", "sha384", "p1363"),
    "ES512": ("EC", "sha512", "p1363"),
    "EdDSA": ("OKP", None, "eddsa"),
    "Ed25519": ("OKP", None, "eddsa"),
    "HS256": ("oct", "sha256", "hmac"),
    "HS384": ("oct", "sha384", "hmac"),
    "HS512": ("oct", "sha512", "hmac"),
}
# Verify-only algorithms (ES256K, ML-DSA, SLH-DSA, composite ML-DSA): sigalgs verifies them.
_ALG.update({alg: (kty, None, "sigalgs") for alg, kty in JWS_ALGS.items() if alg not in _ALG})


def alg_spec(alg):
    return _ALG.get(alg)


def public_key_from_jwk(jwk, alg=None):
    """The verifier (a sigalgs.JwsKey) for a JWK bound to alg. The caller has already filtered kty.

    Its type, curve and, for an AKP key, alg must fit alg, and EdDSA runs the curve the key's
    crv names (Ed25519 or Ed448).
    """
    if alg not in JWS_ALGS:
        raise OidcError("signature", f"the key type {jwk.get('kty')} cannot be read")
    try:
        return jws_key(jwk, alg)
    except Exception as err:
        raise OidcError(
            "signature",
            f"the transmitter's key {jwk.get('kid') or ''} cannot be read: {err}",
            cause=err,
        ) from err


def load_private_key(pem, alg=None, what="privateKey"):
    """A Signer for a PKCS#8 PEM or a private JWK (dict or JSON text) for private_key_jwt or DPoP.

    alg, when given, must be one the key signs (RSA: RS*/PS*; EC: its curve's ES*; Ed25519 and
    Ed448: EdDSA; AKP: its alg). "Ed25519" (the RFC 9864 name) is read as EdDSA on an Ed25519
    key: iya-sts refuses the fully specified names in JOSE. RSA keys under 2048 bits, curves
    other than P-256, P-384, P-521 and secp256k1, and X25519/X448 keys are refused.
    """
    if isinstance(pem, Signer):
        signer = pem
    else:
        wanted = "EdDSA" if alg == "Ed25519" else alg
        try:
            signer = load_signer(pem, wanted)
        except ValueError as err:
            raise OidcError("config", f"{what} cannot sign{' ' + alg if alg else ''}: {err}", cause=err) from err
    if alg == "Ed25519" and signer.public_jwk.get("crv") != "Ed25519":
        raise OidcError("config", f"{what} cannot sign Ed25519: the key is not an Ed25519 key")
    if alg and alg != "Ed25519":
        try:
            signer = signer.with_alg(alg)
        except ValueError as err:
            raise OidcError("config", f"{what} cannot sign {alg}: {err}", cause=err) from err
    return signer


def _hmac_key(key):
    try:
        return OctKey.import_key(key if isinstance(key, bytes) else str(key).encode("utf-8"))
    except Exception as err:
        raise jose._fail("the client secret cannot be used as an HMAC key", err) from None


def hmac_jws_key(secret, alg):
    """The verifier for an HMAC alg with this secret (the caller has checked its length)."""
    return JwsKey(alg, native=_hmac_key(secret))


def sign_jws(key, alg, signing_input):
    """The JWS signature of signing_input: a Signer signs it; an HMAC secret or a cryptography
    private key is signed by joserfc's model for alg."""
    if isinstance(key, Signer):
        try:
            return key.with_alg("EdDSA" if alg == "Ed25519" else alg).sign(signing_input)
        except Exception as err:
            raise OidcError("protocol", f"the JWS could not be signed with {alg}: {err}", cause=err) from err
    spec = _ALG[alg]
    try:
        native = _hmac_key(key) if spec[2] == "hmac" else jose.import_native_key(key)
        return jose.sign_bytes(alg, signing_input, native)
    except OidcError:
        raise
    except Exception as err:
        message = str(err) if isinstance(err, jose.JoseFailure) else "the key cannot sign it"
        raise OidcError("protocol", f"the client assertion could not be signed: {message}", cause=err) from err


def verify_signature(key, alg, signing_input, signature):
    """True when signature matches. A malformed signature is a miss, not an exception."""
    spec = _ALG.get(alg)
    if spec is None or key is None:
        return False
    if isinstance(key, JwsKey):
        return key.alg == alg and key.verify(signing_input, signature)
    if spec[2] == "sigalgs":
        return False
    try:
        model = jose.jws_model(alg)
        native = _hmac_key(key) if spec[2] == "hmac" else jose.import_native_key(key)
        model.check_key(native)
        return bool(model.verify(signing_input, signature, native))
    except Exception:
        return False
