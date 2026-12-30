# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Every signature algorithm an iya-sts token or XML signature can carry, verified.

JWS: RS/PS/ES 256/384/512 (RFC 7518), ES256K (RFC 8812), EdDSA on Ed25519 and Ed448
(RFC 8037; the key's crv decides), Ed25519 (RFC 9864), ML-DSA-44/65/87 (FIPS 204, RFC 9964),
SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205), and the composite ML-DSA algorithms of
draft-ietf-jose-pq-composite-sigs-07 and -03 (both ECDSA encodings).

XML Signature: rsa-sha256/384/512 and ecdsa-sha256/384 (RFC 9231), ml-dsa-44/65/87 and
slh-dsa-sha2-128s (draft-eastlake-rfc9231bis-xmlsec-uris-11), pure with an empty context.

Providers (``jose.JWS_PROVIDERS``): RS*, PS*, ES*, ES256K, EdDSA and Ed25519 are joserfc's
(``standard``); the key is checked here first (RSA of 2048 bits or more, an odd exponent of 3 or
more, coordinates of the curve's size). ML-DSA, SLH-DSA and the composites are this module's
own (``iya``): ML-DSA and the ECDSA and EdDSA halves of a composite on cryptography, SLH-DSA on
pqcrypto, because cryptography has no SLH-DSA. XML Signature is verified here on cryptography
(no part of this library consumes XML today; that verifier is unchanged).
Nothing here raises on a bad signature: a miss is False.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from pqcrypto.sign import slh_dsa_sha2_128s, slh_dsa_shake_128s

from . import jose

MIN_RSA_BITS = 2048

_log = logging.getLogger(__name__)


def _load(alg: str, build, *args):
    """A public key from cryptography's constructor, or ValueError with this library's fixed
    message; cryptography's own text is logged at debug and never reaches a caller."""
    try:
        return build(*args)
    except Exception as err:
        _log.debug("the %s key could not be loaded: %s: %s", alg, type(err).__name__, err)
        raise ValueError(f"the {alg} key is not a valid public key") from None

_SHA = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
_B64URL = re.compile(r"[A-Za-z0-9_-]*")

# crv -> curve class, field octets
_EC = {
    "P-256": (ec.SECP256R1, 32),
    "P-384": (ec.SECP384R1, 48),
    "P-521": (ec.SECP521R1, 66),
    "secp256k1": (ec.SECP256K1, 32),
}
# alg -> crv, hash
_ECDSA = {
    "ES256": ("P-256", "sha256"),
    "ES384": ("P-384", "sha384"),
    "ES512": ("P-521", "sha512"),
    "ES256K": ("secp256k1", "sha256"),
}
# crv -> key class, public key octets, signature octets
_OKP = {
    "Ed25519": (ed25519.Ed25519PublicKey, 32, 64),
    "Ed448": (ed448.Ed448PublicKey, 57, 114),
}
# alg -> key class, public key octets, signature octets
_MLDSA = {
    "ML-DSA-44": (mldsa.MLDSA44PublicKey, 1312, 2420),
    "ML-DSA-65": (mldsa.MLDSA65PublicKey, 1952, 3309),
    "ML-DSA-87": (mldsa.MLDSA87PublicKey, 2592, 4627),
}
# alg -> pqcrypto module, public key octets, signature octets
_SLHDSA = {
    "SLH-DSA-SHA2-128s": (slh_dsa_sha2_128s, 32, 7856),
    "SLH-DSA-SHAKE-128s": (slh_dsa_shake_128s, 32, 7856),
}
# alg -> ML-DSA, traditional (crv), traditional hash, pre-hash, Label
_COMPOSITE = {
    "ML-DSA-44-ES256": ("ML-DSA-44", "P-256", "sha256", "sha256", b"COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
    "ML-DSA-65-ES256": ("ML-DSA-65", "P-256", "sha256", "sha512", b"COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
    "ML-DSA-65-ES384": ("ML-DSA-65", "P-384", "sha384", "sha512", b"COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
    "ML-DSA-87-ES384": ("ML-DSA-87", "P-384", "sha384", "sha512", b"COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
    "ML-DSA-44-Ed25519": ("ML-DSA-44", "Ed25519", None, "sha512", b"COMPSIG-MLDSA44-Ed25519-SHA512"),
    "ML-DSA-65-Ed25519": ("ML-DSA-65", "Ed25519", None, "sha512", b"COMPSIG-MLDSA65-Ed25519-SHA512"),
    "ML-DSA-87-Ed448": ("ML-DSA-87", "Ed448", None, "shake256", b"COMPSIG-MLDSA87-Ed448-SHAKE256"),
}
_COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"

# The asymmetric JWS algorithms verified here, and the JWK kty each needs.
JWS_ALGS = {
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA",
    "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ES256": "EC", "ES384": "EC", "ES512": "EC", "ES256K": "EC",
    "EdDSA": "OKP", "Ed25519": "OKP",
    **{alg: "AKP" for alg in _MLDSA},
    **{alg: "AKP" for alg in _SLHDSA},
    **{alg: "AKP" for alg in _COMPOSITE},
}


def _b64u(value) -> bytes:
    """Strict base64url: the canonical encoding only (no spare bits in the last character)."""
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise ValueError("a key member is not base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        raise ValueError("a key member is not base64url") from None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise ValueError("a key member is not base64url")
    return raw


def _uint(value) -> int:
    return int.from_bytes(_b64u(value), "big")


def _ecdsa_raw(key, hash_name: str, size: int, data: bytes, signature: bytes) -> bool:
    if len(signature) != 2 * size:
        return False
    r = int.from_bytes(signature[:size], "big")
    s = int.from_bytes(signature[size:], "big")
    try:
        key.verify(encode_dss_signature(r, s), data, ec.ECDSA(_SHA[hash_name]()))
        return True
    except Exception:
        return False


def _ecdsa_der(key, hash_name: str, data: bytes, signature: bytes) -> bool:
    try:
        r, s = decode_dss_signature(signature)
        if encode_dss_signature(r, s) != signature:
            return False
        key.verify(signature, data, ec.ECDSA(_SHA[hash_name]()))
        return True
    except Exception:
        return False


def _call(verify, *args) -> bool:
    try:
        verify(*args)
        return True
    except Exception:
        return False


class JwsKey:
    """A public key bound to one JWS algorithm. verify() is True or False, never an exception.

    provider is jose.STANDARD (native is the joserfc key, and joserfc's model verifies) or
    jose.IYA (this module's check verifies, through the model jose registered with joserfc).
    """

    def __init__(self, alg: str, check=None, native=None):
        self.alg = alg
        self.provider = jose.jws_provider(alg)
        self.native = native
        self._check = check

    def verify(self, data: bytes, signature: bytes) -> bool:
        try:
            if self.provider == jose.STANDARD:
                return bool(jose.jws_model(self.alg).verify(data, signature, self.native))
            return bool(self._check(data, signature))
        except Exception:
            return False


def key_fits(jwk: dict, alg: str) -> bool:
    """True when the JWK is of the type, curve or algorithm alg needs (RFC 8725 section 3.1)."""
    kty = JWS_ALGS.get(alg)
    if kty is None or not isinstance(jwk, dict) or jwk.get("kty") != kty:
        return False
    if kty == "EC":
        return jwk.get("crv") == _ECDSA[alg][0]
    if kty == "OKP":
        return jwk.get("crv") == "Ed25519" if alg == "Ed25519" else jwk.get("crv") in _OKP
    if kty == "AKP":
        return jwk.get("alg") == alg
    return True


def jws_key(jwk: dict, alg: str) -> JwsKey:
    """The verifier for alg with this JWK. ValueError when the key cannot be read or does not fit alg."""
    if not key_fits(jwk, alg):
        raise ValueError(f"the {jwk.get('kty') if isinstance(jwk, dict) else ''} key does not fit {alg}")
    kty = JWS_ALGS[alg]
    if kty == "RSA":
        n, e = _uint(jwk.get("n")), _uint(jwk.get("e"))
        if n.bit_length() < MIN_RSA_BITS:
            raise ValueError(f"the RSA key has {n.bit_length()} bits, under {MIN_RSA_BITS}")
        if e < 3 or e % 2 == 0:
            raise ValueError("the RSA exponent is below 3 or even")
        return _standard(jwk, alg)
    if kty == "EC":
        crv = _ECDSA[alg][0]
        size = _EC[crv][1]
        if len(_b64u(jwk.get("x"))) != size or len(_b64u(jwk.get("y"))) != size:
            raise ValueError(f"the {crv} key's coordinates are not {size} octets")
        return _standard(jwk, alg)
    if kty == "OKP":
        key_size = _OKP[jwk["crv"]][1]
        if len(_b64u(jwk.get("x"))) != key_size:
            raise ValueError(f"the {jwk['crv']} key is not {key_size} octets")
        return _standard(jwk, alg)
    pub = _b64u(jwk.get("pub"))
    if alg in _MLDSA:
        cls, key_size, sig_size = _MLDSA[alg]
        if len(pub) != key_size:
            raise ValueError(f"the {alg} key is not {key_size} octets")
        key = _load(alg, cls.from_public_bytes, pub)
        return JwsKey(alg, lambda data, signature: len(signature) == sig_size and _call(key.verify, signature, data))
    if alg in _SLHDSA:
        module, key_size, sig_size = _SLHDSA[alg]
        if len(pub) != key_size:
            raise ValueError(f"the {alg} key is not {key_size} octets")
        return JwsKey(alg, lambda data, signature: len(signature) == sig_size and _call(module.verify, pub, data, signature))
    return JwsKey(alg, _composite(alg, pub))


def _standard(jwk: dict, alg: str) -> JwsKey:
    """A joserfc key for a standard row, checked by joserfc's model for alg (type, curve)."""
    native = jose.import_public_jwk(jwk)
    try:
        jose.jws_model(alg).check_key(native)
    except Exception as err:
        raise jose._fail(f"the key does not fit {alg}", err) from None
    return JwsKey(alg, native=native)


def _composite(alg: str, pub: bytes):
    ml_name, trad, trad_hash, prehash, label = _COMPOSITE[alg]
    ml_cls, ml_key_size, ml_sig_size = _MLDSA[ml_name]
    ml_key = _load(alg, ml_cls.from_public_bytes, pub[:ml_key_size])
    trad_pub = pub[ml_key_size:]
    if trad in _OKP:
        cls, key_size, sig_size = _OKP[trad]
        if len(trad_pub) != key_size:
            raise ValueError(f"the {alg} key is not {ml_key_size + key_size} octets")
        trad_key = _load(alg, cls.from_public_bytes, trad_pub)

        def check_trad(message, signature):
            return len(signature) == sig_size and _call(trad_key.verify, signature, message)
    else:
        curve, size = _EC[trad]
        if len(trad_pub) == 2 * size:  # -03: x || y
            point = b"\x04" + trad_pub
        elif len(trad_pub) == 2 * size + 1 and trad_pub[0] == 4:  # -07: 0x04 || x || y
            point = trad_pub
        else:
            raise ValueError(f"the {alg} key is the wrong length")
        trad_key = _load(alg, ec.EllipticCurvePublicKey.from_encoded_point, curve(), point)

        def check_trad(message, signature):
            if not 8 <= len(signature) <= 2 * size + 8:
                return False
            if _ecdsa_der(trad_key, trad_hash, message, signature):  # -07: DER
                return True
            return _ecdsa_raw(trad_key, trad_hash, size, message, signature)  # -03: r || s

    def check(data, signature):
        if len(signature) <= ml_sig_size:
            return False
        message = composite_message(alg, data)
        ml_ok = _call(ml_key.verify, signature[:ml_sig_size], message, label)
        trad_ok = check_trad(message, signature[ml_sig_size:])
        return ml_ok and trad_ok

    return check


def composite_message(alg: str, data: bytes) -> bytes:
    """M' = Prefix || Label || len(ctx)=0 || PH(M), the octets both halves of a composite sign."""
    _ml, _trad, _hash, prehash, label = _COMPOSITE[alg]
    digest = hashlib.shake_256(data).digest(64) if prehash == "shake256" else hashlib.new(prehash, data).digest()
    return _COMPOSITE_PREFIX + label + b"\x00" + digest


# XML Signature methods: URI -> kind, hash (None for the pure post-quantum methods).
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
RSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
RSA_SHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
ECDSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
ML_DSA_44 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44"
ML_DSA_65 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"
ML_DSA_87 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87"
SLH_DSA_SHA2_128S = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s"

XML_SIGNATURE_METHODS = {
    RSA_SHA256: ("rsa", "sha256"),
    RSA_SHA384: ("rsa", "sha384"),
    RSA_SHA512: ("rsa", "sha512"),
    ECDSA_SHA256: ("ecdsa", "sha256"),
    ECDSA_SHA384: ("ecdsa", "sha384"),
    ML_DSA_44: ("ML-DSA-44", None),
    ML_DSA_65: ("ML-DSA-65", None),
    ML_DSA_87: ("ML-DSA-87", None),
    SLH_DSA_SHA2_128S: ("SLH-DSA-SHA2-128s", None),
}
# SPKI AlgorithmIdentifier OIDs (RFC 9881, RFC 9909) of the post-quantum certificate keys.
_PQ_OIDS = {
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    "SLH-DSA-SHA2-128s": "2.16.840.1.101.3.4.3.20",
}
_XML_EC_CURVES = {ec.SECP256R1: 32, ec.SECP384R1: 48, ec.SECP521R1: 66}


def _der(buf: bytes, at: int) -> tuple[int, int, int]:
    """One DER element at `at`: tag, content start, content end."""
    tag, first = buf[at], buf[at + 1]
    at += 2
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(buf[at:at + count], "big")
        at += count
    else:
        length = first
    if at + length > len(buf):
        raise ValueError("truncated DER")
    return tag, at, at + length


def _oid_text(raw: bytes) -> str:
    parts, value = [], 0
    for octet in raw:
        value = (value << 7) | (octet & 0x7F)
        if not octet & 0x80:
            parts.append(value)
            value = 0
    first = min(parts[0] // 40, 2)
    return ".".join(str(n) for n in [first, parts[0] - 40 * first, *parts[1:]])


def certificate_spki(cert: x509.Certificate) -> tuple[str, bytes, bool]:
    """The certificate's subjectPublicKeyInfo: algorithm OID, raw key octets, parameters absent.

    Read from the DER, so a key type this cryptography release cannot load (SLH-DSA) is still read.
    """
    der = cert.public_bytes(serialization.Encoding.DER)
    _tag, cert_body, _end = _der(der, 0)
    _tag, tbs_body, tbs_end = _der(der, cert_body)
    fields, at = [], tbs_body
    while at < tbs_end:
        tag, body, end = _der(der, at)
        fields.append((tag, body, end))
        at = end
    if fields and fields[0][0] == 0xA0:
        fields = fields[1:]
    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    _tag, spki_body, _spki_end = fields[5]
    _tag, alg_body, alg_end = _der(der, spki_body)
    tag, oid_body, oid_end = _der(der, alg_body)
    if tag != 0x06:
        raise ValueError("the certificate's key algorithm is not an OID")
    tag, bits_body, bits_end = _der(der, alg_end)
    if tag != 0x03 or der[bits_body] != 0:
        raise ValueError("the certificate's key is not a whole-octet BIT STRING")
    return _oid_text(der[oid_body:oid_end]), der[bits_body + 1:bits_end], oid_end == alg_end


def xml_signature_name(method: str) -> str:
    """The short name of a supported SignatureMethod URI (rsa-sha256, ml-dsa-65, ...)."""
    return method.rsplit("#", 1)[-1]


def verify_xml_signature(cert: x509.Certificate, method: str, data: bytes, signature: bytes) -> bool:
    """Verify an XML SignatureValue over the canonical SignedInfo octets with the certificate's key.

    RSA PKCS#1 v1.5 (2048 bits or more); ECDSA on P-256 or stronger, raw r || s (DER accepted);
    ML-DSA and SLH-DSA pure with an empty context. False for any other method or a key that does
    not fit the method.
    """
    spec = XML_SIGNATURE_METHODS.get(method)
    if spec is None:
        return False
    kind, hash_name = spec
    try:
        if kind == "rsa":
            key = cert.public_key()
            if not isinstance(key, rsa.RSAPublicKey) or key.key_size < MIN_RSA_BITS:
                return False
            return _call(key.verify, signature, data, padding.PKCS1v15(), _SHA[hash_name]())
        if kind == "ecdsa":
            key = cert.public_key()
            if not isinstance(key, ec.EllipticCurvePublicKey):
                return False
            size = _XML_EC_CURVES.get(type(key.curve))
            if size is None:
                return False
            if len(signature) == 2 * size and _ecdsa_raw(key, hash_name, size, data, signature):
                return True
            return _ecdsa_der(key, hash_name, data, signature)
        oid, raw, no_parameters = certificate_spki(cert)
        if oid != _PQ_OIDS[kind] or not no_parameters:
            return False
        if kind in _MLDSA:
            cls, key_size, sig_size = _MLDSA[kind]
            if len(raw) != key_size or len(signature) != sig_size:
                return False
            return _call(cls.from_public_bytes(raw).verify, signature, data)
        module, key_size, sig_size = _SLHDSA[kind]
        if len(raw) != key_size or len(signature) != sig_size:
            return False
        return _call(module.verify, raw, data, signature)
    except Exception:
        return False
