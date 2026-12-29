# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Private signing keys for every JWS algorithm iya-sts accepts from a client.

RS256/384/512 and PS256/384/512 (RFC 7518; RSA of at least 2048 bits), ES256/384/512 and
ES256K (RFC 7518, RFC 8812; the curve is read from the key's OID, never from its size),
EdDSA on Ed25519 and Ed448 (RFC 8037; the key's curve decides), ML-DSA-44/65/87 (FIPS 204,
RFC 9964), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205), and the composite ML-DSA
algorithms of draft-ietf-jose-pq-composite-sigs: ML-DSA-44-ES256, ML-DSA-65-ES256,
ML-DSA-65-ES384, ML-DSA-87-ES384 and ML-DSA-44-Ed25519 (-07 names; the ECDSA half is the -07
DER form with a 0x04 point in the public key) and ML-DSA-65-Ed25519 and ML-DSA-87-Ed448
(-03 names).

Keys load from a PKCS#8 PEM (RSA, EC, Ed25519, Ed448, ML-DSA seed form, SLH-DSA RFC 9909,
composite RFC 10073) or a private JWK (RSA, EC, OKP, AKP with ``priv``). X25519 and X448 are
key-agreement keys and are refused. Every failure raises ValueError with the reason.

RSA, ECDSA (ES256K included) and EdDSA signatures are made by joserfc's model for the alg
(``standard`` in jose.JWS_PROVIDERS); ML-DSA (cryptography), SLH-DSA (pqcrypto, because
cryptography has no SLH-DSA) and the composites are made here (``iya``). Key loading (PKCS#8,
private JWKs, the post-quantum and composite encodings) is this module's in every case. ECDSA signatures in JWS are r || s; ML-DSA and SLH-DSA are pure with an
empty context; a composite signs M' = Prefix || Label || 0x00 || PH(M) with both halves,
the ML-DSA half with the Label as its context.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa, x448, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from pqcrypto.sign import slh_dsa_sha2_128s, slh_dsa_shake_128s

from . import jose

MIN_RSA_BITS = 2048

RSA_ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
MLDSA_ALGS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SLHDSA_ALGS = ("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")
COMPOSITE_ALGS = (
    "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
    "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
)
# Every algorithm a key loaded here can sign with, in a stable order.
SIGNING_ALGS = RSA_ALGS + ("ES256", "ES384", "ES512", "ES256K", "EdDSA") + MLDSA_ALGS + SLHDSA_ALGS + COMPOSITE_ALGS
PQ_ALGS = MLDSA_ALGS + SLHDSA_ALGS + COMPOSITE_ALGS

_SHA = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
# The curve by OID (cryptography's curve name), never by size: crv, alg, field octets.
_CURVES = {
    "secp256r1": ("P-256", "ES256", 32),
    "secp384r1": ("P-384", "ES384", 48),
    "secp521r1": ("P-521", "ES512", 66),
    "secp256k1": ("secp256k1", "ES256K", 32),
}
_CRV_CURVE = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1, "secp256k1": ec.SECP256K1}
_ALG_HASH = {"ES256": "sha256", "ES384": "sha384", "ES512": "sha512", "ES256K": "sha256"}
_MLDSA = {
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey, 1312),
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, 1952),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, 2592),
}
_SLHDSA = {"SLH-DSA-SHA2-128s": slh_dsa_sha2_128s, "SLH-DSA-SHAKE-128s": slh_dsa_shake_128s}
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
# PKCS#8 / SPKI AlgorithmIdentifier OIDs (DER content octets) of the keys cryptography cannot read.
_OID_ALG = {
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "1.3.6.1.5.5.7.6.40": "ML-DSA-44-ES256",
    "1.3.6.1.5.5.7.6.45": "ML-DSA-65-ES256",
    "1.3.6.1.5.5.7.6.46": "ML-DSA-65-ES384",
    "1.3.6.1.5.5.7.6.49": "ML-DSA-87-ES384",
    "1.3.6.1.5.5.7.6.39": "ML-DSA-44-Ed25519",
    "1.3.6.1.5.5.7.6.48": "ML-DSA-65-Ed25519",
    "1.3.6.1.5.5.7.6.51": "ML-DSA-87-Ed448",
}
_ALG_OID = {alg: oid for oid, alg in _OID_ALG.items()}
_MLDSA_OID = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
              "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}
_EC_OID = {"P-256": "1.2.840.10045.3.1.7", "P-384": "1.3.132.0.34"}
_B64URL = re.compile(r"[A-Za-z0-9_-]*")


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(value, what: str) -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise ValueError(f"the JWK member {what} is not base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _int(value, what: str) -> int:
    return int.from_bytes(_b64u_decode(value, what), "big")


def _unsigned(n: int) -> bytes:
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


# --- minimal DER, only what PKCS#8 and RFC 5915 need ---------------------------------------

def _der_read(data: bytes, offset: int):
    """(tag, content, next offset) of the DER element at offset."""
    if offset + 2 > len(data):
        raise ValueError("the key's DER is truncated")
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("the key's DER length is not valid")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise ValueError("the key's DER is truncated")
    return tag, data[offset:offset + length], offset + length


def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    size = _unsigned(n)
    return bytes([tag, 0x80 | len(size)]) + size + content


def _oid_text(content: bytes) -> str:
    first = content[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _oid_der(text: str) -> bytes:
    nums = [int(part) for part in text.split(".")]
    out = bytearray([40 * nums[0] + nums[1]])
    for num in nums[2:]:
        chunk = [num & 0x7F]
        num >>= 7
        while num:
            chunk.append(0x80 | (num & 0x7F))
            num >>= 7
        out.extend(reversed(chunk))
    return _der(0x06, bytes(out))


def _pkcs8_parts(der: bytes):
    """(algorithm OID text, privateKey octets) of a PKCS#8 OneAsymmetricKey."""
    tag, body, _ = _der_read(der, 0)
    if tag != 0x30:
        raise ValueError("the key is not PKCS#8")
    tag, _version, offset = _der_read(body, 0)
    if tag != 0x02:
        raise ValueError("the key is not PKCS#8")
    tag, alg_id, offset = _der_read(body, offset)
    if tag != 0x30:
        raise ValueError("the key is not PKCS#8")
    tag, oid, _ = _der_read(alg_id, 0)
    if tag != 0x06:
        raise ValueError("the key is not PKCS#8")
    tag, private, _ = _der_read(body, offset)
    if tag != 0x04:
        raise ValueError("the key is not PKCS#8")
    return _oid_text(oid), private


def seed_of(private: bytes, size: int, what: str) -> bytes:
    """The seed of an RFC 9881 / RFC 9935 private key: seed-only ([0] IMPLICIT OCTET STRING) or both
    (SEQUENCE { seed, expandedKey }), as OpenSSL 3.5 writes by default. Expanded-only has no seed."""
    tag, content, end = _der_read(private, 0)
    if end == len(private):
        if tag == 0x80 and len(content) == size:
            return content
        if tag == 0x30:
            inner_tag, seed, _ = _der_read(content, 0)
            if inner_tag == 0x04 and len(seed) == size:
                return seed
    raise ValueError(f"the {what} private key must carry its {size}-octet seed (seed-only or seed and expanded key)")


def _pkcs8(alg: str, private: bytes) -> bytes:
    alg_id = _der(0x30, _oid_der(_ALG_OID[alg]))
    return _der(0x30, _der(0x02, b"\x00") + alg_id + _der(0x04, private))


def _ec_private_der(key: ec.EllipticCurvePrivateKey, crv: str) -> bytes:
    """RFC 5915 ECPrivateKey with the curve OID and no publicKey (RFC 10073's composite form)."""
    size = _CURVES[key.curve.name][2]
    d = key.private_numbers().private_value.to_bytes(size, "big")
    return _der(0x30, _der(0x02, b"\x01") + _der(0x04, d) + _der(0xA0, _oid_der(_EC_OID[crv])))


# --- the signer ----------------------------------------------------------------------------

class Signer:
    """One private key bound to one JWS algorithm. ``public_jwk`` is the public JWK (no kid)."""

    def __init__(self, alg: str, public_jwk: dict, sign, private_jwk: dict, algs: tuple, key=None, native=None):
        self.alg = alg
        self.public_jwk = public_jwk
        self._sign = sign
        self._private_jwk = private_jwk
        self.algs = algs
        self.key = key  # the cryptography object, where there is one (TLS needs it)
        self._native = native  # the joserfc key of a standard row (RSA, EC, OKP)

    def native_key(self):
        """The joserfc key a standard alg is signed with. ValueError for an iya key."""
        if self._native is None:
            raise ValueError(f"a {self.alg} key has no joserfc key")
        return self._native

    @property
    def kty(self) -> str:
        return self.public_jwk["kty"]

    def sign(self, data: bytes) -> bytes:
        return self._sign(self.alg, data)

    def with_alg(self, alg: str | None) -> "Signer":
        """The same key with alg, which must be one this key signs."""
        if not alg or alg == self.alg:
            return self
        if alg not in self.algs:
            raise ValueError(f"a {_describe(self)} key cannot sign {alg}; it signs {', '.join(self.algs)}")
        public = dict(self.public_jwk)
        return Signer(alg, public, self._sign, self._private_jwk, self.algs, self.key, self._native)

    def private_jwk(self) -> dict:
        """The private JWK (AKP ``priv`` is the seed or private key octets)."""
        out = dict(self._private_jwk)
        out["alg"] = self.alg
        return out

    def thumbprint(self) -> str:
        return jwk_thumbprint(self.public_jwk)


def _describe(signer: Signer) -> str:
    jwk = signer.public_jwk
    if jwk["kty"] in ("EC", "OKP"):
        return jwk["crv"]
    if jwk["kty"] == "AKP":
        return jwk["alg"]
    return jwk["kty"]


def jwk_thumbprint(jwk: dict) -> str:
    """RFC 7638 SHA-256 thumbprint; for AKP the members are alg, kty and pub (RFC 9964)."""
    kty = jwk.get("kty")
    members = {"EC": ("crv", "kty", "x", "y"), "RSA": ("e", "kty", "n"), "OKP": ("crv", "kty", "x"),
               "AKP": ("alg", "kty", "pub")}.get(kty)
    if members is None:
        raise ValueError(f"a {kty} key has no thumbprint here")
    canonical = {name: jwk.get(name) for name in members}
    raw = json.dumps(canonical, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    return b64u(hashlib.sha256(raw).digest())


def composite_message(alg: str, data: bytes) -> bytes:
    """M' = Prefix || Label || len(ctx)=0 || PH(M)."""
    _ml, _trad, _hash, prehash, label = _COMPOSITE[alg]
    digest = hashlib.shake_256(data).digest(64) if prehash == "shake256" else hashlib.new(prehash, data).digest()
    return _COMPOSITE_PREFIX + label + b"\x00" + digest


def _standard_sign(key):
    """The sign function of an RSA, EC or EdDSA key: joserfc's model for the chosen alg."""
    native = jose.import_native_key(key)

    def sign(chosen, data):
        return jose.jws_model(chosen).sign(data, native)

    return sign, native


def _rsa_signer(key: rsa.RSAPrivateKey, alg: str | None) -> Signer:
    bits = key.key_size
    if bits < MIN_RSA_BITS:
        raise ValueError(f"the RSA key has {bits} bits; at least {MIN_RSA_BITS} are required")
    numbers = key.private_numbers()
    public = numbers.public_numbers
    jwk = {"kty": "RSA", "n": b64u(_unsigned(public.n)), "e": b64u(_unsigned(public.e))}
    private = dict(jwk, d=b64u(_unsigned(numbers.d)), p=b64u(_unsigned(numbers.p)), q=b64u(_unsigned(numbers.q)),
                   dp=b64u(_unsigned(numbers.dmp1)), dq=b64u(_unsigned(numbers.dmq1)), qi=b64u(_unsigned(numbers.iqmp)))
    sign, native = _standard_sign(key)
    return Signer("RS256", jwk, sign, private, RSA_ALGS, key, native).with_alg(alg)


def _ec_signer(key: ec.EllipticCurvePrivateKey, alg: str | None) -> Signer:
    found = _CURVES.get(key.curve.name)
    if found is None:
        raise ValueError(f"the EC curve {key.curve.name} has no JWS algorithm; use P-256, P-384, P-521 or secp256k1")
    crv, curve_alg, size = found
    public = key.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": crv, "x": b64u(public.x.to_bytes(size, "big")), "y": b64u(public.y.to_bytes(size, "big"))}
    private = dict(jwk, d=b64u(key.private_numbers().private_value.to_bytes(size, "big")))
    sign, native = _standard_sign(key)
    return Signer(curve_alg, jwk, sign, private, (curve_alg,), key, native).with_alg(alg)


def _okp_signer(key, alg: str | None) -> Signer:
    crv = "Ed25519" if isinstance(key, ed25519.Ed25519PrivateKey) else "Ed448"
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": crv, "x": b64u(raw)}
    private = dict(jwk, d=b64u(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                 serialization.NoEncryption())))
    sign, native = _standard_sign(key)
    return Signer("EdDSA", jwk, sign, private, ("EdDSA",), key, native).with_alg(alg)


def _mldsa_signer(alg: str, seed: bytes, wanted: str | None, key=None) -> Signer:
    cls, pub_size = _MLDSA[alg]
    if key is None:
        if len(seed) != 32:
            raise ValueError(f"the {alg} private key must be the 32-octet seed")
        key = cls.from_seed_bytes(seed)
    pub = key.public_key().public_bytes_raw()
    jwk = {"kty": "AKP", "alg": alg, "pub": b64u(pub)}
    private = dict(jwk, priv=b64u(key.private_bytes_raw()))
    return Signer(alg, jwk, lambda _alg, data: key.sign(data), private, (alg,), key).with_alg(wanted)


def _slhdsa_signer(alg: str, sk: bytes, wanted: str | None) -> Signer:
    module = _SLHDSA[alg]
    if len(sk) != module.SECRET_KEY_SIZE:
        raise ValueError(f"the {alg} private key must be {module.SECRET_KEY_SIZE} octets")
    pub = sk[-module.PUBLIC_KEY_SIZE:]
    jwk = {"kty": "AKP", "alg": alg, "pub": b64u(pub)}
    private = dict(jwk, priv=b64u(sk))
    return Signer(alg, jwk, lambda _alg, data: module.sign(sk, data), private, (alg,)).with_alg(wanted)


def _composite_signer(alg: str, priv: bytes, wanted: str | None, form: str = "07") -> Signer:
    ml_name, trad, trad_hash, _prehash, label = _COMPOSITE[alg]
    cls, _pub_size = _MLDSA[ml_name]
    if len(priv) <= 32:
        raise ValueError(f"the {alg} private key is too short")
    ml_key = cls.from_seed_bytes(priv[:32])
    rest = priv[32:]
    if trad in ("Ed25519", "Ed448"):
        okp = ed25519.Ed25519PrivateKey if trad == "Ed25519" else ed448.Ed448PrivateKey
        try:
            trad_key = okp.from_private_bytes(rest)
        except Exception as err:
            raise ValueError(f"the {alg} {trad} private key cannot be read: {err}") from err
        trad_pub = trad_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        def trad_sign(message):
            return trad_key.sign(message)
    else:
        curve = _CRV_CURVE[trad]
        size = _CURVES[curve.name][2]
        if len(rest) == size:  # -03: the bare scalar
            form = "03"
            trad_key = ec.derive_private_key(int.from_bytes(rest, "big"), curve())
        else:
            try:
                trad_key = serialization.load_der_private_key(rest, None)
            except Exception as err:
                raise ValueError(f"the {alg} ECDSA private key is not an RFC 5915 ECPrivateKey: {err}") from err
            if not isinstance(trad_key, ec.EllipticCurvePrivateKey) or trad_key.curve.name != curve.name:
                raise ValueError(f"the {alg} ECDSA private key is not on {trad}")
        point = trad_key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        trad_pub = point if form == "07" else point[1:]

        def trad_sign(message):
            der = trad_key.sign(message, ec.ECDSA(_SHA[trad_hash]()))
            if form == "07":
                return der
            r, s = decode_dss_signature(der)
            return r.to_bytes(size, "big") + s.to_bytes(size, "big")

    pub = ml_key.public_key().public_bytes_raw() + trad_pub
    jwk = {"kty": "AKP", "alg": alg, "pub": b64u(pub)}
    private = dict(jwk, priv=b64u(priv))

    def sign(_alg, data):
        message = composite_message(alg, data)
        return ml_key.sign(message, label) + trad_sign(message)

    return Signer(alg, jwk, sign, private, (alg,)).with_alg(wanted)


def _from_crypto(key, alg: str | None) -> Signer:
    if isinstance(key, rsa.RSAPrivateKey):
        return _rsa_signer(key, alg)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return _ec_signer(key, alg)
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return _okp_signer(key, alg)
    if isinstance(key, (x25519.X25519PrivateKey, x448.X448PrivateKey)):
        raise ValueError("an X25519 or X448 key is a key-agreement key and cannot sign")
    for name, (cls, _size) in _MLDSA.items():
        if isinstance(key, cls):
            return _mldsa_signer(name, b"", alg, key)
    raise ValueError(f"a {type(key).__name__} key cannot sign a JWS here")


def _from_pem(text: str, alg: str | None) -> Signer:
    match = re.search(r"-----BEGIN PRIVATE KEY-----([\s\S]*?)-----END PRIVATE KEY-----", text)
    if match:
        try:
            der = base64.b64decode("".join(match.group(1).split()), validate=True)
        except Exception as err:
            raise ValueError(f"the private key PEM is not base64: {err}") from err
        oid, private = _pkcs8_parts(der)
        named = _OID_ALG.get(oid)
        if named in _SLHDSA:
            if len(private) == 66 and private[:2] == b"\x04\x40":  # tolerate an inner OCTET STRING
                private = private[2:]
            return _slhdsa_signer(named, private, alg)
        if named in _COMPOSITE:
            return _composite_signer(named, private, alg)
        if oid in _MLDSA_OID:
            return _mldsa_signer(_MLDSA_OID[oid], seed_of(private, 32, _MLDSA_OID[oid]), alg)
    try:
        key = serialization.load_pem_private_key(text.encode("utf-8"), password=None)
    except Exception as err:
        raise ValueError(f"the private key could not be read: {err}") from err
    return _from_crypto(key, alg)


def _from_jwk(jwk: dict, alg: str | None) -> Signer:
    kty = jwk.get("kty")
    if kty == "RSA":
        try:
            numbers = rsa.RSAPrivateNumbers(
                p=_int(jwk["p"], "p"), q=_int(jwk["q"], "q"), d=_int(jwk["d"], "d"),
                dmp1=_int(jwk["dp"], "dp"), dmq1=_int(jwk["dq"], "dq"), iqmp=_int(jwk["qi"], "qi"),
                public_numbers=rsa.RSAPublicNumbers(_int(jwk["e"], "e"), _int(jwk["n"], "n")),
            )
            key = numbers.private_key()
        except KeyError as err:
            raise ValueError(f"the RSA JWK has no {err.args[0]}") from err
        except ValueError:
            raise
        except Exception as err:
            raise ValueError(f"the RSA JWK cannot be read: {err}") from err
        return _rsa_signer(key, alg or jwk.get("alg"))
    if kty == "EC":
        curve = _CRV_CURVE.get(jwk.get("crv"))
        if curve is None:
            raise ValueError(f"the EC curve {jwk.get('crv')} has no JWS algorithm here")
        key = ec.derive_private_key(_int(jwk.get("d"), "d"), curve())
        signer = _ec_signer(key, alg or jwk.get("alg"))
        if signer.public_jwk["x"] != jwk.get("x") or signer.public_jwk["y"] != jwk.get("y"):
            raise ValueError("the EC JWK's x and y are not the public half of d")
        return signer
    if kty == "OKP":
        crv = jwk.get("crv")
        cls = {"Ed25519": ed25519.Ed25519PrivateKey, "Ed448": ed448.Ed448PrivateKey}.get(crv)
        if cls is None:
            if crv in ("X25519", "X448"):
                raise ValueError(f"an {crv} key is a key-agreement key and cannot sign")
            raise ValueError(f"the OKP curve {crv} cannot sign here")
        signer = _okp_signer(cls.from_private_bytes(_b64u_decode(jwk.get("d"), "d")), alg or jwk.get("alg"))
        if signer.public_jwk["x"] != jwk.get("x"):
            raise ValueError("the OKP JWK's x is not the public half of d")
        return signer
    if kty == "AKP":
        key_alg = jwk.get("alg")
        if key_alg not in PQ_ALGS:
            raise ValueError(f"the AKP key's alg {key_alg or '(none)'} is not a signing algorithm here")
        priv = _b64u_decode(jwk.get("priv"), "priv")
        if key_alg in _MLDSA:
            signer = _mldsa_signer(key_alg, priv, alg)
        elif key_alg in _SLHDSA:
            signer = _slhdsa_signer(key_alg, priv, alg)
        else:
            form = "07"
            pub_raw = _b64u_decode(jwk["pub"], "pub") if jwk.get("pub") else b""
            ml_pub = _MLDSA[_COMPOSITE[key_alg][0]][1]
            if _COMPOSITE[key_alg][1] in ("P-256", "P-384") and pub_raw and len(pub_raw) - ml_pub in (64, 96):
                form = "03"
            signer = _composite_signer(key_alg, priv, alg, form)
        if jwk.get("pub") and jwk["pub"] != signer.public_jwk["pub"]:
            raise ValueError(f"the {key_alg} JWK's pub is not the public half of priv")
        return signer
    raise ValueError(f"a {kty or '(no kty)'} JWK cannot sign here")


def load_signer(source, alg: str | None = None) -> Signer:
    """A Signer from a PKCS#8 PEM, a private JWK (dict or JSON text) or a cryptography key.

    alg, when given, must be one the key can sign; otherwise the key decides: RSA RS256,
    EC by curve, Ed25519/Ed448 EdDSA, AKP its alg.
    """
    if alg is not None and alg not in SIGNING_ALGS:
        raise ValueError(f"{alg} is not a signing algorithm this library offers")
    if isinstance(source, dict):
        return _from_jwk(source, alg)
    if isinstance(source, (bytes, bytearray)):
        source = bytes(source).decode("utf-8")
    if isinstance(source, str):
        text = source.strip()
        if text.startswith("{"):
            try:
                jwk = json.loads(text)
            except Exception as err:
                raise ValueError(f"the private JWK is not JSON: {err}") from err
            if not isinstance(jwk, dict):
                raise ValueError("the private JWK is not a JSON object")
            return _from_jwk(jwk, alg)
        return _from_pem(text, alg)
    return _from_crypto(source, alg)


def generate_signer(alg: str) -> Signer:
    """A new key for alg (RSA 3072 for RS*/PS*)."""
    import os

    if alg in RSA_ALGS:
        return _rsa_signer(rsa.generate_private_key(65537, 3072), alg)
    if alg in _ALG_HASH:
        crv = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "ES256K": "secp256k1"}[alg]
        return _ec_signer(ec.generate_private_key(_CRV_CURVE[crv]()), alg)
    if alg == "EdDSA":
        return _okp_signer(ed25519.Ed25519PrivateKey.generate(), alg)
    if alg in _MLDSA:
        return _mldsa_signer(alg, os.urandom(32), alg)
    if alg in _SLHDSA:
        _pk, sk = _SLHDSA[alg].keygen()
        return _slhdsa_signer(alg, sk, alg)
    if alg in _COMPOSITE:
        trad = _COMPOSITE[alg][1]
        if trad == "Ed25519":
            rest = ed25519.Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        elif trad == "Ed448":
            rest = ed448.Ed448PrivateKey.generate().private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        else:
            rest = _ec_private_der(ec.generate_private_key(_CRV_CURVE[trad]()), trad)
        return _composite_signer(alg, os.urandom(32) + rest, alg)
    raise ValueError(f"{alg} is not a signing algorithm this library offers")


def private_pem(signer: Signer) -> str:
    """The key as a PKCS#8 PEM (SLH-DSA per RFC 9909 and composites per RFC 10073 included)."""
    if signer.key is not None:
        return signer.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()).decode("ascii")
    alg = signer.public_jwk["alg"]
    priv = _b64u_decode(signer._private_jwk["priv"], "priv")
    der = _pkcs8(alg, priv)
    body = base64.b64encode(der).decode("ascii")
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN PRIVATE KEY-----\n{lines}\n-----END PRIVATE KEY-----\n"
