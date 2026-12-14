# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Compact JWE decryption (RFC 7516) for what an authorization server encrypts to this client.

Key management (``alg``):

* RSA-OAEP-256 (RFC 7518 4.3, SHA-256 and MGF1-SHA-256).
* ECDH-ES, ECDH-ES+A128KW, ECDH-ES+A192KW, ECDH-ES+A256KW (RFC 7518 4.6, Concat KDF with
  SHA-256) on P-256, P-384 and P-521.
* ML-KEM-512, ML-KEM-768, ML-KEM-1024 (direct) and ML-KEM-512+A128KW, ML-KEM-768+A192KW,
  ML-KEM-1024+A256KW (draft-ietf-jose-pqc-kem-05 as iya-sts reads it): the ``ek`` header is the
  ML-KEM ciphertext, and KMAC256(SS, uint32be(len(AlgorithmID)) || AlgorithmID ||
  uint32be(L*8), L, S="") is the CEK (direct; AlgorithmID = enc) or the AES Key Wrap KEK
  (AlgorithmID = alg).
* HPKE-0 to HPKE-16 Integrated Encryption, and HPKE-n-KE Key Encryption for each of them except
  HPKE-4-KE and HPKE-6-KE (draft-ietf-jose-hpke-encrypt-22; RFC 9180 base mode, the one-stage
  SHAKE256 KDF of draft-ietf-hpke-pq for the post-quantum suites, X-Wing and the ML-KEM hybrids
  from draft-irtf-cfrg-hybrid-kems).

Content (``enc``): A128GCM, A192GCM, A256GCM; A128CBC-HS256, A192CBC-HS384, A256CBC-HS512
only with ``allow_cbc`` (RFC 7518 5.2). ``zip`` is refused.

Refused: RSA1_5, RSA-OAEP (SHA-1), dir, symmetric key wrap, PBES2 and anything else.

Every cryptographic failure (wrong key, altered ciphertext, bad tag, bad padding) raises
JweError with the same message, so the error says nothing about where decryption failed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, x448, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

from .pqkem import HYBRID, MLKEM, HybridKey, MlKemKey, hybrid_generate, kmac256, mlkem_generate

DECRYPT_FAILED = "the JWE cannot be decrypted"


class JweError(ValueError):
    """A JWE this client cannot or will not decrypt."""


# enc -> (CEK octets, kind)
ENCS = {
    "A128GCM": (16, "gcm"), "A192GCM": (24, "gcm"), "A256GCM": (32, "gcm"),
    "A128CBC-HS256": (32, "cbc"), "A192CBC-HS384": (48, "cbc"), "A256CBC-HS512": (64, "cbc"),
}
GCM_ENCS = ("A128GCM", "A192GCM", "A256GCM")
CBC_ENCS = ("A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512")

ECDH_ALGS = {"ECDH-ES": None, "ECDH-ES+A128KW": 16, "ECDH-ES+A192KW": 24, "ECDH-ES+A256KW": 32}
MLKEM_ALGS = {
    "ML-KEM-512": ("ML-KEM-512", None), "ML-KEM-768": ("ML-KEM-768", None), "ML-KEM-1024": ("ML-KEM-1024", None),
    "ML-KEM-512+A128KW": ("ML-KEM-512", 16), "ML-KEM-768+A192KW": ("ML-KEM-768", 24),
    "ML-KEM-1024+A256KW": ("ML-KEM-1024", 32),
}
_CURVES = {"P-256": (ec.SECP256R1, 32), "P-384": (ec.SECP384R1, 48), "P-521": (ec.SECP521R1, 66)}

# HPKE: alg number -> (KEM, KDF, AEAD)
# KEM: (id, kind, parameter); KDF: (id, kind, hash, Nh); AEAD: (id, kind, Nk)
_KEM_P256 = (0x0010, "dhkem", "P-256")
_KEM_P384 = (0x0011, "dhkem", "P-384")
_KEM_P521 = (0x0012, "dhkem", "P-521")
_KEM_X25519 = (0x0020, "dhkem", "X25519")
_KEM_X448 = (0x0021, "dhkem", "X448")
_KDF_SHA256 = (0x0001, "hkdf", "sha256", 32)
_KDF_SHA384 = (0x0002, "hkdf", "sha384", 48)
_KDF_SHA512 = (0x0003, "hkdf", "sha512", 64)
_KDF_SHAKE256 = (0x0011, "shake256", None, 64)
_AES128 = (0x0001, "aesgcm", 16)
_AES256 = (0x0002, "aesgcm", 32)
_CHACHA = (0x0003, "chacha", 32)
HPKE_SUITES = {
    0: (_KEM_P256, _KDF_SHA256, _AES128),
    1: (_KEM_P384, _KDF_SHA384, _AES256),
    2: (_KEM_P521, _KDF_SHA512, _AES256),
    3: (_KEM_X25519, _KDF_SHA256, _AES128),
    4: (_KEM_X25519, _KDF_SHA256, _CHACHA),
    5: (_KEM_X448, _KDF_SHA512, _AES256),
    6: (_KEM_X448, _KDF_SHA512, _CHACHA),
    7: (_KEM_P256, _KDF_SHA256, _AES256),
    8: ((0x0050, "hybrid", "MLKEM768-P256"), _KDF_SHAKE256, _AES256),
    9: ((0x0050, "hybrid", "MLKEM768-P256"), _KDF_SHAKE256, _CHACHA),
    10: ((0x647A, "hybrid", "X-Wing"), _KDF_SHAKE256, _AES256),
    11: ((0x647A, "hybrid", "X-Wing"), _KDF_SHAKE256, _CHACHA),
    12: ((0x0051, "hybrid", "MLKEM1024-P384"), _KDF_SHAKE256, _AES256),
    13: ((0x0051, "hybrid", "MLKEM1024-P384"), _KDF_SHAKE256, _CHACHA),
    14: ((0x0040, "mlkem", "ML-KEM-512"), _KDF_SHAKE256, _AES128),
    15: ((0x0041, "mlkem", "ML-KEM-768"), _KDF_SHAKE256, _AES256),
    16: ((0x0042, "mlkem", "ML-KEM-1024"), _KDF_SHAKE256, _AES256),
}
HPKE_ALGS = tuple(f"HPKE-{n}" for n in HPKE_SUITES) + tuple(f"HPKE-{n}-KE" for n in HPKE_SUITES if n not in (4, 6))
# Every alg this module decrypts, in a stable order.
KEY_MANAGEMENT_ALGS = ("RSA-OAEP-256",) + tuple(ECDH_ALGS) + tuple(MLKEM_ALGS) + HPKE_ALGS

_HPKE_RE = re.compile(r"HPKE-(\d+)(-KE)?")


def _hpke(alg: str):
    match = _HPKE_RE.fullmatch(alg or "")
    if not match or int(match.group(1)) not in HPKE_SUITES or alg not in HPKE_ALGS:
        return None
    return int(match.group(1)), bool(match.group(2))


def is_pq(alg: str) -> bool:
    """True for the ML-KEM algs and the HPKE suites whose KEM is ML-KEM or a hybrid."""
    if alg in MLKEM_ALGS:
        return True
    found = _hpke(alg)
    return bool(found) and HPKE_SUITES[found[0]][0][1] in ("mlkem", "hybrid")


PQ_ALGS = tuple(alg for alg in KEY_MANAGEMENT_ALGS if is_pq(alg))
_B64URL = re.compile(r"[A-Za-z0-9_-]*")


def _b64u(value, what: str = "value") -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise JweError(f"the JWE {what} is not base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# --- keys -----------------------------------------------------------------------------------

class DecryptionKey:
    """One private decryption key (from a private JWK) and the algs it opens."""

    def __init__(self, jwk: dict):
        if not isinstance(jwk, dict):
            raise ValueError("a decryption key is a private JWK object")
        self.jwk = jwk
        self.kid = jwk.get("kid") if isinstance(jwk.get("kid"), str) else None
        self.alg = jwk.get("alg") if isinstance(jwk.get("alg"), str) else None
        use = jwk.get("use")
        if use not in (None, "enc"):
            raise ValueError(f"the key {self.kid or ''} has use {use}, not enc")
        kty = jwk.get("kty")
        self.kty = kty
        self.crv = jwk.get("crv")
        try:
            if kty == "RSA":
                numbers = rsa.RSAPrivateNumbers(
                    p=_int(jwk["p"]), q=_int(jwk["q"]), d=_int(jwk["d"]), dmp1=_int(jwk["dp"]), dmq1=_int(jwk["dq"]),
                    iqmp=_int(jwk["qi"]), public_numbers=rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])))
                self.key = numbers.private_key()
                if self.key.key_size < 2048:
                    raise ValueError(f"the RSA key has {self.key.key_size} bits; at least 2048 are required")
            elif kty == "EC":
                curve, size = _CURVES[self.crv]
                self.key = ec.derive_private_key(_int(jwk["d"]), curve())
                public = self.key.public_key().public_numbers()
                if b64u(public.x.to_bytes(size, "big")) != jwk.get("x") or b64u(public.y.to_bytes(size, "big")) != jwk.get("y"):
                    raise ValueError("the EC key's x and y are not the public half of d")
            elif kty == "OKP" and self.crv in ("X25519", "X448"):
                cls = x25519.X25519PrivateKey if self.crv == "X25519" else x448.X448PrivateKey
                self.key = cls.from_private_bytes(_b64u(jwk["d"]))
                raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                if b64u(raw) != jwk.get("x"):
                    raise ValueError("the OKP key's x is not the public half of d")
            elif kty == "AKP":
                self.key = _akp_key(self.alg, _b64u(jwk.get("priv"), "priv"),
                                    _b64u(jwk["pub"], "pub") if jwk.get("pub") else None)
            else:
                raise ValueError(f"a {kty} {self.crv or ''} key cannot decrypt here")
        except KeyError as err:
            raise ValueError(f"the key {self.kid or ''} has no {err.args[0]}") from err
        except JweError as err:
            raise ValueError(str(err)) from err

    def fits(self, alg: str) -> bool:
        """True when this key's type (and alg, when the key names one) fits alg."""
        if self.alg and self.alg != alg:
            return False
        if alg == "RSA-OAEP-256":
            return self.kty == "RSA"
        if alg in ECDH_ALGS:
            return self.kty == "EC"
        if alg in MLKEM_ALGS:
            return self.kty == "AKP" and self.alg == alg
        found = _hpke(alg)
        if not found:
            return False
        kem = HPKE_SUITES[found[0]][0]
        if kem[1] == "dhkem":
            return (self.kty == "EC" and self.crv == kem[2]) or (self.kty == "OKP" and self.crv == kem[2])
        return self.kty == "AKP" and self.alg == alg


def _int(value) -> int:
    return int.from_bytes(_b64u(value), "big")


def _akp_key(alg, priv: bytes, pub: bytes | None):
    if alg in MLKEM_ALGS:
        return MlKemKey(MLKEM_ALGS[alg][0], priv, pub)
    found = _hpke(alg or "")
    if found:
        kem = HPKE_SUITES[found[0]][0]
        if kem[1] == "mlkem":
            return MlKemKey(kem[2], priv, pub)
        if kem[1] == "hybrid":
            return HybridKey(kem[2], priv, pub)
    raise ValueError(f"an AKP key with alg {alg or '(none)'} cannot decrypt here")


def public_jwk(jwk: dict) -> dict:
    """The public half of a private encryption JWK."""
    private = {"d", "p", "q", "dp", "dq", "qi", "oth", "priv", "k"}
    return {name: value for name, value in jwk.items() if name not in private}


def generate_key(alg: str, kid: str | None = None) -> dict:
    """A new private JWK (use enc) for alg. RSA-OAEP-256: RSA 3072; ECDH-ES*: P-256; the AKP
    algs: the seed in priv; classical HPKE: the suite's curve."""
    if alg not in KEY_MANAGEMENT_ALGS:
        raise ValueError(f"{alg} is not a key management algorithm this library decrypts")
    if alg == "RSA-OAEP-256":
        key = rsa.generate_private_key(65537, 3072)
        n = key.private_numbers()
        jwk = {"kty": "RSA", "n": _u(n.public_numbers.n), "e": _u(n.public_numbers.e), "d": _u(n.d), "p": _u(n.p),
               "q": _u(n.q), "dp": _u(n.dmp1), "dq": _u(n.dmq1), "qi": _u(n.iqmp)}
    elif alg in ECDH_ALGS:
        jwk = _ec_jwk("P-256")
    elif alg in MLKEM_ALGS:
        seed, pub = mlkem_generate(MLKEM_ALGS[alg][0])
        jwk = {"kty": "AKP", "pub": b64u(pub), "priv": b64u(seed)}
    else:
        kem = HPKE_SUITES[_hpke(alg)[0]][0]
        if kem[1] == "dhkem" and kem[2] in _CURVES:
            jwk = _ec_jwk(kem[2])
        elif kem[1] == "dhkem":
            cls = x25519.X25519PrivateKey if kem[2] == "X25519" else x448.X448PrivateKey
            key = cls.generate()
            jwk = {"kty": "OKP", "crv": kem[2],
                   "x": b64u(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
                   "d": b64u(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                               serialization.NoEncryption()))}
        elif kem[1] == "mlkem":
            seed, pub = mlkem_generate(kem[2])
            jwk = {"kty": "AKP", "pub": b64u(pub), "priv": b64u(seed)}
        else:
            seed, pub = hybrid_generate(kem[2])
            jwk = {"kty": "AKP", "pub": b64u(pub), "priv": b64u(seed)}
    jwk["use"] = "enc"
    jwk["alg"] = alg
    jwk["kid"] = kid or "enc-" + re.sub(r"[^a-z0-9]+", "-", alg.lower()).strip("-") + "-" + b64u(os.urandom(6))
    return jwk


def _u(n: int) -> str:
    return b64u(n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big"))


def _ec_jwk(crv: str) -> dict:
    curve, size = _CURVES[crv]
    key = ec.generate_private_key(curve())
    pub = key.public_key().public_numbers()
    return {"kty": "EC", "crv": crv, "x": b64u(pub.x.to_bytes(size, "big")), "y": b64u(pub.y.to_bytes(size, "big")),
            "d": b64u(key.private_numbers().private_value.to_bytes(size, "big"))}


# --- HPKE (RFC 9180, base mode, receiver only) ------------------------------------------------

def _i2osp(n: int, size: int) -> bytes:
    return n.to_bytes(size, "big")


def _lp(data: bytes) -> bytes:
    return _i2osp(len(data), 2) + data


def _hmac(hash_name: str, key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hash_name).digest()


def _labeled_extract(hash_name, suite_id, salt, label: bytes, ikm):
    return _hmac(hash_name, salt or b"\x00" * hashlib.new(hash_name).digest_size, b"HPKE-v1" + suite_id + label + ikm)


def _labeled_expand(hash_name, suite_id, prk, label: bytes, info, length):
    labeled_info = _i2osp(length, 2) + b"HPKE-v1" + suite_id + label + info
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = _hmac(hash_name, prk, block + labeled_info + bytes([counter]))
        out += block
        counter += 1
    return out[:length]


def _dhkem_decap(kem, key: DecryptionKey, enc: bytes) -> bytes:
    kem_id, _kind, group = kem
    hash_name, n_secret = {"P-256": ("sha256", 32), "P-384": ("sha384", 48), "P-521": ("sha512", 64),
                           "X25519": ("sha256", 32), "X448": ("sha512", 64)}[group]
    if group in _CURVES:
        curve = _CURVES[group][0]()
        pk_e = ec.EllipticCurvePublicKey.from_encoded_point(curve, enc)
        dh = key.key.exchange(ec.ECDH(), pk_e)
        pk_rm = key.key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    else:
        cls = x25519.X25519PublicKey if group == "X25519" else x448.X448PublicKey
        dh = key.key.exchange(cls.from_public_bytes(enc))
        pk_rm = key.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    suite_id = b"KEM" + _i2osp(kem_id, 2)
    prk = _labeled_extract(hash_name, suite_id, b"", b"eae_prk", dh)
    return _labeled_expand(hash_name, suite_id, prk, b"shared_secret", enc + pk_rm, n_secret)


def hpke_open(number: int, key: DecryptionKey, enc: bytes, info: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    """RFC 9180 SetupBaseR + Open (sequence 0)."""
    kem, kdf, aead = HPKE_SUITES[number]
    if kem[1] == "dhkem":
        shared = _dhkem_decap(kem, key, enc)
    else:
        shared = key.key.decapsulate(enc)
    suite_id = b"HPKE" + _i2osp(kem[0], 2) + _i2osp(kdf[0], 2) + _i2osp(aead[0], 2)
    nk, nn, nh = aead[2], 12, kdf[3]
    if kdf[1] == "shake256":  # one-stage KDF (draft-ietf-hpke-hpke CombineSecrets_OneStage)
        secrets = _lp(b"") + _lp(shared)
        context = b"\x00" + _lp(b"") + _lp(info)
        length = nk + nn + nh
        labeled = secrets + b"HPKE-v1" + suite_id + _lp(b"secret") + _i2osp(length, 2) + context
        secret = hashlib.shake_256(labeled).digest(length)
        aead_key, nonce = secret[:nk], secret[nk:nk + nn]
    else:
        hash_name = kdf[2]
        psk_id_hash = _labeled_extract(hash_name, suite_id, b"", b"psk_id_hash", b"")
        info_hash = _labeled_extract(hash_name, suite_id, b"", b"info_hash", info)
        context = b"\x00" + psk_id_hash + info_hash
        secret = _labeled_extract(hash_name, suite_id, shared, b"secret", b"")
        aead_key = _labeled_expand(hash_name, suite_id, secret, b"key", context, nk)
        nonce = _labeled_expand(hash_name, suite_id, secret, b"base_nonce", context, nn)
    if aead[1] == "chacha":
        return ChaCha20Poly1305(aead_key).decrypt(nonce, ciphertext, aad)
    return AESGCM(aead_key).decrypt(nonce, ciphertext, aad)


# --- content --------------------------------------------------------------------------------

def _decrypt_content(enc: str, cek: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    size, kind = ENCS[enc]
    if len(cek) != size:
        raise ValueError("CEK length")
    if kind == "gcm":
        if len(iv) != 12 or len(tag) != 16:
            raise ValueError("GCM IV or tag length")
        return AESGCM(cek).decrypt(iv, ciphertext + tag, aad)
    half = size // 2
    mac_key, enc_key = cek[:half], cek[half:]
    hash_name = {16: "sha256", 24: "sha384", 32: "sha512"}[half]
    if len(iv) != 16 or len(tag) != half:
        raise ValueError("CBC IV or tag length")
    al = _i2osp(len(aad) * 8, 8)
    expected = hmac.new(mac_key, aad + iv + ciphertext + al, hash_name).digest()[:half]
    if not hmac.compare_digest(expected, tag):
        raise ValueError("tag")
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("CBC length")
    decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    pad = padded[-1]
    if not 1 <= pad <= 16 or padded[-pad:] != bytes([pad]) * pad:
        raise ValueError("padding")
    return padded[:-pad]


def _concat_kdf(z: bytes, algorithm_id: str, apu: bytes, apv: bytes, length: int) -> bytes:
    other = _lp4(algorithm_id.encode("ascii")) + _lp4(apu) + _lp4(apv) + _i2osp(length * 8, 4)
    return ConcatKDFHash(hashes.SHA256(), length, other).derive(z)


def _lp4(data: bytes) -> bytes:
    return _i2osp(len(data), 4) + data


def _mlkem_kdf(ss: bytes, algorithm_id: str, length: int) -> bytes:
    x = _i2osp(len(algorithm_id), 4) + algorithm_id.encode("ascii") + _i2osp(length * 8, 4)
    return kmac256(ss, x, length)


# --- decryption -----------------------------------------------------------------------------

def parse_header(token: str) -> dict:
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 5:
        raise JweError("the token is not a compact JWE")
    try:
        header = json.loads(_b64u(parts[0], "header").decode("utf-8"))
    except JweError:
        raise
    except Exception as err:
        raise JweError("the JWE header is not JSON") from err
    if not isinstance(header, dict):
        raise JweError("the JWE header is not a JSON object")
    return header


def decrypt(token: str, keys, allow_cbc: bool = False, algs=None) -> tuple:
    """(protected header, plaintext octets) of a compact JWE, or JweError.

    keys: DecryptionKey objects or private JWKs. A key whose kid matches the header's is tried
    first, then every key that fits alg. algs, when given, narrows the accepted alg values.
    """
    header = parse_header(token)
    head_b64, ek_b64, iv_b64, ct_b64, tag_b64 = token.split(".")
    alg, enc = header.get("alg"), header.get("enc")
    if "zip" in header:
        raise JweError("a compressed (zip) JWE is refused")
    if "crit" in header:
        raise JweError("the JWE header has a crit member this client does not understand")
    if not isinstance(alg, str) or alg not in KEY_MANAGEMENT_ALGS or (algs is not None and alg not in algs):
        raise JweError(f"the JWE alg {alg} is not one this client decrypts")
    hpke = _hpke(alg)
    integrated = bool(hpke) and not hpke[1]
    if integrated:
        if enc is not None:
            raise JweError(f"{alg} Integrated Encryption carries no enc")
    else:
        if enc not in ENCS:
            raise JweError(f"the JWE enc {enc} is not one this client decrypts")
        if enc in CBC_ENCS and not allow_cbc:
            raise JweError(f"the JWE enc {enc} (AES-CBC with HMAC) is refused unless CBC is allowed")
    candidates = []
    for key in keys or []:
        if not isinstance(key, DecryptionKey):
            try:
                key = DecryptionKey(key)
            except ValueError:
                continue
        if key.fits(alg):
            candidates.append(key)
    kid = header.get("kid")
    candidates.sort(key=lambda k: 0 if kid and k.kid == kid else 1)
    if not candidates:
        raise JweError(f"this client holds no decryption key for {alg}")
    aad = head_b64.encode("ascii")
    try:
        encrypted_key, iv, ciphertext, tag = (_b64u(ek_b64), _b64u(iv_b64), _b64u(ct_b64), _b64u(tag_b64))
    except JweError:
        raise JweError(DECRYPT_FAILED) from None
    for key in candidates:
        try:
            if integrated:
                if iv or tag:
                    raise ValueError("Integrated HPKE has empty IV and tag")
                return header, hpke_open(hpke[0], key, encrypted_key, b"", aad, ciphertext)
            cek = _unwrap(alg, enc, header, key, encrypted_key)
            return header, _decrypt_content(enc, cek, iv, ciphertext, tag, aad)
        except Exception:
            continue
    raise JweError(DECRYPT_FAILED)


def _unwrap(alg: str, enc: str, header: dict, key: DecryptionKey, encrypted_key: bytes) -> bytes:
    cek_size = ENCS[enc][0]
    if alg == "RSA-OAEP-256":
        return key.key.decrypt(encrypted_key, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
    if alg in ECDH_ALGS:
        epk = header.get("epk")
        if not isinstance(epk, dict) or epk.get("kty") != "EC" or epk.get("crv") != key.crv:
            raise ValueError("epk")
        curve, size = _CURVES[key.crv]
        x, y = _b64u(epk.get("x")), _b64u(epk.get("y"))
        if len(x) != size or len(y) != size:
            raise ValueError("epk")
        z = key.key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve(), b"\x04" + x + y))
        apu = _b64u(header["apu"]) if "apu" in header else b""
        apv = _b64u(header["apv"]) if "apv" in header else b""
        kw = ECDH_ALGS[alg]
        if kw is None:
            if encrypted_key:
                raise ValueError("direct key agreement has no encrypted key")
            return _concat_kdf(z, enc, apu, apv, cek_size)
        return aes_key_unwrap(_concat_kdf(z, alg, apu, apv, kw), encrypted_key)
    if alg in MLKEM_ALGS:
        ss = key.key.decapsulate(_b64u(header.get("ek"), "ek"))
        kw = MLKEM_ALGS[alg][1]
        if kw is None:
            if encrypted_key:
                raise ValueError("direct ML-KEM has no encrypted key")
            return _mlkem_kdf(ss, enc, cek_size)
        return aes_key_unwrap(_mlkem_kdf(ss, alg, kw), encrypted_key)
    number, _ke = _hpke(alg)
    info = b"JOSE-HPKE rcpt\xff" + enc.encode("ascii") + b"\xff"
    cek = hpke_open(number, key, _b64u(header.get("ek"), "ek"), info, b"", encrypted_key)
    return cek
