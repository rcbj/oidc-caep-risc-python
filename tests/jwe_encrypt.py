# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""A test-only JWE encryptor (the stub provider's side): RSA-OAEP-256, ECDH-ES and ML-KEM-768
direct, with A256GCM, signed-then-encrypted with cty JWT as iya-sts sends it."""

import base64
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash

from oidc_caep_risc.pqkem import kmac256


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _d(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def encrypt(plaintext: str, jwk: dict, alg: str, enc: str = "A256GCM", cty="JWT", extra=None) -> str:
    header = {"alg": alg, "enc": enc, "typ": "JWT", "kid": jwk.get("kid"), **(extra or {})}
    if cty:
        header["cty"] = cty
    encrypted_key = b""
    if alg == "RSA-OAEP-256":
        cek = os.urandom(32)
        key = rsa.RSAPublicNumbers(int.from_bytes(_d(jwk["e"]), "big"), int.from_bytes(_d(jwk["n"]), "big")).public_key()
        encrypted_key = key.encrypt(cek, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))
    elif alg == "ECDH-ES":
        recipient = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + _d(jwk["x"]) + _d(jwk["y"]))
        ephemeral = ec.generate_private_key(ec.SECP256R1())
        numbers = ephemeral.public_key().public_numbers()
        header["epk"] = {"kty": "EC", "crv": "P-256", "x": _b64(numbers.x.to_bytes(32, "big")),
                         "y": _b64(numbers.y.to_bytes(32, "big"))}
        z = ephemeral.exchange(ec.ECDH(), recipient)
        other = len(enc).to_bytes(4, "big") + enc.encode() + b"\0" * 8 + (256).to_bytes(4, "big")
        cek = ConcatKDFHash(hashes.SHA256(), 32, other).derive(z)
    elif alg == "ML-KEM-768":
        shared, ciphertext = mlkem.MLKEM768PublicKey.from_public_bytes(_d(jwk["pub"])).encapsulate()
        header["ek"] = _b64(ciphertext)
        x = len(enc).to_bytes(4, "big") + enc.encode() + (256).to_bytes(4, "big")
        cek = kmac256(shared, x, 32)
    else:
        raise ValueError(alg)
    head = _b64(json.dumps(header, separators=(",", ":")).encode())
    iv = os.urandom(12)
    sealed = AESGCM(cek).encrypt(iv, plaintext.encode(), head.encode())
    return ".".join([head, _b64(encrypted_key), _b64(iv), _b64(sealed[:-16]), _b64(sealed[-16:])])
