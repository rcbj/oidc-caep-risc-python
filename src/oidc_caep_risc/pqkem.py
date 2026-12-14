# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""ML-KEM decapsulation from the 64-octet seed, the hybrid KEMs, and KMAC256.

* ML-KEM-768 and ML-KEM-1024 are cryptography's (OpenSSL), from the seed d || z.
* ML-KEM-512, which cryptography does not offer, is pqcrypto's ML-KEM-512 decapsulation; its
  expanded decapsulation key is computed here from d || z with FIPS 203 ML-KEM.KeyGen_internal
  (Algorithms 13 and 16), and the encapsulation key it yields is checked against the public key
  when one is given.
* X-Wing (draft-connolly-cfrg-xwing-kem), MLKEM768-P256 and MLKEM1024-P384
  (draft-irtf-cfrg-hybrid-kems, draft-irtf-cfrg-concrete-hybrid-kems): the 32-octet seed is
  expanded with SHAKE256 into ML-KEM's d || z and the traditional scalar; the shared secret is
  SHA3-256(ss_PQ || ss_T || ct_T || ek_T || Label).
* KMAC256 (NIST SP 800-185) over a Keccak-f[1600] written here, because neither hashlib nor
  cryptography has cSHAKE.

Every failure raises ValueError.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519

# --- Keccak-f[1600], cSHAKE256, KMAC256 ------------------------------------------------------

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _keccak_f(state: list) -> None:
    """Keccak-f[1600] on 25 lanes, state[x + 5*y]."""
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _MASK) for x in range(5)]
        for i in range(25):
            state[i] ^= d[i % 5]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                r = _ROT[x][y]
                lane = state[x + 5 * y]
                b[y + 5 * ((2 * x + 3 * y) % 5)] = ((lane << r) | (lane >> (64 - r))) & _MASK if r else lane
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        state[0] ^= rc


def _sponge(rate: int, message: bytes, suffix: int, length: int) -> bytes:
    state = [0] * 25
    padded = bytearray(message)
    padded.append(suffix)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f(state)
    out = bytearray()
    while True:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) >= length:
            return bytes(out[:length])
        _keccak_f(state)


def _left_encode(x: int) -> bytes:
    raw = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    return bytes([len(raw)]) + raw


def _right_encode(x: int) -> bytes:
    raw = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    return raw + bytes([len(raw)])


def _encode_string(s: bytes) -> bytes:
    return _left_encode(8 * len(s)) + s


def _bytepad(x: bytes, w: int) -> bytes:
    z = _left_encode(w) + x
    return z + b"\x00" * (-len(z) % w)


def cshake256(data: bytes, length: int, name: bytes = b"", custom: bytes = b"") -> bytes:
    if not name and not custom:
        return hashlib.shake_256(data).digest(length)
    return _sponge(136, _bytepad(_encode_string(name) + _encode_string(custom), 136) + data, 0x04, length)


def kmac256(key: bytes, data: bytes, length: int, custom: bytes = b"") -> bytes:
    """KMAC256(K, X, L, S) of NIST SP 800-185 section 4, L in octets."""
    new_x = _bytepad(_encode_string(key), 136) + data + _right_encode(8 * length)
    return cshake256(new_x, length, b"KMAC", custom)


# --- ML-KEM.KeyGen_internal (FIPS 203), for the expanded ML-KEM-512 key ---------------------

_Q = 3329


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


_ZETAS = [pow(17, _bitrev7(i), _Q) for i in range(128)]
_GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, _Q) for i in range(128)]


def _ntt(f: list) -> list:
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % _Q
                f[j + length] = (f[j] - t) % _Q
                f[j] = (f[j] + t) % _Q
        length //= 2
    return f


def _multiply_ntts(f: list, g: list) -> list:
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * _GAMMAS[i]) % _Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % _Q
    return h


def _sample_ntt(seed: bytes) -> list:
    stream = hashlib.shake_128(seed).digest(840)
    out = []
    pos = 0
    while len(out) < 256:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = (c1 // 16) + 16 * c2
        if d1 < _Q:
            out.append(d1)
        if d2 < _Q and len(out) < 256:
            out.append(d2)
    return out


def _cbd(data: bytes, eta: int) -> list:
    bits = [(data[i // 8] >> (i % 8)) & 1 for i in range(len(data) * 8)]
    out = []
    for i in range(256):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        out.append((x - y) % _Q)
    return out


def _encode12(f: list) -> bytes:
    out = bytearray()
    for i in range(0, 256, 2):
        a, b = f[i], f[i + 1]
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    return bytes(out)


def mlkem_expand(seed: bytes, k: int, eta1: int):
    """(ek, dk) of ML-KEM.KeyGen_internal(d, z) for module rank k."""
    if len(seed) != 64:
        raise ValueError("an ML-KEM private key is the 64-octet seed d || z")
    d, z = seed[:32], seed[32:]
    g = hashlib.sha3_512(d + bytes([k])).digest()
    rho, sigma = g[:32], g[32:]
    a_hat = [[_sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]
    n = 0
    s = []
    for _ in range(k):
        s.append(_cbd(hashlib.shake_256(sigma + bytes([n])).digest(64 * eta1), eta1))
        n += 1
    e = []
    for _ in range(k):
        e.append(_cbd(hashlib.shake_256(sigma + bytes([n])).digest(64 * eta1), eta1))
        n += 1
    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]
    t_hat = []
    for i in range(k):
        acc = list(e_hat[i])
        for j in range(k):
            prod = _multiply_ntts(a_hat[i][j], s_hat[j])
            acc = [(x + y) % _Q for x, y in zip(acc, prod)]
        t_hat.append(acc)
    ek = b"".join(_encode12(p) for p in t_hat) + rho
    dk_pke = b"".join(_encode12(p) for p in s_hat)
    dk = dk_pke + ek + hashlib.sha3_256(ek).digest() + z
    return ek, dk


# --- ML-KEM decapsulation ------------------------------------------------------------------

# name -> (rank k, eta1, encapsulation key octets, ciphertext octets)
MLKEM = {
    "ML-KEM-512": (2, 3, 800, 768),
    "ML-KEM-768": (3, 2, 1184, 1088),
    "ML-KEM-1024": (4, 2, 1568, 1568),
}
_CRYPTO_MLKEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}


class MlKemKey:
    """An ML-KEM private key held as its 64-octet seed."""

    def __init__(self, name: str, seed: bytes, public: bytes | None = None):
        if name not in MLKEM:
            raise ValueError(f"{name} is not an ML-KEM parameter set")
        if len(seed) != 64:
            raise ValueError("an ML-KEM private key is the 64-octet seed d || z")
        self.name = name
        k, eta1, ek_size, self.ct_size = MLKEM[name]
        if name in _CRYPTO_MLKEM:
            self._key = _CRYPTO_MLKEM[name].from_seed_bytes(seed)
            self.public = self._key.public_key().public_bytes_raw()
            self._dk = None
        else:
            from pqcrypto.kem import ml_kem_512

            self._key = None
            self.public, self._dk = mlkem_expand(seed, k, eta1)
            self._decaps = ml_kem_512.decaps
        if public is not None and public != self.public:
            raise ValueError(f"the {name} public key is not the one the seed makes")

    def decapsulate(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) != self.ct_size:
            raise ValueError(f"the {self.name} ciphertext must be {self.ct_size} octets")
        if self._key is not None:
            return self._key.decapsulate(ciphertext)
        return self._decaps(self._dk, ciphertext)


def mlkem_generate(name: str):
    """(64-octet seed, public key) of a new ML-KEM key."""
    import os

    seed = os.urandom(64)
    return seed, MlKemKey(name, seed).public


# --- hybrid KEMs --------------------------------------------------------------------------

_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P384_ORDER = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
# name -> (ML-KEM, group, group seed octets, scalar octets, element octets, Label)
HYBRID = {
    "X-Wing": ("ML-KEM-768", "X25519", 32, 32, 32, bytes.fromhex("5c2e2f2f5e5c")),
    "MLKEM768-P256": ("ML-KEM-768", "P-256", 128, 32, 65, b"MLKEM768-P256"),
    "MLKEM1024-P384": ("ML-KEM-1024", "P-384", 48, 48, 97, b"MLKEM1024-P384"),
}


def _random_scalar(seed: bytes, size: int, order: int) -> int:
    for start in range(0, len(seed) - size + 1, size):
        sk = int.from_bytes(seed[start:start + size], "big")
        if 0 < sk < order:
            return sk
    raise ValueError("rejection sampling failed")


class HybridKey:
    """A hybrid KEM private key held as its 32-octet seed."""

    def __init__(self, name: str, seed: bytes, public: bytes | None = None):
        if name not in HYBRID:
            raise ValueError(f"{name} is not a hybrid KEM")
        if len(seed) != 32:
            raise ValueError(f"a {name} private key is the 32-octet seed")
        ml_name, group, group_seed, size, self._elem, self._label = HYBRID[name]
        self.name = name
        full = hashlib.shake_256(seed).digest(64 + group_seed)
        self._ml = MlKemKey(ml_name, full[:64])
        seed_t = full[64:]
        if group == "X25519":
            self._group = x25519.X25519PrivateKey.from_private_bytes(seed_t)
            self._ek_t = self._group.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        else:
            curve, order = (ec.SECP256R1(), _P256_ORDER) if group == "P-256" else (ec.SECP384R1(), _P384_ORDER)
            self._group = ec.derive_private_key(_random_scalar(seed_t, size, order), curve)
            self._ek_t = self._group.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        self._curve = None if group == "X25519" else self._group.curve
        self.public = self._ml.public + self._ek_t
        self.ct_size = self._ml.ct_size + self._elem
        if public is not None and public != self.public:
            raise ValueError(f"the {name} public key is not the one the seed makes")

    def decapsulate(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) != self.ct_size:
            raise ValueError(f"the {self.name} ciphertext must be {self.ct_size} octets")
        ct_pq, ct_t = ciphertext[:self._ml.ct_size], ciphertext[self._ml.ct_size:]
        ss_pq = self._ml.decapsulate(ct_pq)
        if self._curve is None:
            ss_t = self._group.exchange(x25519.X25519PublicKey.from_public_bytes(ct_t))
        else:
            ss_t = self._group.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(self._curve, ct_t))
        return hashlib.sha3_256(ss_pq + ss_t + ct_t + self._ek_t + self._label).digest()


def hybrid_generate(name: str):
    import os

    seed = os.urandom(32)
    return seed, HybridKey(name, seed).public
