# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""DPoP (RFC 9449): a key held by this relying party, and the proofs it signs.

The key signs with any algorithm iya-sts accepts for DPoP (signer.SIGNING_ALGS): ES256 by
default, or the algorithm of the key the application supplies (dpopKey) or of dpopAlg. EdDSA
on Ed448 is refused here: iya-sts refuses an Ed448 DPoP proof until rcbj/iya-sts#2708.
"""

import hashlib
import json
import re
import threading
import time
import uuid
from urllib.parse import urlsplit, urlunsplit

from .b64 import b64url_encode
from .errors import OidcError
from .keys import load_private_key
from .signer import SIGNING_ALGS, Signer, generate_signer, jwk_thumbprint

DPOP_ALG = "ES256"  # the default
DPOP_ED448_REFUSED = ("EdDSA on Ed448 is refused for DPoP: iya-sts ties a DPoP EdDSA key to Ed25519 "
                      "until rcbj/iya-sts#2708 is fixed; use Ed25519 or another algorithm")
DPOP_MODES = ("auto", "always", "never")

_RESOURCE_NONCE = re.compile(r'error\s*=\s*"?use_dpop_nonce"?', re.IGNORECASE)
_DPOP_SCHEME = re.compile(r"(^|,)\s*DPoP(\s|$|,)", re.IGNORECASE)


def htu_of(url):
    """The htu claim: the request URL without its query and fragment (RFC 9449 section 4.2)."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def origin_of(url):
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def access_token_hash(access_token):
    """The ath claim: base64url of the SHA-256 of the access token."""
    return b64url_encode(hashlib.sha256(access_token.encode("ascii")).digest())


def load_dpop_key(pem, alg=None):
    """A DPoP Signer from a PEM, a private JWK or a cryptography key; alg (optional) must fit it."""
    signer = load_private_key(pem, alg, what="dpopKey")
    _check_dpop(signer)
    return signer


def _check_dpop(signer):
    if signer.alg == "EdDSA" and signer.public_jwk.get("crv") == "Ed448":
        raise OidcError("config", f"dpopKey: {DPOP_ED448_REFUSED}")


def is_nonce_challenge(status, oauth_error, www_authenticate):
    """True for an authorization server's 400 use_dpop_nonce or a resource server's 401 DPoP challenge."""
    if status == 400 and oauth_error == "use_dpop_nonce":
        return True
    if status == 401 and www_authenticate:
        return bool(_DPOP_SCHEME.search(www_authenticate)) and bool(_RESOURCE_NONCE.search(www_authenticate))
    return False


class DPoPKey:
    """A DPoP key pair, in memory only unless the application supplied it, and the latest nonce per origin.

    private_key is a signer.Signer, a cryptography private key, a PEM or a private JWK; without
    one a new key for alg (default ES256) is made.
    """

    def __init__(self, private_key=None, alg=None):
        if alg is not None and alg not in SIGNING_ALGS:
            raise OidcError("config", f"dpopAlg {alg} is not one of {', '.join(SIGNING_ALGS)}")
        if private_key is None:
            self._signer = generate_signer(alg or DPOP_ALG)
        elif isinstance(private_key, Signer):
            self._signer = private_key.with_alg(alg) if alg else private_key
        else:
            self._signer = load_private_key(private_key, alg, what="dpopKey")
        _check_dpop(self._signer)
        self.alg = self._signer.alg
        self.public_jwk = dict(self._signer.public_jwk)
        self._nonces = {}
        self._lock = threading.Lock()

    @property
    def thumbprint(self):
        """The RFC 7638 JWK SHA-256 thumbprint (AKP: alg, kty, pub), the value of dpop_jkt."""
        return jwk_thumbprint(self.public_jwk)

    def nonce_for(self, url):
        with self._lock:
            return self._nonces.get(origin_of(url))

    def remember(self, url, headers):
        """Keeps the DPoP-Nonce a response from url's origin carried, if any. Returns it."""
        nonce = (headers or {}).get("dpop-nonce")
        if nonce:
            with self._lock:
                self._nonces[origin_of(url)] = nonce.strip()
        return nonce

    def proof(self, method, url, access_token=None, nonce=None):
        """A DPoP proof JWT for one request. A resource request's proof carries ath."""
        header = {"typ": "dpop+jwt", "alg": self.alg, "jwk": dict(self.public_jwk)}
        payload = {
            "jti": str(uuid.uuid4()),
            "htm": method.upper(),
            "htu": htu_of(url),
            "iat": int(time.time()),
        }
        nonce = nonce if nonce is not None else self.nonce_for(url)
        if nonce:
            payload["nonce"] = nonce
        if access_token:
            payload["ath"] = access_token_hash(access_token)
        signing_input = (
            b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
            + "."
            + b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        )
        signature = self._signer.sign(signing_input.encode("ascii"))
        return signing_input + "." + b64url_encode(signature)
