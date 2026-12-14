# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The embedded iya-sts PEP. The PEP is the iya-pep package; this library only wires it.

A pep section is off unless present. pdpUrl defaults to the provider's issuer
and application to clientId. signals and a PEM tlsCa follow the library unless
the section names its own. The assertion key must not be the private_key_jwt
key or the DPoP key.
"""

import importlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from .b64 import b64url_encode
from .errors import OidcError

# The same URN iya-pep publishes as POLICIES_CHANGED_EVENT. Kept here so the
# receiver can ask for it without importing the package when no PEP is configured.
POLICIES_CHANGED_EVENT = "urn:iya:sts:secevent:event-type:pep-policies-changed"

_OWN_KEY = "pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own"
_DPOP_KEY = "pep.assertionKey is the DPoP key; the PEP needs a key of its own"


class _Closed:
    """A decision that was not asked of the PDP, when iya_pep is not installed. http_status is 403."""

    def __init__(self, kind, why):
        self._kind = kind
        self._why = why

    def kind(self):
        return self._kind

    def why(self):
        return self._why

    def is_permit(self):
        return False

    def http_status(self):
        return 403

    def obligations(self):
        return []


# How to enable the PEP, named by the refusal in build(). iya-pep is the
# optional ``pep`` extra, as Rust's ``pep`` feature is optional.
INSTALL_HINT = (
    'install the optional iya-pep package: pip install "oidc-caep-risc[pep]" '
    '-r requirements-pep.txt (the iya-pep release this library is tested with)'
)


def _iya():
    """The iya_pep package, with the names this library calls even if __init__ has not re-exported them yet."""
    import iya_pep
    _export(iya_pep)
    return iya_pep


def _export(pkg):
    if getattr(pkg, "_oidc_exports", False):
        return
    for attr, mod, name in (
        ("PepConfig", "iya_pep.config", "PepConfig"),
        ("jwk_thumbprint", "iya_pep.signing", "jwk_thumbprint"),
        ("Subject", "iya_pep.subject", "Subject"),
        ("Access", "iya_pep.access", "Access"),
        ("Decision", "iya_pep.decision", "Decision"),
        ("EventStream", "iya_pep.events", "EventStream"),
        ("Catalogue", "iya_pep.authzen", "Catalogue"),
        ("Pep", "iya_pep.pep", "Pep"),
    ):
        if hasattr(pkg, attr):
            continue
        try:
            module = importlib.import_module(mod)
        except ImportError:
            continue
        value = getattr(module, name, None)
        if value is not None:
            setattr(pkg, attr, value)
    try:
        pkg._oidc_exports = True
    except Exception:
        pass


def closed_deny(why="no signed-in session"):
    """A Deny that was not asked of the PDP. The package's Decision.deny when it has one."""
    return _closed("deny", why)


def unavailable(why="no pep section is configured"):
    """An Unavailable that was not asked of the PDP (403), as Rust's Decision::Unavailable."""
    return _closed("unavailable", why)


def _closed(kind, why):
    try:
        iya_pep = _iya()
    except ImportError:
        return _Closed(kind.upper(), why)
    decision = getattr(iya_pep, "Decision", None)
    if decision is not None and hasattr(decision, kind):
        return getattr(decision, kind)(why)
    return _Closed(kind.upper(), why)


def build(config, metadata, dpop=None, key=None):
    """The PEP for this configuration, or None when there is no pep section.

    key is the private_key_jwt key the relying party loaded or was given;
    privateKeyPem in config is compared as well.

    Starts nothing. The caller starts it. A section that is not an object is refused
    before the package is imported.
    """
    if "pep" not in config or config.get("pep") is None:
        return None
    section = config.get("pep")
    if not isinstance(section, dict):
        raise OidcError("config", "pep must be an object")
    given = dict(section)
    if "signals" not in given:
        given["signals"] = config.get("signals") is not False
    tls = config.get("tlsCa")
    if "tlsCa" not in given and isinstance(tls, str) and "-----BEGIN" in tls:
        given["tlsCa"] = tls
    from_metadata = ""
    if isinstance(metadata, dict) and metadata.get("issuer"):
        from_metadata = str(metadata.get("issuer"))
    issuer = from_metadata or str(config.get("issuer") or "")
    client_id = str(config.get("clientId") or "")
    try:
        iya_pep = _iya()
    except ImportError as err:
        raise OidcError(
            "config",
            "pep is configured, and the iya-pep package is not installed: " + INSTALL_HINT,
            cause=err,
        ) from err
    try:
        pep_config = iya_pep.PepConfig.from_json(given, issuer, client_id)
        pep = _create(iya_pep, pep_config)
    except OidcError:
        raise
    except Exception as err:
        raise OidcError("config", _detail(err), cause=err) from err
    _refuse_shared_key(iya_pep, pep, key, config.get("privateKeyPem"), dpop)
    return pep


def _create(iya_pep, pep_config):
    pep_cls = iya_pep.Pep
    if hasattr(pep_cls, "create"):
        return pep_cls.create(pep_config)
    if hasattr(pep_cls, "new"):
        return pep_cls.new(pep_config)
    return pep_cls(pep_config)


def _detail(err):
    detail = getattr(err, "detail", None)
    if callable(detail):
        detail = detail()
    if not detail:
        detail = getattr(err, "message", None)
    return str(detail or err)


def _thumbprint(pep):
    if hasattr(pep, "key_thumbprint"):
        return pep.key_thumbprint()
    if hasattr(pep, "keyThumbprint"):
        return pep.keyThumbprint()
    return None


def _refuse_shared_key(iya_pep, pep, key, private_pem, dpop):
    """The PEP's key thumbprint must differ from the application's keys.

    Fails closed: a thumbprint that cannot be computed, the PEP's or a
    configured key's, refuses the configuration rather than skipping the
    comparison. Rust compares the RSA private_key_jwt key and the DPoP key;
    this also compares an EC or Ed25519 private_key_jwt key.
    """
    thumb = _thumbprint(pep)
    if not isinstance(thumb, str) or not thumb:
        raise OidcError("config", "the PEP key's thumbprint could not be computed, so it cannot be compared with the application's keys")
    if key is not None:
        _compare(iya_pep, thumb, public_jwk_of(key), _OWN_KEY, "the private_key_jwt key")
    if isinstance(private_pem, str) and private_pem.strip():
        _compare(iya_pep, thumb, public_jwk(private_pem), _OWN_KEY, "the private_key_jwt key")
    if dpop is not None:
        _compare(iya_pep, thumb, getattr(dpop, "public_jwk", None), _DPOP_KEY, "the DPoP key")


def _compare(iya_pep, thumb, jwk, refusal, what):
    own = iya_pep.jwk_thumbprint(jwk) if isinstance(jwk, dict) else None
    if not isinstance(own, str) or not own:
        raise OidcError("config", f"the thumbprint of {what} could not be computed, so it cannot be compared with the PEP key")
    if own == thumb:
        raise OidcError("config", refusal)


def public_jwk(pem):
    """The public JWK of a private key (PEM or private JWK), for a thumbprint."""
    from .signer import load_signer
    try:
        return public_jwk_of(load_signer(pem))
    except OidcError:
        raise
    except Exception as err:
        raise OidcError("config", f"the private key could not be read: {err}", cause=err) from err


def public_jwk_of(key):
    """The public JWK of a loaded private key (a signer.Signer, or RSA, EC, or Ed25519), for a thumbprint."""
    from .signer import Signer
    if isinstance(key, Signer):
        return dict(key.public_jwk)
    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey)):
        raise OidcError("config", "the private key is not an RSA, EC, or Ed25519 key")
    public = key.public_key()
    if isinstance(key, rsa.RSAPrivateKey):
        numbers = public.public_numbers()
        return {
            "e": b64url_encode(numbers.e.to_bytes(max(1, (numbers.e.bit_length() + 7) // 8), "big")),
            "kty": "RSA",
            "n": b64url_encode(numbers.n.to_bytes(max(1, (numbers.n.bit_length() + 7) // 8), "big")),
        }
    if isinstance(key, ec.EllipticCurvePrivateKey):
        size = {ec.SECP256R1: ("P-256", 32), ec.SECP384R1: ("P-384", 48), ec.SECP521R1: ("P-521", 66)}.get(type(key.curve))
        if size is None:
            raise OidcError("config", "the private key is not an RSA, EC, or Ed25519 key")
        numbers = public.public_numbers()
        return {
            "crv": size[0],
            "kty": "EC",
            "x": b64url_encode(numbers.x.to_bytes(size[1], "big")),
            "y": b64url_encode(numbers.y.to_bytes(size[1], "big")),
        }
    if isinstance(key, ed25519.Ed25519PrivateKey):
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"crv": "Ed25519", "kty": "OKP", "x": b64url_encode(raw)}
    raise OidcError("config", "the private key is not an RSA, EC, or Ed25519 key")


def subject_id(login):
    """username, else preferred_username, else sub. An empty claim is skipped."""
    claims = login.get("claims") if isinstance(login, dict) else None
    username = claims.get("username") if isinstance(claims, dict) else None
    if isinstance(username, str) and username:
        return username
    preferred = login.get("preferred_username") if isinstance(login, dict) else None
    if isinstance(preferred, str) and preferred:
        return preferred
    subject = login.get("subject") if isinstance(login, dict) else None
    return subject if isinstance(subject, str) else ""


def properties_of(login, userinfo=None):
    """ID token claims, with userinfo laid over them."""
    claims = login.get("claims") if isinstance(login, dict) else None
    properties = dict(claims) if isinstance(claims, dict) else {}
    if isinstance(userinfo, dict):
        properties.update(userinfo)
    return properties


def subject_of(login):
    return subject_with_userinfo(login, None)


def subject_with_userinfo(login, userinfo=None):
    iya_pep = _iya()
    return iya_pep.Subject.user(subject_id(login), properties_of(login, userinfo))


def _config_of(pep):
    if pep is None:
        return None
    config = getattr(pep, "config", None)
    if callable(config):
        return config()
    return config


def _mode_is_local(mode):
    if mode is None:
        return False
    name = getattr(mode, "name", None)
    if isinstance(name, str) and name.lower() == "local":
        return True
    value = getattr(mode, "value", None)
    if isinstance(value, str) and value.lower() == "local":
        return True
    text = str(mode).strip().lower()
    return text == "local" or text.endswith(".local")


def _permit_cache_ms(config):
    if config is None:
        return 0
    for name in ("permit_cache_ms", "permitCacheMs"):
        if hasattr(config, name):
            value = getattr(config, name)
            break
    else:
        if isinstance(config, dict):
            value = config.get("permitCacheMs", config.get("permit_cache_ms", 0))
        else:
            value = 0
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def wants_events(pep):
    """True for local mode, or central with a Permit cache: the receiver asks for pep-policies-changed."""
    config = _config_of(pep)
    if config is None:
        return False
    mode = getattr(config, "mode", None)
    if mode is None and isinstance(config, dict):
        mode = config.get("mode")
    return _mode_is_local(mode) or _permit_cache_ms(config) > 0


def application_of(pep):
    config = _config_of(pep)
    if config is None:
        return ""
    value = getattr(config, "application", None)
    if value is None and isinstance(config, dict):
        value = config.get("application")
    return "" if value is None else str(value)


def stream_state(name):
    """requested, excluded, or down, as the package's EventStream when it has one."""
    try:
        iya_pep = _iya()
    except ImportError:
        return str(name).lower()
    enum = getattr(iya_pep, "EventStream", None)
    if enum is not None:
        member = getattr(enum, str(name).upper(), None)
        if member is not None:
            return member
    return str(name).lower()


def status_dict(pep):
    """pep.status() as JSON-ready data. PEM and key material is left out."""
    if pep is None or not hasattr(pep, "status"):
        return None
    raw = pep.status()
    if hasattr(raw, "model_dump"):
        raw = raw.model_dump()
    if not isinstance(raw, dict):
        # vars() first. _public treats any object with a string .name as an
        # enum, and Status.name is the PEP's name, so passing Status itself
        # would drop every counter.
        try:
            import dataclasses
            if dataclasses.is_dataclass(raw):
                raw = dataclasses.asdict(raw)
            else:
                raw = {key: value for key, value in vars(raw).items() if not str(key).startswith("_")}
        except TypeError:
            raw = {"status": str(raw)}
    return _public(raw)


def _public(value):
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if _secret_key(key, item):
                continue
            out[str(key)] = _public(item)
        return out
    if isinstance(value, (list, tuple)):
        return [_public(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    enum_value = getattr(value, "value", None)
    if isinstance(enum_value, (str, int, float, bool)):
        return enum_value
    name = getattr(value, "name", None)
    if isinstance(name, str) and value.__class__.__module__ != "builtins":
        return name.lower()
    return str(value)


def _secret_key(key, value):
    name = str(key).lower()
    if name not in ("assertionkey", "privatekey", "secret", "token", "tlsca", "pem"):
        return False
    return isinstance(value, str) and ("-----BEGIN" in value or len(value) > 200)


def http_status_of(decision):
    if hasattr(decision, "http_status"):
        return int(decision.http_status())
    return int(decision.httpStatus())


def is_permit(decision):
    if hasattr(decision, "is_permit"):
        return bool(decision.is_permit())
    if hasattr(decision, "isPermit"):
        return bool(decision.isPermit())
    return http_status_of(decision) == 200


def access_of(action, resource_type, resource_id):
    iya_pep = _iya()
    return iya_pep.Access.of(action, resource_type, resource_id)
