# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The embedded PEP's wiring. The engine is iya-pep's own suite.

Most of these use a stand-in for iya_pep. The key refusal uses the real
package, so it compares real JWK thumbprints. A present pep section with the
package missing is refused.
"""

import json
import sys
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from oidc_caep_risc import OidcError, RelyingParty, SignalsReceiver, resolve_config
from oidc_caep_risc.pep import (
    POLICIES_CHANGED_EVENT,
    closed_deny,
    public_jwk,
    status_dict,
    stream_state,
    subject_id,
    wants_events,
)
from oidc_caep_risc.ssf.events import DEFAULT_EVENTS_REQUESTED

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import configure_iya_sts as install  # noqa: E402


def _pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


_RSA = _pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))
_EC = _pem(ec.generate_private_key(ec.SECP256R1()))


def _metadata(issuer="https://idp.example/realm/r1"):
    return {
        "issuer": issuer,
        "authorization_endpoint": issuer + "/authorize",
        "token_endpoint": issuer + "/oauth2/token",
        "jwks_uri": issuer + "/jwks",
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"],
        "code_challenge_methods_supported": ["S256"],
        "dpop_signing_alg_values_supported": ["ES256"],
    }


def _base(**extra):
    config = {
        "metadata": _metadata(),
        "clientId": "my-app",
        "clientSecret": "secret",
        "redirectUri": "http://127.0.0.1/callback",
        "tokenEndpointAuthMethod": "client_secret_basic",
        "signals": False,
    }
    config.update(extra)
    return config


class _Config:
    def __init__(self, section, issuer, client_id):
        self.section = dict(section)
        self.issuer = issuer
        self.client_id = client_id
        self.mode = section.get("mode") or "local"
        self.application = section.get("application") or client_id
        self.pdp_url = section.get("pdpUrl") or issuer
        self.signals = section.get("signals")
        self.tls_ca = section.get("tlsCa") or ""
        self.name = section.get("name") or ""
        self.permit_cache_ms = int(section.get("permitCacheMs") or 0)


class _Pep:
    def __init__(self, config):
        self._config = config
        self.started = False
        self.thumb = "same"
        self.streams = []

    @classmethod
    def create(cls, config):
        return cls(config)

    def config(self):
        return self._config

    def start(self):
        self.started = True

    def key_thumbprint(self):
        return self.thumb

    def set_event_stream(self, state):
        self.streams.append(state)

    def status(self):
        return {"mode": self._config.mode, "registered": True}


def _install_fake(thumbprint):
    package = types.ModuleType("iya_pep")
    package.PepConfig = type("PepConfig", (), {"from_json": staticmethod(lambda section, issuer, client: _Config(section, issuer, client))})
    package.Pep = _Pep
    package.jwk_thumbprint = thumbprint
    package.Decision = type("Decision", (), {"deny": staticmethod(lambda why: types.SimpleNamespace(why=why, http_status=lambda: 403))})
    saved = sys.modules.get("iya_pep")
    sys.modules["iya_pep"] = package
    return package, saved


def _restore(saved):
    if saved is None:
        sys.modules.pop("iya_pep", None)
    else:
        sys.modules["iya_pep"] = saved


def test_a_non_object_is_refused_before_the_package():
    with pytest.raises(OidcError, match="pep must be an object") as caught:
        resolve_config({
            "metadataUrl": "https://idp.example/.well-known/openid-configuration",
            "clientId": "my-app",
            "clientSecret": "secret",
            "redirectUri": "http://127.0.0.1/callback",
            "pep": "on",
        }, "/tmp")
    assert caught.value.code == "config"
    saved = sys.modules.get("iya_pep")
    sys.modules["iya_pep"] = None
    try:
        with pytest.raises(OidcError, match="pep must be an object"):
            RelyingParty.create(_base(pep="on"))
    finally:
        _restore(saved)


def test_a_section_needs_the_package():
    saved = sys.modules.get("iya_pep")
    sys.modules["iya_pep"] = None
    try:
        with pytest.raises(OidcError, match="iya-pep") as caught:
            RelyingParty.create(_base(pep={"name": "pep-demo", "mode": "local", "assertionKey": "pep.pem"}))
    finally:
        _restore(saved)
    assert caught.value.code == "config"
    # The package is the optional pep extra; the message says how to enable it.
    assert "pep is configured, and the iya-pep package is not installed" in str(caught.value)
    assert 'oidc-caep-risc[pep]' in str(caught.value)
    assert "develop" not in str(caught.value)


def test_resolve_config_keeps_a_pep_section_and_add_subjects_only_when_named():
    directory = "/tmp"
    file = {
        "metadataUrl": "https://idp.example/.well-known/openid-configuration",
        "clientId": "my-app",
        "clientSecret": "secret",
        "redirectUri": "http://127.0.0.1/callback",
        "ssf": {"transmitter": "https://idp.example/", "pollIntervalMs": 3000},
        "pep": {"name": "pep-demo", "mode": "central", "assertionKey": "generated/pep-key.pem", "extra": 1},
    }
    kept = resolve_config(file, directory)
    assert kept["pep"]["name"] == "pep-demo"
    assert kept["pep"]["extra"] == 1
    assert kept["ssf"] == {"transmitter": "https://idp.example", "pollIntervalMs": 3000}
    assert "addSubjects" not in kept["ssf"]
    added = resolve_config({**file, "ssf": {**file["ssf"], "addSubjects": False}}, directory)
    assert added["ssf"]["addSubjects"] is False
    with pytest.raises(OidcError, match="ssf.addSubjects must be true or false"):
        resolve_config({**file, "signals": False, "ssf": {"addSubjects": "yes"}}, directory)


# The key refusal runs against the real iya-pep package, so it compares real
# JWK thumbprints. Every PEP below points at a closed local port: a refusal
# comes before anything is sent.
_ED = _pem(ed25519.Ed25519PrivateKey.generate())


def _real_section(tmp_path, pem, name="pep.pem"):
    path = tmp_path / name
    path.write_text(pem, encoding="utf-8")
    path.chmod(0o600)
    return {"name": "pep-demo", "assertionKey": str(path), "pdpUrl": "http://127.0.0.1:9"}


def test_the_pep_key_must_differ_from_the_private_key_jwt_key(tmp_path):
    with pytest.raises(OidcError, match="pep.assertionKey is the private_key_jwt key") as caught:
        RelyingParty.create(_base(privateKeyPem=_RSA, pep=_real_section(tmp_path, _RSA)))
    assert caught.value.code == "config"
    assert str(caught.value) == "pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own"


def test_the_pep_key_must_differ_from_an_ec_private_key_jwt_key(tmp_path):
    with pytest.raises(OidcError, match="pep.assertionKey is the private_key_jwt key"):
        RelyingParty.create(_base(privateKeyPem=_EC, privateKeyAlg="ES256", pep=_real_section(tmp_path, _EC)))


def test_the_pep_key_must_differ_from_the_dpop_key(tmp_path):
    with pytest.raises(OidcError, match="pep.assertionKey is the DPoP key") as caught:
        RelyingParty.create(_base(
            dpop="always",
            dpopKey=_EC,
            privateKeyPem=_RSA,
            pep=_real_section(tmp_path, _EC),
        ))
    assert str(caught.value) == "pep.assertionKey is the DPoP key; the PEP needs a key of its own"


def test_a_key_passed_to_the_constructor_is_compared(tmp_path):
    from oidc_caep_risc.keys import load_private_key

    key = load_private_key(_RSA, "RS256")
    config = _base(pep=_real_section(tmp_path, _RSA))
    with pytest.raises(OidcError, match="pep.assertionKey is the private_key_jwt key"):
        RelyingParty(config, config["metadata"], key=key)


def test_a_key_whose_thumbprint_cannot_be_computed_is_refused(tmp_path, monkeypatch):
    import iya_pep
    from oidc_caep_risc.pep import build

    config = _base(privateKeyPem=_RSA, pep=_real_section(tmp_path, _EC))
    monkeypatch.setattr(iya_pep, "jwk_thumbprint", lambda jwk: None)
    with pytest.raises(OidcError, match="could not be computed") as caught:
        build(config, config["metadata"])
    assert caught.value.code == "config"


def test_an_ed25519_key_is_compared(tmp_path, monkeypatch):
    import iya_pep
    from oidc_caep_risc.keys import load_private_key
    from oidc_caep_risc.pep import build

    config = _base(pep=_real_section(tmp_path, _EC))
    monkeypatch.setattr(iya_pep.Pep, "key_thumbprint", lambda self: iya_pep.jwk_thumbprint(public_jwk(_ED)))
    with pytest.raises(OidcError, match="pep.assertionKey is the private_key_jwt key"):
        build(config, config["metadata"], key=load_private_key(_ED, "EdDSA"))


def test_a_pep_key_without_a_thumbprint_is_refused(tmp_path, monkeypatch):
    import iya_pep
    from oidc_caep_risc.pep import build

    config = _base(privateKeyPem=_RSA, pep=_real_section(tmp_path, _EC))
    monkeypatch.setattr(iya_pep.Pep, "key_thumbprint", lambda self: "")
    with pytest.raises(OidcError, match="could not be computed") as caught:
        build(config, config["metadata"])
    assert caught.value.code == "config"


def test_distinct_keys_are_accepted(tmp_path):
    from oidc_caep_risc.keys import load_private_key
    from oidc_caep_risc.pep import build

    config = _base(privateKeyPem=_RSA, pep=_real_section(tmp_path, _EC))
    pep = build(config, config["metadata"], key=load_private_key(_RSA, "RS256"))
    assert pep is not None and pep.key_thumbprint()


def test_a_distinct_key_starts_and_the_section_inherits_defaults():
    package, saved = _install_fake(lambda jwk: "app-thumb")
    chain = "-----BEGIN CERTIFICATE-----\nchain\n-----END CERTIFICATE-----\n"
    try:
        rp = RelyingParty.create(_base(
            tlsCa=chain,
            pep={"name": "pep-demo", "assertionKey": "generated/pep-key.pem"},
        ))
    finally:
        _restore(saved)
    pep = rp.pep()
    assert pep is not None and pep.started
    assert pep.config().application == "my-app"
    assert pep.config().pdp_url == "https://idp.example/realm/r1"
    assert pep.config().signals is False
    assert "BEGIN CERTIFICATE" in pep.config().tls_ca
    assert pep.config().mode == "local"

def test_with_no_pep_section_a_decision_is_unavailable():
    off = RelyingParty.create(_base())
    assert off.pep() is None
    for decision in (off.decide({"subject": "sub"}, object()), off.decide_session("no-such-session", object())):
        assert decision.http_status() == 403
        assert decision.is_permit() is False
        assert str(getattr(decision.kind(), "value", decision.kind())).upper() == "UNAVAILABLE"
        assert decision.why() == "no pep section is configured"


def test_decide_session_denies_a_missing_sign_in_without_the_package():
    saved = sys.modules.get("iya_pep")
    sys.modules["iya_pep"] = None
    try:
        decision = closed_deny("no signed-in session")
    finally:
        _restore(saved)
    assert decision.http_status() == 403
    assert wants_events(None) is False
    assert subject_id({"preferred_username": "alice", "subject": "sub", "claims": {"username": "oidc-demo-user"}}) == "oidc-demo-user"
    assert subject_id({"preferred_username": "alice", "subject": "sub"}) == "alice"
    assert subject_id({"subject": "sub"}) == "sub"
    hidden = status_dict(types.SimpleNamespace(status=lambda: {
        "mode": "local",
        "registered": True,
        "assertionKey": "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n",
        "note": "x" * 20,
    }))
    assert hidden["mode"] == "local"
    assert "assertionKey" not in hidden
    assert stream_state("requested") in ("requested",) or getattr(stream_state("requested"), "value", None) == "requested"


def test_wants_events_for_local_and_for_a_permit_cache():
    class Config:
        def __init__(self, mode, cache):
            self.mode = mode
            self.permitCacheMs = cache

    class Pep:
        def __init__(self, mode, cache):
            self._config = Config(mode, cache)

        def config(self):
            return self._config

    assert wants_events(Pep("local", 0)) is True
    assert wants_events(Pep("central", 0)) is False
    assert wants_events(Pep("central", 1000)) is True


class _Party:
    def __init__(self, pep, add_subjects=None):
        ssf = {"transmitter": "http://127.0.0.1:9"}
        if add_subjects is not None:
            ssf["addSubjects"] = add_subjects
        self.config = {"ssf": ssf}
        self._pep = pep

    def pep(self):
        return self._pep


class _StreamPep:
    def __init__(self, mode="local", application="my-app"):
        self.config = types.SimpleNamespace(mode=mode, application=application, permit_cache_ms=0)
        self.streams = []
        self.events = []

    def set_event_stream(self, state):
        self.streams.append(getattr(state, "value", state))

    def on_policy_event(self, payload):
        self.events.append(payload)


def _receiver(pep, add_subjects=None):
    notes = []
    receiver = SignalsReceiver(
        "http://127.0.0.1:9", lambda sessions, event=None: None, relying_party=_Party(pep, add_subjects), on_error=notes.append
    )
    calls = []

    def call(method, url, body=None):
        calls.append((method, url, body))
        if method == "PATCH":
            if body and body.get("refuse"):
                return {"status": 400, "json": {"error": "no"}}
            echoed = dict(body or {})
            echoed["delivery"] = {"endpoint_url": "http://127.0.0.1:9/poll"}
            return {"status": 200, "json": echoed}
        return {"status": 201, "json": {}}

    receiver._call = call
    return receiver, calls, notes


def test_the_receiver_asks_for_the_policy_event_and_subjects():
    pep = _StreamPep()
    receiver, calls, notes = _receiver(pep)
    assert POLICIES_CHANGED_EVENT in receiver._events_requested
    receiver._running = True
    receiver._config = {
        "issuer": "https://idp.example",
        "add_subject_endpoint": "http://127.0.0.1:9/add",
        "remove_subject_endpoint": "http://127.0.0.1:9/remove",
    }
    receiver._stream = {
        "stream_id": "s1",
        "events_delivered": [POLICIES_CHANGED_EVENT],
        "events_requested": [],
    }
    receiver._remember_pep_stream(receiver._stream)
    receiver._report_pep(receiver._pep_stream)
    assert pep.streams[-1] == "requested"
    receiver._application_added()
    opaque = [body["subject"] for _method, url, body in calls if url.endswith("/add")]
    assert {"format": "opaque", "id": "my-app"} in opaque
    receiver.track({"local_id": "a", "person": "user-1", "email": "A@Example.com"})
    assert {"format": "iss_sub", "iss": "https://idp.example", "sub": "user-1"} in [
        body["subject"] for _method, url, body in calls if url.endswith("/add")
    ]
    assert calls[-1][2]["verified"] is True
    receiver.track({"local_id": "b", "person": "user-1", "email": "A@Example.com"})
    receiver.untrack("a")
    assert not [url for _method, url, _body in calls if url.endswith("/remove")]
    receiver.untrack("b")
    removed = [body["subject"] for _method, url, body in calls if url.endswith("/remove")]
    assert removed == [{"format": "iss_sub", "iss": "https://idp.example", "sub": "user-1"}]
    assert not any(body["subject"].get("format") == "opaque" for _m, url, body in calls if url.endswith("/remove"))
    before = len(calls)
    receiver._running = False
    receiver.track({"local_id": "c", "person": "user-2"})
    assert len(calls) == before
    receiver._policy_event({"payload": {"syncToken": "n"}})
    assert pep.events == [{"syncToken": "n"}]
    receiver.stop()
    assert pep.streams[-1] == "down"
    assert notes == []


def test_a_reused_stream_is_patched_and_a_refusal_still_starts():
    pep = _StreamPep()
    receiver, calls, notes = _receiver(pep)
    stream = {"stream_id": "s1", "events_requested": ["https://example/other"], "delivery": {"endpoint_url": "http://127.0.0.1:9/poll"}}
    updated = receiver._with_requested_events(stream, "http://127.0.0.1:9/stream")
    assert POLICIES_CHANGED_EVENT in updated["events_requested"]
    assert any(method == "PATCH" for method, _url, _body in calls)
    bare = {"stream_id": "s9"}
    assert receiver._with_requested_events(bare, "http://127.0.0.1:9/stream") is bare

    def refuse(method, url, body=None):
        calls.append((method, url, body))
        return {"status": 403, "json": {"error": "no"}}

    receiver._call = refuse
    left = receiver._with_requested_events(stream, "http://127.0.0.1:9/stream")
    assert left["stream_id"] == "s1"
    assert notes and "answered 403" in notes[-1]


def test_subjects_can_be_turned_off_and_email_is_the_fallback():
    quiet = SignalsReceiver("http://127.0.0.1:9", lambda sessions, event=None: None)
    assert quiet._events_requested == list(DEFAULT_EVENTS_REQUESTED)
    pep = _StreamPep()
    receiver, calls, _notes = _receiver(pep, add_subjects=False)
    assert POLICIES_CHANGED_EVENT in receiver._events_requested
    receiver._running = True
    receiver._config = {"issuer": "", "add_subject_endpoint": "http://127.0.0.1:9/add", "remove_subject_endpoint": "http://127.0.0.1:9/remove"}
    receiver._stream = {"stream_id": "s1"}
    receiver._application_added()
    receiver.track({"local_id": "a", "person": "user-1", "email": "A@Example.com"})
    assert calls == []
    receiver, calls, _notes = _receiver(pep, add_subjects=True)
    receiver._running = True
    receiver._config = {"issuer": "", "add_subject_endpoint": "http://127.0.0.1:9/add", "remove_subject_endpoint": "http://127.0.0.1:9/remove"}
    receiver._stream = {"stream_id": "s1"}
    receiver.track({"local_id": "e", "email": "A@Example.com"})
    assert calls[-1][2]["subject"] == {"format": "email", "email": "a@example.com"}
    receiver.track({"local_id": "p", "person": "user-1"})
    assert len(calls) == 1


def test_configure_pep_flags_and_the_section_writer():
    assert install.parse_args(["--pep"])["pep"] == "local"
    assert install.parse_args(["--pep", "central", "--dry-run"])["pep"] == "central"
    assert install.parse_args(["--dry-run", "--pep"])["dryRun"] is True
    # Each language's demo has its own PEP account: a shared one is re-bound by whichever installs last.
    assert install.PEP_NAME == "pep-oidc-caep-risc-python-demo"
    assert install.parse_args([])["pepName"] == install.PEP_NAME
    text = install.orders_policy()
    assert "urn:example:acr" in text
    assert 'attr1 == "abc123"' in text
    assert "deny" in text
    plan = install.pep_plan({"clientId": "my-app"}, "https://idp.example", "pep-oidc-caep-risc-python-demo", "local")
    assert any("pep-oidc-caep-risc-python-demo" in line and "local" in line for line in plan)
    import tempfile
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "oidc.json"
        path.write_text(json.dumps({"clientId": "my-app", "pep": {"heartbeatIntervalMs": 1000}}) + "\n", encoding="utf-8")
        install.write_pep_section(path, "pep-oidc-caep-risc-python-demo", "central")
        written = json.loads(path.read_text(encoding="utf-8"))
        assert written["pep"]["mode"] == "central"
        assert written["pep"]["name"] == "pep-oidc-caep-risc-python-demo"
        assert written["pep"]["assertionKey"] == install.PEP_KEY_IN_SECTION
        assert written["pep"]["heartbeatIntervalMs"] == 1000
        assert written["clientId"] == "my-app"
