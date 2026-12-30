# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The session token cache: sealed entries, key providers, hashed slots, lifetimes,
compare-and-set refresh, Shared Signals revocation through the store, and redaction."""

import base64
import hashlib
import hmac
import json
import logging
import os
import subprocess
import sys
import threading
import time

import pytest

from oidc_caep_risc import (
    EVENT,
    CallbackCacheKeyProvider,
    MemorySessionTokenStore,
    OidcError,
    RandomCacheKeyProvider,
    RelyingParty,
    SessionTokenCache,
    SessionTokenStore,
    SignalsReceiver,
    StaticCacheKeyProvider,
    TokenSet,
)
from oidc_caep_risc import token_cache
from oidc_caep_risc.ssf.events import DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED
from oidc_caep_risc.token_cache import AAD_LABEL, DEFAULT_ABSOLUTE_LIFETIME_MS, DEFAULT_IDLE_TIMEOUT_MS, SealedCache

from test_ssf import _Quiet, _deliver, _start_transmitter

KEY_1 = bytes(range(32))
KEY_2 = bytes(range(32, 64))
INDEX = bytes(range(64, 96))
SECRET = "a-client-secret-that-is-long-enough-for-every-hmac-alg-0123456789"


def _metadata(base="https://op.example", dpop=False):
    doc = {
        "issuer": base,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "jwks_uri": f"{base}/jwks",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }
    if dpop:
        doc["dpop_signing_alg_values_supported"] = ["ES256"]
    return doc


def _rp(store=None, provider=None, metadata=None, **over):
    config = {
        "clientId": "my-app",
        "clientSecret": SECRET,
        "tokenEndpointAuthMethod": "client_secret_basic",
        "redirectUri": "http://localhost:3000/callback",
        "scopes": "openid ssf.manage",
    }
    config.update(over)
    return RelyingParty(config, metadata or _metadata(), session_store=store, cache_key_provider=provider)


def _login(person="alice", sid="IDP-1", token="AT-1", refresh="RT-1", expires_in=600, email=None, verified=True):
    login = {
        "subject": person, "issuer": "https://op.example", "claims": {"sub": person},
        "access_token": token, "id_token": "ID-" + token, "token_type": "Bearer",
        "refresh_token": refresh, "expires_at": time.time() + expires_in,
    }
    if sid:
        login["sid"] = sid
    if email:
        login["email"] = email
        login["claims"]["email"] = email
        if verified:
            login["claims"]["email_verified"] = True
    return login


def _static():
    return StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX)


class _JsonStore(SessionTokenStore):
    """An application store without compare_and_set, holding JSON text as Redis or SQL would."""

    def __init__(self):
        self.rows = {}
        self.lock = threading.Lock()

    def get(self, slot):
        with self.lock:
            raw = self.rows.get(slot)
        return json.loads(raw) if raw else None

    def set(self, slot, record):
        with self.lock:
            self.rows[slot] = json.dumps(record)

    def delete(self, slot):
        with self.lock:
            self.rows.pop(slot, None)


class _CasStore(_JsonStore):
    def compare_and_set(self, slot, expected_version, record):
        with self.lock:
            raw = self.rows.get(slot)
            have = json.loads(raw)["version"] if raw else None
            if (raw is None) != (expected_version is None) or have != expected_version:
                return False
            if record is None:
                self.rows.pop(slot, None)
            else:
                self.rows[slot] = json.dumps(record)
            return True


# -- 1, 2: sealed entries and key providers ----------------------------------------------------


def test_the_default_store_is_sealed_with_a_random_key_and_holds_no_token_or_identifier():
    rp = _rp()
    assert isinstance(rp.sessions, SessionTokenCache) and rp.sessions.encrypted
    rp.remember_session("browser-1", _login(email="Alice@Example.com"))
    dumped = json.dumps({slot: rp.sessions.store.get(slot) for slot in rp.sessions.store.slots()})
    for clear in ("AT-1", "RT-1", "ID-AT-1", "browser-1", "alice", "IDP-1", "alice@example.com"):
        assert clear not in dumped
    record = rp.sessions.store.get(rp.sessions.slot("browser-1"))
    assert set(record) == {"v", "kid", "nonce", "ct", "version", "generation"} and record["v"] == 1
    assert len(base64.urlsafe_b64decode(record["nonce"] + "==")) == 12
    assert rp.session("browser-1")["access_token"] == "AT-1"
    # Two clients never share the random key.
    assert _rp().sessions._provider.current()[1] != rp.sessions._provider.current()[1]


def test_a_fresh_nonce_per_write():
    cache = SessionTokenCache(_CasStore(), cache_key_provider=_static())
    nonces = set()
    for _ in range(50):
        cache.set("s", _login())
        nonces.add(cache.store.get(cache.slot("s"))["nonce"])
    assert len(nonces) == 50


def test_an_envelope_moved_to_another_slot_or_tampered_with_does_not_open_and_is_deleted():
    store = _CasStore()
    cache = SessionTokenCache(store, cache_key_provider=_static())
    cache.set("s1", _login())
    cache.set("s2", _login(person="bob", sid="IDP-2", token="AT-2"))
    moved = store.get(cache.slot("s1"))
    store.set(cache.slot("s2"), moved)
    assert cache.get("s2") is None
    assert store.get(cache.slot("s2")) is None
    record = store.get(cache.slot("s1"))
    ct = bytearray(base64.urlsafe_b64decode(record["ct"] + "=="))
    ct[0] ^= 1
    record["ct"] = base64.urlsafe_b64encode(bytes(ct)).rstrip(b"=").decode()
    store.set(cache.slot("s1"), record)
    assert cache.get("s1") is None
    assert store.get(cache.slot("s1")) is None
    # Another namespace (the AAD) does not open it either.
    cache.set("s3", _login())
    other = SessionTokenCache(store, cache_key_provider=_static(), namespace="another-app")
    assert other.get("s3") is None


def test_rotation_writes_with_the_current_key_and_reads_by_kid():
    store = _CasStore()
    old = SessionTokenCache(store, cache_key_provider=_static())
    old.set("s-old", _login())
    rotated = SessionTokenCache(store, cache_key_provider=StaticCacheKeyProvider({"k1": KEY_1, "k2": KEY_2}, "k2", INDEX))
    assert rotated.get("s-old")["access_token"] == "AT-1"
    rotated.set("s-new", _login(token="AT-2"))
    assert store.get(rotated.slot("s-new"))["kid"] == "k2"
    retired = SessionTokenCache(store, cache_key_provider=StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX))
    assert retired.get("s-new")["access_token"] == "AT-2"
    assert retired.get("s-old") is None, "an entry under a retired key is no session"
    assert store.get(rotated.slot("s-old")) is not None, "an unknown kid is a miss, not a deletion"
    assert rotated.get("s-old")["access_token"] == "AT-1", "a process that still holds k1 reads it"


def test_a_callback_provider_for_a_kms():
    calls = []

    def current():
        calls.append("current")
        return "kms-1", base64.urlsafe_b64encode(KEY_1).rstrip(b"=").decode()

    provider = CallbackCacheKeyProvider(current, lambda kid: KEY_1 if kid == "kms-1" else None, INDEX)
    cache = SessionTokenCache(_CasStore(), cache_key_provider=provider)
    cache.set("s", _login())
    assert cache.get("s")["access_token"] == "AT-1" and calls


def test_an_application_store_without_a_provider_stays_unencrypted_with_one_warning_per_process(caplog, monkeypatch):
    monkeypatch.setattr(token_cache, "_warned", set())
    store = _JsonStore()
    with caplog.at_level(logging.WARNING):
        rp = _rp(store=store)
        _rp(store=_JsonStore())
    warnings = [r for r in caplog.records if "cache_key_provider" in r.getMessage()]
    assert len(warnings) == 1
    rp.remember_session("s", _login())
    record = store.get(rp.sessions.slot("s"))
    assert record["v"] == 0 and record["body"]["entry"]["access_token"] == "AT-1"
    assert rp.access_token_for("s")["access_token"] == "AT-1"
    # The slot is SHA-256 of the identifier when there is no provider.
    assert rp.sessions.slot("s") == base64.urlsafe_b64encode(hashlib.sha256(b"s").digest()).rstrip(b"=").decode()


def test_with_a_provider_a_plaintext_or_legacy_entry_is_no_session_and_is_deleted():
    store = _JsonStore()
    plain = SessionTokenCache(store)
    keyed = SessionTokenCache(store, cache_key_provider=_static())
    slot = keyed.slot("s")
    store.set(slot, {"v": 0, "version": 1, "body": {"version": 1, "entry": _login()}})
    assert keyed.get("s") is None and store.get(slot) is None
    store.set(slot, _login())  # what an older release kept: the sign-in itself
    assert keyed.get("s") is None and store.get(slot) is None
    keyed.set("s", _login())
    assert plain.get(plain.slot("s")) is None  # an envelope is never read as plaintext


def test_the_default_path_works_with_every_option_off():
    rp = _rp(idleTimeout=0, absoluteLifetime=0)
    rp.remember_session("s", _login())
    assert rp.access_token_for("s")["access_token"] == "AT-1"
    rp.forget_session("s")
    assert rp.session("s") is None and len(rp.sessions.store) == 0
    assert _rp().config["idleTimeout"] == DEFAULT_IDLE_TIMEOUT_MS == 86_400_000
    assert _rp().config["absoluteLifetime"] == DEFAULT_ABSOLUTE_LIFETIME_MS == 2_592_000_000
    with pytest.raises(OidcError, match="idleTimeout"):
        _rp(idleTimeout=-1)


# -- 3: hashed slots --------------------------------------------------------------------------


def test_slots_and_index_slots_are_hmacs_of_the_identifier():
    cache = SessionTokenCache(_CasStore(), cache_key_provider=_static())
    want = base64.urlsafe_b64encode(hmac.new(INDEX, b"browser-1", hashlib.sha256).digest()).rstrip(b"=").decode()
    assert cache.slot("browser-1") == want
    cache.set("browser-1", _login(email="A@x.example"))
    slots = set(cache.store.rows)
    for kind, value in (("sub", "alice"), ("sid", "IDP-1"), ("email", "a@x.example")):
        name = f"{kind}\0{value}".encode()
        assert "i." + base64.urlsafe_b64encode(hmac.new(INDEX, name, hashlib.sha256).digest()).rstrip(b"=").decode() in slots
    assert cache.slots_for("sub", "alice") == [want]


# -- 5: lifetimes -----------------------------------------------------------------------------


class _Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


def test_idle_timeout_and_absolute_lifetime_are_checked_at_read():
    clock = _Clock()
    cache = SessionTokenCache(_CasStore(), cache_key_provider=_static(), idle_timeout_ms=3_600_000,
                              absolute_lifetime_ms=10_800_000, clock=clock)
    cache.set("s", _login())
    clock.now += 3_000
    assert cache.get("s") is not None
    clock.now += 3_000
    assert cache.get("s") is not None, "used within the idle timeout"
    clock.now += 3_601
    assert cache.get("s") is None, "idle for longer than the idle timeout"
    assert cache.store.rows == {}, "an expired entry and its index listings are deleted"
    cache.set("t", _login())
    for _ in range(4):
        clock.now += 2_400
        assert cache.get("t") is not None
    clock.now += 1_201
    assert cache.get("t") is None, "older than the absolute lifetime"


def test_zero_turns_a_lifetime_off():
    clock = _Clock()
    cache = SessionTokenCache(_CasStore(), cache_key_provider=_static(), idle_timeout_ms=0,
                              absolute_lifetime_ms=0, clock=clock)
    cache.set("s", _login())
    clock.now += 400 * 86_400
    assert cache.get("s") is not None


def test_last_used_is_written_back_at_most_once_a_minute():
    clock = _Clock()
    cache = SessionTokenCache(_CasStore(), cache_key_provider=_static(), clock=clock)
    cache.set("s", _login())
    _entry, first = cache.read("s")
    for _ in range(20):
        clock.now += 2
        assert cache.read("s")[1] == first
    clock.now += 30
    assert cache.read("s")[1] == first + 1


# -- 6: refresh -------------------------------------------------------------------------------


def _expiring(**over):
    return _login(expires_in=5, **over)


def _refreshed(refresh_token, previous, token="AT-new", rotated="RT-new"):
    out = dict(previous)
    out.update(access_token=token, refresh_token=rotated, expires_at=time.time() + 600)
    return out


def test_refresh_is_single_flight_for_many_callers():
    rp = _rp()
    calls = []
    lock = threading.Lock()

    def slow(refresh_token, scope=None, previous=None):
        with lock:
            calls.append(refresh_token)
        time.sleep(0.05)
        return _refreshed(refresh_token, previous)

    rp.refresh = slow
    for round_number in range(10):
        rp.remember_session("s", _expiring())
        calls.clear()
        barrier = threading.Barrier(12)
        out = []

        def use():
            barrier.wait()
            out.append(rp.access_token_for("s")["access_token"])

        threads = [threading.Thread(target=use) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        assert calls == ["RT-1"], f"round {round_number}: {calls}"
        assert out == ["AT-new"] * 12


def test_an_invalid_grant_after_another_process_rotated_uses_the_new_tokens():
    store = _CasStore()
    first = _rp(store=store, provider=_static())
    second = _rp(store=store, provider=_static())
    first.remember_session("s", _expiring())

    def lost_race(refresh_token, scope=None, previous=None):
        # The other process rotates the refresh token while this request is out.
        second.refresh = lambda rt, scope=None, previous=None: _refreshed(rt, previous, token="AT-2", rotated="RT-2")
        second.access_token_for("s")
        raise OidcError("protocol", "invalid_grant: the refresh token was already used", oauth_error="invalid_grant")

    first.refresh = lost_race
    assert first.access_token_for("s")["access_token"] == "AT-2"
    assert first.session("s")["refresh_token"] == "RT-2"


def test_an_invalid_grant_with_no_rotation_signs_the_session_out():
    rp = _rp()
    rp.remember_session("s", _expiring())

    def refused(refresh_token, scope=None, previous=None):
        raise OidcError("protocol", f"invalid_grant for {refresh_token}", oauth_error="invalid_grant")

    rp.refresh = refused
    with pytest.raises(OidcError, match="removed") as caught:
        rp.access_token_for("s")
    assert "RT-1" not in str(caught.value)
    assert rp.session("s") is None


def test_a_rotation_by_another_process_wins_the_compare_and_set():
    store = _CasStore()
    first = _rp(store=store, provider=_static())
    second = _rp(store=store, provider=_static())
    first.remember_session("s", _expiring())

    def racing(refresh_token, scope=None, previous=None):
        second.refresh = lambda rt, scope=None, previous=None: _refreshed(rt, previous, token="AT-2", rotated="RT-2")
        second.access_token_for("s")
        return _refreshed(refresh_token, previous, token="AT-1b", rotated="RT-1b")

    first.refresh = racing
    assert first.access_token_for("s")["access_token"] == "AT-2"
    assert second.session("s")["refresh_token"] == "RT-2"


@pytest.mark.parametrize("store_kind", ["memory", "cas", "plain"])
def test_sign_out_and_revocation_racing_a_refresh_never_resurrect_an_entry(store_kind):
    store = {"memory": MemorySessionTokenStore, "cas": _CasStore, "plain": _JsonStore}[store_kind]()
    provider = _static()
    for round_number in range(25):
        first = _rp(store=store, provider=provider)
        second = _rp(store=store, provider=provider)
        entered = threading.Event()
        release = threading.Event()

        def slow(refresh_token, scope=None, previous=None):
            entered.set()
            release.wait(5)
            return _refreshed(refresh_token, previous)

        first.refresh = slow
        first.remember_session("s", _expiring())
        result = {}

        def use():
            try:
                result["token"] = first.access_token_for("s")
            except OidcError as err:
                result["error"] = err

        user = threading.Thread(target=use)
        user.start()
        assert entered.wait(5)
        if round_number % 2:
            second.sessions.revoke(person="alice")
        else:
            second.forget_session("s")
        release.set()
        user.join(5)
        assert first.session("s") is None, f"round {round_number}: the refresh brought the entry back"
        assert "error" in result


def test_two_caches_over_one_store_under_barrier_started_writers():
    store = MemorySessionTokenStore()
    provider = _static()
    caches = [SessionTokenCache(store, cache_key_provider=provider) for _ in range(2)]
    for round_number in range(20):
        barrier = threading.Barrier(16)
        errors = []

        def run(index):
            barrier.wait()
            try:
                cache = caches[index % 2]
                sid = f"s-{index % 4}"
                if index % 3 == 0:
                    cache.delete(sid)
                else:
                    cache.set(sid, _login(sid=f"IDP-{index % 4}"))
                    cache.get(sid)
            except Exception as err:  # noqa: BLE001
                errors.append(err)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        assert errors == []
        live = {f"s-{n}" for n in range(4) if caches[0].get(f"s-{n}") is not None}
        listed = set(caches[1].slots_for("sub", "alice"))
        assert {caches[0].slot(sid) for sid in live} <= listed, f"round {round_number}"
        for sid in live:
            caches[1].delete(sid)
        assert caches[0].slots_for("sub", "alice") == [] or all(
            store.get(slot) is None for slot in caches[0].slots_for("sub", "alice"))


# -- 4: Shared Signals remove entries through the store ---------------------------------------


@pytest.fixture()
def signals():
    stub = _start_transmitter()
    stub["state"]["dpop"] = True
    store = _CasStore()
    provider = _static()
    rp_a = _rp(store=store, provider=provider, metadata=_metadata(stub["url"], dpop=True))
    rp_b = _rp(store=store, provider=provider, metadata=_metadata(stub["url"], dpop=True))
    receiver = SignalsReceiver(transmitter=stub["url"], relying_party=rp_a, on_end_sessions=lambda ids, event: None,
                               poll_interval_ms=60_000, log=_Quiet())
    receiver.start()
    receiver.stop()
    yield {"stub": stub, "a": rp_a, "b": rp_b, "receiver": receiver}
    stub["close"]()


def _seed(rp):
    # Signed in on the OTHER process: the receiver's process never saw these sessions.
    rp.remember_session("alice-1", _login("urn:uuid:alice", "IDP-A1", "AT-a1", email="alice@example.com"))
    rp.remember_session("alice-2", _login("urn:uuid:alice", "IDP-A2", "AT-a2", email="alice@example.com"))
    rp.remember_session("bob-1", _login("urn:uuid:bob", "IDP-B1", "AT-b1", email="bob@example.com"))


def _left(rp):
    return {sid for sid in ("alice-1", "alice-2", "bob-1") if rp.session(sid) is not None}


def _alice(stub):
    return {"format": "iss_sub", "iss": stub["url"], "sub": "urn:uuid:alice"}


def test_session_revoked_naming_a_session_removes_only_that_session(signals):
    stub, rp_a, rp_b = signals["stub"], signals["a"], signals["b"]
    _seed(rp_b)
    seen = []
    signals["receiver"].on("*", seen.append)
    _deliver(stub, EVENT["sessionRevoked"], {"format": "complex", "user": _alice(stub),
                                             "session": {"format": "opaque", "id": "IDP-A1"}})
    signals["receiver"].poll_once()
    assert _left(rp_b) == {"alice-2", "bob-1"}
    assert _left(rp_a) == {"alice-2", "bob-1"}
    assert seen[-1]["tokens_removed"] == 1


@pytest.mark.parametrize("event", [
    "sessionRevoked", "credentialChange", "tokenClaimsChange", "sessionsRevoked", "accountDisabled",
    "accountPurged", "credentialCompromise", "identifierChanged",
])
def test_each_event_about_a_person_removes_all_of_that_persons_entries_and_nothing_else(signals, event):
    stub, rp_b = signals["stub"], signals["b"]
    _seed(rp_b)
    _deliver(stub, EVENT[event], _alice(stub))
    signals["receiver"].poll_once()
    assert _left(rp_b) == {"bob-1"}


def test_an_email_subject_removes_that_email_s_entries(signals):
    stub, rp_b = signals["stub"], signals["b"]
    _seed(rp_b)
    _deliver(stub, EVENT["accountDisabled"], {"format": "email", "email": "Bob@Example.com"})
    signals["receiver"].poll_once()
    assert _left(rp_b) == {"alice-1", "alice-2"}


def test_an_event_that_removes_nothing_leaves_every_entry(signals):
    stub, rp_b = signals["stub"], signals["b"]
    _seed(rp_b)
    _deliver(stub, EVENT["accountEnabled"], _alice(stub))
    _deliver(stub, EVENT["assuranceLevelChange"], _alice(stub))
    signals["receiver"].poll_once()
    assert _left(rp_b) == {"alice-1", "alice-2", "bob-1"}


def test_without_a_receiver_nothing_is_removed():
    rp = _rp()
    _seed(rp)
    assert _left(rp) == {"alice-1", "alice-2", "bob-1"}


# -- 8: redaction -----------------------------------------------------------------------------


def test_tokens_secrets_and_keys_never_appear_in_repr_str_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    provider = _static()
    rp = _rp(provider=provider)
    rp.remember_session("s", _login())
    texts = [
        repr(rp.session("s")), str(rp.session("s")), repr(rp.access_token_for("s")),
        repr(rp.config), str(rp.config), repr(provider), repr(RandomCacheKeyProvider()),
        repr(rp.sessions), repr(rp.sessions.store), repr(TokenSet(access_token="AT-1")),
    ]
    text = "\n".join(texts + [record.getMessage() for record in caplog.records])
    for secret in ("AT-1", "RT-1", "ID-AT-1", SECRET, KEY_1.hex(), base64.urlsafe_b64encode(KEY_1).decode()[:20]):
        assert secret not in text
    assert "<redacted>" in repr(rp.session("s"))
    # The sign-in is still an ordinary dict to the application.
    assert json.loads(json.dumps(rp.session("s")))["access_token"] == "AT-1"


def test_the_aad_label_is_the_shared_one():
    assert AAD_LABEL == "iya-token-cache/v1"


# -- 9: the opt-in hardening helper -----------------------------------------------------------


def test_harden_process_is_opt_in_and_runs_in_a_child():
    code = "import json, oidc_caep_risc as m; print(json.dumps(m.harden_process()))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                         env=dict(os.environ))
    assert out.returncode == 0, out.stderr
    done = json.loads(out.stdout.strip().splitlines()[-1])
    if sys.platform.startswith("linux"):
        assert done["rlimit_core"] is True


# -- the review's fixes ------------------------------------------------------------------------


def test_a_provider_error_is_raised_and_deletes_nothing():
    store = _CasStore()
    SessionTokenCache(store, cache_key_provider=_static()).set("s", _login())

    def down(_kid):
        raise ConnectionError("the KMS is unreachable")

    failing = SessionTokenCache(store, cache_key_provider=CallbackCacheKeyProvider(lambda: ("k1", KEY_1), down, INDEX))
    with pytest.raises(ConnectionError):
        failing.get("s")
    assert SessionTokenCache(store, cache_key_provider=_static()).get("s")["access_token"] == "AT-1"


def test_an_unknown_kid_is_a_miss_and_a_revocation_still_removes_it():
    store = _CasStore()
    SessionTokenCache(store, cache_key_provider=_static()).set("s", _login())
    other = SessionTokenCache(store, cache_key_provider=StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX))
    assert other.get("s") is None and store.get(other.slot("s")) is not None
    other.delete("s")
    assert store.get(other.slot("s")) is None


def test_a_version_never_repeats_across_a_re_creation():
    rp = _rp()
    rp.remember_session("s", _login(token="AT-old"))
    _entry, version = rp.sessions.read("s", touch=False)
    assert version not in (None, 1)
    rp.forget_session("s")  # signed out, or revoked
    rp.remember_session("s", _login(token="AT-new"))  # signed in again under the same id
    assert rp.sessions.replace("s", version, _login(token="AT-stale")) is False
    assert rp.session("s")["access_token"] == "AT-new"


def test_get_check_set_is_locked_per_store_object():
    store = _JsonStore()
    assert SealedCache(store)._store_lock is SealedCache(store)._store_lock
    assert SealedCache(store)._store_lock is not SealedCache(_JsonStore())._store_lock


def test_base64url_is_strict():
    for bad in ("AA==", "A+B/", "A", "a b"):
        with pytest.raises(ValueError):
            token_cache._unb64u(bad)
    store = _CasStore()
    cache = SessionTokenCache(store, cache_key_provider=_static())
    cache.set("s", _login())
    record = store.get(cache.slot("s"))
    record["nonce"] = record["nonce"] + "="
    store.set(cache.slot("s"), record)
    assert cache.get("s") is None and store.get(cache.slot("s")) is None


def test_two_relying_parties_over_one_memory_store_share_its_sessions():
    store = MemorySessionTokenStore()
    one, two = _rp(store=store), _rp(store=store)
    one.remember_session("s", _login())
    assert two.session("s")["access_token"] == "AT-1"
    assert _rp().session("s") is None, "a store of its own has a key of its own"


def test_authorize_returns_a_transaction_whose_repr_hides_its_secrets():
    tx = _rp().authorize()
    assert isinstance(tx, dict) and tx["state"] and tx["nonce"] and tx["code_verifier"]
    text = repr(tx) + str(tx)
    for secret in (tx["state"], tx["nonce"], tx["code_verifier"]):
        assert secret not in text
    assert "https://op.example/authorize?" in text
    assert json.loads(json.dumps(tx))["state"] == tx["state"]


def test_only_a_verified_email_is_listed_for_revocation():
    cache = SessionTokenCache(_CasStore(), cache_key_provider=_static())
    cache.set("claimed", _login("urn:uuid:mallory", "IDP-M", email="victim@example.com", verified=False))
    cache.set("verified", _login("urn:uuid:victim", "IDP-V", email="victim@example.com"))
    assert cache.revoke(email="victim@example.com") == 1
    assert cache.get("claimed") is not None and cache.get("verified") is None


def test_identifier_changed_is_not_requested_and_nothing_new_ends_a_session_by_default():
    assert EVENT["identifierChanged"] not in DEFAULT_EVENTS_REQUESTED
    for event in ("identifierChanged", "credentialChange", "tokenClaimsChange"):
        assert EVENT[event] not in DEFAULT_ENDING_EVENTS


def test_an_entry_is_listed_before_it_is_written():
    seen = []

    class _Watching(_JsonStore):
        def set(self, slot, record):
            if not slot.startswith("i."):
                raw = self.rows.get("i." + base64.urlsafe_b64encode(hashlib.sha256(b"sub\0alice").digest()).rstrip(b"=").decode())
                seen.append(raw is not None and slot in json.loads(raw)["body"]["slots"])
            super().set(slot, record)

    SessionTokenCache(_Watching()).set("s", _login())
    assert seen and all(seen)


@pytest.mark.parametrize("event", ["accountDisabled", "credentialCompromise", "sessionsRevoked", "accountPurged"])
def test_an_account_wide_event_naming_one_session_ends_every_session_of_the_user(event):
    from test_ssf import _session

    stub = _start_transmitter()
    stub["state"]["dpop"] = True
    try:
        ended = []
        rp = _rp(store=_CasStore(), provider=_static(), metadata=_metadata(stub["url"], dpop=True))
        receiver = SignalsReceiver(transmitter=stub["url"], relying_party=rp,
                                   on_end_sessions=lambda ids, event: ended.append(sorted(ids)),
                                   poll_interval_ms=60_000, log=_Quiet())
        receiver.start()
        receiver.stop()
        receiver.track(_session("alice-1", "alice", "IDP-A1"))
        receiver.track(_session("alice-2", "alice", "IDP-A2"))
        receiver.track(_session("bob-1", "bob", "IDP-B1"))
        _deliver(stub, EVENT[event], {"format": "complex", "user": _alice(stub), "session": {"format": "opaque", "id": "IDP-A1"}})
        receiver.poll_once()
        assert ended == [["alice-1", "alice-2"]]
    finally:
        stub["close"]()


def test_a_failed_token_removal_leaves_the_set_unacknowledged_and_it_is_tried_again(signals):
    stub, rp_a, rp_b = signals["stub"], signals["a"], signals["b"]
    _seed(rp_b)
    real = rp_a.sessions.revoke
    calls = []

    def flaky(**kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise ConnectionError("the key service is down")
        return real(**kwargs)

    rp_a.sessions.revoke = flaky
    jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub))
    signals["receiver"].poll_once()
    assert jti not in stub["acked"] and jti not in stub["errs"], "neither acknowledged nor reported"
    assert _left(rp_b) == {"alice-1", "alice-2", "bob-1"}
    signals["receiver"].poll_once()  # delivered again, and removed this time
    assert _left(rp_b) == {"bob-1"}
    signals["receiver"].poll_once()
    assert jti in stub["acked"]


class _ShiftedClock:
    def __init__(self):
        import time as real_time
        self._real = real_time
        self.offset = 0.0

    def time(self):
        return self._real.time() + self.offset

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_a_token_removal_that_keeps_failing_is_refused_after_a_time_bound(signals, monkeypatch):
    from oidc_caep_risc.ssf import receiver as receiver_module

    clock = _ShiftedClock()
    monkeypatch.setattr(receiver_module, "time", clock)
    stub, rp_a = signals["stub"], signals["a"]
    errors = []
    signals["receiver"]._log.error = errors.append

    def down(**_kwargs):
        raise ConnectionError("the store is down")

    rp_a.sessions.revoke = down
    jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub))
    for _ in range(10):  # many polls within the bound: still neither acknowledged nor refused
        signals["receiver"].poll_once()
    assert jti not in stub["acked"] and jti not in stub["errs"]
    clock.offset = receiver_module.TOKEN_REMOVAL_RETRY_SEC + 1
    signals["receiver"].poll_once()  # refused, reported on the next poll
    signals["receiver"].poll_once()
    assert jti in stub["errs"] and jti not in stub["acked"]
    assert len(signals["receiver"]._retries) == 1
    assert any(jti in line and EVENT["accountDisabled"] in line and "ConnectionError" in line for line in errors)


def test_a_removal_refused_while_a_key_was_away_is_applied_when_the_key_comes_back(signals):
    stub, rp_a, rp_b = signals["stub"], signals["a"], signals["b"]
    _seed(rp_b)
    signals["receiver"]._removal_retry_sec = 0
    real = rp_a.sessions.revoke
    away = {"on": True}

    def revoke(**kwargs):
        if away["on"]:
            raise token_cache.KeyUnavailableError("the key is away")
        return real(**kwargs)

    rp_a.sessions.revoke = revoke
    jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub))
    signals["receiver"].poll_once()
    signals["receiver"].poll_once()
    assert jti in stub["errs"]
    assert _left(rp_b) == {"alice-1", "alice-2", "bob-1"}
    signals["receiver"].poll_once()  # still away: kept on the list
    assert len(signals["receiver"]._retries) == 1
    rp_b.sessions._clock = lambda: time.time() + 30  # within the 60 s clock tolerance: ended too
    rp_b.remember_session("alice-4", _login("urn:uuid:alice", "IDP-A4", "AT-a4", email="alice@example.com"))
    rp_b.sessions._clock = lambda: time.time() + 120  # a sign-in well after the SET: kept
    rp_b.remember_session("alice-3", _login("urn:uuid:alice", "IDP-A3", "AT-a3", email="alice@example.com"))
    away["on"] = False
    signals["receiver"].poll_once()
    assert _left(rp_b) == {"bob-1"}
    assert rp_b.session("alice-4") is None, "within the tolerance: ended"
    assert rp_b.session("alice-3") is not None, "a later sign-in is kept"
    assert len(signals["receiver"]._retries) == 0


def test_the_time_bound_runs_from_the_sets_first_failure_not_each_sessions(monkeypatch):
    from test_ssf import _session

    from oidc_caep_risc.ssf import receiver as receiver_module

    clock = _ShiftedClock()
    monkeypatch.setattr(receiver_module, "time", clock)
    stub = _start_transmitter()
    stub["state"]["dpop"] = True
    try:
        rp = _rp(store=_CasStore(), provider=_static(), metadata=_metadata(stub["url"], dpop=True))
        receiver = SignalsReceiver(transmitter=stub["url"], relying_party=rp, remove_tokens_on=[],
                                   on_end_sessions=lambda ids, event: None, poll_interval_ms=60_000, log=_Quiet())
        receiver.start()
        receiver.stop()
        receiver.track(_session("alice-1", "alice", "IDP-A1"))
        receiver.track(_session("alice-2", "alice", "IDP-A2"))

        def down(_local_id):
            raise ConnectionError("the store is down")

        rp._forget_session_created_by = lambda local_id, when: down(local_id)
        jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub))
        receiver.poll_once()
        assert jti not in stub["errs"]
        clock.offset = receiver_module.TOKEN_REMOVAL_RETRY_SEC + 1
        receiver.poll_once()  # both sessions are past the SET's bound: refused
        receiver.poll_once()
        assert jti in stub["errs"] and jti not in stub["acked"]
        assert len(receiver._retries) == 2
    finally:
        stub["close"]()


def test_invalid_grant_removes_the_entry_only_while_it_holds_the_version_read():
    rp = _rp()
    rp.remember_session("s", _login())
    _entry, version = rp.sessions.read("s", touch=False)
    rp.remember_session("s", _login(token="AT-other-process"))  # written after that read
    rp._forget_held("s", version)
    assert rp.session("s")["access_token"] == "AT-other-process"
    _entry, version = rp.sessions.read("s", touch=False)
    rp._forget_held("s", version)
    assert rp.session("s") is None


def test_token_sets_and_transactions_pickle_as_plain_dicts():
    import pickle

    for value in (TokenSet(access_token="AT-1"), _rp().authorize()):
        loaded = pickle.loads(pickle.dumps(value))
        assert type(loaded) is dict and loaded == dict(value)
        assert b"TokenSet" not in pickle.dumps(value) and b"AuthorizationTransaction" not in pickle.dumps(value)


def test_an_index_under_an_unknown_key_is_never_overwritten_or_read_as_empty():
    store = _CasStore()
    old = SessionTokenCache(store, cache_key_provider=_static())
    old.set("s-a", _login())
    new_only = SessionTokenCache(store, cache_key_provider=StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX))
    with pytest.raises(token_cache.KeyUnavailableError):
        new_only.set("s-b", _login())
    with pytest.raises(token_cache.KeyUnavailableError):
        new_only.revoke(person="alice")
    assert old.slots_for("sub", "alice") == [old.slot("s-a")], "the other process's listing is intact"
    rolling = SessionTokenCache(store, cache_key_provider=StaticCacheKeyProvider({"k1": KEY_1, "k2": KEY_2}, "k2", INDEX))
    rolling.set("s-b", _login())
    assert rolling.revoke(person="alice") == 2


def test_replace_lists_the_new_names_before_it_writes():
    cache = SessionTokenCache(_CasStore(), cache_key_provider=_static())
    cache.set("s", _login("alice"))
    _entry, version = cache.read("s", touch=False)

    def fail(*_args, **_kwargs):
        raise ConnectionError("the store went away after the write")

    cache._unlist = fail
    with pytest.raises(ConnectionError):
        cache.replace("s", version, _login("bob"))
    assert cache.slots_for("sub", "bob") == [cache.slot("s")]


def test_versions_stay_below_two_to_the_fifty_two_and_base64url_is_canonical():
    cache = SessionTokenCache(_CasStore(), cache_key_provider=_static())
    cache.set("s", _login())
    assert 0 < cache.read("s", touch=False)[1] < 2 ** 52
    for stray in ("AB", "AAB"):
        with pytest.raises(ValueError):
            token_cache._unb64u(stray)


def test_a_write_that_keeps_losing_gives_up_after_a_small_bound():
    class _Losing(_CasStore):
        def compare_and_set(self, slot, expected_version, record):
            return False

    with pytest.raises(token_cache.CacheContentionError):
        SessionTokenCache(_Losing(), cache_key_provider=_static()).set("s", _login())


# -- the third review -------------------------------------------------------------------------


def _names_of(entry):
    return [("sub", entry.get("p"))]


def test_an_index_record_is_read_once_so_what_is_judged_is_what_is_used():
    class _Counting(token_cache.MemoryRecordStore):
        reads = {}

        def get(self, slot):
            type(self).reads[slot] = type(self).reads.get(slot, 0) + 1
            return super().get(slot)

    store = _Counting()
    cache = token_cache.SealedCache(store, key_provider=token_cache.StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX),
                                    namespace="t", index=_names_of)
    cache.set("s", {"p": "x"})
    islot = token_cache.index_slot(cache._provider, "sub", "x")
    _Counting.reads.clear()
    cache.slots_for("sub", "x")
    assert _Counting.reads.get(islot) == 1


def test_removing_an_entry_whose_listing_is_under_an_unknown_key_succeeds():
    store = token_cache.MemoryRecordStore()
    old = token_cache.StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX)
    both = token_cache.StaticCacheKeyProvider({"k1": KEY_1, "k2": KEY_2}, "k2", INDEX)
    new = token_cache.StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX)
    a = token_cache.SealedCache(store, key_provider=old, namespace="t", index=_names_of)
    a.set("s", {"p": "x"})  # the entry and its listing under k1
    b = token_cache.SealedCache(store, key_provider=both, namespace="t", index=_names_of)
    _entry, version = b.read("s", touch=False)
    assert b.replace("s", version, {"p": "x", "n": 1})  # the entry now under k2, its listing still k1
    c = token_cache.SealedCache(store, key_provider=new, namespace="t", index=_names_of)
    c.delete("s")  # a sign-out during the rotation
    assert store.get(c.slot("s")) is None
    with pytest.raises(token_cache.KeyUnavailableError):
        c.set("t", {"p": "x"})  # an add still refuses


def test_a_failed_forget_while_ending_sessions_leaves_the_set_to_be_delivered_again():
    from test_ssf import _session

    stub = _start_transmitter()
    stub["state"]["dpop"] = True
    try:
        rp = _rp(store=_CasStore(), provider=_static(), metadata=_metadata(stub["url"], dpop=True))
        ended = []
        receiver = SignalsReceiver(transmitter=stub["url"], relying_party=rp, remove_tokens_on=[],
                                   on_end_sessions=lambda ids, event: ended.append(sorted(ids)),
                                   poll_interval_ms=60_000, log=_Quiet())
        receiver.start()
        receiver.stop()
        receiver.track(_session("alice-1", "alice", "IDP-A1"))
        rp.remember_session("alice-1", _login("urn:uuid:alice", "IDP-A1"))
        real = rp._forget_session_created_by
        calls = []

        def flaky(local_id, when):
            calls.append(local_id)
            if len(calls) == 1:
                raise token_cache.KeyUnavailableError("a key is unavailable")
            return real(local_id, when)

        rp._forget_session_created_by = flaky
        jti = _deliver(stub, EVENT["sessionRevoked"], {"format": "complex", "user": _alice(stub),
                                                       "session": {"format": "opaque", "id": "IDP-A1"}})
        receiver.poll_once()
        assert jti not in stub["acked"] and jti not in stub["errs"], "neither acknowledged nor reported"
        assert rp.session("alice-1") is not None
        assert receiver._index.by_idp_session("IDP-A1") == ["alice-1"], "still indexed while it waits"
        receiver.poll_once()  # delivered again: the session is ended again and its tokens go
        assert rp.session("alice-1") is None
        assert receiver._index.by_idp_session("IDP-A1") == []
        receiver.poll_once()
        assert jti in stub["acked"]
        assert ended == [["alice-1"]], "the callback runs once, after the removals succeed"
    finally:
        stub["close"]()


def _expiring_session(rp, session_id, token="AT-1"):
    rp.remember_session(session_id, _login(token=token, expires_in=5))


def test_a_refresh_that_fails_for_another_reason_keeps_the_session():
    rp = _rp()
    _expiring_session(rp, "s")

    def broken(refresh_token, previous=None):
        raise OidcError("protocol", "the token endpoint answered 503")

    rp.refresh = broken
    with pytest.raises(OidcError, match="kept"):
        rp.access_token_for("s")
    assert rp.session("s") is not None


def test_invalid_grant_after_another_process_rotated_keeps_its_tokens_even_when_they_are_old():
    rp = _rp()
    _expiring_session(rp, "s")

    def rotated_elsewhere(refresh_token, previous=None):
        rp.remember_session("s", _login(token="AT-other", refresh="RT-other", expires_in=5))
        raise OidcError("protocol", "invalid_grant", oauth_error="invalid_grant")

    rp.refresh = rotated_elsewhere
    with pytest.raises(OidcError, match="rotated"):
        rp.access_token_for("s")
    assert rp.session("s")["access_token"] == "AT-other"


def test_invalid_grant_whose_re_read_finds_nothing_removes_nothing():
    rp = _rp()
    _expiring_session(rp, "s")
    real = rp.sessions.read
    reads = []

    def missing_second_time(key, touch=True):
        reads.append(key)
        return real(key, touch) if len(reads) == 1 else (None, None)

    rp.sessions.read = missing_second_time

    def refused(refresh_token, previous=None):
        raise OidcError("protocol", "invalid_grant", oauth_error="invalid_grant")

    rp.refresh = refused
    with pytest.raises(OidcError):
        rp.access_token_for("s")
    assert rp.sessions.store.get(rp.sessions.slot("s")) is not None


def test_invalid_grant_whose_re_read_cannot_open_the_entry_says_so():
    rp = _rp()
    _expiring_session(rp, "s")
    real = rp.sessions.read
    reads = []

    def unreadable_second_time(key, touch=True):
        reads.append(key)
        return real(key, touch) if len(reads) == 1 else (None, 7)

    rp.sessions.read = unreadable_second_time

    def refused(refresh_token, previous=None):
        raise OidcError("protocol", "invalid_grant", oauth_error="invalid_grant")

    rp.refresh = refused
    with pytest.raises(OidcError, match="could not be read again"):
        rp.access_token_for("s")
    assert rp.sessions.store.get(rp.sessions.slot("s")) is not None


def test_the_failure_windows_hold_as_many_as_the_retry_list_and_an_evicted_jti_is_past_the_bound():
    from oidc_caep_risc.ssf import receiver as receiver_module

    assert receiver_module._FailureWindows()._limit == receiver_module.LOCAL_RETRIES_MAX
    windows = receiver_module._FailureWindows(limit=2)
    assert windows.first("a", 10.0) == 10.0
    windows.first("b", 11.0)
    windows.first("c", 12.0)  # evicts "a"
    assert windows.first("a", 13.0) == float("-inf")
    assert windows.first("c", 14.0) == 12.0
    windows.done("a")
    assert windows.first("a", 15.0) == 15.0


def test_a_poll_spends_a_bounded_turn_on_the_retry_list_and_every_entry_gets_one():
    from oidc_caep_risc.ssf import receiver as receiver_module

    tried = []

    def failing(name):
        def remove():
            tried.append(name)
            raise ConnectionError("down")
        return remove

    retries = receiver_module._LocalRetries(_Quiet(), per_poll=3)
    for name in "abcde":
        retries.add("e", failing(name), float("inf"))
    retries.run(0.0)
    assert tried == ["a", "b", "c"]
    retries.run(0.0)
    assert tried == ["a", "b", "c", "d", "e", "a"]
    assert len(retries) == 5
    idle = receiver_module._LocalRetries(_Quiet(), per_poll_sec=0)
    idle.add("e", failing("x"), float("inf"))
    idle.run(0.0)
    assert "x" not in tried


def test_the_librarys_removals_run_before_a_callback_that_throws_and_the_set_is_acknowledged():
    from test_ssf import _session

    stub = _start_transmitter()
    stub["state"]["dpop"] = True
    try:
        rp = _rp(store=_CasStore(), provider=_static(), metadata=_metadata(stub["url"], dpop=True))
        seen_at_callback = []

        def on_end(ids, event):
            seen_at_callback.append([rp.session(local_id) for local_id in ids])
            raise RuntimeError("the application's callback failed")

        receiver = SignalsReceiver(transmitter=stub["url"], relying_party=rp, remove_tokens_on=[], on_end_sessions=on_end,
                                   poll_interval_ms=60_000, log=_Quiet())
        receiver.start()
        receiver.stop()
        receiver.track(_session("alice-1", "alice", "IDP-A1"))
        rp.remember_session("alice-1", _login("urn:uuid:alice", "IDP-A1"))
        jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub))
        receiver.poll_once()
        receiver.poll_once()
        assert seen_at_callback == [[None]], "removed before the callback ran"
        assert jti in stub["acked"] and jti not in stub["errs"]
    finally:
        stub["close"]()


def test_an_entry_with_no_creation_time_is_covered_by_any_late_retry_and_is_never_stamped():
    store = token_cache.MemoryRecordStore()
    cache = token_cache.SealedCache(store, namespace="t", absolute_lifetime_ms=0, idle_timeout_ms=0)
    slot = cache.slot("s")
    # As a release before creation times were kept wrote it: no created_at.
    store.set(slot, {"v": 0, "version": 5, "body": {"version": 5, "last_used_at": 1.0, "entry": {"p": "x"}}})
    assert cache.read("s")[0] == {"p": "x"}  # read, and touched
    assert "created_at" not in store.get(slot)["body"], "a read never stamps a creation time"
    assert cache.delete_if_created_by("s", 0.0) is True
    assert store.get(slot) is None


def test_a_set_ending_two_sessions_tells_the_callback_of_the_first_when_the_second_fails():
    from test_ssf import _session

    stub = _start_transmitter()
    stub["state"]["dpop"] = True
    try:
        rp = _rp(store=_CasStore(), provider=_static(), metadata=_metadata(stub["url"], dpop=True))
        ended = []
        receiver = SignalsReceiver(transmitter=stub["url"], relying_party=rp, remove_tokens_on=[],
                                   on_end_sessions=lambda ids, event: ended.append(list(ids)),
                                   poll_interval_ms=60_000, log=_Quiet())
        receiver.start()
        receiver.stop()
        receiver.track(_session("alice-1", "alice", "IDP-A1"))
        receiver.track(_session("alice-2", "alice", "IDP-A2"))
        real = rp._forget_session_created_by
        calls = []

        def forget(local_id, when):
            calls.append(local_id)
            if len(calls) == 2:  # the second session's removal fails once
                raise ConnectionError("the store is down")
            return real(local_id, when)

        rp._forget_session_created_by = forget
        jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub))
        receiver.poll_once()
        assert ended == [[calls[0]]], "told of the session removed before the failure"
        assert jti not in stub["acked"] and jti not in stub["errs"]
        assert receiver._index.by_person("urn:uuid:alice") == [calls[1]], "the one that failed is still indexed"
        receiver.poll_once()
        receiver.poll_once()
        assert ended == [[calls[0]], [calls[1]]]
        assert receiver._index.by_person("urn:uuid:alice") == []
        assert sorted(calls[:2]) == ["alice-1", "alice-2"]
        assert jti in stub["acked"]
    finally:
        stub["close"]()


def test_revoke_goes_on_past_an_entry_under_an_unknown_key_and_raises_once_at_the_end():
    other = bytes(range(100, 132))
    store = _CasStore()
    old = SessionTokenCache(store, cache_key_provider=StaticCacheKeyProvider({"k1": KEY_1, "k9": other}, "k9", INDEX))
    old.set("x1", _login("urn:uuid:alice", "IDP-1", "AT-1", email="alice@example.com"))
    both = SessionTokenCache(store, cache_key_provider=StaticCacheKeyProvider({"k1": KEY_1, "k9": other}, "k1", INDEX))
    both.set("x2", _login("urn:uuid:alice", "IDP-2", "AT-2", email="alice@example.com"))
    both.set("x3", _login("urn:uuid:bob", "IDP-3", "AT-3", email="alice@example.com"))  # by email only
    current = SessionTokenCache(store, cache_key_provider=StaticCacheKeyProvider({"k1": KEY_1}, "k1", INDEX))
    with pytest.raises(token_cache.KeyUnavailableError):
        current.revoke(person="urn:uuid:alice", email="alice@example.com", created_before=time.time() + 100)
    assert store.get(current.slot("x2")) is None and store.get(current.slot("x3")) is None
    assert store.get(current.slot("x1")) is not None, "kept: its age cannot be judged"


def test_the_retry_time_is_the_earlier_of_iat_and_the_first_failure():
    from oidc_caep_risc.ssf import receiver as receiver_module

    assert receiver_module._set_time({"iat": 100}, 50.0) == 50.0
    assert receiver_module._set_time({"iat": 100}, 150.0) == 100.0
    assert receiver_module._set_time({}, 70.0) == 70.0
    windows = receiver_module._FailureWindows()
    assert windows.seen("j") is None
    windows.first("j", 40.0)
    windows.first("j", 90.0)
    assert windows.seen("j") == 40.0, "the first failure, not the last delivery"


def test_tokens_removed_is_zero_when_the_removal_was_put_on_the_retry_list(signals):
    stub, rp_a = signals["stub"], signals["a"]
    signals["receiver"]._removal_retry_sec = 0
    seen = []
    signals["receiver"].on("*", seen.append)

    def down(**_kwargs):
        raise ConnectionError("the store is down")

    rp_a.sessions.revoke = down
    _deliver(stub, EVENT["accountDisabled"], _alice(stub))
    signals["receiver"].poll_once()
    assert [event.get("tokens_removed") for event in seen] == [0]


@pytest.mark.parametrize("deleted_before_failing", [False, True])
def test_a_removal_queued_past_the_bound_tells_the_callback_exactly_once_when_it_succeeds(deleted_before_failing):
    from test_ssf import _session

    stub = _start_transmitter()
    stub["state"]["dpop"] = True
    try:
        rp = _rp(store=_CasStore(), provider=_static(), metadata=_metadata(stub["url"], dpop=True))
        ended = []
        receiver = SignalsReceiver(transmitter=stub["url"], relying_party=rp, remove_tokens_on=[],
                                   on_end_sessions=lambda ids, event: ended.append(list(ids)),
                                   poll_interval_ms=60_000, log=_Quiet(), token_removal_retry_sec=0)
        receiver.start()
        receiver.stop()
        receiver.track(_session("alice-1", "alice", "IDP-A1"))
        rp.remember_session("alice-1", _login("urn:uuid:alice", "IDP-A1"))
        real = rp._forget_session_created_by
        calls = []

        def forget(local_id, when):
            calls.append(local_id)
            if len(calls) == 1:
                if deleted_before_failing:
                    real(local_id, when)  # the entry goes, then the call fails
                raise ConnectionError("the store is down")
            return real(local_id, when)

        rp._forget_session_created_by = forget
        jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub))
        receiver.poll_once()
        assert ended == [] and len(receiver._retries) == 1
        assert receiver._index.by_idp_session("IDP-A1") == ["alice-1"], "still indexed while it waits"
        for _ in range(3):
            receiver.poll_once()
        assert jti in stub["errs"]
        assert ended == [["alice-1"]], "told exactly once"
        assert receiver._index.by_idp_session("IDP-A1") == []
        assert rp.session("alice-1") is None and len(receiver._retries) == 0
    finally:
        stub["close"]()


def test_with_a_cap_of_one_an_evicted_jti_is_past_the_bound_never_given_a_fresh_window():
    from oidc_caep_risc.ssf import receiver as receiver_module

    windows = receiver_module._FailureWindows(limit=1)
    assert windows.first("a", 100.0) == 100.0
    assert windows.first("b", 101.0) == 101.0  # evicts "a"
    first = windows.first("a", 102.0)
    assert first == float("-inf")
    assert not 102.0 - first < 15 * 60, "past the 15-minute bound at once"
    assert windows.first("a", 103.0) == float("-inf"), "and stays so; no fresh window"


def test_running_out_of_the_retry_budget_is_logged_once():
    from oidc_caep_risc.ssf import receiver as receiver_module

    class _Recording:
        def __init__(self):
            self.warnings = []

        def info(self, message):
            return None

        def warn(self, message):
            self.warnings.append(message)

        def error(self, message):
            return None

    log = _Recording()
    retries = receiver_module._LocalRetries(log, per_poll=2)

    def failing():
        raise ConnectionError("down")

    for _ in range(5):
        retries.add("e", failing, float("inf"))
    retries.run(0.0)
    retries.run(0.0)
    retries.run(0.0)
    assert len(log.warnings) == 1 and "budget" in log.warnings[0]
    small = receiver_module._LocalRetries(log, per_poll=10)
    small.add("e", failing, float("inf"))
    small.run(0.0)
    assert len(log.warnings) == 1, "a list within the budget logs nothing"


def test_a_set_older_than_the_redelivery_bound_goes_straight_to_the_local_retry_list(signals):
    stub, rp_a = signals["stub"], signals["a"]

    def down(**_kwargs):
        raise ConnectionError("the store is down")

    rp_a.sessions.revoke = down
    jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub), iat=int(time.time()) - 16 * 60)
    signals["receiver"].poll_once()
    signals["receiver"].poll_once()
    assert jti in stub["errs"] and jti not in stub["acked"], "refused at its first failure"
    assert len(signals["receiver"]._retries) == 1


@pytest.mark.parametrize("iat", [float("inf"), float("-inf"), float("nan")])
def test_an_iat_that_is_not_a_finite_number_is_refused(signals, iat):
    stub, rp_a, rp_b = signals["stub"], signals["a"], signals["b"]
    _seed(rp_b)
    jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub), iat=iat)
    signals["receiver"].poll_once()
    signals["receiver"].poll_once()
    assert jti in stub["errs"] and "finite" in stub["errs"][jti]["description"]
    assert rp_a.session("alice-1") is not None and rp_a.session("alice-2") is not None, "it ends nothing"


def test_a_strict_lookup_reports_each_entry_it_cannot_read_with_its_version():
    store = token_cache.MemoryRecordStore()
    every = {"k1": bytes(range(32)), "k2": bytes(range(32, 64))}
    index = lambda entry: [("sub", entry["sub"])]  # noqa: E731
    writer = SealedCache(store, key_provider=token_cache.StaticCacheKeyProvider(every, "k1", bytes(32)),
                         namespace="t", index=index)
    writer.set("a", {"sub": "s"})
    reader = SealedCache(store, key_provider=token_cache.StaticCacheKeyProvider({"k2": every["k2"]}, "k2", bytes(32)),
                         namespace="t", index=index)
    SealedCache(store, key_provider=token_cache.StaticCacheKeyProvider(every, "k2", bytes(32)),
                namespace="t", index=index).set("b", {"sub": "s"})  # the listing is now under k2
    with pytest.raises(token_cache.KeyUnavailableError) as raised:
        reader.entries_by("sub", "s", strict=True)
    slot = writer.slot("a")
    assert raised.value.unreadable == [(slot, store.get(slot)["generation"])]



def test_an_account_wide_event_naming_only_a_session_removes_every_entry_of_its_owner(signals):
    stub, rp_a, rp_b = signals["stub"], signals["a"], signals["b"]
    _seed(rp_b)
    _deliver(stub, EVENT["accountDisabled"], {"format": "complex", "session": {"format": "opaque", "id": "IDP-A1"}})
    signals["receiver"].poll_once()
    assert _left(rp_a) == {"bob-1"}, "every sign-in of the person who owns the session"


def test_an_event_naming_only_a_session_removes_the_sign_ins_of_its_owner_in_the_receivers_index(signals):
    from test_ssf import _session

    stub, rp_a, rp_b = signals["stub"], signals["a"], signals["b"]
    _seed(rp_b)
    # The receiver knows who owns IDP-A9; the token cache holds no sign-in under it.
    signals["receiver"].track(_session("L-a9", "alice", "IDP-A9"))
    _deliver(stub, EVENT["accountDisabled"], {"format": "complex", "session": {"format": "opaque", "id": "IDP-A9"}})
    signals["receiver"].poll_once()
    assert _left(rp_a) == {"bob-1"}, "every sign-in of the person who owns the session"


def test_a_record_without_a_clear_generation_opens_with_the_sealed_one():
    store = token_cache.MemoryRecordStore()
    cache = SealedCache(store, key_provider=token_cache.StaticCacheKeyProvider({"k1": bytes(range(32))}, "k1", bytes(32)),
                        namespace="t")
    cache.set("s", {"p": "x"})
    slot = cache.slot("s")
    record = dict(store.get(slot))
    sealed = record.pop("generation")
    store.set(slot, record)
    body, _version, generation = cache._read_slot_generation(slot)
    assert body["entry"] == {"p": "x"} and generation == sealed
    store.set(slot, dict(record, generation=sealed + 1))
    assert cache._read_slot_generation(slot)[0] is None, "a clear generation that is not the sealed one: broken"


def _split_nodes(retry_sec=None, **options):
    """A receiver on node a, which holds k2 only, and two nodes sharing its store: b writes
    under k1 (which a cannot read), c holds both and writes under k2."""
    stub = _start_transmitter()
    stub["state"]["dpop"] = True
    store = _CasStore()
    a = _rp(store=store, provider=StaticCacheKeyProvider({"k2": KEY_2}, "k2", INDEX), metadata=_metadata(stub["url"], dpop=True))
    b = _rp(store=store, provider=StaticCacheKeyProvider({"k1": KEY_1, "k2": KEY_2}, "k1", INDEX))
    c = _rp(store=store, provider=StaticCacheKeyProvider({"k1": KEY_1, "k2": KEY_2}, "k2", INDEX))
    extra = {} if retry_sec is None else {"token_removal_retry_sec": retry_sec}
    options.setdefault("on_end_sessions", lambda ids, event: None)
    receiver = SignalsReceiver(transmitter=stub["url"], relying_party=a,
                               poll_interval_ms=60_000, log=_Quiet(), **extra, **options)
    receiver.start()
    receiver.stop()
    return stub, store, a, b, c, receiver


def _alice_login():
    return _login("urn:uuid:alice", None, "AT-x", email="alice@example.com")


def test_a_revocation_keeps_what_it_cannot_read_and_says_so():
    _stub, store, a, b, c, _receiver = _split_nodes()
    b.remember_session("alice-1", _alice_login())
    c.remember_session("alice-2", _alice_login())  # the listing is now under k2
    with pytest.raises(token_cache.KeyUnavailableError) as raised:
        a.sessions.revoke(person="urn:uuid:alice", created_before=time.time() + 60)
    slot = a.sessions.slot("alice-1")
    assert raised.value.listings_read is True
    assert raised.value.unreadable == [(slot, json.loads(store.rows[slot])["generation"])]
    assert c.session("alice-1") is not None and c.session("alice-2") is None


def test_a_judged_revocation_removes_only_the_sign_ins_taken_while_each_is_still_that_sign_in():
    _stub, store, a, b, c, _receiver = _split_nodes()
    b.remember_session("alice-1", _alice_login())
    b.remember_session("alice-2", _alice_login())
    b.remember_session("alice-3", _alice_login())
    c.remember_session("alice-0", _alice_login())
    with pytest.raises(token_cache.KeyUnavailableError) as raised:
        a.sessions.revoke(person="urn:uuid:alice", created_before=time.time() + 60)
    judged = raised.value.unreadable
    cache = b.sessions
    slot = cache.slot("alice-2")
    body, version = cache._read_slot(slot)
    assert cache._cas(slot, version, dict(body, last_used_at=body["last_used_at"] + 1, version=version + 1))  # a touch
    b.remember_session("alice-3", _alice_login())  # signed in again: a newer sign-in
    b.remember_session("alice-4", _alice_login())  # listed after the capture
    c.remember_session("alice-5", _alice_login())  # the listing is under k2 again
    a.sessions.revoke(person="urn:uuid:alice", created_before=time.time() + 60, judged=judged)
    assert c.session("alice-1") is None and c.session("alice-2") is None
    assert c.session("alice-3") is not None and c.session("alice-4") is not None


def test_a_revocation_whose_listing_cannot_be_read_fails_and_a_sign_out_still_deletes():
    _stub, store, a, b, _c, _receiver = _split_nodes()
    b.remember_session("alice-1", _alice_login())  # the listing too is under k1
    with pytest.raises(token_cache.KeyUnavailableError) as raised:
        a.sessions.revoke(person="urn:uuid:alice", judged=[])
    assert raised.value.listings_read is False
    a.sessions.delete("alice-1")
    assert a.sessions.slot("alice-1") not in store.rows, "a sign-out deletes what it cannot read"


def test_a_token_removal_judges_what_was_listed_at_its_first_failure():
    stub, store, a, b, c, receiver = _split_nodes()
    try:
        b.remember_session("alice-1", _alice_login())
        c.remember_session("alice-2", _alice_login())
        jti = _deliver(stub, EVENT["accountDisabled"], _alice(stub))
        receiver.poll_once()
        receiver.poll_once()
        assert jti not in stub["acked"] and jti not in stub["errs"], "within the bound: delivered again"
        b.remember_session("alice-3", _alice_login())  # after the first failure
        c.remember_session("alice-4", _alice_login())
        receiver._removal_retry_sec = 0
        for _ in range(3):
            receiver.poll_once()
            if len(receiver._retries) == 1:
                break
        receiver.poll_once()
        assert c.session("alice-1") is None, "listed at the first failure: removed"
        assert c.session("alice-3") is not None, "listed after it: kept"
        assert len(receiver._retries) == 0
    finally:
        stub["close"]()


def test_a_token_removal_retry_takes_the_listing_when_it_first_reads_it():
    stub, store, a, b, c, receiver = _split_nodes(retry_sec=0)
    try:
        b.remember_session("alice-1", _alice_login())  # the listing too is under k1
        _deliver(stub, EVENT["accountDisabled"], _alice(stub))
        for _ in range(3):
            receiver.poll_once()
            if len(receiver._retries) == 1:
                break
        receiver.poll_once()
        assert len(receiver._retries) == 1 and c.session("alice-1") is not None, "pending: nothing is listed"
        c.remember_session("alice-5", _alice_login())  # the listing is now under k2
        receiver.poll_once()
        assert c.session("alice-1") is None and len(receiver._retries) == 0
    finally:
        stub["close"]()


def test_owners_reach_only_a_revoke_that_takes_them(signals):
    from test_ssf import _session

    stub, rp_a = signals["stub"], signals["a"]
    calls = []

    def revoke(person=None, email=None, idp_session=None, session_only=False, created_before=None):
        calls.append(idp_session)
        return 0

    rp_a.sessions.revoke = revoke
    signals["receiver"].track(_session("L-a9", "alice", "IDP-A9"))
    jti = _deliver(stub, EVENT["accountDisabled"], {"format": "complex", "session": {"format": "opaque", "id": "IDP-A9"}})
    signals["receiver"].poll_once()
    signals["receiver"].poll_once()
    assert calls == ["IDP-A9"] and jti in stub["acked"]


def test_owners_found_on_a_first_delivery_reach_a_delivery_again(signals):
    from test_ssf import _session

    stub, rp_a, rp_b = signals["stub"], signals["a"], signals["b"]
    _seed(rp_b)
    real = rp_a.sessions.revoke
    calls = []

    def flaky(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise ConnectionError("the store is down")
        return real(**kwargs)

    rp_a.sessions.revoke = flaky
    signals["receiver"].track(_session("L-a9", "alice", "IDP-A9"))
    _deliver(stub, EVENT["accountDisabled"], {"format": "complex", "session": {"format": "opaque", "id": "IDP-A9"}})
    signals["receiver"].poll_once()  # the session ends; the token removal fails
    assert not signals["receiver"]._index.by_idp_session("IDP-A9")
    signals["receiver"].poll_once()  # delivered again
    assert _left(rp_a) == {"bob-1"}


def test_a_session_ending_removal_keeps_a_sign_in_made_after_the_event(signals):
    from test_ssf import _session

    stub, rp_a = signals["stub"], signals["a"]
    rp_a.remember_session("alice-1", _login("urn:uuid:alice", "IDP-A1", "AT-a1"))
    signals["receiver"].track(_session("alice-1", "alice", "IDP-A1"))
    jti = _deliver(stub, EVENT["sessionRevoked"], {"format": "complex", "user": _alice(stub),
                                                   "session": {"format": "opaque", "id": "IDP-A1"}},
                   iat=int(time.time()) - 600)
    signals["receiver"].poll_once()
    signals["receiver"].poll_once()
    assert jti in stub["acked"]
    assert rp_a.session("alice-1") is not None, "signed in ten minutes after the event: kept"
    assert signals["receiver"]._index.by_idp_session("IDP-A1") == ["alice-1"]


def test_a_session_ending_removal_keeps_what_it_cannot_read_and_the_set_comes_again():
    from test_ssf import _session

    stub, store, a, b, c, receiver = _split_nodes()
    try:
        b.remember_session("alice-1", _login("urn:uuid:alice", "IDP-A1", "AT-a1"))  # under k1
        receiver.track(_session("alice-1", "alice", "IDP-A1"))
        jti = _deliver(stub, EVENT["sessionRevoked"], {"format": "complex", "user": _alice(stub),
                                                       "session": {"format": "opaque", "id": "IDP-A1"}})
        receiver.poll_once()
        receiver.poll_once()
        assert jti not in stub["acked"] and jti not in stub["errs"], "delivered again"
        assert c.session("alice-1") is not None, "kept: it cannot be read here"
        assert receiver._index.by_idp_session("IDP-A1") == ["alice-1"]
    finally:
        stub["close"]()



@pytest.mark.parametrize("again", [False, True])
def test_past_the_bound_a_session_removal_deletes_the_unread_sign_in_it_took_and_keeps_a_newer_one(again):
    from test_ssf import _session

    ended = []
    stub, store, a, b, c, receiver = _split_nodes(retry_sec=0, remove_tokens_on=[],
                                                  on_end_sessions=lambda ids, event: ended.extend(ids))
    try:
        b.remember_session("alice-1", _login("urn:uuid:alice", "IDP-A1", "AT-a1"))  # under k1
        receiver.track(_session("alice-1", "alice", "IDP-A1"))
        _deliver(stub, EVENT["sessionRevoked"], {"format": "complex", "user": _alice(stub),
                                                 "session": {"format": "opaque", "id": "IDP-A1"}})
        for _ in range(3):
            receiver.poll_once()
            if len(receiver._retries) == 1:
                break
        assert len(receiver._retries) == 1 and receiver._index.by_idp_session("IDP-A1") == ["alice-1"]
        if again:
            b.remember_session("alice-1", _login("urn:uuid:alice", "IDP-A1", "AT-a2"))  # signed in again
        receiver.poll_once()
        assert len(receiver._retries) == 0
        if again:
            assert c.session("alice-1") is not None and ended == [], "a newer sign-in: kept, not reported"
            assert receiver._index.by_idp_session("IDP-A1") == ["alice-1"]
        else:
            assert c.session("alice-1") is None and ended == ["alice-1"]
            assert receiver._index.by_idp_session("IDP-A1") == []
    finally:
        stub["close"]()



def test_a_session_removal_retry_takes_the_generation_when_the_first_failure_had_none():
    from test_ssf import _session

    ended = []
    stub, store, a, b, c, receiver = _split_nodes(retry_sec=0, remove_tokens_on=[],
                                                  on_end_sessions=lambda ids, event: ended.extend(ids))
    try:
        b.remember_session("alice-1", _login("urn:uuid:alice", "IDP-A1", "AT-a1"))  # under k1
        receiver.track(_session("alice-1", "alice", "IDP-A1"))
        real = a._forget_session_created_by
        calls = []

        def flaky(local_id, when):
            calls.append(local_id)
            if len(calls) == 1:
                raise ConnectionError("the store is down")  # nothing to take at the first failure
            return real(local_id, when)

        a._forget_session_created_by = flaky
        _deliver(stub, EVENT["sessionRevoked"], {"format": "complex", "user": _alice(stub),
                                                 "session": {"format": "opaque", "id": "IDP-A1"}})
        for _ in range(3):
            receiver.poll_once()
            if len(receiver._retries) == 1:
                break
        receiver.poll_once()
        assert c.session("alice-1") is None and ended == ["alice-1"]
        assert len(receiver._retries) == 0
        assert "alice-1" not in a._session_locks, "its lock goes with it"
    finally:
        stub["close"]()


def test_a_revocation_keeps_a_record_it_reads_the_same_twice_and_cannot_judge():
    _stub, store, a, _b, c, _receiver = _split_nodes()
    c.remember_session("alice-1", _alice_login())
    slot = a.sessions.slot("alice-1")
    record = json.loads(store.rows[slot])
    store.rows[slot] = json.dumps(dict(record, kid="k9", version="x"))  # no key, no usable version
    reads = []
    real_get = store.get

    def counting(one):
        if one == slot:
            reads.append(one)
        return real_get(one)

    store.get = counting
    with pytest.raises(token_cache.KeyUnavailableError) as raised:
        a.sessions.revoke(person="urn:uuid:alice", created_before=time.time() + 60)
    assert raised.value.unreadable == [(slot, None)]
    assert len(reads) < 10, "read a few times, not until the attempts run out"
    assert slot in store.rows
