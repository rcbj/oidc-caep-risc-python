# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The concurrency suite: one RelyingParty and one SignalsReceiver shared by
many request threads.

Threads start together on a barrier, the interpreter switches threads as
often as it can (sys.setswitchinterval), and each race runs for many rounds.
"""

import sys
import threading
import time

import pytest

from oidc_caep_risc import EVENT, OidcError, RelyingParty, SignalsReceiver
from oidc_caep_risc.ssf.session_index import MemorySessionIndex

from test_rp import _config, _manual, _query, _start_provider
from test_ssf import _Quiet, _deliver, _session, _start_subject_transmitter, _start_transmitter


@pytest.fixture(autouse=True)
def _switch_often():
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(before)


@pytest.fixture(scope="module")
def provider():
    running = _start_provider()
    yield running
    running["close"]()


def _race(fn, threads=16):
    barrier = threading.Barrier(threads)
    out = [None] * threads
    errors = []

    def run(index):
        barrier.wait()
        try:
            out[index] = fn(index)
        except Exception as error:  # noqa: BLE001 - a test collects every failure
            errors.append(error)

    workers = [threading.Thread(target=run, args=(i,)) for i in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(30)
    assert not any(worker.is_alive() for worker in workers), "a raced thread did not finish"
    return out, errors


def _hits(provider, path):
    with provider["hits_lock"]:
        return provider["hits"].get(path, 0)


# -- several people at once ----------------------------------------------------


def test_concurrency_several_people_sign_in_at_once_and_keep_their_own_sessions(provider):
    rp = RelyingParty.create(_config(provider))
    people = [f"person-{index}" for index in range(8)]

    def sign_in(index):
        person = people[index]
        request = rp.authorize(login_hint=person)
        _status, location = _manual(request["url"])
        sid = f"sid-of-{person}"
        login = rp.complete(_query(location), request, session_id=sid)
        return sid, login

    out, errors = _race(sign_in, len(people))
    assert errors == []
    tokens = set()
    for index, (sid, login) in enumerate(out):
        assert login["subject"] == people[index]
        kept = rp.session(sid)
        assert kept["subject"] == people[index], "a session holds another person's sign-in"
        assert kept["email"] == f"{people[index]}@example.com"
        tokens.add(kept["access_token"])
        info = rp.userinfo(rp.access_token_for(sid)["access_token"], people[index])
        assert info["sub"] == people[index]
    assert len(tokens) == len(people)

    rp.forget_session(out[0][0])
    assert rp.session(out[0][0]) is None
    for sid, login in out[1:]:
        assert rp.session(sid)["subject"] == login["subject"], "one sign-out ended another session"


def test_concurrency_one_code_presented_by_many_threads_is_exchanged_once(provider):
    rp = RelyingParty.create(_config(provider))
    for _round in range(5):
        request = rp.authorize()
        _status, location = _manual(request["url"])
        query = _query(location)

        def complete(index):
            return rp.complete(dict(query), request)

        out, errors = _race(complete, 8)
        assert sum(1 for login in out if login is not None) == 1
        assert len(errors) == 7
        assert all(isinstance(error, OidcError) for error in errors)


def test_concurrency_the_used_code_register_accepts_each_code_once_while_it_sweeps(provider):
    rp = RelyingParty.create(_config(provider))
    for round_number in range(200):
        rp._used_codes = {f"old{index}": 0 for index in range(200)}
        code = f"code-{round_number}"
        out, errors = _race(lambda index: rp._remember_code(code), 12)
        assert not [error for error in errors if not isinstance(error, OidcError)], errors
        assert len(errors) == 11, "a code was accepted more than once, or a sweep failed"


# -- sign-out against a refresh ------------------------------------------------


def test_concurrency_a_refresh_in_flight_does_not_bring_back_a_signed_out_session(provider):
    rp = RelyingParty.create(_config(provider))
    entered = threading.Event()
    release = threading.Event()

    def slow_refresh(refresh_token, scope=None, previous=None):
        entered.set()
        release.wait(5)
        return {"access_token": "new", "token_type": "Bearer", "expires_at": time.time() + 600,
                "refresh_token": "r2", "subject": previous["subject"]}

    rp.refresh = slow_refresh
    rp.sessions.set("sid", {"access_token": "old", "token_type": "Bearer", "expires_at": time.time() + 5,
                            "refresh_token": "r", "subject": "alice"})
    results = {}

    def use():
        try:
            results["token"] = rp.access_token_for("sid")
        except OidcError as error:
            results["error"] = error

    user = threading.Thread(target=use)
    user.start()
    assert entered.wait(5)
    signer_out = threading.Thread(target=lambda: rp.forget_session("sid"))
    signer_out.start()
    time.sleep(0.05)
    release.set()
    user.join(5)
    signer_out.join(5)
    assert rp.session("sid") is None, "the refresh brought a signed-out session back"


def test_concurrency_sign_outs_racing_refreshes_never_leave_a_session(provider):
    rp = RelyingParty.create(_config(provider))

    def quick_refresh(refresh_token, scope=None, previous=None):
        time.sleep(0.0005)
        return {"access_token": "new", "token_type": "Bearer", "expires_at": time.time() + 1,
                "refresh_token": "r2", "subject": previous["subject"]}

    rp.refresh = quick_refresh
    for round_number in range(30):
        sid = f"sid-{round_number}"
        rp.sessions.set(sid, {"access_token": "old", "token_type": "Bearer", "expires_at": time.time() + 1,
                              "refresh_token": "r", "subject": "alice"})

        def one(index):
            if index == 0:
                rp.forget_session(sid)
                return None
            try:
                return rp.access_token_for(sid)
            except OidcError:
                return None

        _out, errors = _race(one, 8)
        assert errors == []
        assert rp.session(sid) is None


# -- single flight -------------------------------------------------------------


def test_concurrency_client_credentials_are_fetched_once_for_many_callers(provider):
    rp = RelyingParty.create(_config(provider))
    before = _hits(provider, "/token")
    out, errors = _race(lambda index: rp.client_credentials("ssf.manage"))
    assert errors == []
    assert all(token["access_token"] == "cc-token" for token in out)
    assert _hits(provider, "/token") - before == 1


def test_concurrency_the_jwks_is_fetched_once_for_many_sign_ins(provider):
    rp = RelyingParty.create(_config(provider))
    before = _hits(provider, "/jwks")
    out, errors = _race(lambda index: rp._keys())
    assert errors == []
    assert all(keys is out[0] for keys in out)
    assert _hits(provider, "/jwks") - before == 1
    stale = out[0]
    before = _hits(provider, "/jwks")
    again, errors = _race(lambda index: rp._keys(stale=stale))
    assert errors == []
    assert _hits(provider, "/jwks") - before == 1, "a failed signature refetched once per thread"
    assert all(keys is again[0] for keys in again)


# -- the session index -----------------------------------------------------------


def test_concurrency_the_session_index_survives_lookups_over_expired_sessions():
    for _round in range(50):
        index = MemorySessionIndex()
        now = time.time()
        for number in range(300):
            index.add({"local_id": f"s{number}", "person": f"p{number % 30}",
                       "expires_at": (now - 1) if number < 200 else None})

        def look(thread):
            if thread % 4 == 0:
                index.add({"local_id": f"new-{thread}", "person": "p1"})
                return None
            if thread % 4 == 1:
                return index.live()
            return index.by_person("p1")

        _out, errors = _race(look, 12)
        assert errors == [], errors
        assert {f"new-{thread}" for thread in range(0, 12, 4)} <= set(index.by_person("p1"))


def test_concurrency_the_session_index_loses_no_entries_under_concurrent_adds_and_removes():
    index = MemorySessionIndex()

    def churn(thread):
        for number in range(200):
            index.add({"local_id": f"t{thread}-{number}", "person": f"p{thread}", "email": f"P{thread}@x.example"})
            if number % 2:
                assert index.remove(f"t{thread}-{number}") is not None
        return None

    _out, errors = _race(churn, 8)
    assert errors == []
    for thread in range(8):
        assert len(index.by_person(f"p{thread}")) == 100
        assert len(index.by_email(f"p{thread}@x.example")) == 100
    assert len(index.live()) == 800


# -- Shared Signals ----------------------------------------------------------------


def test_concurrency_a_session_revoked_for_one_person_ends_only_their_sessions():
    stub = _start_transmitter()
    try:
        ended = []
        receiver = SignalsReceiver(transmitter=stub["url"], headers=lambda: {"authorization": "Bearer app-token"},
                                   on_end_sessions=lambda ids, event: ended.extend(ids), poll_interval_ms=60_000,
                                   log=_Quiet())
        receiver.start()

        def sign_in(thread):
            person = "alice" if thread % 2 == 0 else "bob"
            receiver.track(_session(f"L-{person}-{thread}", person, f"IDP-{person}-{thread}"))

        _out, errors = _race(sign_in, 8)
        assert errors == []
        _deliver(stub, EVENT["sessionRevoked"], {"format": "iss_sub", "iss": stub["url"], "sub": "urn:uuid:alice"})
        receiver.poll_once()
        receiver.stop()
        assert sorted(ended) == sorted(f"L-alice-{thread}" for thread in range(0, 8, 2))
        assert sorted(session["local_id"] for session in receiver._index.live()) == sorted(
            f"L-bob-{thread}" for thread in range(1, 8, 2)
        )
    finally:
        stub["close"]()


def test_concurrency_tracking_and_untracking_one_person_keeps_the_subscription_right():
    base, calls, server = _start_subject_transmitter({})
    try:
        receiver = SignalsReceiver(transmitter=base, headers=lambda: {"authorization": "Bearer app-token"},
                                   on_end_sessions=lambda ids, event: None, poll_interval_ms=60_000,
                                   log=_Quiet(), on_error=lambda line: None)
        receiver.start()
        for round_number in range(20):
            receiver.track(_session(f"L-old-{round_number}", "alice", "IDP-old"))

            def one(thread):
                if thread % 2:
                    receiver.untrack(f"L-old-{round_number}")
                else:
                    receiver.track(_session(f"L-{round_number}-{thread}", "alice", f"IDP-{thread}"))
                    receiver.untrack(f"L-{round_number}-{thread}")

            _out, errors = _race(one, 6)
            assert errors == []
            # Every session of alice has ended: the last call for her is a removal,
            # and adds and removes alternate.
            assert receiver._index.by_person("urn:uuid:alice") == []
            mine = [kind for kind, sub in calls if sub == "urn:uuid:alice"]
            assert mine and mine[-1] == "remove", mine
            assert all(mine[i] != mine[i + 1] for i in range(len(mine) - 1)), mine
            receiver.track(_session(f"L-keep-{round_number}", "alice", "IDP-keep"))
            assert [kind for kind, sub in calls if sub == "urn:uuid:alice"][-1] == "add"
            receiver.untrack(f"L-keep-{round_number}")
        receiver.stop()
    finally:
        server.shutdown()


def test_concurrency_poll_once_racing_stop_neither_hangs_nor_raises_unexpectedly():
    stub = _start_transmitter()
    try:
        for _round in range(10):
            receiver = SignalsReceiver(transmitter=stub["url"], headers=lambda: {"authorization": "Bearer app-token"},
                                       on_end_sessions=lambda ids, event: None, poll_interval_ms=10, log=_Quiet())
            receiver.start()

            def one(thread):
                if thread == 0:
                    receiver.stop()
                    return None
                return receiver.poll_once()

            _out, errors = _race(one, 6)
            assert not [error for error in errors if not isinstance(error, OidcError)], errors
            assert receiver.health()["running"] is False
    finally:
        stub["close"]()


# -- the demo -----------------------------------------------------------------------


@pytest.fixture()
def demo_server(provider):
    import sys as _sys
    from http.server import ThreadingHTTPServer
    from pathlib import Path

    _sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import demo.app as demo

    class Quiet(demo.Demo):
        def log_message(self, fmt, *args):
            return

    saved = (demo.Demo.rp, demo.RECEIVER["obj"])
    demo.Demo.rp = RelyingParty.create(_config(provider))
    demo.RECEIVER["obj"] = None
    demo.SESSIONS.clear()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield demo, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        demo.Demo.rp, demo.RECEIVER["obj"] = saved
        demo.SESSIONS.clear()


def _demo_request(port, method, path, cookie=None):
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    conn.request(method, path, headers={"cookie": cookie} if cookie else {})
    response = conn.getresponse()
    body = response.read()
    conn.close()
    return response, body


def _demo_sign_in(demo, port, person, old_sid=None):
    from urllib.parse import urlencode
    rp = demo.Demo.rp
    request = rp.authorize(login_hint=person)
    _status, location = _manual(request["url"])
    txn = {key: request[key] for key in ("state", "nonce", "code_verifier", "redirect_uri") if key in request}
    cookie = f"oidc_caep_risc_python_txn={demo._seal(txn)}"
    if old_sid:
        cookie += f"; oidc_caep_risc_python_sid={old_sid}"
    response, _body = _demo_request(port, "GET", "/callback?" + urlencode(_query(location)), cookie)
    assert response.status == 303, response.status
    for raw in response.headers.get_all("set-cookie") or []:
        pair = raw.split(";", 1)[0]
        if pair.startswith("oidc_caep_risc_python_sid="):
            return pair[len("oidc_caep_risc_python_sid="):]
    raise AssertionError("no session cookie")


def _demo_status(port, sid):
    import json as _json
    _response, body = _demo_request(port, "GET", "/live-status", f"oidc_caep_risc_python_sid={sid}" if sid else None)
    return _json.loads(body)


def test_concurrency_several_people_use_the_demo_at_once_and_see_only_their_own_session(demo_server):
    demo, port = demo_server
    people = [f"person-{index}" for index in range(8)]
    sids, errors = _race(lambda index: _demo_sign_in(demo, port, people[index]), len(people))
    assert errors == []
    statuses, errors = _race(lambda index: _demo_status(port, sids[index]), len(people))
    assert errors == []
    for index, status in enumerate(statuses):
        assert status["signedIn"] is True and status["sub"] == people[index], "a page showed another person's sign-in"
    assert _demo_status(port, None)["signedIn"] is False
    _demo_request(port, "POST", "/logout", f"oidc_caep_risc_python_sid={sids[0]}")
    assert _demo_status(port, sids[0])["signedIn"] is False
    assert demo.Demo.rp.session(sids[0]) is None
    for index in range(1, len(people)):
        assert _demo_status(port, sids[index])["sub"] == people[index]


def test_concurrency_an_expired_or_replaced_demo_session_ends_in_the_relying_party(demo_server):
    demo, port = demo_server
    first = _demo_sign_in(demo, port, "ada")
    second = _demo_sign_in(demo, port, "grace", old_sid=first)
    assert demo.Demo.rp.session(first) is None, "a replaced session kept its tokens"
    assert first not in demo.SESSIONS
    demo.SESSIONS[second]["expires"] = 0
    assert _demo_status(port, second)["signedIn"] is False
    assert demo.Demo.rp.session(second) is None, "an expired session kept its tokens"
