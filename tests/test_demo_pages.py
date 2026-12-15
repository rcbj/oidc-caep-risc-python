# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The demo's protected pages. A stand-in PEP decides; iya-pep is not required.

Signed out is 401 before any import of the engine. No PEP, or an access that
cannot be built, is 403 and the decision is not asked. A Permit is the
decision's status with the page's heading; anything else is 403.
"""

import json
import sys
import threading
import time
import types
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import demo.app as demo  # noqa: E402


class _Decision:
    def __init__(self, permit):
        self._permit = permit

    def is_permit(self):
        return self._permit

    def http_status(self):
        return 200 if self._permit else 403


class _Access:
    def __init__(self, action, resource_type, resource_id):
        self.action = action
        self.resource_type = resource_type
        self.resource_id = resource_id

    @staticmethod
    def of(action, resource_type, resource_id):
        if _Access.fail:
            raise RuntimeError("no access")
        return _Access(action, resource_type, resource_id)


_Access.fail = False


class _Pep:
    def status(self):
        return {
            "mode": "local",
            "registered": True,
            "decisions": 3,
            "allowed": 2,
            "refused": 1,
            "assertionKey": "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n",
        }


class _Party:
    def __init__(self):
        self.metadata = {"issuer": "https://idp.example"}
        self.pep_on = False
        self.permit = True
        self.seen = None

    def pep(self):
        return _Pep() if self.pep_on else None

    def decide(self, login, access, userinfo=None):
        self.seen = (login, access, userinfo)
        if getattr(access, "action", None) == "write":
            return _Decision(False)
        return _Decision(self.permit)

    def access_token_for(self, sid):
        return {"access_token": "token", "token_type": "Bearer"}

    def userinfo(self, token, subject, token_type=None):
        return {"username": "oidc-demo-user", "sub": "opaque-sub", "acr": "urn:example:mfa"}

    def session(self, sid):
        return {"subject": "opaque-sub", "token_type": "Bearer"}


def _start():
    server = ThreadingHTTPServer(("127.0.0.1", 0), demo.Demo)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _get(port, path, method="GET", cookie=None):
    request = Request(f"http://127.0.0.1:{port}{path}", method=method, data=b"" if method != "GET" else None)
    if cookie:
        request.add_header("cookie", cookie)
    with urlopen(request) as response:
        return response.status, response.read().decode()


def _open(port, path, method="GET", cookie=None):
    try:
        return _get(port, path, method, cookie)
    except Exception as err:
        body = ""
        if getattr(err, "fp", None) is not None:
            body = err.read().decode()
        status = getattr(err, "code", None)
        if status is None:
            raise
        return status, body


def test_protected_pages_follow_the_decision():
    saved = sys.modules.get("iya_pep")
    package = types.ModuleType("iya_pep")
    package.Access = _Access
    sys.modules["iya_pep"] = package
    party = _Party()
    demo.Demo.rp = party
    demo.SESSIONS.clear()
    server = _start()
    port = server.server_address[1]
    try:
        status, body = _open(port, "/orders/42")
        assert status == 401 and "<h1>Sign in first</h1>" in body
        status, body = _open(port, "/attribute-protected")
        assert status == 401
        status, home = _open(port, "/")
        assert status == 200
        assert "header" in home and "topbar" in home and "site-nav" in home
        assert "Attribute-protected" in home and "Order 42" in home
        assert "<h1>Sign in with OpenID Connect</h1>" in home

        demo.SESSIONS["sid"] = {
            "expires": time.time() + 600,
            "login": {"subject": "opaque-sub", "preferred_username": "other", "claims": {"sub": "opaque-sub"}},
        }
        cookie = "oidc_caep_risc_python_sid=sid"
        status, body = _open(port, "/orders/42", cookie=cookie)
        assert status == 403 and "No decision could be asked for." in body
        assert party.seen is None

        party.pep_on = True
        _Access.fail = True
        status, body = _open(port, "/orders/42", cookie=cookie)
        assert status == 403 and "No decision could be asked for." in body
        assert party.seen is None
        _Access.fail = False

        status, body = _open(port, "/orders/42", cookie=cookie)
        assert status == 200 and "<h1>Order 42</h1>" in body and "The PEP permitted" in body
        assert party.seen[1].action == "read" and party.seen[1].resource_id == "42"
        assert party.seen[2]["username"] == "oidc-demo-user"
        status, body = _open(port, "/orders/42", "POST", cookie)
        assert status == 403 and "<h1>Not allowed</h1>" in body
        assert party.seen[1].action == "write"
        status, body = _open(port, "/attribute-protected", cookie=cookie)
        assert status == 200 and "<h1>Allowed</h1>" in body and "attr1" in body and "abc123" in body

        party.permit = False
        status, body = _open(port, "/attribute-protected", cookie=cookie)
        assert status == 403 and "<h1>Not allowed</h1>" in body

        demo.EVENTS.clear()
        status, home = _open(port, "/", cookie=cookie)
        assert "<h1>Signed in as oidc-demo-user</h1>" in home
        assert 'class="acct-menu"' in home
        assert "/login?prompt=login" in home
        assert "form" in home and "/logout" in home
        assert 'role="tablist"' in home
        assert 'href="/?tab=identity"' in home and 'aria-selected="true"' in home
        assert 'href="/?tab=events"' in home
        assert 'href="/?tab=pep"' in home
        assert ">Identity</a>" in home
        assert "CAEP &amp; RISC events" in home
        assert ">Policy enforcement</a>" in home
        assert 'id="signal-count"' in home
        assert 'role="tabpanel"' in home and 'data-tab="identity"' in home
        assert "opaque-sub" in home and "urn:example:mfa" in home
        status, events = _open(port, "/?tab=events", cookie=cookie)
        assert status == 200 and 'data-tab="events"' in events
        assert "Request verification event" in events
        assert "No CAEP or RISC event yet." in events
        assert "verification event requested" not in events
        status, policy = _open(port, "/?tab=pep", cookie=cookie)
        assert status == 200 and "<h2>Policy enforcement</h2>" in policy
        assert 'data-tab="pep"' in policy
        assert "<th>Decisions</th><td>3</td>" in policy
        assert "<th>Allowed</th><td>2</td>" in policy
        assert "<th>Denied</th><td>1</td>" in policy
        assert 'id="pep-decisions"' in policy and 'id="pep-cached-policy"' in policy
        assert 'id="pep-the-pep"' in policy and 'id="pep-control-plane"' in policy
        assert "No policy enforcement point is configured." not in policy
        assert "assertionKey" not in policy

        class _Receiver:
            def verify(self, state=None):
                self.state = state

        receiver = _Receiver()
        demo.RECEIVER["obj"] = receiver
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/signals/verify", headers={"cookie": cookie})
        posted = conn.getresponse()
        posted.read()
        assert posted.status == 303
        assert posted.getheader("location") == "/?tab=events&verify=sent"
        assert isinstance(receiver.state, str) and receiver.state
        conn.request("GET", "/?tab=events&verify=sent", headers={"cookie": cookie})
        noticed = conn.getresponse().read().decode()
        assert "A verification event was requested; it appears below when the transmitter sends it." in noticed
        assert "verification event requested" not in noticed
        demo.EVENTS.append({"type": "https://schemas.openid.net/secevent/ssf/event-type/verification", "jti": "j1"})
        conn.request("GET", "/?tab=events", headers={"cookie": cookie})
        logged = conn.getresponse().read().decode()
        assert 'class="log-item"' in logged
        assert "about the stream" in logged
        conn.close()

        status, raw = _open(port, "/live-status", cookie=cookie)
        reported = json.loads(raw)
        assert status == 200
        assert reported["signedIn"] is True
        assert reported["username"] == "oidc-demo-user"
        assert reported["sub"] == "opaque-sub"
        assert reported["acr"] == "urn:example:mfa"
        assert reported["pep"]["mode"] == "local"
        assert reported["pep"]["decisions"] == 3
        assert reported["pep"]["allowed"] == 2
        assert reported["pep"]["refused"] == 1
        assert "assertionKey" not in reported["pep"]
        assert "receiver" in reported and "events" in reported
    finally:
        server.shutdown()
        demo.Demo.rp = None
        demo.SESSIONS.clear()
        demo.EVENTS.clear()
        demo.RECEIVER["obj"] = None
        if saved is None:
            sys.modules.pop("iya_pep", None)
        else:
            sys.modules["iya_pep"] = saved


def test_preferred_username_is_filled_from_userinfo_at_the_callback():
    # As Rust's demo (fill_from_userinfo): the code flow's ID token carries no
    # profile claims, so the empty ones come from UserInfo, the session cache
    # is updated, and the PEP's subject id is the username, not the sub.
    from oidc_caep_risc.pep import subject_id

    kept = {}

    class Party:
        def remember_session(self, sid, login):
            kept[sid] = dict(login)

    login = {"subject": "urn:uuid:1", "issuer": "https://sts", "access_token": "a", "claims": {"sub": "urn:uuid:1"}}
    assert subject_id(login) == "urn:uuid:1"
    info = {"sub": "urn:uuid:1", "preferred_username": "ada", "name": "Ada L", "email": "ada@example.com"}
    assert demo.fill_from_userinfo(Party(), "s1", login, info) is True
    assert login["preferred_username"] == "ada" and login["name"] == "Ada L" and login["email"] == "ada@example.com"
    assert kept["s1"]["preferred_username"] == "ada"
    assert subject_id(demo._shown(login)) == "ada"
    assert "access_token" not in demo._shown(login)
    # The ID token's own values are kept, and a refused UserInfo changes nothing.
    named = {"subject": "s", "preferred_username": "from-token", "email": "e@x", "name": "N", "access_token": "a"}
    assert demo.fill_from_userinfo(Party(), "s2", named, {"preferred_username": "other", "name": "O", "email": "o@x"}) is False
    assert named["preferred_username"] == "from-token"
    assert demo.fill_from_userinfo(Party(), "s3", {"subject": "s"}, {}) is False
    only_username = {"subject": "s", "access_token": "a"}
    assert demo.fill_from_userinfo(Party(), "s4", only_username, {"username": "bob"}) is True
    assert only_username["preferred_username"] == "bob"
