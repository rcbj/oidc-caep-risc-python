# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The demo, in process, against a local PDP and a verification transmitter.

The orders policy is first-applicable: permit read of an order when acr is
present, permit read of attribute-protected when attr1 is abc123, deny
otherwise. The catalogue maps subject.acr, so the PIP is not asked for acr.
attr1 is not catalogued, so the PIP is asked. An undeclared subject property
is refused before that policy, so the planted claims carry only acr. The
subject id the library sends is then preferred_username (claims.username
would be both the id and an undeclared property). The PIP returns abc123
only when the body contains that id wrapped as >preferred_username<.

The policy panel reports Decisions, Allowed, and Denied. Denied is the
refused counter. /live-status pep is the full public status.
"""

import json
import sys
import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import demo.app as demo  # noqa: E402

from oidc_caep_risc import RelyingParty, SignalsReceiver  # noqa: E402
from oidc_caep_risc.ssf.events import EVENT  # noqa: E402

_ALLOWED = "oidc-demo-user"
_DENIED = "oidc-demo-denied"
_PEP_NAME = "pep-oidc-python"
_AUD = "oidc-caep-demo"
_VERIFY = EVENT["verification"]


class _Quiet:
    def __init__(self):
        self.lines = []

    def info(self, message):
        self.lines.append(str(message))

    def warn(self, message):
        self.lines.append(str(message))

    def error(self, message):
        self.lines.append(str(message))


def _b64(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _orders_policy():
    ns = 'xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"'
    xs = "http://www.w3.org/2001/XMLSchema#string"
    action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
    resource = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource"
    subject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
    match = "urn:oasis:names:tc:xacml:1.0:function:string-equal"

    def equals(category, attribute_id, value):
        return (
            f'<Match MatchId="{match}"><AttributeValue DataType="{xs}">{value}</AttributeValue>'
            f'<AttributeDesignator Category="{category}" AttributeId="{attribute_id}" DataType="{xs}" MustBePresent="false"/>'
            "</Match>"
        )

    read_order = (
        '<Rule RuleId="readOrder" Effect="Permit"><Target><AnyOf><AllOf>'
        + equals(action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read")
        + equals(resource, "urn:sts:xacml:authzen:resource-type", "order")
        + '</AllOf></AnyOf></Target><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:integer-greater-than">'
        + f'<Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-bag-size"><AttributeDesignator Category="{subject}" AttributeId="urn:example:acr" DataType="{xs}" MustBePresent="false"/></Apply>'
        + '<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#integer">0</AttributeValue></Apply></Condition></Rule>'
    )
    read_attr = (
        '<Rule RuleId="readAttributeProtected" Effect="Permit"><Target><AnyOf><AllOf>'
        + equals(action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read")
        + equals(resource, "urn:sts:xacml:authzen:resource-type", "attribute-protected")
        + '</AllOf></AnyOf></Target><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in">'
        + f'<AttributeValue DataType="{xs}">abc123</AttributeValue>'
        + f'<AttributeDesignator Category="{subject}" AttributeId="urn:sts:xacml:attribute:attr1" DataType="{xs}" MustBePresent="false"/>'
        + "</Apply></Condition></Rule>"
    )
    document = (
        f'<Policy {ns} PolicyId="urn:example:pepdemo-orders" Version="1.0" '
        'RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable"><Target/>'
        + read_order + read_attr + '<Rule RuleId="otherwise" Effect="Deny"/></Policy>'
    )
    return {
        "name": "orders",
        "policyId": "urn:example:pepdemo-orders",
        "kind": "Policy",
        "version": "1.0",
        "combiningAlgId": "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable",
        "isRoot": True,
        "description": "",
        "document": document,
    }


def _pip(value: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<PIPResponse xmlns="urn:sts:xacml:pip:1.0">'
        '<Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" '
        'Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject">'
        '<Attribute AttributeId="urn:sts:xacml:attribute:attr1" IncludeInResult="false">'
        f'<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">{value}</AttributeValue>'
        "</Attribute></Attributes></PIPResponse>"
    )


def _catalogue():
    return {
        "syncToken": "c1",
        "realm": "demo",
        "apiObject": None,
        "rows": [{"object": "subject", "property": "acr", "attributeId": "urn:example:acr"}],
        "leftOut": 0,
        "settings": {
            "enabled": True,
            "resolveSubjectTypes": ["user"],
            "batchEnabled": True,
            "maxEvaluations": 100,
            "maxBodyBytes": 65536,
            "returnReasons": False,
            "obligationsProfile": False,
            "tokenExchange": False,
            "tokenExchangeDetailTypes": [],
            "tokenExchangeTokenTypes": [],
        },
        "note": "",
    }


class _PDP(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    allowed_user = _ALLOWED

    def log_message(self, fmt, *args):
        return

    def _read(self):
        length = int(self.headers.get("content-length") or 0)
        return self.rfile.read(length) if length else b""

    def _json(self, status, payload, etag=None):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        if etag:
            self.send_header("etag", etag)
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _handle(self):
        raw = self._read()
        path = self.path.split("?", 1)[0]
        if self.command == "POST" and path == "/oauth2/token":
            self._json(200, {"access_token": "tok-xacml-pep", "token_type": "DPoP", "expires_in": 300})
            return
        authorization = self.headers.get("authorization") or ""
        if not authorization.startswith("DPoP ") or not self.headers.get("dpop"):
            self._json(401, {"error": "invalid_token"})
            return
        if self.command == "POST" and path == "/xacml/pep/register":
            self._json(201, {"registered": True, "name": _PEP_NAME, "created": True})
            return
        if self.command == "POST" and path == "/xacml/pep/heartbeat":
            self._json(200, {"acknowledged": True, "name": _PEP_NAME, "syncToken": "p1", "current": True, "action": ""})
            return
        if self.command == "GET" and path == "/xacml/pep/policies":
            if (self.headers.get("if-none-match") or "") == '"p1"':
                self.send_response(304)
                self.send_header("etag", '"p1"')
                self.send_header("content-length", "0")
                self.end_headers()
                return
            self._json(200, {"syncToken": "p1", "root": "orders", "policies": [_orders_policy()], "withheld": [], "note": ""}, '"p1"')
            return
        if self.command == "GET" and path == "/xacml/pep/authzen-catalogue":
            if (self.headers.get("if-none-match") or "") == '"c1"':
                self.send_response(304)
                self.send_header("etag", '"c1"')
                self.send_header("content-length", "0")
                self.end_headers()
                return
            self._json(200, _catalogue(), '"c1"')
            return
        if self.command == "POST" and path == "/xacml/pip":
            text = raw.decode("utf-8", "replace")
            value = "abc123" if f">{self.allowed_user}<" in text else "not-abc123"
            body = _pip(value).encode()
            self.send_response(200)
            self.send_header("content-type", "application/xml")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.command == "POST" and path == "/admin-api/pep-audit":
            self._json(200, {"acknowledged": 1, "recorded": 1, "duplicates": 0, "ignored": 0, "recording": True})
            return
        self._json(404, {"error": "not_found", "path": path})

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


class _Transmitter(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    state = None

    def log_message(self, fmt, *args):
        return

    def _read(self):
        length = int(self.headers.get("content-length") or 0)
        return self.rfile.read(length) if length else b""

    def _json(self, status, payload):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _handle(self):
        raw = self._read()
        path = self.path.split("?", 1)[0]
        tx = self.state
        open_path = path in ("/.well-known/ssf-configuration", "/jwks")
        if not open_path and (self.headers.get("authorization") or "") != "Bearer app-token":
            self._json(401, {"error": "invalid_token"})
            return
        if path == "/.well-known/ssf-configuration":
            self._json(200, {
                "issuer": tx["url"],
                "jwks_uri": tx["url"] + "/jwks",
                "configuration_endpoint": tx["url"] + "/ssf/stream",
                "verification_endpoint": tx["url"] + "/ssf/verify",
                "delivery_methods_supported": ["urn:ietf:rfc:8936"],
            })
            return
        if path == "/jwks":
            self._json(200, {"keys": [tx["jwk"]]})
            return
        if path == "/ssf/stream" and self.command == "GET":
            self._json(200, [])
            return
        if path == "/ssf/stream" and self.command == "POST":
            doc = json.loads(raw.decode() or "{}")
            delivery = doc.get("delivery") if isinstance(doc.get("delivery"), dict) else {}
            self._json(201, {
                "stream_id": "ssf-demo",
                "iss": tx["url"],
                "aud": tx["aud"],
                "delivery": {"method": delivery.get("method"), "endpoint_url": tx["url"] + "/ssf/poll/ssf-demo"},
                "events_requested": doc.get("events_requested"),
                "events_delivered": doc.get("events_requested"),
            })
            return
        if path == "/ssf/stream" and self.command == "PATCH":
            doc = json.loads(raw.decode() or "{}")
            doc["delivery"] = {"method": "urn:ietf:rfc:8936", "endpoint_url": tx["url"] + "/ssf/poll/ssf-demo"}
            doc["events_delivered"] = doc.get("events_requested")
            self._json(200, doc)
            return
        if path == "/ssf/verify" and self.command == "POST":
            doc = json.loads(raw.decode() or "{}")
            tx["enqueue"](doc.get("state") if isinstance(doc.get("state"), str) else "")
            self.send_response(204)
            self.send_header("content-length", "0")
            self.end_headers()
            return
        if path.startswith("/ssf/poll/"):
            doc = json.loads(raw.decode() or "{}")
            ack = doc.get("ack") if isinstance(doc.get("ack"), list) else []
            body = tx["poll"](ack)
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self._json(404, {"error": "not_found"})

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PATCH(self):
        self._handle()


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _pep_key(path: Path) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path.write_bytes(pem)
    return str(path)


def _rsa_jwk(key):
    numbers = key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "n": _b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": _b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
        "kid": "k1",
        "alg": "RS256",
        "use": "sig",
    }


def _sign_set(payload, key) -> str:
    header = {"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}
    h = _b64(json.dumps(header, separators=(",", ":")).encode())
    p = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = key.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{_b64(sig)}"


def _transmitter(aud: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    queue = {}
    order = []
    lock = threading.Lock()

    def enqueue(state):
        jti = _b64(time.time_ns().to_bytes(8, "big"))
        payload = {
            "iss": tx["url"],
            "aud": aud,
            "jti": jti,
            "iat": int(time.time()),
            "events": {_VERIFY: {"state": state}},
        }
        token = _sign_set(payload, key)
        with lock:
            queue[jti] = token
            order.append(jti)

    def poll(ack):
        with lock:
            for jti in ack:
                queue.pop(jti, None)
            sets = {jti: queue[jti] for jti in order if jti in queue}
        return json.dumps({"sets": sets, "moreAvailable": False}).encode()

    tx = {"aud": aud, "jwk": _rsa_jwk(key), "enqueue": enqueue, "poll": poll, "url": ""}
    _Transmitter.state = tx
    server = _serve(_Transmitter)
    tx["url"] = f"http://127.0.0.1:{server.server_address[1]}"
    tx["server"] = server
    return tx


def _exchange(port, method, path, cookie=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {}
    if cookie:
        headers["cookie"] = cookie
    conn.request(method, path, body=b"" if method != "GET" else None, headers=headers)
    response = conn.getresponse()
    body = response.read().decode()
    status = response.status
    location = response.getheader("location")
    conn.close()
    return status, body, location


def _require(status, body, want, parts):
    assert status == want, f"{status} {body[:500]}"
    for part in parts:
        assert part in body, f"missing {part!r} in {body[:800]}"


def _panel_counts(body, decisions, allowed, refused):
    assert "<h2>Policy enforcement</h2>" in body
    panel = body.split("<h2>Policy enforcement</h2>", 1)[1]
    for part in (
        f"<th>Decisions</th><td>{decisions}</td>",
        f"<th>Allowed</th><td>{allowed}</td>",
        f"<th>Denied</th><td>{refused}</td>",
        f"<th>Name</th><td>{_PEP_NAME}</td>",
        'id="pep-decisions"',
        'id="pep-cached-policy"',
        'id="pep-the-pep"',
        'id="pep-control-plane"',
    ):
        assert part in panel, part


def _object_counts(party, decisions, allowed, refused):
    status = party.pep().status()
    got = (status.decisions, status.allowed, status.refused)
    assert got == (decisions, allowed, refused), (got, status.last_error)


def _live_counts(port, cookie, decisions, allowed, refused):
    status, body, _location = _exchange(port, "GET", "/live-status", cookie)
    assert status == 200, body[:400]
    reported = json.loads(body)["pep"]
    assert reported["name"] == _PEP_NAME, body[:800]
    assert (reported["decisions"], reported["allowed"], reported["refused"]) == (decisions, allowed, refused), reported


def _events_ready(port, cookie, quiet):
    deadline = time.time() + 4
    last = ""
    while time.time() < deadline:
        status, body, _location = _exchange(port, "GET", "/?tab=events", cookie)
        last = body
        if status == 200 and body.count('class="log-item"') == 1 and _VERIFY in body and "about the stream" in body:
            return body
        time.sleep(0.05)
    raise AssertionError(f"verification log row did not appear: {last[:800]} log={quiet.lines[-8:]}")


def test_demo_flow_matches_the_policy(tmp_path):
    """The orders policy, driven through the demo. The panel shows the decision split."""
    pdp = _serve(_PDP)
    pdp_url = f"http://127.0.0.1:{pdp.server_address[1]}"
    key_path = _pep_key(tmp_path / "pep-key.pem")
    party = RelyingParty.create({
        "clientId": _AUD,
        "clientSecret": "test-secret",
        "redirectUri": "http://localhost:3000/callback",
        "signals": False,
        "dpop": "never",
        "par": "never",
        "tokenEndpointAuthMethod": "client_secret_basic",
        "scopes": "openid profile email",
        "metadata": {
            "issuer": "https://localhost:8081",
            "authorization_endpoint": "https://localhost:8081/authorize",
            "token_endpoint": "https://localhost:8081/oauth2/token",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
        },
        "pep": {
            "name": _PEP_NAME,
            "mode": "local",
            "assertionKey": key_path,
            "pdpUrl": pdp_url,
            "application": _AUD,
            "heartbeatIntervalMs": 60000,
            "pollIntervalMs": 60000,
            "signals": False,
        },
    })
    held = party.pep().status()
    assert held.holds_policy and held.policy_count == 1 and held.name == _PEP_NAME and not held.last_error, held.last_error
    tx = _transmitter(_AUD)
    quiet = _Quiet()
    receiver = SignalsReceiver(
        tx["url"],
        lambda ids, event: None,
        headers=lambda: {"authorization": "Bearer app-token"},
        poll_interval_ms=50,
        add_subjects=False,
        log=quiet,
    )
    receiver.on("*", demo._remember_event)
    receiver.start()
    saved = (demo.Demo.rp, dict(demo.SESSIONS), list(demo.EVENTS), demo.RECEIVER["obj"], demo.RECEIVER["state"], demo.Demo.log_message)
    demo.Demo.log_message = lambda self, fmt, *args: None
    demo.Demo.rp = party
    demo.SESSIONS.clear()
    demo.EVENTS.clear()
    demo.RECEIVER["obj"] = receiver
    demo.RECEIVER["state"] = f"polling stream {receiver.stream.get('stream_id')}"
    try:
        for user in (_ALLOWED, _DENIED):
            login = {
                "subject": "urn:uuid:" + user,
                "issuer": "https://localhost:8081",
                "email": user + "@oidc-demo.test",
                "name": "OIDC Demo " + user,
                "preferred_username": user,
                "token_type": "Bearer",
                "access_token": "tok-" + user,
                "expires_at": None,
                "claims": {"acr": "mfa"},
            }
            party.remember_session(user, login)
            demo.SESSIONS[user] = {"login": login, "userinfo": {}, "expires": time.time() + 3600}
        server = _serve(demo.Demo)
        port = server.server_address[1]
        allowed = "oidc_caep_risc_python_sid=" + _ALLOWED
        denied = "oidc_caep_risc_python_sid=" + _DENIED
        try:
            for path in ("/attribute-protected", "/orders/42"):
                status, body, _location = _exchange(port, "GET", path)
                _require(status, body, 401, ["<h1>Sign in first</h1>"])
            status, home, _location = _exchange(port, "GET", "/", allowed)
            _require(status, home, 200, [
                "<h1>Signed in as oidc-demo-user</h1>",
                'role="tablist"',
                'role="tab"',
                ">Identity<",
                "CAEP &amp; RISC events",
                ">Policy enforcement<",
                "<th>Subject</th><td>urn:uuid:oidc-demo-user</td>",
                "<th>Issuer</th><td>https://localhost:8081</td>",
                "<th>Username</th><td>oidc-demo-user</td>",
                "<th>acr</th><td>mfa</td>",
            ])
            status, events, _location = _exchange(port, "GET", "/?tab=events", allowed)
            _require(status, events, 200, ["Request verification event", "No CAEP or RISC event yet."])
            assert 'class="log-item"' not in events
            status, policy, _location = _exchange(port, "GET", "/?tab=pep", allowed)
            assert status == 200
            _panel_counts(policy, 0, 0, 0)
            _object_counts(party, 0, 0, 0)
            _live_counts(port, allowed, 0, 0, 0)

            status, _body, location = _exchange(port, "POST", "/signals/verify", allowed)
            assert status == 303 and location and "tab=events" in location, (status, location)
            reported = _events_ready(port, allowed, quiet)
            assert reported.count('class="log-item"') == 1

            status, body, _location = _exchange(port, "GET", "/attribute-protected", allowed)
            _require(status, body, 200, ["<h1>Allowed</h1>", "your <code>attr1</code> is <code>abc123</code>"])
            status, body, _location = _exchange(port, "GET", "/orders/42", allowed)
            _require(status, body, 200, ["<h1>Order 42</h1>", "The PEP permitted <code>read</code>."])
            status, body, _location = _exchange(port, "POST", "/orders/42", allowed)
            _require(status, body, 403, ["<h1>Not allowed</h1>"])
            status, policy, _location = _exchange(port, "GET", "/?tab=pep", allowed)
            _panel_counts(policy, 3, 2, 1)
            _object_counts(party, 3, 2, 1)
            _live_counts(port, allowed, 3, 2, 1)

            status, home, _location = _exchange(port, "GET", "/", denied)
            _require(status, home, 200, ["<h1>Signed in as oidc-demo-denied</h1>", ">Policy enforcement<"])
            status, policy, _location = _exchange(port, "GET", "/?tab=pep", denied)
            _panel_counts(policy, 3, 2, 1)
            _object_counts(party, 3, 2, 1)
            status, body, _location = _exchange(port, "GET", "/attribute-protected", denied)
            _require(status, body, 403, ["<h1>Not allowed</h1>"])
            status, body, _location = _exchange(port, "GET", "/orders/42", denied)
            _require(status, body, 200, ["<h1>Order 42</h1>", "The PEP permitted <code>read</code>."])
            status, body, _location = _exchange(port, "POST", "/orders/42", denied)
            _require(status, body, 403, ["<h1>Not allowed</h1>"])
            _live_counts(port, denied, 6, 3, 3)
            _object_counts(party, 6, 3, 3)
            status, policy, _location = _exchange(port, "GET", "/?tab=pep", denied)
            _panel_counts(policy, 6, 3, 3)
        finally:
            server.shutdown()
    finally:
        demo.Demo.rp, demo.RECEIVER["obj"], demo.RECEIVER["state"], demo.Demo.log_message = saved[0], saved[3], saved[4], saved[5]
        demo.SESSIONS.clear()
        demo.SESSIONS.update(saved[1])
        demo.EVENTS[:] = saved[2]
        try:
            receiver.stop()
        except Exception:
            pass
        try:
            party.pep().stop()
        except Exception:
            pass
        pdp.shutdown()
        tx["server"].shutdown()
