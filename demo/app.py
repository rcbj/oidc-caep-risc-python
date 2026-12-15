# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Demo: a server-rendered confidential OpenID Connect client.

GET /healthz, GET /, GET /login, GET /callback, POST /logout, POST /signals/verify.
GET /attribute-protected and /orders/<id> are decided by the embedded PEP.
GET /live-status is JSON: whether this process is signed in, the username from
UserInfo, sub, acr, and the Shared Signals events it has accepted.
The signed-in home has Identity, CAEP and RISC events, and Policy enforcement tabs.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from configure_iya_sts import redirects_for  # noqa: E402
from oidc_caep_risc import OidcError, RelyingParty, SignalsReceiver, resolve_config, tracked_from_login  # noqa: E402
from oidc_caep_risc.pep import access_of, http_status_of, is_permit, status_dict  # noqa: E402

HERE = Path(__file__).resolve().parent
STYLES = (HERE / "public" / "styles.css").read_bytes()
APP_JS = (HERE / "public" / "app.js").read_bytes()
SECRET = os.environ["SESSION_SECRET"].encode() if os.environ.get("SESSION_SECRET") else secrets.token_bytes(32)
# Each browser's page state, keyed by its own oidc_caep_risc_python_sid cookie. Many
# request threads read and write it at once (ThreadingHTTPServer), so a
# change that reads and then writes holds SESSIONS_LOCK.
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
PENDING = {}
RECEIVER = {"obj": None, "state": ""}
EVENTS = []
# The relying party and the receiver are built once. The first request
# builds them when the provider was not ready at start; RP_LOCK keeps two
# requests from building two.
RP_LOCK = threading.Lock()


def _mac(value):
    return base64.urlsafe_b64encode(hmac.new(SECRET, value.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()


def _seal(value):
    body = base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()
    return f"{body}.{_mac(body)}"


def _unseal(token):
    if not token or "." not in token:
        return None
    body, tag = token.split(".", 1)
    if not hmac.compare_digest(_mac(body), tag):
        return None
    pad = "=" * ((4 - len(body) % 4) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(body + pad))
    except Exception:
        return None


def _cookies(header):
    out = {}
    for part in (header or "").split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        out[name.strip()] = value.strip()
    return out


def _esc(value):
    return (str(value if value is not None else "")
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))


def _page(title, body, account=None):
    menu = ""
    if account:
        menu = (
            f'<details class="acct-menu"><summary>{_esc(account)}</summary>'
            '<div role="menu"><a role="menuitem" href="/login?prompt=login">Sign in with another account</a>'
            '<form method="post" action="/logout"><button type="submit">Sign out</button></form></div></details>'
        )
    nav = (
        '<nav class="site-nav"><a href="/attribute-protected">Attribute-protected</a> '
        '<a href="/orders/42">Order 42</a></nav>'
    )
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title><link rel="stylesheet" href="/styles.css"></head>
<body><header class="topbar"><a href="/">oidc-caep-risc demo</a>{nav}{menu}</header><main>
{body}
</main><footer>A traditional web application signing in with OpenID Connect through oidc-caep-risc.</footer></body>
</html>
"""


def _fact_text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return str(value)
    return json.dumps(value, default=str, separators=(",", ":"))


def _tabs(active, count):
    def tab(name, label):
        current = ' aria-current="page"' if name == active else ""
        selected = "true" if name == active else "false"
        return f'<a class="page-tab" role="tab" href="/?tab={name}" aria-selected="{selected}"{current}>{label}</a>'

    shown = f'<span class="count" id="signal-count">{count or ""}</span>'
    return (
        '<nav class="page-tabs" role="tablist" aria-label="Sections">'
        + tab("identity", "Identity")
        + tab("events", "CAEP &amp; RISC events " + shown)
        + tab("pep", "Policy enforcement")
        + "</nav>"
    )


def _panel(tab, content):
    return f'<div role="tabpanel" id="panel" data-tab="{tab}">{content}</div>'


def _events_panel(events, state, verify):
    if verify == "sent":
        notice = '<p class="notice">A verification event was requested; it appears below when the transmitter sends it.</p>'
    elif verify in ("refused", "failed"):
        notice = '<p class="problem">The transmitter refused the verification request.</p>'
    else:
        notice = ""
    items = []
    for event in reversed(list(events)):
        event_type = event.get("type") if isinstance(event, dict) else ""
        jti = event.get("jti") if isinstance(event, dict) else None
        text = "" if event_type is None else str(event_type)
        if "verification" in text.lower():
            jti_row = f"<p><small>jti {_esc(jti)}</small></p>" if jti else ""
            outcome = "about the stream: the verification this session asked for"
            items.append(
                f'<li class="log-item"><div class="log-top"><strong>{_esc(text)}</strong></div>'
                f'<p class="log-outcome">{_esc(outcome)}</p>{jti_row}</li>'
            )
        else:
            items.append(f"<li><p>{_esc(text)}</p></li>")
    log = f'<ol class="log" id="log">{"".join(items)}</ol>'
    empty = "" if items else '<p class="empty" id="log-empty">No CAEP or RISC event yet.</p>'
    return (
        f'<section class="card"><h2>Shared Signals stream</h2>{notice}'
        f"<p><small>Shared Signals: {_esc(state)}</small></p>"
        '<form method="post" action="/signals/verify" class="inline" id="verify-form">'
        '<button type="submit">Request verification event</button></form></section>'
        f'<section class="card"><h2>Event log</h2>{log}{empty}</section>'
    )


def _pep_pick(status, *names):
    for name in names:
        if isinstance(status, dict) and name in status and status[name] is not None:
            return status[name]
    return None


def _pep_text(value):
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value == int(value):
            return str(int(value))
        return str(value)
    if isinstance(value, str):
        return value
    return "—"


def _pep_mode(status):
    value = _pep_pick(status, "mode", "Mode")
    if isinstance(value, dict):
        value = value.get("value", value.get("name", ""))
    text = str(value or "").lower()
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    return text


def _pep_duration(value, ago):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "—"
    seconds = max(0, int(value) // 1000)
    if seconds == 0:
        return "just now" if ago else "now"
    if seconds < 120:
        body = f"{seconds} s"
    elif seconds < 7200:
        body = f"{seconds // 60} min {seconds % 60} s"
    else:
        body = f"{seconds // 3600} h {(seconds % 3600) // 60} min"
    return f"{body} ago" if ago else f"in {body}"


def _pep_micros(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "—"
    if value >= 1000:
        return f"{value / 1000:.1f} ms"
    return f"{int(value)} µs"


def _pep_row(label, value):
    return f"<tr><th>{_esc(label)}</th><td>{_esc(value)}</td></tr>"


def _pep_pane(pane_id, title, rows):
    body = "".join(_pep_row(label, value) for label, value in rows)
    return (
        f'<details class="card pane" id="{pane_id}" open><summary><h2>{_esc(title)}</h2></summary>'
        f'<table class="facts">{body}</table></details>'
    )


def _policy_panel(status):
    """The same PEP stats the Rust demos report. No PEP is still a tab."""
    heading = "<h2>Policy enforcement</h2>"
    if status is None:
        return heading + "<p>No policy enforcement point is configured.</p>"
    if not isinstance(status, dict):
        status = {"status": status}
    local = _pep_mode(status) == "local"
    decisions = _pep_pick(status, "decisions", "Decisions")
    if isinstance(decisions, dict):
        total = decisions.get("total")
        allowed = _pep_pick(status, "allowed", "Allowed")
        if allowed is None:
            allowed = decisions.get("allowed")
        refused = _pep_pick(status, "refused", "Refused")
        if refused is None:
            refused = decisions.get("denied")
    else:
        total = decisions
        allowed = _pep_pick(status, "allowed", "Allowed")
        refused = _pep_pick(status, "refused", "Refused")
        if refused is None:
            refused = _pep_pick(status, "denied", "Denied")
    decision_rows = [
        ("Decisions", _pep_text(total)),
        ("Allowed", _pep_text(allowed)),
        ("Denied", _pep_text(refused)),
        ("Unavailable (no decision; refused)", _pep_text(_pep_pick(status, "unavailable", "Unavailable"))),
        ("Stopped by an obligation", _pep_text(_pep_pick(status, "undischargeable", "Undischargeable"))),
        ("Mean time per decision", _pep_micros(_pep_pick(status, "meanDecisionMicros", "mean_decision_micros", "MeanDecisionMicros"))),
        ("Slowest decision", _pep_micros(_pep_pick(status, "maxDecisionMicros", "max_decision_micros", "MaxDecisionMicros"))),
    ]
    if not local:
        entries = _pep_text(_pep_pick(status, "permitCacheEntries", "permit_cache_entries", "PermitCacheEntries"))
        hits = _pep_text(_pep_pick(status, "permitCacheHits", "permit_cache_hits", "PermitCacheHits"))
        decision_rows.append(("Permit cache", f"{entries} held, {hits} answered from it"))

    def since(*names):
        return _pep_duration(_pep_pick(status, *names), True)

    def until(*names):
        return _pep_duration(_pep_pick(status, *names), False)

    policy_rows = [
        ("Policies held", _pep_text(_pep_pick(status, "policyCount", "policy_count", "PolicyCount")) if local else "— (central mode: iya-sts decides)"),
        ("Last policy update", since("sincePolicyUpdateMs", "sincePolicyUpdate", "since_policy_update", "SincePolicyUpdate")),
        ("Last pull (changed or not)", since("sinceLastPullMs", "sinceLastPull", "since_last_pull", "SinceLastPull")),
        ("Next scheduled pull", until("untilNextPullMs", "untilNextPull", "until_next_pull", "UntilNextPull")),
        ("Pulls", "{} ({} brought changes, {} failed)".format(
            _pep_text(_pep_pick(status, "pulls", "Pulls")),
            _pep_text(_pep_pick(status, "pullsChanged", "pulls_changed", "PullsChanged")),
            _pep_text(_pep_pick(status, "pullFailures", "pull_failures", "PullFailures")),
        )),
        ("Policy-change events", "{} acted on, {} for another PEP; last {}".format(
            _pep_text(_pep_pick(status, "eventsReceived", "events_received", "EventsReceived")),
            _pep_text(_pep_pick(status, "eventsIgnored", "events_ignored", "EventsIgnored")),
            since("sinceLastEventMs", "sinceLastEvent", "since_last_event", "SinceLastEvent"),
        )),
        ("Catalogue claims sent", _pep_text(_pep_pick(status, "catalogueSubjectProperties", "catalogue_subject_properties", "CatalogueSubjectProperties"))),
    ]
    if local:
        policy_rows.append(("Policy set version", _pep_text(_pep_pick(status, "syncToken", "sync_token", "SyncToken"))))
    policy_rows.append(("Catalogue version", _pep_text(_pep_pick(status, "catalogueToken", "catalogue_token", "CatalogueToken"))))
    up = until("uptimeMs", "uptime", "Uptime")
    if up.startswith("in "):
        up = up[3:]
    pep_rows = [
        ("Name", _pep_text(_pep_pick(status, "name", "Name"))),
        ("Mode", _pep_text(_pep_mode(status) or None)),
        ("Application", _pep_text(_pep_pick(status, "application", "Application"))),
        ("iya-sts", _pep_text(_pep_pick(status, "pdpUrl", "pdp_url", "PDPURL"))),
        ("Registered", _pep_text(_pep_pick(status, "registered", "Registered"))),
        ("Running", "{} (up {})".format(_pep_text(_pep_pick(status, "running", "Running")), up)),
        ("Policy-change events on the stream", _pep_text(_pep_pick(status, "eventStream", "event_stream", "EventStream"))),
        ("Protocol version", _pep_text(_pep_pick(status, "protocolVersion", "protocol_version", "ProtocolVersion"))),
        ("Key thumbprint", _pep_text(_pep_pick(status, "keyThumbprint", "key_thumbprint", "KeyThumbprint"))),
    ]
    control_rows = [
        ("Heartbeats", "{} ({} failed)".format(
            _pep_text(_pep_pick(status, "heartbeats", "Heartbeats")),
            _pep_text(_pep_pick(status, "heartbeatFailures", "heartbeat_failures", "HeartbeatFailures")),
        )),
        ("Last heartbeat", since("sinceLastHeartbeatMs", "sinceLastHeartbeat", "since_last_heartbeat", "SinceLastHeartbeat")),
        ("Next heartbeat", until("untilNextHeartbeatMs", "untilNextHeartbeat", "until_next_heartbeat", "UntilNextHeartbeat")),
        ("Registrations", _pep_text(_pep_pick(status, "registrations", "Registrations"))),
        ("Decision records", "{} queued, {} sent, {} dropped".format(
            _pep_text(_pep_pick(status, "recordsQueued", "records_queued", "RecordsQueued")),
            _pep_text(_pep_pick(status, "recordsShipped", "records_shipped", "RecordsShipped")),
            _pep_text(_pep_pick(status, "recordsDropped", "records_dropped", "RecordsDropped")),
        )),
    ]
    problems = _pep_pick(status, "lastError", "last_error", "LastError", "problems")
    problem = ""
    if isinstance(problems, str) and problems:
        problem = (
            '<details class="card pane" id="pep-problems" open><summary><h2>Problems</h2></summary>'
            f'<p class="problem">{_esc(problems)}</p></details>'
        )
    return (
        heading
        + problem
        + _pep_pane("pep-decisions", "Decisions", decision_rows)
        + _pep_pane("pep-cached-policy", "Cached policy", policy_rows)
        + _pep_pane("pep-the-pep", "The PEP", pep_rows)
        + _pep_pane("pep-control-plane", "Control plane", control_rows)
    )


def _asked_tab(path):
    query = parse_qs(urlsplit(path).query)
    asked = (query.get("tab") or [""])[0]
    tab = asked if asked in ("events", "pep") else "identity"
    verify = (query.get("verify") or [""])[0]
    return tab, verify


class Demo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    secure_cookies = True
    config_path = str(HERE / "oidc.json")
    rp = None
    rp_error = None

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _cookie(self, name, value, path="/", max_age=None):
        parts = [f"{name}={value}", f"Path={path}", "HttpOnly", "SameSite=Lax"]
        if self.secure_cookies:
            parts.append("Secure")
        if max_age is not None:
            parts.append(f"Max-Age={max_age}")
        return "; ".join(parts)

    def _send(self, status, body, content_type="text/html; charset=utf-8", extra=None, cookies=None):
        raw = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(raw)))
        self.send_header("cache-control", "no-store")
        self.send_header("referrer-policy", "no-referrer")
        self.send_header("x-content-type-options", "nosniff")
        self.send_header("x-frame-options", "DENY")
        self.send_header("content-security-policy", "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        for cookie in cookies or []:
            self.send_header("set-cookie", cookie)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def _redirect(self, status, location, cookies=None):
        self.send_response(status)
        self.send_header("location", location)
        self.send_header("content-length", "0")
        self.send_header("cache-control", "no-store")
        self.send_header("referrer-policy", "no-referrer")
        for cookie in cookies or []:
            self.send_header("set-cookie", cookie)
        self.end_headers()

    def _rp(self):
        return _build_rp()

    def _session(self):
        sid = _cookies(self.headers.get("cookie")).get("oidc_caep_risc_python_sid")
        if not sid:
            return None, None
        session = SESSIONS.get(sid)
        if not session:
            return None, None
        if session["expires"] <= time.time():
            # An expired page session ends everywhere: its tokens leave the
            # relying party's cache and its subject leaves the stream.
            _end_many([sid])
            return None, None
        return sid, session

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PUT(self):
        self._route("PUT")

    def do_PATCH(self):
        self._route("PATCH")

    def do_DELETE(self):
        self._route("DELETE")

    def _route(self, method):
        try:
            path = urlsplit(self.path).path
            if path == "/healthz":
                return self._send(200, "ok", "text/plain")
            if path == "/live-status" and method == "GET":
                return self._live_status()
            if path == "/styles.css":
                return self._send(200, STYLES, "text/css; charset=utf-8")
            if path == "/app.js":
                return self._send(200, APP_JS, "text/javascript; charset=utf-8")
            if path == "/" and method == "GET":
                return self._home()
            if path == "/login" and method == "GET":
                return self._login()
            if path == "/callback" and method == "GET":
                return self._callback()
            if path == "/logout" and method == "POST":
                return self._logout()
            if path == "/signals/verify" and method == "POST":
                return self._verify()
            if path == "/attribute-protected":
                return self._decide_page("read", "attribute-protected", "attr1", False, None)
            if path.startswith("/orders/"):
                order_id = path[len("/orders/"):]
                if order_id and "/" not in order_id:
                    action = "read" if method == "GET" else "write"
                    return self._decide_page(action, "order", order_id, True, order_id)
            self._send(404, _page("Not found", "<h1>Not found</h1>"))
        except Exception as err:
            traceback.print_exc()
            if not self.wfile.closed:
                try:
                    self._send(500, _page("Error", f"<h1>Something went wrong</h1><p class=\"problem\">{_esc(err)}</p><p><a href=\"/\">Home</a></p>"))
                except Exception:
                    pass

    def _home(self):
        _sid, session = self._session()
        problem = None
        rp = None
        try:
            rp = self._rp()
        except Exception as err:
            problem = f"The relying party is not configured yet: {err}. Run scripts/configure_iya_sts.py."
        if session and rp is not None:
            sid, _session = self._session()
            try:
                # The library's session token cache: the cached access token while it has more
                # than 30 seconds left, otherwise a refreshed one (with a DPoP proof when bound).
                token = rp.access_token_for(sid)
            except OidcError as err:
                _end_many([sid])
                body = f"<h1>Signed out</h1><p class=\"problem\">{_esc(err)}</p><p><a href=\"/\">Sign in again</a></p>"
                return self._send(200, _page("Signed out", body), cookies=[self._cookie("oidc_caep_risc_python_sid", "", max_age=0)])
            login = session["login"]
            info = _userinfo(rp, sid, session)
            who = _username(login, info)
            acr = _acr(login, info)
            rows = "".join(
                f"<tr><th>{_esc(name)}</th><td>{_esc(value)}</td></tr>"
                for name, value in (
                    ("Subject", login.get("subject")),
                    ("Issuer", login.get("issuer")),
                    ("Email", login.get("email") or info.get("email")),
                    ("Name", login.get("name") or info.get("name")),
                    ("Username", who),
                    ("acr", acr),
                    ("Access token", f"{token.get('token_type')}-bound" if str(token.get("token_type")).lower() == "dpop" else token.get("token_type")),
                ) if value
            )
            identity = (
                f'<table class="facts">{rows}</table>'
                "<p><small>The access token and the refresh token stay in this process, in the relying party's session token cache. This page does not show them.</small></p>"
                f"<p><small>Shared Signals: {_esc(RECEIVER['state'])}</small></p>"
            )
            tab, verify = _asked_tab(self.path)
            events = list(EVENTS)
            if tab == "events":
                content = _events_panel(events, RECEIVER["state"], verify)
            elif tab == "pep":
                pep = _pep(rp)
                reported = None if pep is None else status_dict(pep)
                if pep is not None and reported is None:
                    reported = {}
                content = _policy_panel(reported)
            else:
                content = identity
            body = f"<h1>Signed in as {_esc(who)}</h1>{_tabs(tab, len(events))}{_panel(tab, content)}"
            return self._send(200, _page("Signed in", body, account=who))
        issuer = ""
        if rp:
            issuer = f" of {_esc(rp.metadata.get('issuer'))}"
        problem_html = f"<p class=\"problem\">{_esc(problem)}</p>" if problem else ""
        body = f"<h1>Sign in with OpenID Connect</h1>{problem_html}<p>This application is a confidential client{issuer}. It sends the browser to the authorization endpoint (Authorization Code, PKCE S256) and takes the tokens on the back channel.</p><p class=\"buttons\"><a class=\"button primary\" href=\"/login\">Sign in with OpenID Connect</a></p>"
        return self._send(200, _page("Sign in", body))

    def _verify(self):
        """POST /signals/verify. Calls SignalsReceiver.verify, then returns to the events tab."""
        _sid, session = self._session()
        if not session:
            return self._redirect(303, "/")
        outcome = "refused"
        receiver = RECEIVER.get("obj")
        if receiver is not None:
            try:
                receiver.verify(secrets.token_urlsafe(12))
                outcome = "sent"
            except Exception as err:
                print(f"ssf: verification request refused: {err}", file=sys.stderr)
        if "application/json" in (self.headers.get("accept") or ""):
            status = 202 if outcome == "sent" else 502
            return self._send(status, json.dumps({"outcome": outcome}), "application/json")
        return self._redirect(303, f"/?tab=events&verify={outcome}")

    def _live_status(self):
        try:
            self._rp()
        except Exception as err:
            if not RECEIVER["state"]:
                RECEIVER["state"] = f"not running: {err}"
        sid, session = self._session()
        login = session["login"] if session else None
        info = {}
        if session and Demo.rp is not None:
            info = _userinfo(Demo.rp, sid, session)
        subject = None
        username = None
        sub = None
        acr = None
        if login:
            subject = login.get("preferred_username") or login.get("email") or login.get("subject")
            username = _username(login, info)
            sub = login.get("subject")
            acr = _acr(login, info) or None
        cached = Demo.rp.session(sid) if (session and Demo.rp is not None) else None
        body = {
            "signedIn": bool(session),
            "subject": subject,
            "username": username,
            "sub": sub,
            "acr": acr,
            "tokenType": cached.get("token_type") if cached else None,
            "receiver": RECEIVER["state"],
            "events": list(EVENTS),
        }
        pep = _pep(Demo.rp)
        if pep is not None:
            reported = status_dict(pep)
            if reported is not None:
                body["pep"] = reported
        return self._send(200, json.dumps(body), "application/json")

    def _login(self):
        rp = self._rp()
        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        prompt = (query.get("prompt") or [None])[0]
        request = rp.authorize(prompt=prompt) if prompt else rp.authorize()
        txn = {
            key: request[key]
            for key in ("state", "nonce", "code_verifier", "redirect_uri", "acr_values", "max_age", "expected_sub")
            if key in request
        }
        cookie = self._cookie("oidc_caep_risc_python_txn", _seal(txn), path="/callback", max_age=600)
        self._redirect(302, request["url"], cookies=[cookie])

    def _callback(self):
        rp = self._rp()
        query = {key: values[0] for key, values in parse_qs(urlsplit(self.path).query, keep_blank_values=True).items()}
        txn = _unseal(_cookies(self.headers.get("cookie")).get("oidc_caep_risc_python_txn"))
        clear = self._cookie("oidc_caep_risc_python_txn", "", path="/callback", max_age=0)
        try:
            if not txn:
                raise OidcError("validation", "this callback is not a sign-in this browser started")
            sid = secrets.token_urlsafe(32)
            # The tokens go into the library's session token cache under sid; this page keeps
            # only what it shows.
            login = rp.complete(query, txn, session_id=sid)
            # A browser that signs in again ("Sign in with another account")
            # replaces its session: the old one ends everywhere, as a
            # sign-out would end it.
            replaced = _cookies(self.headers.get("cookie")).get("oidc_caep_risc_python_sid")
            if replaced and replaced != sid:
                _end_many([replaced])
            _sweep_expired()
            page_session = {"login": _shown(login), "userinfo": {}, "expires": time.time() + 8 * 3600}
            SESSIONS[sid] = page_session
            # With the code flow iya-sts puts no profile claims in the ID token
            # (OpenID Connect Core 5.4: they are UserInfo's), so the empty
            # preferred_username, name and email are asked of UserInfo once,
            # here, and written back to the session cache, as Rust's demo
            # does. The PEP's subject id is then the same as Rust's. A refused
            # call costs the name, never the sign-in.
            fill_from_userinfo(rp, sid, login, _userinfo(rp, sid, page_session))
            page_session["login"] = _shown(login)
            if RECEIVER["obj"] is not None:
                RECEIVER["obj"].track(tracked_from_login(sid, login))
            cookie = self._cookie("oidc_caep_risc_python_sid", sid, max_age=8 * 3600)
            self._redirect(303, "/", cookies=[clear, cookie])
        except Exception as err:
            what = f"{err.code}: {err}" if isinstance(err, OidcError) else str(err)
            self._send(400, _page("Sign-in failed", f"<h1>Sign-in failed</h1><p class=\"problem\">{_esc(what)}</p><p><a href=\"/\">Start again</a></p>"), cookies=[clear])

    def _logout(self):
        sid, _session = self._session()
        if sid:
            _end_many([sid])
        self._redirect(303, "/", cookies=[self._cookie("oidc_caep_risc_python_sid", "", max_age=0)])


def _load_raw():
    path = os.environ.get("OIDC_CONFIG") or str(HERE / "oidc.json")
    with open(path, encoding="utf-8") as handle:
        raw = json.loads(handle.read())
    if os.environ.get("OIDC_METADATA_FILE"):
        raw["metadataFile"] = os.environ["OIDC_METADATA_FILE"]
        raw.pop("metadataUrl", None)
        raw.pop("issuer", None)
    return path, raw


def _apply_redirects(raw):
    port = int(os.environ.get("PORT") or 3000)
    public = os.environ.get("PUBLIC_URL") or ""
    given = bool(os.environ.get("PUBLIC_URL")) or bool(os.environ.get("OIDC_PUBLIC_URL_GIVEN"))
    if getattr(_apply_redirects, "public_url", None):
        public = _apply_redirects.public_url
        given = True
    redirect = str(raw.get("redirectUri") or raw.get("redirect_uri") or "")
    post = str(raw.get("postLogoutRedirectUri") or raw.get("post_logout_redirect_uri") or "")
    moved = redirects_for(redirect, post, public_url=public, public_url_given=given, port=port)
    if raw.get("redirectUri") or not raw.get("redirect_uri"):
        raw["redirectUri"] = moved["redirectUri"]
    else:
        raw["redirect_uri"] = moved["redirectUri"]
    if raw.get("postLogoutRedirectUri") or raw.get("post_logout_redirect_uri") or post:
        if raw.get("post_logout_redirect_uri") and not raw.get("postLogoutRedirectUri"):
            raw["post_logout_redirect_uri"] = moved["postLogoutRedirectUri"]
        else:
            raw["postLogoutRedirectUri"] = moved["postLogoutRedirectUri"]
    return port


def _load_rp():
    path, raw = _load_raw()
    _apply_redirects(raw)
    if raw.get("signals") is False:
        RECEIVER["state"] = "not configured (signals are off)"
    elif not (isinstance(raw.get("ssf"), dict) and raw["ssf"].get("transmitter")):
        RECEIVER["state"] = "not configured (no ssf block in the configuration file)"
    else:
        RECEIVER["state"] = "starting"
    return RelyingParty.create(resolve_config(raw, str(Path(path).resolve().parent)))


def _build_rp():
    """The relying party, built once (and its receiver started) under RP_LOCK."""
    built = Demo.rp
    if built is not None:
        return built
    with RP_LOCK:
        if Demo.rp is not None:
            return Demo.rp
        try:
            built = _load_rp()
            _start_receiver(built)
        except Exception as err:
            Demo.rp_error = err
            raise
        Demo.rp = built
        return built


def _start_receiver(rp):
    if rp.config.get("signals") is False or not rp.config.get("ssf") or RECEIVER["obj"] is not None:
        if rp.config.get("signals") is False:
            RECEIVER["state"] = "not configured (signals are off)"
        return
    ssf = rp.config["ssf"]
    # relying_party: every call to the transmitter carries the client-credentials token for
    # ssf.manage, with a DPoP proof when that token is DPoP-bound, and an ended session's tokens
    # leave the relying party's session token cache.
    receiver = SignalsReceiver(
        transmitter=ssf["transmitter"],
        tls=rp.tls(),
        relying_party=rp,
        scope="ssf.manage",
        description=f"oidc-caep-risc demo ({rp.config['clientId']})",
        poll_interval_ms=ssf.get("pollIntervalMs") or 5000,
        on_end_sessions=lambda ids, event: _end_many(ids),
    )
    receiver.on("*", _remember_event)
    RECEIVER["obj"] = receiver
    try:
        receiver.start()
        RECEIVER["state"] = f"polling stream {receiver.stream.get('stream_id')} at {ssf['transmitter']}"
    except Exception as err:
        RECEIVER["obj"] = None
        RECEIVER["state"] = f"not running: {err}"
        print(f"ssf: the receiver did not start: {err}", file=sys.stderr)


def _pep(rp):
    if rp is None:
        return None
    accessor = getattr(rp, "pep", None)
    if callable(accessor):
        try:
            return accessor()
        except TypeError:
            return None
    return accessor


def _shown(login):
    """What the page keeps of a sign-in: no token."""
    shown = {key: login[key] for key in ("subject", "issuer", "email", "name", "preferred_username") if login.get(key)}
    if isinstance(login.get("claims"), dict):
        shown["claims"] = login["claims"]
    return shown


def fill_from_userinfo(rp, sid, login, info):
    """Fills a sign-in's empty preferred_username, name and email from UserInfo.

    Only the empty fields are filled; the ID token's claims are left as the
    token says. A changed sign-in is written back to the relying party's
    session cache, so decide_session's subject is the same. Answers whether
    anything changed.
    """
    if not isinstance(login, dict) or not isinstance(info, dict) or not info:
        return False

    def get(key):
        value = info.get(key)
        return value if isinstance(value, str) else ""

    changed = False
    if not login.get("preferred_username"):
        value = get("preferred_username") or get("username")
        if value:
            login["preferred_username"] = value
            changed = True
    for key in ("name", "email"):
        if not login.get(key) and get(key):
            login[key] = get(key)
            changed = True
    if changed and login.get("access_token"):
        rp.remember_session(sid, login)
    return changed


def _claims(login, userinfo):
    claims = dict(login.get("claims") or {}) if isinstance(login, dict) else {}
    if isinstance(userinfo, dict):
        claims.update(userinfo)
    return claims


def _username(login, userinfo):
    """The name to show: UserInfo username, else preferred_username, else sub."""
    claims = _claims(login, userinfo)
    for key in ("username", "preferred_username"):
        value = claims.get(key)
        if isinstance(value, str) and value:
            return value
    preferred = login.get("preferred_username") if isinstance(login, dict) else None
    if isinstance(preferred, str) and preferred:
        return preferred
    subject = login.get("subject") if isinstance(login, dict) else None
    return subject if isinstance(subject, str) else ""


def _acr(login, userinfo):
    value = _claims(login, userinfo).get("acr")
    if isinstance(value, list):
        return " ".join(str(item) for item in value if str(item).strip())
    if isinstance(value, str):
        return value
    return ""


def _userinfo(rp, sid, session):
    """UserInfo laid over the session. A failure keeps the last result."""
    cached = session.get("userinfo") if isinstance(session.get("userinfo"), dict) else {}
    try:
        token = rp.access_token_for(sid)
        info = rp.userinfo(token["access_token"], session["login"].get("subject"), token.get("token_type"))
    except Exception:
        return cached
    if isinstance(info, dict):
        session["userinfo"] = info
        return info
    return cached


def _decide_page(self, action, resource_type, resource_id, order, order_id):
    """401 when signed out. 403 when no PEP can be asked. Otherwise the decision's http_status()."""
    sid, session = self._session()
    if not session:
        return self._send(401, _page("Sign in first", "<h1>Sign in first</h1><p><a href=\"/login\">Sign in</a></p>"))
    try:
        rp = self._rp()
    except Exception:
        rp = None
    pep = _pep(rp)
    if rp is None or pep is None:
        return self._send(403, _page("Not allowed", "<h1>Not allowed</h1><p>No decision could be asked for.</p>"))
    try:
        access = access_of(action, resource_type, resource_id)
    except Exception:
        return self._send(403, _page("Not allowed", "<h1>Not allowed</h1><p>No decision could be asked for.</p>"))
    info = _userinfo(rp, sid, session)
    decision = rp.decide(session["login"], access, info)
    status = http_status_of(decision)
    if is_permit(decision):
        if order:
            body = f"<h1>Order {_esc(order_id)}</h1><p>The PEP permitted <code>{_esc(action)}</code>.</p>"
            return self._send(status, _page(f"Order {order_id}", body))
        body = "<h1>Allowed</h1><p>The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>"
        return self._send(status, _page("Allowed", body))
    return self._send(status, _page("Not allowed", "<h1>Not allowed</h1>"))


Demo._decide_page = _decide_page


def _remember_event(event):
    EVENTS.append({"type": event.get("type"), "jti": event.get("jti")})


def _end_many(ids):
    """Ends page sessions everywhere: here, in the relying party's token
    cache, and on the Shared Signals stream. Safe to call twice."""
    for sid in ids:
        with SESSIONS_LOCK:
            SESSIONS.pop(sid, None)
        if Demo.rp is not None:
            Demo.rp.forget_session(sid)
        if RECEIVER["obj"] is not None:
            RECEIVER["obj"].untrack(sid)


def _sweep_expired():
    """Ends the page sessions whose browsers never came back."""
    now = time.time()
    with SESSIONS_LOCK:
        expired = [sid for sid, session in SESSIONS.items() if session["expires"] <= now]
    _end_many(expired)


def main(argv=None):
    parser = argparse.ArgumentParser(description="oidc-caep-risc demo")
    parser.add_argument("--public-url", default=None)
    parser.add_argument("--config", default=None)
    args = parser.parse_args(argv)
    if args.config:
        os.environ["OIDC_CONFIG"] = args.config
    if args.public_url:
        _apply_redirects.public_url = args.public_url.rstrip("/")
    port = int(os.environ.get("PORT") or 3000)
    try:
        _path, raw = _load_raw()
        _apply_redirects(raw)
        redirect = urlsplit(str(raw.get("redirectUri") or raw.get("redirect_uri") or "http://localhost/"))
        Demo.secure_cookies = redirect.scheme == "https" or redirect.hostname in ("localhost", "127.0.0.1")
    except Exception as err:
        print(f"cannot read configuration: {err}", file=sys.stderr)
    # Build the relying party and start the receiver before the server
    # listens. A provider that is not configured yet is retried by the first
    # request that needs it.
    try:
        _build_rp()
    except Exception as err:
        print(f"the relying party is not ready yet: {err}", file=sys.stderr)
    server = ThreadingHTTPServer(("0.0.0.0", port), Demo)
    print(f"oidc-caep-risc demo on port {port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if RECEIVER["obj"] is not None:
            RECEIVER["obj"].stop()
        pep = _pep(Demo.rp)
        if pep is not None and hasattr(pep, "stop"):
            pep.stop()
        server.server_close()


if __name__ == "__main__":
    main()
