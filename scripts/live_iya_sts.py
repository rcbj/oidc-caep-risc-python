#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Sign this demo in to a fresh iya-sts and confirm two Shared Signals events.

Starts the latest main branch of iya-sts in memory mode, with persistence and
clustering off and no request workers. Registers the demo, signs in through
it, emits a credential-change and a session-revoked event, and requires the
demo's /live-status to show both. The second one also ends the local session.

The unit suite stays `docker build --target test`. This file is the live half.
It uses the host's Python and Docker. The demo and iya-sts run in containers.
It does not import this library. Do not point it at port 3000 or 8081.

IYA_STS_URL, when set, uses an iya-sts that is already running and does not
stop it. Otherwise the script clones main (or builds IYA_STS_SRC) and removes
the container it started.

The trust chain goes in the way a user's does. The script copies this
checkout to a scratch build context (without demo/generated), runs the install
script there, which writes the listener CA trust chain to the file tlsCa names,
and only then builds the demo image, which carries that file from build time.
The demo container gets no CA mount and does not refresh the chain at start
(TLS_CA_REFRESH=0). tlsCa is never rewritten. This script reads the saved chain
for its own HTTPS client.
"""

import base64
import contextlib
import email.message
import http.client
import http.cookiejar
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STS_REPO = "https://github.com/rcbj/iya-sts.git"
CAEP = "https://schemas.openid.net/secevent/caep/event-type/"
CREDENTIAL_CHANGE = CAEP + "credential-change"
SESSION_REVOKED = CAEP + "session-revoked"
FORBIDDEN_PORTS = {3000, 8081}
# --pep, --ui and --authzen also refuse the ports the other libraries' live
# runs already use. The no-flag path keeps 18481, its historical default.
PEP_FORBIDDEN = FORBIDDEN_PORTS | set(range(18481, 18496))
PEP_EVENT = "urn:iya:sts:secevent:event-type:pep-policies-changed"
PEP_KEY = "generated/pep-key.pem"
PEP_KEY_IN_CONTAINER = "/app/demo/generated/pep-key.pem"
PEP_LOCAL_CONFIG = "oidc.pep-local.json"
PEP_NAME = "pep-oidc-caep-risc-python-demo"
TEST_ATTRIBUTE = "attr1"
TEST_ATTRIBUTE_VALUE = "abc123"
DENIED_USER = "oidc-demo-denied"
DENIED_VALUE = "not-" + TEST_ATTRIBUTE_VALUE
DENIED_PASSWORD_ENV = "OIDC_DEMO_DENIED_PASSWORD"
DEMO_POLICY_TABLE = ROOT / "tests" / "demo_pep_policy.json"

PROFILE = {
    "repo": "oidc-caep-risc-python",
    "login_path": "/login",
    "status_path": "/live-status",
    "configure": ["python", "scripts/configure_iya_sts.py"],
    "config_file": "demo/oidc.json",
    "password_env": "OIDC_DEMO_USER_PASSWORD",
    "test_user": "oidc-demo-user",
}


class LoopbackCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Send a Secure cookie to loopback HTTP. Browsers do this for localhost."""

    def _loopback(self, request):
        host = (request.host or "").split(":")[0].strip("[]")
        return host in ("localhost", "127.0.0.1", "::1")

    def set_ok_secure(self, cookie, request):
        if cookie.secure and self._loopback(request):
            return True
        return http.cookiejar.DefaultCookiePolicy.set_ok_secure(self, cookie, request)

    def return_ok_secure(self, cookie, request):
        if cookie.secure and self._loopback(request):
            return True
        return http.cookiejar.DefaultCookiePolicy.return_ok_secure(self, cookie, request)


class _CookieResponse:
    def __init__(self, headers):
        self._headers = email.message.Message()
        for name, value in headers:
            self._headers[name] = value

    def info(self):
        return self._headers


class FormFinder(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        found = {key.lower(): value for key, value in attrs}
        if tag == "form":
            self._form = {
                "action": found.get("action") or "",
                "method": (found.get("method") or "get").lower(),
                "fields": [],
            }
        elif tag == "input" and self._form is not None and found.get("name"):
            self._form["fields"].append((found["name"], found.get("value") or ""))

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


class Client:
    def __init__(self, ca_file):
        self.jar = http.cookiejar.CookieJar(policy=LoopbackCookiePolicy())
        self.ssl = ssl.create_default_context(cafile=str(ca_file))
        self.ssl.minimum_version = ssl.TLSVersion.TLSv1_2

    def request(self, method, url, body=None, headers=None, timeout=60):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise RuntimeError(f"refusing {url}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        target = urllib.request.Request(url, headers=headers or {}, method=method)
        self.jar.add_cookie_header(target)
        sent = {key.lower(): value for key, value in (headers or {}).items()}
        cookie = target.get_header("Cookie")
        if cookie and "cookie" not in sent:
            sent["cookie"] = cookie
        if body is not None and "content-length" not in sent:
            sent["content-length"] = str(len(body))
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(parts.hostname, port, context=self.ssl, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=sent)
            response = conn.getresponse()
            payload = response.read()
            header_pairs = response.getheaders()
        finally:
            conn.close()
        self.jar.extract_cookies(_CookieResponse(header_pairs), target)
        return response.status, header_pairs, payload


def header_map(pairs):
    found = {}
    for name, value in pairs:
        found.setdefault(name.lower(), []).append(value)
    return found


def one_header(pairs, name):
    values = header_map(pairs).get(name.lower()) or []
    return values[-1] if values else ""


def resolve_url(base, location):
    return urllib.parse.urljoin(base, location)


def origin_of(url):
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def path_of(url):
    return urllib.parse.urlsplit(url).path or "/"


def query_of(url):
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)


def run(command, **kwargs):
    print("+ " + " ".join(command), flush=True)
    completed = subprocess.run(command, check=False, text=True, **kwargs)
    if completed.returncode != 0:
        if completed.stdout:
            print(completed.stdout, flush=True)
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, flush=True)
        raise RuntimeError(f"{command[0]} exited {completed.returncode}")
    return completed


def docker(*args, **kwargs):
    return run(["docker", *args], **kwargs)


def docker_rm(name):
    if name:
        subprocess.run(["docker", "rm", "-f", name], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def redact(text):
    """Drop a secret that a failure message might otherwise carry."""
    out = str(text)
    for name in ("ADMIN_API_CLIENT_SECRET", "STS_ADMIN_API_CLIENT_SECRET", PROFILE["password_env"], DENIED_PASSWORD_ENV):
        secret = os.environ.get(name) or ""
        if secret:
            out = out.replace(secret, "***")
    return out


def wait_port(port, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 2):
                return
        except OSError:
            time.sleep(1)
    raise RuntimeError(f"127.0.0.1:{port} did not accept a connection")


def wait_ready(origin, timeout):
    """Wait for discovery to answer. Readiness only: nothing is trusted from it."""
    parts = urllib.parse.urlsplit(origin)
    context = ssl._create_unverified_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, context=context, timeout=10)
        try:
            conn.request("GET", (parts.path or "").rstrip("/") + "/.well-known/openid-configuration")
            response = conn.getresponse()
            response.read()
            if response.status == 200:
                return
            last = f"answered {response.status}"
        except OSError as err:
            last = str(err)
        finally:
            conn.close()
        time.sleep(2)
    raise RuntimeError(f"{origin} discovery did not answer 200: {last}")


def copy_context(dest):
    """This checkout as a build context, without demo/generated or local clutter."""
    clutter = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "build", "dist"}

    def ignore(directory, names):
        skipped = {name for name in names if name in clutter or name.endswith(".egg-info")}
        if Path(directory).resolve() == (ROOT / "demo").resolve() and "generated" in names:
            skipped.add("generated")
        return skipped

    shutil.copytree(ROOT, dest, ignore=ignore)


def rewrite_config(source, dest, sts_origin, demo_origin):
    """Point the demo at this iya-sts and this demo origin. tlsCa is left alone."""
    raw = json.loads(source.read_text(encoding="utf-8"))
    raw["metadataUrl"] = sts_origin + "/.well-known/openid-configuration"
    ssf = raw.get("ssf")
    if isinstance(ssf, dict):
        ssf["transmitter"] = sts_origin
        ssf["pollIntervalMs"] = 1000
        raw["ssf"] = ssf
    for key in ("redirectUri", "redirect_uri", "postLogoutRedirectUri", "post_logout_redirect_uri"):
        value = raw.get(key)
        if not isinstance(value, str) or not value:
            continue
        parts = urllib.parse.urlsplit(value)
        if (parts.hostname or "") not in ("localhost", "127.0.0.1", "::1"):
            continue
        raw[key] = demo_origin.rstrip("/") + (parts.path or "/")
    dest.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")


def json_body(payload):
    try:
        parsed = json.loads(payload.decode() if payload else "{}")
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def autopost_form(payload):
    parser = FormFinder()
    try:
        parser.feed(payload.decode("utf-8", "replace"))
    except Exception:
        return None
    for form in parser.forms:
        names = {name for name, _value in form["fields"]}
        if names.intersection({"SAMLResponse", "wresult"}) and form["method"] == "post":
            return form
    return None


class Driver:
    # No request is traced: the sign-in URLs and statuses flow from a driver that holds the
    # test user's password, and nothing derived from a password may reach a log line
    # (CodeQL py/clear-text-logging-sensitive-data). A failure raises with what it needs.
    def __init__(self, client, sts_origin, demo_origin, username, password):
        self.client = client
        self.sts_origin = sts_origin.rstrip("/")
        self.demo_origin = demo_origin.rstrip("/")
        self.username = username
        self.password = password

    def sts(self, url):
        return origin_of(url).rstrip("/") == self.sts_origin

    def get(self, url):
        status, headers, payload = self.client.request("GET", url, headers={"accept": "text/html,application/json"})
        return status, headers, payload

    def post_json(self, url, body, csrf):
        raw = json.dumps(body).encode()
        status, headers, payload = self.client.request("POST", url, body=raw, headers={
            "accept": "application/json",
            "content-type": "application/json",
            "origin": self.sts_origin,
            "x-csrf-token": csrf,
        })
        return status, headers, payload

    def open_view(self, shell_url, api_url):
        status, headers, payload = self.get(shell_url)
        if status in (301, 302, 303, 307, 308):
            return {"redirect": resolve_url(shell_url, one_header(headers, "location"))}
        view_status, _headers, view_payload = self.client.request("GET", api_url, headers={"accept": "application/json"})
        parsed = json_body(view_payload) or {}
        if view_status in (301, 302, 303, 307, 308):
            return {"redirect": resolve_url(api_url, one_header(_headers, "location"))}
        if not parsed.get("csrf"):
            snippet = (view_payload or payload or b"")[:400].decode("utf-8", "replace")
            raise RuntimeError(f"{api_url} answered {view_status} without a csrf token: {snippet}")
        return {"view": parsed.get("view") or {}, "csrf": parsed["csrf"], "json": parsed}

    def act(self, url):
        """One sign-in step. Returns the next absolute URL, or None when the demo has the browser."""
        status, headers, payload = self.get(url)
        if status in (301, 302, 303, 307, 308):
            return resolve_url(url, one_header(headers, "location"))
        path = path_of(url)
        query = query_of(url)
        if self.sts(url) and path.startswith("/authn/login"):
            pending = (query.get("authn") or [""])[0]
            opened = self.open_view(url, f"{self.sts_origin}/authn-api/pending/{urllib.parse.quote(pending)}")
            if opened.get("redirect"):
                return opened["redirect"]
            posted, post_headers, post_body = self.post_json(
                f"{self.sts_origin}/authn-api/pending/{urllib.parse.quote(pending)}/password",
                {"username": self.username, "password": self.password},
                opened["csrf"],
            )
            return self.after_act(url, posted, post_headers, post_body)
        if self.sts(url) and path.startswith("/oauth2/consent"):
            pending = (query.get("consent") or [""])[0]
            opened = self.open_view(url, f"{self.sts_origin}/authn-api/consent/{urllib.parse.quote(pending)}")
            if opened.get("redirect"):
                return opened["redirect"]
            posted, post_headers, post_body = self.post_json(
                f"{self.sts_origin}/authn-api/consent/{urllib.parse.quote(pending)}",
                {"action": "allow"},
                opened["csrf"],
            )
            return self.after_act(url, posted, post_headers, post_body)
        if self.sts(url) and (path.startswith("/authn/mfa-setup") or path.startswith("/authn/post-login")):
            return self.skip_step(url, path)
        if self.sts(url) and path.startswith("/gnap/approve/"):
            return self.approve_gnap(url)
        form = autopost_form(payload) if status == 200 else None
        if form:
            action = resolve_url(url, form["action"])
            encoded = urllib.parse.urlencode(form["fields"]).encode()
            posted, post_headers, _post_body = self.client.request("POST", action, body=encoded, headers={
                "content-type": "application/x-www-form-urlencoded",
                "origin": origin_of(url),
            })
            if posted in (301, 302, 303, 307, 308):
                return resolve_url(action, one_header(post_headers, "location"))
            if origin_of(action).rstrip("/") == self.demo_origin:
                return None
            raise RuntimeError(f"the auto-posted form stayed at {action} ({posted})")
        if origin_of(url).rstrip("/") == self.demo_origin and status < 400:
            return None
        snippet = payload[:500].decode("utf-8", "replace")
        raise RuntimeError(f"the sign-in stopped at {status} {url}: {snippet}")

    def after_act(self, url, status, headers, payload):
        parsed = json_body(payload) or {}
        if status in (301, 302, 303, 307, 308):
            return resolve_url(url, one_header(headers, "location"))
        if parsed.get("location"):
            nxt = parsed.get("next")
            step = parsed.get("step")
            location = resolve_url(self.sts_origin + "/", parsed["location"])
            if nxt == "mfa" and step == "enrol":
                return self.skip_step(location, path_of(location))
            return location
        if parsed.get("ok") is False:
            raise RuntimeError(f"the sign-in act was refused: {json.dumps(parsed)[:500]}")
        snippet = payload[:500].decode("utf-8", "replace")
        raise RuntimeError(f"the sign-in act answered {status} without a location: {snippet}")

    def skip_step(self, url, path):
        query = query_of(url)
        pending = (query.get("mfa") or query.get("authn") or [""])[0]
        if not pending:
            parts = [part for part in path.split("/") if part]
            pending = parts[-1] if parts else ""
        page = "post-login" if path.startswith("/authn/post-login") else "setup"
        operation = "post-login/skip" if page == "post-login" else "skip"
        opened = self.open_view(url, f"{self.sts_origin}/authn-api/mfa/{urllib.parse.quote(pending)}?page={page}")
        if opened.get("redirect"):
            return opened["redirect"]
        view = opened["view"]
        optional = page == "post-login" or (isinstance(view.get("setup"), dict) and view["setup"].get("optional"))
        if not optional:
            raise RuntimeError(f"a required step is in the way at {url}")
        posted, post_headers, post_body = self.post_json(
            f"{self.sts_origin}/authn-api/mfa/{urllib.parse.quote(pending)}/{operation}",
            {},
            opened["csrf"],
        )
        return self.after_act(url, posted, post_headers, post_body)

    def approve_gnap(self, url):
        approval_id = path_of(url).rstrip("/").split("/")[-1]
        opened = self.open_view(url, f"{self.sts_origin}/gnap-api/approve/{urllib.parse.quote(approval_id)}")
        if opened.get("redirect"):
            return opened["redirect"]
        view = opened["view"]
        rights = []
        for token in view.get("tokens") or []:
            for right in token.get("rights") or []:
                if right.get("field"):
                    rights.append(right["field"])
        body = {"action": "allow", "right": rights}
        if view.get("subject"):
            body["subject"] = "yes"
        posted, post_headers, post_body = self.post_json(
            f"{self.sts_origin}/gnap-api/approve/{urllib.parse.quote(approval_id)}",
            body,
            opened["csrf"],
        )
        return self.after_act(url, posted, post_headers, post_body)

    def sign_in(self):
        url = self.demo_origin + PROFILE["login_path"]
        for _hop in range(24):
            nxt = self.act(url)
            if not nxt:
                return
            url = nxt
        raise RuntimeError(f"the sign-in did not finish; last URL {url}")

    def status(self):
        status, _headers, payload = self.client.request(
            "GET", self.demo_origin + PROFILE["status_path"], headers={"accept": "application/json"}
        )
        parsed = json_body(payload)
        if status != 200 or not isinstance(parsed, dict):
            raise RuntimeError(f"/live-status answered {status}: {payload[:300]!r}")
        return parsed


def mint_admin(client, sts_origin, secret):
    raw = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "scope": "admin:read admin:write",
        "resource": sts_origin + "/admin-api",
    }).encode()
    token = base64.b64encode(f"sts-api-client:{secret}".encode()).decode()
    status, _headers, payload = client.request("POST", sts_origin + "/oauth2/token", body=raw, headers={
        "content-type": "application/x-www-form-urlencoded",
        "authorization": f"Basic {token}",
        "accept": "application/json",
    })
    parsed = json_body(payload) or {}
    if status != 200 or not isinstance(parsed.get("access_token"), str):
        raise RuntimeError(f"the admin token request answered {status}: {json.dumps(parsed)[:300]}")
    return parsed["access_token"]


def admin_json(client, sts_origin, token, method, path, body=None):
    headers = {"accept": "application/json", "authorization": f"Bearer {token}"}
    raw = None
    if body is not None:
        raw = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    status, _headers, payload = client.request(method, sts_origin + path, body=raw, headers=headers)
    parsed = json_body(payload)
    if parsed is None:
        raise RuntimeError(f"{method} {path} answered {status} with non-JSON: {payload[:300]!r}")
    return status, parsed


def session_id_for(client, sts_origin, token, username):
    deadline = time.time() + 20
    while time.time() < deadline:
        _status, parsed = admin_json(client, sts_origin, token, "GET", "/admin-api/caep")
        sessions = parsed.get("sessions") or []
        for row in sessions:
            if str(row.get("username") or "") == username and str(row.get("state") or "") != "revoked":
                found = row.get("sessionId")
                if found:
                    return str(found)
        time.sleep(1)
    raise RuntimeError(f"no CAEP session for {username}: {json.dumps(sessions)[:500]}")


def emit(client, sts_origin, token, session_id, event_type):
    status, parsed = admin_json(client, sts_origin, token, "POST", "/admin-api/caep/emit", {
        "session_id": session_id,
        "type": event_type,
        "initiating_entity": "admin",
    })
    if status != 200 or parsed.get("ok") is False:
        raise RuntimeError(f"emitting {event_type} answered {status}: {json.dumps(parsed)[:500]}")
    message = str(parsed.get("message") or "")
    if "Nothing was sent" in message:
        raise RuntimeError(f"emitting {event_type} reached no stream: {message}")
    print(f"emitted {event_type}: {message or json.dumps(parsed)[:200]}", flush=True)


def wait_for(driver, predicate, what):
    deadline = time.time() + 30
    last = None
    while time.time() < deadline:
        last = driver.status()
        if predicate(last):
            return last
        time.sleep(1)
    raise RuntimeError(f"timed out waiting for {what}: {json.dumps(last)[:600]}")


def _field(row, *names):
    for name in names:
        if isinstance(row, dict) and row.get(name) not in (None, ""):
            return row.get(name)
    return None


def admin_ok(client, sts_origin, token, path, body, what):
    status, parsed = admin_json(client, sts_origin, token, "POST", path, body)
    if status != 200 or parsed.get("ok") is False:
        raise RuntimeError(f"{what}: POST {path} answered {status}: {redact(json.dumps(parsed))[:500]}")
    print(f"{what}: {status}", flush=True)
    return parsed


def local_copy(config, dest):
    """The install script wrote a central pep section. A copy says local."""
    raw = json.loads(config.read_text(encoding="utf-8"))
    if not isinstance(raw.get("pep"), dict) or raw["pep"].get("mode") != "central":
        raise RuntimeError(f"the install script did not write a central pep section: {json.dumps(raw.get('pep'))}")
    raw["pep"] = dict(raw["pep"], mode="local")
    dest.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")


def heading(payload):
    text = payload.decode("utf-8", "replace")
    start = text.find("<h1>")
    end = text.find("</h1>", start)
    return text[start + 4:end] if start >= 0 and end > start else ""


def order(driver, method):
    url = driver.demo_origin + "/orders/42"
    status, _headers, payload = driver.client.request(
        method, url, body=b"" if method != "GET" else None, headers={"accept": "text/html"}
    )
    print(f"{method} {status} demo /orders/42", flush=True)
    return status, payload


def attribute_protected(driver):
    status, _headers, payload = driver.client.request(
        "GET", driver.demo_origin + "/attribute-protected", headers={"accept": "text/html"}
    )
    print(f"GET {status} demo /attribute-protected as {driver.username}", flush=True)
    return status, payload


def identity_checks(driver):
    """The signed-in page shows UserInfo's username, which is not sub, and an acr."""
    status, _headers, payload = driver.client.request("GET", driver.demo_origin + "/", headers={"accept": "text/html"})
    title = heading(payload)
    row = driver.status()
    username = row.get("username")
    sub = row.get("sub")
    acr = row.get("acr")
    want = f"Signed in as {PROFILE['test_user']}"
    checks = {
        "home": status,
        "heading": title,
        "username": username,
        "sub": sub,
        "acr": acr,
        "usernameIsUserinfo": username == PROFILE["test_user"],
        "usernameDiffersFromSub": bool(username) and username != sub,
        "acrPresent": isinstance(acr, str) and bool(acr.strip()),
    }
    if status != 200 or title != want or not checks["usernameIsUserinfo"] or not checks["usernameDiffersFromSub"] or not checks["acrPresent"]:
        raise RuntimeError(f"the signed-in page did not show UserInfo's username and an acr: {json.dumps(checks)[:800]}")
    return checks


def pep_state(driver):
    return driver.status().get("pep") or {}


def pep_checks(driver, mode, denied=None):
    """GET /orders/42 is read (200) and POST is write (403). The denied user's attribute page is 403."""
    deadline = time.time() + 60
    state = {}
    while time.time() < deadline:
        state = pep_state(driver)
        holds = _field(state, "holdsPolicy", "holds_policy")
        if state.get("registered") and (mode == "central" or holds):
            break
        time.sleep(1)
    else:
        raise RuntimeError(f"the {mode} PEP did not get ready: {json.dumps(state)[:600]}")
    read_status, read_body = order(driver, "GET")
    write_status, write_body = order(driver, "POST")
    checks = {
        "mode": state.get("mode"),
        "registered": bool(state.get("registered")),
        "readIs200": read_status == 200,
        "writeIs403": write_status == 403,
        "identity": identity_checks(driver),
    }
    if mode == "local":
        checks["policyCount"] = _field(state, "policyCount", "policy_count")
    if read_status != 200 or write_status != 403:
        why = (read_body if read_status != 200 else write_body)[:400].decode("utf-8", "replace")
        raise RuntimeError(f"{mode}: GET /orders/42 answered {read_status}, POST {write_status}: {why}")
    if denied is not None:
        allowed_status, allowed_body = attribute_protected(driver)
        denied_status, denied_body = attribute_protected(denied)
        denied_read, _denied_body = order(denied, "GET")
        checks["attributeProtected"] = {
            "allowedUser": {"user": PROFILE["test_user"], "status": allowed_status, "heading": heading(allowed_body)},
            "deniedUser": {"user": DENIED_USER, "status": denied_status, "heading": heading(denied_body)},
        }
        checks["attributeIs200ForAllowedUser"] = allowed_status == 200
        checks["attributeIs403ForDeniedUser"] = denied_status == 403
        checks["deniedUserReadOrderIs200"] = denied_read == 200
        if allowed_status != 200 or denied_status != 403 or denied_read != 200:
            raise RuntimeError(
                f"{mode}: /attribute-protected answered {allowed_status} for {driver.username} and "
                f"{denied_status} for {denied.username} (GET /orders/42 {denied_read})"
            )
    return checks


def flip_policy(client, sts_origin, token, application):
    import configure_iya_sts as install
    status, page = admin_json(
        client, sts_origin, token, "GET", "/admin-api/applications?application=" + urllib.parse.quote(application, safe="")
    )
    fga = ((page.get("page") or {}).get("fga") or {}) if status == 200 else {}
    name = (fga.get("policy") or {}).get("name") or fga.get("reference")
    if not name:
        raise RuntimeError(f"{application}'s page names no policy of its own")
    admin_ok(
        client, sts_origin, token, "/admin-api/xacml/import-alfa",
        {"name": name, "alfa": install.orders_policy("pepdemolocked", "deny")},
        f"{name} now denies read on order",
    )


def flip_check(driver, client, sts_origin, token, application):
    """In local mode the application's policy moves to deny read, and the PEP hears of it."""
    before = pep_state(driver)
    events_before = sum(1 for item in driver.status().get("events") or [] if item.get("type") == PEP_EVENT)
    flipped_at = time.time()
    flip_policy(client, sts_origin, token, application)
    limit = float(os.environ.get("PEP_FLIP_TIMEOUT") or 30)
    status = None
    while time.time() - flipped_at < limit:
        status, _body = order(driver, "GET")
        if status == 403:
            break
        time.sleep(1)
    after = driver.status()
    state = after.get("pep") or {}
    events = sum(1 for item in after.get("events") or [] if item.get("type") == PEP_EVENT)
    result = {
        "readIs403AfterFlip": status == 403,
        "seconds": round(time.time() - flipped_at, 1),
        "eventReceived": events > events_before,
        "eventsOnStream": events - events_before,
        "syncTokenMoved": bool(_field(state, "syncToken", "sync_token")) and _field(state, "syncToken", "sync_token") != _field(before, "syncToken", "sync_token"),
    }
    result["via"] = "event" if result["eventReceived"] and result["readIs403AfterFlip"] and result["seconds"] < 300 else "poll"
    if status != 403 or result["via"] != "event":
        raise RuntimeError(f"local: after the flip {json.dumps(result)}")
    return result


def stored_policy(client, sts_origin, token, application):
    status, page = admin_json(
        client, sts_origin, token, "GET", "/admin-api/applications?application=" + urllib.parse.quote(application, safe="")
    )
    fga = ((page.get("page") or {}).get("fga") or {}) if status == 200 else {}
    name = (fga.get("policy") or {}).get("name") or fga.get("reference") or ""
    document = None
    if name:
        status, parsed = admin_json(client, sts_origin, token, "GET", "/admin-api/xacml/editor?policy=" + urllib.parse.quote(name))
        if status == 200 and isinstance(parsed.get("document"), str):
            document = parsed["document"]
    held = ""
    if DEMO_POLICY_TABLE.exists():
        cases = json.loads(DEMO_POLICY_TABLE.read_text(encoding="utf-8"))
        held = "\n".join(cases["policies"][0].get("xacml") or [])
    same = document is not None and "".join(held.split()) == "".join(document.split())
    out = os.environ.get("LIVE_PEP_XACML_OUT")
    if out and document is not None:
        Path(out).write_text(document, encoding="utf-8")
        print(f"saved the stored XACML of {name}", flush=True)
    return {"name": str(name), "stored": document is not None, "matchesUnitTable": bool(same)}


def make_denied_user(client, sts_origin, token, username, password, scopes):
    import configure_iya_sts as install
    admin_ok(client, sts_origin, token, "/admin-api/users/create", {
        "username": username, "invent": False, "credential": "password",
        "password": password, "passwordConfirm": password, "attributes": install.user_attributes(username),
    }, f"the denied test user {username}")
    for role in install.SSF_ROLES:
        if role["scope"] in scopes.split():
            admin_ok(client, sts_origin, token, "/admin-api/groups/add-member",
                     {"group": role["group"], "member": username}, f"{username} in {role['group']}")
    admin_ok(client, sts_origin, token, "/admin-api/users/set-attribute",
             {"user": username, "attribute": TEST_ATTRIBUTE, "value": DENIED_VALUE},
             f"{username} has {TEST_ATTRIBUTE}={DENIED_VALUE}")


def prepare_sts(sts_port, secret, name=None):
    given = os.environ.get("IYA_STS_URL", "").rstrip("/")
    if given:
        print(f"using {given}", flush=True)
        return given, None
    image = os.environ.get("IYA_STS_IMAGE", "")
    source = os.environ.get("IYA_STS_SRC", "")
    cloned = None
    if not image:
        if not source:
            cloned = tempfile.mkdtemp(prefix="iya-sts-main-")
            run(["git", "clone", "--depth", "1", "--branch", "main", STS_REPO, cloned])
            run(["git", "-C", cloned, "submodule", "update", "--init", "--recursive"])
            source = cloned
        image = "iya-sts-live:main"
        docker("build", "-t", image, source)
    name = name or "iya-sts-live-" + PROFILE["repo"]
    docker_rm(name)
    docker(
        "run", "-d", "--name", name,
        "-p", f"127.0.0.1:{sts_port}:{sts_port}",
        "-e", f"STS_PORT={sts_port}",
        "-e", "STS_PERSISTENCE_MODE=memory",
        "-e", "STS_CLUSTER_MODE=off",
        "-e", "STS_WORKERS_REQUEST_COUNT=0",
        "-e", "STS_WORKERS_SURFACE_COUNT=0",
        "-e", "STS_ADMIN_API_CLIENT_SECRET",
        "-e", "STS_LOG_LEVEL=info",
        image,
    )
    return f"https://127.0.0.1:{sts_port}", name


def configure_demo(image, config, sts_origin, demo_origin, username, pep=None):
    """The install script, inside the image, with the demo directory mounted. Nothing runs on the host."""
    args = [
        "run", "--rm", "--network", "host",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{config.parent}:/app/demo",
        "-e", "ADMIN_API_CLIENT_SECRET",
        "-e", PROFILE["password_env"],
        "--entrypoint", PROFILE["configure"][0],
        image,
        *PROFILE["configure"][1:],
        "--config", "/app/" + PROFILE["config_file"],
        "--idp", sts_origin,
        "--public-url", demo_origin,
        "--test-user", username,
    ]
    if pep:
        args += ["--pep", "central" if pep is True else str(pep)]
    completed = docker(*args, capture_output=True)
    if completed.stdout:
        print(completed.stdout, flush=True)
    if completed.stderr:
        print(redact(completed.stderr), file=sys.stderr, flush=True)


def start_demo(image, demo_name, demo_port, demo_origin, mounts, env=None):
    docker_rm(demo_name)
    args = ["run", "-d", "--name", demo_name, "--network", "host"]
    for source, target in mounts:
        args += ["-v", f"{source}:{target}:ro"]
    args += ["-e", f"PORT={demo_port}", "-e", f"PUBLIC_URL={demo_origin}", "-e", "TLS_CA_REFRESH=0"]
    for name, value in (env or {}).items():
        args += ["-e", f"{name}={value}"]
    docker(*args, image)
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", demo_port, timeout=3)
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            body = response.read()
            conn.close()
            if response.status == 200 and body == b"ok":
                return
        except OSError:
            pass
        time.sleep(1)
    raise RuntimeError("the demo /healthz did not answer ok")


def credentials():
    """The admin client secret and the two test users' passwords. They stay in the environment."""
    return (
        os.environ["ADMIN_API_CLIENT_SECRET"],
        os.environ[PROFILE["password_env"]],
        os.environ.get(DENIED_PASSWORD_ENV, ""),
    )


@contextlib.contextmanager
def provisioned(pep=None, sts_container=None, demo_name=None, image=None, default_ports=(18481, 18082), forbid=None):
    """A fresh iya-sts, the install script inside the image, and the demo.

    pep names a mode (`central`, `local`) when the install script should set
    the PEP up. The no-flag path passes none and keeps ports 18481 and 18082.
    Yields what a run needs. LIVE_KEEP=1 leaves the containers.
    """
    forbid = FORBIDDEN_PORTS if forbid is None else forbid
    sts_port = int(os.environ.get("LIVE_STS_PORT") or default_ports[0])
    demo_port = int(os.environ.get("LIVE_DEMO_PORT") or default_ports[1])
    sts_given = bool(os.environ.get("IYA_STS_URL", "").strip())
    bound = [demo_port] if sts_given else [sts_port, demo_port]
    if any(port in forbid for port in bound) or len(set(bound)) != len(bound):
        if 18481 in forbid:
            raise SystemExit("LIVE_STS_PORT and LIVE_DEMO_PORT must not bind 3000, 8081, or 18481 through 18495")
        raise SystemExit("LIVE_STS_PORT and LIVE_DEMO_PORT must be two high ports other than 3000 and 8081")
    secret = os.environ.get("ADMIN_API_CLIENT_SECRET") or os.environ.get("STS_ADMIN_API_CLIENT_SECRET") or secrets.token_urlsafe(24)
    password = os.environ.get(PROFILE["password_env"]) or secrets.token_urlsafe(18)
    denied_password = os.environ.get(DENIED_PASSWORD_ENV) or secrets.token_urlsafe(18)
    username = PROFILE["test_user"]
    os.environ["ADMIN_API_CLIENT_SECRET"] = secret
    os.environ["STS_ADMIN_API_CLIENT_SECRET"] = secret
    os.environ[PROFILE["password_env"]] = password
    if pep:
        os.environ[DENIED_PASSWORD_ENV] = denied_password
    demo_origin = f"http://127.0.0.1:{demo_port}"
    demo_name = demo_name or PROFILE["repo"] + "-live-demo"
    image = image or PROFILE["repo"] + "-live:demo"
    work = Path(tempfile.mkdtemp(prefix=PROFILE["repo"] + "-live-"))
    sts_name = None
    try:
        sts_origin, sts_name = prepare_sts(sts_port, secret, sts_container)
        wait_port(urllib.parse.urlsplit(sts_origin).port or 443, 120)
        wait_ready(sts_origin, 90)
        context = work / "context"
        copy_context(context)
        config = context / PROFILE["config_file"]
        rewrite_config(config, config, sts_origin, demo_origin)
        tls_ca = json.loads(config.read_text(encoding="utf-8")).get("tlsCa")
        chain_file = config.parent / tls_ca
        docker("build", "-t", image, str(context))
        configure_demo(image, config, sts_origin, demo_origin, username, pep=pep)
        if "BEGIN CERTIFICATE" not in (chain_file.read_text(encoding="utf-8") if chain_file.exists() else ""):
            raise RuntimeError(f"the install script did not write tlsCa's file {tls_ca}")
        written = json.loads(config.read_text(encoding="utf-8"))
        client_id = written.get("clientId") or written.get("client_id")
        pep_key = config.parent / PEP_KEY
        client = Client(chain_file)
        if pep:
            if not pep_key.exists():
                raise RuntimeError("the install script did not make the PEP's key")
            if written.get("pep", {}).get("mode") == "central":
                local_copy(config, config.parent / PEP_LOCAL_CONFIG)
            scopes = written.get("scopes") or ""
            if isinstance(scopes, list):
                scopes = " ".join(str(item) for item in scopes)
            make_denied_user(client, sts_origin, mint_admin(client, sts_origin, secret), DENIED_USER, denied_password, str(scopes))
        docker("build", "-t", image, str(context))
        baked = docker("run", "--rm", "--entrypoint", "cat", image, f"/app/demo/{tls_ca}", capture_output=True).stdout
        if baked != chain_file.read_text(encoding="utf-8"):
            raise RuntimeError(f"the demo image's /app/demo/{tls_ca} is not the chain the install script saved")
        print(f"the demo image carries {tls_ca} from build time", flush=True)
        secret_file = config.parent / "generated" / "client-secret"
        mounts = [(secret_file, "/app/demo/generated/client-secret")]
        if pep:
            mounts.append((pep_key, PEP_KEY_IN_CONTAINER))
        start_demo(image, demo_name, demo_port, demo_origin, mounts)
        yield {
            "stsOrigin": sts_origin,
            "demoOrigin": demo_origin,
            "demoPort": demo_port,
            "demoName": demo_name,
            "image": image,
            "mounts": mounts,
            "caFile": chain_file,
            "clientId": client_id,
            "username": username,
            "tlsCa": tls_ca,
            "pep": written.get("pep"),
            "client": client,
            "work": work,
        }
    finally:
        if os.environ.get("LIVE_KEEP", "") == "1":
            print(f"LIVE_KEEP=1: left {demo_name} and {sts_name or 'the given iya-sts'} running", flush=True)
        else:
            docker_rm(demo_name)
            if sts_name:
                docker_rm(sts_name)
        shutil.rmtree(work, ignore_errors=True)


def main():
    if "--authzen" in sys.argv[1:] or os.environ.get("LIVE_AUTHZEN", "") in ("1", "true", "yes"):
        import live_authzen
        return live_authzen.main()
    if "--ui" in sys.argv[1:] or os.environ.get("LIVE_UI", "") in ("1", "true", "yes"):
        import live_ui
        return live_ui.main()
    pep = "--pep" in sys.argv[1:] or os.environ.get("LIVE_PEP", "") in ("1", "true", "yes")
    if pep:
        context = provisioned(pep="central", default_ports=(18544, 18644), forbid=PEP_FORBIDDEN)
    else:
        context = provisioned(pep=None, default_ports=(18481, 18082), forbid=FORBIDDEN_PORTS)
    with context as env:
        secret, password, denied_password = credentials()
        sts_origin, demo_origin, ca_file = env["stsOrigin"], env["demoOrigin"], env["caFile"]
        client = env["client"]
        pep_result = {}
        if pep:
            pep_result["application"] = str(env["clientId"] or "")
            pep_result["name"] = PEP_NAME
            pep_result["users"] = {
                "allowed": {"user": PROFILE["test_user"], TEST_ATTRIBUTE: TEST_ATTRIBUTE_VALUE},
                "denied": {"user": DENIED_USER, TEST_ATTRIBUTE: DENIED_VALUE},
            }
            pep_result["storedPolicy"] = stored_policy(client, sts_origin, mint_admin(client, sts_origin, secret), env["clientId"])
        driver = Driver(client, sts_origin, demo_origin, PROFILE["test_user"], password)
        driver.sign_in()
        signed_in = wait_for(
            driver,
            lambda row: row.get("signedIn") is True and "polling" in str(row.get("receiver") or ""),
            "a signed-in demo polling its stream",
        )
        print(f"signed in as {signed_in.get('subject')}; {signed_in.get('receiver')}", flush=True)
        if pep:
            denied = Driver(Client(ca_file), sts_origin, demo_origin, DENIED_USER, denied_password)
            denied.sign_in()
            central = pep_checks(driver, "central", denied)
        token = mint_admin(client, sts_origin, secret)
        session_id = session_id_for(client, sts_origin, token, PROFILE["test_user"])
        emit(client, sts_origin, token, session_id, "credential-change")
        wait_for(
            driver,
            lambda row: row.get("signedIn") is True and any(item.get("type") == CREDENTIAL_CHANGE for item in row.get("events") or []),
            "credential-change while still signed in",
        )
        emit(client, sts_origin, token, session_id, "session-revoked")
        finished = wait_for(
            driver,
            lambda row: row.get("signedIn") is False and any(item.get("type") == SESSION_REVOKED for item in row.get("events") or []),
            "session-revoked to end the local session",
        )
        result = {
            "ok": True,
            "subject": signed_in.get("subject"),
            "trustChain": f"demo/{env['tlsCa']}, baked into the demo image",
            "events": finished.get("events"),
        }
        if pep:
            pep_result["central"] = central
            start_demo(
                env["image"], env["demoName"], env["demoPort"], demo_origin, env["mounts"],
                env={"OIDC_CONFIG": "/app/demo/" + PEP_LOCAL_CONFIG},
            )
            local_driver = Driver(Client(ca_file), sts_origin, demo_origin, PROFILE["test_user"], password)
            local_driver.sign_in()
            wait_for(
                local_driver,
                lambda row: row.get("signedIn") is True and "polling" in str(row.get("receiver") or ""),
                "a signed-in local-mode demo polling its stream",
            )
            local_denied = Driver(Client(ca_file), sts_origin, demo_origin, DENIED_USER, denied_password)
            local_denied.sign_in()
            local = pep_checks(local_driver, "local", local_denied)
            token = mint_admin(client, sts_origin, secret)
            local["policyChange"] = flip_check(local_driver, client, sts_origin, token, env["clientId"])
            pep_result["local"] = local
            result["pep"] = pep_result
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        print(str(err), file=sys.stderr)
        sys.exit(1)
