# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""AuthZEN through the embedded PEP.

The case table is tests/authzen_cases.json. The shape of that table is checked
here without iya-pep. Decisions, against a stub PDP, run when iya_pep.Pep is
installed. scripts/live_authzen.py is the live half: central must equal local.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

TABLE_PATH = Path(__file__).resolve().parent / "authzen_cases.json"


def table():
    return json.loads(TABLE_PATH.read_text(encoding="utf-8"))


def attribute_in(tag, name):
    needle = f'{name}="'
    at = tag.find(needle)
    if at < 0:
        return None
    start = at + len(needle)
    end = tag.find('"', start)
    if end < 0:
        return None
    return tag[start:end].replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&amp;", "&")


def pip_answer(cases, query):
    """A PIPResponse for one PIPRequest, from the table's directory users."""
    subject = ""
    at = query.find("subject:subject-id")
    if at >= 0:
        value = query.find("<AttributeValue", at)
        if value >= 0:
            start = query.find(">", value)
            end = query.find("</AttributeValue>", start)
            if start >= 0 and end > start:
                subject = query[start + 1:end]
    user = next((row for row in cases["users"] if row.get("username") == subject), None)
    by_category = {}
    for piece in query.split("<AttributeDesignator")[1:]:
        tag = piece[:piece.find("/>")] if "/>" in piece else piece
        category = attribute_in(tag, "Category")
        attribute_id = attribute_in(tag, "AttributeId")
        data_type = attribute_in(tag, "DataType")
        if not (category and attribute_id and data_type):
            continue
        value = (user or {}).get("attributes", {}).get(attribute_id) if user else None
        if not isinstance(value, str):
            continue
        by_category.setdefault(category, "")
        by_category[category] += (
            f'<Attribute AttributeId="{attribute_id}" IncludeInResult="false">'
            f'<AttributeValue DataType="{data_type}">{value}</AttributeValue></Attribute>'
        )
    xacml = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
    out = '<PIPResponse xmlns="urn:sts:xacml:pip:1.0">'
    for category, attributes in by_category.items():
        out += f'<Attributes xmlns="{xacml}" Category="{category}">{attributes}</Attributes>'
    return out + "</PIPResponse>"


def xacml_of(policy):
    return "\n".join(line for line in (policy.get("xacml") or []) if isinstance(line, str))


def policy_rows(cases, app):
    rows = []
    for policy in cases["policies"]:
        if policy.get("app") != app:
            continue
        document = xacml_of(policy)
        root_at = document.find("<Policy")
        root = document[root_at:] if root_at >= 0 else document
        is_set = root.startswith("<PolicySet")
        head = root[:root.find(">")] if ">" in root else root
        rows.append({
            "name": policy.get("name"),
            "policyId": attribute_in(head, "PolicySetId" if is_set else "PolicyId") or "",
            "kind": "PolicySet" if is_set else "Policy",
            "version": attribute_in(head, "Version") or "1.0",
            "isRoot": bool(policy.get("root")),
            "description": "",
            "document": document,
        })
    return rows


def test_the_table_is_well_formed():
    cases = table()
    apps = cases["applications"]
    rows = cases["cases"]
    assert len(rows) >= 40
    names = [row["name"] for row in rows]
    assert len(names) == len(set(names))
    for row in rows:
        assert row["app"] in apps
        assert row["expect"]["decision"] in ("Permit", "Deny", "Unavailable")
    for app in apps:
        roots = [policy for policy in cases["policies"] if policy.get("app") == app and policy.get("root") is True]
        assert len(roots) == 1
    try:
        from iya_pep.authzen import Catalogue
    except ImportError:
        return
    pulled = Catalogue.from_pull({"rows": cases["catalogue"]})
    assert len(pulled.rows) == len(cases["catalogue"])


def test_pip_answer_reads_the_directory_user():
    cases = table()
    query = (
        '<Attribute AttributeId="subject:subject-id">'
        '<AttributeValue>az-auditor</AttributeValue></Attribute>'
        '<AttributeDesignator Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject" '
        'AttributeId="urn:example:missing" DataType="http://www.w3.org/2001/XMLSchema#string"/>'
    )
    user = next(row for row in cases["users"] if row["username"] == "az-auditor")
    attribute_id, value = next(iter(user["attributes"].items()))
    query += (
        '<AttributeDesignator Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject" '
        f'AttributeId="{attribute_id}" DataType="http://www.w3.org/2001/XMLSchema#string"/>'
    )
    answered = pip_answer(cases, query)
    assert value in answered
    assert "urn:example:missing" not in answered


class _Pdp(ThreadingHTTPServer):
    daemon_threads = True


def start_pdp(cases):
    seen = {"pip": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _json(self, status, body):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _handle(self):
            length = int(self.headers.get("content-length") or 0)
            payload = self.rfile.read(length).decode() if length else ""
            path = urlsplit(self.path).path
            if path == "/oauth2/token":
                return self._json(200, {"access_token": "pep-token", "token_type": "DPoP", "expires_in": 300})
            if path == "/xacml/pep/register":
                return self._json(201, {"registered": True})
            if path == "/xacml/pep/heartbeat":
                return self._json(200, {"acknowledged": True, "current": True})
            if path == "/admin-api/pep-audit":
                return self._json(200, {"acknowledged": 0})
            if path == "/xacml/pep/authzen-catalogue":
                fga = [app["identifier"] for app in cases["applications"].values() if app.get("fga") is True]
                return self._json(200, {
                    "syncToken": "c1",
                    "rows": cases["catalogue"],
                    "fgaApplications": fga,
                    "settings": {"obligationsProfile": True},
                })
            if path == "/xacml/pep/policies":
                name = (parse_qs(urlsplit(self.path).query).get("pep") or [""])[0]
                app = name[len("pep-az-"):-len("-local")] if name.startswith("pep-az-") else name
                return self._json(200, {"syncToken": f"p-{app}", "policies": policy_rows(cases, app), "withheld": [], "note": ""})
            if path == "/xacml/pip":
                seen["pip"] += 1
                raw = pip_answer(cases, payload).encode()
                self.send_response(200)
                self.send_header("content-type", "application/xml")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return None
            return self._json(404, {"error": "not_found"})

        def do_GET(self):
            self._handle()

        def do_POST(self):
            self._handle()

    server = _Pdp(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen, f"http://127.0.0.1:{server.server_address[1]}"


def _kind(decision):
    kind = decision.kind() if hasattr(decision, "kind") else decision
    name = getattr(kind, "name", None) or str(kind)
    name = str(name).split(".")[-1].upper()
    return {"PERMIT": "Permit", "DENY": "Deny", "UNAVAILABLE": "Unavailable"}.get(name, name)


def answer_of(decision):
    kind = _kind(decision)
    assert (decision.http_status() == 200) is (kind == "Permit")
    if kind != "Permit":
        return {"decision": kind}
    handed = []
    for item in decision.obligations() or []:
        handed.append({"type": getattr(item, "kind", None) or getattr(item, "type", ""), "properties": dict(getattr(item, "properties", {}) or {})})
    handed.sort(key=lambda row: json.dumps(row, sort_keys=True))
    if not handed:
        return {"decision": "Permit"}
    return {"decision": "Permit", "obligations": handed}


def expected_of(case):
    expect = case["expect"]
    handed = list(expect.get("obligations") or [])
    handed.sort(key=lambda row: json.dumps(row, sort_keys=True))
    if not handed:
        return {"decision": expect["decision"]}
    return {"decision": expect["decision"], "obligations": handed}


def why_of(decision):
    if hasattr(decision, "why"):
        why = decision.why
        return why() if callable(why) else str(why or "")
    return ""


def login_of(case):
    username = case["login"].get("username") or ""
    claims = dict(case["login"].get("claims") or {})
    subject = f"sub-{username}"
    claims.setdefault("sub", subject)
    claims.setdefault("preferred_username", username)
    return {"subject": subject, "preferred_username": username, "claims": claims}


def access_of_case(case, access_cls):
    raw = case["access"]
    access = access_cls.of(raw.get("action") or "", raw.get("type") or "", raw.get("id") or "")
    action = dict(raw.get("actionProperties") or raw.get("action_properties") or {})
    resource = dict(raw.get("resource") or {})
    context = dict(raw.get("context") or {})
    access.action_properties = action
    access.resource_properties = resource
    access.context = context
    access.actionProperties = action
    access.resourceProperties = resource
    return access


def decide_case(rp, case, index, access_cls):
    login = login_of(case)
    access = access_of_case(case, access_cls)
    state = case.get("session")
    if not state:
        return rp.decide(login, access)
    sid = f"authzen-case-{index}"
    stored = dict(login)
    stored["access_token"] = "unused"
    stored["token_type"] = "Bearer"
    rp.sessions.set(sid, stored)
    if state == "ended":
        rp.forget_session(sid)
    return rp.decide_session(sid, access)


def _ready(pep, local):
    import time
    deadline = time.time() + 60
    last = ""
    while time.time() < deadline:
        status = pep.status()
        registered = getattr(status, "registered", None)
        holds = getattr(status, "holds_policy", None)
        if registered is None and isinstance(status, dict):
            registered = status.get("registered")
            holds = status.get("holds_policy", status.get("holdsPolicy"))
        if registered and (not local or holds):
            return True
        last = str(getattr(status, "last_error", "") or (status.get("last_error") if isinstance(status, dict) else ""))
        time.sleep(0.2)
    return last


def _key_file(directory, name):
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path = Path(directory) / f"{name}.pem"
    path.write_bytes(pem)
    path.chmod(0o600)
    return str(path)


def test_the_table_decides_as_expected_in_local_mode(tmp_path):
    iya = pytest.importorskip("iya_pep")
    pep_cls = getattr(iya, "Pep", None)
    if pep_cls is None:
        try:
            from iya_pep.pep import Pep as pep_cls
        except ImportError:
            pytest.skip("iya_pep.Pep is not published yet")
    if pep_cls is None:
        pytest.skip("iya_pep.Pep is not published yet")
    from oidc_caep_risc import RelyingParty
    access_cls = iya.Access if hasattr(iya, "Access") else __import__("iya_pep.access", fromlist=["Access"]).Access
    cases = table()
    missing = [policy["name"] for policy in cases["policies"] if not xacml_of(policy)]
    assert not missing, f"policies without xacml {missing}"
    server, seen, url = start_pdp(cases)
    issuer = "https://idp.example/realm/r1"
    wrong = []
    try:
        parties = {}
        for key, app in cases["applications"].items():
            name = f"pep-az-{key}-local"
            config = {
                "metadata": {
                    "issuer": issuer,
                    "authorization_endpoint": issuer + "/authorize",
                    "token_endpoint": issuer + "/oauth2/token",
                    "jwks_uri": issuer + "/jwks",
                    "id_token_signing_alg_values_supported": ["RS256"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                    "code_challenge_methods_supported": ["S256"],
                },
                "clientId": app["identifier"],
                "clientSecret": "unused-by-this-test",
                "tokenEndpointAuthMethod": "client_secret_basic",
                "redirectUri": "http://127.0.0.1/callback",
                "signals": False,
                "pep": {
                    "name": name,
                    "mode": "local",
                    "assertionKey": _key_file(tmp_path, name),
                    "application": app["identifier"],
                    "pdpUrl": url,
                    "supportedObligations": cases.get("supportedObligations") or [],
                    "pollIntervalMs": 1000,
                    "heartbeatIntervalMs": 10000,
                },
            }
            party = RelyingParty.create(config)
            ready = _ready(party.pep(), True)
            assert ready is True, f"{name} never held its policy: {ready}"
            parties[key] = party
        for index, case in enumerate(cases["cases"]):
            decision = decide_case(parties[case["app"]], case, index, access_cls)
            got = answer_of(decision)
            expect = expected_of(case)
            defect = case.get("knownLocalDefect")
            if isinstance(defect, str) and defect:
                if got == expect:
                    wrong.append(f"{case['name']}: local now answers as expected; remove knownLocalDefect")
            elif got != expect:
                wrong.append(f"{case['name']}: got {got} ({why_of(decision)}), expected {expect}")
        assert seen["pip"] > 0, "the PIP was asked"
        assert not wrong, f"{len(wrong)} of {len(cases['cases'])} cases:\n" + "\n".join(wrong)
    finally:
        server.shutdown()
