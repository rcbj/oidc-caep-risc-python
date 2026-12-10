#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The AuthZEN differential: central and local must agree, and both must match the table.

`python3 scripts/live_iya_sts.py --authzen` (or this file). Against a fresh
iya-sts it provisions what tests/authzen_cases.json describes, through
/admin-api: each application, the directory users, two embedded PEPs per
application (one central and one local, each with its own P-256 key), the
catalogue and the policies.

The comparison then runs in the demo image (which installs the iya-pep release
requirements-pep.txt pins), not with Cargo. Every case goes through RelyingParty.decide.
A divergence, or an answer other than the table's, fails. The image prints
one line `AUTHZEN-RESULT <json>`; this script prints that JSON last.
LIVE_STS_PORT defaults to 18526. 3000, 8081 and 18481 through 18495 are
refused. This file is not part of the unit suite and does not start iya-sts
unless you run it.
"""

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

import live_iya_sts as live
import trust_chain

ROOT = live.ROOT
TABLE = ROOT / "tests" / "authzen_cases.json"
CONTAINER = "iya-sts-live-" + live.PROFILE["repo"] + "-authzen"
IMAGE = live.PROFILE["repo"] + "-live:authzen"
MODES = ("central", "local")


def pep_name(app, mode):
    return f"pep-az-{app}-{mode}"


def admin(client, origin, token, path, body, what, ok_if=None):
    status, parsed = live.admin_json(client, origin, token, "POST", path, body)
    if status != 200 or parsed.get("ok") is False:
        text = live.redact(json.dumps(parsed))
        if ok_if and ok_if in text:
            print(f"{what}: already so", flush=True)
            return parsed
        raise RuntimeError(f"{what}: POST {path} answered {status}: {text[:600]}")
    print(f"{what}: {status}", flush=True)
    return parsed


def make_key(directory, name):
    """A P-256 key (0600) and its certificate request. Only the request leaves."""
    key = directory / f"{name}.pem"
    old = os.umask(0o077)
    try:
        made = subprocess.run(
            ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)],
            check=False, capture_output=True, text=True,
        )
    finally:
        os.umask(old)
    if made.returncode != 0:
        raise RuntimeError(f"openssl could not make {name}'s key")
    os.chmod(key, 0o600)
    asked = subprocess.run(
        ["openssl", "req", "-new", "-key", str(key), "-subj", f"/CN={name}"],
        check=False, capture_output=True, text=True,
    )
    if asked.returncode != 0:
        raise RuntimeError(f"openssl could not make {name}'s certificate request")
    return key, asked.stdout


def fga_policy(client, origin, token, application):
    status, parsed = live.admin_json(
        client, origin, token, "GET", "/admin-api/applications?application=" + urllib.parse.quote(application)
    )
    fga = ((parsed.get("page") or {}).get("fga") or {}) if status == 200 else {}
    policy = fga.get("policy") or {}
    return policy.get("name") or "", policy.get("policyId") or ""


def provision(client, origin, token, cases, keys):
    plan = {"apps": {}}
    for key, app in cases["applications"].items():
        admin(client, origin, token, "/admin-api/applications/create", {
            "identifier": app["identifier"], "name": "AuthZEN " + key, "protocols": ["oauth2"],
        }, f"the application {app['identifier']}")
    for user in cases["users"]:
        admin(client, origin, token, "/admin-api/users/create", {
            "username": user["username"], "invent": False, "credential": "none", "attributes": user["attributes"],
        }, f"the directory user {user['username']}")
    for key, app in cases["applications"].items():
        entry = {"application": app["identifier"]}
        for mode in MODES:
            name = pep_name(key, mode)
            admin(client, origin, token, "/admin-api/users/create", {
                "username": name, "invent": False, "credential": "none", "serviceAccount": True,
                "owners": ["admin-write"], "attributes": {"cn": name, "displayName": name},
            }, f"the service account {name}")
            admin(client, origin, token, "/admin-api/groups/add-member", {"group": "remote-peps", "member": name}, f"{name} in remote-peps")
            key_file, csr = make_key(keys, name)
            admin(client, origin, token, "/admin-api/xacml/issue-pep-credential", {
                "name": name, "csr": csr, "application": app["identifier"],
            }, f"issue-pep-credential {name} -> {app['identifier']}")
            entry[mode] = {"name": name, "key": "/plan/keys/" + key_file.name}
        plan["apps"][key] = entry
    for row in cases["catalogue"]:
        admin(client, origin, token, "/admin-api/xacml/authzen/set-attribute", row, f"catalogue {row['object']}.{row['property']}")
    names = {}
    for policy in cases["policies"]:
        name = policy["name"]
        alfa = "\n".join(policy["alfa"]) + "\n"
        if policy.get("owned"):
            identifier = cases["applications"][policy["app"]]["identifier"]
            name, policy_id = fga_policy(client, origin, token, identifier)
            if not name:
                admin(client, origin, token, "/admin-api/applications/fga-create-policy", {"application": identifier}, f"{identifier}'s own policy")
                name, policy_id = fga_policy(client, origin, token, identifier)
            if not name or not policy_id:
                raise RuntimeError(f"{identifier} has no policy of its own to write")
            alfa = alfa.replace("@FGA_POLICY_ID@", policy_id)
        admin(client, origin, token, "/admin-api/xacml/import-alfa", {"name": name, "alfa": alfa}, f"the policy {name}")
        for ref in policy.get("references") or []:
            admin(client, origin, token, "/admin-api/xacml/add-policy-reference", {"policy": name, "path": "", "ref": ref}, f"{name} references {ref}")
        if policy.get("root") and not policy.get("owned"):
            admin(client, origin, token, "/admin-api/xacml/set-root", {"name": name}, f"{name} is the realm root")
        names[policy["name"]] = name
    for key, app in cases["applications"].items():
        if app.get("fga"):
            admin(client, origin, token, "/admin-api/applications/fga-enable", {"application": app["identifier"]},
                  f"{app['identifier']} enforces fine-grained authorization")
    return plan, names


def stored_documents(client, origin, token, names):
    out = {}
    for table_name, stored in names.items():
        status, parsed = live.admin_json(client, origin, token, "GET", "/admin-api/xacml/editor?policy=" + urllib.parse.quote(stored))
        document = parsed.get("document") if status == 200 and (parsed.get("policy") or {}).get("name") == stored else None
        out[table_name] = document if isinstance(document, str) else None
    return out


def run_compare(work):
    """central against local, inside the image that carries this library and iya-pep.

    A mismatch exits 1 after printing AUTHZEN-RESULT, so this does not treat that exit as a crash.
    """
    live.docker("build", "-t", IMAGE, str(ROOT))
    command = [
        "docker", "run", "--rm", "--network", "host",
        "-v", f"{ROOT}:/src:ro", "-v", f"{work}:/plan:ro",
        "-e", "AUTHZEN_LIVE_PLAN=/plan/plan.json", "-w", "/src",
        "--entrypoint", "python", IMAGE, "scripts/live_authzen.py", "--compare",
    ]
    print("+ " + " ".join(command), flush=True)
    completed = subprocess.run(command, check=False, text=True, capture_output=True)
    out = (completed.stdout or "") + "\n" + (completed.stderr or "")
    print(out[-12000:], flush=True)
    found = re.findall(r"AUTHZEN-RESULT (\{.*\})$", out, re.M)
    if not found:
        raise RuntimeError(f"the comparison printed no AUTHZEN-RESULT (exit {completed.returncode})")
    return json.loads(found[-1]), completed.returncode


def _login(case):
    username = case["login"].get("username") or ""
    claims = dict(case["login"].get("claims") or {})
    subject = f"sub-{username}"
    claims.setdefault("sub", subject)
    claims.setdefault("preferred_username", username)
    return {"subject": subject, "preferred_username": username, "claims": claims}


def _access(case, access_cls):
    raw = case["access"]
    access = access_cls.of(raw.get("action") or "", raw.get("type") or "", raw.get("id") or "")
    action = dict(raw.get("actionProperties") or {})
    resource = dict(raw.get("resource") or {})
    context = dict(raw.get("context") or {})
    access.action_properties = action
    access.resource_properties = resource
    access.context = context
    return access


def _kind(decision):
    kind = decision.kind() if hasattr(decision, "kind") else decision
    name = str(getattr(kind, "name", None) or kind).split(".")[-1].upper()
    return {"PERMIT": "Permit", "DENY": "Deny", "UNAVAILABLE": "Unavailable"}.get(name, name)


def _answer(decision):
    kind = _kind(decision)
    if kind != "Permit":
        return {"decision": kind}
    handed = []
    for item in decision.obligations() or []:
        handed.append({"properties": dict(getattr(item, "properties", {}) or {}), "type": getattr(item, "kind", "") or getattr(item, "type", "")})
    handed.sort(key=lambda row: json.dumps(row, sort_keys=True))
    if not handed:
        return {"decision": "Permit"}
    return {"decision": "Permit", "obligations": handed}


def _expected(case):
    expect = case["expect"]
    handed = list(expect.get("obligations") or [])
    handed.sort(key=lambda row: json.dumps(row, sort_keys=True))
    if not handed:
        return {"decision": expect["decision"]}
    return {"decision": expect["decision"], "obligations": handed}


def _why(decision):
    why = getattr(decision, "why", "")
    return why() if callable(why) else str(why or "")


def _one(party, case, index, access_cls):
    login = _login(case)
    access = _access(case, access_cls)
    state = case.get("session")
    if not state:
        return party.decide(login, access)
    sid = f"authzen-live-{index}-{case.get('name', '')}"
    stored = dict(login)
    stored["access_token"] = "unused"
    stored["token_type"] = "Bearer"
    party.sessions.set(sid, stored)
    if state == "ended":
        party.forget_session(sid)
    return party.decide_session(sid, access)


def _compare():
    """What the image runs. Prints AUTHZEN-RESULT and exits non-zero on a mismatch."""
    from oidc_caep_risc import RelyingParty
    from iya_pep.access import Access as access_cls

    plan = json.loads(Path(os.environ["AUTHZEN_LIVE_PLAN"]).read_text(encoding="utf-8"))
    cases = json.loads((ROOT / "tests" / "authzen_cases.json").read_text(encoding="utf-8"))
    chain = Path(plan["tlsCa"]).read_text(encoding="utf-8")
    parties = {}
    not_ready = []
    for key, app in plan["apps"].items():
        identifier = app["application"]
        for mode in MODES:
            pep = app[mode]
            config = {
                "metadataUrl": plan["metadataUrl"],
                "clientId": identifier,
                "clientSecret": "unused-by-this-test",
                "tokenEndpointAuthMethod": "client_secret_basic",
                "redirectUri": "http://127.0.0.1/callback",
                "tlsCa": chain,
                "signals": False,
                "pep": {
                    "name": pep["name"],
                    "mode": mode,
                    "assertionKey": pep["key"],
                    "application": identifier,
                    "supportedObligations": plan.get("supportedObligations") or [],
                    "pollIntervalMs": 1000,
                    "heartbeatIntervalMs": 10000,
                },
            }
            party = RelyingParty.create(config)
            ready = _wait(party.pep(), mode == "local")
            if ready is not True:
                not_ready.append(f"{key} {mode}: {ready}")
            parties[(key, mode)] = party
    if not_ready:
        raise RuntimeError("PEPs not ready: " + "; ".join(not_ready))
    equal = 0
    as_expected = 0
    mismatches = []
    for index, case in enumerate(cases["cases"]):
        app = case["app"]
        central = _one(parties[(app, "central")], case, index, access_cls)
        local = _one(parties[(app, "local")], case, index, access_cls)
        got_c, got_l, expect = _answer(central), _answer(local), _expected(case)
        if got_c == got_l:
            equal += 1
        if got_c == expect and got_l == expect:
            as_expected += 1
        if got_c != got_l or got_c != expect or got_l != expect:
            mismatches.append({
                "case": case["name"], "app": app, "central": got_c, "local": got_l, "expected": expect,
                "centralWhy": _why(central), "localWhy": _why(local),
            })
    result = {
        "cases": len(cases["cases"]),
        "centralEqualsLocal": equal,
        "asExpected": as_expected,
        "mismatches": mismatches,
    }
    print("AUTHZEN-RESULT " + json.dumps(result), flush=True)
    if mismatches:
        sys.exit(1)


def _wait(pep, local):
    deadline = time.time() + 60
    last = ""
    while time.time() < deadline:
        status = pep.status()
        registered = getattr(status, "registered", None)
        holds = getattr(status, "holds_policy", None)
        if isinstance(status, dict):
            registered = status.get("registered")
            holds = status.get("holds_policy", status.get("holdsPolicy"))
            last = str(status.get("last_error") or status.get("lastError") or "")
        else:
            last = str(getattr(status, "last_error", "") or "")
        if registered and (not local or holds):
            return True
        time.sleep(0.2)
    return last


def main():
    if "--compare" in sys.argv[1:]:
        return _compare()
    sts_port = int(os.environ.get("LIVE_STS_PORT") or 18526)
    if not os.environ.get("IYA_STS_URL") and sts_port in live.PEP_FORBIDDEN:
        raise SystemExit("LIVE_STS_PORT must not be 3000, 8081, or 18481 through 18495")
    secret = os.environ.get("ADMIN_API_CLIENT_SECRET") or os.environ.get("STS_ADMIN_API_CLIENT_SECRET") or secrets.token_urlsafe(24)
    os.environ["ADMIN_API_CLIENT_SECRET"] = secret
    os.environ["STS_ADMIN_API_CLIENT_SECRET"] = secret
    cases = json.loads(TABLE.read_text(encoding="utf-8"))
    origin, started = live.prepare_sts(sts_port, secret, CONTAINER)
    work = Path(tempfile.mkdtemp(prefix=live.PROFILE["repo"] + "-authzen-"))
    try:
        live.wait_port(urllib.parse.urlsplit(origin).port or 443, 120)
        live.wait_ready(origin, 90)
        ca_file = work / "idp-ca.pem"
        trust_chain.save_trust_chain(origin, str(ca_file))
        client = live.Client(ca_file)
        token = live.mint_admin(client, origin, secret)
        keys = work / "keys"
        keys.mkdir(mode=0o700)
        plan, names = provision(client, origin, token, cases, keys)
        documents = stored_documents(client, origin, token, names)
        out = os.environ.get("AUTHZEN_XACML_OUT")
        if out:
            Path(out).write_text(json.dumps(documents, indent=2) + "\n", encoding="utf-8")
            print(f"saved the stored XACML of {sum(1 for doc in documents.values() if doc)} policies", flush=True)
        held = {policy["name"]: "\n".join(policy.get("xacml") or []) for policy in cases["policies"]}
        drift = [name for name, doc in documents.items() if doc is None or "".join(held.get(name, "").split()) != "".join(doc.split())]
        plan.update({
            "metadataUrl": origin + "/.well-known/openid-configuration",
            "tlsCa": "/plan/idp-ca.pem",
            "supportedObligations": cases.get("supportedObligations") or [],
        })
        (work / "plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        os.chmod(work, 0o755)
        result, code = run_compare(work)
        result["xacmlDriftFromTable"] = drift
        print(json.dumps(result, indent=2))
        if code != 0 or result.get("mismatches"):
            sys.exit(1)
    finally:
        if os.environ.get("LIVE_KEEP", "") == "1":
            print(f"LIVE_KEEP=1: left {started or 'the given iya-sts'} running", flush=True)
        elif started:
            live.docker_rm(started)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as err:
        print(live.redact(str(err)), file=sys.stderr)
        sys.exit(1)
