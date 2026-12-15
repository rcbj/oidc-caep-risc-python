<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# Using the iya-sts Remote PEP

This library can ask iya-sts whether a signed-in person may do something to a resource, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP itself is the shared [`iya-pep`](https://github.com/rcbj/iya-pep-python) package (`iya_pep`). This library builds it from the `pep` section, turns the OpenID Connect sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The PEP never permits by default. A decision is a Permit, a Deny, or Unavailable. Unavailable (no policy held yet, iya-sts unreachable, an engine fault) is a refusal. `http_status()` is 200 only for a Permit and 403 for anything else. `decide` does not throw for a PEP failure.

The section is off unless it is present. A section without `mode` is `local`. This library does not vendor the engine. `iya-pep` is not a hard dependency: it is imported only when a `pep` section is present.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, over the policies it has pulled |
| How this library includes it | the same optional package | the same optional package |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is Unavailable | decisions continue with the policies held |
| Policy changes | at once | on `pep-policies-changed`, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

`local` is the default. Pick `central` when a decision must reflect a change immediately. Both modes answer the same request the same way: `local` maps it through the realm's catalogue as iya-sts does.

## Before you start: set up iya-sts

You need an iya-sts that supports an embedded PEP. `$API` is `https://<host>/admin-api` (or `https://<host>/realm/<realm>/admin-api`) and `$TOKEN` is a token with write access.

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "$2" "$API/$1"; }
```

### 1. Register the application

Register the confidential OpenID Connect client as usual. `scripts/configure_iya_sts.py` does it for the demo. The client's id is the `application` the PEP is bound to.

**For the demo, one command does steps 1 to 6:** `python3 scripts/configure_iya_sts.py --pep central` (a bare `--pep` is `local`).

### 2. Create the PEP's service account

The PEP signs in as its own service account, not as a person and not as the application:

```bash
api users/create '{"username":"pep-orders","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-orders","displayName":"pep-orders"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-orders"}'
```

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. Only the certificate request leaves the machine:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-orders -out pep-key.csr
api xacml/issue-pep-credential "$(jq -n --rawfile csr pep-key.csr \
  '{name: "pep-orders", csr: $csr, application: "<client id>"}')"
```

The key must be the PEP's own. This library refuses a `pep.assertionKey` whose JWK thumbprint equals the `private_key_jwt` key, and one that equals the DPoP key. The `private_key_jwt` key is the one loaded from `privateKeyPem` or passed as `RelyingParty(..., key=...)`. The messages are `pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own` and `pep.assertionKey is the DPoP key; the PEP needs a key of its own`. A thumbprint that cannot be computed, the PEP's or the application's, refuses the configuration too: the check fails closed.

### 4. Declare the claims your policy reads

The PEP sends claims only through the realm's AuthZEN catalogue. A claim with no row is not sent.

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

### 5. Write the policy

When the application enforces fine-grained authorization, that policy decides. Otherwise the realm root decides. A `local` PEP is sent the deciding policy and what it references. The subject id arrives as `subject-id`, the action as `action-id`, the resource id as `resource-id`, and the resource type as `urn:sts:xacml:authzen:resource-type`.

The demo's own policy permits `read` on an `order` when `acr` is present, permits `read` on `attribute-protected` when the directory attribute `attr1` is `abc123`, and denies everything else. It does not replace the realm root.

### 6. Let the event through

If the application restricts its streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed`. Otherwise a `local` PEP hears of a change only at its fallback poll.

## The dependency

```bash
pip install "oidc-caep-risc[pep]" -r requirements-pep.txt
```

The package is optional, the `pep` extra, as Rust's `pep` feature is. `iya-pep` is on PyPI. The extra names the lowest release that works (`iya-pep>=0.1.0`), and `requirements-pep.txt` pins the release this library is tested with (`iya-pep==0.1.0`), by version, never a git commit or a branch. The Docker `test` and demo stages install the extra from that pin, and a failed install fails the build. Without the package the library works, and a `pep` section is refused at load: `pep is configured, and the iya-pep package is not installed: install the optional iya-pep package: pip install "oidc-caep-risc[pep]" -r requirements-pep.txt ...`.

JSON members are camelCase and are the same names `PepConfig.from_json` reads.

## Configure

```json
"pep": {
  "name": "pep-orders",
  "mode": "local",
  "assertionKey": "pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account. |
| `mode` | `local` | `local` decides in process. `central` asks iya-sts for every decision. |
| `assertionKey` | required | The PEP's private key, as a path. The PEM is not copied into the section. |
| `pdpUrl` | the provider's issuer | iya-sts, including `/realm/<id>` when the issuer has it. |
| `application` | `clientId` | The application the PEP is bound to. |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. Filled by iya-pep. |
| `signals` | the library's `signals` | When the section omits it, this library copies its own flag (on unless `signals` is false). |
| `pollIntervalMs` | 15000 | `local`: poll while the stream does not carry the event. |
| `fallbackPollMs` | 300000 | `local`: poll while the stream carries the event. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 | `central` only. A policy-change event clears the cache. |
| `supportedObligations` | `[]` | Obligation types this application can carry out. |
| `decisionRecords` | `true` | `local`: send each decision to the audit log. |
| `tlsCa` | the library's PEM `tlsCa` | Copied only when the library's value contains a certificate and the section names none. A path is not copied. |
| `timeoutMs` | 10000 | Per request to iya-sts. |

`RelyingParty.create` and `from_file` build the PEP and call `start()` after the DPoP key exists. `signals: false` still allows a PEP; it does not ask the stream for policy changes unless you set `pep.signals` true yourself.

## Decide

```python
decision = rp.decide(login, rp_access)
status = decision.http_status()  # 200 for a Permit, 403 otherwise
if decision.is_permit():
    # carry out decision.obligations(), then serve the page
    ...
```

`decide_session(session_id, access)` uses the sign-in kept for that session. A session that is gone is a Deny (`no signed-in session`) and is not asked of the PDP. With no `pep` section, both return Unavailable (403, `no pep section is configured`): nothing permits by default.

Whether the person is signed in at all is the application's question, asked first. The demo answers that with 401.

The subject id is the `username` claim, then `preferred_username`, then `sub`. Properties are the ID token claims with UserInfo laid over them. Only claims the catalogue declares are sent.

Build an access with `iya_pep.Access.of(action, resource_type, resource_id)`. The demo's `GET /orders/<id>` is `read` on `order`; any other method is `write`. `GET /attribute-protected` is `read` on `attribute-protected` id `attr1`.

### Obligations

A Permit can carry obligations the application must carry out before it grants the access. An obligation type not listed in `supportedObligations` turns the Permit into a Deny. Advice can be ignored.

## Receive policy-change events

`local`, and `central` with `permitCacheMs` greater than 0, want `urn:iya:sts:secevent:event-type:pep-policies-changed`. Give `SignalsReceiver` the relying party (`relying_party=`). It adds that type to `events_requested`, and on a stream that already exists it PATCHes the missing types. A refused PATCH is logged and the receiver still starts. The handler calls `pep.on_policy_event` with the event payload. The event is a hint: the PEP pulls with its own credential.

The same receiver adds and removes subjects. A person is `iss_sub` (the transmitter's issuer and the session's person, the OIDC `sub`) when both are known, otherwise `email` lowercased. Add Subject sends `verified: true`. A refusal is logged and does not fail sign-in. Remove Subject runs when the transmitter had accepted that subject and no other live session still has it. `ssf.addSubjects: false` turns both off, and also turns off the application subject. Anything else is refused: `ssf.addSubjects must be true or false`. `SignalsReceiver(add_subjects=False)` turns them off too, without the relying party's configuration (Rust's `ReceiverOptions.add_subjects`).

`receiver.health()` is a dict for a health page, as Rust's `ReceiverHealth`, with no token, event or subject in it: `running`, `stream_id`, `started_at`, `last_poll_at`, `last_success_at`, `last_error` and `last_error_at`, `consecutive_failures`, `polls`, `failed_polls`, `sets_accepted`, `sets_refused`, `sessions_ended`, `poll_interval_ms`, `add_subjects`, and the subject calls: `subjects_added` and `subjects_removed` (accepted with 200, 201 or 204), `subject_refusals` (answered 4xx; a 403 is expected in a race, when the person's session at the transmitter ended first), `subject_failures` (no answer, or 5xx), and `last_subject_error` (no subject identifier in it). Times are seconds since the Unix epoch.

When the PEP wants events, the receiver also adds the application itself, `{ "format": "opaque", "id": "<application>" }`, and never removes it.

It reports the stream to the PEP: `requested` when the stream carries the event (a delivered list wins over a requested list), `excluded` when the stream's lists do not, and `down` after a failed poll and on `stop()`.

## Credentials

### The application's own credentials

The client secret (or the `private_key_jwt` key) and the DPoP key belong to the application. The PEP uses neither. The README's Credentials table lists where they live.

### The embedded PEP's credentials

The PEP's service account (`pep-oidc-caep-risc-python-demo` in the demo, or `--pep-name`) has no password and is a member of `remote-peps`. Its key is `pep.assertionKey`, an EC P-256 PEM at `demo/generated/pep-key.pem` (mode 0600). The install script makes it with `openssl` and never prints it. `.dockerignore` keeps it out of the image. Only the certificate request (`CN` the account's name) is sent to `issue-pep-credential`, with `application` equal to the client id.

iya-pep signs an assertion with that key and uses the resulting DPoP-bound tokens for registration, heartbeat, the catalogue, the policy pull, the PIP, audit, and (in `central`) evaluation. The library compares thumbprints and refuses a key it shares with the application.

**Rotation:** see *Operate it* (a new key, `issue-pep-credential` with `revokePrevious: true`, then the file replaced and `reload_key()`; the PEP reads it again).

### Install-time only

`scripts/configure_iya_sts.py` uses `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) for an `admin:read admin:write` token. Against a product-mode iya-sts (`transactions.enforce` on) it sends an `Iya-Transaction-ID`, created with that token, on each operation the `/admin-api` index marks (`roles/add-member`, `users/set-password`); this needs an iya-sts with rcbj/iya-sts#2761, or the realm's `transactions.enforce` set to `warn`. Defining the realm attribute `attr1` uses a second token, `admin:read admin:security`, and only on a `--pep` run. The demo never sees either secret.

### Trust material

`tlsCa` is the iya-sts listener CA chain. When it is a PEM and the `pep` section names no `tlsCa` of its own, the section inherits it. The PEP uses it on every call to iya-sts.

### Development and product iya-sts

The PEP's credential is the same in both: the certified key and membership of `remote-peps`. Development sign-in may not check the test user's password. Product does. The PEP's calls do not depend on that page.

## Operate it

`pep.status()` is safe on a health page: registration, whether a policy is held, counters, and the stream state. It does not carry the assertion key. The demo's `GET /live-status` includes it under `pep`, plus `username` (from UserInfo), `sub`, and `acr`.

**Rotating the key.** Generate a new key, certify it with `issue-pep-credential` (add `revokePrevious: true` to retire the old one), replace the file, and call `rp.pep().reload_key()` (or wait up to 30 s: the PEP checks the file every 30 s). The tokens bound to the old key are dropped. `reload_key()` answers whether the key material changed. `--pep` keeps an existing key and only binds it again; delete `demo/generated/pep-key.pem` and run `--pep` again to replace it.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| `pep is configured, and the iya-pep package is not installed` | Install the `pep` extra: `pip install "oidc-caep-risc[pep]" -r requirements-pep.txt`. |
| `pep must be an object` | `pep` is present and is not a JSON object. |
| `pep.assertionKey is the private_key_jwt key` or `the DPoP key` | The PEP's key is one of the application's. Give it a key of its own. |
| Every decision 403, not registered | The PEP is not bound to this application, or its account is not in `remote-peps`. |
| `local` stays without a policy | The policy pull has not succeeded. Read `status()`. |
| A change takes minutes (`local`) | The stream is `excluded` or `down`, so only the fallback poll applies. Check `ssfAllowedEvents` and the receiver log for a refused PATCH. |
| `ssf.addSubjects must be true or false` | The flag is present and is not a boolean. |

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

`GET /attribute-protected` and `GET /orders/<id>` (and `POST`, `PUT`, `PATCH`, `DELETE` on an order) are decided when `demo/oidc.json` has a `pep` section. No sign-in is 401, heading Sign in first, and the PEP is not asked. No PEP, or an access that cannot be built, is 403, heading Not allowed, body "No decision could be asked for." Otherwise the status is `http_status()`. A Permit on an order uses the heading `Order <id>` and the words "The PEP permitted". A Permit on the attribute page uses Allowed and "The PEP permitted it: your attr1 is abc123". Anything else uses Not allowed.

The home page, once signed in, says `Signed in as <username>` using UserInfo's `username`, then `preferred_username`, then `sub`. The top bar links Attribute-protected and Order 42. The account menu offers Sign in with another account (`/login?prompt=login`) and Sign out.

```bash
ADMIN_API_CLIENT_SECRET=... python3 scripts/configure_iya_sts.py --idp https://localhost:8443 --pep central
```

A bare `--pep` is `local`. The script creates `pep-oidc-caep-risc-python-demo` (or `--pep-name`) in `remote-peps`, makes `demo/generated/pep-key.pem` (0600, never printed), certifies it, adds the catalogue row `subject.acr` → `urn:example:acr`, gives the application its own policy, and writes the `pep` section (`assertionKey` is `demo/generated/pep-key.pem`). `--dry-run` prints the plan and does not make a key. With a test user it sets `attr1=abc123`. A 403 that says security administrator is not fatal.

`python3 scripts/live_iya_sts.py --pep` (or `LIVE_PEP=1`) runs that install with `--pep central`, writes `demo/oidc.pep-local.json` with `mode` local, creates `oidc-demo-denied` with `attr1=not-abc123`, and checks both modes: the allowed user gets 200 on both pages, the denied user gets 403 on the attribute page and 200 on `GET /orders/42`, and `POST /orders/42` is 403. It requires `username` from UserInfo, different from `sub`, and a non-empty `acr`. It then replaces the policy so read is denied and requires the GET to turn 403 within 30 seconds because `pep-policies-changed` arrived (`via` is `event`; the fallback poll stays 300 seconds). Ports default to 18544 and 18644 and are never 3000, 8081, or 18481–18495.

`python3 scripts/live_ui.py` signs both users in with Playwright. `python3 scripts/live_authzen.py` checks that central and local agree on `tests/authzen_cases.json`. Neither is part of `docker build --target test`.

## See also

- [`iya-pep-python`](https://github.com/rcbj/iya-pep-python): `Pep`, `PepConfig`, `Decision`, `Subject`, `Access`.
- iya-sts [Remote PEP](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html) and [CAEP events](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html).
- The README's Credentials section.
