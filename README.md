# oidc-caep-risc

A confidential OpenID Connect relying party for a traditional Python application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`tokenEndpointAuthMethod` `"none"`) is refused. The only cryptographic dependency is `cryptography`.

JSON configuration keys are the same names the Node library `oidc-caep-risc-nodejs` reads. `signals` omitted or `true` keeps CAEP and RISC on. `signals: false` does not start the receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the scope list after the default scopes are applied. `DEFAULT_SCOPES` still names those two scopes. The shipped demo leaves `signals` on (the key is omitted).

The license is MIT. A pull request merged into `main` publishes the package to PyPI after the test workflow succeeds on that commit. A direct push does not. There is no API token: PyPI Trusted Publishing trades the workflow's GitHub OIDC token for a short-lived upload token, from the `pypi` environment, and PyPI holds the publisher for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

The embedded PEP stays on `develop` until [`iya-pep`](https://github.com/rcbj/iya-pep-python) is on PyPI. A merge of this work to `main` would publish `oidc-caep-risc` while that package is still missing, so it does not merge and it does not publish.

## Usage

```python
from oidc_caep_risc import RelyingParty

rp = RelyingParty.from_file("oidc.json")
request = rp.authorize()
# redirect the browser to request["url"]; keep state, nonce, and code_verifier
who = rp.complete(query, request)
```

Tokens stay in this process. Keep the transaction until the browser returns.

## Settings and defaults

The JSON keys are the same in all seven `oidc-caep-risc` libraries. The same defaults and rules apply whether the client is read from a file (`RelyingParty.from_file`, `resolve_config`) or built directly (`RelyingParty.create(dict)`, `RelyingParty(config, metadata)`).

| Key | Default | Meaning |
|---|---|---|
| `par` | `auto` | Pushed authorization requests (RFC 9126). `auto` pushes when the provider has a PAR endpoint, `always` fails at creation without one, `never` does not push. When discovery says `require_pushed_authorization_requests: true`, `never` fails at creation and `auto` always pushes. |
| `dpop` | `auto` | DPoP (RFC 9449). `auto` uses DPoP when the provider advertises ES256 in `dpop_signing_alg_values_supported`; `always` fails at creation when it does not; `never` sends no proofs. |
| `privateKeyAlg` | `RS256` | The `private_key_jwt` client assertion's algorithm; see [Signed by the library](#signed-by-the-library). |
| `dpopKey` | none | A PEM P-256 private key (or `file:`, `env:`, a path) for an application that runs several processes. Without it the client generates an ES256 key pair when it is created and holds it in memory only. |
| `acrValues` | none | `acr_values` for every authorization request (a string or a list). `authorize(acr_values=...)` overrides it. When either names values, the ID token from the code exchange must carry `acr`, and it must be one of them. The refresh path does not re-check `acr`. |
| `idTokenSigningAlgs` | `["RS256"]` | The ID token algorithm allow-list, from [Signature algorithms](#signature-algorithms). Only algorithms the provider also advertises remain, and none left fails at creation. `none` is never accepted. An HMAC algorithm (`HS256`, `HS384`, `HS512`) is accepted only when named here, and the client secret must then be at least the hash's size (see [Signature algorithms](#signature-algorithms)); a client registered with a shorter secret must be given a new one. |
| `idTokenSignedResponseAlg` | none | One pinned algorithm. It replaces the list and must be advertised. |
| `requireIdTokenTypAndAtHash` | `true` | The ID token header must carry `typ` `JWT` or `application/jwt` (case-insensitive), and when the token response carries an access token the ID token must carry a matching `at_hash`. `false` checks both only when present. |
| `clockToleranceSec` | `30` | Skew allowed on `exp`, `nbf` and `iat`. An `iat` more than this in the future is refused. |
| `maxIdTokenAgeSec` | `600` | The oldest `iat` accepted. |

`redirectUri`, `postLogoutRedirectUri`, and a per-request `authorize(redirect_uri=...)` must be `https`, or `http` on a loopback host (`localhost`, `127.0.0.1`, `[::1]`). `allowInsecure` does not relax that rule; it only lets the provider's own endpoints use `http`.

### DPoP

With DPoP on, a proof (`typ` `dpop+jwt`, the public `jwk`, `jti`, `htm`, `htu` without query or fragment, `iat`) goes on every request to the PAR endpoint and the token endpoint (code, refresh and client-credentials grants), and on every resource request made with a DPoP-bound token: `userinfo()`, `resource_request()`, and every call the Shared Signals receiver makes to the transmitter. A resource proof carries `ath`. The authorization request carries `dpop_jkt` (in the PAR body when PAR is used). A 400 `use_dpop_nonce` from the authorization server, or a 401 `WWW-Authenticate: DPoP error="use_dpop_nonce"` from a resource server, is retried once with the nonce the response gave, and the latest nonce per server origin goes on the next proof. When a proof was sent the token response's `token_type` must be `DPoP`; when none was, it must be `Bearer` (both case-insensitive).

```python
rp.userinfo(login["access_token"], login["subject"])                    # DPoP or Bearer, as the token is
answer = rp.resource_request("GET", "https://api.example/x", token["access_token"], token["token_type"])
```

Give `SignalsReceiver` the client with `relying_party=rp` (and `scope`, default `ssf.manage`). It then calls the transmitter with the client-credentials token, a DPoP proof on each call when that token is DPoP-bound, and removes the tokens of each session an event ends from the session token cache. `headers=` (a callable returning the authorization header) still works for a Bearer token from elsewhere.

### Sign-in tokens per session

```python
login = rp.complete(query, request, session_id=sid)   # or rp.remember_session(sid, login)
token = rp.access_token_for(sid)                       # {"access_token", "token_type", "expires_at"}
rp.forget_session(sid)                                 # sign-out
```

`access_token_for` returns the cached access token while it has more than 30 seconds left; otherwise it refreshes with the refresh token (with a DPoP proof when DPoP is in use) and updates the cache. A failed refresh, or an expired token with no refresh token, removes the entry and raises `OidcError`. The default store is `MemorySessionTokenStore`. Pass `session_store=` to `create` or `from_file` with a `SessionTokenStore` (`get`, `set`, `delete`; JSON-serializable entries) to share entries across processes. The entries hold tokens; a shared store must keep them confidential.

## Signature algorithms

### Verified

`src/oidc_caep_risc/sigalgs.py` verifies every signature iya-sts can put on what this library receives: Security Event Tokens, ID Tokens, and signed UserInfo responses (`application/jwt`, checked as ID Tokens are). The verifier picks the algorithm from its own list and the key, never from the token alone. Security Event Tokens take every asymmetric algorithm below. ID Tokens and signed UserInfo take the ones `idTokenSigningAlgs` names (default `RS256`) that the provider also advertises.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | SETs, ID Tokens, UserInfo | `RSA` key, 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | SETs, ID Tokens, UserInfo | `RSA` key, 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | SETs, ID Tokens, UserInfo | `RSA` key, 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | SETs, ID Tokens, UserInfo | `RSA` key, 2048 bits or more; salt = hash length |
| `PS384` | RSASSA-PSS, SHA-384 | SETs, ID Tokens, UserInfo | `RSA` key, 2048 bits or more; salt = hash length |
| `PS512` | RSASSA-PSS, SHA-512 | SETs, ID Tokens, UserInfo | `RSA` key, 2048 bits or more; salt = hash length |
| `ES256` | ECDSA P-256, SHA-256 | SETs, ID Tokens, UserInfo | `EC` key on `P-256`; signature `r \|\| s`, never DER |
| `ES384` | ECDSA P-384, SHA-384 | SETs, ID Tokens, UserInfo | `EC` key on `P-384`; `r \|\| s` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, ID Tokens, UserInfo | `EC` key on `P-521`; `r \|\| s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, ID Tokens, UserInfo | `EC` key on `secp256k1`; `r \|\| s` |
| `EdDSA` | EdDSA (RFC 8037), Ed25519 or Ed448 | SETs, ID Tokens, UserInfo | `OKP` key; its `crv` decides the curve; empty context |
| `Ed25519` | EdDSA on Ed25519 (RFC 9864) | SETs, ID Tokens, UserInfo | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204, RFC 9964) | SETs, ID Tokens, UserInfo | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | ML-DSA (FIPS 204, RFC 9964) | SETs, ID Tokens, UserInfo | `AKP` key whose `alg` is `ML-DSA-65`; pure, empty context |
| `ML-DSA-87` | ML-DSA (FIPS 204, RFC 9964) | SETs, ID Tokens, UserInfo | `AKP` key whose `alg` is `ML-DSA-87`; pure, empty context |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | SETs, ID Tokens, UserInfo | `AKP` key; pure, empty context; draft JOSE name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | SETs, ID Tokens, UserInfo | `AKP` key; pure, empty context; draft JOSE name |
| `ML-DSA-44-ES256` | Composite ML-DSA-44 + ECDSA P-256 | SETs, ID Tokens, UserInfo | `AKP` key; draft name; -07 and -03 encodings |
| `ML-DSA-65-ES256` | Composite ML-DSA-65 + ECDSA P-256 | SETs, ID Tokens, UserInfo | `AKP` key; draft name; -07 and -03 encodings |
| `ML-DSA-65-ES384` | Composite ML-DSA-65 + ECDSA P-384 | SETs, ID Tokens, UserInfo | `AKP` key; draft name; -07 and -03 encodings |
| `ML-DSA-87-ES384` | Composite ML-DSA-87 + ECDSA P-384 | SETs, ID Tokens, UserInfo | `AKP` key; draft name; -07 and -03 encodings |
| `ML-DSA-44-Ed25519` | Composite ML-DSA-44 + Ed25519 | SETs, ID Tokens, UserInfo | `AKP` key; draft name; -07 and -03 encodings |
| `ML-DSA-65-Ed25519` | Composite ML-DSA-65 + Ed25519 | SETs, ID Tokens, UserInfo | `AKP` key; -03 name |
| `ML-DSA-87-Ed448` | Composite ML-DSA-87 + Ed448 | SETs, ID Tokens, UserInfo | `AKP` key; -03 name |
| `HS256` | HMAC SHA-256 (client secret) | ID Tokens, UserInfo only, when named | client secret at least 32 octets |
| `HS384` | HMAC SHA-384 (client secret) | ID Tokens, UserInfo only, when named | client secret at least 48 octets |
| `HS512` | HMAC SHA-512 (client secret) | ID Tokens, UserInfo only, when named | client secret at least 64 octets |

- **Composites**: the draft-ietf-jose-pq-composite-sigs-07 encodings (`0x04` point, DER ECDSA) and the -03 ones (`x || y`, `r || s`) are both accepted, and both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. The `ML-DSA-*` names alone are registered (RFC 9964); the SLH-DSA and composite names are draft names.
- **Keys**: chosen by `kid`, and the key must fit the algorithm: `kty`, an `EC` key's curve, an `OKP` key's `crv`, an `AKP` key's `alg`. An RSA key under 2048 bits is refused.
- **Refused**: `alg` `none` everywhere; `HS256`/`HS384`/`HS512` on Security Event Tokens, and on ID Tokens unless `idTokenSigningAlgs` names them.
- **HMAC client secret**: RFC 7518 section 3.2 requires the client secret (the octets of its UTF-8 encoding) to be at least the hash's size: 32 octets for `HS256`, 48 for `HS384`, 64 for `HS512`. A shorter secret refuses every such token with a `signature` `OidcError` naming the minimum, before any MAC is computed. A client registered with a shorter secret needs a new one.
- **`at_hash` and `c_hash`** use iya-sts's per-algorithm hash table (`id_token.HASH_CLAIM_ALGORITHMS`), not the digits in the name: SHA-256 for `RS256` `PS256` `ES256` `HS256` `ES256K` `ML-DSA-44` `SLH-DSA-SHA2-128s` `SLH-DSA-SHAKE-128s` `ML-DSA-44-ES256` `ML-DSA-65-ES256`; SHA-384 for `RS384` `PS384` `ES384` `HS384` `ML-DSA-65` `ML-DSA-65-ES384` `ML-DSA-87-ES384`; SHA-512 for `RS512` `PS512` `ES512` `HS512` `EdDSA` (both curves) `Ed25519` `ML-DSA-87` `ML-DSA-44-Ed25519` `ML-DSA-65-Ed25519`; SHAKE256 with 114 octets for `ML-DSA-87-Ed448`.
- **Runtime**: Python 3.11 or later. RSA, ECDSA, EdDSA, HMAC and ML-DSA are the [`cryptography`](https://pypi.org/project/cryptography/) package's, 47 or later (Apache-2.0 or BSD-3-Clause; 47 has ML-DSA with a context string). SLH-DSA is [`pqcrypto`](https://pypi.org/project/pqcrypto/) 1.0.0 or later (Apache-2.0), because `cryptography` has no SLH-DSA.
- **Interop**: `tests/test_signature_algorithms.py` runs every vector in `tests/fixtures/sig-interop` (made by iya-sts's own signer) through the library's public verification paths, and fails if an algorithm on the library's allow-list has no passing vector. `tests/test_client_profile.py` holds the HMAC secret-length tests.

### Signed by the library

Every signature goes through `sign_jws` (`src/oidc_caep_risc/keys.py`). ECDSA signatures are `r || s`; RSA-PSS uses MGF1 with the same hash and a salt the hash's length.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `private_key_jwt` client assertion at the token endpoint and the PAR endpoint (`client_auth.apply_client_auth`) | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `EdDSA` (Ed25519), `Ed25519` | `RS256` | RSA for `RS*`/`PS*` (no minimum size is enforced on this key); EC P-256 for `ES256`, P-384 for `ES384`, P-521 for `ES512`; Ed25519 for `EdDSA` and `Ed25519`. An unencrypted PEM private key; a key that does not fit the algorithm fails at creation (`keys.load_private_key`). Ed448, secp256k1, ML-DSA, SLH-DSA and the composites are verify-only and cannot be chosen | `tokenEndpointAuthMethod` `private_key_jwt`, `privateKey` (PEM, `file:`, `env:` or a path) or `RelyingParty(..., key=...)`, and `privateKeyAlg`. Header `alg`, `typ` `JWT` (no `kid`); claims `iss` = `sub` = client id, `aud` = the issuer, `jti` (UUID4), `iat`, `exp` = `iat` + 60 s |
| DPoP proofs (RFC 9449) on the PAR and token endpoints and on DPoP-bound resource requests (`dpop.DPoPKey.proof`) | `ES256` only (`DPOP_ALG`) | `ES256` with a P-256 key generated in memory when the client is created | EC P-256 only; `dpopKey` must be a P-256 private key (`dpop.load_dpop_key`) | `dpop` (`auto`, `always`, `never`; `auto` uses DPoP when the provider lists `ES256` in `dpop_signing_alg_values_supported`) and `dpopKey`. Header `typ` `dpop+jwt`, `alg`, `jwk`; claims `jti`, `htm`, `htu`, `iat`, `nonce` when the server gave one, `ath` on resource requests |

Request objects (JAR) are not signed: with `par` the authorization parameters are pushed as a plain form (RFC 9126), and without it they go in the query. `client_secret_basic` and `client_secret_post` sign nothing. The optional embedded PEP (`pep` section, the `iya-pep` package) signs its own assertion and DPoP proofs with `pep.assertionKey`; that is `iya-pep`'s signing, and this library only refuses a PEP key that is the `private_key_jwt` key or the DPoP key.

## Encryption algorithms

This library performs no encryption or decryption. An ID token, signed UserInfo response or Security Event Token must be a three-part JWS; a JWE (five parts) is refused, and no `id_token_encrypted_response_alg`, `userinfo_encrypted_response_alg` or `request_object_encryption_alg` is registered or sent. The session token cache (`MemorySessionTokenStore`) holds tokens in memory unencrypted; a shared store must keep them confidential itself. TLS is the platform's: Python's `ssl` module over OpenSSL.

**Other cryptography:** PKCE `S256` (RFC 7636, `pkce.code_challenge_s256`); `state`, `nonce` and the PKCE verifier are 32 bytes from `secrets.token_bytes` (`pkce.random_token`); DPoP `ath` (SHA-256 of the access token) and `dpop_jkt` (RFC 7638 SHA-256 thumbprint of the DPoP key); replay cache of exchanged authorization codes keyed by their SHA-256 (`RelyingParty._remember_code`); `at_hash`/`c_hash` as in the table above; `state` compared in constant time.

## Embedded PEP

Ask iya-sts whether a signed-in person may act on a resource, through the embedded Remote PEP (the shared [`iya-pep`](https://github.com/rcbj/iya-pep-python) package; iya-sts [#1206](https://github.com/rcbj/iya-sts/issues/1206)). **[docs/remote-pep.md](docs/remote-pep.md)** is the guide: setting up iya-sts, `central` or `local`, configuration, obligations, policy-change events, and credentials.

There is no feature flag. The PEP is off unless a `pep` object is present. A section with no `mode` is `local`. `pdpUrl` defaults to the provider's issuer and `application` to `clientId`. `iya-pep` is imported only then. It is optional, the `pep` extra: `pip install "oidc-caep-risc[pep]"` installs an `iya-pep` release from PyPI, and `-r requirements-pep.txt` pins the one this library is tested with (`iya-pep==0.1.0`). A `pep` section without the package is refused at load with how to install it. The Docker test and demo stages install the extra from the pin, and a failed install fails the image build.

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "pep-key.pem" }
```

```python
decision = rp.decide_session(session_id, access)
status = decision.http_status()  # 200 for a Permit, 403 for a Deny or Unavailable
```

The PEP's key must be its own. A JWK thumbprint equal to the `private_key_jwt` key, or equal to the DPoP key, is refused. The subject id is the `username` claim, then `preferred_username`, then `sub`. UserInfo is laid over the ID token claims. Every PEP failure is 403. `decide` does not throw for one. With no `pep` section, `decide` returns Unavailable (403). A `SignalsReceiver` given the relying party asks its stream for `pep-policies-changed`, adds and removes subjects, adds the application as `{"format":"opaque","id":"<application>"}` (and does not remove it), and tells the PEP whether the stream is `requested`, `excluded`, or `down`.

The demo protects `GET /attribute-protected` and `/orders/<id>` (any other method on an order is `write`). No sign-in is 401. The decision's `http_status()` is the response status.

## Thread safety

- **One `RelyingParty` is shared by every request thread.** `authorize`, `complete`, `refresh`, `client_credentials`, `remember_session`, `forget_session`, `session`, `access_token_for`, `userinfo`, `decide` and `decide_session` may be called from any number of threads at once. A code is accepted once even when several threads present it together. `client_credentials` and the provider's JWKS are fetched once for concurrent callers (single-flight).
- **A sign-out wins over a refresh.** `access_token_for` refreshes under the session's lock, and `forget_session` takes the same lock, so a session removed by a sign-out or a CAEP session-revoked event is never written back by a refresh that was in flight.
- **One `SignalsReceiver` is shared too.** `track` and `untrack` may be called from request threads while the poll thread ends sessions; a track and an untrack of the same person are applied in one order, so the transmitter's subscription matches who is signed in.
- **A replacement store must be thread-safe.** A custom `SessionTokenStore` or session index is called from request threads and the poll thread at once, and must make each of its methods atomic, as `MemorySessionTokenStore` and `MemorySessionIndex` do.
- **A `login` dict belongs to its caller.** The stores keep copies.

## Tests

```bash
docker build --target test .
```

The suite runs in a container. `tests/test_concurrency.py` is the concurrency suite: barrier-started threads over many rounds for several people signing in at once, one code presented by many threads, sign-out against refresh, single-flight fetches, the session index, Shared Signals, and the demo with several browsers.

The tests build an in-process stub provider and a stub transmitter. They do not start iya-sts.

`python3 scripts/live_iya_sts.py` is the live half. It starts the latest main branch of iya-sts in memory mode with persistence and clustering off, runs the install script inside the image (which writes the `tlsCa` chain), then builds this demo image again so it carries the chain, starts the demo with no CA mount and no refresh, signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. With no flag it binds `LIVE_STS_PORT` (default 18481) and `LIVE_DEMO_PORT` (default 18082), never 3000 or 8081. `--pep` (or `LIVE_PEP=1`) also checks the protected pages, the UserInfo username (not `sub`), `acr`, and a policy change delivered on the signal stream, on ports 18544 and 18644, and refuses 18481–18495 as well. `--ui` and `--authzen` are the browser run and the central-against-local AuthZEN run. The nightly workflow runs the unit suite and the no-flag script. None of them is `docker build --target test`.

## Credentials

What the library, the demo, and the scripts use. Paths are relative to `demo/`. No script prints a key, a password, or a secret: only paths.

### The application's own credentials

| Credential | Where it lives | Used for |
|---|---|---|
| Client secret | `clientSecret` → `generated/client-secret` (0600), written by the install script, mounted into the demo, never in the image | `client_secret_basic` or `client_secret_post` at the token endpoint |
| `private_key_jwt` key | `privateKey`, when that method is configured | Signing the client assertion. The PEP must not use this key |
| DPoP key | `dpopKey`, or a key the process generates and keeps in memory | DPoP proofs. The PEP must not use this key |
| Test user's password | `OIDC_DEMO_USER_PASSWORD`, or `generated/oidc-demo-user.password` (0600) when the install script generates one | Signing in. Only the path is printed |
| Session cookie key | Memory of the demo process | The `oidc_session` cookie |

### The embedded PEP's credentials

The PEP is a separate client. [docs/remote-pep.md](docs/remote-pep.md) has the detail.

| Credential | Where it lives | Used for |
|---|---|---|
| Service account | `pep-oidc-caep-risc-python-demo` (`--pep-name`), no password, member of `remote-peps` | The PEP's identity at iya-sts |
| The PEP's key | `pep.assertionKey` → `generated/pep-key.pem` (0600), made by the install script with `openssl`, never printed, never in the image | The PEP's assertion and its DPoP proofs |

The library refuses a PEP key whose JWK thumbprint equals the application's `private_key_jwt` key (from `privateKeyPem` or passed as `key=`) or its DPoP key, and refuses a configuration where either thumbprint cannot be computed.

### Install-time only

| Credential | Where it lives | Used for |
|---|---|---|
| Management client secret | `ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET`, in the environment only | `admin:read admin:write` for `scripts/configure_iya_sts.py`. A second token, `admin:read admin:security`, is minted only for the `--pep` call that defines `attr1` |

The demo does not see this secret.

### Trust material

| What | Where | What it verifies |
|---|---|---|
| iya-sts listener CA chain | `tlsCa` → `generated/idp-ca.pem`, written by the install script and copied into the demo image | iya-sts's TLS certificate, for discovery, the token endpoint, Shared Signals, and the PEP |
| The transmitter's JWKS | Fetched at run time from `jwks_uri` | Each Security Event Token |

None of this is a secret.

### Development and product iya-sts

A certificate iya-sts issues chains to its Service Root, which the product trusts while issued client certificates are trusted. The PEP's credential is the same in both modes: its certified key and membership of `remote-peps`. Development sign-in may accept the username without checking the password. Product checks the test user's password. The live script keeps its passwords in the environment and passes them to containers as `-e NAME`.

## Layout

| Path | What it is |
|---|---|
| `src/oidc_caep_risc` | The library. `relying_party.py`, `pep.py`, `client_auth.py`, `id_token.py`, `pkce.py`, `discovery.py`, `config.py`, `dpop.py`, `session_cache.py`, `ssf/`. |
| `docs/remote-pep.md` | The embedded PEP: modes, configuration, decisions, events, credentials. |
| `tests` | pytest. `test_pep.py` and `test_demo_pages.py` wire the PEP without the engine. `test_authzen.py` decides `tests/authzen_cases.json` when `iya_pep.Pep` is installed. |
| `demo` | `demo/app.py`, a stdlib `http.server` application. Config is `demo/oidc.json`. |
| `scripts/configure_iya_sts.py` | Registers the confidential client on iya-sts and creates the test user `oidc-demo-user`. `--pep` also sets up the embedded PEP. A generated client secret goes to the file `secretFile` names, and a generated password to `demo/generated/oidc-demo-user.password`, each mode 0600; the script prints neither. Loopback redirects follow the running container's `PORT`, then the shell `PORT`. |
| `scripts/live_iya_sts.py` | The live half. `--pep`, `--ui`, and `--authzen` are the PEP runs. |
| `scripts/live_ui.py`, `scripts/ui_browser.py` | Playwright: the allowed user gets 200, the denied user 403 on the attribute page. |
| `scripts/live_authzen.py` | Central and local must agree on the AuthZEN table. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/oidc.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library adds every certificate in it to the default trust store.

`scripts/configure_iya_sts.py`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`. The client secret stays out of the image. A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `tlsCa` file.

The container entrypoint also refreshes the file from the provider at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. `TLS_CA_REFRESH=0` turns the refresh off. `python scripts/trust_chain.py --config demo/oidc.json` refreshes it by hand.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`PORT` defaults to 3000. A loopback redirect and post-logout URL follow `PORT`. Any other host is left as written. An explicit `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL.

```sh
docker compose up --build
```

`GET /healthz` returns `ok`. `GET /` is the page. `GET /login` starts `authorize` and redirects. `GET /callback` completes the code exchange and keeps the tokens in the library's session token cache under the local session id. `GET /` asks `access_token_for` for that session, which refreshes when the token is nearly expired and ends the local session when it cannot. `POST /logout` signs the local session out and clears its cache entry. `GET /attribute-protected` and `GET /orders/<id>` are decided by the embedded PEP when the configuration has a `pep` section: 401 when signed out, otherwise the decision's `http_status()`. `GET /live-status` is JSON: `signedIn`, `subject`, `username` (UserInfo, not `sub`), `sub`, `acr`, `tokenType` (`DPoP` against an iya-sts that advertises it), `pep` (from `pep.status()`, with no key material), the receiver state, and the Shared Signals events this process has accepted. The receiver is given the relying party, so its calls to the transmitter carry DPoP proofs, and a session-revoked event clears the session's tokens.

`scripts/configure_iya_sts.py` registers the client with `id_token_signed_response_alg` `RS256` (`oauthIdTokenSignedResponseAlg`), the library's default allow-list.

`docker-compose.yml` sets `network_mode: host`. The image sets `ENV PORT=3000`. The health check calls `http://127.0.0.1:${PORT}/healthz`. The running container's `PORT` wins over the shell's when `scripts/configure_iya_sts.py` registers the application.

Demo JSON uses `file:` and the configuration's own placeholders. It does not contain a generated secret or key.
