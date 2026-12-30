# oidc-caep-risc

A confidential OpenID Connect relying party for a traditional Python application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`none`) is refused.

`signals` defaults to on. `signals: false` turns CAEP and RISC off: the receiver does not start, transmitter metadata is not required, and the authorization request does not include `ssf.read` or `ssf.manage`. `DEFAULT_SCOPES` still names those two scopes. They are removed after that default is applied. The shipped demo omits `signals`, so they stay on.

The license is the MIT License in `LICENSE`. A pull request merged into `main` publishes the package to PyPI after the test workflow succeeds on that commit. A direct push does not. There is no API token: PyPI Trusted Publishing trades the workflow's GitHub OIDC token for a short-lived upload token, from the `pypi` environment, and PyPI holds the publisher for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. A merge to `main` publishes this package.

Python 3.11 or later. The dependencies are `joserfc` (1.8.0 or later: JWS/JWE parsing, the allow-list, every classical algorithm), `cryptography` (50 or later: ML-DSA, ML-KEM-768/1024) and `pqcrypto` (SLH-DSA, ML-KEM-512).

## Layout

| Path | What it is |
|---|---|
| `src/oidc_caep_risc` | The library. Source is `relying_party.py`, `pep.py`, `client_auth.py`, `id_token.py`, `pkce.py`, `discovery.py`, `config.py`, `dpop.py`, `jose.py`, `signer.py`, `jwe.py`, `pqkem.py`, `session_cache.py`, `token_cache.py`, `ssf/`. |
| `docs/remote-pep.md` | The embedded PEP. |
| `tests` | pytest. A stub provider and a stub transmitter. `test_client_profile.py` covers issue #16 point by point against the stub provider (which verifies DPoP proofs with `check_proof`). `test_trust_chain.py`: the install script writes the whole chain to `tlsCa`'s path, and the library trusts an HTTPS provider through that file. |
| `demo` | `demo/app.py` and `demo/public/`. Config is `demo/oidc.json`. |
| `scripts` | `configure_iya_sts.py` registers the confidential client and writes the listener CA trust chain to the file `tlsCa` names. `--pep` sets up the embedded PEP (a bare `--pep` is `local`). `trust_chain.py` holds `save_trust_chain()` and refreshes that file. `live_iya_sts.py --pep`, `live_ui.py`, `ui_browser.py`, and `live_authzen.py` are the live PEP runs; they are not the unit suite. Scripts never print a secret: a generated password goes to `demo/generated/<user>.password` and the client secret to `secretFile`'s file, each created 0600; no trace line carries a URL or value derived from a password; secrets reach `docker run` as `-e NAME`; every `ssl.SSLContext` sets `minimum_version = TLSv1_2`. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

## Usage

```python
from oidc_caep_risc import RelyingParty, OidcError

rp = RelyingParty.from_file("oidc.json")
request = rp.authorize()
who = rp.complete(query, request)
```

Keep the transaction (`state`, nonce, code verifier, and `acr_values` when requested) until the browser returns. Tokens stay in this process.

## Client profile (issue #16)

The same settings and defaults are in all seven `oidc-caep-risc` libraries; README's *Settings and defaults* is the table. Keep the JSON key names identical to the siblings.

- `config.apply_defaults()` holds every default and the redirect-URI rule. `resolve_config`, `RelyingParty.create` and `RelyingParty.__init__` all call it, so a client built directly gets what a file gets. Do not add a default anywhere else.
- Redirect URIs: https, or http on `localhost`, `127.0.0.1`, `[::1]`. `allowInsecure` relaxes only the provider's endpoints, never a redirect URI. `authorize(redirect_uri=...)` is held to the same rule.
- `par` and `dpop` are `auto`/`always`/`never`. Both are decided in `__init__` (`_par_decision`, `_dpop_key`), so a misconfiguration fails at creation. `discovery.py` keeps `require_pushed_authorization_requests` and `dpop_signing_alg_values_supported`.
- DPoP lives in `dpop.py` (`DPoPKey`: the key, any algorithm in `signer.SIGNING_ALGS` but Ed448 (rcbj/iya-sts#2708), ES256 by default, proofs, the RFC 7638 thumbprint for `dpop_jkt`, the latest `DPoP-Nonce` per origin). `_form` (PAR and token) and `resource_request` (UserInfo, the SSF transmitter) send proofs and retry a nonce challenge once. `_token` refuses a `token_type` that does not match whether a proof was sent. `backchannel.send()` returns response headers for this.
- The SSF receiver takes `relying_party=`; with it every transmitter call goes through `rp.resource_request` with the client-credentials token, and an ended session is also removed from `rp.sessions`.
- Signatures: the README's "Signature algorithms" section is the one list of what this library verifies (every algorithm by name, the HMAC secret minimum of 32/48/64 octets with "a short secret needs a new one", keys, refusals, the `at_hash`/`c_hash` table, runtime); keep it in step with the code and do not add a second list. The docs site home page is that README. `jose.py` holds the one provider table (`JWS_PROVIDERS`, `JWE_PROVIDERS`): a `standard` row is joserfc's, an `iya` row is this library's own code (ML-DSA, SLH-DSA, composites registered with joserfc as `JWSAlgModel`s once at import; ML-KEM and HPKE JWE dispatched on `alg` before joserfc). Moving a row to joserfc is flipping it once a released joserfc has the algorithm; `tests/test_jose_providers.py` fails when it does, and holds the barrier-started mixed-provider test. Policy (key checks, HMAC length, refusals, the one JWE error) stays in the callers, above both providers. `sigalgs.py` verifies the asymmetric algorithms; `keys.py` keeps HMAC and the signing side. `ASYMMETRIC_JWS_ALGS` and the SET receiver's `SUPPORTED_JWS_ALGS` come from `sigalgs.JWS_ALGS`. `tests/test_signature_algorithms.py` runs the iya-sts interop vectors in `tests/fixtures/sig-interop` and fails if an allowed algorithm has no passing vector; `tests/test_client_profile.py` holds the HMAC secret-length tests.
- Signing and encryption: the same section's "Signed by the library" table (`signer.py` makes every signature and loads PKCS#8 / private JWK keys; `private_key_jwt` assertions via `client_auth.apply_client_auth` and `keys.load_private_key`/`sign_jws`, `privateKeyAlg` defaults to the key's algorithm and is checked against `token_endpoint_auth_signing_alg_values_supported`; DPoP proofs in `dpop.py`, `dpopAlg`) and the README's [Encryption algorithms](docs/algorithms.md#encryption-algorithms) section (`jwe.py` decrypts JWE ID Tokens and UserInfo with `encryptionKeys`: RSA-OAEP-256, ECDH-ES(+KW), ML-KEM (KMAC256), every HPKE suite; `pqkem.py` holds ML-KEM-512 expansion, the hybrid KEMs and KMAC256; CBC only with `allowCbcJwe`; nested JWTs only) are read from the code. Change them with it. `tests/test_outbound.py` signs with every offered algorithm (and writes harness input with `OUTBOUND_ARTIFACTS=<dir>`); `tests/test_outbound_jwe.py` runs the iya-sts JWE vectors in `tests/fixtures/outbound/jwe` and fails if a decrypted alg or enc has no passing vector.
- ID tokens: `idTokenSigningAlgs` default `["RS256"]`, intersected with the advertised list; `none` never; HMAC only when named, and `_signature_ok` refuses it (OidcError `signature`, "the client secret is N octets; HS256 needs at least 32 (RFC 7518 section 3.2)") before any MAC when the client secret's UTF-8 octets are fewer than 32/48/64 for HS256/384/512, as oidc-caep-risc-nodejs and -c do; a client registered with a shorter secret must be given a new one. Test secrets are 64 octets. `requireIdTokenTypAndAtHash` (default true) makes `typ` and `at_hash` required (UserInfo JWTs are not held to `typ`). `iat` beyond `clockToleranceSec` in the future is refused. `at_hash`/`c_hash` use `id_token.HASH_CLAIM_ALGORITHMS`, iya-sts's explicit per-alg table (EdDSA SHA-512 on both curves, ML-DSA-65 SHA-384, ML-DSA-87 SHA-512, Ed25519 composites SHA-512, ML-DSA-87-Ed448 SHAKE256/114, unknown SHA-256), never the digits in the name; `tests/test_hash_claims.py` tests every row.
- `acr`: requested values travel in the transaction; `complete()` requires a matching `acr`. `refresh()` does not check it.
- `session_cache.py`: `SessionTokenCache` (`rp.sessions`: get/set/delete by session id, read/replace by version, revoke) over a `SessionTokenStore` of sealed records under hashed slots (get/set/delete, optional `compare_and_set`), default `MemorySessionTokenStore` with the store's own `RandomCacheKeyProvider` (`store.key_provider()`, so clients over one store share it); an unknown kid is a miss that keeps the entry, a provider error is raised, versions start at a random 63-bit generation, email is indexed only when `email_verified` is true; `authorize()` returns a redacting `AuthorizationTransaction`. `token_cache.py` holds the envelope (AES-256-GCM, AAD `iya-token-cache/v1`+namespace+slot+kid), the key providers, the slot HMAC, the secondary indexes (`sub`, `sid`, `email`), the lifetimes (`idleTimeout`, `absoluteLifetime`, checked at read) and `harden_process()` (opt-in, never called by the library). `complete(session_id=)`, `remember_session`, `access_token_for` (30 s floor, single-flight refresh, compare-and-set write-back, `invalid_grant` re-read, entry removed on failure), `forget_session`. The receiver removes entries for `DEFAULT_TOKEN_REMOVING_EVENTS` through `rp.sessions.revoke`; `identifier-changed` is handled but not in `DEFAULT_EVENTS_REQUESTED`, and `DEFAULT_ENDING_EVENTS` is unchanged (backwards compatible). `docs/token-cache.md` is the page; keep it in step.
- The demo keeps its tokens only in that cache and gives the receiver the relying party. `scripts/configure_iya_sts.py` registers `oauthIdTokenSignedResponseAlg: RS256`.

## Embedded PEP

`pep.py` wires the `iya_pep` package. It does not vendor the engine. `iya-pep` is the optional `pep` extra. `pyproject.toml` names the lowest release that works (`iya-pep>=0.1.0`), and `requirements-pep.txt` pins the release the suite is tested with (`iya-pep==0.1.0`), by version from PyPI, never a git commit or a branch; bump the pin there. `tests/test_pep_pin.py` holds both. A `pep` section is off unless present; a non-object is `pep must be an object`; `local` is the default mode. `decide().http_status()` is 200 only for a Permit and 403 otherwise. With no section, `RelyingParty.decide` and `decide_session` return Unavailable (403, `no pep section is configured`), as Rust does. The PEP key's JWK thumbprint must differ from the `private_key_jwt` key (the one loaded from `privateKeyPem` or passed as `key=`, RSA, EC or Ed25519) and from the DPoP key; a thumbprint that cannot be computed refuses the configuration. The receiver adds `pep-policies-changed` when the PEP wants events, adds and removes subjects, adds the application subject `{"format":"opaque","id":<application>}`, and reports the stream as `requested`, `excluded`, or `down`. The Docker test stage installs the extra from the pin before pytest; a failed install fails the build, and no PEP test skips. Full guide: `docs/remote-pep.md`.

## Tests

```bash
docker build --target test .
```

The `test` stage runs `pip install -r requirements-pep.txt ".[dev,pep]"` (the pinned release; a failed install fails the build), then pytest, in `python:3.15-slim`. GitHub Actions uses that image on every push. Do not run pytest on the host. The demo image does not run the suite.

`python3 scripts/live_iya_sts.py` starts iya-sts from the latest main branch in memory mode, runs the install script in a scratch copy of this checkout (it writes the `tlsCa` chain), then builds the demo image (which carries the chain), starts it with `TLS_CA_REFRESH=0` and no CA mount, signs in, and checks two Shared Signals events on `GET /live-status`. The nightly workflow runs both halves. It does not bind port 3000 or 8081.

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/oidc.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library adds every certificate in it to the default trust store.

`scripts/configure_iya_sts.py`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`. The client secret stays out of the image. A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing `demo/generated` and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both.

The container entrypoint also refreshes the file from the provider at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. `TLS_CA_REFRESH=0` turns the refresh off. `python scripts/trust_chain.py --config demo/oidc.json` refreshes it by hand.

## Demo

`docker-compose.yml` sets `network_mode: host`. The process binds `PORT`, default 3000. `ENV PORT=3000` in the image keeps an unset value on 3000, and the health check calls `http://127.0.0.1:${PORT}/healthz`.

```sh
docker compose up --build
```

`GET /healthz` returns `ok`. `GET /` is the page. `GET /login` redirects to the provider. `GET /callback` completes the sign-in. `POST /logout` ends the local session. `GET /attribute-protected` and `/orders/<id>` are the PEP's pages. `GET /live-status` reports the sign-in (`username`, `sub`, `acr`), `pep` when a PEP is configured, and the Shared Signals events this process has accepted.

A loopback redirect follows `PORT` in the running server and in `scripts/configure_iya_sts.py`. Any other host is left as written. An explicit `--public-url` or a non-empty `PUBLIC_URL` replaces the origin and keeps the path. The running container's `PORT` wins over the shell's when the script registers the application. `pollIntervalMs` is a millisecond pause, not a port.

Open `http://127.0.0.1:$PORT` after the provider is up. Do not bind port 3000 while another demo is already using it.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
