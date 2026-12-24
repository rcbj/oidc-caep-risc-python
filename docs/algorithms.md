---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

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
- **Runtime**: Python 3.11 or later. RSA, ECDSA, EdDSA, HMAC and ML-DSA are the [`cryptography`](https://pypi.org/project/cryptography/) package's, 50 or later (Apache-2.0 or BSD-3-Clause; ML-DSA with a context string and from its seed). SLH-DSA is [`pqcrypto`](https://pypi.org/project/pqcrypto/) 1.0.0 or later (Apache-2.0), because `cryptography` has no SLH-DSA.
- **Interop**: `tests/test_signature_algorithms.py` runs every vector in `tests/fixtures/sig-interop` (made by iya-sts's own signer) through the library's public verification paths, and fails if an algorithm on the library's allow-list has no passing vector. `tests/test_client_profile.py` holds the HMAC secret-length tests.

### Signed by the library

Every signature goes through `signer.Signer.sign` (`src/oidc_caep_risc/signer.py`), reached from `keys.sign_jws` and `dpop.DPoPKey.proof`. ECDSA signatures are `r || s`; RSA-PSS uses MGF1 with the same hash and a salt the hash's length; ML-DSA and SLH-DSA are pure with an empty context; a composite signs M' = Prefix || Label || 0x00 || PH(M) with both halves, the ML-DSA half with the Label as its context (draft-ietf-jose-pq-composite-sigs-07 for the five -07 names, with a DER ECDSA half and a `0x04` point in the public key; -03 for `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448`).

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `private_key_jwt` client assertion at the token endpoint and the PAR endpoint (`client_auth.apply_client_auth`) | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` (`EdDSA` on Ed25519 or Ed448) | The key's algorithm (RSA: `RS256`) | RSA of at least 2048 bits (smaller is refused; iya-sts product wants 3072); EC by the curve's OID: P-256, P-384, P-521, secp256k1 (`ES256K`; a product-mode iya-sts accepts it only where the realm lists it), every other curve refused; Ed25519, Ed448; X25519/X448 refused; ML-DSA as PKCS#8 (seed-only or seed and expanded key, RFC 9881) or an AKP JWK whose `priv` is the 32-octet seed; SLH-DSA as PKCS#8 (RFC 9909) or AKP `priv` the 64-octet FIPS 205 key; a composite as an AKP JWK whose `priv` is the ML-DSA seed followed by the traditional key (RFC 5915 `ECPrivateKey`, raw Ed25519/Ed448), or RFC 10073 PKCS#8. Loaded by `keys.load_private_key` | `tokenEndpointAuthMethod` `private_key_jwt`, `privateKey` (PEM or private JWK, `file:`, `env:` or a path) or `RelyingParty(..., key=...)`, and `privateKeyAlg`, which must fit the key and, when the provider advertises `token_endpoint_auth_signing_alg_values_supported`, be in it (checked at creation). Header `alg`, `typ` `JWT` (no `kid`); claims `iss` = `sub` = client id, `aud` = the issuer, `jti` (UUID4), `iat`, `exp` = `iat` + 60 s |
| DPoP proofs (RFC 9449) on the PAR and token endpoints and on DPoP-bound resource requests (`dpop.DPoPKey.proof`) | The same, except `EdDSA` on an Ed448 key, which is refused at load until rcbj/iya-sts#2708 (iya-sts ties DPoP EdDSA to Ed25519) | `ES256` with a P-256 key generated in memory when the client is created | As for the assertion; `jwk` in the header is the public key (AKP: `kty`, `alg`, `pub`) | `dpop` (`auto`, `always`, `never`; `auto` uses DPoP when the provider lists the key's algorithm in `dpop_signing_alg_values_supported`), `dpopKey` and `dpopAlg`. Header `typ` `dpop+jwt`, `alg`, `jwk`; claims `jti`, `htm`, `htu`, `iat`, `nonce` when the server gave one, `ath` on resource requests; `dpop_jkt` is the RFC 7638 thumbprint (AKP over `alg`, `kty`, `pub`) |

`tests/test_outbound.py` signs a DPoP proof and a client assertion with every algorithm above (and an Ed448 assertion), verifies each with the library's own verifier, signs in against the stub provider with post-quantum keys, and fails when an offered algorithm has no signing case. Run with `OUTBOUND_ARTIFACTS=<dir>`, it writes them in the input format of iya-sts's harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`); iya-sts accepts all of them (ES256K in development; in product only where the realm lists it).

Request objects (JAR) are not signed: with `par` the authorization parameters are pushed as a plain form (RFC 9126), and without it they go in the query. `client_secret_basic` and `client_secret_post` sign nothing. The optional embedded PEP (`pep` section, the `iya-pep` package) signs its own assertion and DPoP proofs with `pep.assertionKey`; that is `iya-pep`'s signing, and this library only refuses a PEP key that is the `private_key_jwt` key or the DPoP key. That comparison needs `iya_pep.jwk_thumbprint`, which in iya-pep 0.1.0 computes nothing for an AKP key, so a post-quantum `private_key_jwt` or DPoP key together with a `pep` section is refused (fail closed) until iya-pep does.

### Request size with post-quantum DPoP

A request bound with DPoP carries the access token and the proof in its headers, and post-quantum signatures make both large: about 18,200 characters when both are signed with ML-DSA-87, and about 13,500 with ML-DSA-65. This library sends such a request whole. The API or proxy that receives it must accept at least 32 KB of request headers; many stop at 8 or 16 KB by default and answer 431 (`userinfo()` then raises an `OidcError` that names the status). Until yours accepts that much, `dpopAlg` can stay classical (`ES256`, the default).

## Encryption algorithms

The library encrypts nothing. It **decrypts** what the provider encrypts to it, in `src/oidc_caep_risc/jwe.py` (`jwe.decrypt`), called from `RelyingParty._open`:

| What | Key management (`alg`) | Content encryption (`enc`) | Refused | Config |
|---|---|---|---|---|
| ID Token (token endpoint: code and refresh grants) and signed UserInfo (`application/jwt`), encrypted to this client as a nested JWT (signed, then encrypted) | `RSA-OAEP-256`; `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (Concat KDF, P-256/384/521); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct) and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem-05: `ek` header, KMAC256 KDF); HPKE Integrated `HPKE-0` to `HPKE-16` and Key Encryption `HPKE-0-KE` to `HPKE-16-KE` except `HPKE-4-KE` and `HPKE-6-KE`, which the draft removed (draft-ietf-jose-hpke-encrypt-22; X-Wing `HPKE-10`/`-11`, MLKEM768-P256 `HPKE-8`/`-9`, MLKEM1024-P384 `HPKE-12`/`-13`, ML-KEM `HPKE-14`/`-15`/`-16`, DHKEM P-256/384/521, X25519, X448) | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe`; none for Integrated HPKE | `RSA1_5`, `RSA-OAEP` (SHA-1), `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, `zip`, `crit`, AES-CBC without `allowCbcJwe`, and an encrypted token whose plaintext is not a compact JWS (an encrypted but unsigned token is refused; the inner JWS is then verified like any ID Token) | `encryptionKeys` (private JWKs; the one whose `kid` the header names is tried first, then every key that fits the `alg`), `allowCbcJwe` |

Every cryptographic failure (wrong key, altered ciphertext, tag, padding) is the one error `the JWE cannot be decrypted`. The signed inner ID Token is what the login keeps and sends as `id_token_hint`. Every HPKE suite iya-sts offers is supported; none is left out.

**Keys and registration.** `oidc-caep-risc generate-encryption-keys --out enc.jwks --alg <alg>...` (default `RSA-OAEP-256` and `ECDH-ES`) writes the private JWK Set (mode 0600) for `encryptionKeys` and prints the public JWK Set; `jwe.generate_key(alg)` and `RelyingParty.encryption_jwks()` do the same in code. Each key carries `use: enc`, its `alg` and a `kid`. Publish one key per alg (iya-sts takes the first key that fits the alg, not the `kid`; an ML-KEM or PQ HPKE key serves exactly its own alg) in the client's registered `jwks`, and register `id_token_encrypted_response_alg`/`_enc` (these cover the ID Token and the Logout Token) and `userinfo_encrypted_response_alg`/`_enc`. The ML-KEM and HPKE algs are offered and accepted at registration only when the realm has `keys.offerKemEncryption` on (default off). A registered alg with no enc gets `A256GCM` from a product iya-sts (`A128CBC-HS256` where CBC is allowed, which this client opens only with `allowCbcJwe`).

**Runtime:** RSA-OAEP, ECDH, X25519/X448, ML-KEM-768/1024, AES-GCM, ChaCha20-Poly1305, AES Key Wrap and Concat KDF are `cryptography`'s (50 or later, OpenSSL). ML-KEM-512 decapsulation is `pqcrypto`'s, from an expanded key that `pqkem.mlkem_expand` derives from the 64-octet seed (FIPS 203 KeyGen_internal; checked against the public key). KMAC256 (cSHAKE256 over a Keccak-f[1600] in `pqkem.py`, tested with the NIST SP 800-185 samples), the RFC 9180 HPKE key schedule (with draft-ietf-hpke-pq's one-stage SHAKE256 KDF) and the hybrid KEM combiners (draft-irtf-cfrg-hybrid-kems) are written here from the specifications. `tests/test_outbound_jwe.py` decrypts every vector iya-sts produced (`tests/fixtures/outbound/jwe`: 66 valid, 66 wrong-key), checks the ML-KEM KDF against the vectors' intermediate values, and fails if an `alg` or `enc` this client opens has no passing vector. The session token cache (`MemorySessionTokenStore`) holds tokens in memory unencrypted; a shared store must keep them confidential itself. TLS is the platform's: Python's `ssl` module over OpenSSL.

**Other cryptography:** PKCE `S256` (RFC 7636, `pkce.code_challenge_s256`); `state`, `nonce` and the PKCE verifier are 32 bytes from `secrets.token_bytes` (`pkce.random_token`); DPoP `ath` (SHA-256 of the access token) and `dpop_jkt` (RFC 7638 SHA-256 thumbprint of the DPoP key); replay cache of exchanged authorization codes keyed by their SHA-256 (`RelyingParty._remember_code`); `at_hash`/`c_hash` as in the table above; `state` compared in constant time.
