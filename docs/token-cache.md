---
title: The session token cache
---

# The session token cache

`RelyingParty.sessions` keeps the tokens of completed sign-ins under a session identifier the application chooses (`complete(session_id=)`, `remember_session`, `session`, `access_token_for`, `forget_session`). What it keeps does not change: the access token, the refresh token, the ID token and its claims. How it keeps them is below.

## Defaults

Everything that needs nothing outside the process is on; everything that needs the application's own infrastructure is off until the application configures it.

| Feature | Default | Option |
|---|---|---|
| Entries sealed with AES-256-GCM | On for the library's own memory store, with a random key made when the client is built | `cache_key_provider=` for a store you supply |
| Slot keys hashed | On: HMAC-SHA-256 with the provider's index key, SHA-256 with no provider | — |
| Idle timeout | 24 hours (`86400000` ms) | `idleTimeout` (milliseconds), `0` turns it off |
| Absolute lifetime | 30 days (`2592000000` ms) | `absoluteLifetime` (milliseconds), `0` turns it off |
| Single-flight refresh, compare-and-set write-back | On | — |
| Removal on Shared Signals events | On once the application runs a `SignalsReceiver` with `relying_party=rp`; nothing changes without one | `remove_tokens_on=` on the receiver |
| Redaction of tokens, secrets and keys | On | — |
| DPoP | Unchanged: `auto` (used when the provider advertises it) | `dpop`: `auto`, `always`, `never` |
| Core-dump hardening | Off | `harden_process()` |

`idleTimeout` and `absoluteLifetime` are configuration keys, read from the file or the dictionary like every other setting.

## Sealed entries

Every entry the store holds is an envelope, a JSON-serializable dictionary:

```json
{"v": 1, "kid": "...", "nonce": "<12 random bytes, base64url>", "ct": "<ciphertext and tag, base64url>", "version": 3}
```

The cipher is AES-256-GCM from `cryptography` (`AESGCM`), with a fresh random nonce on every write. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) UTF-8 of `iya-token-cache/v1`, the store namespace (`oidc-caep-risc/sessions`), the hashed slot key and `kid`, so an envelope copied to another slot, another namespace or another key id does not open. The plaintext holds the entry, its `version`, `created_at` and `last_used_at`.

An entry that does not open (a wrong or retired key, a tampered envelope, a record from an older release, a plaintext record while a key is configured) is treated as no session: it is deleted, and `session()` returns `None`, so the person signs in again. It is never an exception the application has to handle.

## Key providers

A `CacheKeyProvider` has `current()` → `(kid, key)` for new writes, `by_id(kid)` → the key or `None`, and `index_key()` → the stable 32-byte HMAC key for slot keys.

- **`RandomCacheKeyProvider`** (the default for `MemorySessionTokenStore`): 32 random bytes made when the client is built, held in that object only, never exported or logged. The entries die with the process anyway.
- **`StaticCacheKeyProvider(keys={"k1": key}, current="k1", index_key=...)`**: keys from the application's configuration or secret store (32 bytes, or their base64url). For a store several processes share, or one that outlives a restart, every process needs the same keys.
- **`CallbackCacheKeyProvider(current=..., by_id=..., index_key=...)`**, or a subclass of `CacheKeyProvider`: for a KMS or a secret manager. The library takes no KMS or store SDK as a dependency; the application supplies the callables.

Rotation: add the new key, make it `current`, and keep the old one in `by_id` until its entries have expired (`absoluteLifetime`). Entries are written with `current()` and read by their own `kid`. Keep `index_key` the same across a rotation: a new index key changes every slot, and everyone signs in again.

```python
from oidc_caep_risc import RelyingParty, StaticCacheKeyProvider

keys = StaticCacheKeyProvider({"2026-12": key_bytes}, "2026-12", index_key=index_bytes)
rp = RelyingParty.from_file("oidc.json", session_store=RedisStore(), cache_key_provider=keys)
```

**A store you supply with no provider** keeps working as before, unencrypted (`{"v": 0, "version": n, "body": {...}}`), and the library logs one warning naming `cache_key_provider`. Your store must then keep the entries confidential itself.

## The store interface

`SessionTokenStore` is keyed by slot and holds records: `get(slot)`, `set(slot, record)`, `delete(slot)`, and optionally `compare_and_set(slot, expected_version, record)`, which writes `record` (or deletes, for `None`) only if the slot holds a record of `expected_version` (`None`: holds nothing), atomically, and returns whether it wrote. `MemorySessionTokenStore` implements all four. A store without `compare_and_set` gets get-check-set under a lock in the process, which is atomic within one process only: two processes refreshing the same session at once may then both write. Implement `compare_and_set` (a Redis `WATCH`/`MULTI`, a SQL `UPDATE ... WHERE version = ?`) for a shared store.

`rp.sessions` is a `SessionTokenCache` over that store: `get`, `set` and `delete` by session identifier, as before, plus `read`/`replace` (compare-and-set by version) and `revoke`.

## Hashed slot keys

The store never sees a session identifier, a subject, a provider session id or an email address. An entry's slot is `base64url(HMAC-SHA-256(index_key, session_id))`, or `base64url(SHA-256(session_id))` with no provider. The secondary indexes the cache keeps in the same store, by subject (`sub`), by provider session (`sid`) and by email, are slots `i.` + `base64url(HMAC-SHA-256(index_key, kind + "\0" + value))`, and hold only the slots of the entries they list (sealed like any entry). `.` is not in the base64url alphabet, so an index slot can never be a session's.

**Upgrading changes slot keys**: entries an earlier release wrote under the raw session identifier are never read again, so sessions in a persistent store sign in once more after the upgrade. Delete the old rows at your convenience.

## Lifetimes

Each entry carries `created_at` and `last_used_at`. Both are checked at every read: an entry unused for longer than `idleTimeout`, or older than `absoluteLifetime`, is deleted and read as no session. There are no timers. `last_used_at` is written back at most once a minute, by compare-and-set, so reads stay cheap. `remember_session` with an identifier already in use starts both lifetimes again.

## Refresh

`access_token_for` refreshes one session at a time in a process: callers that arrive during a refresh wait for it and get its result. The write-back is a compare-and-set against the entry's version as it was read:

- another process rotated the tokens first: its tokens are used;
- the session was signed out or revoked meanwhile: nothing is written back, and `access_token_for` raises `OidcError` ("the session ended while its tokens were being refreshed"). A refresh never brings back an entry that was deleted while it ran;
- the provider answers `invalid_grant` for the refresh token just sent: the store is read once more, and when another process has already rotated it, the new tokens are used; otherwise the entry is deleted (signed out).

## Shared Signals

A `SignalsReceiver` given `relying_party=rp` removes the affected entries through the store, so every process sharing it sees the removal, whichever process signed the person in:

| Event | Removes |
|---|---|
| CAEP `session-revoked` | that provider session's entries when the subject names one, else every entry of the person |
| CAEP `credential-change`, `token-claims-change` | every entry of the person (the next request signs in again) |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, `identifier-changed` | every entry of the person |

A person is matched by `sub` (an `iss_sub` subject from the transmitter's issuer) and by email. The event handed to `on()` handlers carries `tokens_removed`. `remove_tokens_on=` replaces the list (`DEFAULT_TOKEN_REMOVING_EVENTS`); `identifier-changed` is now among the events requested by default. What the receiver already did is unchanged: `on_end_sessions` is called for `end_on` events with the local sessions this process tracked.

The receiver's own `MemorySessionIndex` stays in this process's memory and keeps the identifiers it must send in Add Subject and Remove Subject, and the application's own session ids it hands to `on_end_sessions`; it is never written to a store.

## Redaction

A sign-in, an access-token view and a client-credentials token are `TokenSet`s: ordinary dictionaries (`json.dumps`, `["access_token"]`) whose `repr` and `str` replace every token with `<redacted>`. The resolved configuration's `repr` hides the client secret and every private key; key providers, the cache and the memory store print no key and no entry. No log line or error message of the library carries a token, a client secret or a key; a refresh failure's message has the refresh token taken out.

## Wiping memory

Python cannot wipe memory reliably: `bytes` and `str` are immutable, the interpreter may copy them, and they are freed when the garbage collector decides. The library keeps keys and tokens only in the objects that hold them and drops them with those objects; it cannot promise more.

`harden_process()` is the opt-in for the rest. It sets `RLIMIT_CORE` to 0 and, on Linux, `PR_SET_DUMPABLE` to 0, so a crash writes no core file holding keys or tokens (and other users' debuggers cannot attach). It changes the whole process, so the library never calls it; the application decides. It returns what it did, by name.

## Thread safety

Every method of `SessionTokenCache`, `MemorySessionTokenStore` and the key providers may be called from any number of threads at once. A store you supply is called from request threads and the receiver's poll thread together, and must make each of its methods atomic.
