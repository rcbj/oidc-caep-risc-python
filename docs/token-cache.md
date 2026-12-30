---
title: The session token cache
---

# The session token cache

`RelyingParty.sessions` keeps the tokens of completed sign-ins under a session identifier the application chooses (`complete(session_id=)`, `remember_session`, `session`, `access_token_for`, `forget_session`). What it keeps does not change: the access token, the refresh token, the ID token and its claims. How it keeps them is below.

## Defaults

Everything that needs nothing outside the process is on; everything that needs the application's own infrastructure is off until the application configures it.

| Feature | Default | Option |
|---|---|---|
| Entries sealed with AES-256-GCM | On for the library's own memory store, with a random key the store makes and keeps (every client given the same store object shares it) | `cache_key_provider=` for a store you supply |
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
{"v": 1, "kid": "...", "nonce": "<12 random bytes, base64url>", "ct": "<ciphertext and tag, base64url>", "version": 3, "generation": 7}
```

The cipher is AES-256-GCM from `cryptography` (`AESGCM`), with a fresh random nonce on every write. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) UTF-8 of `iya-token-cache/v1`, the store namespace (`oidc-caep-risc/sessions`), the hashed slot key and `kid`, so an envelope copied to another slot, another namespace or another key id does not open. The plaintext holds the entry, its `version`, `created_at` and `last_used_at`.

An entry that does not open (a tampered envelope, a malformed one, a record from an older release, a plaintext record while a key is configured) is treated as no session: it is deleted, and `session()` returns `None`, so the person signs in again. It is never an exception the application has to handle.

An entry sealed under a key id the provider does not know is a miss and is **kept**: during a rolling key rotation, a process that has not yet got the new key, or has already dropped the old one, loses nothing, and the processes that hold the key still read it. `forget_session` and a Shared Signals removal still delete it. An error the key provider itself raises (a KMS that cannot be reached) is raised to the caller and deletes nothing.

Each entry's `version` starts at a random 63-bit number and goes up by one on every write, so a compare-and-set holding the version of a sign-in that was removed and made again under the same session id fails. Each entry also carries a `generation`, drawn afresh when a sign-in is stored and kept by every later write (a touch, a re-seal under another key), in clear beside the envelope and equal to the sealed copy when present (a record without it opens), so a process that cannot open an entry can still tell whether it is the sign-in it saw before. The base64url fields are decoded strictly: the URL-safe alphabet, no padding.

## Key providers

A `CacheKeyProvider` has `current()` → `(kid, key)` for new writes, `by_id(kid)` → the key or `None`, and `index_key()` → the stable 32-byte HMAC key for slot keys.

- **`RandomCacheKeyProvider`** (the default for `MemorySessionTokenStore`): 32 random bytes the store makes the first time a client uses it (`store.key_provider()`), held in memory only, never exported or logged, so two clients given the same store object read each other's entries. The entries die with the process anyway.
- **`StaticCacheKeyProvider(keys={"k1": key}, current="k1", index_key=...)`**: keys from the application's configuration or secret store (32 bytes, or their base64url). For a store several processes share, or one that outlives a restart, every process needs the same keys.
- **`CallbackCacheKeyProvider(current=..., by_id=..., index_key=...)`**, or a subclass of `CacheKeyProvider`: for a KMS or a secret manager. The library takes no KMS or store SDK as a dependency; the application supplies the callables.

Rotation: add the new key, make it `current`, and keep the old one in `by_id` until its entries have expired (`absoluteLifetime`). Entries are written with `current()` and read by their own `kid`. Keep `index_key` the same across a rotation: a new index key changes every slot, and everyone signs in again.

```python
from oidc_caep_risc import RelyingParty, StaticCacheKeyProvider

keys = StaticCacheKeyProvider({"2026-12": key_bytes}, "2026-12", index_key=index_bytes)
rp = RelyingParty.from_file("oidc.json", session_store=RedisStore(), cache_key_provider=keys)
```

**A store you supply with no provider** keeps working as before, unencrypted (`{"v": 0, "version": n, "generation": g, "body": {...}}`), and the library logs one warning naming `cache_key_provider`, once per process. Your store must then keep the entries confidential itself.

## The store interface

`SessionTokenStore` is keyed by slot and holds records: `get(slot)`, `set(slot, record)`, `delete(slot)`, and optionally `compare_and_set(slot, expected_version, record)`, which writes `record` (or deletes, for `None`) only if the slot holds a record of `expected_version` (`None`: holds nothing), atomically, and returns whether it wrote. `MemorySessionTokenStore` implements all four. A store without `compare_and_set` gets get-check-set under a lock held per store object (every client over that store object in the process shares it), which is atomic within one process only: two processes refreshing the same session at once may then both write. Implement `compare_and_set` (a Redis `WATCH`/`MULTI`, a SQL `UPDATE ... WHERE version = ?`) for a shared store.

`rp.sessions` is a `SessionTokenCache` over that store: `get`, `set` and `delete` by session identifier, as before, plus `read`/`replace` (compare-and-set by version) and `revoke`.

## Hashed slot keys

The store never sees a session identifier, a subject, a provider session id or an email address. An entry's slot is `base64url(HMAC-SHA-256(index_key, session_id))`, or `base64url(SHA-256(session_id))` with no provider. The secondary indexes the cache keeps in the same store, by subject (`sub`), by provider session (`sid`) and by email, are slots `i.` + `base64url(HMAC-SHA-256(index_key, kind + "\0" + value))`, and hold only the slots of the entries they list (sealed like any entry). A sign-in is listed by email only when its ID token says `email_verified: true`, so an event naming an email never removes the tokens of someone who only claimed that address. An entry is listed before it is written and again after, so a revocation that runs while it is being written still finds it. `.` is not in the base64url alphabet, so an index slot can never be a session's.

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
| CAEP `credential-change`, `token-claims-change` | every entry of the person: the cached tokens only (the next request signs in again); the local session is not ended, as before |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every entry of the person |
| RISC `identifier-changed` | every entry of the person, when it is delivered. It is not requested by default |

A person is matched by `sub` (an `iss_sub` subject from the transmitter's issuer) and by email. The event handed to `on()` handlers carries `tokens_removed`. `remove_tokens_on=` replaces the list (`DEFAULT_TOKEN_REMOVING_EVENTS`). The events requested and `DEFAULT_ENDING_EVENTS` are as in earlier releases: `identifier-changed` is handled but not requested (add `EVENT["identifierChanged"]` to `events_requested` to get it), and neither it nor `credential-change` ends a session by default. Removing the cached tokens on `credential-change` and `token-claims-change` is new, and happens only for a receiver given `relying_party=`; pass `remove_tokens_on=` without them to keep the old behaviour. What the receiver already did is unchanged: `on_end_sessions` is called for `end_on` events with the local sessions this process tracked.

The receiver's own `MemorySessionIndex` stays in this process's memory and keeps the identifiers it must send in Add Subject and Remove Subject, and the application's own session ids it hands to `on_end_sessions`; it is never written to a store.


## Rolling key rotation, contention, and upgrades

- **An index record under a key this process does not hold** raises `KeyUnavailableError` (from `oidc_caep_risc.token_cache`): a look-up by person, email or provider session is never read as "nobody", and a write never overwrites a listing another process made. During a key rotation give every process every key still in use (the old ones by `kid`, the new one current) before any process writes with the new key.
- **A write that keeps losing its compare-and-set** gives up after a small bound and raises `CacheContentionError`, rather than making thousands of round trips to the store.
- **Versions** are integers below 2^52, so they stay exact in JSON, BSON and a signed 64-bit column.
- **An entry's listings** are written before the entry and again after it, on a new entry and on a replacement alike, so a failure part-way never leaves an entry that a revocation cannot find.
- **A failed token removal** (a key service or store that is down) leaves the Security Event Token unacknowledged, so the transmitter delivers it again; when it has kept failing for `TOKEN_REMOVAL_RETRY_SEC` (15 minutes) from the SET's first failure (`SignalsReceiver(token_removal_retry_sec=...)`), it is logged at error level with its `jti`, event type and cause, the SET is refused (`setErrs`), and each removal that failed is kept on a local retry list in this process. The list holds at most 10,000 removals (the oldest is dropped, and logged); each is tried again at the start of every poll until it succeeds, for up to the cache's absolute lifetime (30 days when that is off). A poll spends at most 100 entries or 2 seconds on it, and an entry that fails again goes to the back, so each gets its turn; when the budget runs out with entries still waiting, that is logged once, until a poll gets through the whole list again. A retried removal carries the SET's `iat` (or the time it arrived) and removes only entries signed in at or before it (`revoke(..., created_before=...)`), plus a clock tolerance of 60 seconds toward revocation (`SignalsReceiver(retry_clock_tolerance_sec=...)`): the transmitter's clock and this one can differ, and signing out a sign-in made within a minute of the event once more is the safer error. A later sign-in is kept. An entry whose creation time is unknown (written by an earlier release) counts as covered by any retry, so it is removed; a read never gives it a creation time. The bound is kept per `jti` for as many SETs as the list holds, and a `jti` this process stopped tracking that fails again is past it. A SET whose `iat` is more than the bound (15 minutes) ago is past it too, however its `jti` is remembered: its removal goes straight to the local retry list. This covers the removal of the sessions an event ends as well as the event's token removal.
- **A cached sign-in this process cannot read** (sealed under a key it does not hold) is kept by a token removal, which then fails, so the SET is delivered again; every removal passes the event's cut-off, the first attempt included. Past the bound, a local retry deletes, without reading them, only the entries it could not read that were listed when a listing was first read for the event (`revoke(..., judged=...)`), each while it is still the same sign-in (its generation): an entry listed later, or signed in again, is kept and is no failure. While a listing itself cannot be read the removal stays pending, and the first retry that reads one takes it and judges it in the same run. A sign-out still deletes an entry it cannot read. An application's own `revoke` must accept `created_before`; one that takes neither `judged` nor `**kwargs` keeps the earlier contract. A session-ending removal applies the event's cut-off and keeps what it cannot read; past the bound its local retry deletes such an entry only while it is still the sign-in taken at the event's first failure (its generation), and a newer sign-in is kept, not reported, and ends the retry. When the first failure had nothing to take (a store error), the first retry that meets the entry it cannot read takes its generation, unless the event is no longer tracked here.
- **The order when an event ends sessions**: the library's own removals run first, then `on_end_sessions`. A callback that throws is logged and the SET is still acknowledged. A SET that ends several sessions tells `on_end_sessions` of each one removed: when a later removal fails, the callback is told of those removed so far, and a session a local retry deals with is told of then, once: when its entry is removed or is already gone, but not when a newer sign-in is kept. An event's `tokens_removed` is 0 when its removal was put on the retry list.
- **A revocation that meets an entry under a key this process does not hold** keeps it and goes on with the rest of that pass and with the later passes (session, person, email), then raises `KeyUnavailableError` once, carrying the entries it kept, so a retry knows it is not finished.
- **A SET whose `iat` is not a finite number** (Python's `json` reads `Infinity`, `-Infinity` and `NaN`) is refused as invalid.
- **The time a retry is limited to** is the earlier of the SET's `iat` and the time its first failure was seen, not its last delivery.
- **A failed refresh.** Only an `invalid_grant` answer removes the entry, by compare-and-set on the version just read. When that read finds another process's rotated refresh token, the entry is kept and those tokens are used; when it finds nothing, nothing is removed. A network failure or a 5xx keeps the entry and raises.
- **`TokenSet` and `AuthorizationTransaction` pickle as plain dicts**, so a node on an older release loads them during a rolling deploy. An unpickled one is a plain `dict` and no longer redacts its `repr`: wrap it in `TokenSet(...)` again before it can reach a log.
- **An email is matched only when verified**: `tracked_from_login()` records a session's email for the receiver's index only when the ID token's claims carry `email_verified: true`. An application that builds its own tracked session sets the email only when it is verified.
- **An account-wide event naming one session** (a complex subject with `user` and `session`) ends every session of the user; only CAEP `session-revoked` is narrowed to the session it names. One whose subject names only a session ends every session (and removes every cached sign-in) of the people who own that session's sessions, and only the session's own when no owner is found. The owners are those of the session's cached sign-ins and those of its sessions in the receiver's session index, kept for the event while it is delivered again; they are passed to an application's own `revoke` only when it takes `owners` (or `**kwargs`).

## Redaction

A sign-in, an access-token view and a client-credentials token are `TokenSet`s, and `authorize()` returns an `AuthorizationTransaction` (a `TokenSet` whose `repr` also hides the query of `url`, which carries `state` and `nonce`), whose `state`, `nonce` and `code_verifier` are hidden: ordinary dictionaries (`json.dumps`, `["access_token"]`) whose `repr` and `str` replace every token with `<redacted>`. The resolved configuration's `repr` hides the client secret and every private key; key providers, the cache and the memory store print no key and no entry. No log line or error message of the library carries a token, a client secret or a key; a refresh failure's message has the refresh token taken out.

## Wiping memory

Python cannot wipe memory reliably: `bytes` and `str` are immutable, the interpreter may copy them, and they are freed when the garbage collector decides. The library keeps keys and tokens only in the objects that hold them and drops them with those objects; it cannot promise more.

`harden_process()` is the opt-in for the rest. It sets `RLIMIT_CORE` to 0 and, on Linux, `PR_SET_DUMPABLE` to 0, so a crash writes no core file holding keys or tokens (and other users' debuggers cannot attach). It changes the whole process, so the library never calls it; the application decides. It returns what it did, by name.

## Thread safety

Every method of `SessionTokenCache`, `MemorySessionTokenStore` and the key providers may be called from any number of threads at once. A store you supply is called from request threads and the receiver's poll thread together, and must make each of its methods atomic.
