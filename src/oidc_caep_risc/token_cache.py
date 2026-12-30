# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Sealed session-state entries: AES-256-GCM envelopes, hashed slot keys, lifetimes, compare-and-set.

What a store holds under a slot is a record, a JSON-serializable dict:

    {"v": 1, "kid": ..., "nonce": b64url(12 bytes), "ct": b64url(ciphertext + tag), "version": n,
     "generation": g}

or, for an application-supplied store with no key provider, the unencrypted form

    {"v": 0, "version": n, "generation": g, "body": {...}}

The plaintext of an envelope is the JSON of {"version", "generation", "created_at",
"last_used_at", "entry"}. The generation is drawn afresh by every set() and kept by every
other write (a touch, a replace, a re-seal under another key), so it names one sign-in; it is
in clear beside the envelope, and must equal the sealed one when present, so a process that
cannot open the record can still tell whether it is the entry it saw before. A record written
by an earlier release has none, and one without the clear copy opens with the sealed value.
The additional authenticated data is the length-prefixed (4-byte big-endian) concatenation of
the UTF-8 of "iya-token-cache/v1", the namespace, the slot and the key id, so an envelope
moved to another slot, namespace or key id does not open. A record whose tag does not verify,
or that is not a well-formed envelope, is treated as no entry and deleted. A record sealed
under a key id the provider does not know (yet, or any longer) is a miss and is KEPT, so a
rolling key rotation across processes loses nothing; an error raised by the key provider
itself is raised to the caller and deletes nothing.

Versions are unforgeable across re-creation: an entry starts at a random generation (an
integer below 2**52, so it stays exact through JSON doubles, BSON and a signed BIGINT), and
each write adds one, so a compare-and-set holding the version of an entry that was
deleted and created again under the same key fails.

The slot is base64url(HMAC-SHA-256(index_key, id)), or base64url(SHA-256(id)) with no key
provider. A secondary index slot is "i." followed by the same over "<kind>\\0<value>"; "." is
not in the base64url alphabet, so it can never equal a session's slot.

Python cannot wipe memory reliably: bytes and str are immutable, may be copied by the
interpreter, and are freed when the garbage collector decides. Keys and tokens are therefore
kept only as long as the objects that hold them; harden_process() is the opt-in that keeps a
crash from writing them to a core file.
"""

import base64
import hashlib
import heapq
import hmac
import json
import logging
import re
import secrets
import struct
import sys
import threading
import time
import weakref
from collections import OrderedDict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD_LABEL = "iya-token-cache/v1"
DEFAULT_IDLE_TIMEOUT_MS = 24 * 60 * 60 * 1000
DEFAULT_ABSOLUTE_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000
TOUCH_INTERVAL_SEC = 60
# A compare-and-set fails only when another writer succeeded, so these loops always progress;
# the bound is for a store under heavy contention or whose compare_and_set never succeeds:
# each attempt is a round trip to the store, so after this many the write is given up loudly.
_CAS_ATTEMPTS = 64
REDACTED = "<redacted>"
SECRET_FIELDS = frozenset((
    "access_token", "refresh_token", "id_token", "client_secret", "clientSecret",
    "privateKeyPem", "dpopKeyPem", "encryptionKeys", "key", "password", "assertion",
    "code_verifier", "nonce", "state",
))

_log = logging.getLogger(__name__)
_B64U = re.compile(r"\A[A-Za-z0-9_-]*\Z")
_warned = set()
_warned_lock = threading.Lock()


def warn_once(logger, what, message):
    """Logs message at WARNING the first time what is seen in this process, and never again."""
    with _warned_lock:
        if what in _warned:
            return False
        _warned.add(what)
    logger.warning(message)
    return True


class KeyUnavailableError(RuntimeError):
    """An index record is sealed under a key id this process's provider does not know.

    Raised rather than read as empty, so a revocation never silently removes nothing and a
    write never overwrites a listing another process made (a rolling key rotation). Give the
    provider every key still in use, then retry.
    """


class CacheContentionError(RuntimeError):
    """A write lost its compare-and-set _CAS_ATTEMPTS times in a row."""


def _generation():
    """The version a new entry starts at: random, so a re-created entry never repeats one.

    Below 2**52, so it and the writes after it stay exact as JSON doubles, BSON and BIGINT."""
    return secrets.randbits(52) or 1


_store_locks = weakref.WeakKeyDictionary()
_store_locks_by_id = {}
_store_locks_guard = threading.Lock()


def _store_lock(store):
    """One lock per store object, shared by every SealedCache over it (get-check-set stores)."""
    with _store_locks_guard:
        try:
            lock = _store_locks.get(store)
            if lock is None:
                lock = threading.Lock()
                _store_locks[store] = lock
            return lock
        except TypeError:  # not weakly referenceable, or not hashable: key it by identity
            key = id(store)
            lock = _store_locks_by_id.get(key)
            if lock is None:
                lock = threading.Lock()
                _store_locks_by_id[key] = lock
                try:
                    # Dropped with the store, so the map does not grow and a later object that
                    # reuses the id gets a lock of its own.
                    weakref.finalize(store, _store_locks_by_id.pop, key, None)
                except TypeError:  # not weakly referenceable at all: one lock per id, kept
                    pass
            return lock


def _b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64u(value):
    """Strict base64url: the URL-safe alphabet only, no padding, no length that cannot decode,
    and the one encoding of its bytes (no stray bits in the last character)."""
    if not isinstance(value, str) or not _B64U.match(value) or len(value) % 4 == 1:
        raise ValueError("not base64url")
    data = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    if _b64u(data) != value:
        raise ValueError("not canonical base64url")
    return data


def _key_bytes(value, what):
    if isinstance(value, str):
        value = _unb64u(value)
    if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
        raise ValueError(f"{what} must be 32 bytes (or their base64url)")
    return bytes(value)


def _secret_name(name):
    lowered = str(name).lower().replace("_", "")
    return (name in SECRET_FIELDS or any(word in lowered for word in ("secret", "password", "privatekey"))
            or lowered.endswith(("key", "keypem", "keys")))


def redact(value):
    """A copy of value for a log line or a repr: every secret field's value is replaced."""
    if isinstance(value, dict):
        return {key: (REDACTED if _secret_name(key) and item not in (None, "") else redact(item))
                for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


class TokenSet(dict):
    """A dict of tokens (a sign-in, an access-token view) whose repr and str hide every token.

    It is an ordinary dict otherwise: json.dumps, ["access_token"] and dict(...) see everything.
    """

    def __repr__(self):
        return f"TokenSet({redact(dict(self))!r})"

    __str__ = __repr__

    def __reduce__(self):
        # Pickled as a plain dict, so a node running an older release (no TokenSet) loads it.
        return (dict, (dict(self),))


class CacheKeyProvider:
    """Where the keys of sealed entries come from.

    current() is (kid, 32-byte key) for new writes; by_id(kid) is the key of an earlier write,
    or None once it is retired; index_key() is the stable 32-byte HMAC key of slot keys, which
    must not change across a rotation (a new one changes every slot, and everyone signs in again).
    Subclass it to fetch keys from a KMS: the library takes no KMS dependency.
    """

    def current(self):
        raise NotImplementedError

    def by_id(self, kid):
        raise NotImplementedError

    def index_key(self):
        raise NotImplementedError

    def __repr__(self):
        return f"{type(self).__name__}(<keys redacted>)"

    __str__ = __repr__


class RandomCacheKeyProvider(CacheKeyProvider):
    """32 random bytes made when it is built, held only in this process's memory, never exported.

    The default for the library's own memory store. Entries die with the process anyway.
    """

    def __init__(self):
        self._kid = "mem-" + secrets.token_hex(8)
        self._key = secrets.token_bytes(32)
        self._index = secrets.token_bytes(32)

    def current(self):
        return self._kid, self._key

    def by_id(self, kid):
        return self._key if kid == self._kid else None

    def index_key(self):
        return self._index


class StaticCacheKeyProvider(CacheKeyProvider):
    """Keys the application supplies, for a store shared by processes or kept across restarts.

    keys: {kid: 32 bytes or their base64url}; current: the kid new entries are written with;
    index_key: 32 bytes (or base64url) for slot keys, kept the same across rotations. To rotate,
    add the new key, make it current, and drop the old one once its entries have expired.
    """

    def __init__(self, keys, current, index_key):
        if not isinstance(keys, dict) or not keys:
            raise ValueError("keys must be a non-empty {kid: key} mapping")
        self._keys = {str(kid): _key_bytes(key, f"the cache key {kid}") for kid, key in keys.items()}
        if current not in self._keys:
            raise ValueError("current must name one of the keys")
        self._current = current
        self._index = _key_bytes(index_key, "index_key")

    def current(self):
        return self._current, self._keys[self._current]

    def by_id(self, kid):
        return self._keys.get(kid)

    def index_key(self):
        return self._index


class CallbackCacheKeyProvider(CacheKeyProvider):
    """A provider made of callables, for a KMS or a secret manager the application talks to.

    current: () -> (kid, key); by_id: (kid) -> key or None; index_key: bytes or () -> bytes.
    """

    def __init__(self, current, by_id, index_key):
        if not callable(current) or not callable(by_id):
            raise ValueError("current and by_id must be callables")
        self._current = current
        self._by_id = by_id
        self._index = index_key

    def current(self):
        kid, key = self._current()
        return str(kid), _key_bytes(key, "the current cache key")

    def by_id(self, kid):
        key = self._by_id(kid)
        return None if key is None else _key_bytes(key, "a cache key")

    def index_key(self):
        value = self._index() if callable(self._index) else self._index
        return _key_bytes(value, "index_key")


def slot_key(provider, value):
    """The slot a value is stored under: never the value itself."""
    data = str(value).encode("utf-8")
    if provider is None:
        return _b64u(hashlib.sha256(data).digest())
    return _b64u(hmac.new(provider.index_key(), data, hashlib.sha256).digest())


def index_slot(provider, kind, value):
    return "i." + slot_key(provider, f"{kind}\0{value}")


def _aad(namespace, slot, kid):
    out = b""
    for part in (AAD_LABEL, namespace, slot, kid):
        raw = str(part).encode("utf-8")
        out += struct.pack(">I", len(raw)) + raw
    return out


def seal(provider, namespace, slot, body):
    """An envelope for body (a dict with an int "version")."""
    kid, key = provider.current()
    nonce = secrets.token_bytes(12)
    plain = json.dumps(body, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, plain, _aad(namespace, slot, kid))
    record = {"v": 1, "kid": kid, "nonce": _b64u(nonce), "ct": _b64u(ct), "version": body["version"]}
    if body.get("generation") is not None:
        record["generation"] = body["generation"]
    return record


OPENED, MISS, BROKEN = "opened", "miss", "broken"


def _open(provider, namespace, slot, record):
    """(status, body): OPENED with the body; MISS (an unknown key id: keep the record);
    BROKEN (a bad tag or a malformed envelope: the record may be deleted).

    An exception the key provider raises is not caught: it is the provider's failure, not the
    record's, and must neither delete the entry nor pass for a miss nobody hears about.
    """
    if not isinstance(record, dict):
        return BROKEN, None
    if provider is None:
        body = record.get("body")
        if record.get("v") != 0 or not isinstance(body, dict):
            return BROKEN, None
    else:
        kid = record.get("kid")
        if record.get("v") != 1 or not isinstance(kid, str):
            return BROKEN, None
        key = provider.by_id(kid)
        if key is None:
            return MISS, None
        try:
            nonce = _unb64u(record.get("nonce"))
            ct = _unb64u(record.get("ct"))
            if len(nonce) != 12:
                return BROKEN, None
            plain = AESGCM(key).decrypt(nonce, ct, _aad(namespace, slot, kid))
            body = json.loads(plain.decode("utf-8"))
        except Exception:  # an invalid tag, bad base64, bad JSON: the record is broken
            return BROKEN, None
    version = body.get("version") if isinstance(body, dict) else None
    if (not isinstance(version, int) or isinstance(version, bool) or version != record.get("version")):
        return BROKEN, None
    # A clear generation must be the sealed one; a record without the clear field opens with
    # the sealed value. A future release that adds a clear field must likewise accept a record
    # missing it, as written by this one.
    if "generation" in record and record.get("generation") != body.get("generation"):
        return BROKEN, None
    return OPENED, body


def open_record(provider, namespace, slot, record):
    """The body of a record, or None when it does not open (see _open for why)."""
    _status, body = _open(provider, namespace, slot, record)
    return body


def _record(provider, namespace, slot, body):
    if provider is None:
        record = {"v": 0, "version": body["version"], "body": body}
        if body.get("generation") is not None:
            record["generation"] = body["generation"]
        return record
    return seal(provider, namespace, slot, body)


class SealedCache:
    """Entries kept under hashed slots in a backing store, sealed when there is a key provider.

    store: get(slot) / set(slot, record) / delete(slot), and optionally
    compare_and_set(slot, expected_version, record) -> bool (expected_version None means "absent").
    Without compare_and_set, writes fall back to get-check-set under a lock held per store object
    (shared by every SealedCache over that store in this process), which is atomic within one
    process only.

    idle_timeout_ms (default 24 h) and absolute_lifetime_ms (default 30 days) are checked at
    every read; 0 turns that one off. An expired entry is deleted and read as absent.
    index(entry) -> [(kind, value), ...] names the secondary index slots an entry is listed in.
    """

    def __init__(self, store, key_provider=None, namespace="iya-token-cache", idle_timeout_ms=None,
                 absolute_lifetime_ms=None, index=None, clock=None):
        self.store = store
        self._provider = key_provider
        self._namespace = str(namespace)
        self._idle = (DEFAULT_IDLE_TIMEOUT_MS if idle_timeout_ms is None else _lifetime(idle_timeout_ms, "idleTimeout")) / 1000
        self._absolute = (DEFAULT_ABSOLUTE_LIFETIME_MS if absolute_lifetime_ms is None
                          else _lifetime(absolute_lifetime_ms, "absoluteLifetime")) / 1000
        self._index = index
        self._clock = clock or time.time
        self._store_lock = _store_lock(store)

    def __repr__(self):
        sealed = "sealed" if self._provider is not None else "unencrypted"
        return f"{type(self).__name__}({sealed}, namespace={self._namespace!r})"

    __str__ = __repr__

    @property
    def encrypted(self):
        return self._provider is not None

    def slot(self, key):
        return slot_key(self._provider, key)

    # -- the backing store, record by record ----------------------------------------------

    def _read_slot(self, slot, miss_raises=False):
        """(body, version), or (None, None) for no entry; see _read_slot_generation()."""
        body, version, _generation = self._read_slot_generation(slot, miss_raises)
        return body, version

    def _read_slot_generation(self, slot, miss_raises=False):
        """(body, version, generation), or (None, None, None) for no entry.

        A broken record is deleted. A record under an unknown key id is kept and read as
        (None, its version), so a write that means to replace it can, by compare-and-set; with
        miss_raises it raises KeyUnavailableError instead. The store is read once, so what is
        judged is what is returned.
        """
        record = self.store.get(slot)
        if record is None:
            return None, None, None
        status, body = _open(self._provider, self._namespace, slot, record)
        if status == MISS and miss_raises:
            raise KeyUnavailableError("an index record is sealed under a key this process does not hold")
        if status == MISS:
            version = record.get("version")
            generation = record.get("generation")
            return (None, (version if isinstance(version, int) and not isinstance(version, bool) else None),
                    generation if isinstance(generation, int) and not isinstance(generation, bool) else None)
        if status == BROKEN:
            self._drop_broken(slot, record)
            return None, None, None
        return body, body["version"], body.get("generation")

    def _read_index(self, islot):
        """(body, version) of an index record, or (None, None). A record under an unknown key id
        raises KeyUnavailableError: it is never read as empty, and never overwritten."""
        return self._read_slot(islot, miss_raises=True)

    def _drop_broken(self, slot, record):
        """A record that does not open is removed, unless something replaced it meanwhile."""
        version = record.get("version") if isinstance(record, dict) else None
        if isinstance(version, int) and not isinstance(version, bool):
            self._cas(slot, version, None)
        else:
            self.store.delete(slot)

    def _cas(self, slot, expected, body):
        """Writes body (None deletes) only if the slot still holds expected. True when written."""
        record = None if body is None else _record(self._provider, self._namespace, slot, body)
        cas = getattr(self.store, "compare_and_set", None)
        if callable(cas):
            return bool(cas(slot, expected, record))
        # get-check-set: atomic within this process only (documented for application stores).
        with self._store_lock:
            now = self.store.get(slot)
            have = now.get("version") if isinstance(now, dict) else None
            if (now is None) != (expected is None) or have != expected:
                return False
            if record is None:
                self.store.delete(slot)
            else:
                self.store.set(slot, record)
            return True

    # -- entries by key ---------------------------------------------------------------------

    def read(self, key, touch=True):
        """(entry, version) for a key, or (None, None). Checks the lifetimes and touches."""
        return self._checked(self.slot(key), touch)

    def _checked(self, slot, touch=True):
        body, version = self._read_slot(slot)
        if body is None:
            return None, None
        now = self._clock()
        created = float(body.get("created_at") or 0)
        used = float(body.get("last_used_at") or created)
        expires = body.get("expires_at")
        if ((self._absolute and now - created > self._absolute) or (self._idle and now - used > self._idle)
                or (expires is not None and float(expires) <= now)):
            if self._cas(slot, version, None):
                self._unlist(slot, body.get("entry"))
            return None, None
        entry = body.get("entry")
        if touch and now - used >= TOUCH_INTERVAL_SEC:
            touched = dict(body, last_used_at=now, version=version + 1)
            if self._cas(slot, version, touched):
                version += 1
        return TokenSet(entry or {}), version

    def get(self, key):
        return self.read(key)[0]

    def set(self, key, entry, expires_at=None):
        """Stores or replaces the entry; a replacement starts its lifetimes again.

        expires_at (seconds since the epoch) is a third end the entry cannot outlive.
        """
        slot = self.slot(key)
        # Listed before the write, so a removal by name that runs between the write and the
        # listing still finds it, and again after, in case a removal that ran first unlisted it.
        self._list(slot, entry)
        for _ in range(_CAS_ATTEMPTS):
            old, version = self._read_slot(slot)
            now = self._clock()
            fresh = old is None and version is None
            body = {"version": _generation() if fresh else version + 1, "generation": _generation(),
                    "created_at": now, "last_used_at": now, "entry": dict(entry)}
            if expires_at is not None:
                body["expires_at"] = float(expires_at)
            if self._cas(slot, version, body):
                self._note_expiry(slot, body)
                if old is not None:
                    self._unlist(slot, old.get("entry"), keep=set(self._names(entry)))
                self._list(slot, entry)
                return body["version"]
        raise CacheContentionError("the cache entry kept changing while it was being written")

    def _note_expiry(self, slot, body):
        """Tells a store that orders entries by end (the memory store) when this one ends."""
        noter = getattr(self.store, "note_expiry", None)
        if not callable(noter):
            return
        ends = [float(body["expires_at"])] if body.get("expires_at") is not None else []
        if self._absolute:
            ends.append(float(body["created_at"]) + self._absolute)
        noter(slot, min(ends) if ends else None)

    def now(self):
        """This cache's clock, in seconds since the epoch."""
        return self._clock()

    def entries_by(self, kind, value, strict=False):
        """The live entries listed under one index name. Stale listings are dropped.

        An entry under a key this process does not hold keeps its listing (a process that holds
        the key reads it) and is left out; with strict, once every listed entry has been read,
        KeyUnavailableError is raised carrying .found (the entries it could read) and
        .unreadable (a (slot, generation) pair for each it could not; see the module's
        docstring), so a caller that must find every entry (a revocation) acts on what it read
        and knows which entries remained when it looked."""
        out = []
        unreadable = []
        for slot in self.slots_for(kind, value):
            body, version, generation = self._read_slot_generation(slot)
            if body is None and version is not None:
                unreadable.append((slot, generation))
                continue
            entry, _version = self._checked(slot, touch=False)
            if entry is None:
                self._edit_index(index_slot(self._provider, kind, str(value)), remove=slot, name=(kind, str(value)))
            else:
                out.append(entry)
        if strict and unreadable:
            err = KeyUnavailableError(f"{len(unreadable)} listed entries are sealed under a key this process does not hold")
            err.found = out
            err.unreadable = unreadable
            raise err
        return out

    def replace(self, key, expected_version, entry):
        """Compare-and-set: writes entry only if the slot still holds expected_version."""
        slot = self.slot(key)
        old, version = self._read_slot(slot)
        if old is None or version != expected_version:
            return False
        body = dict(old, version=version + 1, entry=dict(entry), last_used_at=self._clock())
        before = set(self._names(old.get("entry")))
        after = set(self._names(entry))
        if before != after:
            # As in set(): the new names are listed before the write, so a failure after it
            # never leaves the entry unlisted, and the names it lost are unlisted after it.
            self._list(slot, entry)
        if not self._cas(slot, version, body):
            return False
        if before != after:
            self._unlist(slot, old.get("entry"), keep=after)
            self._list(slot, entry)
        return True

    def delete(self, key):
        self.delete_slot(self.slot(key))

    def delete_version(self, key, expected_version):
        """Deletes the entry only while it still holds expected_version (compare-and-set), so a
        newer write by another process survives. True when it was deleted."""
        slot = self.slot(key)
        body, version = self._read_slot(slot)
        if body is None or version != expected_version:
            return False
        if not self._cas(slot, version, None):
            return False
        self._unlist(slot, body.get("entry"))
        return True

    def delete_if_created_by(self, key, when):
        """Deletes the entry only while it was written (set) at or before when, in seconds since
        the epoch, compared to the second. True when it was removed. An entry under a key id
        this process does not hold raises KeyUnavailableError: its age cannot be judged."""
        return self.delete_slot_created_by(self.slot(key), when)

    def delete_slot_created_by(self, slot, when):
        """delete_if_created_by() for a slot."""
        for _ in range(_CAS_ATTEMPTS):
            body, version = self._read_slot(slot)
            if body is None and version is None:
                return False
            if body is None:
                raise KeyUnavailableError("an entry is sealed under a key this process does not hold")
            if int(float(body.get("created_at") or 0)) > float(when):
                return False
            if self._cas(slot, version, None):
                self._unlist(slot, body.get("entry"))
                return True
        raise CacheContentionError("the cache entry kept changing while it was being removed")

    def delete_slot(self, slot):
        """Removes whatever the slot holds, and its index listings. Absent is not an error."""
        for _ in range(_CAS_ATTEMPTS):
            body, version = self._read_slot(slot)
            if body is None and version is None:
                return False
            if self._cas(slot, version, None):
                # An entry under a key id this process does not know is deleted too: a removal
                # asked for is never kept back because it cannot be read. Its listings, which
                # cannot be read either, are dropped by the next look-up that finds them stale.
                if body is not None:
                    self._unlist(slot, body.get("entry"))
                return True
        return False

    # -- the secondary index ----------------------------------------------------------------

    def _names(self, entry):
        if self._index is None or not isinstance(entry, dict):
            return []
        return [(kind, str(value)) for kind, value in self._index(entry) if value not in (None, "")]

    def _list(self, slot, entry):
        for kind, value in self._names(entry):
            self._edit_index(index_slot(self._provider, kind, value), add=slot)

    def _unlist(self, slot, entry, keep=()):
        """Removes the slot from its listings. A listing under a key this process does not hold
        is left as it is (logged): the entry is already gone, and a look-up that finds the stale
        listing drops it. An add or a read under such a key still raises."""
        for name in self._names(entry):
            if name not in keep:
                try:
                    self._edit_index(index_slot(self._provider, *name), remove=slot, name=name)
                except KeyUnavailableError:
                    _log.warning("a stale index listing was left: it is sealed under a key this process does not hold")

    def _still_named(self, slot, name):
        """Whether the slot now holds an entry listed under name: a write that raced a removal."""
        record = self.store.get(slot)
        if record is None:
            return False
        status, body = _open(self._provider, self._namespace, slot, record)
        if status == MISS:
            return True  # an entry this process cannot read may still be named: keep the listing
        return body is not None and name in self._names(body.get("entry"))

    def _edit_index(self, islot, add=None, remove=None, name=None):
        for _ in range(_CAS_ATTEMPTS):
            body, version = self._read_index(islot)
            slots = list(body.get("slots") or []) if body else []
            if add is not None and add not in slots:
                slots.append(add)
            if remove is not None and remove in slots:
                if name is not None and self._still_named(remove, name):
                    return
                slots.remove(remove)
            # An add always rewrites the record, so a removal that raced it fails its
            # compare-and-set, looks again, and sees the entry it would have unlisted.
            if add is None and body is not None and slots == list(body.get("slots") or []):
                return
            if not slots:
                if body is None or self._cas(islot, version, None):
                    return
                continue
            now = self._clock()
            nxt = {"version": _generation() if version is None else version + 1, "created_at": now,
                   "last_used_at": now, "slots": slots}
            if self._cas(islot, version, nxt):
                return
        raise CacheContentionError("the cache index kept changing while it was being written")

    def slots_for(self, kind, value):
        """The slots listed under one index name (kind is e.g. "sub", "sid", "email")."""
        if value in (None, ""):
            return []
        body, _version = self._read_index(index_slot(self._provider, kind, str(value)))
        return list(body.get("slots") or []) if body else []

    def remove_by(self, kind, value, created_before=None):
        """Deletes every entry listed under one index name. Returns how many were removed.

        With created_before (seconds since the epoch), only the entries written at or before
        it: an entry made later (a sign-in after the event) is kept, with its listing."""
        removed = 0
        unknown = None
        for slot in self.slots_for(kind, value):
            if created_before is not None:
                # An entry under a key this process does not hold cannot be judged; the rest
                # are still removed, and KeyUnavailableError is raised once at the end.
                try:
                    done = self.delete_slot_created_by(slot, created_before)
                except KeyUnavailableError as err:
                    unknown = err
                    continue
                if done:
                    removed += 1
                elif self.store.get(slot) is None:
                    self._edit_index(index_slot(self._provider, kind, str(value)), remove=slot, name=(kind, str(value)))
                continue
            if self.delete_slot(slot):
                removed += 1
            else:
                self._edit_index(index_slot(self._provider, kind, str(value)), remove=slot, name=(kind, str(value)))
        if unknown is not None:
            raise unknown
        return removed

    def __len__(self):
        """How many entries (not index records) the store holds, when it can list its slots."""
        counter = getattr(self.store, "entry_count", None)
        if callable(counter):
            return counter()
        lister = getattr(self.store, "slots", None)
        if callable(lister):
            return sum(1 for slot in lister() if not slot.startswith("i."))
        return len(self.store)


def _lifetime(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(f"{name} must be a number of milliseconds, 0 or more (0 turns it off)")
    return float(value)


class MemoryRecordStore:
    """A backing store in this process's memory, with compare_and_set. Thread-safe.

    It carries the random key provider for the entries sealed in it (key_provider()), so every
    cache built over the same store object opens the same entries. It also keeps the order its
    entry slots were created in (slots only: hashes, no identifier, nothing decrypted), so the
    oldest entry is found in constant time (oldest_entry()), and, from note_expiry(), the time
    each entry ends, so an ended one is found in logarithmic time (expired_entry()).
    """

    def __init__(self):
        self._records = {}
        self._order = OrderedDict()
        self._ends = {}
        self._heap = []
        self._lock = threading.Lock()
        self._provider = None

    def key_provider(self):
        """This store's RandomCacheKeyProvider, made the first time it is asked for."""
        with self._lock:
            if self._provider is None:
                self._provider = RandomCacheKeyProvider()
            return self._provider

    def _put(self, slot, record):
        if record is None:
            self._records.pop(slot, None)
            self._order.pop(slot, None)
            self._ends.pop(slot, None)
            return
        if not slot.startswith("i.") and slot not in self._order:
            self._order[slot] = None
        self._records[slot] = dict(record)

    def get(self, slot):
        with self._lock:
            record = self._records.get(slot)
            return dict(record) if record is not None else None

    def set(self, slot, record):
        with self._lock:
            self._put(slot, record)

    def delete(self, slot):
        with self._lock:
            self._put(slot, None)

    def compare_and_set(self, slot, expected_version, record):
        with self._lock:
            now = self._records.get(slot)
            have = None if now is None else now.get("version")
            if (now is None) != (expected_version is None) or have != expected_version:
                return False
            self._put(slot, record)
            return True

    def slots(self):
        with self._lock:
            return list(self._records)

    def entry_count(self):
        """How many records are entries rather than index records."""
        with self._lock:
            return len(self._order)

    def oldest_entry(self):
        """The slot of the oldest entry still held (not an index record), or None."""
        with self._lock:
            return next(iter(self._order), None)

    def note_expiry(self, slot, when):
        """Records when the entry in slot ends (seconds since the epoch; None: no end): a time,
        no identifier."""
        with self._lock:
            if slot not in self._order:
                return
            if when is None:
                self._ends.pop(slot, None)
                return
            self._ends[slot] = float(when)
            heapq.heappush(self._heap, (float(when), slot))
            if len(self._heap) > 2 * len(self._ends) + 64:  # drop what replaced entries left
                self._heap = [(end, held) for held, end in self._ends.items()]
                heapq.heapify(self._heap)

    def expired_entry(self, now):
        """The slot of an entry whose noted end is at or before now, or None."""
        with self._lock:
            while self._heap:
                when, slot = self._heap[0]
                if self._ends.get(slot) != when:
                    heapq.heappop(self._heap)  # deleted or replaced since
                    continue
                return slot if when <= now else None
            return None

    def __len__(self):
        with self._lock:
            return len(self._records)

    def __repr__(self):
        return f"{type(self).__name__}({len(self)} records)"

    __str__ = __repr__


def harden_process():
    """Opt-in: keep this process's memory out of core files. Never called by the library.

    Sets RLIMIT_CORE to 0 and, on Linux, PR_SET_DUMPABLE to 0 (which also keeps other users'
    debuggers out). Returns what was done, by name. It changes the whole process, so only the
    application may decide to call it.
    """
    done = {"rlimit_core": False, "not_dumpable": False}
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        done["rlimit_core"] = True
    except Exception as err:  # not POSIX, or not permitted: report it, do not fail
        _log.debug("harden_process: RLIMIT_CORE not set: %s", type(err).__name__)
    if sys.platform.startswith("linux"):
        try:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            pr_set_dumpable = 4
            done["not_dumpable"] = libc.prctl(pr_set_dumpable, 0, 0, 0, 0) == 0
        except Exception as err:
            _log.debug("harden_process: PR_SET_DUMPABLE not set: %s", type(err).__name__)
    return done

