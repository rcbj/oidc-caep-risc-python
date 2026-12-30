# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Which local sessions belong to which person and which provider session."""

import threading
import time
from collections import OrderedDict


class MemorySessionIndex:
    """One process's memory, bounded: expired sessions go first, then the oldest.

    Thread-safe: the receiver's poll thread looks sessions up while request
    threads add and remove them, and a lookup also drops expired entries, so
    every method holds one lock. A replacement index must be thread-safe too.
    """

    def __init__(self, max_sessions=100_000):
        self._sessions = OrderedDict()
        self._max = max_sessions
        self._lock = threading.RLock()

    def add(self, session):
        """Stores the session and returns the one it replaced, or None."""
        with self._lock:
            return self._add(session)

    def _add(self, session):
        local_id = session["local_id"]
        previous = dict(self._sessions[local_id]) if local_id in self._sessions else None
        if len(self._sessions) >= self._max and local_id not in self._sessions:
            now = time.time()
            for key, value in list(self._sessions.items()):
                expires = value.get("expires_at")
                if expires is not None and _stamp(expires) <= now:
                    del self._sessions[key]
            while len(self._sessions) >= self._max:
                oldest = next(iter(self._sessions), None)
                if oldest is None:
                    break
                del self._sessions[oldest]
        stored = dict(session)
        if stored.get("email"):
            stored["email"] = stored["email"].lower()
        self._sessions[local_id] = stored
        return previous

    def remove(self, local_id):
        """Forgets the session and returns it, or None when it was not indexed."""
        with self._lock:
            return self._sessions.pop(local_id, None)

    def peek(self, local_id):
        """A copy of the indexed session, or None. Nothing is removed. A replacement index may
        leave it out: an event naming only a provider session then ends that session's own."""
        with self._lock:
            found = self._sessions.get(local_id)
            return None if found is None else dict(found)

    def live(self):
        """The sessions still in force, oldest first."""
        with self._lock:
            return self._live()

    def _live(self):
        now = time.time()
        out = []
        for key, value in list(self._sessions.items()):
            expires = value.get("expires_at")
            if expires is not None and _stamp(expires) <= now:
                del self._sessions[key]
                continue
            out.append(dict(value))
        return out

    def _find(self, match):
        with self._lock:
            return self._find_held(match)

    def _find_held(self, match):
        now = time.time()
        out = []
        for key, value in list(self._sessions.items()):
            expires = value.get("expires_at")
            if expires is not None and _stamp(expires) <= now:
                del self._sessions[key]
                continue
            if match(value):
                out.append(key)
        return out

    def by_person(self, person):
        return self._find(lambda session: session.get("person") == person)

    def by_email(self, email):
        wanted = email.lower()
        return self._find(lambda session: session.get("email") == wanted)

    def by_idp_session(self, idp_session):
        return self._find(lambda session: session.get("idp_session") == idp_session)


def _stamp(value):
    if hasattr(value, "timestamp"):
        return value.timestamp()
    return float(value)


def tracked_from_login(local_id, login, expires_at=None):
    """What an OpenID Connect sign-in says about the session, for the index. The email is
    recorded only when the ID token's claims carry email_verified true, so an event naming an
    email never ends the session of someone who merely claimed it."""
    session = {"local_id": local_id, "person": login.get("subject")}
    claims = login.get("claims") if isinstance(login.get("claims"), dict) else {}
    if isinstance(login.get("email"), str) and login["email"] and claims.get("email_verified") is True:
        session["email"] = login["email"]
    if login.get("sid"):
        session["idp_session"] = login["sid"]
    if expires_at is not None:
        session["expires_at"] = expires_at
    return session
