# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The tokens of completed sign-ins, keyed by a session identifier the application chooses.

RelyingParty.sessions is a SessionTokenCache: get/set/delete by session identifier, as
before, over a backing SessionTokenStore that holds only sealed records under hashed slots
(see token_cache.py and docs/token-cache.md).
"""

import logging

from .token_cache import (
    KeyUnavailableError,
    MemoryRecordStore,
    SealedCache,
    warn_once,
)

NAMESPACE = "oidc-caep-risc/sessions"

_log = logging.getLogger("oidc_caep_risc")


class SessionTokenStore:
    """The backing-store interface. Supply one to share entries across processes.

    It is keyed by slot (a base64url HMAC of the session identifier, or "i." and one for an
    index record) and holds records: JSON-serializable dicts with an integer "version". With a
    cache_key_provider a record is an AES-256-GCM envelope; without one it is unencrypted, so
    a shared store must then keep it confidential itself.

    compare_and_set(slot, expected_version, record) is optional: write record (None deletes)
    only if the slot holds a record of expected_version (None: holds nothing), atomically,
    returning True when written. A store without it gets get-check-set, which is atomic within
    one process only.
    """

    def get(self, slot):
        """The record, or None."""
        raise NotImplementedError

    def set(self, slot, record):
        """Stores or replaces the record."""
        raise NotImplementedError

    def delete(self, slot):
        """Removes the record. Removing an absent record is not an error."""
        raise NotImplementedError


class MemorySessionTokenStore(MemoryRecordStore, SessionTokenStore):
    """This process's memory, with compare_and_set. The default; always sealed with the random key
    the store itself carries, so every RelyingParty given the same store object shares its sessions."""


def _index_names(login):
    """The secondary index names a sign-in is listed under: its subject, provider session, and
    its email only when the ID token says the provider verified it (email_verified true), so a
    Shared Signals event naming an email never removes the tokens of someone who merely claimed it."""
    names = [("sub", login.get("subject")), ("sid", login.get("sid"))]
    email = login.get("email")
    claims = login.get("claims") if isinstance(login.get("claims"), dict) else {}
    if isinstance(email, str) and email and claims.get("email_verified") is True:
        names.append(("email", email.lower()))
    return names


class SessionTokenCache(SealedCache, SessionTokenStore):
    """Sign-ins by session identifier, over a backing store.

    get(session_id) returns the sign-in (a TokenSet, whose repr hides its tokens) or None;
    set(session_id, login); delete(session_id); read/replace for compare-and-set; remove_by
    ("sub" | "sid" | "email", value) for revocation.
    """

    def __init__(self, store=None, cache_key_provider=None, idle_timeout_ms=None, absolute_lifetime_ms=None,
                 namespace=NAMESPACE, clock=None):
        if store is None:
            store = MemorySessionTokenStore()
        if cache_key_provider is None and isinstance(store, MemoryRecordStore):
            cache_key_provider = store.key_provider()
        elif cache_key_provider is None:
            warn_once(
                _log, "oidc_caep_risc.session_cache.unencrypted",
                "oidc_caep_risc: the session store you supplied keeps tokens unencrypted; "
                "pass cache_key_provider= (a StaticCacheKeyProvider or CallbackCacheKeyProvider) to seal them"
            )
        super().__init__(store, key_provider=cache_key_provider, namespace=namespace,
                         idle_timeout_ms=idle_timeout_ms, absolute_lifetime_ms=absolute_lifetime_ms,
                         index=_index_names, clock=clock)

    def revoke(self, person=None, email=None, idp_session=None, session_only=False, created_before=None,
               owners=()):
        """Removes the entries a Shared Signals subject names; returns the count.

        With idp_session and session_only (CAEP session-revoked naming a session), only the
        entries of that provider session. Otherwise every entry of the person and of the email,
        and of the provider session when one is named. Naming only a provider session (an
        account-wide event), every entry of the people who own that session's entries, and the
        session's own when no owner is found; owners adds the people the caller knows own it.
        With created_before (seconds since the epoch), only the entries signed in at or before it.
        """
        if idp_session and session_only:
            return self.remove_by("sid", idp_session, created_before=created_before)
        passes = []
        if idp_session:
            passes.append(("sid", idp_session))
        if idp_session and not person and not email:
            # The owners are those of the session's entries here, and those the caller knows of
            # (a Shared Signals receiver passes the owners of the session in its own index).
            found = [entry.get("subject") for entry in self.entries_by("sid", idp_session) if isinstance(entry, dict)]
            for owner in [*found, *(owners or ())]:
                if owner and ("sub", str(owner)) not in passes:
                    passes.append(("sub", str(owner)))
        if person:
            passes.append(("sub", person))
        if email:
            passes.append(("email", str(email).lower()))
        # Every pass runs: an entry (or a listing) under a key this process does not hold stops
        # neither the rest of its pass nor the later ones, and KeyUnavailableError is raised once
        # at the end, so a caller retrying the revocation knows it is not finished.
        removed = 0
        unknown = None
        for kind, value in passes:
            try:
                removed += self.remove_by(kind, value, created_before=created_before)
            except KeyUnavailableError as err:
                unknown = err
        if unknown is not None:
            raise unknown
        return removed
