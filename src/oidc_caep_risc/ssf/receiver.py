# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""A Shared Signals receiver: one poll stream of CAEP and RISC events (RFC 8936)."""

import inspect
import json
import math
import re
import threading
import time
from collections import OrderedDict, deque

from ..backchannel import send
from ..discovery import well_known_urls
from ..errors import OidcError
from ..pep import POLICIES_CHANGED_EVENT, application_of, stream_state, wants_events
from ..token_cache import _CAS_ATTEMPTS as CAS_ATTEMPTS
from ..token_cache import CacheContentionError, KeyUnavailableError
from .events import DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, DEFAULT_TOKEN_REMOVING_EVENTS, EVENT, subject_of
from .jws import verify_compact_jws
from .session_index import MemorySessionIndex

_POLL_METHOD = "urn:ietf:rfc:8936"
# How long a SET whose cached tokens could not be removed (a key service or a store that is
# down) is left unacknowledged, so the transmitter delivers it again: measured from the SET's
# first failure, until the whole SET is handled. Past it the SET is refused and the removal is
# retried locally. SignalsReceiver(token_removal_retry_sec=...) changes it.
TOKEN_REMOVAL_RETRY_SEC = 15 * 60


class _TokenRemovalPending(Exception):
    """Removing a SET's cached tokens failed; the SET is neither acknowledged nor reported."""


# The removals that kept failing past the bound: their SET is refused, and each is kept on a
# bounded list in this process and tried again at the start of every poll until it succeeds or
# its deadline (the absolute lifetime of what it removes) passes. A poll spends at most
# LOCAL_RETRIES_PER_POLL entries or LOCAL_RETRIES_PER_POLL_SEC seconds on it, and an entry that
# fails again goes to the back, so every entry gets its turn. Each entry carries the SET's iat
# (or the time it arrived) and removes only what was created at or before it, plus
# RETRY_CLOCK_TOLERANCE_SEC.
LOCAL_RETRIES_MAX = 10_000
LOCAL_RETRIES_PER_POLL = 100
LOCAL_RETRIES_PER_POLL_SEC = 2.0
LOCAL_RETRY_DEFAULT_SEC = 30 * 24 * 3600
# The transmitter's clock and this one can differ: a retried removal also ends what was created
# up to this long after the SET's iat. Signing a re-sign-in within it out once more is the safer
# error. SignalsReceiver(retry_clock_tolerance_sec=...) changes it.
RETRY_CLOCK_TOLERANCE_SEC = 60.0


# What _removing returns when a removal was put on the local retry list.
_QUEUED = object()


class _RemovalRefused(Exception):
    """Removing what a SET ends kept failing past the bound: the SET is refused (setErrs), and
    each removal that failed is retried locally."""


class _LocalRetries:
    """A bounded list of (event type, removal, deadline), in the order they get their turn."""

    def __init__(self, log, limit=LOCAL_RETRIES_MAX, per_poll=LOCAL_RETRIES_PER_POLL,
                 per_poll_sec=LOCAL_RETRIES_PER_POLL_SEC):
        self._items = deque()
        self._log = log
        self._limit = limit
        self._per_poll = per_poll
        self._per_poll_sec = per_poll_sec
        self._lock = threading.Lock()
        self._budget_logged = False  # logged once until a poll gets through the whole list again

    def __len__(self):
        with self._lock:
            return len(self._items)

    def add(self, event_type, remove, until):
        with self._lock:
            self._items.append((event_type, remove, until))
            self._trim()

    def _trim(self):
        while len(self._items) > self._limit:
            dropped = self._items.popleft()
            self._log.error(f"ssf: the local retry list holds {self._limit} removals; dropped the oldest, for {dropped[0]}")

    def run(self, now):
        """Gives up to per_poll entries, for up to per_poll_sec, one try each, from the front;
        an entry that fails again goes to the back. When the budget runs out with entries not
        yet tried, that is logged once, until a poll gets through the whole list again."""
        started = time.monotonic()
        with self._lock:
            waiting = len(self._items)
        tried = 0
        while tried < waiting:
            if tried >= self._per_poll or time.monotonic() - started >= self._per_poll_sec:
                if not self._budget_logged:
                    self._budget_logged = True
                    self._log.warn(
                        f"ssf: the local retry list holds {waiting} removals, more than one poll's budget "
                        f"({self._per_poll} entries or {self._per_poll_sec} s); the rest wait for the next polls"
                    )
                return
            tried += 1
            with self._lock:
                if not self._items:
                    break
                item = self._items.popleft()
            event_type, remove, until = item
            try:
                remove()
            except Exception as err:
                if now < until:
                    with self._lock:
                        self._items.append(item)
                        self._trim()
                else:
                    self._log.error(f"ssf: a local retry of a removal for {event_type} reached its deadline and was dropped ({type(err).__name__})")
        self._budget_logged = False


class _FailureWindows:
    """jti -> when removing what its SET ends first failed, kept until the whole SET is handled.
    At most LOCAL_RETRIES_MAX, the oldest evicted first; a jti evicted from it that fails again
    is treated as past the bound. Also holds, per jti and event type, the entries a
    revocation could not read when its listings were first read (listed()) and the owners of
    a session the event names (owners()), dropped with the jti. The poll thread only."""

    def __init__(self, limit=LOCAL_RETRIES_MAX):
        self._first = OrderedDict()
        self._evicted = OrderedDict()  # jti -> whether the loss of its listing is still to be logged
        self._listed: dict = {}
        self._owners: dict = {}
        self._limit = limit

    def first(self, jti, now):
        if jti is None:
            return float("-inf")
        if jti in self._first:
            return self._first[jti]
        if jti in self._evicted:
            return float("-inf")
        while len(self._first) >= self._limit:
            old, _when = self._first.popitem(last=False)
            self._listed.pop(old, None)
            self._owners.pop(old, None)
            self._evicted[old] = True
            while len(self._evicted) > self._limit:
                self._evicted.popitem(last=False)
        self._first[jti] = now
        return now

    def seen(self, jti):
        """When removing what the SET ends first failed, or None."""
        return None if jti is None else self._first.get(jti)

    def listed(self, jti, event_type, listed, now):
        """(the listing a retry judges, whether the jti was lost, whether that is not logged
        yet). listed is this attempt's (slot, generation) pairs, or None when a listing itself
        could not be read. The first listing that could be read is kept, a None is replaced by
        it, and a jti this process stopped tracking gets None and lost: what it listed is
        unknown, and is never taken afresh. The record of an evicted jti is itself bounded
        (LOCAL_RETRIES_MAX): after that many more evictions the jti is unknown here again, and
        a failure of it starts a fresh window and a fresh listing."""
        if self.first(jti, now) == float("-inf"):
            unlogged = bool(self._evicted.get(jti))
            if jti in self._evicted:
                self._evicted[jti] = False
            return None, True, unlogged
        held = self._listed.setdefault(jti, {})
        if held.get(event_type) is None:
            held[event_type] = None if listed is None else list(listed)
        return held[event_type], False, False

    def owners(self, jti, event_type, owners):
        """The union of the owners found for this jti and event type on every delivery, so a
        delivery after the sessions were ended still has them."""
        if jti is None:
            return list(owners)
        held = self._owners.setdefault(jti, {}).setdefault(event_type, [])
        held.extend(one for one in owners if one not in held)
        return list(held)

    def done(self, jti):
        self._first.pop(jti, None)
        self._evicted.pop(jti, None)
        self._listed.pop(jti, None)
        self._owners.pop(jti, None)


def _accepts(function, name) -> bool:
    """Whether function takes a keyword argument called name (or any, by **kwargs)."""
    try:
        parameters = inspect.signature(function).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(one.name == name or one.kind is inspect.Parameter.VAR_KEYWORD for one in parameters)


def _failed_for(now, first):
    return "longer than this process remembers" if first == float("-inf") else f"{int(now - first)} s"


def _number(value):
    """A JSON number (not a bool) as a float, or None for anything else. A number that is not
    finite (Python's json reads Infinity, -Infinity and NaN) raises ValueError."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except OverflowError:
        raise ValueError("not a finite number") from None
    if not math.isfinite(number):
        raise ValueError("not a finite number")
    return number


def _set_time(payload, arrived):
    """The earlier of the SET's iat (when it carries a number) and the time it arrived, which
    for a SET delivered again is the time of its first failure."""
    iat = payload.get("iat") if isinstance(payload, dict) else None
    if isinstance(iat, (int, float)) and not isinstance(iat, bool):
        return min(float(iat), float(arrived))
    return float(arrived)


class _Logger:
    def info(self, message):
        print(message)

    def warn(self, message):
        print(message)

    def error(self, message):
        print(message)


class SignalsReceiver:
    """Finds or creates this application's poll stream and turns events into local sessions."""

    def __init__(self, transmitter, on_end_sessions, tls=None, headers=None, events_requested=None,
                 end_on=None, session_index=None, description=None, poll_interval_ms=5000, max_events=50, log=None,
                 relying_party=None, scope="ssf.manage", on_error=None, add_subjects=True,
                 remove_tokens_on=None, token_removal_retry_sec=TOKEN_REMOVAL_RETRY_SEC,
                 retry_clock_tolerance_sec=RETRY_CLOCK_TOLERANCE_SEC):
        """relying_party: the RelyingParty whose client-credentials token (scope) authorizes every
        call to the transmitter. A DPoP-bound token goes with a DPoP proof on each call, and the
        sessions an event ends are also removed from that client's session token cache. Without
        it, headers() supplies the authorization.

        add_subjects (default True): tell the transmitter which people this application follows
        (SSF 1.0 sections 8.1.3.2 and 8.1.3.3): Add Subject when track() follows a person's
        sign-in, Remove Subject when the last one tracked for that person ends; and, when the
        relying party's PEP wants events, the application ({format: opaque, id}) at start, never
        removed. A relying party whose configuration says ssf.addSubjects: false turns it off
        too. As Rust's ReceiverOptions.add_subjects.

        remove_tokens_on (default DEFAULT_TOKEN_REMOVING_EVENTS): with relying_party, the event
        types that remove the subject's entries from rp.sessions through its store, whichever
        process signed them in: CAEP session-revoked (that provider session when the subject
        names one, else every session of the person), credential-change, token-claims-change;
        RISC sessions-revoked, account-disabled, account-purged, credential-compromise,
        identifier-changed. The count is the event's "tokens_removed"."""
        if not callable(on_end_sessions):
            raise OidcError("config", "onEndSessions is required")
        if not re.match(r"https?://", transmitter or ""):
            raise OidcError("config", "transmitter must be an http(s) URL")
        self._transmitter = transmitter.rstrip("/")
        self._on_end = on_end_sessions
        self._tls = tls or {}
        self._headers = headers
        self._rp = relying_party
        self._scope = scope
        self._events_requested = list(events_requested or DEFAULT_EVENTS_REQUESTED)
        if not isinstance(add_subjects, bool):
            raise OidcError("config", "add_subjects must be true or false")
        self._add_subjects = add_subjects and _subjects_on(relying_party)
        if _wants(relying_party) and POLICIES_CHANGED_EVENT not in self._events_requested:
            self._events_requested.append(POLICIES_CHANGED_EVENT)
        self._end_on = list(end_on or DEFAULT_ENDING_EVENTS)
        self._remove_on = list(DEFAULT_TOKEN_REMOVING_EVENTS if remove_tokens_on is None else remove_tokens_on)
        self._description = description
        self._poll_interval_ms = poll_interval_ms
        self._max_events = max_events
        self._log = log or _Logger()
        self._index = session_index or MemorySessionIndex()
        self._config = None
        self._stream = None
        self._keys = []
        self._keys_at = 0
        self._running = False
        self._ack = []
        self._errs = {}
        self._windows = _FailureWindows()
        self._set_iat = None  # the iat of the SET being handled; the poll thread only
        self._removal_retry_sec = float(token_removal_retry_sec)
        self._retry_tolerance_sec = float(retry_clock_tolerance_sec)
        self._retries = _LocalRetries(self._log)
        self._refused_removals = 0  # in the SET being handled; the poll thread only
        self._handlers = {}
        self._on_error = on_error
        self._added = set()
        # Held across a change to the index and the Add or Remove Subject it
        # causes, so a track and an untrack of the same person are applied in
        # one order: the subscription always matches the index.
        self._added_lock = threading.RLock()
        self._pep_stream = None
        if _wants(relying_party):
            self.on(POLICIES_CHANGED_EVENT, self._policy_event)
        self._lock = threading.Lock()
        self._inflight = None
        self._stop = threading.Event()
        self._thread = None
        self._health_lock = threading.Lock()
        self._health = _new_health(poll_interval_ms)

    @property
    def stream(self):
        """The stream the receiver is polling, once started."""
        return self._stream

    def health(self):
        """What the receiver can say about its poll stream, for a health endpoint. Times are
        seconds since the Unix epoch. No token, no event and no subject is ever kept here.

        running, stream_id, started_at, last_poll_at, last_success_at, last_error,
        last_error_at, consecutive_failures, polls, failed_polls, sets_accepted, sets_refused,
        sessions_ended, poll_interval_ms, and the subject calls: subjects_added and
        subjects_removed (accepted with 200, 201 or 204), subject_refusals (answered 4xx; a 403
        is expected in a race, when the person's session at the transmitter ended first),
        subject_failures (no answer, or 5xx), and last_subject_error. As Rust's ReceiverHealth.
        """
        with self._health_lock:
            out = dict(self._health)
        out["running"] = self._running
        out["stream_id"] = (self._stream or {}).get("stream_id") or ""
        out["add_subjects"] = self._add_subjects
        return out

    def _count(self, **changes):
        with self._health_lock:
            for key, value in changes.items():
                if key.startswith("add_"):
                    self._health[key[4:]] += value
                else:
                    self._health[key] = value

    def track(self, session):
        """Remembers a local session after a sign-in.

        Add Subject runs on this thread and is never retried. A refusal does not fail sign-in.
        """
        with self._added_lock:
            previous = self._index.add(session)
            try:
                if previous is not None:
                    self._subject_gone(previous)
                self._subject_added(session)
            except Exception as err:
                self._note(f"ssf: Add Subject failed: {err}")

    def untrack(self, local_id):
        """Forgets a local session, after a sign-out. Remove Subject does not fail sign-out."""
        with self._added_lock:
            gone = self._index.remove(local_id)
            if gone is None:
                return
            try:
                self._subject_gone(gone)
            except Exception as err:
                self._note(f"ssf: Remove Subject failed: {err}")

    def on(self, event_type, handler):
        """Adds a handler for one event type, or '*' for every event."""
        self._handlers.setdefault(event_type, []).append(handler)
        return self

    def _call(self, method, url, body=None):
        headers = {"accept": "application/json"}
        if self._headers:
            extra = self._headers()
            if extra:
                headers.update(extra)
        if body is not None:
            headers["content-type"] = "application/json"
        payload = None if body is None else json.dumps(body)
        if self._rp is not None:
            token = self._rp.client_credentials(self._scope)
            headers.pop("authorization", None)
            answer = self._rp.resource_request(
                method, url, token["access_token"], token.get("token_type"),
                headers=headers, body=payload, code="ssf", tls=self._tls or None,
            )
        else:
            answer = send(url, method=method, headers=headers, body=payload, tls=self._tls, code="ssf")
        parsed = None
        if answer["body"]:
            try:
                parsed = json.loads(answer["body"])
            except json.JSONDecodeError:
                parsed = answer["body"]
        return {"status": answer["status"], "json": parsed}

    def _discover(self):
        urls = well_known_urls(self._transmitter, "ssf-configuration")
        last = OidcError("ssf", f"no transmitter configuration at {' or '.join(urls)}")
        for url in urls:
            answer = self._call("GET", url)
            doc = answer["json"]
            if answer["status"] == 404 and url != urls[-1]:
                continue
            if answer["status"] != 200 or not isinstance(doc, dict) or not doc.get("configuration_endpoint") or not doc.get("jwks_uri"):
                last = OidcError("ssf", f"{url} answered {answer['status']} without a usable transmitter configuration")
                continue
            methods = doc.get("delivery_methods_supported")
            if methods and _POLL_METHOD not in methods:
                raise OidcError("ssf", "the transmitter does not offer poll delivery (RFC 8936)")
            return doc
        raise last

    def _jwks(self, force=False):
        if not force and self._keys and time.time() - self._keys_at < 3600:
            return self._keys
        answer = self._call("GET", self._config["jwks_uri"])
        keys = answer["json"].get("keys") if isinstance(answer["json"], dict) else None
        if answer["status"] != 200 or not isinstance(keys, list):
            raise OidcError("ssf", f"the transmitter's JWKS answered {answer['status']}")
        self._keys = keys
        self._keys_at = time.time()
        return keys

    def _ensure_stream(self):
        endpoint = self._config["configuration_endpoint"]
        listed = self._call("GET", endpoint)
        if listed["status"] == 200:
            raw = listed["json"]
            all_streams = raw if isinstance(raw, list) else ([raw] if raw else [])
            for stream in all_streams:
                if isinstance(stream, dict) and stream.get("delivery", {}).get("method") == _POLL_METHOD and stream.get("stream_id"):
                    return self._with_requested_events(stream, endpoint)
        elif listed["status"] != 404:
            raise OidcError("ssf", f"listing the streams at {endpoint} answered {listed['status']}: {json.dumps(listed['json'])[:300]}")
        body = {"delivery": {"method": _POLL_METHOD}, "events_requested": self._events_requested}
        if self._description:
            body["description"] = self._description
        created = self._call("POST", endpoint, body)
        stream = created["json"] if isinstance(created["json"], dict) else {}
        if created["status"] not in (200, 201) or not stream.get("stream_id"):
            raise OidcError("ssf", f"creating a stream at {endpoint} answered {created['status']}: {json.dumps(created['json'])[:300]}")
        return stream

    def start(self):
        """Finds the transmitter and the stream, then polls until stop."""
        if self._running:
            return
        try:
            self._config = self._discover()
            self._jwks(force=True)
            self._stream = self._ensure_stream()
            delivery = self._stream.get("delivery") or {}
            if not delivery.get("endpoint_url"):
                raise OidcError("ssf", "the stream has no poll endpoint_url")
        except Exception as err:
            self._count(last_error=str(err), last_error_at=time.time())
            raise
        self._count(started_at=time.time())
        self._running = True
        self._stop.clear()
        self._remember_pep_stream(self._stream)
        self._report_pep(self._pep_stream)
        # pep-policies-changed is about the application, so the application is a subject and is never removed.
        self._application_added()
        for session in self._index.live():
            self._subject_added(session)
        delivered = self._stream.get("events_delivered") or []
        self._log.info(
            f"ssf: polling stream {self._stream.get('stream_id')} at {delivery.get('endpoint_url')}, delivering {len(delivered)} event type(s)"
        )
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        """Stops polling. Acknowledgements not yet sent go out on the next start's first poll.

        Waits until the poll loop has left. A later poll_once then starts a new
        poll instead of joining the one start() already had in flight.
        """
        self._running = False
        self._report_pep(stream_state("down"))
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=20)
            if self._thread is thread:
                self._thread = None

    def _loop(self):
        while self._running:
            delay = self._poll_interval_ms / 1000
            try:
                more = self.poll_once()
                if more:
                    delay = 0
            except Exception as err:
                self._log.warn(f"ssf: poll failed: {err}")
                delay = min(self._poll_interval_ms * 4, 60_000) / 1000
            if not self._running:
                return
            if self._stop.wait(delay):
                return

    def poll_once(self):
        """One poll. A call while a poll is in flight joins it."""
        with self._lock:
            inflight = self._inflight
            if inflight is None or inflight["done"].is_set():
                done = threading.Event()
                holder = {}
                inflight = {"done": done, "holder": holder}

                def run():
                    try:
                        holder["result"] = self._poll_now()
                    except Exception as err:
                        holder["error"] = err
                    finally:
                        done.set()

                threading.Thread(target=run, daemon=True).start()
                self._inflight = inflight
        inflight["done"].wait()
        holder = inflight["holder"]
        if "error" in holder:
            self._report_pep(stream_state("down"))
            raise holder["error"]
        self._report_pep(self._pep_stream)
        return holder.get("result")

    def _poll_now(self):
        """One poll, counted in health()."""
        self._count(add_polls=1, last_poll_at=time.time())
        try:
            more = self._poll_counted()
        except Exception as err:
            self._count(add_failed_polls=1, add_consecutive_failures=1, last_error=str(err), last_error_at=time.time())
            raise
        self._count(last_success_at=time.time(), consecutive_failures=0)
        return more

    def _poll_counted(self):
        url = self._stream["delivery"]["endpoint_url"]
        ack = self._ack
        self._ack = []
        set_errs = self._errs
        self._errs = {}
        body = {"maxEvents": self._max_events, "returnImmediately": True}
        if ack:
            body["ack"] = ack
        if set_errs:
            body["setErrs"] = set_errs
        self._retries.run(time.time())
        answer = self._call("POST", url, body)
        if answer["status"] != 200:
            self._ack = list(ack) + self._ack
            self._errs.update(set_errs)
            raise OidcError("ssf", f"the poll answered {answer['status']}: {json.dumps(answer['json'])[:300]}")
        payload = answer["json"] if isinstance(answer["json"], dict) else {}
        sets = payload.get("sets") or {}
        if not isinstance(sets, dict):
            sets = {}
        for jti, token in sets.items():
            self._refused_removals = 0
            try:
                self._handle(jti, token)
                if self._refused_removals:
                    raise _RemovalRefused(
                        f"{self._refused_removals} removal(s) of the cached state it ends kept failing; retried locally")
                self._windows.done(jti)
                self._ack.append(jti)
                self._count(add_sets_accepted=1)
            except _TokenRemovalPending as err:
                # Neither acknowledged nor reported: the transmitter delivers it again.
                self._log.warn(f"ssf: SET {jti} is left unacknowledged, to be delivered again: {err}")
            except Exception as err:
                self._windows.done(jti)
                self._count(add_sets_refused=1)
                description = str(err)
                self._log.warn(f"ssf: SET {jti} refused: {description}")
                err_code = "invalid_key" if isinstance(err, OidcError) and err.code == "signature" else "invalid_request"
                self._errs[jti] = {"err": err_code, "description": description}
        return bool(payload.get("moreAvailable"))

    def _handle(self, jti, token):
        try:
            verified = verify_compact_jws(token, self._jwks())
        except OidcError as err:
            if err.code != "signature" or not re.search(r"publishes no|does not verify", err.args[0] if err.args else ""):
                raise
            verified = verify_compact_jws(token, self._jwks(force=True))
        header = verified["header"]
        payload = verified["payload"]
        if header.get("typ") is not None and str(header.get("typ")).lower() != "secevent+jwt":
            raise OidcError("validation", f"the SET's typ is {header.get('typ')}")
        if payload.get("iss") != self._config["issuer"]:
            raise OidcError("validation", f"the SET was issued by {payload.get('iss')}, not {self._config['issuer']}")
        raw_aud = self._stream.get("aud")
        want = list(raw_aud) if isinstance(raw_aud, list) else ([raw_aud] if raw_aud else [])
        got = payload.get("aud")
        aud = [str(item) for item in got] if isinstance(got, list) else ([str(got)] if got is not None else [])
        if want and not any(one in want for one in aud):
            raise OidcError("validation", f"the SET is for {', '.join(aud)}, not this stream")
        if payload.get("jti") is not None and payload.get("jti") != jti:
            raise OidcError("validation", "the SET's jti is not the one it was delivered under")
        events = payload.get("events")
        if not isinstance(events, dict) or not events:
            raise OidcError("validation", "the SET carries no events")
        try:
            iat = _number(payload.get("iat"))
        except ValueError:
            raise OidcError("validation", "the SET's iat is not a finite number") from None
        # A SET this old is past the bound however this process remembers its jti.
        self._set_iat = iat
        # Toward revocation: a retry also ends what was created up to the tolerance after it.
        arrived = self._windows.seen(jti)
        when = _set_time(payload, time.time() if arrived is None else arrived) + self._retry_tolerance_sec
        for event_type, body in events.items():
            subject = subject_of(payload.get("sub_id") if payload.get("sub_id") is not None else (body or {}).get("subject"), self._config["issuer"])
            # Read before the sessions are ended, which takes them out of the index.
            owners = self._windows.owners(jti, event_type, self._sid_owners(event_type, subject))
            sessions = self._sessions_for(event_type, subject)
            ends = event_type in self._end_on and len(sessions) > 0
            event = {
                "type": event_type,
                "payload": body or {},
                "subject": subject,
                "jti": jti,
                "sessions": sessions,
                "ended": ends,
            }
            if isinstance(payload.get("iat"), (int, float)) and not isinstance(payload.get("iat"), bool):
                event["iat"] = payload["iat"]
            if isinstance(payload.get("txn"), str):
                event["txn"] = payload["txn"]
            if ends:
                # The library's own removals come first, then the application's callback, told
                # of each session removed so far, even when a later one fails (pending or
                # refused); a callback that throws is logged and the SET is still acknowledged.
                removed = []
                try:
                    for local_id in sessions:
                        # The cached tokens go first, with the event's cut-off: a sign-in made
                        # after the event is kept, and one this process cannot read is kept and
                        # fails (pending, or past the bound a local retry). The session leaves
                        # the index only once its tokens were removed or are already gone, so
                        # the SET delivered again finds it and ends it again.
                        ended = True
                        if self._rp is not None:
                            cell = {"listed": None, "lost": False}
                            outcome = self._removing(
                                jti, event_type,
                                lambda local_id=local_id, cell=cell: self._forget_first(jti, local_id, when, cell),
                                lambda local_id=local_id, cell=cell: self._retried_forget(local_id, when, event, cell),
                            )
                            ended = outcome is not _QUEUED and bool(outcome)
                        if not ended:
                            continue
                        self._unindex(local_id)
                        removed.append(local_id)
                finally:
                    self._tell_ended(removed, event)
            if self._rp is not None and event_type in self._remove_on:
                event["tokens_removed"] = self._remove_tokens(event_type, subject, jti, when, owners)
            for handler in list(self._handlers.get(event_type, [])) + list(self._handlers.get("*", [])):
                try:
                    handler(event)
                except Exception as err:
                    self._log.error(f"ssf: a handler for {event_type} threw (SET {jti} is still acknowledged): {err}")

    def _removing(self, jti, event_type, remove, retry):
        """Runs one removal of cached tokens. A failure (a store or key service that is down)
        leaves the SET unacknowledged (_TokenRemovalPending), so it is delivered and tried again,
        until token_removal_retry_sec have passed since the SET's first failure. Past that the
        failure is logged at error level, retry (the same removal, limited to what was created
        at or before the SET) goes on the local retry list, the rest of the SET is handled, and
        the SET is refused."""
        try:
            return remove()
        except Exception as err:
            now = time.time()
            first = self._windows.first(jti, now)
            old = self._set_iat is not None and now - self._set_iat > self._removal_retry_sec
            if now - first < self._removal_retry_sec and not old:
                raise _TokenRemovalPending(
                    f"removing cached tokens for {event_type} failed ({type(err).__name__}); it is tried again"
                ) from err
            self._log.error(
                f"ssf: removing cached tokens for SET {jti} ({event_type}) has failed for {_failed_for(now, first)} "
                f"({type(err).__name__}: {err}); the SET is refused and the removal is retried locally"
            )
            self._retries.add(event_type, retry, now + self._retry_lifetime())
            self._refused_removals += 1
            return _QUEUED

    def _tell_ended(self, removed, event):
        """on_end_sessions for the sessions removed; a callback that throws is logged."""
        if not removed:
            return
        self._count(add_sessions_ended=len(removed))
        try:
            self._on_end(list(removed), event)
        except Exception as err:
            self._log.error(f"ssf: onEndSessions threw for {event['type']} (SET {event['jti']} is still acknowledged): {err}")

    def _forget_first(self, jti, local_id, when, cell):
        """The removal of an ended session's tokens, with the event's cut-off. When it fails, the
        generation of the entry (a sign-in it cannot read) is taken, at the event's first failure,
        for a local retry to judge."""
        try:
            return self._rp._forget_session_created_by(local_id, when)
        except Exception as err:
            pairs = None
            reader = getattr(getattr(self._rp, "sessions", None), "_read_slot_generation", None)
            if isinstance(err, KeyUnavailableError) and callable(reader):
                slot = self._rp.sessions.slot(local_id)
                _body, version, generation = reader(slot)
                pairs = None if version is None else [(slot, generation)]
            cell["listed"], cell["lost"], _unlogged = self._windows.listed(
                jti, ("session", local_id), pairs, time.time())
            raise

    def _retried_forget(self, local_id, when, event, cell=None):
        """A local retry of a session's removal. An entry this process cannot read is deleted
        only while it is still the sign-in taken at the first failure (its generation); a newer
        sign-in is kept and the retry ends. The session is unindexed, its Remove Subject sent and
        the callback told only when its entry was removed or is already gone."""
        try:
            done = self._rp._forget_session_created_by(local_id, when)
        except KeyUnavailableError:
            cell = cell if cell is not None else {"listed": None, "lost": True}
            if not cell.get("listed") and not cell.get("lost"):
                # The first failure had nothing to take (a store error): the first retry that
                # meets the entry it cannot read takes its generation, as a token removal does.
                _body, version, generation = self._rp.sessions._read_slot_generation(self._rp.sessions.slot(local_id))
                if version is not None:
                    cell["listed"] = [(self._rp.sessions.slot(local_id), generation)]
            taken = cell.get("listed")
            if not taken:
                raise  # nothing was taken: kept, until its deadline
            done = self._drop_unread_session(local_id, when, taken[0][0], taken[0][1])
        if done:
            self._unindex(local_id)
            self._tell_ended([local_id], event)

    def _drop_unread_session(self, local_id, when, slot, generation):
        """Deletes the entry by compare-and-set while it still holds generation. True when it
        was removed or is gone, False when a newer sign-in holds the slot."""
        cache = self._rp.sessions
        for _ in range(CAS_ATTEMPTS):
            with self._rp._session_lock(local_id):
                body, version, now = cache._read_slot_generation(slot)
                if cache.store.get(slot) is None:
                    return True
                if body is None:
                    if now != generation:
                        return False
                    if cache._cas(slot, version, None):
                        with self._rp._session_locks_guard:
                            self._rp._session_locks.pop(local_id, None)
                        return True
                    continue
            # It can be read now: the cut-off judges it.
            return self._rp._forget_session_created_by(local_id, when)
        raise CacheContentionError("the session's entry kept changing while it was being removed")

    def _unindex(self, local_id):
        """Takes an ended session out of the index, with the Remove Subject call it owes."""
        with self._added_lock:
            gone = self._index.remove(local_id)
            if gone is not None:
                try:
                    self._subject_gone(gone)
                except Exception as err:
                    self._note(f"ssf: Remove Subject failed: {err}")

    def _retry_lifetime(self):
        cache = getattr(self._rp, "sessions", None)
        absolute = getattr(cache, "_absolute", 0) or 0
        return absolute if absolute > 0 else LOCAL_RETRY_DEFAULT_SEC

    def _sid_owners(self, event_type, subject):
        """For an account-wide event naming only a provider session: the people who own its
        sessions in this receiver's index. Otherwise none."""
        if (not subject.get("idpSession") or subject.get("person") or subject.get("email")
                or event_type == EVENT["sessionRevoked"]):
            return []
        return self._owners_of(self._index.by_idp_session(subject["idpSession"]))

    def _remove_tokens(self, event_type, subject, jti=None, when=None, owners=()):
        """Removes the subject's entries from the relying party's cache, through its store."""
        cache = getattr(self._rp, "sessions", None)
        revoke = getattr(cache, "revoke", None)
        if not callable(revoke):
            return 0
        names = {
            "person": subject.get("person"), "email": subject.get("email"), "idp_session": subject.get("idpSession"),
            "session_only": event_type == EVENT["sessionRevoked"] and bool(subject.get("idpSession")),
        }
        if owners and names["idp_session"] and not names["session_only"] and not names["person"] \
                and not names["email"] and _accepts(revoke, "owners"):
            names["owners"] = list(owners)
        later = time.time() if when is None else when
        if not _accepts(revoke, "judged"):
            # An application's own revoke: the same cut-off on every attempt.
            removed = self._removing(jti, event_type, lambda: revoke(**names, created_before=later),
                                     lambda: revoke(**names, created_before=later))
            return 0 if removed is _QUEUED else (removed or 0)
        cell = {"listed": None, "lost": False}

        def attempt():
            try:
                return revoke(**names, created_before=later)
            except Exception as err:
                # What it could not read is taken when a listing is first read for the event.
                read = isinstance(err, KeyUnavailableError) and getattr(err, "listings_read", False)
                pairs = [tuple(one) for one in (getattr(err, "unreadable", None) or [])] if read else None
                cell["listed"], cell["lost"], unlogged = self._windows.listed(
                    jti, ("tokens", event_type), pairs, time.time())
                if unlogged:
                    self._log.warn(f"ssf: SET {jti} ({event_type}) is no longer tracked here; the cached "
                                   "sign-ins it could not read are kept, and its retry waits until its deadline")
                raise

        removed = self._removing(jti, event_type, attempt, lambda: self._retried_revoke(revoke, names, later, cell))
        return 0 if removed is _QUEUED else (removed or 0)

    def _retried_revoke(self, revoke, names, later, cell):
        """A local retry of a token removal: the entries it could not read that were listed when
        a listing was first read are deleted while each is still that sign-in; one not on that
        list is kept. With no listing read yet, the first retry that reads one takes it and
        judges it in the same run, unless the event's jti was lost."""
        if cell["listed"] is None:
            try:
                return revoke(**names, created_before=later)
            except KeyUnavailableError as err:
                if cell["lost"] or not getattr(err, "listings_read", False):
                    raise
                cell["listed"] = [tuple(one) for one in (getattr(err, "unreadable", None) or [])]
        return revoke(**names, created_before=later, judged=cell["listed"])

    def _sessions_for(self, event_type, subject):
        if event_type in (EVENT["verification"], EVENT["streamUpdated"]):
            return []
        # Only CAEP session-revoked is narrowed to the session a complex subject names; an
        # account-wide event (account-disabled, credential-compromise, ...) ends every session of
        # the user, and of the named session too.
        if event_type == EVENT["sessionRevoked"] and subject.get("idpSession"):
            return self._index.by_idp_session(subject["idpSession"])
        found = []
        if subject.get("person"):
            found = list(self._index.by_person(subject["person"]))
        elif subject.get("email"):
            found = list(self._index.by_email(subject["email"]))
        if subject.get("idpSession"):
            by_sid = list(self._index.by_idp_session(subject["idpSession"]))
            found += [one for one in by_sid if one not in found]
            if not subject.get("person") and not subject.get("email"):
                # An account-wide event that names only a session ends every session of the
                # people who own that session's sessions; the sid's own are what is ended when
                # no owner can be found.
                for person in self._owners_of(by_sid):
                    found += [one for one in self._index.by_person(person) if one not in found]
        return found

    def _owners_of(self, local_ids):
        """The people (person) who own these sessions; none when the index has no peek()."""
        peek = getattr(self._index, "peek", None)
        if not callable(peek):
            return []
        owners = []
        for local_id in local_ids:
            record = peek(local_id) or {}
            if record.get("person") and record["person"] not in owners:
                owners.append(record["person"])
        return owners

    def verify(self, state=None):
        """Asks the transmitter for a verification event."""
        endpoint = (self._config or {}).get("verification_endpoint")
        if not isinstance(endpoint, str):
            raise OidcError("ssf", "the transmitter publishes no verification_endpoint")
        body = {"stream_id": self._stream["stream_id"]}
        if state:
            body["state"] = state
        answer = self._call("POST", endpoint, body)
        if answer["status"] not in (200, 204):
            raise OidcError("ssf", f"verification answered {answer['status']}")

    def _with_requested_events(self, stream, endpoint):
        """PATCH a reused stream with event types it does not yet carry.

        A refusal is logged and the receiver still starts. When neither
        events_requested nor events_delivered is a list, the stream is left alone.
        """
        requested = stream.get("events_requested")
        if not isinstance(requested, list):
            requested = stream.get("events_delivered")
        if not isinstance(requested, list):
            return stream
        have = [str(item) for item in requested]
        missing = [event for event in self._events_requested if event not in have]
        if not missing:
            return stream
        body = {"stream_id": stream.get("stream_id"), "events_requested": have + missing}
        try:
            updated = self._call("PATCH", endpoint, body)
            parsed = updated["json"] if isinstance(updated["json"], dict) else None
            if updated["status"] == 200 and parsed and str(parsed.get("stream_id")) == str(stream.get("stream_id")):
                if not parsed.get("delivery") and stream.get("delivery"):
                    parsed["delivery"] = stream["delivery"]
                return parsed
            self._note(
                f"ssf: adding {', '.join(missing)} to stream {stream.get('stream_id')} answered {updated['status']}: {json.dumps(updated['json'])[:300]}"
            )
        except Exception as err:
            self._note(f"ssf: adding {', '.join(missing)} to stream {stream.get('stream_id')} failed: {err}")
        return stream

    def _policy_event(self, event):
        pep = _party_pep(self._rp)
        if pep is None or not hasattr(pep, "on_policy_event"):
            return
        payload = event.get("payload") if isinstance(event, dict) else None
        try:
            pep.on_policy_event({} if payload is None else payload)
        except Exception as err:
            self._note(f"ssf: handing pep-policies-changed to the PEP failed: {err}")

    def _remember_pep_stream(self, stream):
        if not _wants(self._rp):
            return
        delivered = _contains_policy(stream.get("events_delivered"))
        requested = _contains_policy(stream.get("events_requested"))
        carried = delivered if delivered is not None else (requested is None or requested)
        self._pep_stream = stream_state("requested" if carried else "excluded")

    def _report_pep(self, state):
        if not _wants(self._rp) or state is None:
            return
        pep = _party_pep(self._rp)
        if pep is None or not hasattr(pep, "set_event_stream"):
            return
        try:
            pep.set_event_stream(state)
        except Exception as err:
            self._note(f"ssf: reporting the PEP's stream failed: {err}")

    def _application_added(self):
        if not self._add_subjects or not _wants(self._rp):
            return
        application = application_of(_party_pep(self._rp))
        if not application:
            return
        where = self._subject_endpoint("add_subject_endpoint")
        if where is None:
            return
        subject = {"format": "opaque", "id": application}
        self._subject_call(where[0], {
            "stream_id": where[1],
            "subject": subject,
            "verified": True,
        }, f"Add Subject (opaque) for the application on stream {where[1]}")

    def _subject_added(self, session):
        if not self._add_subjects:
            return
        with self._added_lock:
            self._subject_added_held(session)

    def _subject_added_held(self, session):
        where = self._subject_endpoint("add_subject_endpoint")
        if where is None:
            return
        subject = self._subject_of_session(session)
        if subject is None:
            return
        key = json.dumps(subject, sort_keys=True, separators=(",", ":"))
        if key in self._added:
            return
        if self._subject_call(where[0], {
            "stream_id": where[1],
            "subject": subject,
            "verified": True,
        }, f"Add Subject ({subject.get('format')}) for a signed-in person on stream {where[1]}", add=True):
            self._added.add(key)

    def _subject_gone(self, session):
        if not self._add_subjects:
            return
        with self._added_lock:
            self._subject_gone_held(session)

    def _subject_gone_held(self, session):
        subject = self._subject_of_session(session)
        if subject is None:
            return
        key = json.dumps(subject, sort_keys=True, separators=(",", ":"))
        if key not in self._added:
            return
        for other in self._index.live():
            still = self._subject_of_session(other)
            if still is not None and json.dumps(still, sort_keys=True, separators=(",", ":")) == key:
                return
        where = self._subject_endpoint("remove_subject_endpoint")
        if where is None:
            return
        self._added.discard(key)
        self._subject_call(where[0], {
            "stream_id": where[1],
            "subject": subject,
        }, f"Remove Subject ({subject.get('format')}) for a signed-out person on stream {where[1]}", add=False)

    def _subject_endpoint(self, name):
        """The endpoint and the stream id, while the receiver runs and both are known."""
        if not self._running or not isinstance(self._config, dict) or not isinstance(self._stream, dict):
            return None
        endpoint = self._config.get(name)
        stream_id = self._stream.get("stream_id")
        if not isinstance(endpoint, str) or not endpoint or not stream_id:
            return None
        return (endpoint, str(stream_id))

    def _subject_of_session(self, session):
        """iss_sub with the transmitter's issuer when the person is known, else email."""
        if not isinstance(session, dict) or not isinstance(self._config, dict):
            return None
        issuer = str(self._config.get("issuer") or "")
        person = session.get("person")
        if isinstance(person, str) and person:
            if not issuer:
                return None
            return {"format": "iss_sub", "iss": issuer, "sub": person}
        email = session.get("email")
        if isinstance(email, str) and email:
            return {"format": "email", "email": email.lower()}
        return None

    def _subject_call(self, endpoint, body, what, add=True):
        """One subject call, counted in health(). A refusal is logged and never fails sign-in.
        200, 201 and 204 succeed. The person's identifier stays out of the line."""
        try:
            answer = self._call("POST", endpoint, body)
            if answer["status"] in (200, 201, 204):
                self._count(**({"add_subjects_added": 1} if add else {"add_subjects_removed": 1}))
                return True
            line = f"ssf: {what} answered {answer['status']}: {json.dumps(answer['json'])[:300]}"
            if 400 <= answer["status"] < 500:
                self._count(add_subject_refusals=1, last_subject_error=line)
            else:
                self._count(add_subject_failures=1, last_subject_error=line)
            self._note(line)
        except Exception as err:
            line = f"ssf: {what} failed: {err}"
            self._count(add_subject_failures=1, last_subject_error=line)
            self._note(line)
        return False

    def _note(self, line):
        if self._on_error is not None:
            try:
                self._on_error(line)
            except Exception:
                pass
            return
        self._log.warn(line)


def _new_health(poll_interval_ms):
    return {
        "started_at": None,
        "last_poll_at": None,
        "last_success_at": None,
        "last_error": "",
        "last_error_at": None,
        "consecutive_failures": 0,
        "polls": 0,
        "failed_polls": 0,
        "sets_accepted": 0,
        "sets_refused": 0,
        "sessions_ended": 0,
        "poll_interval_ms": poll_interval_ms,
        "subjects_added": 0,
        "subjects_removed": 0,
        "subject_refusals": 0,
        "subject_failures": 0,
        "last_subject_error": "",
    }


def _party_pep(party):
    if party is None:
        return None
    accessor = getattr(party, "pep", None)
    if callable(accessor):
        try:
            return accessor()
        except TypeError:
            return accessor
    return accessor


def _wants(party):
    pep = _party_pep(party)
    return pep is not None and wants_events(pep)


def _contains_policy(items):
    if not isinstance(items, list):
        return None
    return any(str(item) == POLICIES_CHANGED_EVENT for item in items)


def _subjects_on(party):
    """ssf.addSubjects false turns Add Subject and Remove Subject off. The default is on."""
    if party is None:
        return True
    config = getattr(party, "config", None) or {}
    ssf = config.get("ssf") if isinstance(config, dict) else None
    if not isinstance(ssf, dict):
        return True
    return ssf.get("addSubjects") is not False
