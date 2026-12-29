#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Which servers need a session, and discovery's session with each.

A streamable-HTTP server may issue sessions: it answers `initialize` with an
`Mcp-Session-Id` and refuses a later request that lacks one, with a 400 (NOTES.md, "A
stateful MCP server refuses a request without its session"). The gateway learns that a
server is one of these only here, in discovery, and only that way: ``request`` sends
discovery's request without a session, exactly as to any other server, and on a 400
opens a session and sends it again under that. A server that does so is MARKED, read by
``marked``, for calls to follow.

The 400 is a SHOULD in the spec, so a server that refuses a sessionless request in
another way is not detected: it fails its round as any refused request does. And a 400
for another reason is taken for the same signal: mcp-github answers a badly formatted
credential with one (NOTES.md, "Driving the server by hand"), so it is then sent an
`initialize` with the same header, refused alike, and the round's status reads the 400
twice, "HTTP 400 ...; then initialize failed: HTTP 400 ...".

Discovery's session with a server is kept across rounds, so none is opened per round.
A session ends with a DELETE, queued to one daemon ender thread (off the caller's
thread), when its server leaves the roster, when its ``endpoint`` or ``auth`` changes,
when its credential rotates, when the handshake that issued it fails (``_open``), or at
shutdown (``end_all``, in parallel). A session the server already refused (4xx) or one
on a server that answered without a session is dropped with no DELETE, except that an id
refused at `notifications/initialized`, with a 4xx too, is still ended. A failed or
timed-out DELETE is logged and left to the server to expire.

Of its own accord the gateway prints, pushes and writes only a short hash of the id
(``_hash``). Two kinds of server text are searched for an id, and show its hash instead:
what an error quotes of a refused or malformed reply, or of a protocol version
`initialize` offers that the gateway does not speak; and what is logged of a request the
server sends on a call's stream, a failure to answer it included. The id is the one the
request went under or, if it went under none, the one its own reply issues; for a
server's request, the call's in the same way. It is found as sent or JSON-escaped
(``_redact_text``), but not where decoded JSON holds it as a number (``_redacted``). A
JSON-RPC error is such a quote when it answers `initialize` or a request under a
session; one that answers any other request is quoted with no id replaced.

Nothing else a server sends is searched, so it may show an id: any other session's, such
as the kept one's in the answer to a round's first `tools/list` or to a tool call; a
tool call's result; a tool's name, description or schema. Accepted, since the server has
to name its own id unprompted, and the id is no use to a reader with no route to the
server.

No network: the caller hands ``request`` the ways it dials and ends a session, and
the exception they raise, so this module imports none."""
from __future__ import annotations

import collections
import copy
import hashlib
import json
import re
import threading
import time
from collections.abc import Callable
from typing import NamedTuple

import outcomes
import protocol

#: What the spec allows in a session id: visible ASCII, 0x21 to 0x7E. Anything else
#: refuses the handshake, since the id is sent back in a header on every request. Such
#: an id is still sent back once, as issued, in the DELETE that ends it.
_SESSION_ID_RE = re.compile(r"[!-~]+")

#: Who the gateway says it is in `initialize`, which the spec requires of a client.
CLIENT_INFO = {"name": "dockade-tool-gateway", "version": protocol.SERVER_VERSION}

#: How much of a server's counter-offered version a refusal quotes, after repr.
_VERSION_SHOWN = 60

#: How much of a server's JSON-RPC error a status quotes: what the control plane keeps of
#: a whole status.
_ERROR_SHOWN = 200

#: How many objects and arrays deep a server's JSON is quoted, and what stands for
#: anything deeper. The decoder accepts nesting a recursive walk does not survive.
_QUOTED_DEPTH = 20
_TOO_DEEP = "(nested too deeply to show)"

#: How much of a failed DELETE's reason the log prints, after escaping.
_REASON_SHOWN = 200

#: The longest ``end_all`` waits for all shutdown DELETEs together, in seconds.
#: Docker's stop window is 10 s; half leaves room for in-flight requests to drain.
END_ALL_CAP = 5.0


class _Session(NamedTuple):
    """Discovery's session with one server, and what ending it needs."""

    session_id: str
    version: str
    endpoint: object
    auth: object
    auth_tag: str
    ender: Callable[[dict, dict[str, str], float | None], None]


_LOCK = threading.Lock()
_COND = threading.Condition(_LOCK)
_DRAINED = threading.Condition(_LOCK)
#: The servers known to need a session.
_MARKED: set[str] = set()
#: Discovery's session with each server.
_SESSIONS: dict[str, _Session] = {}
#: Sessions waiting for the ender thread to DELETE: (server, session, reason).
_QUEUE: collections.deque[tuple[str, _Session, str]] = collections.deque()
#: The single daemon ender thread, started on first queued end.
_ENDER: threading.Thread | None = None
#: How many items the ender thread has taken and not finished yet (0 or 1).
_ACTIVE = 0
#: True once ``end_all`` has closed the table to new sessions and queued ends.
_CLOSED = False


def marked(server: str) -> bool:
    """Whether ``server`` needs a session: it refused discovery's request without one
    with a 400, and then issued one."""
    with _LOCK:
        return server in _MARKED


def _headers(session: _Session) -> dict[str, str]:
    """The headers a request under ``session`` carries; a request under none carries
    neither."""
    return {"Mcp-Session-Id": session.session_id,
            "MCP-Protocol-Version": session.version}


def _hash(session_id: str) -> str:
    """What the gateway itself says of a session id, and shows in its place where it
    hides one (``_mask``): enough to tell two apart, nothing to send."""
    return hashlib.sha256(session_id.encode()).hexdigest()[:12]


class _Mask(NamedTuple):
    """What hides a session id in a quote: its ``_hash``, and the forms a server's text
    may hold it in. Built once per quote, since nothing bounds an id's length."""

    digest: str
    forms: tuple[str, ...]


def _mask(session_id: str | None) -> _Mask | None:
    """The mask for ``session_id``, or None for no id: an empty one is none, as None is.

    The forms are the id as JSON escapes it and as sent, which differ once it holds a
    backslash or a quote: a raw body is JSON, and an error's message may be. Escaped
    first, since the id as sent is its prefix when the id ends in a backslash."""
    if not session_id:
        return None
    return _Mask(_hash(session_id),
                 tuple(dict.fromkeys((json.dumps(session_id)[1:-1], session_id))))


def _apply(mask: _Mask | None, text: str, shown: int) -> str:
    """The first ``shown`` characters of ``text`` with every id ``mask`` hides replaced.

    Built from the left until it is long enough, so the work follows ``shown`` and the
    id's length, never the text's. Each search reaches as far as an id that STARTS
    within the room left, however far it runs on: such an id is replaced whole, and
    what a replacement pulls into view is searched before it is copied."""
    if mask is None:
        return text[:shown]
    parts: list[str] = []
    at, room = 0, shown
    while room > 0:
        found = [(start, order) for order, form in enumerate(mask.forms)
                 if (start := text.find(form, at, at + room - 1 + len(form))) >= 0]
        if not found:
            parts.append(text[at:at + room])
            break
        start, order = min(found)
        parts += text[at:start], mask.digest
        room -= start - at + len(mask.digest)
        at = start + len(mask.forms[order])
    return "".join(parts)[:shown]


def _redact_text(text: str, session_id: str | None, shown: int) -> str:
    """The first ``shown`` characters of ``text``, a server's, once ``session_id`` is
    replaced by its ``_hash``, as sent and as JSON escapes it (``_mask``). One step,
    since a cut made first can leave part of an id, and a replacement made first costs
    what the server chose to send. For quoting: taken before ``repr``, which can escape
    the id."""
    return _apply(_mask(session_id), text, shown)


def _redacted(value, session_id: str | None, shown: int, depth: int = _QUOTED_DEPTH):
    """A copy of ``value``, decoded JSON a server sent, whose text is right for its
    first ``shown`` characters, for a caller that formats it and cuts it there: every
    string, object keys included, as ``_redact_text`` gives it, and ``_TOO_DEEP`` in
    place of an object or array more than ``depth`` deep.

    Members past that point are left out. Each value visited is counted as the least it
    can print, one character or a string's length, and no member is visited once the
    count reaches ``shown``. A string is cut to ``shown`` and not to what is left of it:
    a key cut shorter could equal an earlier key and overwrite its value."""
    mask = _mask(session_id)
    left = shown

    def walk(value, depth: int):
        nonlocal left
        if isinstance(value, str):
            text = _apply(mask, value, shown)
            left -= max(1, len(text))
            return text
        left -= 1
        if not isinstance(value, (dict, list)):
            return value
        if depth == 0:
            return _TOO_DEEP
        if isinstance(value, dict):
            members = {}
            for key, item in value.items():
                if left <= 0:
                    break
                name = walk(key, depth)
                members[name] = walk(item, depth - 1)
            return members
        items = []
        for item in value:
            if left <= 0:
                break
            items.append(walk(item, depth - 1))
        return items

    return walk(value, depth)


def quoted_error(error, session_id: str | None) -> str:
    """A server's JSON-RPC ``error`` as a round's status quotes it: at most
    ``_ERROR_SHOWN`` characters, with ``session_id``, if there is one, as its hash. The
    one place such an error is quoted: every server's status goes to the control plane
    in one body, refused whole when it is too large."""
    return str(_redacted(error, session_id, _ERROR_SHOWN))[:_ERROR_SHOWN]


def _auth_of(entry: dict):
    """``entry``'s auth descriptor, with absent and null both normalized to ``{}``."""
    auth = entry.get("auth")
    return {} if auth is None else auth


def _forget(server: str) -> None:
    """Drop discovery's session with ``server`` with no DELETE. The mark stays."""
    with _LOCK:
        _SESSIONS.pop(server, None)


def _unmark(server: str) -> None:
    """The server answered as one that needs no session: no mark, no session kept,
    no DELETE."""
    with _LOCK:
        _MARKED.discard(server)
        _SESSIONS.pop(server, None)


def _end_session(server: str, session: _Session, reason: str) -> None:
    """Pop ``session`` if it is still ``server``'s current one and queue its DELETE.
    Does nothing if another caller already took it."""
    with _LOCK:
        if _SESSIONS.get(server) is not session:
            return
        _SESSIONS.pop(server)
        _enqueue_locked(server, session, reason)


def _enqueue_locked(server: str, session: _Session, reason: str) -> None:
    """Queue a DELETE for ``session`` on the ender thread. Caller holds ``_LOCK``."""
    global _ENDER
    if _CLOSED:
        return
    _QUEUE.append((server, session, reason))
    if _ENDER is None:
        ender = threading.Thread(target=_ender_loop, name="session-ender", daemon=True)
        # No thread to be had is not the caller's failure, whose own error may be on its
        # way. The item stays queued and `_ENDER` None, so the next end tries again, or
        # `end_all` sends it.
        try:
            ender.start()
        except RuntimeError:
            return
        _ENDER = ender
    _COND.notify()


def _run_end(server: str, session: _Session, reason: str,
             budget: float | None = None,
             log_state: tuple[threading.Lock, dict] | None = None) -> None:
    """Call ``session.ender`` for the remembered endpoint and auth descriptor, and
    log one line: ended, or not with the reason capped and the id only as ``_hash``.
    Never raises."""
    entry = {"server": server, "endpoint": session.endpoint, "auth": session.auth}
    sid = _hash(session.session_id)
    try:
        session.ender(entry, _headers(session), budget)
    except Exception as exc:  # noqa: BLE001 — one failed end must not stop the rest
        text = str(exc)
        if session.session_id:  # replacing "" would put the hash between every character
            text = text.replace(session.session_id, sid)
        why = outcomes.printable(text)[:_REASON_SHOWN]
        line = (f"tool-gateway: {outcomes.printable(server)}: "
                f"could not end discovery session {sid} (a hash of its id) "
                f"after {reason}: {why}; left to the server to expire")
    else:
        line = (f"tool-gateway: {outcomes.printable(server)}: "
                f"ended discovery session {sid} (a hash of its id) ({reason})")
    if log_state is not None:
        lock, state = log_state
        with lock:
            if state["logged"]:
                return
            state["logged"] = True
    print(line, flush=True)


def _ender_loop() -> None:
    """Send queued session DELETEs one at a time, off every caller's thread."""
    global _ENDER, _ACTIVE
    try:
        while True:
            with _LOCK:
                while not _QUEUE:
                    if _CLOSED:
                        return
                    _COND.wait()
                server, session, reason = _QUEUE.popleft()
                _ACTIVE += 1
            try:
                _run_end(server, session, reason)
            finally:
                with _LOCK:
                    _ACTIVE -= 1
                    if not _QUEUE and not _ACTIVE:
                        _DRAINED.notify_all()
    finally:
        with _LOCK:
            _ENDER = None
            _DRAINED.notify_all()


def _drain(timeout: float = 5.0) -> bool:
    """Wait until the ender thread has finished every queued item (for tests)."""
    deadline = time.monotonic() + timeout
    with _LOCK:
        while _QUEUE or _ACTIVE:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            _DRAINED.wait(remaining)
    return True


def retire(roster: list) -> None:
    """End sessions for servers that left ``roster`` or whose ``endpoint`` or
    ``auth`` changed.

    Receives every entry with a string ``server`` (not only those ``entry_fault``
    passes), so a rules-only change — including malformed rules — ends nothing and
    keeps the mark. A server no entry names loses its mark and has its session ended;
    one whose ``endpoint`` or ``auth`` differs has its session ended and keeps its
    mark. Never raises on a non-object entry or malformed ``endpoint``/``auth``."""
    present = {
        entry["server"]: entry
        for entry in roster
        if isinstance(entry, dict) and isinstance(entry.get("server"), str)
    }
    with _LOCK:
        for server in list(_MARKED - present.keys()):
            _MARKED.discard(server)
        for server in list(_SESSIONS):
            entry = present.get(server)
            if entry is None:
                session = _SESSIONS.pop(server)
                _enqueue_locked(server, session, "left the roster")
            else:
                session = _SESSIONS[server]
                endpoint_changed = entry.get("endpoint") != session.endpoint
                auth_changed = _auth_of(entry) != session.auth
                if endpoint_changed or auth_changed:
                    _SESSIONS.pop(server)
                    reason = ("its endpoint changed"
                              if endpoint_changed else "its auth changed")
                    _enqueue_locked(server, session, reason)


def end_all(timeout: float = END_ALL_CAP) -> None:
    """Close the session table to new sessions and DELETE every kept and queued
    session in parallel under one deadline of at most ``END_ALL_CAP`` seconds.

    An item the ender thread has already taken is its alone. Any shutdown DELETE still
    running when the deadline passes is logged as unfinished (id as ``_hash``) and
    left to the server to expire."""
    global _CLOSED
    cap = min(max(0.0, timeout), END_ALL_CAP)
    deadline = time.monotonic() + cap
    with _LOCK:
        _CLOSED = True
        items = [(server, _SESSIONS.pop(server), "shutdown")
                 for server in list(_SESSIONS)]
        items.extend(_QUEUE)
        _QUEUE.clear()
        _COND.notify_all()
    if not items:
        return
    workers = []
    for server, session, reason in items:
        log_state = (threading.Lock(), {"logged": False})
        remaining = max(0.0, deadline - time.monotonic())
        thread = threading.Thread(
            target=_run_end,
            args=(server, session, reason, remaining, log_state),
            name="session-ender-shutdown",
            daemon=True)
        thread.start()
        workers.append((thread, server, session, reason, log_state))
    for thread, server, session, reason, (lock, state) in workers:
        thread.join(timeout=max(0.0, deadline - time.monotonic()))
        if thread.is_alive():
            with lock:
                if state["logged"]:
                    continue
                state["logged"] = True
            print(f"tool-gateway: {outcomes.printable(server)}: "
                  f"ending discovery session {_hash(session.session_id)} "
                  f"(a hash of its id) ({reason}) did not finish within "
                  f"{round(cap, 1)}s; left to the server to expire",
                  flush=True)


def request(server: str, entry: dict, message: dict, sessionless, exchange, ender,
            error) -> dict:
    """The response to ``message``, sent to ``server`` the way it needs.

    ``sessionless()`` sends it without a session, as the gateway always has, and
    returns the response; ``exchange(message, headers, notification, expected_tag,
    issued=None)`` sends a message with ``headers`` added and returns the response
    (None for a ``notification``), the reply's session id, and the HMAC tag of the
    auth header it built; if ``issued`` is given and the reply carries one, it is
    called with that id once the headers are in and before the body is read. ``ender(entry, headers, budget)`` sends the DELETE that ends a session.
    Both dialers raise ``error``, whose ``status`` is the HTTP status of a refusal and
    whose ``credential_changed`` marks a dial stopped because the credential no longer
    matched ``expected_tag``. Every call of the round is under the caller's one
    deadline; ``ender`` builds its own.

    Sessionless first, every round, a marked server's too: an answer clears the mark
    and forgets the session with no DELETE. A 400 sends ``message`` under the session
    kept from an earlier round (ending it and opening another if the credential
    changed before sending), or under one opened now (``_open``). A 404 under a kept
    session (the server expired it) forgets it with no DELETE and opens another; under
    one opened this round it fails the round. Any other 4xx under a session forgets
    the session with no DELETE, not the mark. Any other failure, sessionless or not,
    leaves both as they were. At most five requests.

    A round that fails after the 400 raises an ``error`` leading with the 400, then
    what failed, with that failure's ``kind``; a JSON-RPC error answering ``message``
    under the session is such a failure, the mark left as it is (``_send``). One
    that learns the server issues no session raises the 400 itself."""
    try:
        response = sessionless()
    except error as exc:
        if exc.status != 400:
            raise
        first = exc
    else:
        _unmark(server)
        return response
    try:
        response = _under_session(server, entry, message, exchange, ender, error, first)
    except error as exc:
        if exc is first:
            raise
        raise error(f"{first}; then {exc}", kind=exc.kind) from exc
    return response


def _under_session(server: str, entry: dict, message: dict, exchange, ender, error,
                   first) -> dict:
    """``message`` under discovery's session with ``server``, opening one if none is
    kept, replacing it if its credential changed, and opening another if the kept one
    has expired."""
    with _LOCK:
        kept = _SESSIONS.get(server)
    if kept is not None:
        try:
            return _send(server, kept, message, exchange, error,
                         expected_tag=kept.auth_tag)
        except error as exc:
            if exc.credential_changed:
                _end_session(server, kept, "its credential changed")
                reopened = _open(server, entry, exchange, ender, error, first,
                                 reason="credential")
                return _send(server, reopened, message, exchange, error)
            if exc.status != 404:
                raise
        return _send(server, _open(server, entry, exchange, ender, error, first,
                                   reason="expired"),
                     message, exchange, error)
    return _send(server, _open(server, entry, exchange, ender, error, first),
                 message, exchange, error)


def _send(server: str, session: _Session, message: dict, exchange, error,
          expected_tag: str | None = None) -> dict:
    """``message`` under ``session``. A 4xx forgets the session with no DELETE: the
    server will not take it. A JSON-RPC error in the response is raised as an ``error``
    quoting it (``quoted_error``), and leaves the session as it was."""
    try:
        response, _session_id, _tag = exchange(
            message, _headers(session), False, expected_tag)
    except error as exc:
        if exc.status is not None and 400 <= exc.status < 500:
            _forget(server)
        raise
    if "error" in response:
        raise error("server returned an error: "
                    f"{quoted_error(response['error'], session.session_id)}")
    return response


def _end_failed(server: str, session: _Session, which: str) -> None:
    """Queue the DELETE of a session whose handshake failed at ``which``, a fixed phrase
    with no server text. It was never kept, so there is nothing to pop. An empty id is
    none issued: there is nothing to name in a DELETE."""
    if not session.session_id:
        return
    with _LOCK:
        _enqueue_locked(server, session, f"a failed handshake: {which}")


def _open(server: str, entry: dict, exchange, ender, error, first,
          reason: str | None = None) -> _Session:
    """A new session with ``server``: `initialize`, offering no client capabilities
    and the newest of ``protocol.PROTOCOL_VERSIONS``, then `notifications/initialized`
    under the session it issued. Kept, and the server marked, only once both pass and
    the table is still open (``_CLOSED`` is False).

    An `initialize` answered with no session id says the server needs none: it is
    unmarked with no DELETE, nothing more is sent, and the round fails with ``first``,
    the 400. Any other way the handshake fails refuses it, with the reason, the id
    hidden in it as the module docstring says, and leaves the mark as it was; an id
    `initialize` had issued by then — including on a reply whose body could not be read
    — is ended (``_end_failed``), under the offered version until the server's is
    checked."""
    def build_session(session_id: str | None, auth_tag: str) -> _Session:
        return _Session(
            session_id=session_id or "",
            version=protocol.PROTOCOL_VERSIONS[0],
            endpoint=copy.deepcopy(entry.get("endpoint")),
            auth=copy.deepcopy(_auth_of(entry)),
            auth_tag=auth_tag,
            ender=ender,
        )

    params = {"protocolVersion": protocol.PROTOCOL_VERSIONS[0], "capabilities": {},
              "clientInfo": dict(CLIENT_INFO)}
    issued_id: str | None = None

    def remember(sid: str) -> None:
        nonlocal issued_id
        issued_id = sid

    try:
        response, session_id, auth_tag = exchange(
            {"jsonrpc": "2.0", "method": "initialize", "params": params}, {}, False,
            None, remember)
    except Exception as exc:
        if issued_id:
            _end_failed(server, build_session(issued_id, ""),
                        "initialize's reply could not be read")
        if isinstance(exc, error):
            raise error(f"initialize failed: {exc}") from exc
        raise
    session = build_session(session_id, auth_tag)
    if "error" in response:
        _end_failed(server, session, "initialize answered with an error")
        raise error(f"initialize was answered with an error: "
                    f"{quoted_error(response['error'], session.session_id)}")
    if session_id is None:
        _unmark(server)
        raise first
    result = response.get("result")
    version = result.get("protocolVersion") if isinstance(result, dict) else None
    if version not in protocol.PROTOCOL_VERSIONS:
        _end_failed(server, session, "an unsupported protocol version")
        shown = _redacted(version, session.session_id, _VERSION_SHOWN)
        raise error(f"initialize offered protocol version "
                    f"{shown!r:.{_VERSION_SHOWN}}, which the gateway does not speak")
    session = session._replace(version=version)
    if not _SESSION_ID_RE.fullmatch(session_id):
        _end_failed(server, session, "an id not visible ASCII")
        raise error("initialize issued a session id that is not visible ASCII")
    try:
        exchange({"jsonrpc": "2.0", "method": "notifications/initialized"},
                 _headers(session), True, None)
    except error as exc:
        _end_failed(server, session, "notifications/initialized failed")
        raise error(f"notifications/initialized was not accepted: {exc}") from exc
    with _LOCK:
        if not _CLOSED:
            _SESSIONS[server] = session
            _MARKED.add(server)
    if reason == "expired":
        verb, tail = "re-opened", ", the last having expired"
    elif reason == "credential":
        verb, tail = "re-opened", ", replaced for a credential change"
    else:
        verb, tail = "opened", ""
    print(f"tool-gateway: {outcomes.printable(server)}: "
          f"{verb} a discovery session "
          f"{_hash(session_id)} (a hash of its id), protocol {version}{tail}",
          flush=True)
    return session
