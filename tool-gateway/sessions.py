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

Discovery's session with a server is kept across rounds, so none is opened per round,
and no session is ended here: one forgotten or replaced is left to the server to
expire. The id is never printed, pushed or written anywhere: the log carries a short
hash of it (``_hash``).

No network: the caller hands ``request`` the ways it dials and the exception they
raise, so this module imports neither."""
from __future__ import annotations

import hashlib
import re
import threading

import outcomes
import protocol

#: What the spec allows in a session id: visible ASCII, 0x21 to 0x7E. Anything else
#: refuses the handshake, since the id is sent back in a header on every request.
_SESSION_ID_RE = re.compile(r"[!-~]+")

#: Who the gateway says it is in `initialize`, which the spec requires of a client.
CLIENT_INFO = {"name": "dockade-tool-gateway", "version": protocol.SERVER_VERSION}

#: How much of a server's counter-offered version a refusal quotes, after repr.
_VERSION_SHOWN = 60

_LOCK = threading.Lock()
#: The servers known to need a session.
_MARKED: set[str] = set()
#: Discovery's session with each server: its id and the protocol version negotiated.
_SESSIONS: dict[str, tuple[str, str]] = {}


def marked(server: str) -> bool:
    """Whether ``server`` needs a session: it refused discovery's request without one
    with a 400, and then issued one."""
    with _LOCK:
        return server in _MARKED


def _headers(session: tuple[str, str]) -> dict[str, str]:
    """The headers a request under ``session`` carries; a request under none carries
    neither."""
    session_id, version = session
    return {"Mcp-Session-Id": session_id, "MCP-Protocol-Version": version}


def _hash(session_id: str) -> str:
    """What the log says of a session id: enough to tell two apart, nothing to send."""
    return hashlib.sha256(session_id.encode()).hexdigest()[:12]


def _forget(server: str) -> None:
    """Drop discovery's session with ``server``. The mark stays."""
    with _LOCK:
        _SESSIONS.pop(server, None)


def _unmark(server: str) -> None:
    """The server answered as one that needs no session: no mark, no session kept."""
    with _LOCK:
        _MARKED.discard(server)
        _SESSIONS.pop(server, None)


def request(server: str, message: dict, sessionless, exchange, error) -> dict:
    """The response to ``message``, sent to ``server`` the way it needs.

    ``sessionless()`` sends it without a session, as the gateway always has, and
    returns the response; ``exchange(message, headers, notification)`` sends a message
    with ``headers`` added and returns the response, None for a ``notification``, and
    the reply's session id. Both raise ``error``, whose ``status`` is the HTTP status
    of a refusal. Every call is under the caller's one deadline.

    Sessionless first, every round, a marked server's too: an answer clears the mark
    and forgets the session. A 400 sends ``message`` under the session kept from an
    earlier round, or under one opened now (``_open``). A 404 under a kept session
    (the server expired it) forgets it and opens another; under one opened this round
    it fails the round. Any other 4xx under a session forgets the session, not the
    mark. Any other failure, sessionless or not, leaves both as they were. At most five
    requests.

    A round that fails after the 400 raises an ``error`` leading with the 400, then
    what failed, with that failure's ``kind``; a JSON-RPC error answering ``message``
    under the session is such a failure, the mark left as it is. One that learns the
    server issues no session raises the 400 itself."""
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
        response = _under_session(server, message, exchange, error, first)
    except error as exc:
        if exc is first:
            raise
        raise error(f"{first}; then {exc}", kind=exc.kind) from exc
    if "error" in response:
        raise error(f"{first}; then server returned an error: {response['error']}")
    return response


def _under_session(server: str, message: dict, exchange, error, first) -> dict:
    """``message`` under discovery's session with ``server``, opening one if none is
    kept, and another if the kept one has expired."""
    with _LOCK:
        kept = _SESSIONS.get(server)
    if kept is not None:
        try:
            return _send(server, kept, message, exchange, error)
        except error as exc:
            if exc.status != 404:
                raise
        return _send(server, _open(server, exchange, error, first, reopened=True),
                     message, exchange, error)
    return _send(server, _open(server, exchange, error, first, reopened=False),
                 message, exchange, error)


def _send(server: str, session: tuple[str, str], message: dict, exchange,
          error) -> dict:
    """``message`` under ``session``. A 4xx forgets the session: the server will not
    take it."""
    try:
        response, _session_id = exchange(message, _headers(session), False)
    except error as exc:
        if exc.status is not None and 400 <= exc.status < 500:
            _forget(server)
        raise
    return response


def _open(server: str, exchange, error, first, reopened: bool) -> tuple[str, str]:
    """A new session with ``server``: `initialize`, offering no client capabilities
    and the newest of ``protocol.PROTOCOL_VERSIONS``, then `notifications/initialized`
    under the session it issued. Kept, and the server marked, only once both pass.

    An `initialize` answered with no session id says the server needs none: it is
    unmarked, nothing more is sent, and the round fails with ``first``, the 400. Any
    other way the handshake fails refuses it, with the reason and never the id, and
    leaves the mark as it was."""
    params = {"protocolVersion": protocol.PROTOCOL_VERSIONS[0], "capabilities": {},
              "clientInfo": dict(CLIENT_INFO)}
    try:
        response, session_id = exchange(
            {"jsonrpc": "2.0", "method": "initialize", "params": params}, {}, False)
    except error as exc:
        raise error(f"initialize failed: {exc}") from exc
    if "error" in response:
        raise error(f"initialize was answered with an error: {response['error']}")
    if session_id is None:
        _unmark(server)
        raise first
    result = response.get("result")
    version = result.get("protocolVersion") if isinstance(result, dict) else None
    if version not in protocol.PROTOCOL_VERSIONS:
        raise error(f"initialize offered protocol version "
                    f"{version!r:.{_VERSION_SHOWN}}, which the gateway does not speak")
    if not _SESSION_ID_RE.fullmatch(session_id):
        raise error("initialize issued a session id that is not visible ASCII")
    session = (session_id, version)
    try:
        exchange({"jsonrpc": "2.0", "method": "notifications/initialized"},
                 _headers(session), True)
    except error as exc:
        raise error(f"notifications/initialized was not accepted: {exc}") from exc
    with _LOCK:
        _SESSIONS[server] = session
        _MARKED.add(server)
    print(f"tool-gateway: {outcomes.printable(server)}: "
          f"{'re-opened' if reopened else 'opened'} a discovery session "
          f"{_hash(session_id)} (a hash of its id), protocol {version}"
          f"{', the last having expired' if reopened else ''}", flush=True)
    return session
