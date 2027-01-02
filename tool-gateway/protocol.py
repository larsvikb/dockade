#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The MCP wire, on the agent's side of the gateway.

JSON-RPC 2.0 over the streamable-HTTP transport, one POST per message. This module is
the protocol and nothing else: it takes a parsed message and the curated listing and
returns the message to send back. It opens no socket, reads no policy and dials
nothing, which is what lets the whole surface be tested without a server, a control
plane or a network.

WHAT IS SERVED TO WHOM. This module answers the handshake revisions
(``PROTOCOL_VERSIONS``): a client that opens with `initialize`, and every request that
does not ask for revision 2026-07-28. One that does is `agent_modern.py`'s, which checks
what that revision requires and hands `tools/list` and `tools/call` back to ``handle``.

STATELESS, and that is a choice with consequences worth stating. No `Mcp-Session-Id`
is issued, so there is no session table to grow, nothing to expire and nothing an
agent can hold across a restart — the transport permits this, and every question this
gateway answers is already answered from the control plane or from the last reconcile
rather than from what a particular client said earlier. A held call followed as a task does
not change that: its id is the control plane's, and good after a restart, though a finished
result is this process's to lose (`call_tasks.py`). The one thing it costs is the
server→client stream: `notifications/tools/list_changed` needs a channel this shape
does not have. In 2026-07-28 it would travel on the reply to a `subscriptions/listen`
request, which is not served. So the `listChanged` capability is advertised in NEITHER.
Advertising a capability that is never delivered is worse than a client polling.

What is deliberately absent from the served surface, because each is a way in rather
than a missing feature: no `resources/*` and no `prompts/*` (the gateway brokers tool
calls, and a resource read would be a second, unruled path to a server's data), no
`completion/*`, and no `logging/*`. Each is answered as method-not-found, which is the
honest answer — the capability list says they are not there, and a client that asks
anyway learns the same thing from the error.
"""
from __future__ import annotations

import json
from typing import NamedTuple

#: The handshake revisions this gateway will speak, newest first. Negotiation is: echo
#: what the client asked for if it is one of these, otherwise answer with the newest and
#: let the client decide whether it can live with that — which is what the spec asks a
#: server to do, and it fails in the safe direction, since a client that cannot is
#: expected to disconnect rather than proceed on an assumption.
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

#: What the agent sees this server called, and the prefix the client puts on every tool
#: (`mcp__gateway__…`). It names the SURFACE rather than the system: the client renders
#: a call as "Calling <name>", and `dockade` there claimed the whole system was being
#: invoked when what is being called is one governed door into it.
SERVER_NAME = "gateway"

#: Advertised in `serverInfo` because the spec requires the field. Nothing reads it and
#: nothing should — a client branching on a gateway version would be coupling to an
#: implementation detail of the thing whose whole job is to be substitutable.
SERVER_VERSION = "0.1.0"

# JSON-RPC's own codes. Spelled out rather than inlined: three of the four are returned
# from more than one place, and a transposed digit in an error code is the kind of bug
# that surfaces as a client behaving oddly rather than as anything failing.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

#: How much of a name a refusal quotes. The caller chose the name, up to a whole request
#: body of it, and ``repr`` can write one character as ten.
NAME_SHOWN = 200


class EncodedResult:
    """A ``CallToolResult`` paired with its pre-encoded wire bytes.

    Returned by ``execute._run`` (with ``result`` set) and ``execute._release`` (with
    ``result`` None, since nothing on that path reads the dict). ``protocol.handle``
    passes it through untouched, and ``protocol.encode`` splices ``wire`` verbatim into
    the JSON-RPC response envelope instead of re-encoding the dict, so the hash
    ``outcomes.record`` writes over ``wire`` is of bytes the agent receives by
    construction. ``lead`` holds members written ahead of ``wire``'s own, outside that
    hash: 2026-07-28's `resultType` (`agent_modern.py`). A plain class rather than a
    ``NamedTuple`` so it cannot be silently serialized as a JSON array if it ever reaches
    ``json.dumps``."""

    __slots__ = ("lead", "result", "wire")

    def __init__(self, result: dict | None, wire: bytes, lead: dict | None = None):
        self.result = result
        self.wire = wire
        self.lead = lead

    def parts(self) -> list[bytes | memoryview]:
        """The result as it goes out, in pieces that do not copy ``wire``."""
        if not self.lead:
            return [self.wire]
        lead = encode(self.lead)[:-1]
        if self.wire == b"{}":
            return [lead, b"}"]
        return [lead, b",", memoryview(self.wire)[1:]]


class Task(NamedTuple):
    """A held call as the task a client follows, from the executor to `agent_modern.py`,
    which words it on the wire. ``created`` and ``updated`` are wall-clock seconds, and
    ``result`` is the call's own once ``status`` is `completed`."""
    id: str
    status: str
    created: float
    updated: float
    message: str
    result: dict | EncodedResult | None = None


class Refusal(Exception):
    """A request about a task that gets a JSON-RPC error, with its code."""

    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.code = code


def _spliced(message: dict) -> list[bytes | memoryview] | None:
    """The pieces of ``message`` when its ``"result"`` is an ``EncodedResult``, or an
    object whose own ``"result"`` is one (a finished task), with key order and compact
    separators kept; None when there is nothing to splice."""
    result = message.get("result")
    if isinstance(result, EncodedResult):
        inner = result.parts()
    else:
        inner = _spliced(result) if isinstance(result, dict) else None
    if inner is None:
        return None
    parts: list[bytes | memoryview] = [b"{"]
    first = True
    for key, value in message.items():
        if not first:
            parts.append(b",")
        first = False
        parts.append(encode(key))
        parts.append(b":")
        parts.extend(inner if key == "result" else [encode(value)])
    parts.append(b"}")
    return parts


def encode(message: object) -> bytes:
    """The bytes a message goes out as: compact, key order kept, non-ASCII as UTF-8.

    The one serializer for the reply. ``execute._run`` encodes a result in it once
    (returning an ``EncodedResult`` whose bytes also feed ``outcomes.record`` and
    ``held.Held``), and ``app.py`` sends every response through it; when ``message``
    is a response dict whose ``result`` is an ``EncodedResult``, or a finished task
    holding one, those bytes are spliced verbatim, after any ``lead``, so the recorded
    hash is of bytes the agent received by construction. Raises ``ValueError`` on NaN or
    infinity, which JSON cannot carry, and ``UnicodeEncodeError`` on a lone surrogate,
    which UTF-8 cannot."""
    if isinstance(message, dict):
        parts = _spliced(message)
        if parts is not None:
            return b"".join(parts)
    return json.dumps(message, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def result(message_id, value: dict | EncodedResult) -> dict:
    return {"jsonrpc": "2.0", "id": message_id, "result": value}


def error(message_id, code: int, text: str, data: dict | None = None) -> dict:
    detail = {"code": code, "message": text}
    if data is not None:
        detail["data"] = data
    return {"jsonrpc": "2.0", "id": message_id, "error": detail}


def not_served(message_id, method: str) -> dict:
    return error(message_id, METHOD_NOT_FOUND, f"{method[:NAME_SHOWN]!r} is not served here")


def parse_error() -> dict:
    """The answer to a body that is not JSON at all.

    Separate from ``handle`` because there is nothing to hand it: the id lives inside
    the message that could not be parsed, so the reply carries a null one. This is the
    one response whose id is null by necessity rather than by choice."""
    return error(None, PARSE_ERROR, "request body is not valid JSON")


def negotiate(requested: object) -> str:
    """The protocol revision to answer `initialize` with."""
    return requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]


def malformed(message: object) -> dict | None:
    """The refusal of a message that is not JSON-RPC, or None if it is. Asked first in
    either revision, and answered inside a 200 in both: the gateway's choice."""
    if isinstance(message, list):
        # Batching was removed in the 2025-06-18 revision, and supporting it would mean
        # deciding what a partial failure inside a batch means for a surface where one
        # member can be a governed side effect. Refused rather than unpacked.
        return error(None, INVALID_REQUEST, "JSON-RPC batches are not accepted")
    if not isinstance(message, dict):
        return error(None, INVALID_REQUEST, "a JSON-RPC message is an object")

    if "id" in message:
        # Checked before every branch that echoes it, the `jsonrpc` check below among
        # them. Only the id is checked because it is the one value echoed raw from here;
        # a method or tool name goes back through repr, cut to `NAME_SHOWN`.
        #
        # JSON-RPC allows no list or object, and one can come back several times as long
        # as it was sent: `1e15` is written out as 1000000000000000.0.
        if isinstance(message["id"], (list, dict)):
            return error(None, INVALID_REQUEST,
                         "a JSON-RPC id is a string, a number or null")
        # An id `encode` refuses (NaN, an infinity, a lone surrogate) would let a tool
        # run and be recorded `ok`, then fail the reply with a 500. Any exception, so no
        # id can 500.
        try:
            encode(message["id"])
        except Exception:  # noqa: BLE001 — every refusal answers
            return error(None, INVALID_REQUEST,
                         "a JSON-RPC id must encode as strict JSON in UTF-8")

    method = message.get("method")
    if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return error(message.get("id"), INVALID_REQUEST,
                     "a JSON-RPC message needs jsonrpc=\"2.0\" and a method")
    return None


def handle(message: object, listing: list[dict], execute=None) -> dict | None:
    """One message in, one message out — or None when there is nothing to say.

    ``execute`` is what runs a tool call — ``(name, arguments) -> CallToolResult |
    EncodedResult``, or a ``Task`` when `agent_modern.py` asked for one — and it is
    INJECTED rather than imported so this module keeps no I/O in it: every branch below is
    reachable from a test with no control plane, no server and no socket. It also carries
    the caller's identity, bound by whoever supplies it, so nothing here has to be trusted
    to pass a client address along correctly.

    Absent, `tools/call` is refused. That is the honest answer for a gateway whose
    executing half is not wired up, and it is the same answer an unruled tool gets.

    None means the message was a NOTIFICATION, and the caller answers with an empty
    202. Replying to a notification is a protocol violation, so this returns None for
    every one of them including the ones it does not recognize: an unknown notification
    is something to ignore, and an error carrying the id it does not have would be
    malformed twice over.

    Every other refusal from here is a JSON-RPC error inside a 200, not an HTTP status.
    A client should never have to read a transport code to learn what the protocol said —
    the same rule the control plane's ``/authorize`` follows for the same reason.
    (2026-07-28 gives some refusals a status; `agent_modern.py` makes those.)"""
    refused = malformed(message)
    if refused is not None:
        return refused
    if "id" not in message:
        return None

    message_id, method = message["id"], message["method"]
    params = message.get("params")
    params = params if isinstance(params, dict) else {}

    if method == "initialize":
        return result(message_id, {
            "protocolVersion": negotiate(params.get("protocolVersion")),
            # `tools` and nothing else. The empty object is the honest shape: tools are
            # served, and none of the optional sub-capabilities is — see the module
            # docstring on why `listChanged` is absent while the transport is stateless.
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}})

    if method == "ping":
        return result(message_id, {})

    if method == "tools/list":
        # No `nextCursor`, which is how this transport says "that was all of them". The
        # list is one server's worth of curated entries held in memory; paginating it
        # would add a cursor whose only job is to be discarded.
        return result(message_id, {"tools": listing})

    if method == "tools/call":
        if execute is None:
            # Answered as an error rather than as a result with `isError`, because the
            # two mean different things to an agent: a result says the call ran and
            # failed, and with no executor nothing ran and nothing could.
            return error(message_id, INTERNAL_ERROR,
                         "this gateway presents tools but does not execute them yet")
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return error(message_id, INVALID_PARAMS,
                         "tools/call needs a tool name")
        arguments = params.get("arguments")
        # Settled HERE, before anything decides the call: the value the executor gets is
        # the one the approval card shows and the one the server is sent, so no later
        # layer may substitute for it. MCP types it as an object, so absent or null is
        # "no arguments" and anything else is a malformed request. Its shape is all
        # that is checked; its content is the decision's.
        if arguments is None:
            arguments = {}
        elif not isinstance(arguments, dict):
            return error(message_id, INVALID_PARAMS,
                         "tools/call needs its arguments as an object")
        # A JSON-RPC error is reserved for a malformed REQUEST. Everything the executor
        # decides — a deny, an unknown tool, an unreachable server — comes back as a
        # result, because each carries a reason the agent can act on and an error
        # carries none it can use.
        return result(message_id, execute(name, arguments))

    return not_served(message_id, method)
