#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""MCP revision 2026-07-28, as the agent's side of the gateway serves it.

Beside the handshake revisions of `protocol.py`, on the same endpoint: ``selected`` says
which of the two a request speaks. Like that module it does no I/O: headers, message,
listing and executor in; HTTP status and message out.

What differs is the envelope: what a request must carry, the HTTP status some refusals
get, and the members every result has. The list and the calls themselves are
`protocol.handle`'s, with the same executor, so policy, asks and audit are one path.

A HELD CALL CAN BE A TASK (the extension ``modern.TASKS``) for a client that declares the
extension on that request, and that declaration is the only switch. It polls `tasks/get`,
which brings the call's result once a human has approved it; `tasks/cancel` takes the
question back, unless a poll has claimed the approval. What a poll may do is
`execute.poll_task`'s.
"""
from __future__ import annotations

import functools
import time
from collections.abc import Callable, Mapping
from typing import NamedTuple

import modern
import protocol

#: What a client may ask for, newest first. The handshake revisions are listed so that a
#: client sharing only one of those goes on to `initialize`; they are not served here.
SUPPORTED = (modern.VERSION, *protocol.PROTOCOL_VERSIONS)

#: Every result says it is final but a task's first answer. A held call without a task is:
#: it is a finished result that carries a resume token. So is what `execute._run` makes of
#: a server's `input_required`: an error result, if the gateway calls that server in this
#: revision, and otherwise the server's result with the word dropped, unread.
_COMPLETE = {"resultType": modern.COMPLETE}

#: The methods whose ``params`` name what they act on, and the field `Mcp-Name` repeats.
_NAMED = {"tools/call": "name", "tasks/get": "taskId", "tasks/cancel": "taskId"}

#: How often a client is asked to poll a task. An approved call starts at most this long
#: after the approval; a poll of a waiting one is one indexed read in the control plane.
POLL_INTERVAL_MS = 2000

#: What each side puts in its capabilities to say it speaks the extension.
_TASKS_CAPABILITY = {"extensions": {modern.TASKS: {}}}


class Tasks(NamedTuple):
    """What answers for a task, by its id: ``get`` with a ``protocol.Task``, ``cancel``
    with nothing. Either raises ``protocol.Refusal``."""
    get: Callable[[str], protocol.Task]
    cancel: Callable[[str], None]


def selected(headers: Mapping[str, str], message: object) -> bool:
    """Whether a request speaks this revision.

    One sign is enough, so a request that carries only part of what the revision
    requires is told what is missing rather than served as a handshake client's.
    `initialize` is always the handshake, whatever it carries."""
    params = None
    if isinstance(message, dict):
        if message.get("method") == "initialize":
            return False
        params = message.get("params")
    meta = _meta(params)
    return (modern.META_VERSION in meta or modern.META_CAPABILITIES in meta
            or headers.get(modern.HEADER_VERSION) == modern.VERSION)


def handle(headers: Mapping[str, str], message: object, listing: list[dict],
           execute: Callable | None, tasks: Tasks) -> tuple[int, dict | None]:
    """The HTTP status and the message to answer with, None for a notification.

    Only a refusal the revision gives a status leaves the 200, and a message that is not
    JSON-RPC is not one: it is answered as in the handshake. ``execute`` is
    ``protocol.handle``'s, and takes ``task=True`` for a call whose client declared the
    tasks extension."""
    malformed = protocol.malformed(message)
    if malformed is not None:
        return 200, malformed
    if "id" not in message:
        return 202, None
    refused = _refusal(headers, message)
    if refused is not None:
        return refused
    if message["method"] in _TASK_METHODS:
        return 200, _TASK_METHODS[message["method"]](message, tasks)
    return 200, _METHODS[message["method"]](message, listing, execute)


def _meta(params: object) -> dict:
    meta = params.get("_meta") if isinstance(params, dict) else None
    return meta if isinstance(meta, dict) else {}


def _declares_tasks(message: dict) -> bool:
    """Whether this request declares the tasks extension. ``_refusal`` has checked that
    its capabilities are an object."""
    extensions = _meta(message["params"])[modern.META_CAPABILITIES].get("extensions")
    return isinstance(extensions, dict) and isinstance(extensions.get(modern.TASKS), dict)


def _refusal(headers: Mapping[str, str], message: dict) -> tuple[int, dict] | None:
    """The status and error for a request this revision does not accept, or None."""
    message_id, method, params = message["id"], message["method"], message.get("params")
    meta = _meta(params)
    version = meta.get(modern.META_VERSION)
    if not isinstance(version, str) \
            or not isinstance(meta.get(modern.META_CAPABILITIES), dict):
        return 400, protocol.error(
            message_id, protocol.INVALID_PARAMS,
            f"a request needs {modern.META_VERSION} (a string) and "
            f"{modern.META_CAPABILITIES} (an object) in params._meta")
    # The version's header first: an unserved version may define the others otherwise.
    mismatch = _mismatch(modern.HEADER_VERSION, headers.get(modern.HEADER_VERSION),
                         version)
    if mismatch is None and version != modern.VERSION:
        # Echoed as it is: it equals a header's value, so the reply can carry it.
        return 400, protocol.error(
            message_id, modern.UNSUPPORTED_VERSION, "unsupported protocol version",
            {"supported": list(SUPPORTED), "requested": version})
    if mismatch is None:
        mismatch = _mismatch(modern.HEADER_METHOD, headers.get(modern.HEADER_METHOD),
                             method)
    if mismatch is None and method in _NAMED:
        name = headers.get(modern.HEADER_NAME)
        mismatch = _mismatch(modern.HEADER_NAME, name and modern.decode_value(name),
                             params.get(_NAMED[method]))
    if mismatch is not None:
        return 400, protocol.error(message_id, modern.HEADER_MISMATCH, mismatch)
    if method not in _METHODS and method not in _TASK_METHODS:
        return 404, protocol.not_served(message_id, method)
    if method in _TASK_METHODS and not _declares_tasks(message):
        return 400, protocol.error(
            message_id, modern.MISSING_CAPABILITY,
            f"{method} needs the {modern.TASKS} extension declared on the request",
            {"requiredCapabilities": _TASKS_CAPABILITY})
    return None


def _mismatch(name: str, value: str | None, body: object) -> str | None:
    """Why header ``name`` does not repeat ``body``, or None if it does. Neither value is
    quoted: the body's may hold what the reply cannot carry."""
    if value is None:
        return f"the {name} header is missing or malformed"
    if value != body:
        return f"the {name} header does not match the request body"
    return None


def _discover(message: dict, _listing: list[dict], _execute: Callable | None) -> dict:
    # Its own capabilities, apart from `initialize`'s: `protocol.py` says why neither
    # offers `listChanged`.
    return protocol.result(message["id"], _described(
        {"supportedVersions": list(SUPPORTED),
         "capabilities": {"tools": {}, **_TASKS_CAPABILITY}}))


def _list(message: dict, listing: list[dict], execute: Callable | None) -> dict:
    served = [{**tool, "inputSchema": unannotated(tool["inputSchema"])}
              for tool in listing]
    answer = protocol.handle(message, served, execute)
    answer["result"] = _described(answer["result"])
    return answer


def _described(result: dict) -> dict:
    """``result`` with what `server/discover` and `tools/list` add. ``ttlMs`` is 0
    because the list follows policy, which an operator may change at any time."""
    return {**_COMPLETE, **result, "ttlMs": 0, "cacheScope": "private",
            "_meta": {modern.META_SERVER: {"name": protocol.SERVER_NAME,
                                           "version": protocol.SERVER_VERSION}}}


def _call(message: dict, listing: list[dict], execute: Callable | None) -> dict:
    # No `serverInfo`: the result's `_meta` is the upstream server's.
    if execute is not None and _declares_tasks(message):
        execute = functools.partial(execute, task=True)
    answer = protocol.handle(message, listing, execute)
    result = answer.get("result")
    if isinstance(result, protocol.Task):
        answer["result"] = _on_the_wire(modern.TASK, result)
    elif isinstance(result, protocol.EncodedResult):
        answer["result"] = protocol.EncodedResult(result.result, result.wire, _COMPLETE)
    elif result is not None:
        answer["result"] = {**_COMPLETE, **result}
    return answer


def _on_the_wire(result_type: str, task: protocol.Task) -> dict:
    """``task`` as a result. A finished one's `result` is the call's as it was recorded,
    with no marker of the gateway's in it. ``ttlMs`` is null because the control plane
    knows the id for as long as it keeps the ask, whatever became of the result."""
    said = {"resultType": result_type, "taskId": task.id, "status": task.status,
            "statusMessage": task.message, "createdAt": _instant(task.created),
            "lastUpdatedAt": _instant(task.updated), "ttlMs": None,
            "pollIntervalMs": POLL_INTERVAL_MS}
    return said if task.result is None else {**said, "result": task.result}


def _instant(seconds: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def _get_task(message: dict, tasks: Tasks) -> dict:
    try:
        task = tasks.get(message["params"]["taskId"])
    except protocol.Refusal as exc:
        return protocol.error(message["id"], exc.code, str(exc))
    return protocol.result(message["id"], _on_the_wire(modern.COMPLETE, task))


def _cancel_task(message: dict, tasks: Tasks) -> dict:
    try:
        tasks.cancel(message["params"]["taskId"])
    except protocol.Refusal as exc:
        return protocol.error(message["id"], exc.code, str(exc))
    return protocol.result(message["id"], dict(_COMPLETE))


#: What is served. `ping` is not in this revision, and `subscriptions/listen` is not
#: offered; nor is `tasks/update`, since no task of the gateway's asks its client anything.
_METHODS = {"server/discover": _discover, "tools/list": _list, "tools/call": _call}
_TASK_METHODS = {"tasks/get": _get_task, "tasks/cancel": _cancel_task}


def unannotated(schema: object) -> object:
    """A copy of an ``inputSchema`` without `x-mcp-header` on its properties, at any depth
    of `properties` within `properties`, the only place the revision allows it.

    The annotation asks the client to repeat an argument in a header for a router between
    it and the server. There is none here, so without it no argument leaves the body and
    no `Mcp-Param-*` header is due. Iterative, since a server's schema may nest deeper
    than the interpreter recurses."""
    if not isinstance(schema, dict):
        return schema
    copied = dict(schema)
    pending = [copied]
    while pending:
        node = pending.pop()
        properties = node.get("properties")
        if not isinstance(properties, dict):
            continue
        node["properties"] = {}
        for name, value in properties.items():
            if isinstance(value, dict):
                value = {key: item for key, item in value.items()
                         if key != modern.PARAM_ANNOTATION}
                pending.append(value)
            node["properties"][name] = value
    return copied
