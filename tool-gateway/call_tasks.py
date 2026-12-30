#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Held calls a client follows as MCP tasks: what this process knows of each.

A client that declared the tasks extension gets a task for a held call, polls it, and the
poll that finds the approval claims it (``execute.poll_task``). The control plane decides
everything: it keeps the ask, and its single-use claim is what makes a call run once.
Kept here is what it cannot say: that a claimed call is still running, and then its
result, for a later poll to bring.

ONLY WHAT WAS APPROVED IS A RESULT HERE, which is why this is not ``held.py``: that one
keeps what no human has approved yet, and nothing moves from it to here but through a
claim.

ONE POLL CLAIMS AT A TIME. ``begin`` hands the right to claim a task to one poll and
answers the others with where the task stands, so a poll never reads "already claimed" of
an approval another poll of the same task has just taken. ``start`` marks the task running
before ``end`` gives that right back, so no poll falls between the two.

ONE CLIENT'S ENTRY, under the token and the client together, as in ``held.py``: another
client's poll finds nothing here and is the control plane's to refuse.

IN MEMORY, AND BOUNDED. A waiting entry goes ``KEEP`` after its last poll and loses only
its creation time; a finished one goes ``KEEP`` after it finished, or before that, oldest
first, when results take more than ``MAX_BYTES``. A running one is never dropped. What is
lost to a drop or a restart is a result, never the approval's single use: the claim is
spent in the control plane, and a poll is told so. Dropped lazily, on any use of the map.
"""
from __future__ import annotations

import math
import threading
import time

import gateway_settings
import protocol

#: How long an entry is kept: a waiting one from its last poll, a finished one from when
#: it finished. The client documentation asks a server for at least an hour.
KEEP = 3600.0

#: The most bytes finished results may take together, as the agent is sent them. The
#: approval is spent by the time a result is known to be too large, so this fails to a
#: text saying the call ran, never to a second call.
MAX_BYTES = gateway_settings.count(
    "GATEWAY_TASK_MAX_BYTES", 32 << 20,
    "It bounds the results kept for tasks; at 0 the result of every approved call would be "
    "dropped.", low=1)


class _Entry:
    """One task: waiting until a poll's claim is granted (``claimed``), then running until
    it has a result (``wire``). ``drop_at`` is monotonic, and infinite while it runs."""
    __slots__ = ("claimed", "created", "drop_at", "updated", "wire")

    def __init__(self) -> None:
        self.created = self.updated = time.time()
        self.claimed = False
        self.wire: bytes | None = None
        self.drop_at = time.monotonic() + KEEP

    def task(self, token: str) -> protocol.Task:
        if self.wire is not None:
            return protocol.Task(token, "completed", self.created, self.updated,
                                 "Finished.", protocol.EncodedResult(None, self.wire))
        return protocol.Task(token, "working", self.created, self.updated,
                             "Approved; its result is on its way." if self.claimed else
                             "Held for human approval.")


_Key = tuple[str, str | None]
_LOCK = threading.Lock()
_ENTRIES: dict[_Key, _Entry] = {}
#: The tasks a poll is claiming now.
_CLAIMING: set[_Key] = set()


def _live() -> dict[_Key, _Entry]:
    """The map, without what is due. Called with the lock held."""
    now = time.monotonic()
    for key in [key for key, entry in _ENTRIES.items() if entry.drop_at <= now]:
        del _ENTRIES[key]
    return _ENTRIES


def _seen(token: str, client: str | None) -> protocol.Task:
    """Where the task stands; a waiting one is kept ``KEEP`` longer. One not known here is
    reported as waiting since now. Called with the lock held."""
    entry = _live().get((token, client))
    if entry is None:
        entry = _Entry()
    elif not entry.claimed:
        entry.drop_at = time.monotonic() + KEEP
    return entry.task(token)


def current(token: str, client: str | None) -> protocol.Task:
    """Where the task stands, for an answer that settled nothing."""
    with _LOCK:
        return _seen(token, client)


def confirm(token: str, client: str | None) -> protocol.Task:
    """The task, kept from now on if it was not: the control plane has just said that its
    ask waits. An entry already there stays as it is."""
    with _LOCK:
        _live().setdefault((token, client), _Entry())
        return _seen(token, client)


def begin(token: str, client: str | None) -> protocol.Task | None:
    """None to the one poll that may claim, which must call ``end``; to any other, where
    the task stands: running, finished, or being claimed by another poll."""
    with _LOCK:
        entry = _live().get((token, client))
        if (token, client) in _CLAIMING or (entry is not None and entry.claimed):
            return _seen(token, client)
        _CLAIMING.add((token, client))
        return None


def end(token: str, client: str | None) -> None:
    with _LOCK:
        _CLAIMING.discard((token, client))


def start(token: str, client: str | None) -> protocol.Task:
    """Mark the task running: this poll's claim was granted."""
    with _LOCK:
        entry = _live().setdefault((token, client), _Entry())
        entry.claimed, entry.updated, entry.drop_at = True, time.time(), math.inf
        return entry.task(token)


def finish(token: str, client: str | None, wire: bytes) -> None:
    """Keep a running task's result, dropping the oldest finished ones to make room."""
    if len(wire) > MAX_BYTES:
        wire = protocol.encode({"content": [{"type": "text", "text": (
            f"The call was made and answered, but its result, {len(wire)} bytes, is more "
            f"than the gateway keeps for a task, so it cannot reach you. Do not assume "
            f"the call did not happen.")}], "isError": True})
    with _LOCK:
        entries = _live()
        # Put back last, so that finished entries stand in the order they finished.
        entry = entries[token, client] = entries.pop((token, client))
        entry.wire, entry.updated = wire, time.time()
        entry.drop_at = time.monotonic() + KEEP
        kept = [(key, len(other.wire)) for key, other in entries.items()
                if other.wire is not None]
        total = sum(size for _, size in kept)
        for key, size in kept:
            if total <= MAX_BYTES:
                break
            del entries[key]
            total -= size


def forget(token: str, client: str | None) -> None:
    """Drop a waiting task whose ask has closed. A running or finished one stays."""
    with _LOCK:
        entry = _live().get((token, client))
        if entry is not None and not entry.claimed:
            del _ENTRIES[token, client]


def claimed(token: str, client: str | None) -> bool:
    """Whether a poll took this approval, or is asking for it now. A poll that is only
    asking counts, since its grant may be on its way back; either way the task's end says
    what became of the call."""
    with _LOCK:
        entry = _live().get((token, client))
        return ((token, client) in _CLAIMING
                or (entry is not None and entry.claimed))


def clear() -> None:
    """Forget every task. For tests; the process never calls it."""
    with _LOCK:
        _ENTRIES.clear()
        _CLAIMING.clear()
