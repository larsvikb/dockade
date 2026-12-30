#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Results held for a human: what a call run before its card returned.

Run then ask (DESIGN.md, "Run then ask"): for a tool the operator set to run first, the
control plane answers `run_first`, the gateway makes the call at once and keeps its
result HERE, and the agent gets a pending answer instead of it. The card shows a cut
view of the result; Allow releases this entry, byte for byte, to the agent that
resumes with the token or whose client polls the ask's task, and anything else discards
it. Nothing here decides: what is released is decided by a claim the control plane
granted, checked against the hash the card showed (``execute._release``).

IN MEMORY, AND BOUNDED, and both are deliberate. The result is a third party's text,
often more than the card shows, and it stays in the process that already holds every
call's reply rather than moving into the crown-jewel store; a restart loses it, and the
agent is told nothing is released. The bounds are on entries and on bytes, so a run of
large results cannot grow the gateway without limit: a result that does not fit is not
held, and its call is refused as one that was made with nothing to show for it.

A LOCK, unlike the snapshot in ``surface.py``, because there are several writers: every
call, resumption and poll runs on its own worker thread, and a take must remove an entry
once.

ONE CLIENT'S ENTRY. A token reaches the gateway from the agent, and every tier shares
`sandbox-net`, so a token leaked to another sandbox must not let it discard, or learn
of, a result held for the one that raised the ask: ``take`` and ``holds`` act only for
the client the entry was held for, as the control plane's claim and withdraw answer a
foreign token as unknown.

DROPPED LAZILY. Nothing here runs on a timer: an entry whose ``drop_at`` has passed is
dropped by ``due``, which the gateway calls at the next call that runs first, the next
resumption, the next withdrawal and the next poll or cancel of a task
(``execute._drop_due``).
"""
from __future__ import annotations

import threading
from typing import NamedTuple

import gateway_settings

_MAX_WHY = ("It bounds the results held for a human; 0 holds none, so every call set to run "
            "before its card is refused unmade.")

#: The most results held at once, and the most bytes they may take together, counted
#: as the agent would be sent them. Env vars like every bound that fails closed: with
#: no room left a call is refused before it is made (``room``), and the result of one that
#: was made and does not fit is not held (``put``); neither releases one that was not
#: approved.
MAX_ENTRIES = gateway_settings.count("GATEWAY_HELD_MAX_ENTRIES", 32, _MAX_WHY, low=0)
MAX_BYTES = gateway_settings.count("GATEWAY_HELD_MAX_BYTES", 32 << 20, _MAX_WHY, low=0)


class Held(NamedTuple):
    """One held result: its wire bytes as the agent would receive them
    (``protocol.encode``; revision 2026-07-28 adds a `resultType` ahead of them, so one
    held under either revision can be released under the other), their SHA-256, the
    call's outcome status, its release line's reason (cut to ``outcomes.FIELD_MAX`` when
    held, None on ``ok``), what it was a call to and from whom, and when it is dropped
    uncollected (wall clock, as the control plane's deadlines are). No parsed dict is
    kept: the card's view is built before holding, and release returns the wire bytes
    verbatim."""
    wire: bytes
    sha256: str
    status: str
    reason: str | None
    server: str
    tool: str
    client: str | None
    drop_at: float


_LOCK = threading.Lock()
_HELD: dict[str, Held] = {}


def put(token: str, entry: Held) -> bool:
    """Hold ``entry`` under ``token``. False, holding nothing, when the bounds leave no
    room for it or the token already holds one: a token names one ask, which ran
    once."""
    with _LOCK:
        if token in _HELD or len(_HELD) >= MAX_ENTRIES:
            return False
        if sum(len(held.wire) for held in _HELD.values()) + len(entry.wire) > MAX_BYTES:
            return False
        _HELD[token] = entry
        return True


def room() -> bool:
    """Whether another result could be held now: fewer than ``MAX_ENTRIES`` held, and
    fewer than ``MAX_BYTES`` taken. Asked before a call is made, so a full map refuses
    the call without spending it; ``put`` still decides, since the result's size is
    known only after the call."""
    with _LOCK:
        return (len(_HELD) < MAX_ENTRIES
                and sum(len(held.wire) for held in _HELD.values()) < MAX_BYTES)


def take(token: str, client: str | None) -> Held | None:
    """Remove and return what ``token`` holds for ``client``, or None. Exactly one
    caller gets an entry, so it is released or discarded once, and never a caller
    other than the client it was held for."""
    with _LOCK:
        entry = _HELD.get(token)
        if entry is None or entry.client != client:
            return None
        return _HELD.pop(token)


def holds(token: str, client: str | None) -> bool:
    """Whether ``token`` holds a result for ``client`` now."""
    with _LOCK:
        entry = _HELD.get(token)
        return entry is not None and entry.client == client


def due(now: float) -> list[tuple[str, Held]]:
    """Remove and return every entry whose ``drop_at`` has passed: results nobody
    collected by the ask's deadline plus its grant window, which no claim can release
    any more."""
    with _LOCK:
        gone = [(token, held) for token, held in _HELD.items() if held.drop_at <= now]
        for token, _ in gone:
            del _HELD[token]
        return gone


def clear() -> None:
    """Forget everything held. For tests; the process never calls it."""
    with _LOCK:
        _HELD.clear()
