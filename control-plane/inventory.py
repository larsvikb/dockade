#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""What each MCP server says it exposes. Held in MEMORY, and deliberately nowhere else.

The control plane cannot discover tools: it has no leg on `mcp-net`, and enumerating
what runs would mean a docker socket on the crown-jewel container. The gateway is the
only component that ever talks to a server, so this is what it reports back — the
operator-facing half of "The control plane learns a server's tools from the gateway"
in DESIGN.md.

NOT PERSISTED, and every reason points the same way. It is derived data, rebuildable
by asking the servers again, so a restart costs one poll. A stored copy would go stale
against a server that has been down for a week while still reading as authoritative.
And it is SERVER-AUTHORED text: putting it in the store would put it in the control
plane's backup, which is the operator's own decisions and nothing else.

THE INVARIANT THIS MODULE EXISTS UNDER: nothing here is an input to
``policy._decide_tool``. A tool in this map is not permitted, not registered, and not
half-registered — it is a thing a server claimed, and claims decide nothing. One claim
is read where a call is decided, and only to take an option away: a tool's
``readOnlyHint`` is required before its call may run ahead of its card (``read_only``),
and its absence leaves a plain ask, never a refusal and never a grant.

So the trust gradient runs the other way from everywhere else in this process:
`mcp_servers` and `tool_rules` hold what an OPERATOR decided and must be right; this
holds what a SERVER said and need only be bounded.
"""
from __future__ import annotations

import math
import re
import threading
import time

import policy
import store

#: Bounds, enforced HERE rather than trusted from the sender. The gateway is a sibling
#: we wrote, but it relays what a third-party container answered, and "the gateway
#: would not send that" is not a bound. With tool names capped by ``policy._TOOL_RE``
#: at 128 characters, these two numbers are what make the memory this can occupy a
#: number someone can state rather than a function of what a server felt like saying.
#: ``tool-gateway/discovery.py`` keeps a copy of ``MAX_TOOLS_PER_SERVER`` to bound each
#: push before sending; tests/test_tool_discovery.py holds the two equal.
MAX_SERVERS = 64
MAX_TOOLS_PER_SERVER = 256

#: The body cap for ``POST /tool/inventory``, sized from the two counts above: a tool
#: is at most about 262 bytes as sent (128-character name, ``readOnlyHint``, 64-character
#: digest and JSON punctuation), and the remainder covers the server's name, status,
#: credential and ``omitted`` count. A plain constant rather than an env var: it
#: follows from these two counts, and a lower value would refuse a full roster.
MAX_BODY_BYTES = MAX_SERVERS * MAX_TOOLS_PER_SERVER * 320

#: The most ``omitted`` tools a push may claim for one server before the control plane
#: ignores the count as broken: above what even a 1 GiB reply of minimal tool entries
#: could list, and well inside JavaScript's safe integer range.
_MAX_OMITTED = 10**9

#: What a tool's schema digest must look like to be kept: the gateway's
#: ``discovery.schema_digest``, a SHA-256 in hex. Anything else is dropped, so the
#: only server-influenced value this holds per tool besides its name is fixed-length.
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")

class InventoryError(ValueError):
    """A push the gateway must be TOLD about rather than have silently dropped.

    Same contract as ``audit.FilterError``: **the message is served VERBATIM to the
    caller**, so interpolate only the caller's own payload's shape and this module's
    constants. TYPED rather than a bare ``ValueError`` so ``api_tool`` can catch exactly
    the errors written to be read, and let anything unexpected become a 500 with no
    body."""


_LOCK = threading.Lock()
#: server -> {"tools": [name, ...], "read_only": [name, ...], "unnameable": int,
#:            "digests": {name: hex}, "changed": {name: float},
#:            "enumerated": bool, "status": str, "seen_at": float,
#:            "credential": {"expires_at": float | None, "unusable": bool} (optional)}
_SEEN: dict[str, dict] = {}


def _clean_credential(raw: object) -> dict | None:
    """A server's recorded credential expiry claim, or None if malformed (dropped so
    the UI shows ``unknown`` rather than ``none recorded``)."""
    if not isinstance(raw, dict):
        return None
    expires_at = raw.get("expires_at")
    if expires_at is not None:
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            return None
        try:
            expires_at = float(expires_at)
        except OverflowError:
            return None
        if not math.isfinite(expires_at):
            return None
    unusable = raw.get("unusable")
    if not isinstance(unusable, bool):
        return None
    return {"expires_at": expires_at, "unusable": unusable}


def _clean_tools(raw: list) -> tuple[list[str], list[str], int, dict[str, str]]:
    """The tool names worth keeping, the read-only subset, how many were dropped, and
    each kept tool's schema digest where it has a well-formed one.

    A name outside ``policy._TOOL_RE`` is dropped rather than stored, because a rule
    cannot be written for it — ``_decide_tool`` compares byte-for-byte against a column
    that charset bounds, so such a tool is unreachable rather than ungoverned, and
    listing it in a picker would offer a choice that cannot be made. The COUNT is kept
    so the surface can say so instead of quietly showing fewer tools than the server
    has; ``record`` adds the gateway's own ``omitted`` count to it.

    ``readOnlyHint`` is carried and the rest of the annotation block is not. It is the
    one field a human picking rules actually reads, and it is a HINT — the server's own
    claim about itself, which is why it lives here with the rest of what a server says
    and never in `tool_rules`."""
    names: list[str] = []
    read_only: list[str] = []
    digests: dict[str, str] = {}
    unnameable = 0
    for tool in raw[:MAX_TOOLS_PER_SERVER]:
        name = tool.get("name") if isinstance(tool, dict) else None
        name = name.strip() if isinstance(name, str) else ""
        if not policy._TOOL_RE.fullmatch(name):
            unnameable += 1
            continue
        if name in names:
            continue
        names.append(name)
        # Annotations that are not an object are no read-only claim, and not counted:
        # the gateway always sends an object, so only a broken one sends anything else.
        annotations = tool.get("annotations")
        if isinstance(annotations, dict) and annotations.get("readOnlyHint"):
            read_only.append(name)
        digest = tool.get("digest")
        if isinstance(digest, str) and _DIGEST_RE.fullmatch(digest):
            digests[name] = digest
    unnameable += max(0, len(raw) - MAX_TOOLS_PER_SERVER)
    return sorted(names), sorted(read_only), unnameable, digests


def _reshaped(was: dict, now: dict) -> list[str]:
    """The tools in both pictures whose schema digest moved, sorted.

    A tool needs a digest on BOTH sides. One newly exposed is already named as new,
    and one gaining its first digest (from a gateway older than digests) is not a
    change to its arguments that anything observed."""
    before, after = was.get("digests") or {}, now.get("digests") or {}
    return sorted(tool for tool in set(before) & set(after)
                  if before[tool] != after[tool])


def changes(before: dict, after: dict) -> list[tuple[str, str]]:
    """One ``(server, line)`` per server whose tools or their arguments moved, for the
    audit.

    The name is returned BESIDE the line rather than left to be read out of it. The
    line names the server too — it has to, being what a human reads — but the caller
    writes the audit table's ``server`` column from this, and re-deriving a column by
    parsing a sentence is exactly what that column exists to stop.

    NAMES, not prose. A tool name is charset-bounded by ``policy._TOOL_RE``; a
    description is unbounded text a third party wrote, and this is the one part of the
    inventory that becomes durable. Naming what appeared is the whole value — an image
    bump that starts exposing a destructive tool, with no human in the loop, is a
    supply-chain event and the reason this is audited at all. A tool whose arguments
    changed is the same event for a dispatcher: an enum gaining a method widens a plain
    `allow` on it, so the move is named too, by tool and never by schema text.

    Only CHANGES. A push on every roster poll saying the same thing is not a record, it
    is a way to make the record unreadable."""
    lines = []
    for server in sorted(set(before) | set(after)):
        if server not in after:
            # LEAVING THE ROSTER IS NOT A SURFACE CHANGE. The roster carries enabled,
            # registered servers, so a server vanishing from it means an operator
            # disabled or revoked it — an action already audited on the management
            # listener, with their identity on the row. Repeating it here, worded as
            # though the SERVER had dropped its tools, is a second row that says
            # something untrue about a third party.
            continue
        was = set(before.get(server, {}).get("tools", ()))
        now = set(after.get(server, {}).get("tools", ()))
        reshaped = _reshaped(before.get(server, {}), after[server])
        if was == now and not reshaped:
            # Also the case that keeps a never-enumerated server quiet. Enabling one
            # with a bad credential gives it an empty tool list and no previous entry,
            # so both sides are empty and it falls out here — rather than reaching the
            # first-sighting line below and claiming it "exposes 0 tools", which would
            # say the server offers nothing when the truth is nobody could ask. This
            # check is the only guard for that case; nothing below repeats it.
            continue
        if server not in before:
            # FIRST SIGHTING, which is not a change and must not read as one. This map
            # is in memory, so it empties on every restart of this process — and a
            # restart naming a server's whole surface as newly appeared is a supply-
            # chain alarm for an event that did not happen. Recorded, because knowing
            # when the gateway first reported a server is worth a row; counted rather
            # than enumerated, because the names are only interesting as a DELTA and
            # the inventory itself is where the full list is read.
            lines.append((server, f"{server} first seen exposing {len(now)} tool(s)"))
            continue
        added, gone = sorted(now - was), sorted(was - now)
        parts = []
        if added:
            parts.append(f"now exposes {', '.join(added)}")
        if gone:
            parts.append(f"no longer exposes {', '.join(gone)}")
        if reshaped:
            parts.append(f"changed the arguments of {', '.join(reshaped)}")
        lines.append((server, f"{server} {' and '.join(parts)}"))
    return lines


def record(payload: dict) -> tuple[dict, list[tuple[str, str]]]:
    """Replace the inventory wholesale. Returns the stored view and what changed.

    A SNAPSHOT, not a delta. The gateway computes the whole picture every pass, so a
    delta protocol would add sequence numbers and reconciliation on both sides to save
    nothing — and a snapshot is self-healing: a dropped push leaves the previous one
    standing until the next, and a server dropping off the roster disappears without
    needing a deletion verb.

    Refuses rather than truncates when there are too many servers. Truncating would
    make the surface quietly wrong about the one thing it is for, and "too many" here
    means something is broken rather than something is busy."""
    servers = payload.get("servers")
    if not isinstance(servers, dict):
        raise InventoryError("inventory payload has no 'servers' object")
    if len(servers) > MAX_SERVERS:
        raise InventoryError(
            f"{len(servers)} servers reported, over the {MAX_SERVERS} cap — refusing "
            f"the whole payload rather than storing a partial picture")

    now = time.time()
    # ONE hold of the lock from reading the old map to replacing it. Read outside it,
    # two overlapping pushes would both diff against the same old map: each would
    # report the other's change again, and the slower one would overwrite the newer
    # picture. Holding it also means a reader (``snapshot`` takes it too) never
    # observes a half-built inventory.
    with _LOCK:
        # Shallow is enough: the bodies are replaced below, never mutated.
        previous = dict(_SEEN)
        fresh: dict[str, dict] = {}
        for name, body in servers.items():
            if (policy._server_name_error(str(name)) is not None
                    or not isinstance(body, dict)):
                continue
            name = str(name)
            was = previous.get(name, {})
            if "tools" in body:
                # After the name check, so the name this message carries is one
                # `_server_name_error` passed: the message is served as written.
                if not isinstance(body["tools"], list):
                    raise InventoryError(
                        f"server {name}: 'tools' is {type(body['tools']).__name__}, "
                        f"not a list")
                tools, read_only, unnameable, digests = _clean_tools(body["tools"])
                omitted = body.get("omitted")
                if (isinstance(omitted, int) and not isinstance(omitted, bool)
                        and 0 < omitted <= _MAX_OMITTED):
                    unnameable += omitted
                # A tool still exposed that arrived with no usable digest keeps its
                # last one, as a server that could not be asked keeps its names:
                # otherwise d1, then none, then d2 would read as a first digest and
                # say nothing about the move.
                digests = {**{tool: digest for tool, digest in
                              (was.get("digests") or {}).items() if tool in tools},
                           **digests}
            else:
                # ABSENT IS NOT EMPTY, and the gateway takes trouble to keep them
                # apart: it omits the list entirely when it could not ask. Reading
                # that as "this server exposes nothing" would turn every brief
                # credential problem into an audit row saying the server lost its
                # whole surface, and would empty the picker while the operator is
                # trying to work out why. So the last known surface stands, and
                # `status` is what says it may be stale.
                tools = list(was.get("tools", ()))
                read_only = list(was.get("read_only", ()))
                unnameable = was.get("unnameable", 0)
                digests = dict(was.get("digests") or {})
            # When each tool's arguments last changed, as this process saw it. Kept
            # for as long as the tool is exposed, and lost with the rest of this map
            # on a restart.
            changed = {tool: at for tool, at in (was.get("changed") or {}).items()
                       if tool in tools}
            changed.update((tool, now) for tool in _reshaped(was, {"digests": digests}))
            fresh[name] = {
                "tools": tools,
                "read_only": read_only,
                "unnameable": unnameable,
                "digests": digests,
                "changed": changed,
                # Whether the tool list above is an OBSERVATION or merely the absence
                # of one. A server registered with a bad credential has never been
                # enumerated, and its empty list means "we could not ask" rather than
                # "it offers nothing" — a distinction the audit and the picker both
                # need.
                "enumerated": "tools" in body or bool(was.get("enumerated")),
                # Carried from the gateway, escaped and then capped: "secret missing"
                # and "unreachable" are the states an operator most needs, and they
                # are the ones that otherwise surface as a 401 that reads like a
                # policy problem. It can hold a server's error text, so a lone
                # surrogate is escaped before the cap, or the GET that serves it
                # fails: control-plane/DESIGN.md, "A lone surrogate is refused where
                # it is decided on".
                "status": store._escaped(str(body.get("status") or ""))[:200],
                "seen_at": now,
            }
            credential = _clean_credential(body.get("credential"))
            if credential is not None:
                fresh[name]["credential"] = credential
        moved = changes(previous, fresh)
        _SEEN.clear()
        _SEEN.update(fresh)
    return fresh, moved


def snapshot() -> dict:
    """The inventory as the management API serves it.

    A DEEP-ENOUGH copy, because the caller renders it while the gateway may be
    replacing it — and because a handle on the live map would let one reader mutate
    what every other reader sees. A shallow ``dict(body)`` is not enough: it shares
    the tool LISTS and the per-tool MAPS, which are the parts a caller is most likely
    to sort, filter or edit in place."""
    with _LOCK:
        return {server: {key: (list(value) if isinstance(value, list)
                               else dict(value) if isinstance(value, dict) else value)
                         for key, value in body.items()}
                for server, body in _SEEN.items()}


def read_only(server: str, tool: str) -> bool:
    """Whether ``server`` last flagged ``tool`` ``readOnlyHint``, as this process saw it.

    The server's half of run then ask (``api_tool._runs_first``), read when a call is
    decided rather than when the operator sets the flag, so a server that drops the
    hint stops the next call running first. False for a server or tool not in the map,
    which is every one after a restart until the gateway's next push: a plain ask, the
    direction a missing claim must fail in. It guards against an operator setting the
    flag on a tool that writes, not against a server that lies about the hint."""
    with _LOCK:
        return tool in (_SEEN.get(server) or {}).get("read_only", ())
