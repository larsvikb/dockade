# SPDX-License-Identifier: Apache-2.0
"""Provenance — who performed a privileged act, for the durable record.

Whoever resolves an approval or changes policy is recorded as ``_actor(request)`` in
the audit row's ``actor``, and for a resolution also on the row it writes
(``resolved_by``, a lease's ``granted_by``). It is detection, not prevention: a process
on the host calling the API can forge every self-reported field (DESIGN.md, "Approval
provenance — detection where prevention is not available"), and a human-presence
gesture the host cannot replay would narrow that, not close it (DESIGN.md, "The ceiling
on host-local forgery"). Either way, a forged act should at least read differently in
the record from an operator's click.
"""
from __future__ import annotations

# The header the control-plane-ui relay sets to the BROWSER's address. The relay
# strips any client-supplied copy first (control-plane-ui/app.py), so a caller through
# it cannot self-report it, and the management listener answers no one else but its own
# address (``OnlyFrom`` in app.py). A caller inside the relay's or the backend's
# container, or inside the gateway's over the tool listener (``api_tool.py``), still
# can. It is only as trustworthy as whoever set it: hence
# ``via-ui=``, asserted rather than observed. A test pins the name against the relay's.
ACTOR_HEADER = "x-dockade-actor"
# Bound each header ``_actor`` records (via-ui, Origin, User-Agent) so a hostile one
# cannot bloat the store.
_ACTOR_UA_MAX = 120


def _quoted(value: str) -> str:
    """A self-reported value as one double-quoted token, ``\\`` and ``"`` escaped, so
    nothing a caller sends can close the quote and read as a field of its own. Cut
    before escaping, so the cut never splits an escape and leaves a ``\\`` that
    swallows the closing quote."""
    cut = value[:_ACTOR_UA_MAX]
    return '"' + cut.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _actor(request) -> str:
    """The actor string, in labelled fields because each is trusted differently:
      - ``peer``   — the socket address this process observed. The caller cannot forge
        it, but through the UI it is the relay's address, not the human's.
      - ``via-ui`` — the browser address the relay asserts (``ACTOR_HEADER``).
      - ``origin`` / ``ua`` — self-reported, so forgeable. Recorded anyway because they
        are usually what betrays a non-browser caller.

    The ORDER is a contract: ``shortActor`` (control-plane-ui/provenance.js) keeps only
    a leading ``peer``, then ``via-ui`` straight after it, because a caller can type
    either label into its Origin or User-Agent. A new trusted field goes before
    ``origin``, and both sides change together. Among the containers only the relay
    sets ``ACTOR_HEADER``: the management API is reached through the relay, which
    strips a caller's copy, and the tool gateway, which reaches the tool listener
    directly, sets none. Through either, neither value holds a space. ``via-ui`` is
    free text, which the cell cuts at the first whitespace, only in a row from a caller
    inside the relay's or the backend's container, inside the gateway's over the tool
    listener (``api_tool.py``), or in one written before the management listener refused
    other peers, when a host process could set the header.

    The format is what Python's ``shlex.split`` parses: space-separated
    ``label=value`` tokens, each self-reported value double-quoted with ``\\`` and
    ``"`` escaped, as in ``origin="http://127.0.0.1:28090"``. It holds while
    ``via-ui`` is as the relay sets it, an address; a free-text one holding a ``"``
    can break the parse. Not a string to paste into a shell, which expands ``$(...)``
    and backticks inside double quotes. Rows written
    before that rule hold an unquoted ``origin`` and an unescaped ``ua``, so a reader
    still goes by position, not by quote rules."""
    if request is None:                      # hand-invoked / non-HTTP caller
        return "unrecorded (no request context)"
    client = getattr(request, "client", None)
    parts = [f"peer={getattr(client, 'host', None) or '?'}"]
    headers = getattr(request, "headers", None) or {}
    asserted = headers.get(ACTOR_HEADER)
    if asserted:
        parts.append(f"via-ui={asserted[:_ACTOR_UA_MAX]}")
    origin = headers.get("origin")
    if origin:
        parts.append(f"origin={_quoted(origin)}")
    ua = headers.get("user-agent")
    if ua:
        parts.append(f"ua={_quoted(ua)}")
    return " ".join(parts)
