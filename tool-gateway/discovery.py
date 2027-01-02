#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""What the servers actually expose, against what policy actually decides.

The control plane holds no tool inventory and cannot build one: it has no leg on
`mcp-net`, and enumerating what runs would mean a docker socket on the crown-jewel
container. So a `tool_rules` row is a name an operator TYPED, checked for shape and
never for existence. That is safe in both directions — `policy._decide_tool` denies
when no rule matches, so a misspelled rule and an unwritten one fail the same closed
way — and it is blind in both directions too: a typo is indistinguishable from a
deny, and there is no list to pick a name from.

The gateway is the only component that ever talks to a server, so it is the only one
that can see the gap. Here it DIALS, COMPARES, REPORTS to the log, and PUSHES what it
saw to the control plane, which holds it in memory for an operator choosing rules.

The invariant that governs the push, and the reason it is safe for the crown jewel to
accept a write from here at all: discovered names are operator-facing metadata and
never reach `_decide_tool`. A tool that could write its own rule would be a server
granting itself capability, so what crosses is a CLAIM, and claims decide nothing. See
DESIGN.md, "the control plane learns a server's tools from the gateway".

NOTHING HERE GRANTS, which is what lets it be this simple. A wrong answer from a
server — a lie, a truncated list, an unreachable port — can only make this report
wrong. Execution policy is decided per call against rules an operator wrote, and a
tool absent from every list below is still denied by default if it is ever called.

Three protocol facts, MEASURED rather than assumed (NOTES.md, "Driving the server by
hand"; `make mcp-tools` is the sessionless request by hand):

  - A stateless server answers `tools/list` with NO `initialize` handshake and no
    session header, so enumerating one is one POST. One that issues sessions refuses
    that with a 400, and is enumerated under a session (``sessions``; NOTES.md, "A
    stateful MCP server refuses a request without its session"), unless it also speaks
    revision 2026-07-28, which has none: it is then enumerated in that (NOTES.md, "The
    reference SDK's servers and MCP revision 2026-07-28").
  - The reply is SSE — `data: ` lines — not a bare JSON body.
  - The `Authorization` header is mandatory and FORMAT-checked, but enumeration
    never calls GitHub, so reading a tool surface does not spend a real credential.
    We send the real one anyway when it exists: a well-formed dummy works on this
    server and that is a property of this server, and DESIGN.md's auth handling has
    no per-server branch anywhere in it.
"""
from __future__ import annotations

import contextlib
import datetime
import functools
import hashlib
import heapq
import hmac
import http.client
import io
import ipaddress
import itertools
import json
import math
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Iterator

import gateway_settings
import outcomes
import sessions
import surface

#: Where each request's id comes from: one per request for the gateway's lifetime, so
#: no two requests in a session share one. The spec forbids a reused id, and a server
#: that keys each call's stream by its id loses one of two overlapping calls that share
#: it (NOTES.md, "A stateful MCP server talks back on a call's stream"). The lock covers
#: taking the next number and never a call, so calls still overlap.
_IDS = itertools.count(1)
_IDS_LOCK = threading.Lock()

#: The JSON-RPC error a server's request on a call's stream is answered with, unless it
#: is `ping`: method not found, because the gateway offers a server no client methods.
#: Root DESIGN.md, "Elicitation routes to the wrong human", says why nothing a server
#: asks reaches the agent instead.
_NO_SUCH_METHOD = {"code": -32601,
                   "message": "the gateway answers no requests from a server"}

#: How much of a server's method name a refusal's log line carries, after escaping.
_METHOD_SHOWN = 120

#: How much of why an answer was not delivered its log line carries, after escaping:
#: the 200 characters the inventory keeps of a status. The reason can quote text the
#: server chose, once per request it sends.
_FAILURE_SHOWN = 200

#: How many lines one request may log of the server's requests refused and of answers
#: not delivered or not sent, counted together; one more says the rest go unlogged. A
#: server sending requests back to back would otherwise write a line for each, for as
#: long as the call's deadline lets it.
_REFUSALS_LOGGED = 16

#: The most an SSE reply is read in at once. A read returns what has arrived, up to
#: this, so a server's request is seen as soon as its event ends.
_CHUNK = 65536

#: A DNS label, the same shape `policy._server_name_error` holds registration to. The
#: name is used as a hostname and as a filename, so both uses want exactly this.
_SERVER_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

#: A token ``post`` can send: printable ASCII, no whitespace. The task registry's
#: ``agent_api.load_secret`` rule without its minimum length, for a file the gateway
#: also reads. Past latin-1, or with a line break, http.client raises while sending.
_TOKEN_RE = re.compile(r"[!-~]+")

#: The control plane's TOOL bridge, by ADDRESS rather than by name — the one place
#: here that does not dial a name. The control plane has separate legs and only its
#: tool-authorize-net one may be spoken to. The name would pick that one today, since
#: embedded DNS answers only with the legs the querier shares and these two share just
#: it; the address is used because it names the LEG rather than the container, so it
#: stays right if a second shared network is ever added, and because
#: tests/test_topology.py can hold it equal to what the control plane binds. Same
#: reason compose pins CONTROL_TOOL_BIND rather than letting that listener take a
#: wildcard.
CONTROL_URL = os.environ.get("GATEWAY_CONTROL_URL", "http://172.27.0.2:8092")

# Servers are dialled BY NAME, and that is the identity per-tool policy is keyed on
# (DESIGN.md, "Per-server identity has two different answers"). The gateway is never
# given a server's address; where the name may LEAD is ``MCP_NET``'s business. The
# port and path come from each roster entry (``check_endpoint``).

#: The path shape `policy._endpoint_error` holds registration to, used with
#: ``fullmatch`` (the comment there says why it is spelled this way). Held equal to it
#: by tests/test_tool_discovery.py.
_PATH_RE = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*")
_PATH_MAX_LEN = 128


def _network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Strict: masking host bits off would read ``172.28.0.0/2`` as ``128.0.0.0/2``,
    which contains sandbox-net, the network ``MCP_NET`` exists to keep credentials
    off."""
    try:
        return ipaddress.ip_network(raw)
    except ValueError as exc:
        raise SystemExit(
            f"tool-gateway: GATEWAY_MCP_NET {raw!r} is not a CIDR ({exc}). It decides "
            f"where a server's credential may be sent. Refusing to start (fail "
            f"closed).") from exc


#: The one network a server's credential may be sent to. A server is single-homed on
#: mcp-net, but its NAME is not: Docker's embedded DNS answers from every network the
#: querier shares, and the gateway also sits on sandbox-net, where the agent lives. A
#: container there carrying a server's name or alias would be handed that server's
#: bearer token. Nothing creates one today — the launchers set only `--name` — and
#: that is a fact about the launchers, so the address is checked here instead:
#: placement, not DNS, decides where a credential goes. Held equal to compose's
#: `mcp-net` subnet by tests/test_topology.py.
MCP_NET = _network(os.environ.get("GATEWAY_MCP_NET", "172.28.0.0/24"))

#: Where a server's credential lives, DERIVED from the server name and never read
#: from the store. A free-text path in a store row would let a forged config write
#: point one server at another server's credential; deriving makes that impossible
#: rather than validated-against (DESIGN.md, "The secret's path is derived").
SECRETS_DIR = os.environ.get("GATEWAY_SECRETS_DIR", "/run/dockade/secrets")

#: Every network call here is a diagnostic on a timer, so a slow peer must cost a
#: report rather than a thread. Short on purpose: these are all sibling containers on
#: a local bridge, where a second is already an eternity.
TIMEOUT = gateway_settings.seconds(
    "GATEWAY_DISCOVERY_TIMEOUT", 5,
    "It bounds reading the roster and each server's tool list; at 0 the time is up "
    "before anything is sent.")

#: The most of one reply read, in bytes: every byte of the body counts, SSE comments,
#: pings and the server's requests included. Discovery's replies have a lower one
#: (``LISTING_MAX``). A reply is held whole before its outcome is recorded, so without a
#: cap one large enough would take the gateway down first. 16 MiB because Claude Code
#: reads no MCP response past 16 MB: a bigger result would cost the gateway memory and
#: reach nobody.
#:
#: The ceiling is a judgement, below where Python fails: a reply that names no length is
#: read with this as the read's size, reserved up front, and one that cannot be reserved
#: raises MemoryError or OverflowError, which nothing on that path catches. It is no
#: promise that a reply so large fits the container's memory.
REPLY_MAX = gateway_settings.count(
    "GATEWAY_REPLY_MAX", 16 << 20,
    "It caps the bytes read of one server's reply: at 0 every reply would be refused, "
    "and a read far past 1 GiB cannot be reserved.", low=1, high=1 << 30)

#: The same for each reply of a discovery round, where ``REPLY_MAX`` is not lower. A
#: listing costs more than a call's reply of its size: it is kept between rounds
#: (``surface.publish``), read again beside the one kept, and served with text added to
#: each entry (``surface.curate``). 1 MiB keeps the costliest shape found, served between
#: rounds, within the quarter of the gateway's default memory limit that the costliest
#: call's reply leaves free; served during a round it is slightly over the quarter, and
#: still under the limit beside that call. It is nine times the largest real listing
#: measured (all in NOTES.md).
LISTING_MAX = 1 << 20


#: Key for the per-process HMAC identifying which auth header opened a session, so
#: credential rotation is detected without keeping the secret in memory. Never printed,
#: logged, or persisted.
_AUTH_TAG_KEY = os.urandom(32)


def _auth_tag(headers: dict[str, str]) -> str:
    """HMAC-SHA256 over the built auth headers (name and value), keyed per process."""
    canonical = json.dumps(sorted(headers.items()), separators=(",", ":")).encode()
    return hmac.new(_AUTH_TAG_KEY, canonical, hashlib.sha256).hexdigest()


class DiscoveryError(Exception):
    """A server could not be enumerated or a call could not complete, with a reason fit
    to print.

    Carried rather than raised through in discovery: one failing server must not stop
    the others being reported, and the failure is itself a finding an operator wants to
    see next to the rest.

    ``kind`` exists for the OUTCOME audit and for nothing else. It separates
    ``timeout`` (no answer in time once connected), ``too-large`` (reply past
    its size cap, ``_Reply``: the server answered and the call most likely ran), and
    ``transport-error`` (everything else: pre-dial refusals, refused connects, lost
    connections after the connect, HTTP errors, and unparseable or non-HTTP replies).
    Within ``transport-error``, the message carries which side of the connect the
    failure fell on: ``unreachable`` and ``nothing was sent`` before it (``_placed``,
    ``_body``, ``auth_header``, ``Deadline.never_sent``, an unregistered connect
    failure), and ``may have run`` after it (a connection lost once registered, or a
    reply that is not HTTP — ``_dial``). Reading that split from the reason rather than
    a status of its own keeps the status vocabulary unchanged: ``transport-error``
    already holds post-send failures like an HTTP 5xx, and nothing in the gateway or
    control plane parses the reason.

    ``status`` is the HTTP status a server refused the request with, and None for every
    other failure: ``sessions`` tells a 400 (a session is needed) and a 404 (the
    session expired) from the rest by it, never by the text, except
    ``credential_changed``, which marks a dial stopped before sending because the
    credential built for it did not match the session's.

    ``refusal`` is the JSON-RPC error a 4xx carried, its server's credential hidden
    (``_hide``), and None for every other failure. Read only for a request in revision
    2026-07-28, which sends its protocol errors so (``_exchange``)."""

    def __init__(self, message: str, kind: str = "transport-error",
                 status: int | None = None, credential_changed: bool = False,
                 refusal: dict | None = None):
        super().__init__(message)
        self.kind = kind
        self.status = status
        self.credential_changed = credential_changed
        self.refusal = refusal


#: What the control plane can do wrong on a call this module makes: no answer
#: (``URLError`` is an ``OSError``), a reply that is not HTTP or is cut short, one past
#: ``CONTROL_REPLY_MAX`` (a ``ValueError``), and a body that will not parse, too deep
#: included (a ``RuntimeError``, not a ``ValueError``). The same tuple as
#: ``execute._ask_control``'s; anything outside it is a bug, and raises.
_CONTROL_FAILURES = (OSError, http.client.HTTPException, ValueError, RecursionError)


def fetch_roster() -> list[dict]:
    """The enabled servers and their rules, from the control plane's tool bridge.

    A body that parses to something other than a list is refused with a
    ``ValueError``, the class a body that will not parse raises, so ``poll`` reports
    both the same way.

    Pulled, never pushed. The control plane has no leg on this container's networks
    and must not be given one — a push would mean the crown jewel dialling the
    agent-facing service, which is the lateral edge the bind guard exists to
    prevent."""
    request = urllib.request.Request(  # noqa: S310 - fixed http:// scheme, not user input
        f"{CONTROL_URL}/tool/roster", headers={"Accept": "application/json"})
    # The timeout bounds each wait on the socket, not the whole request, so a peer that
    # kept sending could hold this thread longer. Accepted for the control plane: it is
    # the trusted authority, its replies are small, and it has easier ways to stop the
    # gateway than trickling.
    try:
        with CONTROL_OPENER.open(request, timeout=TIMEOUT) as response:
            roster = json.loads(read_control_reply(response))
    except urllib.error.HTTPError as exc:
        exc.close()
        raise
    if not isinstance(roster, list):
        raise ValueError(f"a {type(roster).__name__} where a list was expected")
    return roster


def check_name(server: str) -> str:
    """The server name, or a refusal — validated HERE and not only at registration.

    The control plane already holds registration to a DNS label
    (``policy._server_name_error``), and this checks it again because the two are
    different processes and this one uses the string to build a FILESYSTEM PATH and a
    URL. Trusting a peer's validation for that is the shape of bug where the peer is
    later given a second write path; the check costs a regex and removes the question.
    A DNS label cannot contain ``/``, ``.`` or a null, so a name that passes cannot
    leave SECRETS_DIR."""
    if not _SERVER_RE.fullmatch(server or ""):
        raise DiscoveryError(
            f"{server!r} is not a DNS label, so it names neither a container to dial "
            f"nor a file to read")
    return server


def check_endpoint(endpoint) -> tuple[int, str]:
    """A roster entry's port and path, or a refusal — checked here for ``check_name``'s
    reason. The path is appended to the URL after the checked address, so a path that
    could end the authority would send the credential to a host ``_placed`` never saw.

    No default for a missing endpoint: the control plane always sends one, and a roster
    without it is not one this code was written against."""
    port = endpoint.get("port") if isinstance(endpoint, dict) else None
    path = endpoint.get("path") if isinstance(endpoint, dict) else None
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise DiscoveryError(f"the roster gives no usable port ({port!r})")
    if (not isinstance(path, str) or len(path) > _PATH_MAX_LEN
            or not _PATH_RE.fullmatch(path) or {".", ".."} & set(path.split("/"))):
        raise DiscoveryError(f"the roster gives no usable path ({path!r})")
    return port, path


def entry_fault(entry) -> str | None:
    """Why a roster entry cannot be read, or None if it can.

    Only the shape every reader of an entry relies on: ``reconcile``, ``post``,
    ``surface.curate`` and ``surface.publish`` index these fields directly. A failure
    in the first two is one failed server under ``reconcile_all``'s guard, but one in
    ``curate`` or ``publish``, or the guard's own read of a non-object entry, ends the
    whole round; checked first, these shapes fail none of them. The name's validity
    and the endpoint stay with ``check_name`` and ``check_endpoint``, at each dial.
    Absent ``tools`` is no rules and absent or null ``auth`` is no descriptor, as the
    readers take them; extra keys are ignored. The reasons are fixed words, quoting
    nothing from the entry."""
    if not isinstance(entry, dict):
        return "the roster entry is not an object"
    if not isinstance(entry.get("server"), str):
        return "the roster entry's \"server\" is not a string"
    if "tools" in entry:
        rules = entry["tools"]
        if not isinstance(rules, list):
            return "the roster entry's \"tools\" is not a list"
        for rule in rules:
            if not isinstance(rule, dict):
                return "a rule in the roster entry's \"tools\" is not an object"
            if not isinstance(rule.get("tool"), str):
                return "a rule in the roster entry's \"tools\" has no string \"tool\""
            if not isinstance(rule.get("action"), str):
                return "a rule in the roster entry's \"tools\" has no string \"action\""
    if entry.get("auth") is not None and not isinstance(entry["auth"], dict):
        return "the roster entry's \"auth\" is not an object"
    return None


def entry_name(entry, position: int) -> str:
    """What a report and a push call a roster entry: its ``server`` when that is a
    string, otherwise ``roster entry N`` from its 1-based ``position``. The placeholder
    holds a space, so it is no DNS label: no real server shares it, and the control
    plane's inventory skips it as it skips any invalid name."""
    server = entry.get("server") if isinstance(entry, dict) else None
    return server if isinstance(server, str) else f"roster entry {position}"


def secret_path(server: str) -> str:
    """Where a server's token lives. One definition, because it is quoted in errors as
    well as opened, and an error naming a path nobody reads is worse than none."""
    return os.path.join(SECRETS_DIR, f"{check_name(server)}.json")


def expiry_path(server: str) -> str:
    """Where a server's recorded credential expiry lives, derived from the server name
    beside ``secret_path``."""
    return os.path.join(SECRETS_DIR, f"{check_name(server)}.expiry")


#: An RFC 3339 timestamp with an explicit offset (``Z`` or ``+HH:MM`` / ``-HH:MM``).
#: Naive stamps are refused here because the host-side recorder always emits UTC.
_RFC3339_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})"
)


def credential_expiry(server: str) -> tuple[float | None, bool]:
    """The server's recorded credential expiry as ``(epoch_or_none, unusable)``.

    Never raises. Three outcomes:
    - ``(None, False)``: no ``<server>.expiry`` record exists (today's behaviour).
    - ``(epoch, False)``: valid JSON object with an RFC 3339 ``expires_at`` string.
    - ``(None, True)``: invalid server name, unreadable file, bad JSON, or wrong shape.
    """
    try:
        path = expiry_path(server)
    except DiscoveryError:
        return None, True
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return None, False
    except (OSError, ValueError, RecursionError):
        return None, True
    if not isinstance(data, dict):
        return None, True
    raw = data.get("expires_at")
    if not isinstance(raw, str) or not _RFC3339_RE.fullmatch(raw):
        return None, True
    iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            return None, True
        epoch = dt.astimezone(datetime.timezone.utc).timestamp()
    except (OverflowError, OSError, ValueError):
        return None, True
    if not math.isfinite(epoch):
        return None, True
    return epoch, False


def credential_digest(roster: list[dict]) -> str:
    """Serialization of each roster server's recorded credential expiry, compared
    beside ``roster_digest`` so a renewal or clear pushes within one roster poll."""
    records = {}
    for entry in roster:
        server = entry.get("server") if isinstance(entry, dict) else None
        if isinstance(server, str):
            expires_at, unusable = credential_expiry(server)
            records[server] = [expires_at, unusable]
    return json.dumps(records, sort_keys=True, separators=(",", ":"))


def _credential_claim(server: str) -> dict:
    """What the inventory push carries for ``server``'s recorded credential expiry."""
    expires_at, unusable = credential_expiry(server)
    return {"expires_at": expires_at, "unusable": unusable}


def read_secret(server: str) -> str | None:
    """A server's token, or None if no file is there.

    The filename IS the server name, which is also the container name — one string
    doing all three jobs (dialled, keyed on, derived from), which is what makes
    cross-wiring impossible rather than validated-against: nothing in the roster, and
    nothing in the store behind it, contributes a path component.

    Note there is no ``mcp-`` prefix added here. The prefix is already part of the
    name (`mcp-github` is the container), so adding one would look for
    ``mcp-mcp-github.json`` — which is the file the Makefile's probe helper does NOT
    write. DESIGN.md said otherwise until this was implemented against it.

    THREE outcomes, not two, and keeping them apart is the whole point. A missing file
    is None — "configured, secret missing" is a state an operator needs reported, since
    it otherwise surfaces as an upstream 401 that reads like a policy problem
    (DESIGN.md, "What the UI can say without ever seeing a value"). An unreadable one
    and a file of the wrong SHAPE are both errors, and they name different fixes:
    permissions on the one hand, file contents on the other. A token that cannot be
    sent in a header is the wrong shape too: refused here, naming the file.

    Collapsing the third into the second is what this function did first, and it sent
    its reader looking for a file that was sitting right there."""
    path = secret_path(server)
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return None
    # RecursionError: a file nested too deep to parse, a RuntimeError, not a ValueError.
    except (OSError, ValueError, RecursionError) as exc:
        raise DiscoveryError(f"secret file {path} is unreadable: {exc}") from exc
    token = isinstance(data, dict) and data.get("token")
    if not token:
        raise DiscoveryError(
            f"{path} has no 'token'. The file holds secret material and nothing else — "
            f'{{"token": "...", "note": "..."}} — because the header name and template '
            f"are the DESCRIPTOR, and that is registered in the control plane rather "
            f"than kept beside the credential")
    # Refused here, naming the file, rather than left to fail inside http.client as a
    # bare UnicodeEncodeError or ValueError. The token itself is never quoted.
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        raise DiscoveryError(
            f"{path} holds a 'token' that cannot be sent in a header: it must be "
            f"printable ASCII with no spaces or line breaks")
    return token


def auth_header(auth: dict, secret: str | None, where: str = "") -> dict[str, str]:
    """The Authorization-style header a descriptor asks for, with the secret applied.

    The descriptor is the whole per-server difference — header NAME and TEMPLATE come
    from the store, so `Bearer {secret}`, `token {secret}` and an `X-Api-Key` all work
    with no branch on which server this is."""
    if auth.get("type") != "header":
        return {}
    if secret is None:
        # Names the actual path. The placeholder this used to print was unresolvable by
        # the person reading it, which is the one thing an error message must not be.
        # Neither this message nor the one below quotes the header's name: a credential
        # pasted into that field is the credential, and both reach the inventory, the
        # audit and the agent.
        raise DiscoveryError(
            "auth descriptor wants a header but there is no file at "
            f"{where or SECRETS_DIR}")
    name = auth.get("header") or "Authorization"
    template = auth.get("template") or "{secret}"
    value = template.replace("{secret}", secret)
    # Refused here for two reasons. A bare CR or LF, or a non-latin-1 character, makes
    # http.client refuse, quoting the whole value, secret included, and that message
    # would reach the inventory, the audit and the agent. NUL, tab, DEL and C1 it
    # sends as they are, and a CR or LF before a space or tab as a folded line, so a
    # row stored before registration refused them would reach the upstream as a
    # malformed header and come back as an opaque error. This message quotes none of
    # the header's name, the template, the secret and the character.
    if _unsendable_char(value) is not None:
        raise DiscoveryError(
            "auth descriptor's template builds a header value that cannot be sent (a "
            "control character, or a character outside printable latin-1) for the "
            f"credential at {where or SECRETS_DIR}")
    return {name: value}


# The control plane's own rule, which refuses these at registration: its
# ``policy._unsendable_char`` docstring gives the reasoning. Two images, no shared
# module, so it is written once in each and held equal by
# tests/test_tool_discovery.py, as ``_PATH_RE`` is.
def _unsendable_char(value: str) -> tuple[int, str] | None:
    """The first character of ``value`` that cannot be in a header value the gateway
    sends, with its position counted from 1, or None."""
    for i, ch in enumerate(value, 1):
        if ch > "\u00ff" or not ch.isprintable():
            return i, ch
    return None


def _credential_forms(auth: dict[str, str], secret: str | None) -> re.Pattern | None:
    """What ``_hide`` replaces for a request sent with ``auth``, the header
    ``auth_header`` built from ``secret``: the header's whole value and the bare secret,
    each as sent and as JSON escapes it. None when no credential is sent.

    Longest first: a pattern takes its first alternative that matches, and the bare
    secret can start the whole value, leaving the rest of it in view."""
    if not auth:
        return None
    sent = [*auth.values(), secret]
    forms = {*sent, *(json.dumps(form)[1:-1] for form in sent)}
    return re.compile("|".join(map(re.escape, sorted(forms, key=len, reverse=True))))


def _hide(value, credential: re.Pattern | None):
    """``value``, text or decoded JSON a server sent, with every match of ``credential``
    (``_credential_forms``) replaced by ``[redacted]``. For error text only, and before
    anything cuts or escapes it, which could leave part of a credential behind.

    Not a hash, as a session id gets: one of a weak secret can be guessed against
    offline. An object or array is changed in place, keys included, by a loop: the
    decoder accepts nesting a recursive walk does not survive."""
    if credential is None:
        return value

    def shown(item):
        if isinstance(item, str):
            return credential.sub("[redacted]", item)
        if isinstance(item, (dict, list)):
            pending.append(item)
        return item

    pending: list[dict | list] = []
    value = shown(value)
    while pending:
        held = pending.pop()
        if isinstance(held, dict):
            members = [(shown(key), shown(item)) for key, item in held.items()]
            held.clear()
            held.update(members)
        else:
            held[:] = map(shown, held)
    return value


#: An SSE line end: CRLF, CR or LF.
_LINE_END = re.compile(rb"\r\n|\r|\n")

#: A ``data:`` field at the start of a body or of a line, by ``_LINE_END``'s line ends.
_SSE_DATA_LINE = re.compile(rb"(?:\A|[\r\n])data:")


def _join_and_clear(parts: list[bytes]) -> bytes:
    """Join ``parts`` and drop its references before returning, so ``_lines`` holds no
    chunks of a line across its yield."""
    joined = b"".join(parts)
    parts.clear()
    return joined


def _decode_event(data: list[bytes]) -> str:
    """Join ``data`` lines, drop their references, and decode once as UTF-8."""
    joined = data.pop() if len(data) == 1 else b"\n".join(data)
    data.clear()
    return joined.decode("utf-8", "replace")


def _lines(stream) -> Iterator[bytes]:
    """The lines of an SSE reply as they arrive, without their ends, split on bytes.

    Each read returns what has arrived, so a line is yielded as soon as it ends rather
    than when the stream does. Neither CR nor LF occurs inside a multi-byte UTF-8
    sequence, so a split here never cuts a character; a read can, which is why nothing
    is decoded until its event is whole (``_events``). A CR that ends one read and an
    LF that starts the next are one line end, not two.

    A line's chunks are cleared before it is yielded (``_join_and_clear``), and no
    local holds the yielded bytes, so the caller can release them before the next line
    arrives."""
    parts: list[bytes] = []
    after_cr = False
    while chunk := stream.read1(_CHUNK):
        if after_cr and chunk.startswith(b"\n"):
            chunk = chunk[1:]
        start = 0
        for end in _LINE_END.finditer(chunk):
            parts.append(chunk[start:end.start()])
            start = end.end()
            yield _join_and_clear(parts)
        parts.append(chunk[start:])
        after_cr = chunk.endswith(b"\r")
    if any(parts):
        yield _join_and_clear(parts)


def _events(stream) -> Iterator[str]:
    """The data of each event in an SSE reply, by the spec's rules rather than by line,
    each decoded once it is whole: an event ends at a blank line, its ``data`` lines
    join with a newline, the space after the colon is optional, and ``event:``, ``id:``
    and ``:`` comments are not data. A last event with no blank line after it still
    counts when the stream ends.

    Each data line's prefix is sliced once rather than twice, and ``line`` is dropped
    at the end of every iteration (including before the final yield when the stream
    has no trailing blank line); ``_decode_event`` clears ``data`` before decoding."""
    data: list[bytes] = []
    for line in _lines(stream):
        if not line:
            if data:
                yield _decode_event(data)
        elif line.startswith(b"data:"):
            data.append(line[6:] if line.startswith(b"data: ") else line[5:])
        del line
    if data:
        yield _decode_event(data)


def _is_request_id(value) -> bool:
    """Whether ``value`` can be a request's id: a string or an integer, and not a bool,
    which is an int to Python and not to JSON-RPC."""
    return isinstance(value, str) or (isinstance(value, int)
                                      and not isinstance(value, bool))


def _response(bodies: Iterable[str], request_id: int, on_request,
              session_id: str | None = None,
              credential: re.Pattern | None = None) -> dict:
    """The JSON-RPC response to request ``request_id`` among ``bodies``, one message
    each, handing each request a server sends to ``on_request`` as it comes, before the
    next body is read. It returns at the response and reads no further.

    THE RESPONSE, NOT THE FIRST MESSAGE. A stream may carry other messages ahead of it
    — a progress or log notification, a request from the server — and the response is
    the one with no ``method`` whose id is ours (or null, which is how a server answers
    a request it could not parse). Taking the first event read a notification as the
    reply, and recorded a call that ran as one with no result. A request has a
    ``method`` and an id that is a string or an integer; anything else, a response to
    another id included, is passed over.

    A body that is no message is quoted in the error, with ``session_id``, if given, as
    its hash and ``credential`` hidden (``_redact_session``). A JSON-RPC error is returned
    as the server sent it: ``_exchange`` hides the credential in that."""
    problem = None
    for body in bodies:
        if not body.strip():
            continue
        try:
            message = json.loads(body)
        except ValueError:
            # The failure mode worth naming: a bad bearer comes back as a bare line of
            # prose with no JSON at all, so the parse error is the symptom and the
            # prose is the diagnosis. Carry the prose.
            problem = problem or (f"not an MCP reply — the server said: "
                                  f"{_redact_session(body, session_id, 200, credential)!r}")
            continue
        if not isinstance(message, dict):
            # Valid JSON, wrong shape — a bare string, a list, null. Everything
            # downstream assumes an object. An AttributeError there once escaped
            # `reconcile` (which catches only DiscoveryError) and killed the reconcile
            # thread with its healthcheck still green, and once escaped `_run` past the
            # outcome record, so an approved call that answered oddly left no row.
            problem = problem or (f"not an MCP reply — expected a JSON object, the "
                                  f"server sent {type(message).__name__}: "
                                  f"{_redact_session(body, session_id, 200, credential)!r}")
            continue
        ident = message.get("id")
        if "method" not in message:
            if ident is None or (not isinstance(ident, bool) and ident == request_id):
                return message
        elif _is_request_id(ident):
            on_request(message)
    raise DiscoveryError(problem or "the reply carried no response to the request")


def _unanswered(_request: dict) -> None:
    """A request nothing answers. In a reply read whole, the server had ended the reply
    by the time it was read, so there is nothing left to answer it for. In revision
    2026-07-28 a server sends none, and a client may not post a response to one."""


def read_reply(stream, content_type: str | None, request_id: int, on_request, *,
               session_id: str | None = None,
               credential: re.Pattern | None = None) -> dict:
    """The JSON-RPC response to request ``request_id`` out of a server's reply, given
    as a binary stream and its Content-Type. No network of its own: ``on_request`` is
    handed each request the server sends ahead of the response, to answer or, as
    ``_unanswered`` does, to leave.

    ``text/event-stream`` (with any parameters) is read event by event and left at the
    response, without waiting for the stream to end: a stateful server sends a request
    on a call's own stream and holds the call until it is answered, and may keep the
    stream open after the response (NOTES.md, "A stateful MCP server talks back on a
    call's stream"). Any other type is read whole (``response_message``).

    ``session_id`` is the session the reply belongs to, and ``credential`` the pattern of
    the credential its request carried: an error quoting the reply shows the one's hash
    and hides the other (``_response``).

    Bounds are the stream's, not this reader's: ``_exchange`` hands it a ``_Reply``,
    whose reads stop at the request's size cap and at its deadline, so each event
    before the cap is still parsed as it arrives."""
    media = (content_type or "").partition(";")[0].strip().lower()
    if media == "text/event-stream":
        return _response(_events(stream), request_id, on_request, session_id, credential)
    return response_message(stream.read(), request_id, session_id=session_id,
                            credential=credential)


def response_message(raw: bytes, request_id: int, *,
                     session_id: str | None = None,
                     credential: re.Pattern | None = None) -> dict:
    """The JSON-RPC response to request ``request_id`` out of a reply read whole, SSE
    or plain JSON, by ``_response``'s rules, ``session_id`` and ``credential`` among
    them.

    Both shapes are accepted because a reply not labelled `text/event-stream` may still
    be framed as SSE, and a bare JSON body is legal for this transport: a reader that
    silently failed on either would be worse than one that kept working. A request in
    such a body goes unanswered, since the server ended the reply before it was read.
    ``raw`` is already bounded: ``_exchange`` reads it whole only to the request's size
    cap (``_Reply.read``). On the plain-JSON path, the reference to ``raw`` is dropped
    after decoding and before ``strip`` and parsing, so only the decoded text and the
    parsed message overlap (``read_reply`` keeps no reference of its own)."""
    if _SSE_DATA_LINE.search(raw):
        return _response(_events(io.BytesIO(raw)), request_id, _unanswered, session_id,
                         credential)
    body = raw.decode("utf-8", "replace")
    del raw
    body = body.strip()
    if not body:
        raise DiscoveryError("empty reply — not an MCP response")
    return _response([body], request_id, _unanswered, session_id, credential)


def _refusal(reply) -> dict | None:
    """The JSON-RPC error in the body of a refused request, or None if it holds none.

    Taken whatever id it carries: a request refused unread is answered under none, or
    under one of the server's own (NOTES.md, "The reference SDK's servers and MCP
    revision 2026-07-28"), and one POST has one answer. ``reply`` is a ``_Reply``, so the
    read stops at the request's size cap and at the deadline."""
    raw = reply.read()
    bodies = (_events(io.BytesIO(raw)) if _SSE_DATA_LINE.search(raw)
              else [raw.decode("utf-8", "replace")])
    for body in bodies:
        # Too deep to parse is no error anyone can read: a RuntimeError, not a ValueError.
        with contextlib.suppress(ValueError, RecursionError):
            message = json.loads(body)
            if isinstance(message, dict) and isinstance(message.get("error"), dict):
                return message["error"]
    return None


def parse_tools(message: dict) -> list[dict]:
    """The tool list out of the response to ``tools/list``, as ``post`` returns it."""
    if "error" in message:
        raise DiscoveryError("server returned an error: "
                             f"{sessions.quoted_error(message['error'], None)}")
    result = message.get("result")
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        # `{"result": null}`, `{"result": []}`, a `tools` that is not a list: none of
        # them is "this server exposes nothing", which is the claim an empty list
        # makes and which `reconcile` then pushes as the inventory.
        raise DiscoveryError("the reply carried no tool list")
    return tools


class Deadline:
    """When a request, or a sequence of them, must have its reply: ``seconds`` from
    now, on the monotonic clock. One is handed to every request on a path that shares
    a bound, so each gets what the others left."""

    def __init__(self, seconds: float):
        self.budget = seconds
        self.end = time.monotonic() + seconds

    def remaining(self) -> float:
        return self.end - time.monotonic()

    def passed(self) -> bool:
        return self.remaining() <= 0

    def overrun(self, server: str) -> DiscoveryError:
        """What a reply not complete by this deadline is recorded as: ``timeout``, the
        word for a request that was out and may have run."""
        return DiscoveryError(
            f"no complete reply from {server} within {round(self.budget, 1)}s",
            kind="timeout")

    def never_sent(self, server: str) -> DiscoveryError:
        """What a dial that ran out of time before its socket connected is recorded
        as: ``transport-error``, since no byte of the request was written, so it
        cannot have run."""
        return DiscoveryError(
            f"no connection to {server} within {round(self.budget, 1)}s; nothing was "
            f"sent")


class _Overrun(Exception):
    """A dial's deadline passed: raised where that is found, and turned by ``_dial``
    into the deadline's ``overrun`` once the socket had connected, its ``never_sent``
    before. Not an OSError, so urllib passes it through unwrapped."""


class _Watch:
    """One dial's place under the watchdog: its deadline, its socket once connected,
    whether the watchdog shut that socket down, and any read failure ``_Reply``
    saw."""

    def __init__(self, deadline: Deadline):
        self.deadline = deadline
        self.sock: socket.socket | None = None
        self.registered = False
        self.fired = False
        self.read_error: BaseException | None = None

    def check(self) -> None:
        """Raise ``_Overrun`` if the watchdog has fired: whatever a read returned
        after that, a short body or the end of the stream, is the cut, not the
        server's reply."""
        if self.fired:
            raise _Overrun()


# One thread for every dial in flight, not one per dial. A read in http.client loops
# over many socket reads, each with a fresh per-operation timeout, so a server sending
# a byte at a time is never timed out by the socket: the bound has to come from
# outside the read. The watchdog shuts the socket down at its deadline, which ends
# whatever read is blocked on it. It holds socket objects, never descriptor numbers,
# so a socket http.client has already closed costs an OSError, ignored, and never a
# shutdown of a descriptor reused since.
_WATCH_LOCK = threading.Condition()
_WATCHED: list[tuple[float, int, _Watch]] = []
_WATCH_ORDER = itertools.count()
_WATCHER: threading.Thread | None = None


def _watch(watch: _Watch, sock: socket.socket) -> None:
    """Put a connected socket under the watchdog until its deadline, starting the
    watchdog if no dial has it running."""
    global _WATCHER
    with _WATCH_LOCK:
        watch.sock, watch.registered = sock, True
        heapq.heappush(_WATCHED, (watch.deadline.end, next(_WATCH_ORDER), watch))
        if _WATCHER is None:
            # Named only once it runs: a start that raises (no thread to be had)
            # fails this dial, and the next one tries again.
            watcher = threading.Thread(target=_watchdog, name="dial-watchdog",
                                       daemon=True)
            watcher.start()
            _WATCHER = watcher
        _WATCH_LOCK.notify()


def _unwatch(watch: _Watch) -> None:
    """Take a finished dial off the watchdog, so its socket is not held to its
    deadline."""
    with _WATCH_LOCK:
        watch.sock = None
        kept = [item for item in _WATCHED if item[2] is not watch]
        if len(kept) != len(_WATCHED):
            _WATCHED[:] = kept
            heapq.heapify(_WATCHED)
            _WATCH_LOCK.notify()


def _watchdog() -> None:
    """Shut each watched socket down at its deadline, earliest first; exit once none
    is left."""
    global _WATCHER
    with _WATCH_LOCK:
        # However it exits, so the next dial starts another.
        try:
            while _WATCHED:
                end, _order, watch = _WATCHED[0]
                wait = end - time.monotonic()
                if wait > 0:
                    _WATCH_LOCK.wait(wait)
                    continue
                heapq.heappop(_WATCHED)
                # Fired before the shutdown, so a read the shutdown ends sees it.
                watch.fired = True
                with contextlib.suppress(OSError):
                    watch.sock.shutdown(socket.SHUT_RDWR)
                watch.sock = None
        finally:
            _WATCHER = None


class _BoundedConnection(http.client.HTTPConnection):
    """An HTTP connection whose dial is bound by its ``_Watch``'s deadline: the
    connect waits only what remains, and the socket is under the watchdog from the
    moment it connects until ``_dial`` exits."""

    def __init__(self, *args, watch: _Watch, **kwargs):
        super().__init__(*args, **kwargs)
        self._watch_of = watch

    def connect(self):
        remaining = self._watch_of.deadline.remaining()
        # Nothing left ends the dial unconnected, so never sent, rather than handing
        # the socket a timeout of zero (non-blocking) or below (a ValueError).
        if remaining <= 0:
            raise _Overrun()
        self.timeout = remaining
        super().connect()
        _watch(self._watch_of, self.sock)


class _BoundedHandler(urllib.request.HTTPHandler):
    """urllib's HTTP handler, connecting through ``_BoundedConnection`` with the watch
    ``_dial`` put on the request."""

    def http_open(self, req):
        return self.do_open(functools.partial(_BoundedConnection, watch=req.watch), req)


class _Reply:
    """A server's response as ``_dial`` yields it: every byte of the body read through
    it is counted against ``reply_max``, a read the watchdog cut short is the
    overrun, and each read failure is noted on its watch so ``_dial`` can tell it apart
    from an error the caller's own body raised."""

    def __init__(self, response, server: str, watch: _Watch, reply_max: int):
        self._response = response
        self._server = server
        self._watch_of = watch
        self._max = reply_max
        self._count = 0
        self.headers = response.headers

    def _over(self) -> DiscoveryError:
        return DiscoveryError(
            f"the reply from {self._server} passed {self._max} bytes and was not read "
            f"further; the request was sent and may have run", kind="too-large")

    def _took(self, data: bytes) -> bytes:
        self._watch_of.check()
        self._count += len(data)
        if self._count > self._max:
            raise self._over()
        return data

    def _read_with(self, reader):
        try:
            data = reader()
        except (OSError, http.client.HTTPException) as exc:
            self._watch_of.read_error = exc
            raise
        return self._took(data)

    def read1(self, size: int = -1) -> bytes:
        return self._read_with(lambda: self._response.read1(size))

    def read(self) -> bytes:
        """The rest of the body, whole. A Content-Length past the cap is refused before
        anything is read. Otherwise at most one byte past the cap is asked for, and a
        body short of its Content-Length is refused as a whole read would refuse it,
        since a capped read returns it short without a word."""
        length = getattr(self._response, "length", None)
        if length is not None and length > self._max - self._count:
            raise self._over()
        data = self._read_with(lambda: self._response.read(self._max + 1 - self._count))
        if length is not None and len(data) < length:
            exc = http.client.IncompleteRead(data, length - len(data))
            self._watch_of.read_error = exc
            raise exc
        return data


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect, so a 3xx surfaces as the HTTPError it is.

    urllib's default re-issues a redirected POST as a GET to the `Location`, with every
    header but the content ones — `Authorization` included — and resolves that host
    itself, so ``_placed`` never sees where the credential goes. Two cases make that
    matter, neither needing a compromised server: a routine redirect (a trailing-slash
    301 to `http://mcp-github:8082/mcp/`) re-resolves the NAME, reopening the DNS
    question ``_placed`` closes; and a followed GET can reach anything on the gateway's
    three networks, the control plane's tool bridge included, with the start of the
    answer handed back to the agent in an error.

    Refused before the `Location` is read: urllib's own ``http_error_302`` parses it
    first, and one it cannot parse (`http://[acme]/`) raises a ValueError quoting it,
    which is no failure ``_dial`` knows. ``redirect_request`` refuses too, for a handler
    urllib may add that is not overridden here."""

    def http_error_302(self, req, fp, code, msg, headers):
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


#: The opener every dial to a tool server goes through: urlopen's default handlers, with
#: redirects refused, proxies off, and HTTP through ``_BoundedHandler``. Compose sets no
#: proxy env on the gateway, but a Docker client's `proxies` config injects one into every
#: container, and a dial through a proxy is not a dial to the address ``_placed`` chose.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                      _BoundedHandler)

#: The opener every dial to the control plane goes through, ``execute._ask_control``'s
#: included: urlopen's default handlers with proxies off, for the reason above, since
#: through an injected proxy no decision could be asked for. Not ``_OPENER``, whose
#: handler needs a ``_Watch`` on each request and whose refusal of redirects is about
#: tool servers.
CONTROL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

#: The most of one control-plane reply read, in bytes. Not ``REPLY_MAX``, which an
#: operator may set as low as 1 for tool servers: every decision would then be refused.
#: The roster is the only reply that grows, and this holds over 20,000 rules of the
#: longest tool name.
CONTROL_REPLY_MAX = 4 << 20


def read_control_reply(response) -> bytes:
    """The body of a control-plane reply, a refusal's (``HTTPError``) included.

    At most one byte past ``CONTROL_REPLY_MAX`` is asked for, and a body that has it is
    a ``ValueError``. A body short of its Content-Length is refused as a whole read
    would refuse it, since a sized read returns it short without a word, and an empty
    one would then read as an answer nobody sent."""
    length = getattr(response, "length", None)
    body = response.read(CONTROL_REPLY_MAX + 1)
    if len(body) > CONTROL_REPLY_MAX:
        raise ValueError(f"the reply passed {CONTROL_REPLY_MAX} bytes and was not read "
                         f"further")
    if length is not None and len(body) < length:
        raise http.client.IncompleteRead(body, length - len(body))
    return body


def _body(message: dict) -> bytes:
    """THE ONE PLACE a JSON-RPC message for an upstream server becomes request bytes.

    Every message the gateway sends upstream (``tools/list``, ``tools/call``, any
    handshake message, and each answer to a server's request on a call's stream) is
    encoded here before anything for it is dialled, and a call's
    own message before any session handshake its path performs: a call too deep to
    encode then opens nothing and dials nothing, and is a ``DiscoveryError`` (kind
    ``transport-error``), recorded as never sent rather than as a call that may have
    run.

    RecursionError only, a RuntimeError rather than a ValueError: the messages are
    built from parsed JSON, so a TypeError or ValueError here would be a gateway bug,
    left to ``execute._run``'s catch-all."""
    try:
        return json.dumps(message).encode()
    except RecursionError as exc:
        raise DiscoveryError(
            f"the message was nested too deeply to encode, so it was never sent, and "
            f"sending the same arguments again will fail the same way ({exc})") from exc


def _next_id() -> int:
    """A request id no earlier request in this process carried (``_IDS``)."""
    with _IDS_LOCK:
        return next(_IDS)


def post(entry: dict, message: dict, deadline: Deadline | None = None,
         envelope: dict[str, str] | None = None,
         reply_max: int | None = None) -> dict:
    """One MCP request to the server a roster entry names, returning the JSON-RPC
    response to it: ``_exchange``, its session id left unread. Enumeration and execution
    both send through here, so both resolve the same derived secret path and get the same
    errors turned into `DiscoveryError`; the difference between them is the message, the
    deadline and, for a call in revision 2026-07-28, ``envelope``: the headers
    ``modern.enveloped`` built with ``message``. Without it no header is the caller's.

    ``deadline`` bounds the whole request, its reply read to the response and every
    answer sent on the way included (``_dial``); None is a fresh ``TIMEOUT``. A caller
    with several requests on one path, as ``list_tools`` with a server that needs a
    session, passes each the same one, so each gets what the others left.

    ``reply_max`` is the most bytes of the reply read; None is ``REPLY_MAX``."""
    return _exchange(entry, message, deadline, envelope,
                     enveloped=envelope is not None, reply_max=reply_max)[0]


def _prepare(entry: dict, expected_tag: str | None = None
             ) -> tuple[str, tuple[str, int, str], dict[str, str], str,
                        re.Pattern | None]:
    """Check ``entry``'s name, endpoint and placement, then read its secret and build
    its ``Host`` and auth headers. Returns ``(server, target, headers, auth_tag,
    credential)``, the last what to hide in an error quoting the server
    (``_credential_forms``): built from the values this dial sends, so a secret rotated
    meanwhile cannot make it miss.

    THE ONE PLACE placement is checked and a credential is read before a dial, shared
    by ``_exchange`` and ``end_session`` so a DELETE makes every check a POST does and
    reads the secret only after ``_placed`` passes, once per dial. If ``expected_tag``
    is given and differs from the built auth header's tag, raises
    ``DiscoveryError(..., credential_changed=True)`` before anything is dialled."""
    server = entry.get("server")
    port, path = check_endpoint(entry.get("endpoint"))
    address = _placed(server, port)
    secret = read_secret(server)
    auth = auth_header(entry.get("auth") or {}, secret, secret_path(server))
    tag = _auth_tag(auth)
    if expected_tag is not None and not hmac.compare_digest(tag, expected_tag):
        raise DiscoveryError(
            f"the credential for {server} changed since the session was opened; "
            f"nothing was sent", credential_changed=True)
    # What urllib would have sent for the name, so the server sees the request it
    # always saw.
    headers = {"Host": f"{server}:{port}", **auth}
    return server, (address, port, path), headers, tag, _credential_forms(auth, secret)


def end_session(entry: dict, headers: dict[str, str],
                deadline: Deadline | None = None) -> None:
    """Send an HTTP DELETE to end an upstream MCP session, with every check
    ``_exchange`` makes (name, endpoint, placement, no proxy, no redirect, derived
    secret path) and no body. Any 2xx ends it; any refusal or failure raises
    ``DiscoveryError``."""
    if deadline is None:
        deadline = Deadline(TIMEOUT)
    server, target, auth_headers, _tag, credential = _prepare(entry, None)
    merged = {**auth_headers, **headers}
    with _dial(server, target, None, merged, deadline, method="DELETE",
               credential=credential):
        pass


def _exchange(entry: dict, message: dict, deadline: Deadline | None = None,
              extra: dict[str, str] | None = None,
              notification: bool = False,
              expected_tag: str | None = None,
              issued: Callable[[str], None] | None = None,
              enveloped: bool = False,
              reply_max: int | None = None) -> tuple[dict | None, str | None, str]:
    """One MCP message to the server a roster entry names: the JSON-RPC response to it,
    the reply's ``Mcp-Session-Id`` (or None for either), and the per-process HMAC tag
    of the auth header built for it.

    If ``issued`` is given and the reply carries an ``Mcp-Session-Id``,
    ``issued(id)`` is called once the headers are in and before any of the body is
    read, so the caller can still end that session if reading the body raises; the id
    is handed there rather than placed on an error.

    One of the two callers of ``_dial``, beside ``end_session``; ``_prepare`` is the one
    place placement is checked and the credential is read before either dials, so every
    property of the address check and secret path holds for enumeration, execution,
    session handshakes and session DELETEs alike. ``post`` is this for a caller that
    needs only the response; ``sessions`` adds ``extra``, the session's headers, and
    sends ``notifications/initialized`` as a ``notification``. ``_dial`` is the dial
    itself, and nothing but this function, the answers it sends, and ``end_session``
    uses it.

    ``enveloped`` says the message is in revision 2026-07-28 and ``extra`` the headers
    that repeat it. Three things then differ. The JSON-RPC error in a 4xx is read and put
    on the ``DiscoveryError`` (``refusal``). A request the server sends on the stream goes
    unanswered. And a header the server's credential also travels in refuses the request
    unsent: a server names some of those headers and the agent fills them, and one would
    otherwise replace the credential.

    ``deadline`` and ``reply_max`` as ``post``'s. The reply is read to that many bytes
    and no further (``_Reply``).

    The id is stamped here, on a copy of ``message``, and is new for every request
    (``_IDS``), so no caller can send a constant or a reused one; the response is the
    one that carries it (``read_reply``). An error quoting the reply, and a line logged
    of a request the server sends on it, show the hash of the session id sent, or of the
    one the reply issues if none was. The credential sent is hidden in such an error and
    in the response's own ``error`` (``_hide``), so every caller quotes that one hidden
    already; a ``result`` is never searched. A ``notification`` is sent without an id and
    has no response: any 2xx accepts it, its body unread. Unless ``enveloped``, a request
    the server sends on the call's stream is answered as it arrives (``_answer``), at the
    address and with the headers the call went with, ``extra`` included, and at most
    ``_REFUSALS_LOGGED`` lines are logged of them (``_capped_log``).

    The URL is built from what is checked here and from nothing else (``_dial``).
    ``check_name`` and ``check_endpoint`` run on every call, so neither the name nor
    the endpoint can move the host — checked at this choke point rather than trusted
    from the roster that supplied them.
    The address it dials is decided here too, before the credential is read
    (``_placed``), and once: an answer goes to the same address, not resolved again.
    The message is encoded before anything is resolved or dialled (``_body``), and one
    too deep to encode is a ``DiscoveryError``, never sent."""
    if deadline is None:
        deadline = Deadline(TIMEOUT)
    request_id = _next_id()
    data = _body(message if notification else {**message, "id": request_id})
    server, target, auth_headers, tag, credential = _prepare(entry, expected_tag)
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream",
               **auth_headers}
    if enveloped and {n.lower() for n in auth_headers} & {n.lower() for n in extra}:
        raise DiscoveryError(
            f"a header MCP revision 2026-07-28 sets on this request is the one the "
            f"credential for {server} travels in; nothing was sent")
    headers.update(extra or {})
    log = _capped_log(server)

    def answer(request: dict) -> None:
        _answer(server, target, headers, request, deadline, log, session_id,
                credential)

    with _dial(server, target, data, headers, deadline, credential=credential,
               read_refusal=enveloped, reply_max=reply_max) as response:
        reply_session_id = response.headers.get("Mcp-Session-Id")
        if issued is not None and reply_session_id is not None:
            issued(reply_session_id)
        if notification:
            return None, reply_session_id, tag
        session_id = headers.get("Mcp-Session-Id") or reply_session_id
        reply = read_reply(
            response, response.headers.get("Content-Type"), request_id,
            _unanswered if enveloped else answer,
            session_id=session_id, credential=credential)
        if "error" in reply:
            reply["error"] = _hide(reply["error"], credential)
        return reply, reply_session_id, tag


def _capped_log(server: str):
    """A printer for one request's lines about its server's requests: the first
    ``_REFUSALS_LOGGED`` print, then one saying the rest go unlogged."""
    lines = itertools.count(1)

    def log(text: str) -> None:
        line = next(lines)
        if line <= _REFUSALS_LOGGED:
            print(f"tool-gateway: {outcomes.printable(server)}: {text}", flush=True)
        elif line == _REFUSALS_LOGGED + 1:
            print(f"tool-gateway: {outcomes.printable(server)}: further refusals and "
                  f"undelivered answers on this request go unlogged", flush=True)
    return log


def _answer_to(request: dict) -> dict:
    """What a server's request on a call's stream is answered with: an empty result for
    ``ping``, as the spec asks, and ``_NO_SUCH_METHOD`` for anything else, quoting
    nothing of the server's. Each carries its request's id.

    Refused because the gateway declares no client capability a server could be asking
    it to use, and it must not forward a server's request to the agent instead: the
    agent is the party being governed, and a server reaching its client would ask it
    for input outside policy and the audit (root DESIGN.md, "Elicitation routes to the
    wrong human")."""
    if request["method"] == "ping":
        return {"jsonrpc": "2.0", "id": request["id"], "result": {}}
    return {"jsonrpc": "2.0", "id": request["id"], "error": dict(_NO_SUCH_METHOD)}


def _answer(server: str, target: tuple, headers: dict, request: dict,
            deadline: Deadline, log, session_id: str | None,
            credential: re.Pattern | None) -> None:
    """Answer a server's request while its call waits on the answer: a server holds a
    call open until a request it sent on the call's stream is answered (NOTES.md, "A
    stateful MCP server talks back on a call's stream").

    To ``target`` and with ``headers``, the call's own, so it goes to the address
    ``_placed`` chose for the call through the same checked dial, carrying what the
    call carried. Its status is checked and its body left unread. A refusal is a line
    in ``log``, the method escaped and capped, since it is the server's text. That text,
    and a failure's that quotes the server, shows ``session_id``, the session the call
    was sent under or its reply issues, as its hash wherever a string holds it (not a
    method that is a bare number); an answer to a reply that issues one is still sent
    without it, as the call was. The failure's text hides ``credential`` too, the pattern
    of the one the call carried; the method does not. A failed answer is a line as well
    and does not end the call: the call was sent, so its reply is still what the record
    needs, and a server left waiting ends as a timeout, the honest status for a call that
    may have run.

    Inside the call's ``deadline``: the answer gets the lesser of ``TIMEOUT`` and what
    the call has left, so no answer extends the call. Once the call's time is up the
    answer is not sent, which is a line as well, and the call ends as its overrun."""
    reply = _answer_to(request)
    # `_redacted`, since a method need not be a string, and before `printable`, whose
    # `str` of an object escapes an id inside it.
    method = outcomes.printable(
        sessions._redacted(request["method"], session_id, _METHOD_SHOWN))[:_METHOD_SHOWN]
    if "error" in reply:
        log(f"refused its {method} request on a call's stream; nothing a server asks "
            f"reaches the agent")
    if deadline.passed():
        log(f"the answer to its {method} request was not sent — "
            f"{outcomes.printable(deadline.overrun(server))[:_FAILURE_SHOWN]}")
        raise _Overrun()
    try:
        with _dial(server, target, _body(reply), headers,
                   Deadline(min(TIMEOUT, deadline.remaining())),
                   credential=credential, session_id=session_id):
            pass
    except DiscoveryError as exc:
        log(f"the answer to its {method} request was not delivered — "
            f"{outcomes.printable(exc)[:_FAILURE_SHOWN]}")


def _redact_session(text: str, session_id: str | None, shown: int,
                    credential: re.Pattern | None = None) -> str:
    """The first ``shown`` characters of ``text`` with ``credential`` hidden (``_hide``)
    and then ``session_id`` as its short hash, both before the cut and any ``repr``, so
    neither escaping nor truncation leaves a fragment or escaped copy behind
    (``sessions._redact_text``)."""
    return sessions._redact_text(_hide(text, credential), session_id, shown)


@contextlib.contextmanager
def _dial(server: str, target: tuple[str, int, str], data: bytes | None, headers: dict,
          deadline: Deadline, method: str = "POST", *,
          credential: re.Pattern | None, session_id: str | None = None,
          read_refusal: bool = False, reply_max: int | None = None):
    """``method`` (default POST) of ``data`` (or no body when None) to ``target``, an
    address, port and path ``_prepare`` checked, through ``_OPENER``, the response
    yielded open as a ``_Reply``, and every failure of the dial, its reading through
    ``_Reply`` included, turned into a ``DiscoveryError``. ``_exchange``'s, its
    answers', and ``end_session``'s alone.

    A failure the caller's own ``with``-body raises (other than a deadline overrun or
    ``_Reply``'s reads) passes through as it is rather than becoming a dial failure.

    ``credential`` is ``_prepare``'s pattern of what ``headers`` authenticate with, hidden
    wherever an error quotes the server. Required, so a new caller has to say.

    ``session_id`` is a session the caller knows of, which ``headers`` may not carry: an
    error quoting the server shows its hash. Used only when ``headers`` carry none, and
    never added to them.

    ``read_refusal`` has the body of a 4xx read for a JSON-RPC error (``_refusal``), which
    the error raised then carries and quotes. A body past the cap, or lost before its
    end, fails the dial as such a reply does, and the error still has the 4xx as its
    ``status``. One not whole by the deadline is an overrun like any other, with none.

    ``reply_max`` caps the bytes read of either body; None is ``REPLY_MAX``.

    Bound by ``deadline`` from the connect until this function exits, below
    http.client: the connect waits only what remains, and the watchdog shuts the
    socket down when the deadline passes, whatever read is under way. A deadline
    already passed dials nothing, and is never sent."""
    if deadline.passed():
        raise deadline.never_sent(server)
    if reply_max is None:
        reply_max = REPLY_MAX
    address, port, path = target
    known = headers.get("Mcp-Session-Id") or session_id
    # The URL is assembled here and nowhere else, and the scheme is a literal, so there
    # is no S310 to suppress: the address is one `_placed` has put on mcp-net, and the
    # path one `check_endpoint` let through.
    host = f"[{address}]" if ":" in address else address
    request = urllib.request.Request(f"http://{host}:{port}{path}", data=data,
                                     headers=headers, method=method)
    watch = request.watch = _Watch(deadline)
    body_error: Exception | None = None
    refusal: dict | None = None
    refused: int | None = None  # the status of a refusal whose body is being read
    try:
        try:
            try:
                try:
                    # The timeout is replaced at the connect by what then remains.
                    opened = _OPENER.open(request, timeout=deadline.budget)
                except urllib.error.HTTPError as exc:
                    if read_refusal and 400 <= exc.code < 500:
                        refused = exc.code
                        with contextlib.closing(exc):
                            try:
                                refusal = _hide(
                                    _refusal(_Reply(exc, server, watch, reply_max)),
                                    credential)
                            except DiscoveryError as over:
                                over.status = refused
                                raise
                    raise
                with opened as response:
                    try:
                        yield _Reply(response, server, watch, reply_max)
                    except Exception as exc:
                        body_error = exc
                        raise
            except Exception as exc:
                # THE DEADLINE FIRST. Once the watchdog has shut the socket down, any
                # failure is that cut, never what the server sent; a socket timeout only
                # beat the watchdog to it. Which side of the connect it fell on is read off
                # the watch, not off how urllib spelled it: urllib wraps a send after the
                # connect in URLError just as it wraps the connect. Connected (the watchdog
                # fires only on a connected socket), the request may be out, so it is
                # `timeout`: an approved write may have landed. Not connected, nothing was
                # written.
                if isinstance(exc, _Overrun) or watch.fired or _timed_out(exc):
                    if watch.registered:
                        raise deadline.overrun(server) from exc
                    raise deadline.never_sent(server) from exc
                raise
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
            # A failure thrown into the yield that `_Reply`'s own reads did not raise
            # is the caller's (e.g. a broken stdout in `_capped_log`), not the dial's.
            if exc is body_error and exc is not watch.read_error:
                raise
            if isinstance(exc, urllib.error.HTTPError):
                # The reason phrase and the Location are the SERVER'S text, and this
                # message is printed to the log an operator reads: repr, so a CR or an
                # escape sequence cannot forge a line there, and after the explanation,
                # so a long one cannot push that out of the 200 characters inventory
                # keeps. Each is capped at 60 characters AFTER repr, since latin-1
                # decodes non-printable bytes to 4-char escapes. That leaves room for
                # the head of the second failure in `sessions.request`'s "{first}; then
                # {exc}", whose first is always a 400, and for a whole redirect message
                # of its own unless the server's name is over 25 characters, when the
                # Location's tail is what is lost. Closed at once so a refused request
                # frees its socket immediately.
                try:
                    code, reason = exc.code, exc.reason
                    location = (exc.headers.get("Location")
                                if 300 <= code < 400 else None)
                    # With no session known, the one a refused `initialize` issues.
                    quoted = known or exc.headers.get("Mcp-Session-Id")
                finally:
                    exc.close()
                if 300 <= code < 400:
                    where = (f"to {_redact_session(location, quoted, 60, credential)!r:.60}"
                             if location is not None else "with no Location")
                    raise DiscoveryError(
                        f"HTTP {code} from {server}, a redirect, not followed: its "
                        f"credential goes only to the address it was dialled on; it "
                        f"pointed {where}", status=code) from exc
                reason = _redact_session(reason, quoted, 60, credential)
                said = ("" if refusal is None
                        else f": {sessions.quoted_error(refusal, quoted)}")
                raise DiscoveryError(f"HTTP {code} from {server} — {reason!r:.60}{said}",
                                     status=code, refusal=refusal) from exc
            if isinstance(exc, (urllib.error.URLError, OSError)):
                # Never a timeout: every one is classified above. Split on
                # `watch.registered`, not on urllib's spelling: a reset during the send
                # arrives in URLError just like a refused connect, and
                # `RemoteDisconnected` (an OSError too) arrives after the request went
                # out. Before the connect nothing was sent; after it the call may have
                # run, with the fact first so server/socket text cannot push it past
                # `outcomes.FIELD_MAX` or `_FAILURE_SHOWN`.
                if watch.registered:
                    raise DiscoveryError(
                        f"the connection to {server} was lost after it was made, so "
                        f"the request may have run: {exc}", status=refused) from exc
                raise DiscoveryError(f"unreachable: {exc}") from exc
            # `BadStatusLine`, `LineTooLong`, `IncompleteRead` — all occur after the
            # send (the one pre-connect `HTTPException`, `InvalidURL`, cannot occur on
            # a URL `check_endpoint` and `_placed` built), so the request was sent and
            # may have run; `RemoteDisconnected` is an `OSError` too and is handled
            # above. The server's text is last and capped. It is redacted in `args`, not
            # in a repr rebuilt from them: `IncompleteRead`'s own repr leaves out the
            # partial body its `args` hold.
            exc.args = tuple(_redact_session(arg, known, 120, credential)
                             if isinstance(arg, str) else arg for arg in exc.args)
            raise DiscoveryError(
                f"not an HTTP reply from {server}; the request was sent and may have "
                f"run: {exc!r:.120}", status=refused) from exc
    finally:
        _unwatch(watch)


def _timed_out(exc: BaseException) -> bool:
    """Whether ``exc`` is a socket timeout. urlopen surfaces one either bare (it is an
    OSError subclass) or wrapped in URLError: wrapped when it is raised inside the
    request, the connect and the send alike, bare when it is raised reading the
    reply. Which tells nothing of whether the request was out; ``_dial`` reads that off
    the watch."""
    return isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None),
                                                        TimeoutError)


def _placed(server: str, port: int) -> str:
    """The address to dial for ``server``: resolved ONCE, and only if it is on mcp-net.

    Once, and then dialled as an address, because checking one lookup and letting
    urllib do a second to connect would check one answer and use another — and a name
    on two networks can answer differently each time. The one answer on mcp-net is
    dialled; one elsewhere is skipped rather than fatal, since sharing a name with a
    container on another network is not this server's fault. None on mcp-net, or more
    than one, refuses the call before a credential is read: a compose service answers
    to its service name as an alias, so a same-named service in another project on
    mcp-net makes the name answer from both, in varying order ("A same-named service
    on mcp-net answers to the server's name" in NOTES.md). The gateway knows no pinned
    addresses, so a name with exactly one answer on mcp-net is dialled even when it is
    not the catalogue server, say while that server is stopped."""
    name = check_name(server)
    try:
        infos = socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise DiscoveryError(f"unreachable: {server} does not resolve ({exc})") from exc
    # Duplicates dropped BEFORE counting: one container answering twice is one answer.
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    on_mcp_net = [a for a in addresses if ipaddress.ip_address(a) in MCP_NET]
    if len(on_mcp_net) == 1:
        return on_mcp_net[0]
    if on_mcp_net:
        # Sorted, so the reason is the same whatever order DNS gave this time.
        listed = ", ".join(sorted(on_mcp_net, key=ipaddress.ip_address))
        raise DiscoveryError(
            f"refusing to dial {server}: it resolves to more than one address on "
            f"mcp-net ({listed}), so which container is the server cannot be told, and "
            f"nothing was sent. Rename or stop the one that is not the catalogue "
            f"server; `make mcp-ps` shows each address with its container's name")
    raise DiscoveryError(
        f"refusing to dial {server}: it resolves to {', '.join(addresses)}, none of "
        f"it on mcp-net ({MCP_NET}), and its credential goes nowhere else")


def list_tools(entry: dict) -> tuple[list[dict], dict[str, int]]:
    """The tools a server exposes, TRIMMED, by asking it, and how many of its entries
    were malformed: ``{"entries": n, "dropped": m}``.

    One POST without a session, as to any server, and for one that refuses it with a
    400, the same request in revision 2026-07-28 or under a session
    (``sessions.request``): every request of the round under one ``TIMEOUT``, each
    reply read to ``LISTING_MAX``, or to ``REPLY_MAX`` if that is lower. The module
    docstring says where each was measured.

    TWO READERS, one trim. What comes back is kept to the union of what the reconcile
    report and the agent-facing surface actually read, and nothing wider: the report
    wants the name and the read-only claim, and `surface.curate` wants the name, the
    description and the schema, because an agent cannot call a tool whose arguments it
    cannot see. Trimming to only the first pair is what this did first, and it made the
    served tool list uncallable."""
    message = {"jsonrpc": "2.0", "method": "tools/list", "params": {}}
    deadline = Deadline(TIMEOUT)
    reply_max = min(LISTING_MAX, REPLY_MAX)
    response = sessions.request(
        entry.get("server"), entry, message,
        lambda: post(entry, message, deadline, reply_max=reply_max),
        lambda sent, headers, notification, expected_tag=None, issued=None,
        enveloped=False: _exchange(entry, sent, deadline, headers, notification,
                                   expected_tag, issued, enveloped, reply_max),
        lambda remembered, headers, budget=None: end_session(
            remembered, headers, Deadline(TIMEOUT if budget is None else budget)),
        DiscoveryError)
    # Trimmed HERE, at the point of reading, rather than downstream. A real reply
    # carries inline base64 `icons` as well — measured, see the byte split
    # `make mcp-tools` prints — and nothing reads them. The narrowing that crosses to
    # the CONTROL PLANE is narrower still and belongs to the push, not here: see
    # ``_as_claim``.
    #
    # A missing schema becomes the empty object rather than being dropped. `inputSchema`
    # is required of an MCP tool, so a server that omits one is malformed — but the
    # honest reading of a malformed entry is "takes no arguments we know of", and
    # serving it lets policy decide the tool instead of this parser silently deleting it.
    #
    # An entry with no usable name is dropped: there is nothing to rule, serve or list
    # it by. Annotations that are not an object read as no read-only claim, the
    # conservative reading, and the tool is kept for the schema's reason above. Both
    # are counted, so the report says the server sent something this could not read.
    # Names are not held to TOOL_RE here: the push (_pushable_tools) and the control
    # plane drop and count those.
    tools, malformed, dropped = [], 0, 0
    for tool in parse_tools(response):
        name = tool.get("name") if isinstance(tool, dict) else None
        if not isinstance(name, str) or not name:
            malformed += 1
            dropped += 1
            continue
        # Absent and null both mean no annotations, as they did before this check.
        annotations = tool.get("annotations")
        if annotations is None:
            annotations = {}
        elif not isinstance(annotations, dict):
            malformed += 1
            annotations = {}
        tools.append({"name": name,
                      "description": str(tool.get("description") or ""),
                      "inputSchema": (tool.get("inputSchema")
                                      if isinstance(tool.get("inputSchema"), dict)
                                      else {"type": "object"}),
                      "annotations": {"readOnlyHint":
                                      bool(annotations.get("readOnlyHint"))}})
    return tools, {"entries": malformed, "dropped": dropped}


def reconcile(entry: dict) -> dict:
    """One roster entry against the server it names.

    The two directions are separate findings and each names a different operator
    action, which is why they are not one "mismatch" count:

      ruled_but_absent  — a rule decides for a tool the server does not expose. A
                          typo, or a rule outliving a server upgrade. It grants
                          nothing and never will; it is dead configuration that reads
                          as live policy in the UI.
      exposed_but_unruled — a real tool with no rule. DENIED, correctly and by
                          default, and worth surfacing because the deny is silent:
                          from the agent's side it is indistinguishable from a tool
                          that was never there."""
    server = entry["server"]
    rules = {rule["tool"]: rule["action"] for rule in entry.get("tools", [])}
    try:
        tools, malformed = list_tools(entry)
    except DiscoveryError as exc:
        # `tools` stays absent rather than empty. An empty list is a CLAIM that the
        # server exposes nothing, and pushing that on a failed dial would erase a good
        # inventory because a credential was briefly missing.
        return {"server": server, "status": str(exc), "rules": len(rules)}
    exposed = sorted({tool["name"] for tool in tools})
    return {"server": server,
            "status": "ok",
            "rules": len(rules),
            "exposed": len(exposed),
            "tools": tools,
            "malformed": malformed,
            "ruled_but_absent": sorted(set(rules) - set(exposed)),
            "exposed_but_unruled": sorted(set(exposed) - set(rules))}


def _count(n: int, noun: str) -> str:
    """``n`` of ``noun``, pluralised. Only regular nouns are passed to it."""
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _names(names: list) -> str:
    """Tool names from a server or the roster, each escaped before the join, so one
    that is not a string prints rather than failing the join."""
    return ", ".join(outcomes.printable(name) for name in names)


def format_report(results: list[dict]) -> list[str]:
    """The report as lines, so the caller owns where it goes.

    Stdout, deliberately, even now that the gateway has an audit path
    (``outcomes.py``): this grants nothing and records no capability, so the audit
    invariant — which exists to record capability GRANTED — does not reach it, and
    the outcome stream records how CALLS ended, which a roster report is not. It does
    use that module's stdout guard: every value here that a server or the roster
    wrote goes through ``outcomes.printable``, so a control character in one cannot
    rewrite the line, and a lone surrogate cannot fail the print and with it the
    inventory push that follows."""
    if not results:
        return ["tool-gateway: no enabled servers on the roster — nothing to reconcile"]
    lines = []
    for result in results:
        server = outcomes.printable(result["server"])
        if result["status"] != "ok":
            lines.append(f"tool-gateway: {server}: NOT ENUMERATED — "
                         f"{outcomes.printable(result['status'])}")
            continue
        # Counted nouns, because both of these are routinely 1 — a server with one
        # tool, and the first rule anyone writes. "1 rules" in the line an operator
        # reads to check their own change landed is small, and it is exactly the sort
        # of small that makes the rest of the sentence look unreviewed.
        lines.append(f"tool-gateway: {server}: {_count(result['exposed'], 'tool')} "
                     f"exposed, {_count(result['rules'], 'rule')}")
        malformed = result.get("malformed") or {}
        if malformed.get("entries"):
            # Counts only: an entry dropped for its name has no name to print.
            noun = "entry" if malformed["entries"] == 1 else "entries"
            lines.append(f"tool-gateway:   {malformed['entries']} malformed tool {noun} "
                         f"in the reply, {malformed.get('dropped', 0)} of them dropped")
        if result["ruled_but_absent"]:
            lines.append(f"tool-gateway:   rules for tools the server does not expose "
                         f"(dead policy): {_names(result['ruled_but_absent'])}")
        if result["exposed_but_unruled"]:
            lines.append(f"tool-gateway:   tools with no rule (denied by default): "
                         f"{_names(result['exposed_but_unruled'])}")
        if not result["ruled_but_absent"] and not result["exposed_but_unruled"]:
            lines.append("tool-gateway:   policy and server agree")
    return lines


def poll() -> tuple[list[dict] | None, str]:
    """The roster, or None and a reason.

    A reason is returned for no answer, a reply that is not HTTP, and a body cut
    short, past ``CONTROL_REPLY_MAX``, that will not parse, or that parses to something
    other than a list. Any other exception is a bug, and is left to raise into
    ``_reconcile_forever``'s guard under its own class rather than read as an outage.

    Split from ``report`` because the two have different costs and therefore
    different cadences. This is one HTTP call to a sibling answering two indexed
    selects, cheap enough to run every few seconds; ``report`` dials every enabled
    server, which are the containers holding credentials. Polling the authority often
    and the servers rarely is what lets a registration show up in seconds without
    putting steady traffic on the servers.

    None means the CONTROL PLANE did not answer — not that a server is down. An
    unreachable server is a finding inside a successful report, because the roster
    arrived and the report is complete. Returned as a value rather than left for the
    caller to infer from the text: matching on a substring would stop working the day
    a message is reworded."""
    try:
        return fetch_roster(), ""
    except _CONTROL_FAILURES as exc:
        return None, f"tool-gateway: roster unavailable from {CONTROL_URL} — {exc}"


def roster_digest(roster: list[dict]) -> str:
    """What the caller compares to decide whether anything it acts on has changed.

    The WHOLE roster, not just the server names: a rule flipped from `ask` to `deny`
    changes the report without changing which servers are dialled, and an auth
    descriptor edit changes how they are dialled. Anything that can alter the report
    has to be able to trigger one.

    The serialization IS the digest rather than a hash of it. A roster is a handful of
    servers and their rules, so there is nothing to save by hashing, and no collision
    question to reason about in exchange."""
    return json.dumps(roster, sort_keys=True, separators=(",", ":"))


def reconcile_all(roster: list[dict]) -> list[dict]:
    """Dial every server on the roster and compare it with policy.

    The expensive half. Each entry is one request to a container holding a write-capable
    credential, or up to six to one that refuses a request without a session
    (``sessions.request``), which is why the caller runs this on change rather than on a
    short timer.

    Each server under its own guard, so one that raises something ``reconcile`` did
    not foresee reads NOT ENUMERATED, as a failed dial does, and the rest are still
    published and pushed. Broad because it backstops inputs nobody has listed, such as
    the RecursionError ``json.loads`` can raise on a deeply nested reply, at a depth
    that depends on the Python build. Never silent, since the exception's
    type is in the status every report prints and every push carries — and so is its
    message, which is why an input whose exception would quote a secret (a header
    value http.client refuses) is refused before the dial instead, along with every
    other value the control plane refuses at registration (``auth_header``).

    An entry of a shape ``entry_fault`` refuses reads NOT ENUMERATED too, with that
    reason and no dial. Both failures are named by ``entry_name``, so the guard's own
    handler cannot raise whatever the entry is.

    No ``rules`` count, unlike a failed dial's result: nothing reads one on a server
    that was not enumerated."""
    results = []
    for position, entry in enumerate(roster, 1):
        server = entry_name(entry, position)
        fault = entry_fault(entry)
        if fault is not None:
            results.append({"server": server, "status": fault})
            continue
        try:
            results.append(reconcile(entry))
        except Exception as exc:  # noqa: BLE001 — one server must not stop the round
            results.append({"server": server,
                            "status": f"gateway failed reconciling it "
                                      f"({type(exc).__name__}: {exc})"})
    return results


#: Keywords whose value is prose, dropped from a schema object before hashing, or every
#: upstream rewording would read as drift.
_PROSE = frozenset({"description", "title", "examples", "$comment"})
#: Keywords whose value is a map from a NAME to a subschema. The names are kept, since
#: they are the arguments; the values are schemas, so prose is dropped inside them.
#: `dependentRequired`, and draft-07 `dependencies` in its array form, map a name to a
#: list of names, and a name in a list passes through ``_structure`` unchanged.
_NAME_MAPS = frozenset({"properties", "patternProperties", "$defs", "definitions",
                        "dependentSchemas", "dependentRequired", "dependencies"})
#: Keywords whose value is one subschema or a list of them.
_SUBSCHEMAS = frozenset({"items", "prefixItems", "additionalItems", "contains",
                         "additionalProperties", "unevaluatedProperties",
                         "unevaluatedItems", "propertyNames", "not", "if", "then",
                         "else", "anyOf", "allOf", "oneOf"})
#: Keywords whose value is a set, so their order is not structure.
_UNORDERED = frozenset({"required", "enum", "type"})


#: The digest of a schema too deep to digest (``schema_digest``): hex-shaped, so the
#: control plane keeps it like any other, and the hash of no canonical JSON.
UNDIGESTIBLE = hashlib.sha256(b"undigestible schema").hexdigest()


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _structure(schema):
    """A schema with its prose dropped, for ``schema_digest``.

    Recurses only through the keywords above. Everything else is kept verbatim: `enum`,
    `const` and `default`, which are data, and every unknown or `x-` keyword, whose
    contents this cannot know to be prose. Erring toward keeping is erring toward
    reporting drift."""
    if isinstance(schema, list):
        return [_structure(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    out = {}
    for key, value in schema.items():
        if key in _PROSE:
            continue
        if key in _NAME_MAPS and isinstance(value, dict):
            value = {name: _structure(sub) for name, sub in value.items()}
        elif key in _SUBSCHEMAS:
            value = _structure(value)
        if key in _UNORDERED and isinstance(value, list):
            value = [item for _, item in
                     sorted({_canonical(item): item for item in value}.items())]
        out[key] = value
    return out


def schema_digest(schema) -> str:
    """A SHA-256 of what a tool's arguments ARE: property names, types, enums, and
    which are required, without the descriptions around them.

    Fixed-length and server-text-free, which is what lets it cross to the control plane
    under ``_as_claim``'s contract: a moved digest says a tool's arguments changed, and
    the control plane audits that the way it audits a new tool.

    A schema too deep for ``_structure``, which recurses in Python, is hashed whole,
    prose included: for that tool a rewording then counts as drift, which is noise and
    never silence. Only one too deep for ``json.dumps`` as well gets ``UNDIGESTIBLE``.
    None of the three raises, since raising would end the whole push and every other
    server's audit rows with it. A tool moving between them reads as its arguments
    changing, and one never keeps its last digest, which would hide the move."""
    try:
        text = _canonical(_structure(schema))
    except RecursionError:
        try:
            text = _canonical(schema)
        except RecursionError:
            return UNDIGESTIBLE
    return hashlib.sha256(text.encode()).hexdigest()


#: The most tools one server may send in an inventory push. A second copy of
#: ``inventory.MAX_TOOLS_PER_SERVER`` in control-plane/inventory.py (two images, no
#: shared module), held equal by tests/test_tool_discovery.py.
MAX_TOOLS_PER_SERVER = 256


def _pushable_tools(tools: list[dict]) -> tuple[list[dict], int]:
    """The tools worth putting in an inventory push, and how many were left out.

    Filtered in the server's order, with names checked against ``surface.TOOL_RE``
    before the ``MAX_TOOLS_PER_SERVER`` cut so unusable names cannot crowd out good
    ones:

    - a name already kept is skipped, uncounted, as the control plane does;
    - a name outside ``surface.TOOL_RE`` (at most 128 characters) is left out and
      counted, because no rule could name it;
    - past ``MAX_TOOLS_PER_SERVER`` kept tools, the rest are left out and counted.

    Only the push is trimmed: ``list_tools``, the log report and the agent-facing
    surface see the whole list, and ``_as_claim`` is unchanged."""
    kept: list[dict] = []
    seen: set[str] = set()
    omitted = 0
    for tool in tools:
        name = tool["name"]
        if name in seen:
            continue
        if not surface.TOOL_RE.fullmatch(name):
            omitted += 1
            continue
        if len(kept) >= MAX_TOOLS_PER_SERVER:
            omitted += 1
            continue
        seen.add(name)
        kept.append(tool)
    return kept, omitted


def _as_claim(tools: list[dict]) -> list[dict]:
    """What a person choosing a rule reads: the name, the server's read-only claim,
    and a digest of the arguments.

    Narrowed at the PUSH rather than at the read, because this narrowing is about the
    reader. A description and a schema are third-party text an operator does not need
    in order to pick a tool by name, and the control plane holds this in memory to
    render a picker — so every field that crosses is one the crown jewel then keeps.
    The agent-facing surface reads the same tools and needs the schema, which is why
    the two trims are different sizes and neither can be the other's. The digest is
    the schema reduced to a fixed-length hash, so it carries none of the schema's
    text."""
    return [{"name": tool["name"], "annotations": tool.get("annotations") or {},
             "digest": schema_digest(tool.get("inputSchema") or {"type": "object"})}
            for tool in tools]


def push_inventory(results: list[dict]) -> str:
    """Report the observed surface to the control plane. Returns "" or a reason.

    The one thing this gateway WRITES anywhere, and it grants nothing: the control
    plane holds it in memory, shows it to an operator, and never consults it when
    deciding a call. Pushed because a pull is impossible — the control plane has no leg
    on this container's networks and must not be given one.

    A server that could not be enumerated is still sent, carrying its status and NO
    tool list. That is the difference between "this server exposes nothing" and "we
    could not ask", and an operator needs the second one said out loud — it is the
    state that otherwise surfaces as a 401 reading like a policy problem.

    An enumerated server's tool list is bounded by ``_pushable_tools``, and carries
    ``omitted`` with how many tools it left out, so one server cannot take the whole
    batch past the inventory route's body cap."""
    servers = {}
    for r in results:
        entry = {"status": r["status"], "credential": _credential_claim(r["server"])}
        if "tools" in r:
            tools, omitted = _pushable_tools(r["tools"])
            entry["tools"] = _as_claim(tools)
            entry["omitted"] = omitted
        servers[r["server"]] = entry
    payload = {"servers": servers}
    request = urllib.request.Request(  # noqa: S310 - fixed http:// scheme, not user input
        f"{CONTROL_URL}/tool/inventory",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"})
    # The timeout bounds each wait on the socket, not the whole request: accepted for the
    # control plane, the trusted authority, whose reply here is small and which has
    # easier ways to stop the gateway than trickling one.
    try:
        with CONTROL_OPENER.open(request, timeout=TIMEOUT) as response:
            answer = json.loads(read_control_reply(response) or b"{}")
    except urllib.error.HTTPError as exc:
        # The status alone does not say what was wrong with the push; the body's
        # `detail` does. Asked for without `ok: false`, since the control plane's
        # body cap answers with `detail` alone.
        try:
            refusal = json.loads(read_control_reply(exc))
        except _CONTROL_FAILURES:
            refusal = None
        finally:
            exc.close()
        if isinstance(refusal, dict) and refusal.get("detail"):
            return f"tool-gateway: inventory refused — {refusal['detail']}"
        return f"tool-gateway: inventory not accepted by {CONTROL_URL} — {exc}"
    except _CONTROL_FAILURES as exc:
        return f"tool-gateway: inventory not accepted by {CONTROL_URL} — {exc}"
    if not isinstance(answer, dict):
        return (f"tool-gateway: inventory not accepted by {CONTROL_URL} — "
                f"a {type(answer).__name__} where an object was expected")
    if not answer.get("ok"):
        return (f"tool-gateway: inventory refused — "
                f"{answer.get('detail') or 'no reason given'}")
    return ""
