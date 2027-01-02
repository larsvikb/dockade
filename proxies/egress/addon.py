# SPDX-License-Identifier: Apache-2.0
"""
Egress proxy policy + audit addon.

Governed egress proxy for the Claude sandbox(es): a CONNECT-level forward proxy
that permits only what policy allows and records every decision. It does NOT
decrypt TLS — HTTPS is tunnelled untouched (``data.ignore_connection = True`` in
``tls_clienthello``), so the sandbox needs no custom CA. We govern by name
because the CONNECT authority and the TLS SNI both name the destination, which
is all domain-level control needs — and, unlike the v1 IP firewall, naming the
host is what closes the shared-CDN / domain-fronting gap. That holds only
because a handshake that names no host is refused unless it was dialled by IP
(see ``tls_clienthello``), because nothing but a checked handshake goes through a
tunnel (see ``next_layer``), and because a handshake the server makes the client start
again is checked again (see ``_CheckedRelay``).

This proxy is a CONTROL-PLANE CLIENT. Instead of reading a static
allowlist file, it asks the control plane per connection:

    POST {EGRESS_CONTROL_PLANE_URL}/authorize {host, ...} -> {decision, reason}

That one call is both the policy decision AND the audit record (the control
plane writes the row as it decides), so policy and audit share the round-trip
the proxy already makes — and no client-side cache, so an operator edit applies
to the very next connection.

But NOT every decision is made by that call. The refused clients, the relay guard,
the port gate, the tunnel's TLS and SNI checks and the permanent-lifeline allow are all
decided HERE, locally, precisely so they cannot be widened (or stalled) by the
control plane — and a control-plane outage produces local fail-closed denials by
definition. Those never reach the central store on the authorize path, so each audit
line carries ``central``: true when the control plane already wrote the row itself,
false when this local stream is the only record of it. The control plane tails this
file (read-only) and ingests the ``central: false`` lines, which is what keeps its
"recent decisions" view a record of *decisions* rather than of round-trips. The
flag is the join key for that: it is what stops the ingest double-counting every
governed request. See ``_egress_row`` in control-plane/ingest.py.

Fail-closed, with one deliberate exception:
  - The **permanent lifeline** hosts (``EGRESS_PERMANENT_HOSTS`` — the Anthropic
    API/auth endpoints) are allowed by a LOCAL check *before* the control plane
    is consulted, so a control-plane outage never bricks Anthropic's lifeline.
    Scoped to clients on ``EGRESS_LIFELINE_CIDRS`` (sandbox-net's sandbox pool),
    the agent class and the only client it is for — every cloud agent tier, so
    wider than Claude's alone, which DESIGN.md accepts. See ``_is_lifeline``.
    The port gate runs before this check, so an ``EGRESS_CONNECT_PORTS`` without
    443 refuses to start while the lifeline is on.
  - Every other host depends on the control plane. If it is unreachable or slow
    (timeout), the request is DENIED and audited locally — governed egress fails
    closed when the policy authority is down, which is the intended posture.
  - An exception inside a hook is a DENY too (``_fail_closed``). mitmproxy's own
    handling of an addon error is to log it and carry on with the flow, which for a
    proxy whose whole job is refusing flows is fail-OPEN: a request whose gating
    crashed would be dialled ungoverned and unaudited. So the hooks are their own
    last line — any error refuses the flow and writes a local audit row.

Some clients are refused whatever they ask for: the infra containers that share a
network with this proxy and need no egress (``REFUSED_CLIENTS``). That check runs
before every other, so no rule, lease, approval or lifeline reaches one of them.

Control-plane isolation: this proxy is the one component on sandbox-net that dials
destinations the agent names, and it sits on a control bridge too, so it — not
network segmentation — is what keeps the agent off the control plane. (The MCP
gateway and the git service also sit on a bridge each, but dial no destination the
agent names.) It hard-refuses any destination that names a control-plane host
or resolves into any control subnet (``_forbidden_reason``), a guard that no rule,
approval, or port change can widen. The name check runs before the port gate and
before policy; the resolve runs only once policy has allowed the name, so the agent
cannot use a held or refused name to send queries to a name server it controls.

The control network this proxy joins is authorize-net, which carries ONLY
``/authorize``. That is deliberate and it is what bounds the damage here: this
guard is best-effort against DNS rebinding (the resolve branch re-resolves, so a
name can change answers between the check and the dial), so the design assumes it
can be beaten and arranges for the far side to be worth little. Even a total
bypass reaches a listener that can answer a policy question and nothing else — it
cannot approve a held request, read the audit store, or see a pending approval,
because the management API is served on a different port bound to a different
address on a network this container is not attached to. See DESIGN.md.
The same guard hard-blocks the private / special-use ranges (cloud metadata /
link-local, loopback, RFC1918 and friends — see ``PRIVATE_CIDRS``), so the proxy
can never be turned into an SSRF pivot to the instance-metadata service or the
internal net. Because that promise is about a DESTINATION and not about a string,
the guard normalizes before matching (case, trailing FQDN dot, IPv6 brackets) and
folds the IPv6 forms that carry an embedded IPv4 address down to the address they
actually dial — otherwise ``[::ffff:169.254.169.254]`` is the same destination
under a spelling no v4 blocklist recognizes (see ``_embedded_ipv4``).

An unknown host is HELD: the control plane blocks the /authorize response
until a human approves/rejects it or its hold window elapses. To the proxy this
is just a slow allow/deny — the connection waits, then proceeds or is refused.
That is why CONTROL_TIMEOUT is long (see below); it does not weaken fail-closed.
A refusal takes one of two shapes, by whether anyone decided it (``_deny``).

The call runs in a worker thread of its own pool (``_AUTHORIZE_EXECUTOR`` + stdlib
``urllib``), so it never blocks mitmproxy's event loop or fills the default executor
the lifeline's lookups need, and the egress image needs no extra dependency. Port
gating stays local (this is an HTTP/S proxy; a CONNECT to a non-443 port would
carry any TLS service regardless of host policy).

Later: MITM / body-level audit is a per-domain option — enabled by NOT setting
``ignore_connection`` for a chosen domain (needs our CA on the box) and by letting
that domain's decrypted bytes past ``next_layer``, which closes them today.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import functools
import hashlib
import inspect
import ipaddress
import json
import logging
import logging.handlers
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import NamedTuple

from mitmproxy import http, tls
from mitmproxy.net.tls import starts_like_tls_record
from mitmproxy.proxy import commands, events, layer, layers


def _parsed(env: str, value: str, parse, expected: str):
    """``parse(value)``, or refuse to start naming ``env``: a setting that does not
    parse is a typo, and dropping or defaulting it would run the proxy on a policy
    the operator did not write. ``SystemExit`` for the reason in
    ``_assert_guard_configured``."""
    try:
        return parse(value)
    except ValueError as exc:
        raise SystemExit(f"{env}: {value!r} is not {expected} ({exc}). Refusing to "
                         "start (fail closed).") from None


def _number(env: str, default: str, parse, expected: str):
    return _parsed(env, os.environ.get(env, default), parse, expected)


def _seconds(value: str) -> float:
    """A timeout a socket can hold: above zero, at most ``threading.TIMEOUT_MAX``.
    ``float`` also accepts NaN, the infinities, zero, negatives and larger values, and
    each fails every /authorize call (``settimeout`` refuses all but zero, which makes
    the connect non-blocking), so the proxy would start and then deny everything
    governed as "control-plane unreachable". NaN fails the comparison too."""
    seconds = float(value)
    if not 0 < seconds <= threading.TIMEOUT_MAX:
        raise ValueError('outside that range every /authorize call fails as '
                         '"control-plane unreachable"')
    return seconds


def _integer(low: int, high: int | None, reason: str):
    """A parser for an integer from ``low`` to ``high`` (None: no upper bound).
    ``reason`` is what goes wrong outside the range, for the refusal ``_parsed``
    writes. An upper bound only where a larger value fails in use."""
    def parse(value: str) -> int:
        number = int(value)
        if number < low or (high is not None and number > high):
            raise ValueError(reason)
        return number
    return parse


_max_bytes = _integer(0, None, "a negative cap would turn rotation off without "
                               "saying so; 0 is the setting for that")
_backups = _integer(1, 1000, "0 or below stops rotation, which is what "
                             "EGRESS_AUDIT_MAX_BYTES=0 is for; a rollover checks "
                             "every backup slot, so a huge count stalls all traffic")
_port = _integer(1, 65535, "no TCP server listens outside that range")


AUDIT_PATH = os.environ.get("EGRESS_AUDIT_LOG", "/var/log/egress/audit.jsonl")
# The local audit file is otherwise unbounded on a long-lived volume. Rotate it by
# SIZE (rename-aside at the cap, keep a few backups, drop the oldest), which caps
# on-disk use at roughly (backups + 1) x cap. The control plane's ingest is built
# for exactly this rename model — it follows a file by inode across the .N shuffle
# and drains rotated siblings oldest-first, so nothing is lost when we roll over
# (see ``_drain`` in control-plane/ingest.py). A cap of 0 disables rotation and is
# the only off switch: RotatingFileHandler would also stop rotating on a negative cap
# or on 0 backups, so both are refused. Otherwise keep the cap comfortably above one
# drain block so the reader always keeps up. Backups stop at 1000 because each rollover
# checks every backup slot on the proxy's event loop: a few ms for 1000 slots, seconds
# for a million.
AUDIT_MAX_BYTES = _number("EGRESS_AUDIT_MAX_BYTES", str(8 * 1024 * 1024), _max_bytes,
                          "an integer of 0 or more")
AUDIT_BACKUPS = _number("EGRESS_AUDIT_BACKUPS", "5", _backups,
                        "an integer from 1 to 1000")

# Control plane: where policy decisions + audit go. One call per connection.
# Default port is 8091 — the AUTHORIZE listener on authorize-net (compose sets this
# explicitly). 8090 is the management surface, on a network this proxy has no route
# to; pointing here would fail closed, but the default should name the right port.
CONTROL_PLANE_URL = os.environ.get(
    "EGRESS_CONTROL_PLANE_URL", "http://control-plane:8091").rstrip("/")
AUTHORIZE_URL = CONTROL_PLANE_URL + "/authorize"
# The control plane may HOLD an unknown host while a human decides, so a
# single /authorize call can legitimately block for up to the control plane's
# hold window. This timeout must therefore EXCEED that window (default there is
# 120s). It is a read timeout, so the fail-closed cases are unaffected: an
# unreachable control plane fails immediately (connection refused / DNS), not by
# waiting this out — only a genuine hold (or a hung control plane) waits long.
CONTROL_TIMEOUT = _number("EGRESS_CONTROL_TIMEOUT", "130", _seconds,
                          f"a number of seconds above 0 and at most "
                          f"{threading.TIMEOUT_MAX:.0f}")

# How many characters of a request's URL ``_authorize`` sends. The control plane refuses
# a body over ``AUTHORIZE_BODY_MAX`` (64 KiB) with a 413, and one character is up to 12
# bytes of it (a surrogate pair of ``\uXXXX`` escapes), so this many are 48 KiB at worst
# and leave room for the other fields. Not an env var: it bounds what a card shows and
# grants nothing.
REQUEST_URL_MAX = 4096

# The same for a request's method, which shares the URL's body and the client chooses
# as freely.
REQUEST_METHOD_MAX = 128

# How many characters of each string field ``_audit`` writes. The control plane's ingest
# skips a line longer than its ``DRAIN_BLOCK`` (1 MiB) whole, and the widest decision
# line has eight string fields, so at 12 bytes a character this many are 768 KiB. Not an
# env var, as ``REQUEST_URL_MAX`` is not.
AUDIT_FIELD_MAX = 8192

# Permanent lifeline — allowed locally, BEFORE the control plane is consulted,
# so an outage of the control plane can never sever Anthropic's API/auth lifeline.
# Mirrors the PERMANENT block of policies/egress-allowlist.txt. Same match
# semantics as the control plane: a leading dot matches the apex and its subdomains.
#
# WHICH clients get it is a separate question, answered by LIFELINE_CIDRS below.
# This list is only the host half.
def _hosts(env: str, default: str) -> tuple[str, ...]:
    return tuple(h.strip().lower() for h in os.environ.get(env, default).split(",")
                 if h.strip())

PERMANENT_HOSTS = _hosts("EGRESS_PERMANENT_HOSTS",
                         "api.anthropic.com,claude.ai,platform.claude.com")

# This is an HTTP(S) egress proxy, so the policy has a port intent even though
# host policy names only hosts: CONNECT tunnels are for HTTPS, plain forward
# requests are for HTTP. Gate on it — otherwise an allowed host is reachable on
# ANY port through a tunnel (arbitrary TLS services), widening the channel well
# past what "allow example.com" is meant to grant. Override for the rare host that
# legitimately serves HTTP(S) on a non-standard port; an override replaces the
# default rather than adding to it, so keep 443 in EGRESS_CONNECT_PORTS while the
# lifeline is on (see ``_assert_lifeline_port``).
def _ports(env: str, default: str) -> frozenset[int]:
    return frozenset(_parsed(env, p.strip(), _port, "a port number from 1 to 65535")
                     for p in os.environ.get(env, default).split(",") if p.strip())

ALLOWED_CONNECT_PORTS = _ports("EGRESS_CONNECT_PORTS", "443")  # HTTPS tunnels
ALLOWED_HTTP_PORTS = _ports("EGRESS_HTTP_PORTS", "80")         # plain HTTP

logger = logging.getLogger("egress")
# Dedicated child logger that holds the rotating audit file handler and that only
# ``_audit`` writes to: ``audit.jsonl`` must hold JSON lines alone, while log text
# stays on ``logger`` so it reaches stdout only. Unlike ``tool-gateway.audit``
# (``tool-gateway/outcomes.py``), this stays a child of ``egress`` with
# ``propagate`` left True and no level of its own: propagating carries each audit
# record to stdout through mitmproxy's root handler (which ``_setup_audit_file``
# and ``_LoudFileHandler.handleError`` rely on), and inheriting its effective level
# from ``egress`` lets tests silence both together.
audit_logger = logging.getLogger("egress.audit")

# ── Forbidden destinations (control plane / control networks) ─────────────────
# This proxy is the ONE component attached to BOTH sandbox-net and a control
# network, so it — not network segmentation — is what actually keeps the agent off
# the control plane: were the proxy to relay a connection onto authorize-net, the
# agent would be talking to the control plane directly. We therefore refuse any
# destination that names a control-plane host or resolves into any control
# subnet. The checks that need no DNS run before even the port gate; the one that
# resolves runs only after policy allowed the name, so a held or refused name never
# sends a DNS query on the sandbox's behalf (see ``_forbidden_resolved``). No
# outcome of policy overrides either, so the guard cannot be widened by a rule, a
# human approval, a change to the port allowlist, or a public name whose DNS is
# pointed at a control subnet.
#
# What a bypass here now costs is bounded by the API-surface split (see the module
# docstring): the reachable listener serves /authorize alone, so the worst outcome
# is an unauthorized policy QUERY rather than an approval of the agent's own held
# request. That is the point of the split — this guard is racy by nature, so the
# far side is arranged to be worth little rather than the guard being trusted.
def _parse_cidrs(env: str, default: str) -> tuple:
    """Strict: masking host bits off would read a one-digit typo, ``172.30.0.0/2`` for
    ``/24``, as ``128.0.0.0/2``. In the lifeline list that hands the lifeline to every
    client; in a block list it blocks a quarter of IPv4."""
    return tuple(_parsed(env, c.strip(), ipaddress.ip_network, "a CIDR")
                 for c in os.environ.get(env, default).split(",") if c.strip())

# Defaults mirror docker-compose.yml. EVERY control network is listed, and
# authorize-net (172.29.0.0/24) is the one that matters operationally: it is the
# only one this proxy is attached to, so it is where a relayed connection could
# actually land. control-net (172.31.0.0/24), the MCP gateway's bridge
# (tool-authorize-net, 172.27.0.0/24) and the git service's bridge
# (git-authorize-net, 172.23.0.0/24) stay listed because a guard that only blocks
# what is currently routable would quietly stop covering the control plane the
# moment the topology changes, and because being unroutable is a property of the
# compose file rather than of this process — this file cannot verify it and should
# not assume it. The gateway's bridge is the one where a relay would be worth most
# to an attacker: its claim endpoint releases an approved tool call.
#: Named rather than inlined so the fail-closed refusal below can SUGGEST it instead
#: of carrying its own copy. The copy is what rots: it went one control network stale
#: the moment a third was added, and pasting a stale suggestion is how an operator
#: recovering from that refusal silently un-guards a subnet.
FORBIDDEN_CIDRS_DEFAULT = "172.31.0.0/24,172.29.0.0/24,172.27.0.0/24,172.23.0.0/24"
FORBIDDEN_CIDRS = _parse_cidrs("EGRESS_FORBIDDEN_CIDRS", FORBIDDEN_CIDRS_DEFAULT)
FORBIDDEN_HOSTS = _hosts("EGRESS_FORBIDDEN_HOSTS", "control-plane,control-plane-ui")

# Special-use / private ranges that are NEVER a legitimate egress target for the
# sandbox, hard-blocked exactly like control-net. This proxy's default route is
# egress-net — a masquerading bridge with a path to the cloud instance-metadata
# service (169.254.169.254 -> cloud credentials), the Docker host, and the host's
# internal network — so without this an allowlist rule or a single human approval
# could turn the proxy into an SSRF pivot to those. The proxy's only legitimate
# upstreams are PUBLIC hosts (reached via egress-net); sibling data-plane services
# on sandbox-net are reached by the agent DIRECTLY, never through this proxy, so
# blocking every private range here breaks nothing. Kept SEPARATE from
# EGRESS_FORBIDDEN_CIDRS so the control-net guard's fail-closed startup assertion
# stays about control-net specifically. RFC1918 172.16.0.0/12 already covers both
# control-net (172.31/24) and sandbox-net (172.30/24), but control-net is also
# listed there so that guard is independently configurable. Override only for a
# deployment that legitimately proxies to a private target (e.g. an internal
# package mirror) — narrow it, don't blanket-empty it.
#
# Beyond the obvious RFC1918/loopback/link-local set, this covers the special-use
# v4 ranges that are ALSO local-or-undialable and so have no business being an
# egress target: 0.0.0.0/8 (connect(0.0.0.0) reaches localhost on Linux — the same
# loopback pivot as 127/8, by another spelling), 100.64.0.0/10 (CGNAT, which is
# where a host's VPN/overlay peers live), 192.0.0.0/24 and 198.18.0.0/15 (IETF
# protocol assignments / benchmarking), and 224.0.0.0/4 + 240.0.0.0/4 (multicast,
# reserved, and the 255.255.255.255 broadcast address).
PRIVATE_CIDRS = _parse_cidrs(
    "EGRESS_PRIVATE_CIDRS",
    "0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,"
    "172.16.0.0/12,192.0.0.0/24,192.168.0.0/16,198.18.0.0/15,"
    "224.0.0.0/4,240.0.0.0/4,"
    "::/128,::1/128,fe80::/10,fc00::/7")

# One list for the literal-IP and resolve checks, so both branches cover every
# hard-blocked range (control-net + the private/special-use ranges).
_BLOCKED_CIDRS = FORBIDDEN_CIDRS + PRIVATE_CIDRS

# WHO may take the permanent lifeline. The lifeline is the one path here that
# allows a host WITHOUT asking the control plane, so it is the one place where
# "which client is asking" has to be part of the decision — everywhere else this
# proxy lets the policy authority decide, except for the clients it refuses outright
# (REFUSED_CLIENTS below).
#
# It exists for exactly one reason, and the reason names its own scope: a
# control-plane outage must never sever THE AGENT's own API/auth. Only sandbox-net
# runs the agent, and on it only the dynamic pool: the tool gateway, the git service
# and the llm share the network and are not the agent. Since mcp-net was added, this
# proxy also serves MCP server containers — third-party images that hold or are
# handed a credential and never talk to Anthropic at all — and since git-egress-net,
# the git service's upstream, class `git`. Granting either an unheld,
# centrally-unaudited tunnel to api.anthropic.com would hand the one component whose
# compromise this topology plans for the one egress path the policy authority never
# sees.
#
# Default mirrors sandbox-net's dynamic pool in docker-compose.yml, not its subnet:
# the tool gateway, the git service and the llm are pinned below the pool, so a
# process in any of them is not the agent and does not get its lifeline
# (tests/test_topology.py holds the two together). Unlike EGRESS_FORBIDDEN_CIDRS,
# emptying this one carries no startup assertion: it fails the SAFE way, since no
# client qualifies, the lifeline is off, and every host — Anthropic's included —
# goes to the control plane and is centrally audited. The cost of that is outage
# resilience, not containment, which is why it is a knob rather than a guard.
LIFELINE_CIDRS = _parse_cidrs("EGRESS_LIFELINE_CIDRS", "172.30.0.128/25")

# WHO gets no egress, whatever policy says: the infra that shares a network with this
# proxy and never needs the outside. Left to policy, a rule for class `mcp` would let
# the task registry and the tool gateway out, and one approval any of them.
#
# Each address is a compose pin, and tests/test_topology.py derives the set from
# compose: a service newly pinned on one of this proxy's networks fails there until it
# is listed here or named as an egress client. In order: the tool gateway's two legs,
# the git service's sandbox-net leg (it fetches over git-egress-net, which stays class
# `git`), the llm, the task registry, and the control plane's authorize-net leg.
#: Named for the reason FORBIDDEN_CIDRS_DEFAULT is: the startup refusal suggests it.
REFUSED_CLIENTS_DEFAULT = ("172.28.0.2/32,172.30.0.11/32,172.30.0.12/32,"
                           "172.30.0.20/32,172.28.0.3/32,172.29.0.2/32")
REFUSED_CLIENTS = _parse_cidrs("EGRESS_REFUSED_CLIENTS", REFUSED_CLIENTS_DEFAULT)

# IPv6 forms that CARRY an embedded IPv4 address, and are therefore a way to write
# a blocked v4 destination that a v4-only blocklist does not recognize.
#
# This is the classic SSRF-filter bypass, and it defeated BOTH checks that
# ``_forbidden_reason`` documents as deterministic: stdlib containment never
# crosses address families, so ``::ffff:169.254.169.254`` is in none of the v4
# networks above, and ``getaddrinfo`` hands the same mapped form straight back, so
# the resolve branch re-tests the identical unrecognized address. Meanwhile
# ``connect()`` on a v4-mapped address delivers to the v4 host. So fold every such
# form down to the v4 address it actually dials and test THAT as well.
#
# NAT64 has no stdlib accessor (unlike ``ipv4_mapped`` / ``sixtofour``), so its
# well-known prefixes are matched explicitly and the address read out of the low
# 32 bits — the same read that handles the deprecated IPv4-compatible ``::a.b.c.d``.
#
# Teredo (2001::/32) is deliberately NOT folded: its embedded v4 is the client's
# own NAT address, not a destination anything delivers to, so folding it would
# block on an address the packet never reaches. It is also not a plausible egress
# target, so nothing is lost by leaving it to host policy.
_NAT64_PREFIXES = (ipaddress.ip_network("64:ff9b::/96"),
                   ipaddress.ip_network("64:ff9b:1::/48"))
_V4_COMPAT_PREFIX = ipaddress.ip_network("::/96")


def _unbracket(host: str) -> str:
    """Strip the brackets an IPv6 literal wears inside an authority or Host header
    (``[::1]``). Kept as defence, so the guard does not depend on mitmproxy doing it.
    The pinned 12.3.2 takes them off an authority or an absolute-form URL it can
    parse, but ``request.pretty_host`` returns a Host header it cannot parse as sent,
    brackets included. A bracketed address defeats EVERY check here: ``ip_address()``
    rejects the form, and ``getaddrinfo()`` cannot resolve it either (verified) — so
    without this a bracketed control-net address that did arrive would pass the guard
    entirely."""
    host = host.strip()
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(_unbracket(host))
    except ValueError:
        return False
    return True


def _a_label(host: str) -> str:
    """Return the ASCII (A-label) spelling of a possibly-internationalized host.

    mitmproxy hands us the UNICODE form: ``parse_authority`` IDNA-*decodes* when it
    parses the authority off the wire as bytes, so a ``CONNECT xn--bcher-kva.de:443``
    arrives at ``request.host`` as ``bücher.de`` (NOTES.md, "mitmproxy decodes
    IDNA on the authority it parses, but not on the Host header or SNI"
    — ``request.pretty_host``, which re-parses the already-decoded Host header
    string, does not decode and keeps the ASCII form). Nothing else in this system
    speaks that dialect, so the decoded form has to be folded back here, at the one
    place it enters:

      - the approval card and the policy/audit tables render it verbatim, so a
        homoglyph — ``apple.com`` with its leading letter swapped for U+0430
        CYRILLIC SMALL LETTER A — reaches the operator looking exactly like the
        host it imitates, and a persisted rule then keeps the disguise;
      - the TLS SNI is ASCII by RFC 6066 and mitmproxy decodes it ``ascii`` only,
        so an authority remembered in Unicode can never equal the SNI it should
        match — every legitimate IDN would die at ``tls_clienthello`` accused of
        domain-fronting.

    Both are the same bug: a name spelled two ways. Canonicalizing to the A-label
    is what makes the comparison, the display and the stored rule agree.

    Falls back to the input on UnicodeError. The ``idna`` codec raises it for an
    empty or over-long label, which does not resolve either — ``getaddrinfo``
    raises the same ``UnicodeError`` — but refusing is not this function's call:
    such a name falls through unchanged and ``_forbidden_static`` denies it by
    name. Spelling here, gating there."""
    try:
        return host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return host


def _embedded_ipv4(ip):
    """Return the IPv4 address an IPv6 literal would actually dial, or None.

    Covers v4-mapped (``::ffff:a.b.c.d``), 6to4 (``2002::/16``), NAT64
    (``64:ff9b::/96``) and the deprecated v4-compatible (``::a.b.c.d``) forms.
    Returns None for a plain v6 address, for a v4 address, and for the
    unspecified address (whose low 32 bits are zero and mean no v4 host)."""
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    for embedded in (ip.ipv4_mapped, ip.sixtofour):
        if embedded is not None:
            return embedded
    if ip in _V4_COMPAT_PREFIX or any(ip in n for n in _NAT64_PREFIXES):
        low = int(ip) & 0xFFFFFFFF
        if low:
            return ipaddress.IPv4Address(low)
    return None


def _blocked_cidr(ip_str: str):
    """Return the first hard-blocked network this IP falls in, or None.

    Tests the address AS WRITTEN and, for the IPv6 forms that carry an embedded
    IPv4 address, the v4 address it actually dials (see ``_embedded_ipv4``) —
    without which ``::ffff:172.31.0.2`` reaches control-net past a v4-only
    blocklist. A v4 address tested against a v6 network (or vice-versa) is simply
    not contained (stdlib returns False across versions), so mixing families in
    ``_BLOCKED_CIDRS`` is safe."""
    try:
        ip = ipaddress.ip_address(_unbracket(ip_str))
    except ValueError:
        return None
    candidates = [ip]
    embedded = _embedded_ipv4(ip)
    if embedded is not None:
        candidates.append(embedded)
    for candidate in candidates:
        for net in _BLOCKED_CIDRS:
            if candidate in net:
                return net
    return None


def _in_cidrs(ip_str: str | None, nets: tuple) -> bool:
    """True if this address parses and falls inside one of ``nets``.

    Folds the IPv4-embedding IPv6 forms down the same way ``_blocked_cidr`` does. A
    v4 peer can be reported as ``::ffff:172.30.0.130`` on a dual-stack listener, and
    that is the same client by any measure that matters: the fold stops a sandbox
    LOSING the lifeline over a spelling, and a refused client escaping its refusal by
    one.

    Unparseable or absent -> False, which for both callers (``_is_lifeline``,
    ``_refused_client``) means the request goes to the control plane: no lifeline, and
    not refused here. An unidentifiable client gets governed, not exempted. This can
    never be widened by a spoofed value — the address comes from the accepted
    socket's peername, not from anything on the wire."""
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(_unbracket(ip_str))
    except ValueError:
        return False
    candidates = [ip]
    embedded = _embedded_ipv4(ip)
    if embedded is not None:
        candidates.append(embedded)
    return any(c in n for c in candidates for n in nets)


def _cidr_label(net) -> str:
    """Human label for a matched forbidden network, for the audit reason. Both
    control subnets share one label — the reason quotes the address anyway, so
    naming the specific network would add nothing a reader cannot already see."""
    return "control network" if net in FORBIDDEN_CIDRS else "private/special-use"


def _forbidden_reason(host: str) -> str | None:
    """Return a deny reason if this destination must never be dialed, else None.
    Covers the control plane's networks AND the private/special-use ranges
    (cloud metadata / link-local, loopback, RFC1918 — see ``PRIVATE_CIDRS``): no
    rule or human approval overrides it, so neither can turn the proxy into an SSRF
    pivot to the instance-metadata service, the Docker host, or the internal network.
    Cheapest first: a forbidden hostname, a literal forbidden IP, a name DNS cannot
    encode, a name over ``_MAX_NAME_LENGTH``, then a name that RESOLVES into a
    forbidden range. The hooks run the two halves separately —
    ``_forbidden_static`` before the port gate, ``_forbidden_resolved`` only after
    policy allowed the name — and this is the two joined, for callers that want the
    whole verdict in one place.

    Every check but the length runs against the NORMALIZED destination (lowercased,
    trailing FQDN dots and IPv6 brackets stripped) and, in ``_blocked_cidr``,
    against the v4 address that an IPv4-embedding IPv6 literal actually dials — so
    the guard is not spellable-around with ``[::ffff:172.31.0.2]``. The length
    is measured on the name as received, because that is what policy and the
    approval card get: a short name followed by thousands of dots is short once
    normalized.

    All but the last are DETERMINISTIC guarantees — the exact-hostname match, the
    literal-IP-in-CIDR match, the encoding check and the length check decide from
    the request alone. The last (resolve step) is BEST-EFFORT defense-in-depth: it
    depends on a DNS lookup, so it is subject to a TOCTOU/rebind gap (mitmproxy
    re-resolves when it dials) and to resolution failure. That is acceptable here
    ONLY because it is not the load-bearing control. Reaching the control plane is
    prevented first by network topology (the sandbox has no route to any control
    network) and by the local port gate (the control plane listens on :8090, :8091,
    :8092 and :8093; CONNECT/HTTP are gated to :443/:80), so a rebound name is
    dialed on a port nothing serves — and if all of that failed, the API-surface
    split leaves this container able to reach an /authorize listener and nothing
    else. See proxies/egress/DESIGN.md "Control-plane relay guard". The startup
    ``_assert_guard_configured`` refuses to run with the CIDR check disabled, so
    this is never silently off."""
    return _forbidden_static(host) or _forbidden_resolved(host)


# DNS's limit on a whole name in text form, not counting the root's trailing dot. It is
# held against characters, so a name the hooks left in Unicode can be longer encoded.
_MAX_NAME_LENGTH = 253


def _forbidden_static(host: str) -> str | None:
    """The deterministic half of ``_forbidden_reason``: a forbidden hostname, a
    literal forbidden IP, a name DNS cannot encode, or one over
    ``_MAX_NAME_LENGTH``, decided from the request alone. No DNS, so it is cheap
    enough to run before the port gate, so a probe at the control plane is refused
    for what it is and not for the port it picked.

    The encoding check is the one Python makes before handing the name to the
    resolver: ``getaddrinfo`` encodes a ``str`` host with the ``idna`` codec and
    raises ``UnicodeError`` for an empty or over-long label or a character IDNA
    refuses. Checked here so such a name is refused without being put to policy,
    where it could raise a card.

    That check bounds each label, not the whole name. The length check does, so a
    name of many short labels cannot reach policy and fill a card's title."""
    h = _unbracket((host or "").lower()).rstrip(".")
    if h in FORBIDDEN_HOSTS:
        return f"forbidden destination host {host} (control plane)"
    net = _blocked_cidr(h)
    if net is not None:
        return f"forbidden destination IP {host} ({_cidr_label(net)})"
    try:
        h.encode("idna")
    except UnicodeError:
        return f"destination {host} is not a resolvable hostname"
    # Not ``h``, which has lost every trailing dot (see ``_forbidden_reason``).
    length = len((host or "").removesuffix("."))
    if length > _MAX_NAME_LENGTH:
        return (f"destination name is {length} characters long, over DNS's limit "
                f"of {_MAX_NAME_LENGTH}")
    return None


def _forbidden_resolved(host: str) -> str | None:
    """The resolving half of ``_forbidden_reason``: a name that resolves into a
    forbidden range. Does DNS, so it runs in a worker thread (``_forbidden``), and
    only for a name policy has ALLOWED: the lookup reaches the authoritative server
    of whoever owns the domain, so a held or refused name must never get here (see
    proxies/egress/DESIGN.md, "Why the resolve waits for an allow"). The allow does
    not override the verdict: a name that resolves into a forbidden range is still
    refused."""
    if not _BLOCKED_CIDRS:
        return None
    h = _unbracket((host or "").lower()).rstrip(".")
    try:
        # Resolve the NORMALIZED name: a bracketed or trailing-dot form that the
        # raw `host` cannot resolve would otherwise skip this branch entirely.
        infos = socket.getaddrinfo(h, None)
    except (UnicodeError, ValueError):
        # Not a resolver failure: the name cannot be ENCODED for DNS at all (an empty
        # or over-long label, a character IDNA refuses). ``getaddrinfo`` raises this
        # rather than OSError, so it used to escape the hook — and mitmproxy answers
        # an addon error by forwarding the flow. The OSError reasoning below does not
        # hold here either: this may be a Host header, while mitmproxy dials the
        # request-line host, so "it will not resolve when dialled" is not true of the
        # thing that gets dialled. A name that is not a name is denied outright.
        return f"destination {host} is not a resolvable hostname"
    except OSError as e:
        # Cannot run the resolve-based check. Returning None is SAFE (not a silent
        # fail-open): a name that will not resolve here also will not resolve when
        # mitmproxy dials it, so no reach is granted — and the deterministic
        # hostname/literal-IP checks above already ran. Log it so a resolver
        # outage is observable rather than invisible.
        logger.warning("relay-guard resolve check skipped for %r (%s)", host, e)
        return None
    for info in infos:
        net = _blocked_cidr(info[4][0])
        if net is not None:
            return (f"destination {host} resolves to forbidden {info[4][0]} "
                    f"({_cidr_label(net)})")
    return None


async def _forbidden(host: str) -> str | None:
    """The resolving half, off the event loop. The static half needs no thread and
    the hooks call it inline."""
    return await asyncio.to_thread(_forbidden_resolved, host)


def _assert_guard_configured() -> None:
    """Fail CLOSED at startup if configuration disables the relay guard's CIDR check
    or empties the refused clients.

    The CIDR check: this proxy is the ONE bridge between sandbox-net and a control
    network, so the CIDR check is not optional: an empty ``EGRESS_FORBIDDEN_CIDRS``
    would silently drop BOTH the literal-IP and the resolve-based branches, leaving
    only exact-hostname matching — bypassable by a literal IP or a name that
    resolves into a control subnet. There is no legitimate reason to run this proxy
    with that check off, so refuse to start rather than serve with the hole
    (matches the repo's "no silent unsafe defaults"). The hostname list is a cheap
    fast-path on top of this, not a substitute for it.

    The refused clients: an empty ``EGRESS_REFUSED_CLIENTS`` puts the infra it names
    back to policy, where a rule or an approval lets it out. That fails open, unlike
    an empty ``EGRESS_LIFELINE_CIDRS``, so it is refused too.

    ``SystemExit``, not an ``Exception``: mitmproxy logs and swallows an
    ``Exception`` from ``load``, and the process then exits only because a
    separate addon, errorcheck, exits on a logged startup error (NOTES.md,
    "mitmproxy binds an IP-literal listener before any script loads, and
    swallows an exception from `load`")."""
    if not FORBIDDEN_CIDRS:
        raise SystemExit(
            "EGRESS_FORBIDDEN_CIDRS is empty — the control-plane relay guard would "
            "not block the control networks by IP. Refusing to start (fail "
            "closed). Set it to the control subnets, e.g. "
            f"{FORBIDDEN_CIDRS_DEFAULT}.")
    if not REFUSED_CLIENTS:
        raise SystemExit(
            "EGRESS_REFUSED_CLIENTS is empty — the infra containers that must never "
            "have egress would be decided by policy. Refusing to start (fail "
            f"closed). Set it to their addresses, e.g. {REFUSED_CLIENTS_DEFAULT}.")


# The port the lifeline hosts' HTTPS is dialled on.
LIFELINE_PORT = 443


def _assert_lifeline_port() -> None:
    """Fail CLOSED at startup if the CONNECT port list cannot carry the lifeline.

    ``http_connect`` runs the port gate before ``_authorize`` (where ``_is_lifeline``
    lives), so an ``EGRESS_CONNECT_PORTS`` without 443 cuts the lifeline with no
    warning and breaks every other governed HTTPS host on 443 too. Called from
    ``load()`` rather than at import because it relates three settings rather than
    one value that does not parse. With either half of the lifeline empty nothing
    local is promised, so any port list (empty included, which denies) starts."""
    if PERMANENT_HOSTS and LIFELINE_CIDRS and LIFELINE_PORT not in ALLOWED_CONNECT_PORTS:
        held = (f"holds {sorted(ALLOWED_CONNECT_PORTS)}" if ALLOWED_CONNECT_PORTS
                else "is empty")
        raise SystemExit(
            f"EGRESS_CONNECT_PORTS {held} and does not include {LIFELINE_PORT}, "
            "which the permanent lifeline requires (the list replaces the default "
            "rather than adding to it). Refusing to start (fail closed). Add "
            f"{LIFELINE_PORT} to EGRESS_CONNECT_PORTS, or empty "
            "EGRESS_LIFELINE_CIDRS to run without the lifeline.")


# Per-connection record of the authorized CONNECT authority, keyed by the client
# connection id. The holding decision is made ONCE, at http_connect; the TLS SNI
# stage then only *compares* against it (no second control-plane call), so an
# unknown host that a human approves "once" is not re-held mid-connection. All
# access is on mitmproxy's single event loop (the hooks), so no lock is needed.
_conn_authority: dict[str, str] = {}


class _LoudFileHandler(logging.handlers.RotatingFileHandler):
    """A rotating file sink that SAYS when it could not write.

    ``logging.FileHandler.emit`` catches its own exceptions and routes them to
    ``handleError``, whose default prints a bare "--- Logging error ---" traceback
    and carries on. This file is the only path by which the
    decisions this proxy makes ITSELF (lifeline allows, refused-client, relay-guard,
    port and SNI denials, fail-closed denials) reach the control plane's audit store,
    so a full volume would stop that silently. The tool gateway's
    ``outcomes._LoudFileHandler`` is the same need; this image is separate, so it is a
    copy rather than a share.

    ``print``, not a logger: ``audit_logger`` is the logger whose handler just failed,
    and an ERROR record at startup is fatal under mitmdump's errorcheck. The record
    itself still reaches stdout after this line, through the root logger mitmproxy
    prints."""

    def handleError(self, record: logging.LogRecord) -> None:
        exc = sys.exc_info()[1]
        print(f"egress: AUDIT FAILED to write to {AUDIT_PATH} ({exc}) — the record "
              f"below may not reach the control plane's audit store; stdout has it",
              flush=True)


def _setup_audit_file() -> str | None:
    """Attach the durable local audit sink, which the control plane ingests. Stdout
    (``docker compose logs egress-proxy``) carries every line too, but only this file
    carries the locally-made decisions into the central record. Attached to
    ``audit_logger`` alone so the file holds only ``_audit``'s JSON lines, and log
    text goes to stdout alone.

    Not fatal when it cannot be opened, unlike the gateway's: a proxy that will not
    start cuts the lifeline too, and stdout still carries every line. Returns the
    ``OSError`` text (or its type name if empty) on failure, or ``None`` when the
    sink attached, so ``load()``'s startup row reports what happened."""
    try:
        os.makedirs(os.path.dirname(AUDIT_PATH), exist_ok=True)
        # Size-rotating so the file cannot grow without bound (see AUDIT_MAX_BYTES).
        # maxBytes=0 keeps the old single-file behaviour (RotatingFileHandler never
        # rolls over then), the only off switch the settings' ranges leave.
        handler = _LoudFileHandler(
            AUDIT_PATH, maxBytes=AUDIT_MAX_BYTES, backupCount=AUDIT_BACKUPS)
        handler.setFormatter(logging.Formatter("%(message)s"))
        audit_logger.addHandler(handler)
        return None
    except OSError as e:
        logger.warning("audit file unavailable (%s); logging to stdout only — the "
                       "decisions this proxy makes itself will not reach the "
                       "control plane's audit store", e)
        return str(e) or type(e).__name__


def _match(host: str, pattern: str) -> bool:
    """Leading dot matches the apex and its subdomains; bare entry is an exact host
    match."""
    if pattern.startswith("."):
        return host == pattern[1:] or host.endswith(pattern)
    return host == pattern


def _is_permanent(host: str) -> bool:
    host = (host or "").lower()
    return any(_match(host, p) for p in PERMANENT_HOSTS)


def _is_lifeline(host: str, client: str | None) -> bool:
    """Whether THIS client may take the local lifeline allow for THIS host.

    Both halves are required. The host half (``PERMANENT_HOSTS``) says what the
    lifeline is for; the client half (``LIFELINE_CIDRS``) says who it is for, and
    without it every container this proxy serves inherits an allow the control
    plane never sees. A client outside the range is not denied here — it falls
    through to ``/authorize`` like any other request, so an Anthropic host reached
    from an MCP server on mcp-net is governed and centrally audited rather than
    short-circuited."""
    return _is_permanent(host) and _in_cidrs(client, LIFELINE_CIDRS)


def _refused_client(client: str | None) -> str | None:
    """The deny reason if this client never gets egress, else None. An absent or
    unparseable peer is not refused here: it goes to the control plane, which refuses
    an absent one and holds an unparseable one as unclassified. Why:
    proxies/egress/DESIGN.md, "Clients refused whatever policy says"."""
    if _in_cidrs(client, REFUSED_CLIENTS):
        return (f"client {client} never has egress, whatever policy says "
                f"(EGRESS_REFUSED_CLIENTS)")
    return None


#: Workers for ``/authorize`` calls, kept separate from asyncio's default executor.
#: ``_forbidden``'s resolve and mitmproxy's own dial (``asyncio.open_connection`` in
#: ``proxy/server.py``) both run name lookups on the default executor; if held
#: ``/authorize`` calls or a hung control plane used it too, they would fill it on a
#: small host and queue the permanent lifeline behind them.
#:
#: Sized at twice the control plane's global waiter cap (``CONTROL_MAX_WAITERS``, 16),
#: so with every hold slot taken by egress requests, half the pool still carries fast
#: allows and denies. ``tests/test_topology.py`` holds it to that ratio against both
#: the source default and any compose override, so it is a constant rather than an env
#: var. It also matches the ceiling of the default executor's ``min(32, cpus + 4)``,
#: staying under the control plane's own thread pool.
AUTHORIZE_WORKERS = 32
_AUTHORIZE_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=AUTHORIZE_WORKERS, thread_name_prefix="egress-authorize")


#: The opener ``_post_authorize`` dials through: urlopen's default handlers with proxies
#: off. Compose sets no proxy variable on this service, but a Docker client's `proxies`
#: config injects them into every container, and an ``/authorize`` sent to that proxy
#: would refuse every request but the lifeline's as "control-plane unreachable".
_CONTROL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _post_authorize(payload: dict) -> dict:
    """Blocking POST to the control plane. Runs in a worker thread (see
    ``_authorize``), so blocking here is fine — it never touches the event
    loop."""
    data = json.dumps(payload).encode()
    req = urllib.request.Request(  # noqa: S310 (fixed internal URL)
        AUTHORIZE_URL, data=data,
        headers={"Content-Type": "application/json"}, method="POST")
    with _CONTROL_OPENER.open(req, timeout=CONTROL_TIMEOUT) as resp:
        return json.loads(resp.read().decode())


class Verdict(NamedTuple):
    allowed: bool
    reason: str
    # Did the CONTROL PLANE write this decision to the central audit store? True
    # only when the /authorize call actually returned a decision — every other path
    # below is false, and its audit line is the sole record until the control plane
    # ingests this file. Never inferred at the call site: whether a
    # given host short-circuits as a lifeline is knowable only here.
    central: bool
    # On a deny, the kind ``_deny`` shapes the response by: ``policy``, or one of
    # ``NOT_DECIDED``'s. None on an allow.
    refusal: str | None = None


def _cut(value, limit: int):
    """``value`` as it is, unless it is a string over ``limit`` characters: then its
    first ``limit`` and a marker with its length, so a cut never passes for the whole."""
    if not isinstance(value, str) or len(value) <= limit:
        return value
    return f"{value[:limit]}… [cut by the egress proxy, {len(value)} characters in all]"


async def _authorize(host: str, *, stage: str, client: str | None = None,
                     **fields) -> Verdict:
    """Permanent lifeline hosts are allowed locally, FOR SANDBOX CLIENTS, without
    consulting the control plane (outage resilience — see ``_is_lifeline`` for why
    the client is part of that decision). Everything else asks the control plane; any
    error there fails CLOSED (deny). The control plane audits every decision it makes
    itself, which is what ``Verdict.central`` reports.

    ``client`` is named explicitly rather than left to ``**fields`` because it is
    now read here and not merely forwarded. It still travels to the control plane
    in the payload below, which both hooks depend on for audit attribution.

    A ``url`` in ``fields`` is sent cut to ``REQUEST_URL_MAX`` and a ``method`` to
    ``REQUEST_METHOD_MAX``, each marked as cut (``_cut``): whole, either could take the
    body past the control plane's cap, and policy would never see the question."""
    if _is_lifeline(host, client):
        return Verdict(True, "permanent lifeline (local)", False)
    for key, limit in (("url", REQUEST_URL_MAX), ("method", REQUEST_METHOD_MAX)):
        if key in fields:
            fields[key] = _cut(fields[key], limit)
    payload = {"host": host, "stage": stage, "client": client, **fields}
    try:
        resp = await asyncio.get_running_loop().run_in_executor(
            _AUTHORIZE_EXECUTOR, _post_authorize, payload)
    except urllib.error.HTTPError as e:
        if 400 <= e.code <= 499:
            # The control plane answered, and refused the question itself, so asking it
            # again unchanged cannot help: ``policy``, which sends no client back. A 4xx
            # is answered before any audit row is written, hence not ``central``.
            return Verdict(False, f"control plane refused the question (HTTP {e.code}), "
                                  f"fail-closed", False, "policy")
        return Verdict(False, f"control-plane unreachable, fail-closed ({e})", False,
                       "unavailable")
    except Exception as e:  # noqa: BLE001 — any failure must fail closed
        return Verdict(False, f"control-plane unreachable, fail-closed ({e})", False,
                       "unavailable")
    if not isinstance(resp, dict):
        # Valid JSON that is not an object: ``.get`` on it would raise out of the
        # hook, and a raised hook is a forwarded flow (see ``_fail_closed``).
        return Verdict(False, "control-plane reply malformed, fail-closed", False,
                       "unavailable")
    if resp.get("decision") == "allow":
        return Verdict(True, resp.get("reason", ""), True)
    # Only the kinds that mean "nobody decided" are taken from the reply; a missing
    # or unknown one is a policy refusal, the answer that sends no client back.
    refusal = resp.get("refusal")
    return Verdict(False, resp.get("reason", ""), True,
                   refusal if refusal in ("unanswered", "busy") else "policy")


def _audit(decision: str, **fields) -> None:
    """Local audit stream (stdout via propagation + the file at AUDIT_PATH). The
    control plane holds the authoritative central record; this mirrors it for live
    `logs` viewing and is the sole record of the locally-made decisions (and of
    everything, while the control plane is unreachable).

    Every DECISION line carries ``central`` — see the module docstring. It is the
    control plane's ingest filter, so a decision line without it is invisible to the
    ingest by default, which is the fail-safe direction: a missing flag under-reports
    rather than double-counts. Non-decision lines (``startup``) deliberately omit it.

    Field names on decision lines mirror the /authorize payload (stage/host/port/
    proto/client/method/url/reason) so the ingest is a straight column mapping with
    no per-decision translation; extra fields are for the local stream only.

    Each string field is cut to ``AUDIT_FIELD_MAX`` and marked (``_cut``), a long URL
    included, so no request can make its line one the ingest skips."""
    cut = {key: _cut(value, AUDIT_FIELD_MAX) for key, value in fields.items()}
    audit_logger.info(json.dumps({"ts": round(time.time(), 3),
                                  "decision": decision, **cut}))


# ── Cloud sanity check (this project targets dev machines; cloud is defense-in-depth) ──
# The relay guard hard-blocks the instance-metadata IP for literal/known targets, but its
# resolve branch is best-effort against DNS rebinding (see ``_forbidden_reason``). Whether
# that residual gap reaches real cloud credentials or nothing depends on whether THIS
# proxy's egress-net has a route to the metadata service at all — a property of the host,
# not of the guard. Probe it once at startup and warn if reachable, so the operator knows
# the rebind gap is live here. A heads-up, NEVER a control (the block is the control);
# disable with EGRESS_METADATA_CHECK=0. Runs in a daemon thread so it never delays startup
# or touches mitmproxy's event loop.
METADATA_IP = os.environ.get("EGRESS_METADATA_IP", "169.254.169.254")
METADATA_CHECK = os.environ.get("EGRESS_METADATA_CHECK", "1") != "0"


def _probe_metadata_reachable() -> None:
    for port in (80, 443):
        try:
            socket.create_connection((METADATA_IP, port), timeout=1).close()
        except OSError:
            continue
        logger.warning(
            "cloud sanity check: instance-metadata service is REACHABLE from the egress "
            "proxy (%s:%d). The relay guard blocks it for literal/known targets, but the "
            "DNS-rebind gap is best-effort — on a cloud host, pin the resolved IP (see "
            'SECURITY.md, "Known open findings"). Heads-up, not a boundary.', METADATA_IP, port)
        return
    logger.info(
        "cloud sanity check: instance-metadata service not reachable (%s) — the "
        "DNS-rebind gap reaches no metadata endpoint on this host", METADATA_IP)


# The refusals that are not an answer, and what the client is told of each. No body
# carries the control plane's reason or the rule: the audit row is the full record.
NOT_DECIDED = {
    "unanswered": "no one answered the approval in time",
    "busy": "too many requests are already waiting for approval",
    "unavailable": "the policy service could not be reached",
}


def _deny(flow: http.HTTPFlow, refusal: str | None = "policy") -> None:
    """Refuse an HTTP-layer flow. Setting a response is how an addon stops
    mitmproxy from dialling the destination.

    Two shapes, as the tool gateway's refused and held: a 403 is an answer, so the
    client should stop; a 503 is a request nobody decided, so asking again later
    can work. Anything not in ``NOT_DECIDED`` is the 403, a refused client, the relay
    guard, the port gate and a crashed hook included. ``x-proxy-error:
    blocked-by-allowlist`` is the header Claude Code's WebFetch names an egress-proxy
    block by (undocumented; see proxies/egress/DESIGN.md); no 503 carries it.

    Both shapes carry ``Connection: close``, on which mitmproxy closes the client
    connection after the response. No client needs a refused connection again, and
    Node 24's http/https agents need it closed: after a non-200 CONNECT they leave
    their socket to the proxy open (``lib/https.js`` destroys it only for an error
    without a status code), so a script that printed the refusal would never exit
    while mitmproxy kept the connection waiting for a next request (NOTES.md,
    "Node's fetch reads the proxy variables only with NODE_USE_ENV_PROXY")."""
    if refusal in NOT_DECIDED:
        flow.response = http.Response.make(
            503, f"egress not decided: {NOT_DECIDED[refusal]} - retry later\n".encode(),
            {"Content-Type": "text/plain", "Retry-After": "60", "Connection": "close"})
    else:
        flow.response = http.Response.make(
            403, b"egress denied by policy\n",
            {"Content-Type": "text/plain", "x-proxy-error": "blocked-by-allowlist",
             "Connection": "close"})


def _refuse_tunnel(data: tls.ClientHelloData) -> None:
    """Refuse to pass a TLS connection through undecrypted. Interception stays on, so
    the handshake is with this proxy's own certificate, and ``next_layer`` closes the
    connection if the client completes it."""
    data.ignore_connection = False


#: Seconds ``_ClosedTunnel`` waits before it closes. Done at once, the close can cancel
#: mitmproxy's handler of the connection while that waits to report what it read or the
#: client's half-close, and the handler then ends without closing the socket. A wait of 0
#: only queues behind one such report, and a client that sent more than one read holds
#: has another coming. This was long enough in every shape measured, which is no guarantee
#: (NOTES.md, "mitmproxy picks a tunnel's next layer from its first bytes").
CLOSE_DELAY = 0.01


class _ClosedTunnel(layer.Layer):
    """Closes the client connection and ignores what the client sent. It never opens a
    server connection, which every layer mitmproxy would pick here can do. The close comes
    ``CLOSE_DELAY`` later, and what arrives meanwhile is ignored too."""

    def _handle_event(self, event: events.Event) -> layer.CommandGenerator[None]:
        if isinstance(event, events.Start):
            yield commands.RequestWakeup(CLOSE_DELAY)
        elif isinstance(event, events.Wakeup):
            yield commands.CloseConnection(self.context.client)


def _close_tunnel(nextlayer: layer.NextLayer) -> None:
    """Refuse whatever would come next on this connection. mitmproxy keeps the layer
    set here: its own addon runs later and does not override it."""
    nextlayer.layer = _ClosedTunnel(nextlayer.context)


def _facts(obj) -> dict:
    """Whatever the audit row can still say about a flow whose handling crashed.
    Each field is read on its own, so one unreadable attribute does not cost the
    others — the row is what an operator has when the hook did not get to write
    its own, and a bare "deny" with no host is nearly useless."""
    facts: dict = {}
    for key, read in (
            ("host", lambda: obj.request.pretty_host or obj.request.host),
            ("host", lambda: obj.request.host),
            ("host", lambda: obj.client_hello.sni),
            ("host", lambda: _conn_authority[obj.context.client.id]),
            ("port", lambda: obj.request.port),
            ("client", lambda: obj.client_conn.peername[0]),
            ("client", lambda: obj.context.client.peername[0]),
            ("method", lambda: obj.request.method),
            ("url", lambda: obj.request.pretty_url)):
        if key in facts:
            continue
        try:
            value = read()
        except Exception:  # noqa: BLE001, S112 — best effort, by definition
            continue
        if value is not None:
            facts[key] = str(value) if key != "port" else value
    return facts


def _fail_closed(stage: str, refuse):
    """Make a hook refuse the flow when the hook itself fails.

    mitmproxy runs each hook under its own error handler, and that handler's
    answer to an exception is to log "Addon error" and let the flow proceed — the
    right default for an addon that decorates traffic, and the wrong one for the
    addon that decides whether traffic happens at all. Under it, any exception
    between the top of ``request`` and ``flow.response = ...`` was a request dialled
    with no port gate, no relay guard, no policy question and no audit row. The
    first one found was a Host header the resolver could not encode
    (``_forbidden_reason``); this exists so the second is a denied, audited row
    rather than a bypass.

    ``refuse`` is the hook's own way of stopping the flow, and it runs FIRST — the
    audit row is written after, in a ``finally``, so a refusal that itself fails is
    still recorded. The row is a plain local ``deny`` at the hook's stage, in the
    ingest's vocabulary, with a reason that names the error; the traceback goes to
    the log rather than the audit stream."""
    def wrap(hook):
        def on_error(obj, exc: BaseException) -> None:
            logger.warning("%s hook failed (%s: %s); refusing the flow",
                           stage, type(exc).__name__, exc)
            try:
                refuse(obj)
            finally:
                _audit("deny", stage=stage, central=False, **_facts(obj),
                       reason=f"addon error, fail-closed "
                              f"({type(exc).__name__}: {exc})")

        if inspect.iscoroutinefunction(hook):
            async def guarded(obj):
                try:
                    await hook(obj)
                except Exception as exc:  # noqa: BLE001 — the point is every one
                    on_error(obj, exc)
        else:
            def guarded(obj):
                try:
                    hook(obj)
                except Exception as exc:  # noqa: BLE001 — the point is every one
                    on_error(obj, exc)
        return functools.wraps(hook)(guarded)
    return wrap


def load(loader) -> None:  # mitmproxy lifecycle hook
    # Refuse to start with the relay guard's CIDR check disabled or no client refused
    # (fail closed), or with a CONNECT port list that cuts the lifeline, before
    # announcing readiness. mitmproxy has already bound the listener by now; this
    # exits before any of the addon's hooks is registered.
    _assert_guard_configured()
    _assert_lifeline_port()
    audit_error = _setup_audit_file()
    # The first line after the file opens, and one ingest skips (no ``central``): if
    # an earlier run left a torn record, this is what merges into it. Write a decision
    # first and that decision is lost instead — see ``outcomes._end_torn_record``.
    audit_field = (AUDIT_PATH if audit_error is None
                   else f"unavailable ({audit_error})")
    _audit("startup", control_plane=AUTHORIZE_URL, audit=audit_field,
           control_timeout=CONTROL_TIMEOUT,
           connect_ports=sorted(ALLOWED_CONNECT_PORTS),
           http_ports=sorted(ALLOWED_HTTP_PORTS),
           audit_max_bytes=AUDIT_MAX_BYTES, audit_backups=AUDIT_BACKUPS,
           permanent=list(PERMANENT_HOSTS),
           lifeline_cidrs=[str(n) for n in LIFELINE_CIDRS],
           refused_clients=[str(n) for n in REFUSED_CLIENTS],
           forbidden_hosts=list(FORBIDDEN_HOSTS),
           forbidden_cidrs=[str(n) for n in FORBIDDEN_CIDRS],
           private_cidrs=[str(n) for n in PRIVATE_CIDRS])
    # Cloud sanity check, off the startup path (see _probe_metadata_reachable).
    if METADATA_CHECK:
        threading.Thread(target=_probe_metadata_reachable, name="metadata-probe",
                         daemon=True).start()


@_fail_closed("connect", _deny)
async def http_connect(flow: http.HTTPFlow) -> None:
    """All HTTPS via a forward proxy arrives as CONNECT host:port. Decide here,
    before any TLS — refusing with a response needs no CA. The LOCAL refusals come
    first: a client that never has egress, a forbidden destination, then the port
    gate (the tunnel is opaque via ``ignore_connection`` below once its TLS handshake
    is checked, so an allowed host on an unrestricted port would carry any TLS
    service). Only then ask the control plane about the host."""
    # A-label BEFORE anything reads it: this one name becomes the audit line, the
    # /authorize question, the operator's card, any rule persisted from it, and the
    # authority the SNI stage compares against, which alone loses a trailing dot. See
    # ``_a_label``.
    host = _a_label(flow.request.host)
    port = flow.request.port
    client = flow.client_conn.peername[0] if flow.client_conn.peername else None
    refused = _refused_client(client)
    if refused:
        _audit("deny", stage="connect", proto="connect", host=host, port=port,
               client=client, reason=refused, central=False)
        _deny(flow)
        return
    # Refuse to relay onto the control plane / control-net BEFORE the port gate and
    # policy — this proxy is the only bridge between the two, so this guard is what
    # keeps the agent off the control plane, not (only) network segmentation. The half
    # that needs DNS waits until policy has allowed the name (``_forbidden_resolved``).
    forbidden = _forbidden_static(host)
    if forbidden:
        _audit("deny", stage="connect", proto="connect", host=host, port=port,
               client=client, reason=forbidden, central=False)
        _deny(flow)
        return
    if port not in ALLOWED_CONNECT_PORTS:
        _audit("deny", stage="connect", proto="connect", host=host, port=port,
               client=client, central=False,
               reason=f"port {port} not permitted for CONNECT "
                      f"({sorted(ALLOWED_CONNECT_PORTS)})")
        _deny(flow)
        return
    v = await _authorize(
        host, stage="connect", proto="connect", port=port, client=client)
    if v.allowed:
        forbidden = await _forbidden(host)
        if forbidden:
            _audit("deny", stage="connect", proto="connect", host=host, port=port,
                   client=client, reason=forbidden, central=False)
            _deny(flow)
            return
        # Remember the authorized authority for this connection so the SNI stage
        # can verify against it without a second (possibly re-holding) decision.
        # Without the trailing dot, which ``_hello_refusal`` does not count.
        _conn_authority[flow.client_conn.id] = host.lower().removesuffix(".")
        _audit("allow", stage="connect", proto="connect", host=host, port=port,
               client=client, reason=v.reason, central=v.central)
    else:
        _audit("deny", stage="connect", proto="connect", host=host, port=port,
               client=client, reason=v.reason, central=v.central)
        _deny(flow, v.refusal)


#: The type of the server_name extension in a ClientHello (RFC 6066).
SNI_EXTENSION = 0


def _hello_refusal(hello: tls.ClientHello, authority: str | None) -> str | None:
    """Why ``hello`` may not go through a tunnel to ``authority``, or None if it may. The
    one rule for every ClientHello, a connection's first and any after it.

      - one SNI extension, its name == the authority -> it may. A trailing dot does not
        count: it is the same DNS name, and some clients send it in only one of the two.
      - no SNI extension and the authority an IP literal -> it may. RFC 6066 forbids
        an address in SNI, so a client dialling an IP never sends one, and an
        operator who allowed an IP allowed whatever answers there by any name.
      - anything else -> it may not: an SNI naming a different host, no recorded
        authority, no SNI for a NAMED authority, or SNI extensions that do not give one
        name. No SNI is fronting too — the SNI is the name the far end routes the
        handshake by, so leaving it out lets an authorized CONNECT carry a Host the CDN
        serves as a different tenant. The extensions are counted because
        ``ClientHello.sni`` skips one it cannot read and ignores every one after the
        first it can, and the far end may choose differently."""
    sni = hello.sni
    sent = sum(kind == SNI_EXTENSION for kind, _ in hello.extensions)
    one_reading = sent == (0 if sni is None else 1)
    if one_reading and authority is not None and (
            sni.lower().removesuffix(".") == authority if sni is not None
            else _is_ip_literal(authority)):
        return None
    recorded = authority or "none recorded"
    if not one_reading:
        return (f"the handshake's SNI extensions do not give one name to check "
                f"({sent} sent) against the authorized CONNECT authority "
                f"({recorded}); refusing passthrough")
    if sni is None:
        return (f"no SNI for the authorized CONNECT authority ({recorded}); "
                f"refusing passthrough (the handshake names no host to check)")
    return (f"SNI does not match the authorized CONNECT authority "
            f"({recorded}); refusing passthrough (possible domain-fronting)")


def _audit_refused_hello(client, sni: str | None, authority: str | None,
                         reason: str) -> None:
    # Recorded as a plain `deny` at stage `sni`, NOT as its own `deny-sni` decision
    # verb, so it maps onto the audit table's decision vocabulary (allow|deny|hold)
    # and renders in the UI with the stage as a qualifier — `deny  sni · fronted.host`
    # — instead of arriving as an unstyled tag the frontend has no rule for. `host` is
    # the SNI because that is the name the client actually asserted; the authority it
    # contradicts is in the reason. With no SNI, or none that could be read, there is no
    # asserted name to show, so `host` falls back to the authority, the only one the
    # connection has. `sni`/`authority` stay as separate fields for the local stream,
    # where they are still worth grepping on their own.
    _audit("deny", stage="sni", host=sni or authority,
           client=client.peername[0] if client.peername else None,
           sni=sni, authority=authority, central=False, reason=reason)


@_fail_closed("sni", _refuse_tunnel)
def tls_clienthello(data: tls.ClientHelloData) -> None:
    """Decide whether to pass this HTTPS connection through undecrypted. The
    destination decision was already made (and possibly held for approval) at
    ``http_connect``; here we only guard against the TLS SNI naming a DIFFERENT
    host than that authorized CONNECT authority (domain-fronting). This is a
    local string comparison — NO second control-plane call — so a host a human
    approved "once" (no persisted rule) is never re-held mid-connection.

    ``_hello_refusal`` is the rule. A hello that meets it is tunnelled
    (``ignore_connection``); no CA needed. For any other, interception stays ON, which
    fails CLOSED both ways: a client that verifies certificates rejects the minted one
    and the handshake dies; one that does not, or that trusts this proxy's CA, completes
    it, and ``next_layer`` closes the connection at its first decrypted byte. Nothing is
    dialled either way.

    mitmproxy calls this once, for a connection's first ClientHello. ``_CheckedRelay``
    checks the ones after it.

    mitmproxy calls this only for bytes it takes for a TLS record, so on its own it
    is no check on a tunnel that starts with anything else: ``next_layer`` is.

    It runs too for a client that speaks TLS to this proxy itself, before any CONNECT.
    No authority is recorded then, so the handshake gets the ``deny`` row, but the
    connection goes on: what it carries is decided by ``http_connect`` and ``request``."""
    client = data.context.client
    authority = _conn_authority.get(client.id)
    refusal = _hello_refusal(data.client_hello, authority)
    if refusal is None:
        data.ignore_connection = True
        return
    _audit_refused_hello(client, data.client_hello.sni, authority, refusal)


#: Where a TLS record and a handshake message have their length (RFC 8446, 5.1 and 4).
#: It counts what follows it.
RECORD_LENGTH, MESSAGE_LENGTH = slice(3, 5), slice(1, 4)
#: The first byte of a record of handshake messages, and of a ClientHello in one.
HANDSHAKE_RECORD, CLIENT_HELLO = 22, 1
#: The second byte of every TLS record, whatever the version.
TLS_MAJOR = b"\x03"
#: The random that makes a ServerHello a HelloRetryRequest (RFC 8446, 4.1.3), and where
#: it is in the message.
RETRY_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()
RANDOM = slice(6, 38)


def _take(stream: bytearray, length: slice) -> bytes:
    """The first record or message of ``stream``, taken off it once it is whole. Until
    then, nothing."""
    size = length.stop + int.from_bytes(stream[length], "big")
    if len(stream) < size:
        return b""
    taken = bytes(stream[:size])
    del stream[:size]
    return taken


class _ClearHandshake:
    """The part of a tunnel's handshake that is in the clear, read as it passes: which of
    the client's bytes may go on, and when the server has ended that part."""

    def __init__(self, authority: str | None):
        self.authority = authority
        self.sni: str | None = None  # of the hello read last, if it got that far
        self._client, self._server = bytearray(), bytearray()  # not a whole record yet
        self._records = bytearray()  # the client's, of a hello that is not whole yet
        self._hello, self._answer = bytearray(), bytearray()  # the messages in them

    def checked(self, data: bytes) -> bytes:
        """What may go on to the server now that the client sent ``data``: whole records,
        those of a ClientHello only once it is whole and has passed. Raises on a handshake
        message that is anything else."""
        self._client += data
        passed = bytearray()
        while record := _take(self._client, RECORD_LENGTH):
            # By the type alone: OpenSSL reads a second hello in a record of any 3.x
            # version, more than mitmproxy's own test for a record knows.
            if record[0] != HANDSHAKE_RECORD:
                if self._records:
                    raise ValueError("another record inside a ClientHello")
                passed += record
                continue
            self.sni = None
            self._records += record
            self._hello += record[RECORD_LENGTH.stop:]
            if message := _take(self._hello, MESSAGE_LENGTH):
                self._check(message)
                passed += self._records
                self._records.clear()
        return bytes(passed)

    def _check(self, message: bytes) -> None:
        if message[0] != CLIENT_HELLO or self._hello:
            raise ValueError("a handshake message that is not one ClientHello")
        hello = tls.ClientHello(message[MESSAGE_LENGTH.stop:])
        self.sni = hello.sni
        if refusal := _hello_refusal(hello, self.authority):
            raise ValueError(refusal)

    def answered(self, data: bytes) -> bool:
        """Whether the server, which sent ``data``, has answered with a handshake message
        other than a HelloRetryRequest, or with something that is not TLS. Other records
        are no answer: OpenSSL sends a change_cipher_spec after its retry."""
        self._server += data
        while self._server[1:2] in (b"", TLS_MAJOR):
            record = _take(self._server, RECORD_LENGTH)
            if not record:
                return False
            if record[0] == HANDSHAKE_RECORD:
                self._answer += record[RECORD_LENGTH.stop:]
                while message := _take(self._answer, MESSAGE_LENGTH):
                    if message[RANDOM] != RETRY_RANDOM:
                        return True
        return True

    def held(self) -> bytes:
        return bytes(self._records + self._client)


class _CheckedRelay(layers.TCPLayer):
    """mitmproxy's relay for a tunnel passed through undecrypted, which also checks every
    ClientHello until the server has answered one. ``tls_clienthello`` sees only the
    first, and a server that wants another key share has the client send a second, in the
    clear too (RFC 8446, 4.1.2). A client can send that one early, so the check does not
    wait for the retry.

    The server's bytes go on at once. Its answer ends the check, since a TLS 1.2 client
    then goes on in handshake records that are no hello: what is held goes on, and from
    there it is mitmproxy's relay alone.

    Records of other types go on, since early data and a change_cipher_spec can come
    between two hellos. Anything in handshake records but a hello that passes, another
    record inside a hello, or an error here ends the tunnel: none of that hello is sent,
    both sides are closed and one ``deny`` is written."""

    def __init__(self, context):
        super().__init__(context, ignore=True)
        self._handshake = _ClearHandshake(_conn_authority.get(context.client.id))

    def relay_messages(self, event: events.Event) -> layer.CommandGenerator[None]:
        if not isinstance(event, events.DataReceived):
            # One side closed. mitmproxy closes the other whole, so what is held, which is
            # no whole record or no whole hello, has nowhere to go.
            yield from super().relay_messages(event)
            return
        from_client = event.connection == self.context.client
        try:
            if from_client:
                passed = self._handshake.checked(event.data)
            else:
                answered = self._handshake.answered(event.data)
        except Exception as exc:  # noqa: BLE001 — any error must refuse
            yield from self._refuse(exc)
            return
        if from_client:
            if passed:
                yield commands.SendData(self.context.server, passed)
            return
        yield commands.SendData(self.context.client, event.data)
        if answered:
            held, self._handshake = self._handshake.held(), None
            self._handle_event = super().relay_messages
            if held:
                yield commands.SendData(self.context.server, held)

    def _refuse(self, exc: Exception) -> layer.CommandGenerator[None]:
        logger.warning("tunnel closed after an accepted ClientHello: %r", exc)
        closed = _ClosedTunnel(self.context)
        self._handle_event = closed.handle_event
        yield commands.CloseConnection(self.context.server)
        yield from closed.handle_event(events.Start())
        authority = self._handshake.authority
        _audit_refused_hello(
            self.context.client, self._handshake.sni, authority,
            f"after an accepted ClientHello the client sent something other than one "
            f"ClientHello for the authorized CONNECT authority "
            f"({authority or 'none recorded'}); closing the tunnel")


class _CheckedClientTLS(layers.ClientTLSLayer):
    """mitmproxy's layer for a client's TLS, with ``_CheckedRelay`` in place of the plain
    relay it sets once ``tls_clienthello`` has accepted the first hello. That relay has
    been given nothing yet: mitmproxy queues its events until this returns."""

    def receive_handshake_data(
            self, data: bytes) -> layer.CommandGenerator[tuple[bool, str | None]]:
        outcome = yield from super().receive_handshake_data(data)
        if isinstance(self.child_layer, layers.TCPLayer):
            self.child_layer = _CheckedRelay(self.context)
        return outcome


@_fail_closed("sni", _close_tunnel)
def next_layer(nextlayer: layer.NextLayer) -> None:
    """Let nothing but a TLS handshake start inside a CONNECT tunnel, and nothing at
    all follow a refused one.

    mitmproxy asks this hook what comes next on a connection, before its own addon
    chooses by the first bytes. Left to that choice, bytes it takes for neither TLS
    nor HTTP are relayed to the authorized address raw, past every check here: that
    includes a ClientHello it does not recognise, whose SNI ``tls_clienthello`` would
    then never see (NOTES.md, "mitmproxy picks a tunnel's next layer from its first
    bytes").

      - The first layer of a client connection is mitmproxy's: plain HTTP or a CONNECT,
        each decided by its own hook.
      - Bytes decrypted inside a tunnel are closed. Only a refused SNI leads there, so
        ``tls_clienthello`` has written the row and there is no second one.
      - Anything else is the start of a tunnel. A TLS record goes on, to
        ``tls_clienthello`` once mitmproxy has parsed a ClientHello from it, in the pair
        of layers mitmproxy would choose, the client's being ``_CheckedClientTLS``; the
        rest is refused and audited. One that does not parse mitmproxy closes itself, before
        that hook, so it is never dialled and has no row after the CONNECT's ``allow``.
        The test for a record is mitmproxy's own, so the two cannot disagree about
        which bytes go on.
        It needs three bytes, and fewer are refused rather than waited on: a TLS
        client sends the record header in one piece."""
    opened = nextlayer.context.layers
    if len(opened) == 1:
        return
    if isinstance(opened[-1], layers.ClientTLSLayer):
        _close_tunnel(nextlayer)
        return
    if starts_like_tls_record(nextlayer.data_client()):
        server_tls = layers.ServerTLSLayer(nextlayer.context)
        server_tls.child_layer = _CheckedClientTLS(nextlayer.context)
        nextlayer.layer = server_tls
        return
    _close_tunnel(nextlayer)
    client = nextlayer.context.client
    authority = _conn_authority.get(client.id)
    _audit("deny", stage="sni", host=authority,
           client=client.peername[0] if client.peername else None,
           authority=authority, central=False,
           reason="the CONNECT tunnel does not start with a TLS handshake, so it names "
                  "no host to check; closing it")


@_fail_closed("http", _deny)
async def request(flow: http.HTTPFlow) -> None:
    """Gate a request addressed to this proxy rather than sent through a tunnel. That
    is plain HTTP, and an ``https://`` URL a client asks the proxy to fetch without a
    CONNECT. Nothing inside a tunnel arrives here: a tunnel is passed through opaque or
    closed (``tls_clienthello``, ``next_layer``).

    Gate EVERY name the client asserts, not just one:
      - ``request.host`` — the transport target we dial, from the request line.
      - ``request.pretty_host`` — the Host header / :authority, the name the
        client actually addresses.
    Domain-fronting hides a NON-authorized Host behind an authorized target, so
    checking only ``request.host`` would wave the fronted request through. Requiring
    BOTH closes it."""
    https = flow.request.scheme == "https"
    proto = "https" if https else "http"
    allowed_ports = ALLOWED_CONNECT_PORTS if https else ALLOWED_HTTP_PORTS
    port = flow.request.port
    # The same peer address ``http_connect`` reports. Omitting it left every plaintext
    # -HTTP decision recorded with no client at all — and this control plane is shared
    # across sandboxes, so those audit rows could not say whose request they were. It
    # went unnoticed while the decisions view had no client column to be blank; it
    # showed up in the first live test after the column was added. Read BEFORE the
    # local refusals below, not just before /authorize: they are audited too, and are
    # now ingested centrally, so leaving them clientless reopened the same hole on the
    # paths that need attribution most.
    client = flow.client_conn.peername[0] if flow.client_conn.peername else None
    # A-label both names before comparing or gating them (see ``_a_label``). The two
    # properties disagree on spelling for an IDN — ``host`` is IDNA-decoded, but
    # ``pretty_host`` is not — so without this the set below holds two spellings of
    # ONE destination and gates (and can separately hold) the same host twice.
    # Folding first keeps the set a set of destinations, which is what it is for:
    # a genuinely fronted request still yields two entries.
    transport_host = _a_label(flow.request.host)
    asserted_host = _a_label(flow.request.pretty_host)
    # sorted() only to make the "which name failed" report deterministic.
    names = sorted({transport_host, asserted_host})
    refused = _refused_client(client)
    if refused:
        _audit("deny", stage="http", proto=proto, host=asserted_host, port=port,
               client=client, method=flow.request.method,
               url=flow.request.pretty_url, reason=refused, central=False)
        _deny(flow)
        return
    # Forbid control-plane / control-net for EVERY name the client asserts
    # (transport host and Host/:authority). The static half runs before the port
    # gate, the resolving half only once policy allowed every name — see
    # ``_forbidden_resolved``.
    for name in names:
        forbidden = _forbidden_static(name)
        if forbidden:
            _audit("deny", stage="http", proto=proto, host=name, port=port,
                   client=client, method=flow.request.method,
                   url=flow.request.pretty_url, reason=forbidden, central=False)
            _deny(flow)
            return
    if port not in allowed_ports:
        _audit("deny", stage="http", proto=proto, host=asserted_host,
               port=port, client=client, method=flow.request.method,
               url=flow.request.pretty_url, central=False,
               reason=f"port {port} not permitted for {proto} "
                      f"({sorted(allowed_ports)})")
        _deny(flow)
        return
    bad_name, bad_reason, bad_refusal, central = None, "", None, True
    reasons = {}
    for name in names:
        v = await _authorize(
            name, stage="http", proto=proto, port=port, client=client,
            method=flow.request.method, url=flow.request.pretty_url)
        # Every name must clear the control plane, so the flow is centrally recorded
        # only if EVERY consulted name was — one lifeline name short-circuiting
        # locally leaves this decision partly unrecorded there, and `and` is the
        # fail-safe fold: it ingests a possible duplicate rather than dropping a row.
        central = central and v.central
        reasons[name] = v.reason
        if not v.allowed:
            bad_name, bad_reason, bad_refusal = name, v.reason, v.refusal
            break
    if bad_name is None:
        for name in names:
            forbidden = await _forbidden(name)
            if forbidden:
                _audit("deny", stage="http", proto=proto, host=name, port=port,
                       client=client, method=flow.request.method,
                       url=flow.request.pretty_url, reason=forbidden, central=False)
                _deny(flow)
                return
        _audit("allow", stage="http", proto=proto, host=asserted_host,
               port=port, method=flow.request.method, client=client,
               url=flow.request.pretty_url, reason=reasons[asserted_host],
               central=central)
    else:
        _audit("deny", stage="http", proto=proto, host=bad_name, port=port,
               method=flow.request.method, client=client,
               url=flow.request.pretty_url, central=central,
               reason=f"host not authorized ({bad_name}): {bad_reason}")
        _deny(flow, bad_refusal)


def client_disconnected(client) -> None:  # mitmproxy lifecycle hook
    """Drop this connection's remembered authority so ``_conn_authority`` does
    not grow unbounded over the proxy's lifetime."""
    _conn_authority.pop(client.id, None)
