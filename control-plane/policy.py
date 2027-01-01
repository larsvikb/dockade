# SPDX-License-Identifier: Apache-2.0
"""Policy matching — what a stored rule means, and what a request decides to.

``_decide`` answers allow/deny/hold for a host AND the class of client asking; the
rest exist so that nothing else re-derives what a pattern matches. A leading dot is a
subdomain wildcard, and the two places that must agree about it (the matcher and the
patterns an operator may persist) sit side by side so they cannot drift.

``_decide`` reads two tables. The second, leases, holds allows that expire
(``_live_lease``), and is consulted last, so a lease loses to a block like any
other allow.

``_client_class`` maps a peer address to the class a rule is scoped to. It lives
beside the matcher that consumes it, not in the proxy that observed the address.

``_decide_tool`` and ``_tool_ruling`` below do the same job for the MCP gateway's
table and share no code with the host matcher: they sit next to ``_decide`` because
each way the two differ is a decision. Where a tool's rule is `ask`, a pin may answer
the call in advance (``_answering_pin``), and ``_tool_ruling`` names its card for the
audit row.

``_repo_ruling`` at the bottom does ``_decide``'s job for the git surface's repo
tables, through ``_decide``'s own rule passes, since its order is the same decision.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import string
import time

import env_numbers
import store

# What a client is, for policy purposes: the ingress network it reached the proxy on,
# named. Why the network and not the address, and why the mapping lives here and not
# in the proxy: DESIGN.md, "Policy is scoped to a client class".
#
# Defaults mirror docker-compose.yml, and tests/test_topology.py holds them equal to
# the real ranges: mcp-net's subnet, git-egress-net's (the git service's upstream leg,
# so its fetches through the proxy are class `git`), and sandbox-net's dynamic pool
# rather than its subnet, so the infra compose pins below the pool (the tool gateway,
# the git service, the llm) is in no class. An address in no listed range is
# UNCLASSIFIED, which matches no rule and is therefore held, like an unknown host.
CLIENT_CLASSES_DEFAULT = "sandbox=172.30.0.128/25,mcp=172.28.0.0/24,git=172.22.0.0/24"
# Not a valid rule scope: ``api_approvals.resolve`` refuses to persist one, because a
# rule for "whoever we could not identify" would grant every future unidentified
# client.
UNCLASSIFIED = "unclassified"


def _parse_client_classes(spec: str) -> tuple[tuple[str, object], ...]:
    """``name=cidr`` pairs, comma-separated, into (name, network) in listed order.

    A name may repeat, so one class can span several ranges. First match wins, which
    is why order is preserved rather than collapsed into a dict.

    An entry that does not parse is FATAL. Ranges may overlap, so dropping a narrow
    class's entry would move its clients into a broader class listed after it, with
    that class's rules and leases. Host bits are FATAL too, not masked off: masking
    reads a one-digit typo, ``172.30.0.128/2`` for ``/25``, as ``128.0.0.0/2``, a
    class that takes every client. UNCLASSIFIED is refused as a name: rules written
    for clients nobody could place would start deciding for a real network. An entry
    whose range is equal to or inside an earlier entry of the same IP version under
    another name is also FATAL: the earlier entry is listed first and the first
    match wins, so this one would never match (for a range strictly inside it, list
    the narrower range first)."""
    out = []
    for entry in (part.strip() for part in spec.split(",")):
        if not entry:
            continue
        name, _, cidr = entry.partition("=")
        name = name.strip().lower()
        try:
            if not name or name == UNCLASSIFIED:
                raise ValueError(f"the class name must be set and not {UNCLASSIFIED!r}")
            net = ipaddress.ip_network(cidr.strip())
            for prev_name, prev_net in out:
                if (prev_name != name
                        and net.version == prev_net.version
                        and net.subnet_of(prev_net)):
                    hint = ("; list the narrower range first"
                            if net != prev_net else "")
                    raise ValueError(
                        f"{prev_name}={prev_net} is listed first and the first match "
                        f"wins, so this entry would never match{hint}")
            out.append((name, net))
        except ValueError as exc:
            raise SystemExit(
                f"control-plane: CONTROL_CLIENT_CLASSES entry {entry!r} is not a usable "
                f"class ({exc}). Refusing to start (fail closed).") from exc
    return tuple(out)


CLIENT_CLASSES = _parse_client_classes(
    os.environ.get("CONTROL_CLIENT_CLASSES", CLIENT_CLASSES_DEFAULT))


def _class_names() -> tuple[str, ...]:
    """Every configured class name, in listed order, deduplicated.

    The set a rule may be scoped to. UNCLASSIFIED is absent because
    ``_parse_client_classes`` refuses it as a name, so this validates an
    operator-supplied class without a second exclusion."""
    seen: list[str] = []
    for name, _ in CLIENT_CLASSES:
        if name not in seen:
            seen.append(name)
    return tuple(seen)


def _client_class(client: str | None) -> str:
    """Which policy class the peer address ``client`` belongs to.

    Everything that cannot be placed — a missing address, a malformed one, an address
    in no configured range — is UNCLASSIFIED rather than an error: a caller that cannot
    be identified gets governed, not exempted. The enforcer routes refuse a missing
    address before policy is read (``store.NO_CLIENT``); the class is for its audit
    row."""
    if not client:
        return UNCLASSIFIED
    try:
        addr = ipaddress.ip_address(client.strip().strip("[]"))
    except ValueError:
        return UNCLASSIFIED
    for name, net in CLIENT_CLASSES:
        if addr.version == net.version and addr in net:
            return name
    return UNCLASSIFIED


def _normalize_host(host: str) -> str:
    """A hostname in the ONE form ``_decide`` compares and the lease table stores.

    The trailing FQDN dot goes: `evil.com.` and `evil.com` are the same destination,
    so a block of one must not miss the other. A lease is matched by EQUALITY against
    this form (``_live_lease``), so a host normalized differently on the two paths is
    a grant no request can ever equal.

    A LEADING dot survives, unlike in ``_persist_candidates``: this is whatever the
    agent asked for, and folding `.example.com` down to `example.com` would widen a
    grant to the parent name.

    Surrounding whitespace survives too, deliberately. A ``strip()`` would make a
    padded host match a rule it currently misses, which on an allow rule is a
    loosening; as it is, a padded host stays unknown and gets a card. The proxy's
    ``_forbidden_reason`` (proxies/egress/addon.py) does the same two things to a
    name."""
    return (host or "").lower().rstrip(".")


def _short_duration(seconds: float) -> str:
    """A duration for a human to read in an audit reason: hours and minutes from an
    hour up, since a timed pin runs for hours (``PIN_LEASE_SECONDS``), and minutes and
    seconds below."""
    whole = max(0, int(seconds))
    if whole >= 3600:
        return f"{whole // 3600}h{whole % 3600 // 60:02d}m"
    return f"{whole // 60}m{whole % 60:02d}s" if whole >= 60 else f"{whole}s"


def _match(host: str, pattern: str) -> bool:
    """Leading dot matches the apex and its subdomains; bare entry is an exact host
    match."""
    if pattern.startswith("."):
        return host == pattern[1:] or host.endswith(pattern)
    return host == pattern


def _pattern_scope(pattern: str) -> str:
    """How broadly a stored pattern matches, in words, for the rules view.

    Beside the ``_match`` that implements it, so the two cannot disagree. A leading
    dot is a subdomain wildcard that looks like an ordinary hostname, so a rule for
    ``.example.com`` needs saying out loud."""
    return "host + subdomains" if pattern.startswith(".") else "exact host"


# A wildcard must keep at least this many labels. One label is either a public suffix
# or a bare name, and a standing allow rule for `.com` would end governance for that
# entire TLD in a single click.
_WILDCARD_MIN_LABELS = 2


def _persist_candidates(host: str) -> list[str]:
    """The patterns a held host yields for an operator to choose from, NARROWEST FIRST.
    Bounded in breadth, not in grammar: a malformed host yields malformed candidates,
    which ``_rule_error`` refuses, so a persist runs it on the one chosen.

    The host on an approval is chosen by the AGENT, and a leading dot is a subdomain
    wildcard (``_match``), so storing it verbatim would let a request for
    ``.example.com`` persist a rule for every subdomain. Deriving the candidates here
    makes exact-vs-wildcard an operator's choice from a bounded set, not a string the
    requester supplies.

    Three at most, in increasing order of breadth — so the first is both the safest and
    the default:

      - the exact host;
      - ``.host`` — that host and its subdomains;
      - ``.<last two labels>`` — the registrable domain, which is what an operator
        usually wants when one service spreads over many hostnames.

    Anything broader is deliberately NOT offered: it needs direct policy editing, which
    is a decision rather than a click.

    Known limitation, stated rather than hidden: with no public-suffix list the
    two-label suffix of ``example.co.uk`` is ``.co.uk``, which grants far more than it
    appears to. That is why the UI shows the chosen pattern VERBATIM in a confirm step
    instead of describing it, and why a human picks.

    A host padded with whitespace yields nothing. ``_decide`` keeps the padding, so a
    rule for the trimmed name would never decide the request it was raised for."""
    name = _normalize_host(host)
    if name != name.strip():
        return []
    exact = name.strip(".")
    if not exact:
        return []
    out = [exact]
    try:
        ipaddress.ip_address(exact.strip("[]"))
    except ValueError:
        pass
    else:
        return out          # an IP literal has no subdomains to wildcard over
    labels = exact.split(".")
    if not all(labels):
        return out          # malformed (`a..b`): no wildcard; `_rule_error` refuses it
    for depth in (len(labels), _WILDCARD_MIN_LABELS):
        # `depth > len(labels)` is the single-label case (`localhost`), where the
        # two-label suffix does not exist and taking it anyway would manufacture
        # `.localhost` — precisely the one-label wildcard the floor exists to forbid.
        if depth < _WILDCARD_MIN_LABELS or depth > len(labels):
            continue
        pattern = "." + ".".join(labels[len(labels) - depth:])
        if pattern not in out:
            out.append(pattern)
    return out


# What a stored pattern may contain, per label: narrower than DNS permits, because a
# pattern outside a hostname's charset is a typo or an injection attempt, never a
# rule that decides anything. Underscore is in for service names (`_dns.example.com`).
_LABEL_RE = re.compile(r"^[a-z0-9_-]+$")
# The DNS name ceiling, as a size bound: patterns are stored, listed in full and
# compared on every decision.
_PATTERN_MAX_LEN = 253
# DNS's ceiling on one label (RFC 1035), as `_PATTERN_MAX_LEN` is on the whole name.
_LABEL_MAX_LEN = 63


def _normalize_pattern(pattern: str) -> str:
    """A pattern as the store holds it: trimmed, lowercased, trailing FQDN dot removed.

    One form, because every writer of a rule stores it — an operator's create or edit,
    a ``*_persist`` approval, and the seed file — and a pattern stored in another form
    silently never matches, while reading in the rules view as policy in force.

    A LEADING dot survives: it is the subdomain-wildcard marker (``_match``), which is
    why this cannot be the ``.strip('.')`` used for a host."""
    p = (pattern or "").strip().lower()
    return "." + p[1:].rstrip(".") if p.startswith(".") else p.rstrip(".")


def _rule_error(pattern: str, action: str) -> str | None:
    """Why ``pattern`` cannot be stored as an ``action`` rule, or None if it can.
    Expects an already-``_normalize_pattern``'d pattern, and accepts no other: what
    passes is what ``_normalize_pattern`` would store.

    Every writer of a rule runs this: an operator's create or edit, each line of the
    seed file, and a ``*_persist``, whose held host is the agent's string and whose
    ``_persist_candidates`` are bounded in breadth, not in grammar. A malformed pattern
    is refused rather than stored inert, because an inert rule reads as policy in force
    and the operator stops asking why the host is still being held.

    **The wildcard floor applies to ALLOW only, and the asymmetry is the point.** A
    one-label wildcard is ``.com``: as an allow it ends governance for an entire TLD in
    one call, silently — nothing afterwards raises a hold to notice it by. As a block
    it only ever tightens, it announces itself the first time anything is denied, and
    it is revocable. Refusing both would mean the broadest blocks — the ones most worth
    writing — are the ones this endpoint cannot express.

    A wildcard whose last label is all digits is refused for an allow only, for the same
    reasons. ``_match`` compares it as a text suffix, so ``.3.4`` also matches the
    address ``8.8.3.4``, and it is the agent that picks the host a card is raised for."""
    if action not in ("allow", "block"):
        return f"action must be 'allow' or 'block', not {action!r}"
    if not pattern:
        return "pattern is empty"
    if len(pattern) > _PATTERN_MAX_LEN:
        return (f"pattern is {len(pattern)} characters; the DNS ceiling is "
                f"{_PATTERN_MAX_LEN}")
    wildcard = pattern.startswith(".")
    body = pattern[1:] if wildcard else pattern
    try:
        ipaddress.ip_address(body.strip("[]"))
    except ValueError:
        pass
    else:
        # An address literal has no subdomains, so a leading dot on one cannot mean
        # what it means everywhere else. Refused rather than silently accepted as an
        # exact match: `._match` would compare it as a suffix and it would match
        # nothing, which is the inert-rule failure this function exists to prevent.
        if wildcard:
            return ("an IP address has no subdomains, so a leading dot cannot be a "
                    "wildcard over one")
        # `ipaddress` takes any text after the `%`. Refused whole, not held to a
        # grammar: a scope id picks an interface for a link-local address, which the
        # proxy refuses before it asks policy, and on a global one it only respells
        # the same destination (a respelling the bare address's rule does not match).
        if "%" in pattern:
            return (f"{pattern!r} has an IPv6 scope id (the part from '%'); write the "
                    f"address without it")
        # Balanced ones too: for a well-formed request the proxy asks about
        # `2001:db8::1`, not `[2001:db8::1]`, so a bracketed rule would not match it.
        if "[" in pattern or "]" in pattern:
            return f"{pattern!r} has square brackets; write the address without them"
        if pattern != _normalize_pattern(pattern):
            return f"{pattern!r} is not in the form rules are stored in (lower case)"
        return None
    labels = body.split(".")
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        return (f"{pattern!r} is not a hostname pattern — expected labels of letters, "
                f"digits, '-' or '_' separated by dots, optionally led by one dot for "
                f"a subdomain wildcard")
    longest = max(len(label) for label in labels)
    if longest > _LABEL_MAX_LEN:
        return (f"a label is {longest} characters; the DNS ceiling is "
                f"{_LABEL_MAX_LEN} per label")
    if wildcard and action == "allow" and len(labels) < _WILDCARD_MIN_LABELS:
        return (f"{pattern!r} is a wildcard over a single label, which as an allow "
                f"grants everything under it — that needs at least "
                f"{_WILDCARD_MIN_LABELS} labels (a block may be this broad)")
    if wildcard and action == "allow" and labels[-1].isdigit():
        return (f"{pattern!r} is a wildcard whose last label is all digits; an allow "
                f"cannot be one, because such a wildcard can match IP addresses by their "
                f"ending, as '.3.4' matches 8.8.3.4 (a block may be this broad)")
    return None


def _seed_patterns(path: str) -> list[str]:
    """The allow patterns in the seed file at ``path``, each held to what
    ``create_rule`` holds an operator's to. One bad line refuses the boot, and every bad
    line is named, so one rebuild can fix them all.

    Refused rather than skipped: control-plane/DESIGN.md, "A seed line is validated at
    every boot". A missing file is no seed; one that exists and cannot be read, or is
    not UTF-8, refuses the boot too."""
    try:
        with open(path, encoding="utf-8") as f:
            lines = [line.strip() for line in f]
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as exc:
        raise SystemExit(
            f"control-plane: the policy seed {path} cannot be read as UTF-8 text: {exc}. "
            f"Fix policies/egress-allowlist.txt and rebuild. Refusing to start "
            f"(fail closed).") from exc
    patterns, rejected = [], []
    for number, line in enumerate(lines, start=1):
        if not line or line.startswith("#"):
            continue
        pattern = _normalize_pattern(line)
        error = _rule_error(pattern, "allow")
        if error is None:
            patterns.append(pattern)
        else:
            rejected.append(f"  line {number}, {line!r}: {error}")
    if rejected:
        raise SystemExit("\n".join([
            f"control-plane: the policy seed {path} has lines that cannot be allow rules:",
            *rejected,
            "Fix them in policies/egress-allowlist.txt and rebuild. Refusing to start "
            "(fail closed)."]))
    return patterns


# ── leases: an allow that expires ────────────────────────────────────────────
# The longest any grant duration may be set to: one day, several times the longest
# default (the pin lease). Past a day a grant outlasts the session it was given in. A code
# constant, not an env var: it limits how much a setting can grant, and an override
# would bring the standing grant back (control-plane/DESIGN.md, "Hold bounds are
# fail-closed, so their values stay env vars").
GRANT_CEILING_SECONDS = 86400.0


def _grant_seconds(var: str, default: str) -> float:
    """How long a timed grant lasts, from ``var``. Refused at startup unless
    above zero and at most ``GRANT_CEILING_SECONDS``, because these numbers GRANT,
    where a hold bound can only deny: SQLite stores a NaN deadline as NULL, which a pin
    reads as permanent, an infinite one never ends, and a huge finite one (``1e300``)
    is a standing grant as surely."""
    return env_numbers.seconds(
        var, default, "How long an allow lasts, so a longer one is a standing grant.",
        high=GRANT_CEILING_SECONDS)


# How long an `allow_lease` grant decides for. Not to be confused with
# ``holds.HOLD_TIMEOUT``: that bounds how long a human has to ANSWER, this how long
# the answer LASTS (so nothing here is called a "window", which is taken).
#
# An ergonomics number, not a safety floor, because `/api/egress/leases/{id}/revoke`
# closes a grant early: long enough that an agent finishes without a second card.
# Configurable, which is why the action is not named for its duration — an
# `allow_5m` button on a store set to 30 minutes would be a lie nothing catches.
LEASE_SECONDS = _grant_seconds("CONTROL_LEASE_SECONDS", "1800")


def _live_lease(conn, host: str, client_class: str, now: float):
    """The live lease covering ``host`` for ``client_class``, or None.

    Expiry is enforced HERE, in the read, so a row that outlives its deadline cannot
    grant whatever did or did not delete it. The sweep in ``api_approvals.resolve``'s
    lease branch only bounds the table's size.

    ``host`` is matched by equality on the ``_normalize_host`` form, never by
    ``_match``: a lease names one destination and has no wildcard to widen along.

    Longest-lived first, because that is the one whose remaining time the reason should
    name. Two live rows for one host is unreachable today (see the absent UNIQUE in
    ``store._LEASES_DDL``), so this is a defined answer to an undefined-by-construction
    case rather than a case being handled."""
    return conn.execute(
        "SELECT id, expires_at, approval_id FROM leases "
        "WHERE host=? AND client_class=? AND expires_at > ? "
        "ORDER BY expires_at DESC LIMIT 1",
        (host, client_class, now)).fetchone()


def _decide(host: str, client_class: str) -> tuple[str, str]:
    """(decision, reason). Block wins over allow; an unmatched host is HELD for
    human approval rather than denied outright.

    A rule decides only for the class it was written for. A host with no rule at all
    and a host allowed only for ANOTHER class look the same to an operator sure they
    already approved it, so the hold reason names the classes that do match — which
    answers "why am I being asked this again".

    Three passes, and their order is the decision. Blocks first, then standing
    allows, then live leases:

      - A lease is an allow that expires, so it LOSES TO A BLOCK exactly as any allow
        does. That falls out of the block pass running first, and it is the invariant
        the ordering exists to guarantee: a timed grant must never become a way around
        policy an operator wrote down.
      - Leases come last because when both a rule and a lease cover a host, the
        STANDING rule is the more informative thing to record. Which of two allows
        answers a request cannot change the answer — only the audit line."""
    return _ruling(host, client_class)[:2]


def _ruling(host: str, client_class: str) -> tuple[str, str, str | None]:
    """``_decide`` plus the approval id of the lease that decided, None when no lease
    did: what ``/authorize`` records, so searching a card's id finds what rode it."""
    with store._connect() as conn:
        return _ruling_in(conn, _normalize_host(host), client_class)


def _decide_in(conn, host: str, client_class: str) -> tuple[str, str]:
    """``_decide`` on an open connection, for a host already in ``_normalize_host``
    form: a write asks it inside its own transaction (``_landing``)."""
    return _ruling_in(conn, host, client_class)[:2]


def _ruling_in(conn, host: str, client_class: str) -> tuple[str, str, str | None]:
    """``_ruling`` on an open connection. The id comes from the same read as the
    decision, so a lease that ends between two reads is never credited."""
    rows = conn.execute("SELECT pattern, action, client_class FROM rules").fetchall()
    decided = _rule_pass(rows, client_class, lambda p: _match(host, p))
    if decided is not None:
        return *decided, None
    # Same connection as the rules read, and reached only when no rule decided, so an
    # already-allowed request never pays for it.
    now = time.time()
    lease = _live_lease(conn, host, client_class, now)
    if lease is not None:
        # The remaining time goes IN THE REASON, so the trail explains a burst of
        # allows after one human approval without anyone reconstructing it.
        return ("allow", (f"allowed by lease ({host} for {client_class}, "
                          f"{_short_duration(lease['expires_at'] - now)} left)"),
                lease["approval_id"])
    return *_held(rows, client_class, lambda p: _match(host, p)), None


def _rule_pass(rows, client_class: str, covers) -> tuple[str, str] | None:
    """The rule passes of ``_decide``: blocks, then allows, over ``client_class``'s
    rules whose pattern ``covers`` the host; None when no rule decides.

    Filtered to the class ONCE, before either pass, so block-wins-over-allow is
    decided within the class and cannot be influenced by a rule written for a
    different one."""
    mine = [r for r in rows if r["client_class"] == client_class]
    for r in mine:
        if r["action"] == "block" and covers(r["pattern"]):
            return "deny", f"blocked by rule ({r['pattern']} for {client_class})"
    for r in mine:
        if r["action"] == "allow" and covers(r["pattern"]):
            return "allow", f"allowed by rule ({r['pattern']} for {client_class})"
    return None


def _held(rows, client_class: str, covers) -> tuple[str, str]:
    """``_decide``'s hold, naming the other classes with a rule that ``covers`` the
    host."""
    elsewhere = sorted({r["client_class"] for r in rows
                        if r["client_class"] != client_class and covers(r["pattern"])})
    scope = (f" (matched only for: {', '.join(elsewhere)})" if elsewhere else "")
    return "hold", (f"no matching rule for client class {client_class}{scope} "
                    f"— held for approval")


def _landing(conn, pattern: str, client_class: str
             ) -> tuple[tuple[str, str], tuple[str, str] | None]:
    """Where the hosts a stored ``pattern`` names land for ``client_class``, as
    ``_decide``'s own (decision, reason) pairs: (that host, None) for an exact
    pattern, (the apex, its subdomains) for a wildcard ``.x``.

    "Its subdomains" are those no narrower rule or lease names, so their passes read
    only the wildcard rules covering the WHOLE subtree, ``.y`` with ``x`` at or under
    ``y``; a lease names one host and never a subtree. The apex is answered apart
    because an exact rule or a lease on it can land it elsewhere.

    Not ``_decide`` on ``.x`` as a host: that is right only by a quirk of ``_match``,
    and reads a lease on a literal ``.x`` host. It takes the connection so a write
    can ask inside its own transaction, about exactly the store it produced."""
    if not pattern.startswith("."):
        return _decide_in(conn, pattern, client_class), None
    apex = pattern[1:]
    rows = conn.execute("SELECT pattern, action, client_class FROM rules").fetchall()

    def covers_subtree(p: str) -> bool:
        return p.startswith(".") and _match(apex, p)

    subtree = (_rule_pass(rows, client_class, covers_subtree)
               or _held(rows, client_class, covers_subtree))
    return _decide_in(conn, apex, client_class), subtree


# ── tool policy: what a `tool_rules` row means ───────────────────────────────
# The gateway's surface, keyed on (server, tool). Written beside ``_decide`` and
# not merged into it: the two decide different KINDS of row (control-plane/DESIGN.md,
# "Tool policy gets its own table"), and reading them together is what shows the three
# divergences below are deliberate rather than an omission.
#
#   - No wildcards. An exact (server, tool) match or no match at all.
#   - CASE-SENSITIVE, where ``_decide`` lowercases the host. A hostname is
#     case-insensitive by DNS; a tool name is an identifier its server chose, so
#     folding case here would make two distinct tools one rule.
#   - An unmatched tool is DENIED, where an unmatched host is held. A server's
#     tool set is finite and enumerable at connect time, so refusing the unknown
#     costs a configuration step rather than making the surface unusable — and it
#     makes the exposed tool list a configuration artifact rather than a mirror of
#     whatever the upstream image last added.
_TOOL_ACTIONS = ("allow", "deny", "ask")

# What a server's auth descriptor may say. 'none' is the default and the preferred
# case; 'header' is what a server forces when it will not read an env credential.
AUTH_TYPES = ("none", "header")
# The placeholder the gateway substitutes the secret into. Required in a header
# template and required to appear EXACTLY once — see ``_auth_descriptor_error``.
SECRET_PLACEHOLDER = "{secret}"  # noqa: S105 (the hole a secret goes in, not one)

# A server name is a hostname the gateway dials, so it is held to a DNS label rather
# than to anything looser: whatever is stored here must be dialable, and the failure
# mode of a name that is not is a tool surface that never answers.
_SERVER_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# A tool name is compared byte-for-byte by ``_decide_tool``, so this is a storage
# bound: the characters MCP servers use in practice, plus ':' for namespaced names. A
# tool outside it cannot have a rule, so it is denied — unreachable, not ungoverned.
# Widen this if such a server appears.
_TOOL_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
# An HTTP field name, narrower than the RFC's token: the characters a header an
# operator would actually configure is spelled with.
_HEADER_CHARS = string.ascii_letters + string.digits + "-"
_HEADER_MAX_LEN = 64
_TEMPLATE_MAX_LEN = 200
# A run this long of the characters a credential is written in is a pasted token, not
# a scheme or a header name: above the longest scheme names in practice (Azure's
# `SharedAccessSignature`, 21; Zoho's `Zoho-oauthtoken` and Klaviyo's
# `Klaviyo-API-Key`, 15) and the longest word of a header name (`Authorization`, 13),
# and at or below common credentials (a 32-hex key, a UUID, GitHub's 40, a JWT).
_TOKEN_RUN_MIN = 24
# Spelled out in ASCII, never `\w` or `isalnum`, which count the latin-1 letters a
# template may hold. A template's alphabet is base64, base64url, hex and JWT's; a
# header name's is letters and digits only, because '-' joins a header's words, and
# `Ocp-Apim-Subscription-Key` is one run of 25 if it counts.
_TEMPLATE_TOKEN_CHARS = string.ascii_letters + string.digits + "+/=_-.~"
_HEADER_TOKEN_CHARS = string.ascii_letters + string.digits
# Where a server listens. The gateway appends the path straight after the port, so a
# path is held to segments of unreserved characters: nothing in it can end the
# authority ('@', '?', '#', '\'), and nothing can be decoded into something that does
# ('%'). Held equal to the gateway's copy by tests/test_tool_discovery.py.
#
# Used with ``fullmatch``, and written so each string has ONE way to match: a segment
# is ended by its '/', so the engine never chooses where a run of letters splits. The
# first spelling had an optional '/' after each segment, which made a failed match
# exponential in the path's length — and this runs in the control plane's only
# process, so one pasted path froze every decision behind it.
_PATH_RE = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*")
_PATH_MAX_LEN = 128
DEFAULT_PORT = 8082
DEFAULT_PATH = "/mcp"


def _unsendable_char(value: str) -> tuple[int, str] | None:
    """The first character of ``value`` that cannot be in a header value the gateway
    sends, with its position counted from 1, or None.

    Printable latin-1 only, by ``str.isprintable``: no control character (C0, tab
    included though RFC 9110 allows it, DEL, C1), no NBSP or soft hyphen, which look
    like a space or nothing and earn a 401, and nothing above U+00FF, which also
    catches a lone surrogate. A bare CR or LF, or anything past latin-1, makes
    ``http.client`` raise with the whole built value, secret included, and NUL, tab,
    DEL and C1 it sends as they are. ``discovery.auth_header`` in the tool gateway
    refuses the same set at runtime, by a copy of this rule that
    tests/test_tool_discovery.py holds equal to it."""
    for i, ch in enumerate(value, 1):
        if ch > "\u00ff" or not ch.isprintable():
            return i, ch
    return None


def _token_run(value: str, alphabet: str) -> tuple[int, int] | None:
    """The first run of at least ``_TOKEN_RUN_MIN`` characters of ``alphabet`` in
    ``value``, as its position counted from 1 and its length, or None."""
    run = re.search(f"[{re.escape(alphabet)}]{{{_TOKEN_RUN_MIN},}}", value)
    if run is None:
        return None
    return run.start() + 1, len(run.group())


def _server_name_error(server: str) -> str | None:
    """Why ``server`` cannot be a server name, or None if it can.

    One place, because the name is load-bearing three times over: the gateway dials
    it, the secret path is derived from it, and ``tool_rules.server`` points at it.
    Validating it once at registration is what lets the rule endpoints check only
    that the server EXISTS."""
    if not server:
        return "server name is empty"
    if not _SERVER_RE.fullmatch(server):
        return (f"{server!r} is not a server name — expected a DNS label: lowercase "
                f"letters, digits and '-', not starting or ending with '-', at most "
                f"63 characters")
    return None


def _auth_descriptor_error(auth_type: str, header: str, template: str) -> str | None:
    """Why an auth descriptor cannot be stored, or None if it can.

    Four refusals carry real weight. A ``header`` descriptor with no
    ``{secret}`` placeholder builds a header with no credential in it, and the
    upstream answer to that is a 401 — indistinguishable, from the UI, from a policy
    problem or an expired token. A template with a character no header value may
    hold (``_unsendable_char``) is refused naming only its code point and position.
    A header name or template holding a run shaped like a token (``_token_run``) is
    refused naming only the run's position and length, so a credential pasted into
    the wrong field is not stored, audited and backed up. And a ``none`` descriptor
    carrying header fields is configuration that says two things at once, so neither
    is the source of truth.

    No refusal quotes the header name or the template: a token pasted into either
    would otherwise be echoed back. Positions are counted on the values as stored,
    which the route has stripped: Python's strip also takes U+001C-U+001F and U+0085,
    which a browser's trim leaves."""
    if auth_type not in AUTH_TYPES:
        return (f"auth type must be one of {', '.join(AUTH_TYPES)}, "
                f"not {auth_type!r}")
    if auth_type == "none":
        if header or template:
            return ("an auth type of 'none' takes no header and no template — the "
                    "server holds its own credential and the gateway injects nothing")
        return None
    if not header:
        return "a 'header' auth type needs the header name to set"
    header_shape = (f"a header name takes ASCII letters, digits and '-', at most "
                    f"{_HEADER_MAX_LEN} characters")
    for position, ch in enumerate(header, 1):
        if ch not in _HEADER_CHARS:
            return (f"the header name has U+{ord(ch):04X} at character {position} of "
                    f"the trimmed name; {header_shape}")
    if len(header) > _HEADER_MAX_LEN:
        return f"the header name is {len(header)} characters; {header_shape}"
    run = _token_run(header, _HEADER_TOKEN_CHARS)
    if run is not None:
        position, length = run
        return (f"the header name has a run of {length} letters and digits at "
                f"character {position} of the trimmed name, a credential's shape "
                f"and not a header name's; the secret goes in the server's file "
                f"under MCP_SECRETS")
    if not template:
        return (f"a 'header' auth type needs a template containing "
                f"{SECRET_PLACEHOLDER}")
    if len(template) > _TEMPLATE_MAX_LEN:
        return (f"the template is {len(template)} characters; the ceiling is "
                f"{_TEMPLATE_MAX_LEN}")
    bad = _unsendable_char(template)
    if bad is not None:
        position, ch = bad
        return (f"the template has U+{ord(ch):04X} at character {position} of the "
                f"trimmed template; a header value takes printable latin-1 only")
    run = _token_run(template, _TEMPLATE_TOKEN_CHARS)
    if run is not None:
        position, length = run
        return (f"the template has a run of {length} credential characters at "
                f"character {position} of the trimmed template, a credential's "
                f"shape and not a scheme's; the secret goes in the server's file "
                f"under MCP_SECRETS, and the template takes {SECRET_PLACEHOLDER} "
                f"where it goes")
    if template.count(SECRET_PLACEHOLDER) != 1:
        return (f"the template must contain {SECRET_PLACEHOLDER} exactly once, so the "
                f"gateway has one place to put the secret — it has "
                f"{template.count(SECRET_PLACEHOLDER)}")
    return None


def _endpoint_error(port, path: str) -> str | None:
    """Why ``port`` and ``path`` cannot be where the gateway dials a server, or None.

    The path is the one stored string that lands in the URL a credential travels on,
    after the address ``discovery._placed`` checked. So the shapes refused are the
    ones that could move the host: ``@evil.example`` after ``:8082`` becomes it."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return f"the port must be a number from 1 to 65535, not {port!r}"
    if len(path) > _PATH_MAX_LEN:
        return f"the path is {len(path)} characters; the ceiling is {_PATH_MAX_LEN}"
    if not _PATH_RE.fullmatch(path) or {".", ".."} & set(path.split("/")):
        return (f"{path!r} is not a path the gateway will dial — expected '/' and "
                f"segments of letters, digits and '.', '_', '~', '-', with no '.' or "
                f"'..' segment, such as /mcp")
    return None


def _tool_rule_error(tool: str, action: str) -> str | None:
    """Why ``tool`` cannot be stored as an ``action`` rule, or None if it can.

    The server half is deliberately not checked here: it is validated once at
    registration by ``_server_name_error``, and the rule endpoints check that the
    named server exists rather than re-deriving whether it could.

    There is no wildcard floor to enforce, which is the whole difference from
    ``_rule_error``. A host pattern can be broadened until it grants a TLD; a tool
    name names one tool, so breadth is not expressible in the rule. An ``allow`` is
    as wide as the tool's arguments, which for a dispatcher is every value of its
    enum. A schema change is audited when ``inventory`` observes it and flagged in the
    UI, and widens the rule all the same."""
    if action not in _TOOL_ACTIONS:
        return (f"action must be one of {', '.join(_TOOL_ACTIONS)}, not {action!r}")
    if not tool:
        return "tool name is empty"
    if not _TOOL_RE.fullmatch(tool):
        return (f"{tool!r} is not a tool name — expected letters, digits, '_', '-', "
                f"'.' or ':', at most 128 characters")
    return None


# ── pinned allows: an `ask` answered in advance ──────────────────────────────
# A `tool_pins` row allows the calls to one tool whose arguments carry exact values in
# the fields it names; every other field is free. ``_decide_tool`` reads one only
# while that tool's rule is `ask`, so a pin can release only what a human could have
# released from a card (DESIGN.md, "A pinned allow is an ask answered in advance").
#
# There is no pinned DENY, and that is what makes exact equality safe. How a server
# compares values is unknown here (GitHub reads `Dockade` as `dockade`): a value that
# misses an allow falls back to a card, where one that missed a deny would run.

#: A field a pin may name, and the shape of EVERY key in a call a pin answers: an
#: ASCII identifier. Go's encoding/json matches object keys to struct fields
#: case-insensitively, folding U+017F (long s) to `s` and the Kelvin sign to `k`, so
#: `{"repo": "dockade", "Repo": "other"}` could meet a pin on `repo` while the server
#: reads the other key. Keys that are ASCII and distinct once lower-cased leave any
#: parser one key per field.
_PIN_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
#: The longest string a pin holds. A pin names a target — a repository, a method, a
#: channel — and a longer string is content, which a pin is not for.
_PIN_VALUE_MAX = 200

#: The shape of a sandbox id (each cloud tier's tier-setup.sh mints it, the gateway
#: forwards only this shape and ``api_tool.tool_authorize`` checks it again), and how
#: much of one an operator is shown: the prefix the sandbox prints at boot. The whole
#: id stays in the store, so no view hands a reader an id to send as another sandbox.
#: Here rather than in holds.py because a pin's reach is policy: ``_pins_met`` reads a
#: timed pin only for its own sandbox, and an allow by one names the prefix.
SANDBOX_RE = re.compile(r"[0-9a-f]{32}")
SANDBOX_PREFIX = 8

#: Why a card with no sandbox id is offered no timed pin: such a pin answers only the
#: sandbox it was made from, and this card names none.
NO_SANDBOX_TIMED = ("this call came with no sandbox id, and a timed pin answers only "
                    "the sandbox its card came from; pin it for good, or allow it "
                    "without a pin")


def _sandbox_words(sandbox: str | None) -> str:
    """Which sandboxes a pin with ``sandbox`` answers, for a reason: every one for a
    permanent pin, else the one, by prefix and never the whole id."""
    return (f"sandbox {sandbox[:SANDBOX_PREFIX]} only" if sandbox
            else "every sandbox")


# How long an `allow_pinned_lease` pin answers for. Longer than ``LEASE_SECONDS``
# because the two cover different stretches of work: an egress lease the hosts behind
# one page load, a pin the calls of a working session. An ergonomics number for the
# reason that one is: `/api/mcp/pins/{id}/revoke` ends a pin early.
PIN_LEASE_SECONDS = _grant_seconds("CONTROL_PIN_LEASE_SECONDS", "14400")


def _pin_value(value: object) -> str | None:
    """``value`` in the form a pin holds and compares, or None if no pin can hold it.

    Canonical JSON rather than ``==``, because Python's equality is wider than the
    wire's: ``True == 1`` and ``147 == 147.0``, while a server receives `true`, `1`
    and `147.0` as three different values. Strings, integers and booleans only: a
    float, a null, a list or an object is not an identifier."""
    if isinstance(value, (bool, int)) or (
            isinstance(value, str) and len(value) <= _PIN_VALUE_MAX):
        return json.dumps(value, ensure_ascii=False)
    return None


def _canonical_pins(pins: dict) -> str:
    """The stored form of a pin set, one canonical JSON object, so that two equal pin
    sets are one string and ``UNIQUE(server, tool, pins_json, sandbox)`` means what it
    says."""
    return json.dumps(pins, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _parse_pins(pins_json: str | bytes) -> dict | None:
    """A stored pin set, or None if the row does not hold one.

    Only ``str`` is accepted: SQLite returns a BLOB as ``bytes``, and ``json.loads``
    given bytes guesses UTF-16 or UTF-32 as well as UTF-8, so a hand-edited BLOB pin
    set would otherwise parse and answer calls. Every write through the API stores
    text.

    Nothing writes an invalid row through the API, so every None here is a store
    edited by hand or corrupted, and such a row must never grant. An EMPTY set above
    all: it would answer every call to the tool, which is promoting the tool to
    `allow` without its rule saying so."""
    if not isinstance(pins_json, str):
        return None
    try:
        pins = json.loads(pins_json)
    # RecursionError is a RuntimeError, not a ValueError, and the depth at which the
    # parser raises it is the interpreter's.
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(pins, dict) or not pins:
        return None
    if not all(_PIN_FIELD_RE.fullmatch(field) and _pin_value(value) is not None
               for field, value in pins.items()):
        return None
    return pins


def _parse_stored(stored: str | bytes) -> object:
    """A card's stored JSON, a tool ask's arguments or a push's lists, or None if it does
    not parse, which a store edited by hand or corrupted can hold.

    SQLite returns a BLOB as bytes, read as strict UTF-8 only, so a pin is offered from
    the text the card shows: ``json.loads`` given bytes would guess UTF-16 or UTF-32.
    That refuses a BLOB with a UTF-8 byte order mark too, which it would have read."""
    try:
        return json.loads(stored.decode("utf-8") if isinstance(stored, bytes)
                          else stored)
    # RecursionError is a RuntimeError, not a ValueError, and the depth at which the
    # parser raises it is the interpreter's.
    except (TypeError, ValueError, RecursionError):
        return None


def _unambiguous(args: dict) -> bool:
    """Whether every parser reads the same fields out of ``args``: each key an ASCII
    identifier (``_PIN_FIELD_RE``), and no two keys equal once lower-cased."""
    keys = list(args)
    return (all(isinstance(key, str) and _PIN_FIELD_RE.fullmatch(key) for key in keys)
            and len({key.lower() for key in keys}) == len(keys))


def _pin_matches(pins: dict, args: object) -> bool:
    """Whether a call with ``args`` carries every pinned field with its exact value.

    Every key of the call is checked, not only the pinned ones: an ambiguous call
    (``_unambiguous``) gets a card."""
    if not isinstance(args, dict) or not _unambiguous(args):
        return False
    return all(field in args and _pin_value(args[field]) == _pin_value(value)
               for field, value in pins.items())


def _why_unpinnable(value: object) -> str:
    """Why ``_pin_value`` refuses ``value``, in words for the card."""
    if isinstance(value, list):
        return "a list"
    if isinstance(value, dict):
        return "an object"
    if value is None:
        return "null"
    if isinstance(value, float):
        return "a number with a fraction or an exponent"
    return (f"longer than {_PIN_VALUE_MAX} characters, which is content rather than "
            f"a name")


#: Why arguments that are not an object, or do not parse, make no pin.
NOT_AN_OBJECT = "the arguments are not an object, so there is no field to pin"


def _pin_candidates(args_json: str | bytes, schema_digest: str | None) -> dict:
    """What a pin may be made of for one held call, derived from the call as stored.

    ``fields`` are the ones an operator may tick, each with the value a pin would hold
    (``_pin_value``); ``unpinnable`` are the rest, each with why not. Any non-empty
    subset of ``fields`` makes a pin that answers this very call, which is what keeps
    the choice bounded: nothing is offered that the call on the card does not carry.

    ``refused`` says why no pin can be made at all. A call the gateway sent with no
    digest of the tool's arguments is refused, since a pin is bound to that digest and
    one bound to none answers nothing. An ambiguous call is refused whole rather than
    offered the fields that do parse, because a pin made from it would never answer a
    call shaped like it."""
    if schema_digest is None:
        return {"fields": [], "unpinnable": [],
                "refused": "the gateway sent no digest of the tool's arguments with "
                           "this call, and a pin answers only calls made under the "
                           "one it was pinned under"}
    args = _parse_stored(args_json)
    if not isinstance(args, dict):
        return {"fields": [], "unpinnable": [], "refused": NOT_AN_OBJECT}
    if not _unambiguous(args):
        return {"fields": [], "unpinnable": [],
                "refused": "a key is not a plain identifier, or two keys differ only in "
                           "case, so no pin could answer a call like this one"}
    fields, unpinnable = [], []
    for field in sorted(args):
        value = _pin_value(args[field])
        if value is None:
            unpinnable.append({"field": field, "why": _why_unpinnable(args[field])})
        else:
            fields.append({"field": field, "value": value})
    return {"fields": fields, "unpinnable": unpinnable,
            "refused": None if fields else "none of this call's arguments can be pinned"}


def _pins_met(conn, server: str, tool: str, args: object, now: float,
              sandbox: str | None) -> list:
    """The live pins on (``server``, ``tool``) that answer ``sandbox`` and whose values
    ``args`` carries, under whatever digest, in the order ``_answering_pin`` prefers
    them: rows with ``id``, ``pins_json``, ``expires_at``, ``approval_id``,
    ``schema_digest`` and ``sandbox``.

    Expiry is enforced HERE, as ``_live_lease`` enforces it, so a pin that outlives its
    deadline cannot answer whatever did or did not sweep it. So is a timed pin's
    sandbox: one made from another sandbox's card is not met at all, before any digest
    is compared, so no reason and no card's list of stale pins names it. A call with no
    id (None) meets permanent pins only.

    Permanent pins first, then the longest-lived, for the reason ``_decide`` reads
    standing rules before leases: which of two pins answers cannot change the answer,
    only the audit line, and the one that will still answer later explains more."""
    if not isinstance(args, dict):
        return []
    rows = conn.execute(
        "SELECT id, pins_json, expires_at, approval_id, schema_digest, sandbox "
        "FROM tool_pins WHERE server = ? AND tool = ? "
        "AND (expires_at IS NULL OR expires_at > ?) AND sandbox IN ('', ?) "
        "ORDER BY expires_at IS NOT NULL, expires_at DESC, id",
        (server, tool, now, sandbox or "")).fetchall()
    return [row for row in rows if (pins := _parse_pins(row["pins_json"])) is not None
            and _pin_matches(pins, args)]


def _answering_pin(met: list, schema_digest: str | None):
    """The pin of ``met`` (``_pins_met``) that answers a call made under
    ``schema_digest``, or None. The caller has found the tool's rule to be `ask`.

    Only a pin bound to the call's own digest answers. An upgrade that adds a field
    which retargets the call moves the digest, so a pin made before it gets a card
    rather than widening. A call with no digest, and a row with none, meet nothing."""
    if schema_digest is None:
        return None
    return next((row for row in met if row["schema_digest"] == schema_digest), None)


def _pin_fields(row) -> str:
    """The field names of a pin row that ``_parse_pins`` accepted, for a reason."""
    return ", ".join(sorted(_parse_pins(row["pins_json"])))


def _skipped_words(skipped: list, schema_digest: str | None) -> str:
    """Why the pins a call met did not answer it, for the `ask`'s reason."""
    named = "; ".join(f"pin {row['id']} on {_pin_fields(row)}" for row in skipped)
    if schema_digest is None:
        return (f"{named} matches the call's values, but the gateway sent no digest "
                f"of the tool's arguments, so no pin answers it")
    return (f"{named} matches the call's values but was pinned under other arguments "
            f"of the tool, so it does not answer until it is pinned again from a card")


def _decide_tool(server: str, tool: str, args: object = None,
                 schema_digest: str | None = None,
                 sandbox: str | None = None) -> tuple[str, str]:
    """(decision, reason) for calling ``tool`` on ``server``: allow, deny or ask.

    ``ask`` is not this path's ``hold``. An egress hold blocks the request inside the
    control plane until a human answers; a tool ask is registered and answered
    immediately, with the agent given a way back to it (DESIGN.md, "An ``ask``
    answers immediately"). This function only says which of the three a call is.

    The SERVER's state is part of the decision, not a separate gate the caller
    applies afterwards. A rule on a server nobody registered, or on one an operator
    switched off, decides nothing here — it denies. The disable switch means the
    gateway calls none of this server's tools (``api_mcp.edit_mcp_server``), and a
    gateway that asks anyway must get a refusal from the authority rather than a
    grant it is trusted not to act on. Two lookups rather than one JOIN, because the
    REASONS differ and each names a different operator action: an unregistered server
    needs registering, a disabled one enabling, an unconfigured tool a rule.

    Every failure direction is a deny, including a stored action this code does not
    recognize. That last case is not reachable through the API — it validates on
    write — which is exactly why it is handled here: the store is a file on a volume,
    and the one thing a hand-edited or corrupted row must never do is grant.

    Under an `ask` rule, a pin that ``args`` meets, that was made under
    ``schema_digest`` and that is permanent or was made from ``sandbox``'s card
    answers the call, and the decision is `allow`; one it meets under another digest
    is named in the `ask`'s reason. Under any other rule no pin is
    read: a pin cannot soften a `deny`, and an `allow` has nothing to answer. The claim
    passes no ``args``, because a human has already answered its call.

    ``schema_digest`` is the gateway's word for the arguments it served. It can only
    narrow: a wrong one misses every pin and gets a card. ``sandbox`` is the id the
    calling sandbox sent, which a timed pin must have been made from to answer
    (``_pins_met``), and unlike the digest it is the agent's own word. It narrows
    too: leaving it out loses the sandbox its own timed pins, and another sandbox's
    are met only by sending that sandbox's id, which the agent cannot read. It is no
    credential, so a timed pin is no wider for it than a permanent one."""
    return _tool_ruling(server, tool, args, schema_digest, sandbox)[:2]


def _tool_ruling(server: str, tool: str, args: object = None,
                 schema_digest: str | None = None,
                 sandbox: str | None = None) -> tuple[str, str, str | None]:
    """``_decide_tool`` plus the approval id of the pin that answered, None when no pin
    did: what ``/tool/authorize`` records, so searching a card's id finds the calls its
    pin let through. The id comes from the answering pin's own row, read with the
    decision, so a pin the call met but that did not answer is never credited."""
    server, tool = (server or "").strip(), (tool or "").strip()
    if not server or not tool:
        return "deny", "a tool call needs both a server and a tool name", None
    with store._connect() as conn:
        registered = conn.execute(
            "SELECT enabled FROM mcp_servers WHERE server = ?", (server,)).fetchone()
        if registered is None:
            return "deny", (f"no MCP server named {server!r} is registered, so nothing "
                            f"about its tools has been decided"), None
        if not registered["enabled"]:
            return "deny", (f"MCP server {server!r} is registered but disabled — its "
                            f"tool rules do not decide while it is switched off"), None
        row = conn.execute(
            "SELECT action FROM tool_rules WHERE server = ? AND tool = ?",
            (server, tool)).fetchone()
        if row is None:
            return "deny", (f"no rule for {tool!r} on {server!r} — an unconfigured "
                            f"tool is denied, not held"), None
        action = row["action"]
        if action not in _TOOL_ACTIONS:
            return "deny", (f"the rule for {tool!r} on {server!r} carries an unknown "
                            f"action {action!r}"), None
        now = time.time()
        met = (_pins_met(conn, server, tool, args, now, sandbox) if action == "ask"
               else [])
    pin = _answering_pin(met, schema_digest)
    if pin is not None:
        expires_at = pin["expires_at"]
        # A timed pin names whose it is, by prefix: what lets the trail tell one
        # sandbox's timed grant from another's on the same values.
        left = ("" if expires_at is None
                else f", {_short_duration(expires_at - now)} left, "
                     f"{_sandbox_words(pin['sandbox'])}")
        return ("allow", (f"'allow' by pin {pin['id']} ({tool} on {server}, pinned: "
                          f"{_pin_fields(pin)}{left})"),
                pin["approval_id"])
    reason = f"{action!r} by rule ({tool} on {server})"
    return (action, f"{reason}; {_skipped_words(met, schema_digest)}" if met else reason,
            None)


def _run_first_rule(server: str, tool: str) -> bool:
    """Whether the operator set ``tool`` on ``server`` to run first: its rule is `ask`
    and its ``run_first`` is exactly 1. The operator's half of the question only; the
    caller adds the server's half (``api_tool._runs_first``), which can only take the
    option away. Any other stored value reads as off, since a call made before its card
    is an effect a hand-edited row must not cause."""
    with store._connect() as conn:
        row = conn.execute(
            "SELECT action, run_first FROM tool_rules WHERE server = ? AND tool = ?",
            ((server or "").strip(), (tool or "").strip())).fetchone()
    return row is not None and row["action"] == "ask" and row["run_first"] == 1


# ── repo policy: what a `repo_rules` row means ───────────────────────────────
# The governed git service's surface, keyed on (pattern, client_class) as egress is,
# over repos rather than hosts (control-plane/DESIGN.md, "The repo surface"). Written
# beside ``_decide`` and sharing its rule passes, because the order is the same
# decision: block, then allow, then a live lease, within the asking class.
#
#   - One host. The git service fronts github.com and nothing else, so a repo names
#     only `owner/repo` under it and every other host is refused.
#   - One wildcard, `github.com/owner/*`: every repo of one owner. A repo has no
#     deeper hierarchy, and an owner is what a fine-grained token is issued over.

#: The host every repo names, and the ``host`` of every git-surface audit row.
REPO_HOST = "github.com"
#: GitHub's character sets, lower-cased, since GitHub matches names without case. An
#: owner is a user or an organization login; a repo name adds '.' and '_'.
_REPO_OWNER_RE = re.compile(r"[a-z0-9-]{1,39}")
_REPO_NAME_RE = re.compile(r"[a-z0-9._-]{1,100}")
#: How much of a refused repo a reason quotes: enough to recognise, and bounded.
_REPO_QUOTE_MAX = 200


def _quoted(raw: object) -> str:
    """A refused input as a reason quotes it: its ``repr``, which escapes a lone
    surrogate and every control character, cut to ``_REPO_QUOTE_MAX``."""
    return repr(str(raw)[:_REPO_QUOTE_MAX])


def _split_repo(raw: object) -> tuple[str, str, str] | str:
    """``raw`` lower-cased and split into (host, owner, name), or why it cannot be.
    The checks both the repo and the pattern normaliser share."""
    if not isinstance(raw, str):
        return "the repo is not a string"
    if store._unencodable(raw):
        return f"the repo {_quoted(raw)} holds a lone surrogate, which has no UTF-8 form"
    # Before lower-casing, which folds some non-ASCII letters to ASCII: U+212A KELVIN
    # SIGN becomes `k`, so `acKme` would pass the owner check as `ackme`.
    if not raw.isascii():
        return (f"{_quoted(raw)} holds a character outside ASCII; GitHub's owner and "
                f"repo names are ASCII")
    parts = raw.lower().split("/")
    if len(parts) != 3:
        return (f"{_quoted(raw)} is not a repo — expected {REPO_HOST}/owner/repo, "
                f"three segments")
    host, owner, name = parts
    if host != REPO_HOST:
        return (f"{_quoted(raw)} names host {_quoted(host)}; the git surface serves "
                f"{REPO_HOST} only")
    if not _REPO_OWNER_RE.fullmatch(owner):
        return (f"{_quoted(raw)} has owner {_quoted(owner)} — an owner takes letters, "
                f"digits and '-', at most 39 characters")
    return host, owner, name


def _repo_name_error(raw: object, name: str) -> str | None:
    """Why ``name`` cannot be a repo name, or None. ``.`` and ``..`` are refused even
    though they are in the character set: GitHub refuses them, and a path built from
    them would climb out of the owner."""
    if name in (".", "..") or not _REPO_NAME_RE.fullmatch(name):
        return (f"{_quoted(raw)} has repo name {_quoted(name)} — a repo name takes "
                f"letters, digits, '.', '_' and '-', at most 100 characters, and is "
                f"not '.' or '..'")
    return None


def _normalize_repo(raw: object) -> tuple[str | None, str | None]:
    """(repo, None) with ``repo`` in the ONE form the surface compares, stores and
    leases, or (None, why not).

    Lower-cased, since GitHub reads `Acme/Widgets` as `acme/widgets`, so a block on one
    must not miss the other. ONE trailing `.git` goes, the suffix git's clone URLs
    carry; a second stays, since `widgets.git` is a name GitHub allows. Nothing else is
    rewritten: an input that needs more than that to fit is refused, not repaired."""
    split = _split_repo(raw)
    if isinstance(split, str):
        return None, split
    host, owner, name = split
    if name.endswith(".git"):
        name = name[:-len(".git")]
    error = _repo_name_error(raw, name)
    if error is not None:
        return None, error
    return f"{host}/{owner}/{name}", None


def _normalize_repo_pattern(raw: object) -> tuple[str | None, str | None]:
    """(pattern, None) for an exact repo or `github.com/owner/*`, normalised as
    ``_normalize_repo`` does, or (None, why not). Surrounding whitespace is trimmed,
    since the operator types this one."""
    text = raw.strip() if isinstance(raw, str) else raw
    split = _split_repo(text)
    if not isinstance(split, str) and split[2] == "*":
        return f"{split[0]}/{split[1]}/*", None
    return _normalize_repo(text)


def _repo_covers(repo: str, pattern: str) -> bool:
    """Whether ``pattern`` decides for ``repo``, both normalised: equality, or for
    `github.com/owner/*` every repo of that owner and no other."""
    if pattern.endswith("/*"):
        return repo.startswith(pattern[:-1])
    return repo == pattern


def _repo_scope(pattern: str) -> str:
    """How broadly a stored repo pattern matches, in words, beside ``_repo_covers``."""
    return "every repo of the owner" if pattern.endswith("/*") else "exact repo"


def _repo_candidates(repo: str) -> list[str]:
    """The patterns an operator may persist from a repo card, NARROWEST FIRST: the
    repo, then every repo of its owner. Derived from the card's stored repo, as
    ``_persist_candidates`` derives from a host, so the request never supplies one."""
    owner = repo.rsplit("/", 1)[0]
    return [repo, f"{owner}/*"]


#: What a repo rule may do: the egress pair, since an unknown repo is held as an
#: unknown host is.
REPO_RULE_ACTIONS = ("allow", "block")


def _repo_rule_error(action: str) -> str | None:
    """Why a repo rule cannot take ``action``, or None. The pattern's own refusals are
    ``_normalize_repo_pattern``'s."""
    if action not in REPO_RULE_ACTIONS:
        return f"action must be 'allow' or 'block', not {_quoted(action)}"
    return None


def _live_repo_lease(conn, repo: str, client_class: str, now: float):
    """The live lease on ``repo`` for ``client_class``, or None: ``_live_lease`` for
    the repo table, with expiry enforced in the read for its reason."""
    return conn.execute(
        "SELECT id, expires_at, approval_id FROM repo_leases "
        "WHERE repo=? AND client_class=? AND expires_at > ? "
        "ORDER BY expires_at DESC LIMIT 1",
        (repo, client_class, now)).fetchone()


def _repo_ruling(repo: str, client_class: str) -> tuple[str, str, str | None]:
    """(decision, reason, lease card) for fetching the normalised ``repo`` as
    ``client_class``: ``_ruling`` over the repo tables.

    Blocks, then allows, then a live lease, so no lease outlives a block; no match is
    `hold`, whose reason names the other classes a rule covers it for. What a hold
    MEANS is the caller's: ``holds._authorize_repo`` holds an advertisement and denies
    an upload."""
    with store._connect() as conn:
        return _repo_ruling_in(conn, repo, client_class)


def _repo_ruling_in(conn, repo: str, client_class: str) -> tuple[str, str, str | None]:
    """``_repo_ruling`` on an open connection, for a write asking inside its own
    transaction."""
    rows = conn.execute(
        "SELECT pattern, action, client_class FROM repo_rules").fetchall()
    decided = _rule_pass(rows, client_class, lambda p: _repo_covers(repo, p))
    if decided is not None:
        return *decided, None
    now = time.time()
    lease = _live_repo_lease(conn, repo, client_class, now)
    if lease is not None:
        return ("allow", (f"allowed by lease ({repo} for {client_class}, "
                          f"{_short_duration(lease['expires_at'] - now)} left)"),
                lease["approval_id"])
    return *_held(rows, client_class, lambda p: _repo_covers(repo, p)), None


# ── push policy: what a `push_rules` row means ───────────────────────────────
# The one push that can pass with no card. Neither reader sees the other's table: a rule
# to fetch is not one to push, nor a push rule one to fetch (control-plane/DESIGN.md,
# "The push surface").

#: The branches a push rule covers, as a full ref. Fixed, not the operator's to write:
#: the kebab-case AGENTS.md gives a task's branch. Any other spelling gets a card.
_TASK_REF_RE = re.compile(r"refs/heads/task-[a-z0-9-]+")


def _is_new_task_branch(ref: str, old: str, force: bool) -> bool:
    """Whether one well-formed update creates a task branch, all a push rule can cover."""
    return (store._ZERO_SHA_RE.fullmatch(old) is not None and not force
            and _TASK_REF_RE.fullmatch(ref) is not None)


def _push_rule(conn, repo: str, client_class: str) -> int | None:
    """The id of the push rule for the normalised ``repo`` and ``client_class``, or None.
    An unclassified client has none: its class is no name a rule can be written for
    (``_class_names``)."""
    row = conn.execute("SELECT id FROM push_rules WHERE repo=? AND client_class=?",
                       (repo, client_class)).fetchone()
    return None if row is None else row["id"]
