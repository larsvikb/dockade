# SPDX-License-Identifier: Apache-2.0
"""Hold-for-approval — the in-process registry behind a blocked request.

An unmatched host is HELD: ``/authorize`` blocks its worker on a
``threading.Event`` until a human resolves the approval or the window elapses
(-> default-deny). This module owns everything that state needs — the caps that
bound it, the grouping that collapses a retry storm into one card, and the
saturation counters the UI's banner reads — but not the endpoints that drive it,
which are in the ``api_*`` modules.

A held git fetch blocks the same way, through ``_authorize_repo``: the REPO HOLDS
reuse this registry whole, with their own tables and a group key of their own kind.
A held git push does too, through ``_authorize_push``: the PUSH HOLDS, which nothing
joins. A push rule can answer one push before it is held, a new task branch.

SINGLE PROCESS ONLY. Every dict below is in-memory, so a held ``/authorize`` and
the ``api_approvals.resolve`` that releases it must share memory (see the ``app.py``
module docstring). The Event only WAKES the blocked worker; the human's decision is
read back from the durable approvals row, the single source of truth.

The TOOL ASKS at the bottom block nothing, so they keep no in-process state and the
row is the whole ask. They live here because they share the saturation account and
the queue, and because the ways they differ from a hold only read next to one.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any, Literal, NamedTuple

import env_numbers
import ingest
import policy
import store

# How long a held request waits for a human before defaulting to deny.
HOLD_TIMEOUT = env_numbers.seconds(
    "CONTROL_HOLD_TIMEOUT", "120",
    "How long a held request waits for a human before it is denied.")
# Bound concurrent holds. FOUR caps, two nouns times two scopes:
#
#             |  global            |  per client
#   ----------|--------------------|-----------------------------
#   CARDS     |  MAX_PENDING       |  MAX_PENDING_PER_CLIENT
#   WAITERS   |  MAX_WAITERS       |  MAX_WAITERS_PER_CLIENT
#
# A CARD is a pending approval on the operator's screen. A WAITER is a blocked FastAPI
# threadpool worker. Duplicates join an existing card, so one card can hold N waiters,
# and the two need separate bounds.
#
#   The CARD caps protect ATTENTION. Nobody triages twelve simultaneous questions, and
#   an agent that can put four on the screen can already drown out another's one.
#
#   The WAITER caps protect WORKERS. A held request pins a worker until it is resolved
#   or times out, and this control plane is shared by every sandbox, so without them
#   one agent could stall every /authorize decision. Keep MAX_WAITERS well under the
#   threadpool size (anyio default ~40) so fast allow/deny decisions always have free
#   workers. A joiner costs a card nothing, so the per-client WAITER cap is what bounds
#   one agent retrying one host (see ``_reserve_hold`` for the order).
#
# The four defaults are chosen so EACH CAP CAN BE THE FIRST TO FIRE — a cap that can
# never bind is one nobody can reason about, and cards are always <= waiters, so a card
# cap set equal to its waiter cap is dead:
#
#   one agent, 4 distinct hosts        -> per-client cards (4)
#   three clients at 4 cards each      -> global cards (12)
#   one agent, 4 cards, retrying       -> per-client waiters (8)
#   two agents at 8 waiters each       -> global waiters (16)
#
# ZERO means different things by scope, and the asymmetry is deliberate. On a GLOBAL
# cap it refuses everything, which is fail-closed and a plausible way to say "stop
# holding anything at all"; that refusal never clears, so it is answered `policy` and
# not `busy`. On a PER-CLIENT cap it DISABLES the cap, because the fail-closed reading
# would make every client's first hold impossible, which cannot be what anyone meant by
# setting it. A negative is refused at startup rather than read as either.
#
# No cap stops a push a push rule allows, which is never held: revoking the rule does.
#
# Over any of the four, /authorize fails CLOSED immediately (deny) instead of
# registering another blocking hold.
MAX_PENDING = env_numbers.count(
    "CONTROL_MAX_PENDING", "12",
    "How many cards all clients may have waiting; 0 refuses every hold.", low=0)
MAX_PENDING_PER_CLIENT = env_numbers.count(
    "CONTROL_MAX_PENDING_PER_CLIENT", "4",
    "How many cards one client may have waiting; 0 turns this cap off.", low=0)
MAX_WAITERS = env_numbers.count(
    "CONTROL_MAX_WAITERS", "16",
    "How many requests of all clients may block at once; 0 refuses every hold.", low=0)
MAX_WAITERS_PER_CLIENT = env_numbers.count(
    "CONTROL_MAX_WAITERS_PER_CLIENT", "8",
    "How many requests of one client may block at once; 0 turns this cap off.", low=0)

# In-memory registry of held requests, keyed by approval id. No outcome is kept here
# (see the module docstring).
_LOCK = threading.Lock()
_PENDING_EVENTS: dict[str, threading.Event] = {}
# approval_id -> client, so the per-client CARD cap can be counted under _LOCK.
# One entry per card, so counting entries for a client counts that client's cards.
_PENDING_CLIENT: dict[str, str | None] = {}
# approval_id -> how many /authorize workers are blocked on that card. Duplicates
# share a card, so this is 1 for a lone request and N for a retry storm; the global
# cap sums it, because a joined waiter still pins a worker.
_PENDING_WAITERS: dict[str, int] = {}
# Duplicate grouping: group key (see _group_key) -> the approval id blocked requests
# with that key attach to. Present only while that card can still be JOINED — resolve
# and expiry remove it, so a request arriving after a decision opens a fresh card
# rather than inheriting an outcome it was never shown alongside.
_GROUPS: dict[tuple, str] = {}
# approval_id -> the ``time.monotonic()`` instant this card default-denies, so a step of
# the wall clock moves no waiter's remainder. Set ONCE, when the card is created: a
# joiner waits out the REMAINDER, or an agent retrying on a short loop would push the
# deadline out forever and the countdown would be a lie. Its next retry after the card
# closes opens a new card with a full window.
_PENDING_DEADLINE: dict[str, float] = {}

# Over-cap rejections, for the UI's saturation banner. In memory is enough: each deny
# is written to the audit table with its reason (``api_authorize.authorize``,
# ``_authorize_repo``, ``_authorize_push``, and ``api_tool.tool_authorize`` for a tool
# ask), so losing this on restart costs a banner, not evidence.
#
# Saturation is INVISIBLE and TRANSIENT: over a cap a request is refused without
# raising a card, so the queue looks as empty as when nothing is happening, and holds
# drain in seconds, so a live gauge is healthy again by the time anyone looks. A
# lasting count of the EVENT is what makes it noticeable.
#
# ``since`` is the process start: "3 denied unheard" means three since then, never
# three ever. ``acked`` is a HIGH-WATER MARK rather than a reset-to-zero, so a
# rejection arriving while the dismiss click is in flight stays unread — and
# rejections arrive in bursts, which is when that gap is open.
_STARTED_TS = time.time()
_SATURATION: dict[str, object] = {
    "count": 0, "last_ts": None, "last_scope": None, "last_host": None,
    "acked": 0, "acked_ts": None}


def _group_key(client: str | None, host: str | None,
               port: int | None, proto: str | None, kind: str = "egress",
               update: str | None = None) -> tuple:
    """What makes two held requests THE SAME REQUEST for grouping purposes.

    ``kind`` is the surface that held it, `egress`, `repo` or `push`, so a repo hold
    never joins an egress hold: an egress host is the agent's word, and one spelled as a repo
    path (``github.com/acme/widgets``, no port, no proto) would otherwise share a key
    with the repo card and inherit its answer. A repo hold passes its repo as ``host``.

    ``update`` is a push hold's ref and SHAs, None on every other. Not lower-cased, as
    ``host`` is: git refs differ by case.

    ``client`` is in the key because a card names one client, and approving one
    sandbox's request must not silently release another's.

    The client CLASS is not a field: it is a pure function of the address
    (``policy._client_class``), so it could never split a group the address joined.
    That is also what lets a joiner skip writing its own approvals row — the card was
    raised under its class.

    ``method`` and ``url`` are OUT: they are what varies across the retries this
    collapses (a query string, a cache-buster). Every joined request still writes its
    own audit line with its own method and url (``api_authorize.authorize``); only the
    CARD shows one representative."""
    return (kind, (client or None), (host or "").lower(),
            port, (proto or "").lower() or None, update)


def _client_waiters_locked(client: str | None) -> int:
    """How many blocked workers one client is holding, across all of its cards.
    Caller must hold ``_LOCK``.

    Summed over the two registries rather than kept as a third counter, which would be
    a second source of truth for the number a cap is checked against."""
    return sum(n for approval_id, n in _PENDING_WAITERS.items()
               if _PENDING_CLIENT.get(approval_id) == client)


class HoldSlot(NamedTuple):
    """Outcome of asking for a hold slot. Exactly one of ``refused`` / ``approval_id``
    is set: refused means nothing was reserved and the caller must fail closed.
    ``duplicate_of``, set only beside ``refused``, is the pending card that already asks
    about a push: the refusal is that, not a cap. ``refusal``, set only when a cap
    refused, is the kind the requester is told: ``busy`` when waiting can clear it,
    ``policy`` when it never will."""
    approval_id: str | None
    event: threading.Event | None
    joined: bool          # True -> attached to an existing card; write no new row
    refused: str | None   # deny reason, over one of the caps, or a duplicate push
    deadline: float       # when to stop waiting; the CARD's, not this request's
    duplicate_of: str | None = None
    refusal: str | None = None


def _reserve_hold(approval_id: str, event: threading.Event,
                  client: str | None, host: str | None = None,
                  port: int | None = None, proto: str | None = None,
                  kind: str = "egress", update: str | None = None) -> HoldSlot:
    """Atomically check the hold caps and either reserve a slot for a NEW card, attach
    this request to an existing card for the same key, or refuse.

    The whole check+reserve runs under ``_LOCK``, so concurrent holds cannot race past
    a cap, nor into creating two cards for one key.

    **Every cap this request will draw on is checked BEFORE the early return that
    consumes it.** A joined waiter costs a worker like any other, so a join above the
    per-client waiter check would let one agent retrying one host fill the global pool
    from a single card. So the order is waiters, then join, then cards:

      1. global waiters   — every request costs one, joined or not
      2. per-client waiters
      3. JOIN and return  — costs no card, so nothing below applies
      4. global cards     — only a new card reaches here
      5. per-client cards

    A PUSH (``kind`` `push`) is refused at step 3 instead of joining, naming the card:
    one card, one result. Two waiters released by one allow would each push the same
    commit upstream, and the second could only change nothing or be rejected. Here,
    under ``_LOCK``, so two identical pushes cannot both raise a card.

    A cap's rejection is recorded in ``_SATURATION`` here, so the one place that decides
    "over the cap" is the one place that reports it. The scope string names WHICH of
    the four fired: "one agent is hammering" and "the whole control plane is loaded"
    want different responses from the operator. The refusal's kind is decided here too:
    a global cap at 0 or below refuses every hold by configuration, so it is `policy`.
    A per-client cap there is disabled and never refuses."""
    key = _group_key(client, host, port, proto, kind, update)
    with _LOCK:
        def refuse(scope: str, limit: int) -> HoldSlot:
            _SATURATION["count"] = int(_SATURATION["count"]) + 1  # type: ignore[arg-type]
            _SATURATION["last_ts"] = time.time()
            _SATURATION["last_scope"] = scope
            _SATURATION["last_host"] = host
            where, refusal = scope, "busy"
            if limit <= 0:
                where = f"{scope}, {limit} at once; refuses every hold"
                refusal = "policy"
            return HoldSlot(None, None, False,
                            f"hold capacity exceeded ({where}) — fail-closed", 0.0,
                            refusal=refusal)

        if sum(_PENDING_WAITERS.values()) >= MAX_WAITERS:
            return refuse("global waiters", MAX_WAITERS)

        if (MAX_WAITERS_PER_CLIENT > 0
                and _client_waiters_locked(client) >= MAX_WAITERS_PER_CLIENT):
            return refuse(f"client {client} waiters", MAX_WAITERS_PER_CLIENT)

        joined_id = _GROUPS.get(key)
        joined_event = _PENDING_EVENTS.get(joined_id) if joined_id else None
        if joined_id and joined_event is not None and kind == "push":
            return HoldSlot(None, None, False,
                            f"this push already waits on card {joined_id}; answer that "
                            f"card, or let it lapse, before pushing it again", 0.0,
                            duplicate_of=joined_id)
        if joined_id and joined_event is not None:
            _PENDING_WAITERS[joined_id] = _PENDING_WAITERS.get(joined_id, 0) + 1
            return HoldSlot(joined_id, joined_event, True, None,
                            _PENDING_DEADLINE.get(joined_id, 0.0))

        if len(_PENDING_EVENTS) >= MAX_PENDING:
            return refuse("global cards", MAX_PENDING)

        if (MAX_PENDING_PER_CLIENT > 0
                and sum(1 for c in _PENDING_CLIENT.values() if c == client)
                >= MAX_PENDING_PER_CLIENT):
            return refuse(f"client {client} cards", MAX_PENDING_PER_CLIENT)

        deadline = time.monotonic() + HOLD_TIMEOUT
        _PENDING_EVENTS[approval_id] = event
        _PENDING_CLIENT[approval_id] = client
        _PENDING_WAITERS[approval_id] = 1
        _PENDING_DEADLINE[approval_id] = deadline
        _GROUPS[key] = approval_id
        return HoldSlot(approval_id, event, False, None, deadline)


def _close_group_locked(approval_id: str) -> None:
    """Stop new requests JOINING this card, without disturbing the waiters already on
    it. Caller must hold ``_LOCK``: ``api_approvals.resolve`` calls this in the same
    critical section that wakes the waiters, so none is released while the card is
    still joinable.

    The decision itself commits OUTSIDE ``_LOCK``, so a duplicate can still join in a
    narrow gap and inherit an outcome it did not wait for. The gap, its bound and why
    it is tolerated are at the call site in ``api_approvals.resolve``, and in
    SECURITY.md.

    Separate from ``_release_hold`` because the two happen at different times: the card
    stops being joinable at the decision, and its slots free as each blocked worker
    wakes. Collapsing them would leave a decided card joinable until the slowest
    waiter noticed."""
    for key, held in list(_GROUPS.items()):
        if held == approval_id:
            del _GROUPS[key]


def _close_group(approval_id: str) -> None:
    """``_close_group_locked`` for callers that do not already hold ``_LOCK``."""
    with _LOCK:
        _close_group_locked(approval_id)


def _saturation() -> dict:
    """Hold-cap pressure, for the UI banner.

    Two gauges, because either global cap can be the one about to fire.
    ``in_flight``/``max_waiters`` is blocked workers; ``cards``/``max_pending`` is
    questions on the operator's screen. The banner shows whichever is nearer its limit
    (``saturationState`` in control-plane-ui/saturation.js).

    ``in_flight`` counts BLOCKED WAITERS, not visible cards: one card can hold several
    waiters, so "12/16 in flight" beside three cards is the true, alarming number.

    Every timestamp here is ABSOLUTE. An elapsed-seconds field would change on every
    tick, and the SSE stream emits on payload change — so it would defeat the
    change-detection, silence the heartbeat, and turn an idle stream into a 1 Hz
    firehose. The client does the arithmetic, as it already does for the countdown."""
    with _LOCK:
        return {
            "in_flight": sum(_PENDING_WAITERS.values()),
            "cards": len(_PENDING_EVENTS),
            "max_waiters": MAX_WAITERS,
            "max_pending": MAX_PENDING,
            "rejections": _SATURATION["count"],
            "acknowledged": _SATURATION["acked"],
            "last_ts": _SATURATION["last_ts"],
            "last_scope": _SATURATION["last_scope"],
            "last_host": _SATURATION["last_host"],
            # The window the count covers, and it MOVES to the dismissal: after an
            # acknowledgement the banner reports what has happened since then, so the
            # number and the stamp beside it always describe the same span.
            "since": _SATURATION["acked_ts"] or _STARTED_TS,
        }


def _release_hold(approval_id: str) -> bool:
    """Symmetric to ``_reserve_hold``: drop ONE waiter's slot, and return whether that
    was the last one, which unregisters the card. Under ``_LOCK`` so it is consistent
    with reservation. The human's decision is read from the durable approvals row by
    the waiter, not carried back through here.

    Per-waiter, not per-card: N grouped workers each release their own slot as they
    wake. The card is unregistered only when the last has gone — until then
    ``api_approvals.resolve`` must still find its event, and the global cap must still
    count the workers it holds."""
    with _LOCK:
        remaining = _PENDING_WAITERS.get(approval_id, 0) - 1
        if remaining > 0:
            _PENDING_WAITERS[approval_id] = remaining
            return False
        _PENDING_WAITERS.pop(approval_id, None)
        _PENDING_EVENTS.pop(approval_id, None)
        _PENDING_CLIENT.pop(approval_id, None)
        _PENDING_DEADLINE.pop(approval_id, None)
        _close_group_locked(approval_id)
        return True


def _retire_abandoned_card(table: str, approval_id: str, words: str | None = None,
                           **fields) -> None:
    """Expire a card whose last waiter is leaving on an exception, and audit that as a
    deny with ``fields``, the failing request's own. Left pending, the card would sit on
    the page with no event for ``api_approvals.resolve`` to find, and every answer to it
    would be a 409.

    For the last waiter alone: while another remains, the card is still a live question.
    ``table`` is the caller's literal, and ``words`` a push's update, which opens the
    reason as it opens every push reason. Audited only if this UPDATE retired the row:
    the INSERT may be what failed, or a ``resolve`` already under way may have won."""
    with store._connect() as conn:
        retired = conn.execute(
            f"UPDATE {table} SET status='expired', resolved_at=? "  # noqa: S608
            "WHERE id=? AND status='pending'",
            (time.time(), approval_id)).rowcount
        if retired:
            why = ("the control plane failed while this hold was open — default-deny; "
                   "no request is left waiting on its card")
            store._audit("deny", conn=conn, **fields, approval_id=approval_id,
                         reason=why if words is None else f"{words}: {why}")
        conn.commit()


def _expire_orphaned_holds() -> int:
    """Retire every blocking card a previous process left pending: egress, repo and
    push. Returns how many.

    For boot only: a card pending then has no waiter in this process, while one pending
    later normally does, and this would strand it. A held request cannot survive a
    restart: its blocked connection is gone, and the proxy or the git service records it
    as a fail-closed deny unless it went down too. The card is what is left, retired
    here with an AUDIT ROW per card, as ``_expire_tool_asks`` writes one per lapsed ask,
    so the trail can say what became of a card the operator saw disappear. The rows
    audited are the ones each UPDATE returns, so they are exactly the cards it changed.

    ``tool_approvals`` is NOT swept: nothing blocks on a tool ask, so a pending one is
    still a live question an agent can come back for. Its own ``deadline`` ends it.

    The class is the row's, settled when the hold was raised, not re-derived: the CIDR
    map is configuration and may have changed across the restart."""
    now = time.time()
    why = ("left pending by a previous control-plane process — default-deny; nothing "
           "is left to answer it, and its held requests went down with that process")
    with store._connect() as conn:
        due = conn.execute(
            "UPDATE approvals SET status='expired', resolved_at=? "
            "WHERE status='pending' RETURNING id, host, port, proto, client, "
            "client_class, method, url", (now,)).fetchall()
        repos = conn.execute(
            "UPDATE repo_approvals SET status='expired', resolved_at=? "
            "WHERE status='pending' RETURNING id, repo, client, client_class",
            (now,)).fetchall()
        pushes = conn.execute(
            "UPDATE push_approvals SET status='expired', resolved_at=? "
            "WHERE status='pending' RETURNING id, repo, ref, old_sha, new_sha, force, "
            "client, client_class", (now,)).fetchall()
        for row in due:
            store._audit("deny", conn=conn, stage="boot-sweep", host=row["host"],
                         port=row["port"], proto=row["proto"], client=row["client"],
                         client_class=row["client_class"], method=row["method"],
                         url=row["url"], approval_id=row["id"], reason=why)
        for row in repos:
            store._audit("deny", conn=conn, stage="boot-sweep", host=policy.REPO_HOST,
                         repo=row["repo"], client=row["client"],
                         client_class=row["client_class"], approval_id=row["id"],
                         reason=why)
        for row in pushes:
            words = store._update_words(row["ref"], row["old_sha"], row["new_sha"],
                                        row["force"])
            store._audit("deny", conn=conn, stage="boot-sweep", host=policy.REPO_HOST,
                         repo=row["repo"], client=row["client"],
                         client_class=row["client_class"], approval_id=row["id"],
                         reason=f"{words}: {why}")
        conn.commit()
    return len(due) + len(repos) + len(pushes)


def _classified(client_class: str | None) -> bool:
    """Whether a grant that OUTLIVES the request can be scoped to this card's client.

    Both `*_persist` and `allow_lease` are scoped to a client class, and "whoever we
    could not identify" is not one — ``api_approvals.resolve`` refuses both. One
    definition, so the card cannot offer one button while disabling the other."""
    return bool(client_class) and client_class != policy.UNCLASSIFIED


def _list_pending() -> list[dict]:
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT id, ts, host, port, proto, client, client_class, method, url "
            "FROM approvals WHERE status='pending' ORDER BY ts").fetchall()
        # Every standing rule, read once, so each offered pattern can say whether one
        # already exists. Keyed by (pattern, class), the uniqueness
        # ``api_approvals.resolve`` collides on: by pattern alone, a rule in ANOTHER
        # class would read as already present while the request stayed held.
        rules = {(r["pattern"], r["client_class"]): r["action"]
                 for r in conn.execute(
                     "SELECT pattern, action, client_class FROM rules")}
    with _LOCK:
        waiters = dict(_PENDING_WAITERS)
    # What each card carries beyond its row:
    #
    #   ``persist_options``  the patterns ``api_approvals.resolve`` accepts for an
    #       allow: the candidate set beside the matcher, filtered by the
    #       ``policy._rule_error`` it runs, so the page offers none the backend rejects.
    #       ``allow`` stands for both buttons. The verdict differs by action on a
    #       one-label wildcard, which is never a candidate, and on a wildcard whose last
    #       label is all digits, which the card leaves out though resolve still accepts
    #       it for ``deny_persist``. Empty for a host too malformed for any rule; the
    #       page then falls back to the exact host, which resolve refuses.
    #   ``requests``  how many blocked requests one click decides: with duplicates
    #       grouped, "allow once" can grant several. At least 1 — a pending row always
    #       has a waiter in this process (``_expire_orphaned_holds`` retires any left
    #       by a previous one, ``_retire_abandoned_card`` one whose last waiter
    #       failed, unless that write fails too: then the next boot does), and "0
    #       requests" would read as a card that decides nothing.
    #   ``existing``  the action of a standing rule already holding a pattern, so the
    #       confirm panel can warn before ``api_approvals.resolve`` refuses to replace
    #       it. The rule can still appear between render and click; resolve covers that.
    #   ``persistable`` / ``leasable``  whether each grant can be offered at all
    #       (``_classified``). Two fields for one condition, so the payload says what
    #       each button needs and the page need not know they share it.
    #   ``kind``  what the merged queue dispatches on (``_pending_payload``), stated on
    #       every builder so no surface is the implicit one.
    #
    # A lease needs no options field: its host is the requested one and its duration
    # is the same for every card (``policy.LEASE_SECONDS``), which is why the lease
    # button is one click where a persist is two.
    return [dict(r, kind="egress", requests=max(1, waiters.get(r["id"], 1)),
                 persistable=_classified(r["client_class"]),
                 leasable=_classified(r["client_class"]),
                 persist_options=[{"pattern": p, "scope": policy._pattern_scope(p),
                                   "existing": rules.get((p, r["client_class"]))}
                                  for p in policy._persist_candidates(r["host"])
                                  if policy._rule_error(p, "allow") is None])
            for r in rows]


# ── repo holds — a git fetch, held as egress is ─────────────────────────────
#
# The governed git service asks per repo (control-plane/DESIGN.md, "The repo
# surface"). Its holds BLOCK, as egress holds do, so they reuse the registry above
# whole: the caps, the deadline, the grouping (tagged `repo`), the saturation account.
# Their rim is their own: the repo tables, a card with no allow-once, and an upload
# that is never held. Called by ``api_git.git_authorize``.

#: The one git service the surface allows, a fetch. A push is ``_authorize_push``'s
#: question; one asked here as `git-receive-pack` is a push the git service refused
#: before it could ask that, sent so that the refusal is audited
#: (proxies/git/DESIGN.md, "Asked, always: one auditor").
REPO_SERVICE = "git-upload-pack"
#: The two requests of one fetch: ``advertise``, the `info/refs` GET, which may be
#: held, and ``upload``, the upload-pack POSTs after it, which never are.
REPO_STAGES = ("advertise", "upload")


class RepoAnswer(NamedTuple):
    """What the git service is told: allow or deny, the reason the audit row carries,
    and with a deny the ``refusal`` ``api_authorize.AuthorizeResponse`` documents
    (`policy`, `unanswered`, `busy`); None on an allow."""
    decision: str
    reason: str
    refusal: str | None


def _repo_scope_words(row) -> str:
    """How far a human's answer on a repo card reached, from its durable ``mode``, for
    the reason a released waiter writes: ``api_authorize._decision_scope`` for the
    repo card, whose narrowest answer is `deny_once`."""
    mode = row["mode"]
    if mode == "persist":
        return f"standing rule written: {row['pattern']}"
    if mode == "present":
        return f"standing rule already in place: {row['pattern']}"
    if mode == "lease":
        return f"lease written, {policy._short_duration(policy.LEASE_SECONDS)}"
    return "this fetch only"


def _repo_outcome(row) -> RepoAnswer:
    """What a waiter tells the git service, from its card's row; None for a card this
    waiter expired. The status decides, as ``api_authorize._outcome`` says."""
    if row is None or row["status"] == "expired":
        return RepoAnswer("deny", "no decision within hold timeout — default-deny",
                          "unanswered")
    if row["status"] == "allowed":
        return RepoAnswer("allow", f"human approval ({_repo_scope_words(row)})", None)
    return RepoAnswer("deny", f"human rejection ({_repo_scope_words(row)})", "policy")


def _authorize_repo(client: str | None, repo: str, service: str,
                    stage: str) -> RepoAnswer:
    """Decide one request of a git fetch: ``client`` the peer address the git service
    saw, ``repo`` as its URL path named it, ``service`` the git service asked for, and
    ``stage`` which request of the fetch this is (``REPO_STAGES``). Every answer is
    audited, with the repo.

    Refused at once, each an audited deny: a field with a lone surrogate, no client at
    all, any service but ``REPO_SERVICE``, an unknown stage, a repo
    ``policy._normalize_repo`` refuses, and an unclassified client. That last raises no
    card, because the only answers a card offers it are denials: a lease and a rule both
    need a class, and a repo card has no allow-once.

    Otherwise ``policy._repo_ruling`` decides. What it leaves undecided is HELD on
    ``advertise``, blocking until a human answers or ``HOLD_TIMEOUT`` default-denies,
    exactly as ``api_authorize.authorize`` holds; on ``upload`` it is DENIED, with no
    card. A fetch's POSTs follow its advertisement within seconds, under the grant its
    card wrote, so an upload with no grant behind it is one whose lease ran out
    between the two, or one sent without asking, and neither is a question."""
    client_class = policy._client_class(client)
    if store._unencodable(client, repo, service, stage):
        normal, why_not = None, store.UNENCODABLE
    else:
        normal, why_not = policy._normalize_repo(repo)
    where = dict(host=policy.REPO_HOST, repo=normal or repo, client=client,
                 client_class=client_class)
    # The audit stage is this surface's own literal, never the caller's word, so the
    # page can name every stage written (``AuditStageGuardTests``); an unknown stage is
    # quoted in the reason that refuses it.
    if stage == "advertise":
        where.update(stage="git-advertise")
    elif stage == "upload":
        where.update(stage="git-upload")
    else:
        where.update(stage="git")

    def refused(reason: str, refusal: str = "policy") -> RepoAnswer:
        store._audit("deny", **where, reason=reason)
        return RepoAnswer("deny", reason, refusal)

    if why_not == store.UNENCODABLE:
        return refused(why_not)
    if store._no_client(client):
        return refused(store.NO_CLIENT)
    if service != REPO_SERVICE:
        push = ("; the git service refused this push before its own question"
                if service == "git-receive-pack" else "")
        return refused(f"git service {policy._quoted(service)} is refused; the git "
                       f"surface serves {REPO_SERVICE}, a fetch, only{push}")
    if stage not in REPO_STAGES:
        return refused(f"stage {policy._quoted(stage)} is not one of "
                       f"{', '.join(REPO_STAGES)}")
    if normal is None:
        return refused(why_not)
    if not _classified(client_class):
        return refused("this fetch came from an unclassified client, and a repo card "
                       "could only deny it: a lease and a rule need a class, and a repo "
                       "card has no allow-once. Map its network in "
                       "CONTROL_CLIENT_CLASSES.")
    decision, reason, lease_card = policy._repo_ruling(normal, client_class)
    if decision in ("allow", "deny"):
        store._audit(decision, **where, approval_id=lease_card, reason=reason)
        return RepoAnswer(decision, reason, "policy" if decision == "deny" else None)
    if stage == "upload":
        return refused(f"no rule or lease allows {normal} for client class "
                       f"{client_class}, and an upload is never held; the next "
                       f"fetch's advertisement raises a card")

    slot = _reserve_hold(uuid.uuid4().hex, threading.Event(), client, normal,
                         kind="repo")
    if slot.refused is not None:
        return refused(slot.refused, slot.refusal)
    approval_id, event = slot.approval_id, slot.event
    # Reserved from here, and the `finally` gives it back, for the reason
    # ``api_authorize._answer`` gives at the same point.
    settled = False
    try:
        if slot.joined:
            store._audit("hold", **where, approval_id=approval_id,
                         reason=f"joined hold {approval_id} — duplicate of a fetch "
                                f"already awaiting approval")
        else:
            with store._connect() as conn:
                conn.execute(
                    "INSERT INTO repo_approvals(id, ts, repo, client, client_class, "
                    "status) VALUES (?,?,?,?,?, 'pending')",
                    (approval_id, time.time(), normal, client, client_class))
                store._audit("hold", conn=conn, **where, approval_id=approval_id,
                             reason="held for approval")
                conn.commit()
        # The card's remaining window. The durable row is the outcome: this expiry and
        # ``resolve`` each flip it out of 'pending' conditionally, so exactly one of
        # them decides (``api_authorize._answer``).
        event.wait(max(0.0, slot.deadline - time.monotonic()))
        with store._connect() as conn:
            expired = conn.execute(
                "UPDATE repo_approvals SET status='expired', resolved_at=? "
                "WHERE id=? AND status='pending'", (time.time(), approval_id)).rowcount
            row = None if expired else conn.execute(
                "SELECT status, mode, resolved_by, pattern FROM repo_approvals "
                "WHERE id=?", (approval_id,)).fetchone()
            answer = _repo_outcome(row)
            store._audit(answer.decision, conn=conn, **where,
                         actor=row["resolved_by"] if row else None,
                         approval_id=approval_id, reason=answer.reason)
            conn.commit()
        if expired:
            _close_group(approval_id)
        settled = True
    finally:
        last = _release_hold(approval_id)
        if last and not settled:
            _retire_abandoned_card("repo_approvals", approval_id, **where)
    return answer


def _list_repo_holds() -> list[dict]:
    """Pending repo cards, oldest first: the third builder behind the one queue.

    The egress card's rim (``_list_pending``) over the repo tables: ``requests``,
    ``persist_options`` from ``policy._repo_candidates`` with each one's ``existing``
    action, and ``persistable`` and ``leasable``. What ``resolve`` takes on a repo card
    is ``api_approvals.REPO_ACTIONS``, which has no allow-once."""
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT id, ts, repo, client, client_class FROM repo_approvals "
            "WHERE status='pending' ORDER BY ts").fetchall()
        rules = {(r["pattern"], r["client_class"]): r["action"]
                 for r in conn.execute(
                     "SELECT pattern, action, client_class FROM repo_rules")}
    with _LOCK:
        waiters = dict(_PENDING_WAITERS)
    return [dict(r, kind="repo", requests=max(1, waiters.get(r["id"], 1)),
                 persistable=_classified(r["client_class"]),
                 leasable=_classified(r["client_class"]),
                 persist_options=[{"pattern": p, "scope": policy._repo_scope(p),
                                   "existing": rules.get((p, r["client_class"]))}
                                  for p in policy._repo_candidates(r["repo"])])
            for r in rows]


# ── push holds — a git push, held for one answer ────────────────────────────
#
# The governed git service asks once per push, with every object in hand
# (control-plane/DESIGN.md, "The push surface"). The hold BLOCKS and draws on the
# registry above, as a repo hold does. NOTHING here reads the repo rules or leases: a
# grant to fetch is not one to push. What grants a push is a card's allow-once, or a
# push rule for a new task branch. Called by ``api_git.git_push``.

#: What a push question may carry, in characters. The sender cuts its lists and strings
#: to these and sends the whole counts beside them, so anything over is a malformed
#: question, never one cut here. Sized so that the worst one, every character astral and
#: escaped in JSON (12 bytes each), fits ``app.GIT_BODY_MAX``, whose 413 leaves no audit
#: row. Constants: they bound a card and grant nothing.
PUSH_CLIENT_MAX = 64
PUSH_REF_MAX = 255                # the full ref, and the default branch's short name
PUSH_SUBJECTS_MAX = 20
PUSH_SUBJECT_MAX = 100
PUSH_PATHS_MAX = 20
PUSH_PATH_MAX = 120

_HEADS = "refs/heads/"
_SHA_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
#: What `git check-ref-format` refuses in a branch name, beside the characters
#: ``str.isprintable`` leaves out: that takes the control characters git refuses, and
#: also the bidi and line-separator ones git admits, which could make a card's branch
#: read as another.
_BAD_BRANCH_RE = re.compile(r"[ ~^:?*\[\\]|\.\.|@\{|//|^[-/]|/$|\.$|(^|/)\.|\.lock(/|$)")


class PushAnswer(NamedTuple):
    """What the git service is told about a push: ``RepoAnswer``'s three, the id of the
    push's row when there is one (a refused duplicate names the pending card's), and on
    an allow the token its one result line must carry."""
    decision: str
    reason: str
    refusal: str | None
    approval_id: str | None = None
    result_token: str | None = None


def _shown(raw: object) -> str:
    """A malformed field for a reason: a string quoted and cut, true, false or null as
    JSON spells it, and anything else by its type alone, since rendering a value nested
    deep enough, or an integer long enough, raises."""
    if raw is None or isinstance(raw, bool):
        return json.dumps(raw)
    return (policy._quoted(raw) if isinstance(raw, str)
            else f"a value of type {type(raw).__name__}")


def _any_unencodable(*values: object) -> bool:
    """Whether a lone surrogate is anywhere in ``values``, inside lists and objects and
    in an object's keys too. A loop, not recursion: the nesting is the sender's."""
    todo = list(values)
    while todo:
        value = todo.pop()
        if isinstance(value, dict):
            todo.extend(value)
            todo.extend(value.values())
        elif isinstance(value, list):
            todo.extend(value)
        elif store._unencodable(value):
            return True
    return False


def _is_text(value: object, limit: int) -> bool:
    return isinstance(value, str) and len(value) <= limit


def _is_count(value: object) -> bool:
    """A whole number the store can bind; not JSON's `true`, though a bool is an int."""
    return store._bindable(value) and value >= 0


def _is_branch(name: str) -> bool:
    """Whether ``name`` is a branch's short name, as git would accept it."""
    return (name != "" and name.isprintable()
            and _BAD_BRANCH_RE.search(name) is None)


def _push_error(updates: object, default_branch: object) -> str | None:
    """Why this push's ref update is refused whatever anything says about it, or None:
    more than one, a ref that is no branch, the protected branches, a deletion, and any
    field of it that cannot be read. Compared case-folded, so a spelling GitHub or a
    checkout on a case-blind disk could take for the protected branch is it."""
    if not isinstance(updates, list) or not all(isinstance(u, dict) for u in updates):
        return "the ref updates are not a list of objects"
    if len(updates) != 1:
        return f"a push carries one ref update, not {len(updates)}; push each ref alone"
    [update] = updates
    if set(update) != {"ref", "old", "new"}:
        return "a ref update takes exactly ref, old and new"
    ref, old, new = update["ref"], update["old"], update["new"]
    if not _is_text(ref, PUSH_REF_MAX):
        return f"the ref is not a string of at most {PUSH_REF_MAX} characters"
    if not ref.startswith(_HEADS):
        return f"only a branch, a ref under {_HEADS}, may be pushed; tags are refused"
    branch = ref[len(_HEADS):]
    if not _is_branch(branch):
        return "the ref is not a well-formed branch name"
    if (not _is_text(default_branch, PUSH_REF_MAX) or not _is_branch(default_branch)
            or default_branch.casefold().startswith("refs/")):
        return ("the repo's default branch is missing or is not a short branch name, so "
                "a push to it could not be told")
    if branch.casefold() == "main" or branch.casefold() == default_branch.casefold():
        return "main and the default branch are never pushed to; push a branch"
    if not isinstance(old, str) or not isinstance(new, str):
        return "a SHA is not a string"
    if store._ZERO_SHA_RE.fullmatch(new):
        return "a push may not delete a branch"
    if (not _SHA_RE.fullmatch(old) or not _SHA_RE.fullmatch(new)
            or len(old) != len(new)):
        return "the SHAs are not two of 40, or two of 64, lowercase hex characters"
    return None


def _are_subjects(value: object) -> bool:
    return (isinstance(value, list) and len(value) <= PUSH_SUBJECTS_MAX
            and all(_is_text(s, PUSH_SUBJECT_MAX) for s in value))


def _are_paths(value: object) -> bool:
    # A binary file has no line counts, so its two are null.
    return (isinstance(value, list) and len(value) <= PUSH_PATHS_MAX
            and all(isinstance(p, dict)
                    and set(p) == {"path", "insertions", "deletions"}
                    and _is_text(p["path"], PUSH_PATH_MAX)
                    and all(p[k] is None or _is_count(p[k])
                            for k in ("insertions", "deletions")) for p in value))


def _push_detail_error(force: object, commits: object, subjects: object,
                       diffstat: object) -> str | None:
    """Why what a push says about its update cannot go on a card, or None. The shape
    alone: whether it is true, only the service that holds the objects can say."""
    if type(force) is not bool:
        return "force is not true or false"
    if not _is_count(commits):
        return "the commit count is not a whole number"
    if not _are_subjects(subjects):
        return (f"the subjects are not a list of at most {PUSH_SUBJECTS_MAX} strings of "
                f"at most {PUSH_SUBJECT_MAX} characters")
    if (not isinstance(diffstat, dict)
            or set(diffstat) != {"files", "insertions", "deletions", "paths"}
            or not all(_is_count(diffstat[k])
                       for k in ("files", "insertions", "deletions"))):
        return ("the diffstat is not an object of files, insertions and deletions, each "
                "a whole number, and paths")
    if not _are_paths(diffstat["paths"]):
        return (f"the diffstat's paths are not a list of at most {PUSH_PATHS_MAX} "
                f"objects of path, insertions and deletions, a path at most "
                f"{PUSH_PATH_MAX} characters")
    return None


def _sent_words(updates: object, force: object) -> str:
    """What a refused push asked for, for its reason to open with: ``store._update_words``
    when the update can be read, and otherwise its first update's fields as sent."""
    if not isinstance(updates, list) or not updates or not isinstance(updates[0], dict):
        return "a push with no readable ref update"
    ref, old, new = (updates[0].get(k) for k in ("ref", "old", "new"))
    if (_is_text(ref, PUSH_REF_MAX) and _is_branch(ref)
            and all(isinstance(s, str) and _SHA_RE.fullmatch(s) for s in (old, new))
            and type(force) is bool):
        words = store._update_words(ref, old, new, force)
    else:
        words = f"{_shown(ref)} {_shown(old)}..{_shown(new)} (force: {_shown(force)})"
    more = len(updates) - 1
    return words + (f" and {more} more" if more else "")


#: One row of ``push_approvals``, a waiting card or an allow a push rule gave.
_PUSH_INSERT = (
    "INSERT INTO push_approvals(id, ts, repo, client, client_class, ref, old_sha, "
    "new_sha, force, default_branch, commits, subjects, files, insertions, deletions, "
    "paths, status, resolved_at, result_token) VALUES (:id, :ts, :repo, :client, "
    ":client_class, :ref, :old_sha, :new_sha, :force, :default_branch, :commits, "
    ":subjects, :files, :insertions, :deletions, :paths, :status, :resolved_at, "
    ":result_token)")


def _allow_by_push_rule(push: dict, words: str, where: dict) -> PushAnswer | None:
    """Allow ``push``, its row's columns, if it creates a task branch and a push rule
    covers it. None when it does not. ``words`` opens the reason, and ``where`` is the
    rest of the audit row.

    The rule is read and the allow recorded, its audit row included, in one write
    transaction, so a revoke that commits first stops this push, and one that commits
    later stops the next. No hold slot is drawn: nothing waits."""
    if not policy._is_new_task_branch(push["ref"], push["old_sha"], push["force"]):
        return None
    with store._connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rule_id = policy._push_rule(conn, push["repo"], push["client_class"])
        if rule_id is None:
            conn.rollback()
            return None
        push_id, token, now = uuid.uuid4().hex, store._new_resume_token(), time.time()
        conn.execute(_PUSH_INSERT, {**push, "id": push_id, "ts": now,
                                    "status": "allowed", "resolved_at": now,
                                    "result_token": token})
        reason = (f"{words}: allowed by push rule {rule_id} (new task branch of "
                  f"{push['repo']} for {push['client_class']})")
        store._audit("allow", conn=conn, **where, approval_id=push_id, reason=reason)
        conn.commit()
    return PushAnswer("allow", reason, None, push_id, token)


def _push_outcome(row) -> tuple[str, str, str | None]:
    """A push's decision, reason and refusal, from its card's row after the wait."""
    if row["status"] == "allowed":
        return "allow", "human approval (this push only)", None
    if row["status"] == "denied":
        return "deny", "human rejection (this push only)", "policy"
    return "deny", "no decision within hold timeout — default-deny", "unanswered"


def _authorize_push(client: object, repo: object, updates: object,
                    default_branch: object, force: object, commits: object,
                    subjects: object, diffstat: object) -> PushAnswer:
    """Decide one git push: ``client`` the peer address the git service saw, ``repo`` as
    its URL path named it, ``updates`` the ref updates asked for, and the rest what the
    service read from the objects it received. Every answer is audited, with the repo,
    under a reason that opens with the update.

    Refused at once with no card, each an audited deny: a lone surrogate anywhere, no
    client at all, a repo ``policy._normalize_repo`` refuses, everything ``_push_error``
    names, whatever any other field claims, and a field ``_push_detail_error`` cannot
    read. The fields are typed ``object`` so that a wrongly typed one is that audited
    deny, not a 422 with no row.

    A new task branch that a push rule covers is allowed with no card
    (``_allow_by_push_rule``). Everything else is HELD: no fetch rule or lease answers a
    push. So an address in no class gets a card, unlike a fetch's: allow-once needs no
    class. The same push asked again while its card is pending is refused, naming it
    (``_reserve_hold``)."""
    peer = client if isinstance(client, str) else None
    client_class = policy._client_class(peer)
    bad_text = _any_unencodable(client, repo, updates, default_branch, force, commits,
                                subjects, diffstat)
    normal, why_not = policy._normalize_repo(repo)
    where = dict(stage="git-push", host=policy.REPO_HOST,
                 repo=normal or (repo if isinstance(repo, str) else None), client=peer,
                 client_class=client_class)
    words = _sent_words(updates, force)

    def refused(why: str, refusal: str = "policy",
                approval_id: str | None = None) -> PushAnswer:
        reason = f"{words}: {why}"
        store._audit("deny", **where, approval_id=approval_id, reason=reason)
        return PushAnswer("deny", reason, refusal, approval_id)

    if bad_text:
        return refused(store.UNENCODABLE)
    if store._no_client(client):
        return refused(store.NO_CLIENT)
    if not _is_text(client, PUSH_CLIENT_MAX):
        return refused(f"the client is not a string of at most {PUSH_CLIENT_MAX} "
                       f"characters")
    error = (why_not or _push_error(updates, default_branch)
             or _push_detail_error(force, commits, subjects, diffstat))
    if error is not None:
        return refused(error)
    [update] = updates
    ref, old, new = update["ref"], update["old"], update["new"]
    push = {"repo": normal, "client": peer, "client_class": client_class, "ref": ref,
            "old_sha": old, "new_sha": new, "force": force,
            "default_branch": default_branch, "commits": commits,
            "subjects": json.dumps(subjects), "files": diffstat["files"],
            "insertions": diffstat["insertions"], "deletions": diffstat["deletions"],
            "paths": json.dumps(diffstat["paths"])}

    ruled = _allow_by_push_rule(push, words, where)
    if ruled is not None:
        return ruled

    slot = _reserve_hold(uuid.uuid4().hex, threading.Event(), peer, normal,
                         kind="push", update=f"{ref} {old} {new}")
    if slot.duplicate_of is not None:
        return refused(slot.refused, approval_id=slot.duplicate_of)
    if slot.refused is not None:
        return refused(slot.refused, slot.refusal)
    approval_id, event = slot.approval_id, slot.event
    # Reserved from here, and the `finally` gives it back, as in ``_authorize_repo``.
    settled = False
    try:
        with store._connect() as conn:
            conn.execute(_PUSH_INSERT, {**push, "id": approval_id, "ts": time.time(),
                                        "status": "pending", "resolved_at": None,
                                        "result_token": None})
            store._audit("hold", conn=conn, **where, approval_id=approval_id,
                         reason=f"{words}: held for approval")
            conn.commit()
        # As ``_authorize_repo`` waits: exactly one of this expiry and ``resolve``
        # flips the row out of 'pending', and the row is the outcome.
        event.wait(max(0.0, slot.deadline - time.monotonic()))
        with store._connect() as conn:
            expired = conn.execute(
                "UPDATE push_approvals SET status='expired', resolved_at=? "
                "WHERE id=? AND status='pending'", (time.time(), approval_id)).rowcount
            row = conn.execute(
                "SELECT status, resolved_by, result_token FROM push_approvals "
                "WHERE id=?", (approval_id,)).fetchone()
            final, why, refusal = _push_outcome(row)
            reason = f"{words}: {why}"
            store._audit(final, conn=conn, **where, actor=row["resolved_by"],
                         approval_id=approval_id, reason=reason)
            conn.commit()
        if expired:
            _close_group(approval_id)
        settled = True
    finally:
        # Nothing joins a push, so this waiter is always its card's last.
        _release_hold(approval_id)
        if not settled:
            _retire_abandoned_card("push_approvals", approval_id, words, **where)
    return PushAnswer(final, reason, refusal, approval_id, row["result_token"])


def _stored_list(stored: bytes, well_formed: Callable[[object], bool]) -> list | None:
    """A push row's stored list, or None unless it reads back as one the intake takes:
    ``well_formed`` and no lone surrogate. Any list that parses is too weak a test: an
    escaped surrogate fails ``GET /approvals``, and a NaN fails the page's parser on
    the stream."""
    value = policy._parse_stored(stored)
    return value if well_formed(value) and not _any_unencodable(value) else None


def _left_out(total: int, shown: list | None) -> int | None:
    return None if shown is None else max(0, total - len(shown))


def _list_push_holds() -> list[dict]:
    """Pending push cards, oldest first: the fourth builder behind the one queue.

    ``subjects_left`` and ``paths_left`` count what the sender cut from each list, so
    the card can say what it does not show. A list that cannot be read back
    (``_stored_list``) is None, and so is its count: never an empty list, which would
    say there is nothing to show. ``requests`` is always 1, as nothing joins a
    push. What ``resolve`` takes is ``api_approvals.PUSH_ACTIONS``, which grants nothing
    that outlives the push, so there is no pattern, class or lease to offer."""
    with store._connect() as conn:
        # As BLOBs: TEXT that is not UTF-8 raises at the fetch, before any row is read.
        rows = conn.execute(
            "SELECT id, ts, repo, client, client_class, ref, old_sha, new_sha, force, "
            "default_branch, commits, CAST(subjects AS BLOB) AS subjects, files, "
            "insertions, deletions, CAST(paths AS BLOB) AS paths "
            "FROM push_approvals WHERE status='pending' ORDER BY ts").fetchall()
    cards = []
    for row in rows:
        card = dict(row, kind="push", requests=1, force=bool(row["force"]),
                    branch=row["ref"][len(_HEADS):],
                    new_branch=store._ZERO_SHA_RE.fullmatch(row["old_sha"]) is not None,
                    subjects=_stored_list(row["subjects"], _are_subjects),
                    paths=_stored_list(row["paths"], _are_paths))
        card["subjects_left"] = _left_out(card["commits"], card["subjects"])
        card["paths_left"] = _left_out(card["files"], card["paths"])
        cards.append(card)
    return cards


# ── tool asks — the same three states, and almost none of the same machinery ──
#
# A tool ask is registered and answered IMMEDIATELY: the gateway takes an id back at
# once and hands the agent a pending result to come back with (DESIGN.md, "An `ask`
# answers immediately"). Everything the registry above exists for follows from a
# blocked worker — the Event, the waiter counts, the WAITER caps — so none of it
# applies, and the tool side is DURABLE STATE ONLY: the row is the ask.
#
# Two things carry over, the two that were never about workers: the CARD caps,
# because an agent opening asks with slightly varied payloads floods a human exactly
# as a retry storm does; and the saturation account, unsplit, so an operator reads
# one banner.

# The window a tool ask waits for a human. Not ``HOLD_TIMEOUT``, which is bounded by
# what a blocked agent and a proxy will sit through: nothing waits on an ask, so this
# can be a human interval — an hour, not two minutes. An env var like the other
# bounds (control-plane/DESIGN.md, "Hold bounds are fail-closed").
TOOL_HOLD_TIMEOUT = env_numbers.seconds(
    "CONTROL_TOOL_HOLD_TIMEOUT", "3600",
    "How long a tool ask waits for a human before it expires.")
# The window an APPROVED ask waits for the gateway to claim it, counted from
# ``resolved_at``. Its own number: reusing the one above would give an ask answered a
# second before its deadline a one-second claim window.
#
# Without it an unbounded grant is a standing authorization, redeemable a week later
# by a session the operator has forgotten. Shorter than the ask window: a human
# deciding is slow, and a gateway that already has its answer is not. Read by the
# grant parser, not as the bounds beside it are: a large value widens, so its ceiling
# is a grant's.
TOOL_GRANT_TIMEOUT = policy._grant_seconds("CONTROL_TOOL_GRANT_TIMEOUT", "900")
# The card caps, tool-side. Their own numbers, since tool asks share no pool with the
# blocking holds (egress, repo and push), and a queue of asks costs no workers.
#
# The global one is also a query's LIMIT (``_list_withdrawn``), hence its ceiling.
MAX_TOOL_PENDING = env_numbers.count(
    "CONTROL_MAX_TOOL_PENDING", "12",
    "How many tool asks of all clients may wait at once; 0 refuses every ask.",
    low=0, high=env_numbers.SQLITE_INT_MAX)
MAX_TOOL_PENDING_PER_CLIENT = env_numbers.count(
    "CONTROL_MAX_TOOL_PENDING_PER_CLIENT", "4",
    "How many tool asks one client may have waiting; 0 turns this cap off.", low=0)
# How long an ask the agent withdrew while pending still counts against its client's
# cap (DESIGN.md, "Retry pressure is contained by the caps"). 0 turns it off, inf
# makes it count for good, and it does nothing while the per-client cap is off.
TOOL_WITHDRAW_COOLDOWN = env_numbers.seconds(
    "CONTROL_TOOL_WITHDRAW_COOLDOWN", "60",
    "How long a withdrawn tool ask still counts against its client's cap; 0 turns "
    "this off.", zero_ok=True, inf_ok=True)
# How long an approved tool card waits on the operator's page for its call's outcome
# before it says the result will be in the record and goes (``_list_granted``). An env
# var like the bounds above, and not read by ``policy._grant_seconds``: it grants
# nothing, so a large value only keeps a card up longer.
TOOL_OUTCOME_WAIT = env_numbers.seconds(
    "CONTROL_TOOL_OUTCOME_WAIT", "120",
    "How long an approved card waits for its call's outcome before it goes.")
# Ceiling on a payload this will store. REFUSED over it, not truncated as
# ``store.DRAIN_MAX_FIELD`` truncates a URL: a truncated payload is shown to a human
# as the thing they are approving, and the hidden tail is where anything worth hiding
# would go.
TOOL_ARGS_MAX = 8192
# How long an ask whose call runs first may wait for the gateway's report of the held
# result (``api_tool.tool_result``) before it expires with no card. Counted from the
# ask's ``ts``. It must outlast the gateway's call timeout plus two control-plane
# answers (the decision, then the report), or a slow call that did run has its report
# refused; tests/test_topology.py holds it above compose's values. An env var like the
# bounds above: too short fails closed, a result discarded and nothing released.
TOOL_PREPARE_TIMEOUT = env_numbers.seconds(
    "CONTROL_TOOL_PREPARE_TIMEOUT", "120",
    "How long a call run before its card may take to report its result.")
# The most of a held result's text a card shows, in characters. The gateway cuts first,
# at its own limit; this one is the store's, since the view is a third party's text
# held in the crown-jewel store until the ask closes. A display bound, not a hold
# bound: the hash and size always describe the whole result.
TOOL_VIEW_MAX = 4096


def _canonical_args(args: object) -> str:
    """The one serialization of a payload: what gets stored, what gets hashed, and
    what the human is shown.

    ONE form for all three, so the string in the record is byte-for-byte the string
    the digest covers, and an approval cannot be bound to something other than what
    was read.

    Key order is normalized. That is not the reordering control-plane-ui/DESIGN.md
    forbids, which is a view differing from the real payload: here the normalized form
    IS the payload of record."""
    return json.dumps(args, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _args_digest(server: str, tool: str, args_json: str) -> str:
    """What binds a grant to a payload, and what an identical retry joins on.

    Over the canonical form, so key order cannot make one ask look like two: a model
    that reformulates ``{"a":1,"b":2}`` as ``{"b":2,"a":1}`` is asking the same
    question and should attach to the pending card rather than raise a second one.
    Any difference in a VALUE lands on a different digest, which is the half that
    matters — an approval a human gave for one set of arguments must never execute
    another.

    The server and tool are inside the hash rather than beside it, so a payload
    approved for one tool cannot be replayed against another."""
    return hashlib.sha256(
        f"{server}\x00{tool}\x00{args_json}".encode()).hexdigest()


#: What the caller of a tool-ask write below passes to record it: the write is here, the
#: audit row's wording in the caller. Called with the write's open connection and what it
#: wrote, before the commit, so both land or neither does (``store._audit``). Called only
#: when the write took effect, but for a joined ask and ``_mark_refused``, whose rows are
#: owed either way. Every caller in this component passes one; where it is optional,
#: that is for a test of the write alone, and nothing is audited.
Recorder = Callable[[sqlite3.Connection, Any], None]


class ToolAsk(NamedTuple):
    """Outcome of registering an ask. Either ``refused`` is set, or ``approval_id`` and
    ``resume_token`` both are; ``joined`` means an identical ask was already pending
    and this attached to it rather than raising a second card. ``run_first`` means the
    ask's call runs, or ran, before its card: a new ask registered to run first, or a
    joined one that was.

    Two handles on one ask, for two parties: ``approval_id`` is the operator's, and
    never leaves the control plane; ``resume_token`` is the agent's, and is the only
    one claim and withdraw accept (``_ask_by_token``).

    ``cap`` is ``"global"`` or ``"client"`` only on a capacity refusal that waiting
    can clear (``_refuse_tool``); every other refusal leaves it None."""
    approval_id: str | None
    joined: bool
    refused: str | None
    deadline: float
    resume_token: str | None = None
    run_first: bool = False
    cap: str | None = None

    @property
    def runs_now(self) -> bool:
        """Whether this ask's call is to be made now: run first, and not a join, whose
        call the ask it joined has made."""
        return self.run_first and not self.joined


def _expire_tool_asks() -> int:
    """Retire every ask whose window has run out. Returns how many.

    THREE windows, because an ask can wait three times. A `preparing` row waits for the
    gateway's report of the result it holds, and falls due ``TOOL_PREPARE_TIMEOUT``
    after it was raised; a `pending` row waits for a human and falls due at its
    ``deadline``; an `allowed` row nobody has claimed waits for a GATEWAY, and falls
    due ``TOOL_GRANT_TIMEOUT`` after the human answered. Each closing write clears the
    held result's view, keeping its hash and size.

    LAZY, and called wherever an ask is read: nothing blocks on a tool ask, so there
    is no waiter whose timeout could enforce the window, and a row can simply be read
    as expired. That keeps the state honest at every point anyone can observe it.

    A CLAIMED row is never touched, whatever its age: `spent` says the call happened,
    `expired` says it never will, and a duplicate resumption depends on the difference.
    An expired ask is likewise distinct from a denied one — only one means a human
    decided.

    ``resolved_at`` is written only by the pending branch. On a grant it is the
    human's decision time, which the cutoff is measured FROM.

    Reads before it writes: the SSE tick re-reads the queue once a second, and an
    unconditional UPDATE would take a write lock on the crown-jewel store every time,
    where a lock contended at the wrong moment becomes a fail-closed deny. The check
    makes the common case a WAL read. A row falling due between the two statements is
    expired on the next read instead.

    Every retired row gets an AUDIT ROW, as the egress expiry does through its
    released waiter, in the transaction that retires it. Retired row by row with the
    same conditional predicate, so the row audited is exactly the row this call
    changed."""
    now = time.time()
    grant_cutoff = now - TOOL_GRANT_TIMEOUT
    prepare_cutoff = now - TOOL_PREPARE_TIMEOUT
    with store._connect() as conn:
        # One probe for every window, so the nothing-to-do case stays a single read.
        due = conn.execute(
            "SELECT id, server, tool, client, status, result_sha256, result_bytes "
            "FROM tool_approvals "
            "WHERE (status='pending' AND deadline <= ?) "
            "OR (status='preparing' AND ts <= ?) "
            "OR (status='allowed' AND claimed_at IS NULL "
            "    AND resolved_at IS NOT NULL AND resolved_at <= ?)",
            (now, prepare_cutoff, grant_cutoff)).fetchall()
        if not due:
            return 0
        retired = 0
        for row in due:
            if row["status"] == "pending":
                changed = conn.execute(
                    "UPDATE tool_approvals SET status='expired', resolved_at=?, "
                    "result_view=NULL "
                    "WHERE id=? AND status='pending' AND deadline <= ?",
                    (now, row["id"], now)).rowcount
                why = (f"no decision within the tool hold window "
                       f"({policy._short_duration(TOOL_HOLD_TIMEOUT)}) — default-deny; "
                       f"{row['tool']} on {row['server']} will not run"
                       + ("; the result of the call it ran first is not released"
                          if row["result_sha256"] is not None else ""))
            elif row["status"] == "preparing":
                changed = conn.execute(
                    "UPDATE tool_approvals SET status='expired', resolved_at=? "
                    "WHERE id=? AND status='preparing' AND ts <= ?",
                    (now, row["id"], prepare_cutoff)).rowcount
                why = (f"the call to {row['tool']} on {row['server']} was to run "
                       f"first, and the gateway reported no held result within "
                       f"{policy._short_duration(TOOL_PREPARE_TIMEOUT)}; no card was "
                       f"raised, and nothing will be released")
            else:
                # Separate statement rather than one OR'd UPDATE, because the SET
                # clauses differ: see the ``resolved_at`` paragraph above.
                changed = conn.execute(
                    "UPDATE tool_approvals SET status='expired', result_view=NULL "
                    "WHERE id=? AND status='allowed' AND claimed_at IS NULL "
                    "AND resolved_at IS NOT NULL AND resolved_at <= ?",
                    (row["id"], grant_cutoff)).rowcount
                why = (f"approved but never resumed within "
                       f"{policy._short_duration(TOOL_GRANT_TIMEOUT)} — grant lapsed; "
                       f"{row['tool']} on {row['server']} will not run")
            if changed:
                retired += 1
                store._audit("deny", conn=conn, stage="tool-ask", client=row["client"],
                             client_class=policy._client_class(row["client"]),
                             server=row["server"], tool=row["tool"],
                             approval_id=row["id"], result_bytes=row["result_bytes"],
                             result_sha256=row["result_sha256"], reason=why)
        conn.commit()
    return retired


def _register_tool_ask(server: str, tool: str, args: object,
                       client: str | None = None,
                       schema_digest: str | None = None,
                       sandbox: str | None = None,
                       run_first: bool = False,
                       record: Recorder | None = None) -> ToolAsk:
    """Raise a card for a tool call, or attach to the identical one already pending.

    With ``run_first`` a new ask is `preparing` rather than pending: its call is made
    before the card, and the card appears only once the gateway reports the result it
    holds (``_held_result``). An identical call joins a `preparing` ask as it joins a
    pending one, runs nothing, and is told whether the ask it joined ran first, which
    is that ask's own state, not this call's rule.

    ``schema_digest`` is the digest of the tool's arguments the gateway served, which
    a pin from this card is bound to. It is in the join key, so a card raised under one
    schema does not absorb a retry made under another: pinning from it would bind the
    pin to the schema the retry was not made under.

    ``sandbox`` is the id the calling sandbox sent, already checked against
    ``policy.SANDBOX_RE`` by the caller, or None. It is in the join key too, so two
    sandboxes behind one address (one replacing another) raise two cards: each card names the
    sandbox it came from.

    Under ``_LOCK`` for the same reason as ``_reserve_hold``: otherwise two concurrent
    asks both pass a cap with one slot left, or both open a card for one payload. A
    process lock is enough because this is a single process by construction.

    Order is size, then join, then caps — the join goes before the caps because a
    joiner here costs nothing (no card, no row, no attention), so it must not be
    refused for capacity it does not consume.

    ``record`` gets the ``ToolAsk`` returned, for a new ask and a joined one alike; a
    refusal is the caller's to audit."""
    args_json = _canonical_args(args)
    if len(args_json) > TOOL_ARGS_MAX:
        # Not a cap rejection: nothing was contended for, and reporting it in the
        # saturation banner would tell an operator that governance is under pressure
        # when one caller sent something oversized.
        return ToolAsk(None, False,
                       f"tool arguments are {len(args_json)} characters; the ceiling is "
                       f"{TOOL_ARGS_MAX} — an ask a human cannot be shown in full is "
                       f"refused rather than shown in part", 0.0)
    if store._unencodable(args_json):
        # Refused, not escaped: see control-plane/DESIGN.md, "A lone surrogate is
        # refused where it is decided on". Not a cap rejection, for the reason above.
        return ToolAsk(None, False, "tool arguments hold a lone surrogate, which has "
                                    "no UTF-8 form", 0.0)
    _expire_tool_asks()
    digest = _args_digest(server, tool, args_json)
    now = time.time()
    with _LOCK, store._connect() as conn:
        # `preparing` counts as pending throughout: it is joined, and it is a card the
        # caps must leave room for, since it becomes one.
        pending = conn.execute(
            "SELECT id, client, deadline, args_digest, schema_digest, resume_token, "
            "sandbox, status, result_sha256 FROM tool_approvals "
            "WHERE status IN ('pending', 'preparing') ORDER BY ts").fetchall()
        # The client is in the join key for the reason it is in ``_group_key``: a card
        # names one caller, and answering one sandbox's question must not silently
        # answer another's.
        for row in pending:
            if (row["client"] == client and row["args_digest"] == digest
                    and row["schema_digest"] == schema_digest
                    and row["sandbox"] == sandbox):
                # The pending row's OWN token, so every agent sharing an ask holds
                # one handle on it.
                ask = ToolAsk(row["id"], True, None, row["deadline"],
                              row["resume_token"],
                              row["status"] == "preparing"
                              or row["result_sha256"] is not None)
                if record is not None:
                    record(conn, ask)
                    conn.commit()
                return ask

        if len(pending) >= MAX_TOOL_PENDING:
            return _refuse_tool(server, tool, "global tool asks", MAX_TOOL_PENDING)
        if MAX_TOOL_PENDING_PER_CLIENT > 0:
            # Withdrawn WHILE PENDING only (``resolved_by`` NULL): an approved ask
            # withdrawn later already cost a human decision, which paces it.
            # ``resolved_at`` on such a row is the moment of the withdrawal.
            cooling = []
            if TOOL_WITHDRAW_COOLDOWN > 0:
                cooling = [r["resolved_at"] for r in conn.execute(
                    "SELECT resolved_at FROM tool_approvals WHERE client IS ? "
                    "AND status='withdrawn' AND resolved_by IS NULL "
                    "AND resolved_at > ? ORDER BY resolved_at",
                    (client, now - TOOL_WITHDRAW_COOLDOWN))]
            if (sum(1 for r in pending if r["client"] == client) + len(cooling)
                    >= MAX_TOOL_PENDING_PER_CLIENT):
                detail = ""
                clearable = True
                if cooling:
                    # Not finite when the cooldown is set to inf: then it never does.
                    frees = cooling[0] + TOOL_WITHDRAW_COOLDOWN - now
                    clearable = (math.isfinite(frees)
                                 or len(cooling) < MAX_TOOL_PENDING_PER_CLIENT)
                    detail = (f"; {len(cooling)} of them withdrawn "
                              + (f"in the last {TOOL_WITHDRAW_COOLDOWN:g}s, and the "
                                 f"oldest stops counting in {math.ceil(frees)}s"
                                 if math.isfinite(frees) else
                                 "while pending, and the oldest stops counting never"))
                return _refuse_tool(server, tool, f"client {client} tool asks",
                                    MAX_TOOL_PENDING_PER_CLIENT, detail,
                                    clearable=clearable)

        approval_id = uuid.uuid4().hex
        # Minted apart from the id, never derived from it, so knowing one says
        # nothing about the other.
        resume_token = store._new_resume_token()
        deadline = now + TOOL_HOLD_TIMEOUT
        conn.execute(
            "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
            "args_digest, client, status, deadline, schema_digest, resume_token, "
            "sandbox) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (approval_id, now, server, tool, args_json, digest, client,
             "preparing" if run_first else "pending", deadline,
             schema_digest, resume_token, sandbox))
        ask = ToolAsk(approval_id, False, None, deadline, resume_token, run_first)
        if record is not None:
            record(conn, ask)
        conn.commit()
        return ask


def _refuse_tool(server: str, tool: str, scope: str, limit: int, detail: str = "",
                 clearable: bool = True) -> ToolAsk:
    """Record an over-cap tool ask in the ONE saturation account and refuse it.
    Caller holds ``_LOCK``.

    One account for every surface, so an operator reads one banner. ``last_host`` is
    the banner's subject whatever the surface: a host, a repo, or here the tool on its
    server. ``detail`` reaches the refusal only, since it may be relative to now and
    the account outlives the moment.

    ``cap`` names the scope only when waiting can clear the refusal: a global cap at
    0 or below refuses every ask by configuration, and an unclearable per-client
    refusal (withdrawn asks alone filling the cap under an infinite cooldown) never
    drains either."""
    _SATURATION["count"] = int(_SATURATION["count"]) + 1  # type: ignore[arg-type]
    _SATURATION["last_ts"] = time.time()
    _SATURATION["last_scope"] = scope
    _SATURATION["last_host"] = f"{tool} on {server}"
    where = f"{scope}, {limit} at once"
    if limit <= 0:
        cap = None
        where = f"{where}; refuses every ask"
    elif clearable:
        cap = "global" if scope == "global tool asks" else "client"
    else:
        cap = None
    return ToolAsk(None, False,
                   f"tool ask capacity exceeded ({where}{detail}) — fail-closed",
                   0.0, cap=cap)


# What either ask lookup returns, and every write hands its caller or its ``Recorder``
# of the row it changed. Of the sandbox id only whether there is one, which a timed pin
# needs (``api_approvals._allow_pinned``), so the id is in no dict built from these. Of a
# held result its size and hash, never its view: what they return reaches audit rows and
# the gateway's answers, and the view is for the card alone.
_ASK_COLUMNS = ("id, ts, server, tool, args_json, client, status, deadline, "
                "resolved_at, claimed_at, schema_digest, "
                "sandbox IS NOT NULL AS has_sandbox, result_bytes, result_sha256")


def _get_tool_ask(approval_id: str) -> dict | None:
    """One ask by id, expiry applied first. None if there is no such ask. The
    operator's lookup: the agent's is ``_ask_by_token``.

    ONE at a time, and there is deliberately no listing counterpart for the agent:
    the gateway's agent-facing listener is on a network every tier shares, so a roster
    would leak approvals the caller never raised — and past the leak it hands the
    agent a read on the operator's queue (DESIGN.md, "One id at a time")."""
    _expire_tool_asks()
    with store._connect() as conn:
        row = conn.execute(
            f"SELECT {_ASK_COLUMNS} FROM tool_approvals WHERE id=?",  # noqa: S608
            (approval_id,)).fetchone()
    return dict(row) if row is not None else None


def _ask_by_token(resume_token: str) -> dict | None:
    """One ask by the agent's resume token, expiry applied first; None if no ask has
    it. The lookup that resolves what an agent presents: claim and withdraw act on the
    ask it returns, by that ask's id. ``_get_tool_ask`` is the operator's lookup, and
    the agent path calls it only to tell a refusal apart (``api_tool._own_ask``).

    Returns the same columns as ``_get_tool_ask``, so the token stays out of every
    dict built from either, and so out of every answer and audit row built from one."""
    _expire_tool_asks()
    with store._connect() as conn:
        row = conn.execute(
            f"SELECT {_ASK_COLUMNS} FROM tool_approvals "  # noqa: S608
            "WHERE resume_token=?", (resume_token,)).fetchone()
    return dict(row) if row is not None else None


def _grant_lapsed(approval_id: str) -> bool:
    """True if this ask was approved and then expired unclaimed: a lapsed grant, not
    an unanswered question. Both keep ``status='expired'``; ``resolved_by`` tells them
    apart, because only a human resolve writes it (``_resolve_tool_ask``,
    ``_resolve_tool_ask_pinned``) and the pending branch of ``_expire_tool_asks``
    leaves it NULL.

    A bool, never the column: ``resolved_by`` is the operator's provenance, and the
    answer this feeds goes to the agent."""
    with store._connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM tool_approvals "
            "WHERE id=? AND status='expired' AND resolved_by IS NOT NULL",
            (approval_id,)).fetchone()
    return row is not None


def _resolve_tool_ask(approval_id: str, decision: str, actor: str,
                      record: Recorder | None = None) -> dict | None:
    """Record the human's answer. Returns the answered ask, or None if the ask was not
    pending — already decided, expired, or never existed.

    Conditional on ``status='pending'`` inside the UPDATE rather than checked first,
    so two clicks on one card cannot both land: the second changes no row and reads
    back as the non-transition it was. ``RETURNING`` hands back the row this call
    answered, with its new status and the facts its audit row needs (size and hash of
    a held result, unchanged by the UPDATE)."""
    if decision not in ("allowed", "denied"):
        return None
    with store._connect() as conn:
        row = conn.execute(
            "UPDATE tool_approvals SET status=?, resolved_at=?, "  # noqa: S608
            "resolved_by=?, result_view=NULL WHERE id=? AND status='pending' "
            f"RETURNING {_ASK_COLUMNS}",
            (decision, time.time(), actor, approval_id)).fetchone()
        ask = dict(row) if row is not None else None
        if ask is not None and record is not None:
            record(conn, ask)
        conn.commit()
    return ask


class PinnedAnswer(NamedTuple):
    """Outcome of allowing an ask and pinning it. ``status`` is None when nothing was
    written; then ``refused`` says why if the card is still pending and decidable, and
    is None if it is not pending at all.

    ``change`` is what the pin write did: "created", "extended" (a timed pin with the
    same values now lasts longer, or for good), "rebound" (the pin in place was made
    under other arguments of the tool, and now answers under this card's), or None
    when the pin in place already reached as far. ``expires_at`` is the pin's deadline
    as stored after the write, None for a permanent pin, and ``replaced`` the deadline
    an extension or a rebind moved.

    ``sandbox`` is the id the pin answers after the write, None for a permanent pin,
    which answers every sandbox. ``promoted`` says a timed pin of this card's sandbox
    became that permanent pin. ``revoked`` is the permanent pin a timed click deleted
    because it was made under other arguments of the tool, as its ``id`` and the
    ``approval_id`` of its card, or None. ``ask`` is the answered row when the answer
    landed, None otherwise."""
    status: str | None
    refused: str | None
    pin_id: int | None
    change: Literal["created", "extended", "rebound"] | None
    expires_at: float | None
    replaced: float | None
    sandbox: str | None = None
    promoted: bool = False
    revoked: dict | None = None
    ask: dict | None = None


def _rebind_refusal(conn, pin, ask, revoke: bool = False) -> str | None:
    """Why the card ``ask`` cannot rebind ``pin``, a live pin it meets that was made
    under another digest, or with ``revoke`` cannot delete it; None if it can.

    A card raised before the one the pin was last bound from is refused, so a stale
    card cannot bind a pin back to the schema it moved from, nor delete a pin a newer
    card bound. A bound card no longer in the store says nothing about order, and does
    not refuse."""
    bound = conn.execute("SELECT ts FROM tool_approvals WHERE id=?",
                         (pin["approval_id"],)).fetchone()
    if bound is None or ask["ts"] >= bound["ts"]:
        return None
    undo = ("revoke it as made under older arguments" if revoke
            else "bind it back to the arguments it was made under")
    return (f"pin {pin['id']} was pinned again from a card raised after this one, so "
            f"this card cannot {undo}; allow this call without a pin instead")


def _stale_pins(ask) -> list[dict]:
    """The live pins the pending ``ask`` meets that were made under another digest of
    the tool's arguments, so did not answer it. Only pins that answer the ask's
    sandbox: a permanent one, or a timed one of its own (``policy._pins_met``).

    Each is ``id``, ``fields``, ``sandbox_prefix`` (whose timed pin it is, None for a
    permanent pin) and ``refused``, why pinning those same fields from this card cannot
    rebind it (``_rebind_refusal``). A permanent pin also carries ``revoke_refused``,
    why a timed pin from this card cannot delete it; None on a timed pin, which no
    click deletes. Empty for an ask with no digest, which pins nothing, and for one
    whose arguments do not parse, which meet no pin."""
    if ask["schema_digest"] is None:
        return []
    args = policy._parse_stored(ask["args_json"])
    with store._connect() as conn:
        met = policy._pins_met(conn, ask["server"], ask["tool"], args, time.time(),
                               ask["sandbox"])
        return [{"id": pin["id"], "fields": sorted(policy._parse_pins(pin["pins_json"])),
                 "sandbox_prefix": pin["sandbox"][:policy.SANDBOX_PREFIX] or None,
                 "refused": _rebind_refusal(conn, pin, ask),
                 "revoke_refused": (None if pin["sandbox"]
                                    else _rebind_refusal(conn, pin, ask, revoke=True))}
                for pin in met if pin["schema_digest"] != ask["schema_digest"]]


def _resolve_tool_ask_pinned(approval_id: str, actor: str, pins_json: str,
                             lasts: float | None, record: Recorder) -> PinnedAnswer:
    """Allow the ask and write its pin in ONE transaction, or do neither. ``lasts`` is
    how many seconds the pin answers for, None for good. ``record`` gets the
    ``PinnedAnswer`` returned when the answer landed; its ``ask`` is the answered row
    returned by the UPDATE, so the caller audits from what this write resolved.

    The tool's rule is read inside that transaction, and the pin is refused unless it
    is `ask`. A rule moved or revoked while the card was pending would otherwise get a
    pin that decides nothing, and one that comes back with the next `ask` rule for the
    same tool. BEGIN IMMEDIATE takes the write lock before the read, so a revoke cannot
    land between the check and the insert; ``api_mcp.revoke_mcp_rule`` closes the other
    direction in its DELETE.

    A pin set has one permanent row, which answers every sandbox (``sandbox`` ''), and
    one timed row per sandbox (the UNIQUE on ``tool_pins``). A click reads the
    permanent row and its own sandbox's timed row, never another sandbox's: B's card
    neither extends, rebinds nor deletes A's timed pin.

    - A permanent click acts on the permanent row if there is one, by the rules below,
      and leaves its sandbox's timed row to lapse. With none, it PROMOTES its
      sandbox's timed row to permanent, so one row answers every sandbox, or creates
      one.
    - A timed click writes nothing over a permanent row made under this card's digest,
      which answers its sandbox already. Otherwise it acts on its sandbox's timed row,
      and DELETES a permanent row made under another digest, which answers no sandbox
      now: the operator's answer on the plan, so that nothing stays dormant. The
      deleted row comes back as ``revoked`` for the caller to audit.

    On the row it acts on, under the same digest a pin set already in place is only
    ever widened: no expiry beats any, and otherwise the later one wins. Under another
    digest it is REBOUND: the row takes this card's digest and this click's expiry, a
    new grant over a new schema whose length the operator chose now. A permanent click
    acts on a permanent row or promotes a timed one, and a timed click on a timed row,
    so a rebind never shortens a permanent pin. ``_rebind_refusal`` says which card may
    rebind or delete a row, and is checked on both before anything is written. A
    changed row names this card and this resolver, who decided how far it now reaches;
    the audit keeps each earlier grant.

    A timed click needs the card's sandbox id. ``api_approvals._allow_pinned`` refuses
    one without it first; past that, the NOT NULL on ``tool_pins.sandbox`` would."""
    now = time.time()
    expires_at = None if lasts is None else now + lasts
    with store._connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            ask = conn.execute(
                "SELECT ts, server, tool, schema_digest, sandbox FROM tool_approvals "
                "WHERE id=? AND status='pending'", (approval_id,)).fetchone()
            if ask is None:
                conn.rollback()
                return PinnedAnswer(None, None, None, None, None, None)
            rule = conn.execute(
                "SELECT action FROM tool_rules WHERE server=? AND tool=?",
                (ask["server"], ask["tool"])).fetchone()
            if rule is None or rule["action"] != "ask":
                conn.rollback()
                now_ruled = ("has no rule" if rule is None
                             else f"is ruled {rule['action']!r}")
                return PinnedAnswer(
                    None, f"{ask['tool']} on {ask['server']} {now_ruled} now, and a pin "
                          f"decides only under 'ask'; allow this call without a pin "
                          f"instead", None, None, None, None)
            # Expired pins are swept here, the only place the table grows, as leases
            # are on theirs. The sweep ends nothing (``policy._pins_met`` filters on
            # the deadline); it clears the way for a pin set that lapsed to be granted
            # again as a new pin.
            conn.execute("DELETE FROM tool_pins WHERE expires_at <= ?", (now,))

            def row(sandbox):
                return conn.execute(
                    "SELECT id, expires_at, approval_id, schema_digest, sandbox "
                    "FROM tool_pins WHERE server=? AND tool=? AND pins_json=? "
                    "AND sandbox=?",
                    (ask["server"], ask["tool"], pins_json, sandbox)).fetchone()
            shared = row("")
            own = row(ask["sandbox"]) if ask["sandbox"] else None
            digest = ask["schema_digest"]
            revoke = None
            if expires_at is None:
                existing = shared if shared is not None else own
            elif shared is not None and shared["schema_digest"] == digest:
                existing = shared
            else:
                existing, revoke = own, shared
            rebind = existing is not None and existing["schema_digest"] != digest
            refused = ((_rebind_refusal(conn, revoke, ask, revoke=True)
                        if revoke is not None else None)
                       or (_rebind_refusal(conn, existing, ask) if rebind else None))
            if refused:
                conn.rollback()
                return PinnedAnswer(None, refused, None, None, None, None)
            answered = conn.execute(
                "UPDATE tool_approvals SET status='allowed', "  # noqa: S608
                "resolved_at=?, resolved_by=?, result_view=NULL "
                f"WHERE id=? AND status='pending' RETURNING {_ASK_COLUMNS}",
                (now, actor, approval_id)).fetchone()
            if revoke is not None:
                conn.execute("DELETE FROM tool_pins WHERE id=?", (revoke["id"],))
            # What a written row answers: every sandbox for good, this card's for a
            # while.
            scope = "" if expires_at is None else ask["sandbox"]
            replaced = None
            if existing is None:
                pin_id = conn.execute(
                    "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                    "created_at, granted_by, expires_at, schema_digest, sandbox) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (ask["server"], ask["tool"], pins_json, approval_id, now, actor,
                     expires_at, digest, scope)).lastrowid
                change = "created"
            elif rebind:
                pin_id, replaced = existing["id"], existing["expires_at"]
                conn.execute(
                    "UPDATE tool_pins SET schema_digest=?, expires_at=?, sandbox=?, "
                    "approval_id=?, granted_by=? WHERE id=?",
                    (digest, expires_at, scope, approval_id, actor, pin_id))
                change = "rebound"
            elif existing["expires_at"] is not None and (
                    expires_at is None or expires_at > existing["expires_at"]):
                pin_id, replaced = existing["id"], existing["expires_at"]
                conn.execute(
                    "UPDATE tool_pins SET expires_at=?, sandbox=?, approval_id=?, "
                    "granted_by=? WHERE id=?",
                    (expires_at, scope, approval_id, actor, pin_id))
                change = "extended"
            else:
                pin_id, expires_at = existing["id"], existing["expires_at"]
                scope = existing["sandbox"]
                change = None
            answer = PinnedAnswer(
                "allowed", None, pin_id, change, expires_at, replaced,
                sandbox=scope or None,
                promoted=existing is not None and existing["sandbox"] != scope,
                revoked=(None if revoke is None
                         else {"id": revoke["id"],
                               "approval_id": revoke["approval_id"]}),
                ask=dict(answered))
            record(conn, answer)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    return answer


def _claim_tool_ask(approval_id: str, record: Recorder | None = None) -> dict | None:
    """Take single-use ownership of an APPROVED ask, for the gateway about to run it.
    Returns the ask if this caller now owns it, None if it is not claimable.

    The gateway executes on RESUMPTION rather than at the human's click, so an approved
    call never runs with nobody left to receive it — and an agent can resume twice. For
    a call run first the claim releases the held result instead, once, the same way.
    The claim is the conditional UPDATE below, so exactly one resumption performs the
    side effect; a second gets None and can be told the ask is spent.

    The grant window is in the UPDATE as well as in ``_expire_tool_asks``: expiry is
    lazy, so this predicate is what makes "a stale grant cannot be redeemed" a
    property of the write, not of having been read recently enough."""
    _expire_tool_asks()
    now = time.time()
    with store._connect() as conn:
        row = conn.execute(
            "UPDATE tool_approvals SET claimed_at=? "  # noqa: S608
            "WHERE id=? AND status='allowed' AND claimed_at IS NULL "
            "AND resolved_at IS NOT NULL AND resolved_at > ? "
            f"RETURNING {_ASK_COLUMNS}",
            (now, approval_id, now - TOOL_GRANT_TIMEOUT)).fetchone()
        ask = dict(row) if row is not None else None
        if ask is not None and record is not None:
            record(conn, ask)
        conn.commit()
    return ask


def _withdraw_tool_ask(approval_id: str,
                       record: Recorder | None = None) -> dict | None:
    """Retire an ask its own agent no longer wants. Returns the ask as it stood just
    before this call retired it, which ``record`` gets too, or None if it was not
    withdrawable.

    The row is read and retired under one write lock (BEGIN IMMEDIATE), so an approval
    or a held result's report lands before both or after both, and the status, size and
    hash returned are those of the row retired. ``UPDATE ... RETURNING`` cannot say
    this: it yields the row after the update, whose status is always `withdrawn`.

    Only ever REDUCES: a pending ask stops waiting on a human, a `preparing` one stops
    waiting for its result, so the gateway's report of it is refused, and an approved
    one nobody has claimed becomes unclaimable. Withdrawing the second is allowed because
    an agent declining capability it was granted is strictly safe, and the alternative
    is a grant that sits redeemable until ``TOOL_GRANT_TIMEOUT``.

    The grant predicate is ``_claim_tool_ask``'s, inside the UPDATE for the same
    reason, so a withdrawal and a claim racing for one approval cannot both land. The
    human's ``resolved_at`` and ``resolved_by`` are kept on an approved row: they record
    what was decided, and the audit row records that it was dropped."""
    _expire_tool_asks()
    now = time.time()
    withdrawable = ("id=? AND (status IN ('pending', 'preparing') "
                    "OR (status='allowed' AND claimed_at IS NULL "
                    "AND resolved_at IS NOT NULL AND resolved_at > ?))")
    ask = (approval_id, now - TOOL_GRANT_TIMEOUT)
    with store._connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        before = conn.execute(
            f"SELECT {_ASK_COLUMNS} FROM tool_approvals "  # noqa: S608
            f"WHERE {withdrawable}", ask).fetchone()
        if before is None:
            conn.rollback()
            return None
        conn.execute(
            "UPDATE tool_approvals SET status='withdrawn', "  # noqa: S608
            "resolved_at=COALESCE(resolved_at, ?), result_view=NULL "
            f"WHERE {withdrawable}", (now, *ask))
        if record is not None:
            record(conn, dict(before))
        conn.commit()
    return dict(before)


def _retire_tool_ask(approval_id: str, record: Recorder | None = None) -> bool:
    """Close a pending or `preparing` ask unanswered, because policy now denies the
    call it asks for or no longer lets it run first, or because its call ran first and
    the gateway holds no result of it. True if this call closed it.
    ``api_tool.tool_claim`` calls it once its own agent has been told the ask is
    final, and ``api_tool.tool_result`` in place of raising a card.

    `expired`, the status of an ask closed with nobody's answer, and ``resolved_by``
    stays NULL, so ``_grant_lapsed`` reads false. `withdrawn` would charge the
    withdraw cooldown and read as the agent's own act; `denied` would read as a
    human's refusal.

    Conditional on the status inside the UPDATE, as ``_resolve_tool_ask`` is, so a
    human answer landing first is kept and this changes nothing."""
    with store._connect() as conn:
        row = conn.execute(
            "UPDATE tool_approvals SET status='expired', resolved_at=?, "  # noqa: S608
            "result_view=NULL WHERE id=? AND status IN ('pending', 'preparing') "
            f"RETURNING {_ASK_COLUMNS}", (time.time(), approval_id)).fetchone()
        if row is not None and record is not None:
            record(conn, dict(row))
        conn.commit()
    return row is not None


def _held_result(approval_id: str, view: str, cut: bool, size: int,
                 sha256: str, record: Recorder) -> bool:
    """Make a `preparing` ask pending, with what the gateway reported of the result it
    holds: the card appears now, and never before. True if this call did it.

    ONE conditional UPDATE, on `preparing` and inside its window, so a second report,
    a report for a plain ask, and one for an ask withdrawn, retired or expired in the
    meantime all change nothing and leave any view and hash in place. ``view`` is
    already escaped and cut by the caller. Nothing here grants: only a human resolves
    what this makes pending."""
    now = time.time()
    with store._connect() as conn:
        row = conn.execute(
            "UPDATE tool_approvals SET status='pending', result_view=?, "  # noqa: S608
            "result_view_cut=?, result_bytes=?, result_sha256=? "
            "WHERE id=? AND status='preparing' AND ts > ? "
            f"RETURNING {_ASK_COLUMNS}",
            (view, 1 if cut else 0, size, sha256, approval_id,
             now - TOOL_PREPARE_TIMEOUT)).fetchone()
        if row is not None:
            record(conn, dict(row))
        conn.commit()
    return row is not None


def _mark_refused(approval_id: str, record: Recorder | None = None) -> None:
    """Record that a claim of this approved, unclaimed ask was refused by policy, so
    its agent was told the call will not run (``api_tool._refused_by_policy``). The
    first refusal's time is kept. Conditional on the ask still being approved and
    unclaimed, as the claim's own predicate is, so a claim that has landed since is
    not overwritten into a refusal on the operator's card. ``record`` is called then
    too, and always with None: the agent was refused whatever the ask has become."""
    with store._connect() as conn:
        conn.execute(
            "UPDATE tool_approvals SET refused_at=COALESCE(refused_at, ?) "
            "WHERE id=? AND status='allowed' AND claimed_at IS NULL",
            (time.time(), approval_id))
        if record is not None:
            record(conn, None)
        conn.commit()


def _list_tool_asks() -> list[dict]:
    """Pending asks, oldest first — the tool half of the operator's queue.

    A separate builder feeding one list (``_pending_payload``). No ``requests``,
    because a joiner adds no waiter. ``pin_options`` is the tool side's
    ``persist_options``: what a pin may be made of, derived here so the card offers
    exactly what ``resolve`` will accept (``policy._pin_candidates``), and the pins
    the call met under another digest (``_stale_pins``), which pinning their fields
    again rebinds.

    A `preparing` ask is not listed: its card appears once the result it ran first for
    is held. ``result`` is that held result as the card shows it (``view``, ``cut``,
    ``bytes``, ``sha256``), None on an ask whose call did not run first.

    ``sandbox_prefix`` is the first ``policy.SANDBOX_PREFIX`` characters of the id the
    ask came from, or None. Named for what it holds, so nothing mistakes it for the id
    itself. The whole id is read only to find the pins that answer its sandbox, and
    never reaches the operator's queue. ``timed_refused`` says why the card offers no
    timed pin, None when it does: ``api_approvals._allow_pinned`` refuses the same."""
    _expire_tool_asks()
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT id, ts, server, tool, args_json, client, deadline, schema_digest, "
            "sandbox, result_view, result_view_cut, result_bytes, result_sha256 "
            "FROM tool_approvals WHERE status='pending' ORDER BY ts").fetchall()
    cards = []
    for r in rows:
        card = dict(r)
        sandbox = card.pop("sandbox")
        # A BLOB, which only a store edited by hand or corrupted holds, comes back as
        # bytes, and one such card would fail the stream's json.dumps for every card.
        if isinstance(card["args_json"], bytes):
            card["args_json"] = card["args_json"].decode("utf-8", "backslashreplace")
        held = {key: card.pop(f"result_{key}")
                for key in ("view", "view_cut", "bytes", "sha256")}
        cards.append(dict(
            card, kind="tool",
            result=None if held["sha256"] is None else {
                "view": held["view"] or "", "cut": held["view_cut"] == 1,
                "bytes": held["bytes"], "sha256": held["sha256"]},
            sandbox_prefix=sandbox[:policy.SANDBOX_PREFIX] if sandbox else None,
            pin_options={**policy._pin_candidates(r["args_json"], r["schema_digest"]),
                         "stale": _stale_pins(r),
                         "timed_refused": None if sandbox else policy.NO_SANDBOX_TIMED}))
    return cards


def _list_withdrawn() -> list[str]:
    """Ids of the tool asks the agent withdrew WHILE PENDING, newest first: what tells
    the page a card that left the queue was withdrawn rather than resolved elsewhere.

    ``resolved_by`` NULL is ``_register_tool_ask``'s cooldown predicate: an approved
    ask withdrawn later left the queue on the operator's own resolve. Capped at
    ``MAX_TOOL_PENDING`` because only a card that was on screen needs naming, and
    clamped at 0 because a negative SQLite LIMIT means no limit. The list changes only
    when a withdrawal lands, so it keeps the stream quiet between events."""
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT id FROM tool_approvals "
            "WHERE status='withdrawn' AND resolved_by IS NULL "
            "ORDER BY resolved_at DESC LIMIT ?",
            (max(MAX_TOOL_PENDING, 0),)).fetchall()
    return [r["id"] for r in rows]


# The server an outcome row names when the gateway's claim got no usable answer
# (tool-gateway/execute.py, ``_unsettled``), restated since that module is in another
# image. Such a row is no call's ending: the claim may have landed, and the call it
# released may still end in a row of its own.
UNSETTLED_SERVER = "(unknown)"


def _list_granted_with_cut() -> tuple[list[dict], int]:
    """How each tool ask a human ALLOWED lately stands, and how many LIVE entries the
    cap left out: for the allowing card (control-plane-ui/holds.js, ``grantedStep``)
    and for the live tool grants strip on every browser tab's Approvals view
    (control-plane-ui/grants.js).

    Allowed by a human is ``resolved_by`` set on a row not denied: still `allowed`,
    `withdrawn` after the allow, or `expired` once its grant lapsed.

    Inside twice ``TOOL_OUTCOME_WAIT``, every such ask is listed as it always was, so
    an entry outlives the deadline of a page that saw the allow late. Past that window,
    only LIVE entries stay:

    - ``waiting`` and ``refused`` until the grant lapses (``TOOL_GRANT_TIMEOUT``);
      ``_expire_tool_asks`` turns them `expired` at that point;
    - ``running`` until its outcome row lands or ``claimed_at +
      ingest.TOOL_STALL_GRACE``, whichever is first, so a call cut by a gateway restart
      leaves the list.

    Ordered live first (``waiting``, ``refused``, ``running``), then finished
    (``ended``, ``withdrawn``, ``lapsed``), newest ``resolved_at`` first within each,
    and capped at ``MAX_TOOL_PENDING`` (clamped at 0). A finished card's entry never
    displaces a claimable grant, and the returned cut counts only LIVE entries left
    out. The asks query carries no SQL ``LIMIT`` because live-first ordering and the
    cut depend on each ask's state, which the audit read determines.

    Each entry carries ``id``, ``pinned`` (a live pin was made from the card),
    ``tool``, ``server``, ``client``, ``resolved_at``, ``ran_first``
    (``result_sha256`` set: the gateway held a result when the call ran), and the
    first state that applies, with its fields:

    - ``ended``: the latest outcome row ingest named by the card's resume token
      (``store`` ``audit.settled_by``) from a call that was dialled, so not one of
      ``UNSETTLED_SERVER``; ``status``, ``reason``, ``result_bytes``, ``duration``;
    - ``running``: claimed, ``claimed_at``;
    - ``withdrawn``; ``lapsed``, the grant expired unclaimed;
    - ``refused``: a claim was refused by policy (``_mark_refused``); ``ends_at``;
    - ``waiting``: ``ends_at``, when the grant lapses.

    Absolute values only, never an age, so the payload is byte-identical between
    events and the stream stays quiet. Store fields only: the gateway's content file
    stays off the page. An ask whose call ran first ends on the line that released its
    held result, or said it could not: the line that held it, settled as `held`, is not
    its ending.

    Expiry is NOT applied here: ``_pending_payload`` calls this after
    ``_list_tool_asks``, whose pass has run."""
    now = time.time()
    card_cutoff = now - 2 * TOOL_OUTCOME_WAIT
    grant_cutoff = now - TOOL_GRANT_TIMEOUT
    stall_cutoff = now - ingest.TOOL_STALL_GRACE
    live_cutoff = now - max(2 * TOOL_OUTCOME_WAIT,
                            TOOL_GRANT_TIMEOUT + ingest.TOOL_STALL_GRACE)
    with store._connect() as conn:
        asks = conn.execute(
            "SELECT id, server, tool, client, status, resolved_at, claimed_at, "
            "refused_at, result_sha256 FROM tool_approvals "
            "WHERE status IN ('allowed', 'withdrawn', 'expired') "
            "AND resolved_by IS NOT NULL AND resolved_at > ? "
            "ORDER BY resolved_at DESC",
            (live_cutoff,)).fetchall()
        if not asks:
            return [], 0
        ids = [a["id"] for a in asks]
        marks = ", ".join("?" * len(ids))
        # Oldest first, so the latest row for a card is the one left in the dict.
        ended = {r["approval_id"]: r for r in conn.execute(
            f"SELECT approval_id, status, reason, result_bytes, duration "  # noqa: S608
            f"FROM audit WHERE settled_by='resume' AND approval_id IN ({marks}) "
            f"AND server IS NOT ? ORDER BY id", (*ids, UNSETTLED_SERVER))}
        pinned = {r["approval_id"] for r in conn.execute(
            f"SELECT approval_id FROM tool_pins WHERE approval_id IN ({marks}) "  # noqa: S608
            f"AND (expires_at IS NULL OR expires_at > ?)", (*ids, now))}
    live: list[dict] = []
    finished: list[dict] = []
    for ask in asks:
        inside_card = ask["resolved_at"] > card_cutoff
        entry = {
            "id": ask["id"],
            "pinned": ask["id"] in pinned,
            "tool": ask["tool"],
            "server": ask["server"],
            "client": ask["client"],
            "resolved_at": ask["resolved_at"],
            "ran_first": ask["result_sha256"] is not None,
        }
        row = ended.get(ask["id"])
        if row is not None:
            if not inside_card:
                continue
            entry.update(state="ended", status=row["status"], reason=row["reason"],
                         result_bytes=row["result_bytes"], duration=row["duration"])
            finished.append(entry)
        elif ask["claimed_at"] is not None:
            if not inside_card and ask["claimed_at"] <= stall_cutoff:
                continue
            entry.update(state="running", claimed_at=ask["claimed_at"])
            live.append(entry)
        elif ask["status"] == "withdrawn":
            if not inside_card:
                continue
            entry.update(state="withdrawn")
            finished.append(entry)
        elif ask["status"] == "expired":
            if not inside_card:
                continue
            entry.update(state="lapsed")
            finished.append(entry)
        elif ask["refused_at"] is not None:
            if not inside_card and ask["resolved_at"] <= grant_cutoff:
                continue
            entry.update(state="refused",
                         ends_at=ask["resolved_at"] + TOOL_GRANT_TIMEOUT)
            live.append(entry)
        else:
            if not inside_card and ask["resolved_at"] <= grant_cutoff:
                continue
            entry.update(state="waiting",
                         ends_at=ask["resolved_at"] + TOOL_GRANT_TIMEOUT)
            live.append(entry)
    cap = max(MAX_TOOL_PENDING, 0)
    cut = max(len(live) - cap, 0)
    return (live + finished)[:cap], cut


def _list_granted() -> list[dict]:
    """The entries from ``_list_granted_with_cut``, without the live cut count."""
    return _list_granted_with_cut()[0]


def _pending_payload() -> dict:
    """What the approvals view needs, in one object: the holds, the hold-cap pressure
    beside them, the tool asks withdrawn from the queue (``_list_withdrawn``), how
    the tool asks a human allowed lately stand (``_list_granted_with_cut``), and how
    many live grants the cap left out.

    Not a second endpoint: the SSE stream already re-serializes this each second and
    emits on change, so a rejection reaches the banner within a second through the
    push the page already listens to.

    **ONE list over four builders**, egress, repo, push and tool, where everything
    else about the surfaces splits:
    two streams merged in the browser would render a silent subset when one dropped,
    and a subset of a queue looks exactly like an empty one (control-plane/DESIGN.md,
    "`approvals` splits the same way; the operator's queue does not").

    Ordered by ``ts`` ACROSS them, because the operator's question is which
    decision has waited longest, whichever subsystem raised it."""
    holds_and_asks = (_list_pending() + _list_repo_holds() + _list_push_holds()
                      + _list_tool_asks())
    holds_and_asks.sort(key=lambda card: card["ts"])
    # Read AFTER the queue: a withdrawal landing between the two reads then puts an id
    # in both lists, which is harmless, rather than in neither, which would leave its
    # card the vaguer wording for good. The grants likewise, and after the queue's
    # expiry pass, so a lapsed grant reads as lapsed rather than as waiting.
    granted, granted_cut = _list_granted_with_cut()
    return {"holds": holds_and_asks, "saturation": _saturation(),
            "withdrawn": _list_withdrawn(), "granted": granted,
            "granted_cut": granted_cut}
