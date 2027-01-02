# SPDX-License-Identifier: Apache-2.0
"""The approval queue and ``resolve`` — the endpoint that turns a held request into
allowed egress, a held push into an allowed one, and a tool ask into an approved call.

The UI reads the queue from /approvals/stream and answers with POST
/approvals/{id}/resolve, both relayed by control-plane-ui. GET /approvals is the same
list without streaming, kept for debugging by `docker exec control-plane`, whose
address the listener admits; the relay does not forward it (``_RELAY_ROUTES`` in
control-plane-ui/app.py).

An egress card is answered for this request, for this host a while (a lease), or
with a standing rule: ``EGRESS_ACTIONS``. A persisted rule is how trust accrues
(DESIGN.md, on progressive trust), and WHICH rule is the operator's choice from
candidates derived from the held host (``policy._persist_candidates``), never a
string the agent's request can supply.

A tool card is answered for this call, for this call and every later one carrying the
pinned values (for good, or for ``policy.PIN_LEASE_SECONDS``), or refused:
``TOOL_ACTIONS``. Which fields a pin holds is the operator's choice from
``policy._pin_candidates``, and the values are the stored call's.

A repo card, a held git fetch, is answered as an egress card is but with no
allow-once: ``REPO_ACTIONS``, over the repo's ``policy._repo_candidates``.

A push card, a held git push, is answered for this push alone: ``PUSH_ACTIONS``.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import json
import time

import holds
import policy
import provenance
import store
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

router = APIRouter()


class ResolveRequest(BaseModel):
    # EGRESS_ACTIONS, REPO_ACTIONS on a repo card, PUSH_ACTIONS on a push card, or
    # TOOL_ACTIONS on a tool ask.
    action: str
    # Which pattern a `*_persist` action writes: one of the approval's
    # ``policy._persist_candidates``, or a repo card's ``policy._repo_candidates``, the
    # narrowest (the exact host or repo) if omitted. An egress one must also pass
    # ``policy._rule_error``. Ignored by every other egress or repo action; refused on
    # a tool ask and on a push card.
    pattern: str | None = None
    # Which fields a pinning action (``PIN_ACTIONS``) pins: NAMES only, each one of
    # the ask's ``policy._pin_candidates``. The values are copied from the stored ask,
    # never taken from here. Refused on a tool ask's other actions and on a repo or push
    # card; an egress card has none.
    pins: list[str] | None = None


@router.get("/approvals")
def approvals() -> dict:
    return holds._pending_payload()


#: What each surface's cards may be resolved WITH. Per surface, not a union: an action
#: from the other vocabulary means the caller misread which card it is looking at.
#:
#: The egress set is a DURATION LADDER — this request, this host for a while
#: (``policy.LEASE_SECONDS``), this pattern forever — and two absences are decisions:
#:
#:   - No `deny_lease`. An unmatched host is HELD, not denied, so a timed deny would
#:     mean "suppress the card for a while", a different feature under this one's name.
#:   - No breadth choice on `allow_lease`. A permanent rule needs a decision about how
#:     wide it is; a lease answers that by expiring, so it is always the exact host.
#:
#: The tool set is `allow` (this call), `allow_pinned` (this call, and every later one
#: carrying the pinned values), `allow_pinned_lease` (the same, for
#: ``policy.PIN_LEASE_SECONDS``) and `deny`. "This tool always" is promoting the rule,
#: in the Tools tab, and is not a rung reached from a card. There is no pinned deny
#: (DESIGN.md, "A pin only allows").
#:
#: The repo set is the egress ladder without `allow_once`, the operator's answer on the
#: plan: one fetch is an advertisement and one or more POSTs, so a one-request allow
#: does not fit it, and the shortest allow is a repo lease. `deny_once` stays, since
#: refusing one fetch fits it whole (control-plane/DESIGN.md, "The repo surface").
#:
#: The push set is this push or not: a card writes no push rule, and there is no push
#: lease (control-plane/DESIGN.md, "The push surface").
EGRESS_ACTIONS = ("allow_once", "allow_lease", "allow_persist",
                  "deny_once", "deny_persist")
REPO_ACTIONS = ("allow_lease", "allow_persist", "deny_once", "deny_persist")
PUSH_ACTIONS = ("allow_once", "deny_once")
TOOL_ACTIONS = ("allow", "allow_pinned", "allow_pinned_lease", "deny")
PIN_ACTIONS = ("allow_pinned", "allow_pinned_lease")

#: Seconds between the approvals stream's polls, which is also its heartbeat interval:
#: a tick that finds nothing changed sends a heartbeat. The page's watchdog
#: (``HEARTBEAT_MS`` in ``control-plane-ui/stream.js``) is held equal to it by a test.
STREAM_TICK_S = 1.0

#: Where ``approvals_stream`` builds its payload, instead of the loop's default
#: executor. The build can block (the ``approvals_stream`` docstring says on what), and
#: a client that disconnects does not stop a thread already running it. In the default
#: executor each stuck build would pin a thread per reconnect, and ingest's
#: ``to_thread`` calls (``ingest._drain_stream``, on the one loop ``app.main`` runs)
#: share that executor, so audit ingest would queue behind a page. Here a stuck build
#: pins this one thread and nothing else.
#:
#: ONE worker is structural, not a fail-closed bound, so it is not an env var: every
#: build calls the same ``holds._pending_payload``, and the likely cause of a stuck
#: build, ``holds._LOCK``, would stick a second worker's build too. Builds rarely
#: overlap anyway, because each takes milliseconds; one worker runs N tabs' ticks one
#: after another.
#:
#: While a build is stuck, a reconnect costs no thread and runs no build ONLY because
#: the disconnect cancels the tick's await, and cancelling a ``run_in_executor`` future
#: cancels its queued work. The cancelled item stays in this executor's queue, inert,
#: until the stuck build returns. That cancel rests on three things: uvicorn reporting
#: an ASGI spec below 2.4, Starlette's spec-gated ``StreamingResponse`` path that then
#: watches for ``http.disconnect`` (uvicorn and Starlette are pinned in requirements.txt,
#: so either changes only by a reviewed bump), and the ``control-plane-ui`` relay
#: noticing the browser left by that same path and closing its upstream. If any
#: changes, a gone page's tick waits in the queue and builds once the stuck build
#: returns: still no ingest thread, but live queued work per reconnect.
_STREAM_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=1, thread_name_prefix="approvals-stream")


def _lease_words(client_class: str) -> str:
    """What the ``create`` row of a lease written from a card says."""
    return (f"lease created from this card for client class {client_class}, "
            f"{policy._short_duration(policy.LEASE_SECONDS)}")


@router.post("/approvals/{approval_id}/resolve")
def resolve(approval_id: str, req: ResolveRequest, request: Request) -> JSONResponse:
    """One endpoint, four surfaces, dispatched on which table holds the id.

    The queue is merged (``holds._pending_payload``), so the id is all the client
    sends back, and it is enough: an id belongs to exactly one table, so nothing in
    the body is trusted to say which kind of card this is. The tool half is
    ``_resolve_tool_ask_request``, the repo half ``_resolve_repo_request`` and the push
    half ``_resolve_push_request``, so the egress path below reads straight through."""
    if holds._get_tool_ask(approval_id) is not None:
        return _resolve_tool_ask_request(approval_id, req, request)
    with store._connect() as conn:
        repo_card = conn.execute("SELECT 1 FROM repo_approvals WHERE id=?",
                                 (approval_id,)).fetchone()
        push_card = conn.execute("SELECT 1 FROM push_approvals WHERE id=?",
                                 (approval_id,)).fetchone()
    if repo_card is not None:
        return _resolve_repo_request(approval_id, req, request)
    if push_card is not None:
        return _resolve_push_request(approval_id, req, request)
    # Normalised the way the tool path normalises its action, so a client that sends
    # `Allow_Once ` is refused for being unknown rather than for its spelling.
    action = (req.action or "").strip().lower()
    if action not in EGRESS_ACTIONS:
        return JSONResponse({"ok": False, "detail": "bad action"}, status_code=400)
    outcome = "allow" if action.startswith("allow") else "deny"
    persist = action.endswith("persist")
    lease = action.endswith("lease")
    # Before the UPDATE, so the durable row carries it, and through that row the
    # audit row the released ``authorize`` waiter writes.
    actor = provenance._actor(request)

    with holds._LOCK:
        event = holds._PENDING_EVENTS.get(approval_id)
    if event is None:
        # Already resolved, expired, or unknown — nothing to wake.
        return JSONResponse(
            {"ok": False, "detail": "not pending (expired or already resolved)"},
            status_code=409)

    with store._connect() as conn:
        # One write transaction, so the opposite-rule check below and the rule write
        # are one step: a rule created, edited or revoked from another tab cannot land
        # between them. Each refusal rolls it back.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT host, client_class FROM approvals WHERE id=?",
            (approval_id,)).fetchone()
        if row is None:
            conn.rollback()
            return JSONResponse({"ok": False, "detail": "unknown"}, status_code=404)
        # The class the request was DECIDED under, from the durable row, like the host
        # below. The rule this writes is scoped to the population the card was raised
        # for, and re-deriving it from the address would be a second classifier for
        # the one caller whose answer becomes standing policy.
        client_class = row["client_class"]
        # What a persist writes is settled from the durable row's host before anything
        # is written: the caller chooses among candidates, it does not supply them.
        pattern = None
        # A grant that OUTLIVES this request needs a client class, and "whoever we could
        # not identify" is not one: it would cover every future unidentified client. A
        # lease is refused too, because expiry bounds how long, not who. Refused
        # before the UPDATE, as below, so the card stays pending and a `*_once`
        # action still decides it.
        if (persist or lease) and (
                not client_class or client_class == policy.UNCLASSIFIED):
            conn.rollback()
            return JSONResponse(
                {"ok": False,
                 "detail": f"this request came from an unclassified client "
                           f"({row['client_class'] or 'none recorded'}), so no "
                           f"{'standing rule' if persist else 'lease'} can be scoped "
                           f"to it. Decide it with a *_once action, or map its network "
                           f"in CONTROL_CLIENT_CLASSES. Deny requests from infra "
                           f"rather than mapping its network; a sandbox outside "
                           f"sandbox-net's pool means that network kept its old "
                           f"IPAM."},
                status_code=400)
        if persist:
            allowed = policy._persist_candidates(row["host"])
            if not allowed:
                conn.rollback()
                return JSONResponse(
                    {"ok": False,
                     "detail": f"no rule pattern can be derived from host "
                               f"{row['host']!r}"}, status_code=400)
            pattern = (req.pattern or "").strip().lower() or allowed[0]
            if pattern not in allowed:
                # Refused BEFORE the UPDATE, so the card stays pending and the operator
                # can choose again, rather than half-applying: decision recorded, rule
                # not.
                conn.rollback()
                return JSONResponse(
                    {"ok": False,
                     "detail": f"pattern {pattern!r} is not one this approval may "
                               f"persist (allowed: {', '.join(allowed)})"},
                    status_code=400)
            # The candidates bound how BROAD a pattern is, not its grammar: the host is
            # the agent's string, and a malformed one yields a rule no real service can
            # match, which reads as policy in force. The default is refused too, never
            # swapped for a wider candidate that passes.
            wanted = "allow" if outcome == "allow" else "block"
            error = policy._rule_error(pattern, wanted)
            if error is not None:
                conn.rollback()
                return JSONResponse(
                    {"ok": False,
                     "detail": f"pattern {pattern!r} cannot be a standing rule: "
                               f"{error}"}, status_code=400)
            # A rule for this pattern may already exist with the OPPOSITE action, and
            # nothing here replaces a rule, so writing this one would leave the card
            # confirming a standing rule that is not in force. Deny over allow is the
            # dangerous direction: the operator believes a subtree is blocked, and
            # every later request to it is allowed without a hold. Refused before the
            # UPDATE, as above. Read under the transaction's lock, so what it finds is
            # still the table at commit.
            #
            # Reachable only through a rule written WHILE this hold was pending, since
            # every candidate matches the held host and an older rule would have
            # decided it: two sibling hosts held at once, resolved with the same wider
            # pattern in opposite directions. Scoped to THIS class, as the UNIQUE is; a
            # rule in another class decides for a different population.
            existing = conn.execute(
                "SELECT action FROM rules WHERE pattern=? AND client_class=?",
                (pattern, client_class)).fetchone()
            if existing is not None and existing["action"] != wanted:
                conn.rollback()
                return JSONResponse(
                    {"ok": False,
                     "detail": f"a standing rule for {pattern!r} already exists for "
                               f"client class {client_class!r} and "
                               f"{existing['action']}s it; this would write "
                               f"{wanted!r} and cannot, because nothing here replaces "
                               f"a rule. Decide this request with a *_once action, or "
                               f"persist a different pattern.",
                     "conflict": {"pattern": pattern, "action": existing["action"],
                                  "client_class": client_class}},
                    status_code=409)
            # The same action already present is no conflict: proceed, write
            # nothing, and record the approval as `present`, so its audit row says
            # the rule was already in place rather than written.
            wrote_rule = existing is None
        else:
            wrote_rule = False
        lease_expires_at = None
        now = time.time()
        updated = conn.execute(
            "UPDATE approvals SET status=?, mode=?, resolved_at=?, resolved_by=?, "
            "pattern=? WHERE id=? AND status='pending'",
            ("allowed" if outcome == "allow" else "denied",
             ("persist" if wrote_rule else "present") if persist
             else "lease" if lease else "once", now, actor,
             pattern if persist else None, approval_id)).rowcount
        if updated and lease:
            # INSIDE the `updated` guard: the conditional UPDATE makes exactly one of
            # this call and the waiter's timeout the decider. Written before it, a lease
            # could outlive a card that expired and default-denied its request.
            #
            # Expired rows are swept here, the only place the table grows, rather than
            # by a timer. The sweep does not end a lease: ``policy._live_lease`` filters
            # on the deadline.
            conn.execute("DELETE FROM leases WHERE expires_at <= ?", (now,))
            lease_expires_at = now + policy.LEASE_SECONDS
            # The durable row's host, normalized as `_decide` compares hosts: a lease is
            # matched by equality, so any other shape is a grant no request can equal.
            leased_host = policy._normalize_host(row["host"])
            conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES (?,?,?,?,?,?)",
                (leased_host, client_class, approval_id, now, lease_expires_at, actor))
            # A lease's own row here, and a rule's below: the answer is recorded by each
            # waiter it releases, on another thread and after this commit, so a crash in
            # between would otherwise leave a grant nothing records.
            store._audit("create", conn=conn, stage="policy", host=leased_host,
                         actor=actor, approval_id=approval_id,
                         reason=_lease_words(client_class))
        if updated and wrote_rule:
            # A plain INSERT: under the lock no rule can have appeared since the check.
            # Were one there anyway, the UNIQUE raises and the whole transaction rolls
            # back, leaving the card pending rather than auditing a write.
            conn.execute(
                "INSERT INTO rules(pattern, action, source, created_at, "
                "client_class) VALUES (?,?, 'operator', ?, ?)",
                (pattern, wanted, time.time(), client_class))
            store._audit("create", conn=conn, stage="policy", host=pattern, actor=actor,
                         approval_id=approval_id,
                         reason=f"{wanted} rule created from this card; {pattern} "
                                f"({policy._pattern_scope(pattern)}) for client class "
                                f"{client_class}")
        conn.commit()

    if not updated:
        return JSONResponse(
            {"ok": False, "detail": "raced — no longer pending"}, status_code=409)

    # We won the UPDATE, so the durable row carries the decision the waiters read.
    # Wake them only while the slot is still registered; a missed wake is harmless,
    # because a waiter reads the row either way. ``event.set()`` releases EVERY waiter
    # on the card: one click, one row, one audit line per released request.
    #
    # Closing the group stops further joins. The commit above is outside _LOCK, so a
    # duplicate can still join in the gap and inherit this outcome; it is identical by
    # group key (client/host/port/proto), and a deny is fail-safe. Closing the gap
    # fully would mean holding _LOCK across the commit.
    with holds._LOCK:
        holds._close_group_locked(approval_id)
        if approval_id in holds._PENDING_EVENTS:
            event.set()
    # What was STORED, not what was clicked, so the card confirms what happened:
    #   - ``pattern`` as written (the default is the exact host);
    #   - ``persisted`` when the insert ran, and ``already_present`` when the locked
    #     read found the same rule in place;
    #   - ``client_class``, since pattern and class together are the rule;
    #   - ``lease_expires_at`` as the deadline granted, so a stale `/api/config` or an
    #     off clock in the page cannot show a different one.
    return JSONResponse({"ok": True, "outcome": outcome,
                         "persisted": wrote_rule,
                         "already_present": persist and not wrote_rule,
                         "pattern": pattern,
                         "leased": lease_expires_at is not None,
                         "lease_expires_at": lease_expires_at,
                         "client_class": client_class if persist or lease else None})


def _resolve_repo_request(approval_id: str, req: ResolveRequest,
                          request: Request) -> JSONResponse:
    """Answer a repo card: the repo half of ``resolve``, and the egress half's shape
    over the repo tables. A held fetch is blocked as a held request is, so this writes
    the durable row and wakes the waiter, and the waiter writes the answer's audit row
    (``holds._authorize_repo``).

    Every refusal comes before the row is written, so the card stays pending and the
    operator can answer again."""
    action = (req.action or "").strip().lower()
    if action not in REPO_ACTIONS:
        return JSONResponse(
            {"ok": False,
             "detail": f"action must be one of {', '.join(REPO_ACTIONS)} for a repo "
                       f"card, not {action!r}; a repo card has no allow-once, and its "
                       f"shortest allow is allow_lease",
             "actions": list(REPO_ACTIONS)}, status_code=400)
    if getattr(req, "pins", None):
        return JSONResponse(
            {"ok": False, "detail": "a repo card takes no pins; a pin is a tool ask's"},
            status_code=400)
    outcome = "allow" if action.startswith("allow") else "deny"
    persist = action.endswith("persist")
    lease = action == "allow_lease"
    actor = provenance._actor(request)

    with holds._LOCK:
        event = holds._PENDING_EVENTS.get(approval_id)
    if event is None:
        return JSONResponse(
            {"ok": False, "detail": "not pending (expired or already resolved)"},
            status_code=409)

    with store._connect() as conn:
        # One write transaction, as on the egress half, so the opposite-rule check and
        # the rule write are one step.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT repo, client_class FROM repo_approvals WHERE id=?",
                           (approval_id,)).fetchone()
        client_class = row["client_class"]
        if (persist or lease) and not holds._classified(client_class):
            # Unreachable through ``holds._authorize_repo``, which raises no card for
            # an unclassified client; refused all the same, since a grant scoped to
            # nobody in particular is one to everybody unplaced.
            conn.rollback()
            return JSONResponse(
                {"ok": False,
                 "detail": f"this fetch came from an unclassified client "
                           f"({client_class or 'none recorded'}), so no "
                           f"{'standing rule' if persist else 'lease'} can be scoped "
                           f"to it. Deny it, or map its network in "
                           f"CONTROL_CLIENT_CLASSES."}, status_code=400)
        pattern = None
        wrote_rule = False
        if persist:
            allowed = policy._repo_candidates(row["repo"])
            pattern = (req.pattern or "").strip().lower() or allowed[0]
            if pattern not in allowed:
                conn.rollback()
                return JSONResponse(
                    {"ok": False,
                     "detail": f"pattern {pattern!r} is not one this repo card may "
                               f"persist (allowed: {', '.join(allowed)})"},
                    status_code=400)
            # The egress half's opposite-rule refusal, for its reason.
            wanted = "allow" if outcome == "allow" else "block"
            existing = conn.execute(
                "SELECT action FROM repo_rules WHERE pattern=? AND client_class=?",
                (pattern, client_class)).fetchone()
            if existing is not None and existing["action"] != wanted:
                conn.rollback()
                return JSONResponse(
                    {"ok": False,
                     "detail": f"a standing repo rule for {pattern!r} already exists "
                               f"for client class {client_class!r} and "
                               f"{existing['action']}s it; this would write {wanted!r} "
                               f"and cannot, because nothing here replaces a rule. "
                               f"Answer this fetch with a lease or deny_once, or "
                               f"persist the other pattern.",
                     "conflict": {"pattern": pattern, "action": existing["action"],
                                  "client_class": client_class}},
                    status_code=409)
            wrote_rule = existing is None
        now = time.time()
        updated = conn.execute(
            "UPDATE repo_approvals SET status=?, mode=?, resolved_at=?, resolved_by=?, "
            "pattern=? WHERE id=? AND status='pending'",
            ("allowed" if outcome == "allow" else "denied",
             ("persist" if wrote_rule else "present") if persist
             else "lease" if lease else "once", now, actor, pattern,
             approval_id)).rowcount
        lease_expires_at = None
        if updated and lease:
            # Inside the guard and swept here, as on the egress half.
            conn.execute("DELETE FROM repo_leases WHERE expires_at <= ?", (now,))
            lease_expires_at = now + policy.LEASE_SECONDS
            conn.execute(
                "INSERT INTO repo_leases(repo, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES (?,?,?,?,?,?)",
                (row["repo"], client_class, approval_id, now, lease_expires_at, actor))
            store._audit("create", conn=conn, stage="git-policy", host=policy.REPO_HOST,
                         repo=row["repo"], actor=actor, approval_id=approval_id,
                         reason=_lease_words(client_class))
        if updated and wrote_rule:
            conn.execute(
                "INSERT INTO repo_rules(pattern, action, source, created_at, "
                "client_class) VALUES (?,?, 'operator', ?, ?)",
                (pattern, wanted, now, client_class))
            store._audit("create", conn=conn, stage="git-policy", host=policy.REPO_HOST,
                         repo=pattern, actor=actor, approval_id=approval_id,
                         reason=f"{wanted} repo rule created from this card; {pattern} "
                                f"({policy._repo_scope(pattern)}) for client class "
                                f"{client_class}")
        conn.commit()

    if not updated:
        return JSONResponse(
            {"ok": False, "detail": "raced — no longer pending"}, status_code=409)
    with holds._LOCK:
        holds._close_group_locked(approval_id)
        if approval_id in holds._PENDING_EVENTS:
            event.set()
    return JSONResponse({"ok": True, "kind": "repo", "outcome": outcome,
                         "repo": row["repo"], "persisted": wrote_rule,
                         "already_present": persist and not wrote_rule,
                         "pattern": pattern,
                         "leased": lease_expires_at is not None,
                         "lease_expires_at": lease_expires_at,
                         "client_class": client_class if persist or lease else None})


def _resolve_push_request(approval_id: str, req: ResolveRequest,
                          request: Request) -> JSONResponse:
    """Answer a push card: this push, or not. As on the repo half, this writes the
    durable row and wakes the waiter, which writes the audit row
    (``holds._authorize_push``), and a refusal leaves the card pending.

    An allow mints the push's result token in the same write, so a card has one exactly
    when it was allowed."""
    action = (req.action or "").strip().lower()
    if action not in PUSH_ACTIONS:
        return JSONResponse(
            {"ok": False,
             "detail": f"action must be one of {', '.join(PUSH_ACTIONS)} for a push "
                       f"card, not {action!r}; the answer covers this push only "
                       f"and writes no rule",
             "actions": list(PUSH_ACTIONS)}, status_code=400)
    if (getattr(req, "pattern", None) or "").strip() or getattr(req, "pins", None):
        # Refused, not ignored: it means a caller that thinks it is writing policy.
        return JSONResponse(
            {"ok": False, "detail": "a push card takes no pattern and no pins; its "
                                    "answer covers this push alone"}, status_code=400)
    allowed = action == "allow_once"
    actor = provenance._actor(request)

    with holds._LOCK:
        event = holds._PENDING_EVENTS.get(approval_id)
    if event is None:
        return JSONResponse(
            {"ok": False, "detail": "not pending (expired or already resolved)"},
            status_code=409)
    with store._connect() as conn:
        updated = conn.execute(
            "UPDATE push_approvals SET status=?, resolved_at=?, resolved_by=?, "
            "result_token=? WHERE id=? AND status='pending'",
            ("allowed" if allowed else "denied", time.time(), actor,
             store._new_resume_token() if allowed else None, approval_id)).rowcount
        row = conn.execute("SELECT repo, ref FROM push_approvals WHERE id=?",
                           (approval_id,)).fetchone()
        conn.commit()
    if not updated:
        return JSONResponse(
            {"ok": False, "detail": "raced — no longer pending"}, status_code=409)
    with holds._LOCK:
        holds._close_group_locked(approval_id)
        if approval_id in holds._PENDING_EVENTS:
            event.set()
    return JSONResponse({"ok": True, "kind": "push",
                         "outcome": "allow" if allowed else "deny",
                         "repo": row["repo"], "ref": row["ref"]})


def _resolve_tool_ask_request(approval_id: str, req: ResolveRequest,
                              request: Request) -> JSONResponse:
    """Answer a tool ask: the tool half of ``resolve``.

    Nothing is blocked, so there is no event, group or waiter; the decision lands on
    the row for the agent to collect. Nothing executes here either: the gateway runs
    the call only when the agent comes back and claims it (``api_tool.tool_claim``),
    or, for a call it ran first, releases the result it holds then.

    Unlike the egress half, this writes the answer's audit row. There, the released
    waiter writes it; here there is no waiter, so without this row a human would
    grant capability with nothing in the trail."""
    action = (getattr(req, "action", "") or "").strip().lower()
    if action not in TOOL_ACTIONS:
        return JSONResponse(
            {"ok": False,
             "detail": f"action must be one of {', '.join(TOOL_ACTIONS)} for a tool "
                       f"ask, not {action!r}",
             "actions": list(TOOL_ACTIONS)}, status_code=400)
    if (getattr(req, "pattern", "") or "").strip():
        # Refused, not ignored as on a `*_once` egress action: nothing on this surface
        # persists, so a pattern means a caller that thinks it is writing policy.
        return JSONResponse(
            {"ok": False,
             "detail": "a tool ask takes no pattern; a pin names fields, in `pins`"},
            status_code=400)
    fields = getattr(req, "pins", None)
    if fields and action not in PIN_ACTIONS:
        # Refused rather than ignored, for the reason a pattern is: pins sent with a
        # plain allow mean a caller that believes it is writing policy.
        return JSONResponse(
            {"ok": False,
             "detail": f"only {' and '.join(PIN_ACTIONS)} take pins, not {action!r}"},
            status_code=400)

    actor = provenance._actor(request)
    if action in PIN_ACTIONS:
        return _allow_pinned(approval_id, holds._get_tool_ask(approval_id), fields,
                             actor, leased=action == "allow_pinned_lease")

    def answered(conn, ask):
        store._audit("allow" if action == "allow" else "deny", conn=conn,
                     stage="tool-ask", client=ask["client"],
                     client_class=policy._client_class(ask["client"]),
                     actor=actor, server=ask["server"], tool=ask["tool"],
                     approval_id=approval_id, **_held_facts(ask),
                     reason=f"tool ask {action}ed; {ask['tool']} on "
                            f"{ask['server']} — {_after_allow(ask)}"
                            if action == "allow" else
                            f"tool ask denied; {ask['tool']} on {ask['server']} "
                            + ("ran first, and its held result is discarded"
                               if ask["result_sha256"] is not None else "will not run"))

    ask = holds._resolve_tool_ask(
        approval_id, "allowed" if action == "allow" else "denied", actor, answered)
    if ask is None:
        # Lost a race, or the window elapsed before the click. The status says which,
        # since expired and already-decided ask different things of the operator.
        current = holds._get_tool_ask(approval_id)
        return JSONResponse(
            {"ok": False,
             "detail": f"not pending ({current['status'] if current else 'unknown'})",
             "status": current["status"] if current else None}, status_code=409)
    return JSONResponse({"ok": True, "kind": "tool", "outcome": action,
                         "status": ask["status"], "server": ask["server"],
                         "tool": ask["tool"]})


def _held_facts(ask: dict) -> dict:
    """The size and hash of the result an ask's call ran first for, as audit fields: a
    resolve row carries what it released or discarded, never the view. Empty for an ask
    whose call did not run first."""
    if ask["result_sha256"] is None:
        return {}
    return {"result_bytes": ask["result_bytes"], "result_sha256": ask["result_sha256"]}


def _after_allow(ask: dict) -> str:
    """What an allow sets going, for its audit row."""
    if ask["result_sha256"] is not None:
        return ("the call ran first, and its held result is released only if the agent "
                "returns for it")
    return "the call runs only if the agent returns for it"


def _audit_pinned(conn, answer: holds.PinnedAnswer, actor: str, chosen: list[str],
                  leased: bool) -> None:
    """The rows of a pinned allow, in its transaction: the answer's, then one for what
    the click did to standing policy. ``chosen`` is the fields pinned, and ``leased``
    whether a timed pin was asked for."""
    ask = answer.ask
    named = ", ".join(sorted(chosen))
    now = time.time()
    # Which sandboxes the pin answers now, by prefix, never the whole id.
    reach = policy._sandbox_words(answer.sandbox)
    # From the configured duration, as the egress lease's reason is
    # (``api_authorize._decision_scope``). Read only where this click wrote the
    # deadline.
    lasting = ("" if answer.expires_at is None else
               f" for {policy._short_duration(policy.PIN_LEASE_SECONDS)}")
    # A click that changed nothing says what is in place, and what was asked for when
    # that differs: a timed pin on values pinned for good is a permanent grant.
    if answer.change:
        in_place = ""
    elif answer.expires_at is None:
        in_place = (", already in place for good; a timed pin was asked for" if leased
                    else ", already in place")
    else:
        in_place = (f", already in place with "
                    f"{policy._short_duration(answer.expires_at - now)} left")
    where = dict(client=ask["client"], client_class=policy._client_class(ask["client"]),
                 actor=actor, server=ask["server"], tool=ask["tool"],
                 approval_id=ask["id"])
    store._audit("allow", conn=conn, stage="tool-ask", **where, **_held_facts(ask),
                 reason=f"tool ask allowed and pinned on {named} (pin "
                        f"{answer.pin_id}{in_place}); {ask['tool']} on {ask['server']} "
                        f"— {_after_allow(ask)}")
    # Standing policy, recorded as policy is: a new pin gets the word a rule's creation
    # gets, a pin that now lasts longer the word a rule's edit gets, and the pin's
    # revoke is the counterpart of both. Each says which sandboxes the pin answers.
    answers = (f"{ask['tool']} on {ask['server']} pinned on {named} runs without a "
               f"card{lasting or ', with no expiry,'} in {reach} while its rule asks")
    # A timed pin made permanent says so: it answered one sandbox, and now every one.
    promoted = (", and now answers every sandbox where it answered one"
                if answer.promoted else "")
    if answer.change == "created":
        store._audit("create", conn=conn, stage="tool-policy", **where,
                     reason=f"pin {answer.pin_id} created from this ask; {answers}")
    elif answer.change == "extended":
        had = policy._short_duration(answer.replaced - now)
        store._audit("edit", conn=conn, stage="tool-policy", **where,
                     reason=f"pin {answer.pin_id} extended from this ask ({had} left "
                            f"before it{promoted}); {answers}")
    elif answer.change == "rebound":
        had = ("no expiry" if answer.replaced is None
               else f"{policy._short_duration(answer.replaced - now)} left")
        store._audit("edit", conn=conn, stage="tool-policy", **where,
                     reason=f"pin {answer.pin_id} rebound to the tool's current "
                            f"arguments from this ask ({had} before it{promoted}); "
                            f"{answers}")
    revoked = answer.revoked
    if revoked is not None:
        # Naming the revoked pin's own card, as ``api_mcp.revoke_mcp_pin`` does. The
        # operator chose a timed pin, not this delete, so the reason says why the
        # click made it.
        store._audit("revoke", conn=conn, stage="tool-policy", server=ask["server"],
                     tool=ask["tool"], actor=actor, approval_id=revoked["approval_id"],
                     reason=f"pin {revoked['id']} revoked by a timed pin from card "
                            f"{ask['id']}: it answered every sandbox, under older "
                            f"arguments of the tool than that card's, so it answered "
                            f"none now; {ask['tool']} on {ask['server']} pinned on "
                            f"{named} answers {reach} through pin {answer.pin_id} "
                            f"instead")


def _allow_pinned(approval_id: str, ask: dict | None, fields: object,
                  actor: str, leased: bool) -> JSONResponse:
    """Allow this call, and pin the chosen fields so that later calls carrying the same
    values run without a card: for good and for every sandbox, or ``leased`` for
    ``policy.PIN_LEASE_SECONDS`` and only for the sandbox the card came from.

    Only the field NAMES come from the request. Each must be one the ask offers
    (``policy._pin_candidates``), and every value is copied from the ask as stored,
    the move ``resolve`` makes for a persist pattern. So is the sandbox a timed pin
    answers: the id the ask recorded, never anything the request carries, and a card
    that recorded none is refused a timed pin. A refusal writes nothing, so the card
    stays pending and the operator can choose again."""
    if ask is None:
        return JSONResponse({"ok": False, "detail": "not pending (unknown)",
                             "status": None}, status_code=409)
    candidates = policy._pin_candidates(ask["args_json"], ask["schema_digest"])
    if candidates["refused"]:
        return JSONResponse({"ok": False, "detail": candidates["refused"]},
                            status_code=400)
    if leased and not ask["has_sandbox"]:
        return JSONResponse({"ok": False, "detail": policy.NO_SANDBOX_TIMED},
                            status_code=400)
    offered = {c["field"] for c in candidates["fields"]}
    chosen = fields if isinstance(fields, list) else []
    if (not chosen or not all(isinstance(f, str) for f in chosen)
            or len(set(chosen)) != len(chosen) or not set(chosen) <= offered):
        return JSONResponse(
            {"ok": False,
             "detail": f"pins must name one or more of this ask's pinnable fields "
                       f"({', '.join(sorted(offered))}), each once"},
            status_code=400)
    # Parsed again, so checked again: the depth at which the parser gives up may depend
    # on where it is called from.
    args = policy._parse_stored(ask["args_json"])
    if not isinstance(args, dict):
        return JSONResponse({"ok": False, "detail": policy.NOT_AN_OBJECT},
                            status_code=400)
    pins_json = policy._canonical_pins({field: args[field] for field in chosen})

    answer = holds._resolve_tool_ask_pinned(
        approval_id, actor, pins_json, policy.PIN_LEASE_SECONDS if leased else None,
        lambda conn, answer: _audit_pinned(conn, answer, actor, chosen, leased))
    if answer.refused:
        # The rule moved while the card was pending, or a later card has rebound the
        # pin. Not stale: the card can still be allowed without a pin, or denied.
        return JSONResponse({"ok": False, "detail": answer.refused,
                             "pin_refused": True}, status_code=409)
    if answer.status is None:
        current = holds._get_tool_ask(approval_id)
        return JSONResponse(
            {"ok": False,
             "detail": f"not pending ({current['status'] if current else 'unknown'})",
             "status": current["status"] if current else None}, status_code=409)

    # Answered from the row the write resolved, not the early read above.
    ask, revoked = answer.ask, answer.revoked
    return JSONResponse({"ok": True, "kind": "tool", "outcome": "allow",
                         "status": ask["status"], "server": ask["server"],
                         "tool": ask["tool"],
                         "pin": {"id": answer.pin_id, "fields": sorted(chosen),
                                 "created": answer.change == "created",
                                 "extended": answer.change == "extended",
                                 "rebound": answer.change == "rebound",
                                 "expires_at": answer.expires_at,
                                 # Whose pin it is, by prefix; None answers every
                                 # sandbox.
                                 "sandbox_prefix": (
                                     answer.sandbox[:policy.SANDBOX_PREFIX]
                                     if answer.sandbox else None),
                                 "promoted": answer.promoted,
                                 "revoked": (None if revoked is None
                                             else {"id": revoked["id"]})}})


@router.get("/approvals/stream")
async def approvals_stream(request: Request) -> StreamingResponse:
    """Server-sent events: the pending payload whenever it changes, polled every
    ``STREAM_TICK_S``, and a ``heartbeat`` event on every tick that changed nothing,
    so the page can tell a silent stream from a quiet one.

    The payload is built in a WORKER THREAD, ``_STREAM_EXECUTOR``'s, not the loop's
    default executor (why: its comment). Every listener shares one event loop
    (``main`` in app.py), so blocking here blocks ``/authorize``. And building it can
    block: it takes ``holds._LOCK`` twice (``_list_pending``, ``_saturation``), which
    ``_register_tool_ask`` holds across a SQLite write that can wait out the store's
    5 s busy timeout, and it serializes up to ``TOOL_ARGS_MAX`` per tool card.

    Change is detected on the SERIALIZED payload, so every field must be stable
    while nothing happens; a field that ticks turns this into a 1 Hz emitter
    (``holds._saturation`` on absolute timestamps)."""
    async def gen():
        last = None
        while True:
            if await request.is_disconnected():
                break
            payload = await asyncio.get_running_loop().run_in_executor(
                _STREAM_EXECUTOR, lambda: json.dumps(holds._pending_payload()))
            if payload != last:
                last = payload
                yield f"event: pending\ndata: {payload}\n\n"
            else:
                # A named event, not an SSE comment: EventSource never shows a page a
                # comment. And with a data line, empty as it is: an event with no
                # data field is not dispatched either.
                yield "event: heartbeat\ndata:\n\n"
            await asyncio.sleep(STREAM_TICK_S)
    return StreamingResponse(gen(), media_type="text/event-stream")
