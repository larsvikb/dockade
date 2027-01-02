# SPDX-License-Identifier: Apache-2.0
"""The egress proxy's question, ``POST /authorize`` — served on the authorize
listener and nowhere else (see app.py).

``policy._decide`` answers allow, deny or hold for the CLIENT CLASS asking (the
ingress network the caller reached the proxy on), so a rule written for one population
decides nothing for another. Allow and deny are audited and returned. A hold BLOCKS the
request until a human resolves it or CONTROL_HOLD_TIMEOUT elapses and default-denies;
the proxy only ever sees allow or deny, and with a deny, the ``refusal`` that says
whether anyone decided it. A request identical to one already held JOINS
it (``holds._group_key``), so a retrying agent raises one card, and one click can
release several waiting requests.
"""
from __future__ import annotations

import threading
import time
import uuid

import holds
import ingest
import policy
import store
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()

#: The reason for refusing a port outside ``store.SQLITE_INTEGERS``. The value is not
#: quoted: it can run to thousands of digits.
PORT_OUT_OF_RANGE = "the port is outside the range the store can record"


class AuthorizeRequest(BaseModel):
    host: str
    port: int | None = None
    proto: str | None = None
    client: str | None = None
    method: str | None = None
    url: str | None = None
    stage: str | None = None


class AuthorizeResponse(BaseModel):
    decision: str                  # allow | deny  (hold is resolved internally)
    reason: str
    # What a deny tells the requester, which the proxy turns into the response the
    # client sees: ``policy`` is an answer (a rule, a human rejection, a field that
    # cannot be recorded, a request with no client, a global hold cap at 0 or below,
    # which refuses every hold), ``unanswered`` a hold nobody decided in its window,
    # ``busy`` a hold a full cap refused to register. The last two are "ask again
    # later", the first is not. None on an allow. The reason stays the full record.
    refusal: str | None


def _decision_scope(status_row) -> str:
    """How far a human's decision reached, for the audit reason a released waiter
    writes. Read from the durable ``mode`` column, so it reports what was RECORDED
    rather than what was asked for. No row at all is the expiry path, whose reason
    does not use this.

    A lease states the configured duration, not its own deadline: that would be a
    second read of ``leases`` per released request, and the lease row already carries
    the exact instant (``/api/egress/leases``)."""
    mode = status_row["mode"] if status_row else None
    if mode == "persist":
        # Names the PATTERN, because "allow api.example.co.uk" and "allow .co.uk"
        # are the same click and very different policy. Read from the durable
        # column; a row that predates it says only that a rule was written.
        pattern = status_row["pattern"]
        return f"standing rule written: {pattern}" if pattern else "standing rule written"
    if mode == "present":
        # A persist that found the same rule in force and wrote nothing. The words the
        # card shows for it (``already_present`` in control-plane-ui/holds.js).
        return f"standing rule already in place: {status_row['pattern']}"
    if mode == "lease":
        return f"lease written, {policy._short_duration(policy.LEASE_SECONDS)}"
    return "this request only"


def _outcome(status_row) -> AuthorizeResponse:
    """What a waiter answers, from its card's row; None for a card this waiter expired.

    The STATUS, not "did I win the expiry UPDATE": grouped waiters wake together and
    only one wins it. Testing that alone would tell the losers that a human rejected
    their request."""
    scope = _decision_scope(status_row)
    if status_row is None or status_row["status"] == "expired":
        return AuthorizeResponse(decision="deny", refusal="unanswered",
                                 reason="no decision within hold timeout — default-deny")
    if status_row["status"] == "allowed":
        return AuthorizeResponse(decision="allow", refusal=None,
                                 reason=f"human approval ({scope})")
    # 'denied' (or any non-allowed terminal state) — default-deny
    return AuthorizeResponse(decision="deny", refusal="policy",
                             reason=f"human rejection ({scope})")


@router.post("/authorize", response_model=AuthorizeResponse)
def authorize(req: AuthorizeRequest) -> AuthorizeResponse:
    # Every answer, a 500 included, is one the proxy records as a line in its audit
    # file, so ingest can tell a file that stopped growing from a quiet proxy.
    try:
        return _answer(req)
    finally:
        ingest._expect_line("egress")


def _answer(req: AuthorizeRequest) -> AuthorizeResponse:
    # Derived once and carried through every write this request makes: the audit
    # rows, the approvals row, and through that row the rule a persist writes. So the
    # class that DECIDED the request is the one recorded, by construction.
    client_class = policy._client_class(req.client)
    # Before policy is read or a hold slot reserved: a field SQLite cannot bind, text or
    # port, would 500 the first query that took it, with no row written. ``port`` is what
    # a refusal's row records, whichever check refuses: NULL for one that cannot bind.
    port_fits = req.port is None or store._bindable(req.port)
    port = req.port if port_fits else None
    if store._unencodable(req.host, req.proto, req.client, req.method, req.url,
                          req.stage):
        decision, reason, lease_card = "deny", store.UNENCODABLE, None
    elif store._no_client(req.client):
        decision, reason, lease_card = "deny", store.NO_CLIENT, None
    elif not port_fits:
        decision, reason, lease_card = "deny", PORT_OUT_OF_RANGE, None
    else:
        decision, reason, lease_card = policy._ruling(req.host, client_class)

    if decision in ("allow", "deny"):
        store._audit(decision, stage=req.stage, host=req.host, port=port,
                     proto=req.proto, client=req.client, client_class=client_class,
                     method=req.method, url=req.url, approval_id=lease_card,
                     reason=reason)
        return AuthorizeResponse(decision=decision, reason=reason,
                                 refusal="policy" if decision == "deny" else None)

    # HOLD, bounded. The cap check and the reservation are one atomic step, so
    # concurrent holds cannot race past a cap; over the global or per-client cap this
    # fails CLOSED at once rather than blocking another worker.
    slot = holds._reserve_hold(uuid.uuid4().hex, threading.Event(), req.client,
                               req.host, req.port, req.proto)
    if slot.refused is not None:
        store._audit("deny", stage=req.stage, host=req.host, port=req.port,
                     proto=req.proto, client=req.client, client_class=client_class,
                     method=req.method, url=req.url, reason=slot.refused)
        return AuthorizeResponse(decision="deny", reason=slot.refused,
                                 refusal=slot.refusal)
    approval_id, event = slot.approval_id, slot.event

    # The slot is RESERVED from here, and the `finally` is what gives it back. A leaked
    # reservation leaves `_GROUPS` naming this approval id, so every later request with
    # the same (client, host, port, proto) joins a card with no approvals row and no
    # waiter: it blocks out the window and default-denies as if the operator ignored
    # it, and nothing for that destination can be approved until a restart. Enough of
    # them exhaust MAX_WAITERS and fail every sandbox's holds closed. The store write
    # below is the reachable trigger (a full disk, a lock past the busy timeout).
    #
    # A failure to raise the card leaves neither it nor its `hold` row, and audits
    # nothing here: the 500 makes the proxy's `_authorize` fail closed, and the proxy
    # records the denial in its own stream, which is ingested. A failure after it has
    # left a card, so the last waiter to go retires that with a deny row of its own.
    settled = False
    try:
        # Audited PER REQUEST, joined or not, with this request's own method and url:
        # grouping belongs to the screen and the worker pool, never to the record. A
        # joiner's reason names the card, so the log shows why four requests got one
        # decision. A joiner changes nothing, so its row stands alone.
        if slot.joined:
            store._audit("hold", stage=req.stage, host=req.host, port=req.port,
                         proto=req.proto, client=req.client, client_class=client_class,
                         method=req.method, url=req.url, approval_id=approval_id,
                         reason=f"joined hold {approval_id} — duplicate of a request "
                                "already awaiting approval")
        else:
            now = time.time()
            with store._connect() as conn:
                conn.execute(
                    "INSERT INTO approvals(id, ts, host, port, proto, client, "
                    "client_class, method, url, status) "
                    "VALUES (?,?,?,?,?,?,?,?,?, 'pending')",
                    (approval_id, now, req.host, req.port, req.proto, req.client,
                     client_class, req.method, req.url))
                store._audit("hold", conn=conn, stage=req.stage, host=req.host,
                             port=req.port, proto=req.proto, client=req.client,
                             client_class=client_class, method=req.method, url=req.url,
                             approval_id=approval_id, reason="held for approval")
                conn.commit()

        # Block until a human resolves this hold or the window elapses. The wakeup is
        # advisory; the DURABLE approvals row is the outcome. This timeout and
        # ``resolve`` each flip the row out of 'pending' with a conditional UPDATE
        # (…WHERE status='pending'), so exactly one of them decides and the other reads
        # its row. Otherwise a resolve landing as the hold times out could leave the
        # row 'allowed', and a rule written, while the agent is told 'deny'.
        # The card's remaining window, not a fresh one (``holds._PENDING_DEADLINE``),
        # so every waiter on a card wakes at once and races harmlessly for the expiry.
        event.wait(max(0.0, slot.deadline - time.monotonic()))
        with store._connect() as conn:
            expired = conn.execute(
                "UPDATE approvals SET status='expired', resolved_at=? "
                "WHERE id=? AND status='pending'", (time.time(), approval_id)).rowcount
            status_row = None if expired else conn.execute(
                "SELECT status, mode, resolved_by, pattern FROM approvals WHERE id=?",
                (approval_id,)).fetchone()
            answer = _outcome(status_row)
            # The resolver's provenance (`control-plane/provenance.py`): `peer=` tells a
            # request through the relay from a direct API call, and `via-ui=` is the
            # relay's assertion (for a host browser, Docker's bridge gateway rather than
            # a host user); neither tells a human's click from a host process using the
            # relay. NULL when nobody resolved it: the hold expired.
            store._audit(answer.decision, conn=conn, stage=req.stage, host=req.host,
                         port=req.port, proto=req.proto, client=req.client,
                         client_class=client_class,
                         actor=status_row["resolved_by"] if status_row else None,
                         method=req.method, url=req.url, approval_id=approval_id,
                         reason=answer.reason)
            conn.commit()
        if expired:
            # Only the waiter that WON the expiry closes the group, and it does so
            # before releasing its slot: the card is now decided, so nothing may still
            # join it.
            holds._close_group(approval_id)
        settled = True
    finally:
        last = holds._release_hold(approval_id)
        if last and not settled:
            holds._retire_abandoned_card(
                "approvals", approval_id, stage=req.stage, host=req.host, port=req.port,
                proto=req.proto, client=req.client, client_class=client_class,
                method=req.method, url=req.url)
    return answer
