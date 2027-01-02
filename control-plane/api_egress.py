# SPDX-License-Identifier: Apache-2.0
"""Standing egress policy — the rules, and the leases a card granted.

Rules can be written, edited and revoked here directly, with no request behind them.
The pattern is then caller-supplied, so ``policy._rule_error`` is all that bounds it,
where a card's persist must pass that and be one of the held host's candidates. A
lease can only be revoked here: a timed grant with no card behind it would be a standing
rule somebody forgets they wrote.
"""
from __future__ import annotations

import time

import policy
import provenance
import store
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

router = APIRouter()


class RuleCreateRequest(BaseModel):
    # The widest input in the service: free text, not a pick from derived candidates.
    # ``create_rule`` validates and normalizes it.
    pattern: str
    action: str                    # allow | block
    # No default: a wrong guess would be a rule deciding for a population the operator
    # did not name, and a mis-scoped rule looks correct in the rules view.
    client_class: str
    # No ``source``: it is server-set to 'operator'. A caller that could set 'seed'
    # could write a rule ``revoke_rule`` refuses to delete.


class RuleExpectation(BaseModel):
    # The rule as the caller last saw it, required on every write that names a rule by
    # id (``_stale``). The id alone names whatever row holds it now, which a page left
    # open may never have shown.
    expected_pattern: str
    expected_action: str
    expected_client_class: str


class RuleEditRequest(RuleExpectation):
    # The TARGET state, not a delta, so both fields are required. An absent field
    # meaning "leave this alone" looks the same as one the caller meant to send, and
    # for ``action`` that ambiguity decides egress.
    pattern: str
    action: str                    # allow | block
    # No ``source``, as in ``RuleCreateRequest``. No ``client_class``: moving a rule
    # between classes takes policy from one population and gives it to another, two
    # changes under one audit row.


class RuleRevokeRequest(RuleExpectation):
    pass


# How a seed rule changes, for every refusal of one. The page says the same in its own
# copies (egress-rules.js, index.html), and the tests hold each to one wording.
_SEED_RULE_CHANGE = (
    "Editing policies/egress-allowlist.txt and rebuilding changes only a fresh store; "
    "changing or retiring a seed rule on an existing store takes a migration shipped "
    "with the code.")


def _landing_words(conn, pattern: str, client_class: str) -> tuple[str, list[str]]:
    """Where the hosts ``pattern`` names land now, in ``policy._decide``'s words for
    an audit reason, and the decisions alone, one per host or subtree named. Asked
    on the write's own connection before it commits, so it describes exactly the
    store the write produced: another rule or a lease may still decide a host whose
    rule just went (``policy._landing``).

    The subdomains are always qualified, even in the one-clause form: a narrower rule
    or lease under the wildcard can land a host there anywhere."""
    host, subtree = policy._landing(conn, pattern, client_class)
    if subtree is None:
        return f"for client class {client_class}, {pattern}: {host[1]}", [host[0]]
    apex = pattern[1:]
    subdomains = "its subdomains that no narrower rule or lease names"
    if subtree == host:
        return (f"for client class {client_class}, {apex} and {subdomains}: "
                f"{host[1]}"), [host[0], subtree[0]]
    return (f"for client class {client_class}, {apex}: {host[1]}; {subdomains}: "
            f"{subtree[1]}"), [host[0], subtree[0]]


def _stale(rule_id: int, row, req: RuleExpectation) -> JSONResponse | None:
    """A 409 when ``row`` is not the rule the caller saw, else None.

    Both writes need it, because both can widen: an edit can turn a block into an
    allow, and revoking a block can uncover a wider allow beneath it (a block outranks
    an allow in ``policy._decide``). A stale page aims either at a rule nobody chose,
    whether another operator changed it or a different rule now holds the id.

    The write repeats the check in its WHERE (``_RULE_AS_CHECKED``), since another
    connection can commit between this SELECT and it; ``_lost`` answers when it did."""
    current = (row["pattern"], row["action"], row["client_class"])
    if current == (getattr(req, "expected_pattern", None),
                   getattr(req, "expected_action", None),
                   getattr(req, "expected_client_class", None)):
        return None
    return _changed(rule_id, row)


_RULE_AS_CHECKED = "id=? AND pattern=? AND action=? AND client_class=?"


def _as_checked(rule_id: int, row) -> tuple:
    return (rule_id, row["pattern"], row["action"], row["client_class"])


def _lost(conn, rule_id: int) -> JSONResponse:
    """The answer to a write that matched no row: the rule moved after ``_stale``."""
    row = conn.execute("SELECT pattern, action, client_class FROM rules WHERE id=?",
                       (rule_id,)).fetchone()
    if row is None:
        return JSONResponse({"ok": False, "detail": "unknown rule"}, status_code=404)
    return _changed(rule_id, row)


def _changed(rule_id: int, row) -> JSONResponse:
    return JSONResponse(
        {"ok": False,
         "detail": f"rule {rule_id} changed since this page showed it: it is now "
                   f"{row['pattern']} ({row['action']}) for client class "
                   f"{row['client_class']}. Nothing was changed; reload the rules and "
                   f"try again.",
         "current": {"id": rule_id, "pattern": row["pattern"], "action": row["action"],
                     "client_class": row["client_class"]}},
        status_code=409)


@router.get("/api/egress/rules")
def api_rules() -> list[dict]:
    """Every standing rule — the policy that decides every request.

    UNPAGINATED: a truncated view of the complete policy would hide exactly what it
    exists to show, and rules are bounded in practice, unlike the audit table.

    Grouped by CLIENT CLASS, then blocks before allows, which is the order
    ``policy._decide`` applies. Alphabetical order would put one pattern's rules for
    two classes side by side, as if they interacted, which they never do."""
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT id, pattern, action, source, created_at, client_class FROM rules "
            "ORDER BY client_class, action DESC, pattern").fetchall()
    # `id` is served so edit and revoke name the exact row, rather than a pattern
    # that would have to normalize the same way twice to find it.
    return [dict(r, scope=policy._pattern_scope(r["pattern"])) for r in rows]


@router.post("/api/egress/rules")
def create_rule(req: RuleCreateRequest, request: Request) -> JSONResponse:
    """Write a standing rule directly, with no held request behind it — including a
    block before anything has asked.

    A stronger capability than ``api_approvals.resolve``, which can only answer a
    question something already asked, and without the two things that make a persist
    safe there:

      - The pattern is not picked from ``policy._persist_candidates``, so its breadth
        is bounded only by the allow-only wildcard refusals in
        ``policy._rule_error``, which a persist passes too.
      - The class is not read off an approvals row, so it is checked against
        ``policy._class_names``. An unlisted class writes a rule that matches nothing
        while reading as policy in force.

    An existing rule for the same (pattern, class) with the OPPOSITE action is a 409,
    never a silent replace, as on ``resolve``'s persist path. Changing a rule is
    ``edit_rule``, which records a before and an after."""
    actor = provenance._actor(request)
    pattern = policy._normalize_pattern(getattr(req, "pattern", "") or "")
    action = (getattr(req, "action", "") or "").strip().lower()
    client_class = (getattr(req, "client_class", "") or "").strip().lower()

    error = policy._rule_error(pattern, action)
    if error is not None:
        return JSONResponse({"ok": False, "detail": error}, status_code=400)
    classes = policy._class_names()
    if client_class not in classes:
        # `sandox` would insert, list and decide nothing. The refusal names the
        # configured classes, so it carries its own fix.
        return JSONResponse(
            {"ok": False,
             "detail": f"client class {client_class!r} is not configured; rules can "
                       f"be scoped to: {', '.join(classes) or '(none configured)'}",
             "client_classes": list(classes)}, status_code=400)

    with store._connect() as conn:
        existing = conn.execute(
            "SELECT id, action, source FROM rules WHERE pattern=? AND client_class=?",
            (pattern, client_class)).fetchone()
        if existing is not None and existing["action"] != action:
            # The UI shows `detail` verbatim, so it names a fix that works: a seed rule
            # can be neither edited nor revoked here.
            fix = (f"{_SEED_RULE_CHANGE} Or write a different pattern."
                   if existing["source"] == "seed" else
                   "Edit it, or revoke it first, or write a different pattern.")
            return JSONResponse(
                {"ok": False,
                 "detail": f"a standing rule for {pattern!r} already exists for client "
                           f"class {client_class!r} and {existing['action']}s it; "
                           f"nothing here replaces a rule. {fix}",
                 "conflict": {"id": existing["id"], "pattern": pattern,
                              "action": existing["action"], "source": existing["source"],
                              "client_class": client_class}},
                status_code=409)
        if existing is not None:
            # Already in force: not an error, but a non-write, so the caller does not
            # confirm a rule it did not create. ``source`` says whether it can be
            # revoked.
            return JSONResponse({"ok": True, "created": False, "already_present": True,
                                 "id": existing["id"], "pattern": pattern,
                                 "action": action, "source": existing["source"],
                                 "client_class": client_class})
        rule_id = conn.execute(
            "INSERT INTO rules(pattern, action, source, created_at, client_class) "
            "VALUES (?,?, 'operator', ?, ?)",
            (pattern, action, time.time(), client_class)).lastrowid
        # Not "now {action}s": an allow under a wider block is still denied.
        landing, decisions = _landing_words(conn, pattern, client_class)
        # Once written, this rule looks exactly like one approved at a card, so the
        # record is the only thing that says where it came from. The NORMALIZED pattern,
        # because that is what was stored and what decides.
        store._audit("create", conn=conn, stage="policy", host=pattern, actor=actor,
                     reason=f"{action} rule created; {pattern} "
                            f"({policy._pattern_scope(pattern)}); {landing}")
        conn.commit()
    return JSONResponse({"ok": True, "created": True, "already_present": False,
                         "id": rule_id, "pattern": pattern, "action": action,
                         "source": "operator", "client_class": client_class,
                         # The decisions too, so the page can tell an allow that
                         # decides nothing without parsing the words.
                         "landing": landing, "landing_decisions": decisions},
                        status_code=201)


@router.post("/api/egress/rules/{rule_id}/edit")
def edit_rule(rule_id: int, req: RuleEditRequest, request: Request) -> JSONResponse:
    """Change a standing rule's pattern or action in ONE operation.

    One UPDATE in one transaction, so there is no instant with the old rule gone and
    the new one not yet written. Revoke-then-create had that window: two audit rows
    for one intent, and every host under a wildcard being narrowed held meanwhile.
    The pattern is caller-supplied, so ``policy._rule_error`` validates it as in
    ``create_rule``.

    **Seed rules are refused**, as ``revoke_rule`` refuses them, and more firmly: an
    edited seed rule would stay, deciding, while ``policies/egress-allowlist.txt``
    says something else about the same host.

    ``created_at`` is untouched. It is the same rule on new terms, the audit row dates
    the change, and the rules view sorts on when policy came into force. The class is
    not editable (``RuleEditRequest``).

    **A stale edit is refused** (``_stale``)."""
    actor = provenance._actor(request)
    pattern = policy._normalize_pattern(getattr(req, "pattern", "") or "")
    action = (getattr(req, "action", "") or "").strip().lower()

    error = policy._rule_error(pattern, action)
    if error is not None:
        return JSONResponse({"ok": False, "detail": error}, status_code=400)
    if not store._bindable(rule_id):
        return JSONResponse({"ok": False, "detail": "unknown rule"},
                            status_code=404)

    with store._connect() as conn:
        row = conn.execute(
            "SELECT pattern, action, source, client_class FROM rules WHERE id=?",
            (rule_id,)).fetchone()
        if row is None:
            return JSONResponse({"ok": False, "detail": "unknown rule"},
                                status_code=404)
        stale = _stale(rule_id, row, req)
        if stale is not None:
            return stale
        if row["source"] == "seed":
            return JSONResponse(
                {"ok": False,
                 "detail": f"{row['pattern']} came from the policy seed and cannot be "
                           f"edited here. {_SEED_RULE_CHANGE}"},
                status_code=403)
        if row["pattern"] == pattern and row["action"] == action:
            # Already in force: a non-write, as in ``create_rule``, so no audit row
            # says policy moved when nothing did.
            return JSONResponse({"ok": True, "changed": False, "id": rule_id,
                                 "pattern": pattern, "action": action,
                                 "client_class": row["client_class"]})
        # Another rule on the target (pattern, class): a 409 here, where
        # ``UNIQUE(pattern, client_class)`` would raise an opaque 500. Excluding this
        # rule's own id is what lets an action-only change through.
        clash = conn.execute(
            "SELECT id, action, source FROM rules "
            "WHERE pattern=? AND client_class=? AND id<>?",
            (pattern, row["client_class"], rule_id)).fetchone()
        if clash is not None:
            fix = (f"{_SEED_RULE_CHANGE} Or write a different pattern."
                   if clash["source"] == "seed" else "Revoke one of them first.")
            return JSONResponse(
                {"ok": False,
                 "detail": f"another standing rule already covers {pattern!r} for "
                           f"client class {row['client_class']!r} and "
                           f"{clash['action']}s it; nothing here merges two rules. "
                           f"{fix}",
                 "conflict": {"id": clash["id"], "pattern": pattern,
                              "action": clash["action"], "source": clash["source"],
                              "client_class": row["client_class"]}},
                status_code=409)
        if not conn.execute(
                f"UPDATE rules SET pattern=?, action=? WHERE {_RULE_AS_CHECKED}",  # noqa: S608
                (pattern, action, *_as_checked(rule_id, row))).rowcount:
            return _lost(conn, rule_id)
        # As in ``create_rule``. After the UPDATE, which took the write lock, so no
        # other writer comes between this read and the commit.
        landing, decisions = _landing_words(conn, pattern, row["client_class"])
        # ONE row carrying both states. ``host`` is the NEW pattern, since that decides
        # from now on, and the reason says what it replaced and where its hosts land.
        store._audit("edit", conn=conn, stage="policy", host=pattern, actor=actor,
                     reason=f"rule edited; {row['pattern']} ({row['action']}) is "
                            f"now {pattern} ({action}, {policy._pattern_scope(pattern)}); "
                            f"{landing}")
        conn.commit()
    return JSONResponse({"ok": True, "changed": True, "id": rule_id,
                         "pattern": pattern, "action": action,
                         "client_class": row["client_class"],
                         "previous": {"pattern": row["pattern"],
                                      "action": row["action"]},
                         "landing": landing, "landing_decisions": decisions})


@router.post("/api/egress/rules/{rule_id}/revoke")
def revoke_rule(rule_id: int, req: RuleRevokeRequest,
                request: Request) -> JSONResponse:
    """Remove one operator-created rule.

    **Seed rules are refused here, not merely hidden in the UI.** Their source of
    truth is versioned and reviewed, and a click must not leave the store disagreeing
    with it: ``policies/egress-allowlist.txt`` for a fresh store, and a migration
    shipped with the code for an existing one. It also closes a trap: a boot loads the
    file whenever the table is empty, so if every rule could be revoked, the next
    restart would bring the whole seed back.

    Deletion, not a tombstone: the audit row is the history, and dead rows would have
    to be filtered by every reader, ``policy._decide`` included. A stale revoke is
    refused (``_stale``)."""
    actor = provenance._actor(request)
    if not store._bindable(rule_id):
        return JSONResponse({"ok": False, "detail": "unknown rule"},
                            status_code=404)
    with store._connect() as conn:
        row = conn.execute(
            "SELECT pattern, action, source, client_class FROM rules WHERE id=?",
            (rule_id,)).fetchone()
        if row is None:
            return JSONResponse({"ok": False, "detail": "unknown rule"},
                                status_code=404)
        stale = _stale(rule_id, row, req)
        if stale is not None:
            return stale
        if row["source"] == "seed":
            return JSONResponse(
                {"ok": False,
                 "detail": f"{row['pattern']} came from the policy seed and cannot "
                           f"be revoked here. {_SEED_RULE_CHANGE}"},
                status_code=403)
        if not conn.execute(f"DELETE FROM rules WHERE {_RULE_AS_CHECKED}",  # noqa: S608
                            _as_checked(rule_id, row)).rowcount:
            return _lost(conn, rule_id)
        # The reason says where the hosts land, which is a hold only when nothing else
        # decides them: a wider allow can still allow, a wider block still deny. The
        # class is named too, since a revoke touches ONE population and two classes can
        # each have a `.github.com` allow.
        landing, _ = _landing_words(conn, row["pattern"], row["client_class"])
        store._audit("revoke", conn=conn, stage="policy", host=row["pattern"],
                     actor=actor, reason=f"{row['action']} rule revoked; {landing}")
        conn.commit()
    return JSONResponse({"ok": True, "pattern": row["pattern"],
                         "action": row["action"],
                         "client_class": row["client_class"]})


# ── leases (human-facing) ───────────────────────────────────────────────────
# The timed half of egress policy: its own table (``store._LEASES_DDL``), and its own
# endpoints, answering "what am I allowing right now" where the rules answer "what
# have I permanently allowed".

@router.get("/api/egress/leases")
def api_leases() -> list[dict]:
    """The LIVE leases — every timed grant currently deciding requests.

    Expired rows are left out, not greyed out: they grant nothing. The grant path
    sweeps them (the lease branch of ``api_approvals.resolve``), so this filters only
    what lapsed since the last grant.

    Absolute ``expires_at``, never remaining seconds, which would change on every tick
    and defeat change-detection (``holds._saturation`` says the same). Unpaginated,
    like ``api_rules``, and bounded by how many cards a human can click."""
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT id, host, client_class, approval_id, created_at, expires_at, "
            "granted_by FROM leases WHERE expires_at > ? ORDER BY expires_at",
            (time.time(),)).fetchall()
    # Soonest to expire first: the one an operator might still act on, and the next
    # to disappear.
    return [dict(r) for r in rows]


@router.post("/api/egress/leases/{lease_id}/revoke")
def revoke_lease(lease_id: int, request: Request) -> JSONResponse:
    """End one timed grant early.

    This is what makes ``policy.LEASE_SECONDS`` an ergonomics number rather than a
    safety floor: without it a lease could only be waited out. No seed exemption, as
    every lease came from a click on a card. Deletion, not a tombstone, as in
    ``revoke_rule``; ``api_approvals.resolve`` records the grant and this its end.

    An ALREADY-EXPIRED row is deleted too and reported as such, not refused: the grant
    had ended, and a refusal would look like a bug.

    **It does not tear down an established connection.** The proxy authorizes once
    per CONNECT tunnel, so a tunnel opened while the lease was live keeps carrying
    requests (DESIGN.md, "A lease bounds authorization, not connection lifetime").
    Revoking stops the next connection, not this one."""
    actor = provenance._actor(request)
    now = time.time()
    if not store._bindable(lease_id):
        return JSONResponse({"ok": False, "detail": "unknown lease"},
                            status_code=404)
    with store._connect() as conn:
        # One write transaction, so the row the audit describes is the row deleted: a
        # second tab's revoke or the grant path's expired-lease sweep
        # (api_approvals.resolve) could otherwise delete it in between.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT host, client_class, expires_at, approval_id FROM leases "
            "WHERE id=?",
            (lease_id,)).fetchone()
        if row is None:
            conn.rollback()
            return JSONResponse({"ok": False, "detail": "unknown lease"},
                                status_code=404)
        conn.execute("DELETE FROM leases WHERE id=?", (lease_id,))
        # As for a rule, the reason says where the host lands: held only if no rule
        # decides it. A lease names one host, so it is asked about as a host, never
        # read as a pattern.
        decision = policy._decide_in(conn, row["host"], row["client_class"])
        was_live = row["expires_at"] > now
        store._audit(
            "revoke", conn=conn, stage="policy", host=row["host"], actor=actor,
            approval_id=row["approval_id"],
            reason=(f"lease revoked with "
                    f"{policy._short_duration(row['expires_at'] - now)} left; for client "
                    f"class {row['client_class']}, {row['host']}: {decision[1]}"
                    if was_live else
                    f"expired lease removed; it had already stopped deciding "
                    f"requests for {row['host']} from client class "
                    f"{row['client_class']}"))
        conn.commit()
    return JSONResponse({"ok": True, "host": row["host"],
                         "client_class": row["client_class"],
                         "was_live": was_live})
