# SPDX-License-Identifier: Apache-2.0
"""MCP gateway policy — the servers the gateway may dial, what each one's tools may
do, and the pins that answer a tool's asks in advance. On the management listener
only, like everything that grants.

Tool policy is CONFIGURATION FIRST: an operator states what a server's tools may do
before anything calls one. Egress is the opposite, with rules accumulating from
approvals (control-plane/DESIGN.md, "Tool policy gets its own table"), so here the
config surface is the primary path rather than a retrofit.
"""
from __future__ import annotations

import json
import re
import time

import inventory
import policy
import provenance
import store
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

router = APIRouter()


class ServerCreateRequest(BaseModel):
    # Registers a server, and starts nothing: compose declares it and a human brings
    # the container up.
    server: str
    # The auth descriptor. The default is the preferred case: the server holds its
    # own credential and the gateway injects nothing. `header` is for a server that
    # refuses that, and needs both fields below (``policy._auth_descriptor_error``).
    auth_type: str = "none"
    auth_header: str | None = None
    auth_template: str | None = None
    # Where the server listens. Defaulted to the first catalogue server's, so a
    # caller that predates the fields registers what it always did.
    port: int = policy.DEFAULT_PORT
    path: str = policy.DEFAULT_PATH
    # No ``enabled``: a registration that arrived enabled would introduce a server and
    # open it in one call, under one audit row.


class ServerEditRequest(BaseModel):
    # The TARGET state, as with ``api_egress.RuleEditRequest``: an absent field meaning
    # "leave this alone" looks the same as one a caller meant to send.
    enabled: bool
    auth_type: str = "none"
    auth_header: str | None = None
    auth_template: str | None = None
    # REQUIRED, where the auth fields default: a caller that leaves them out is
    # refused rather than moved back to the default endpoint without noticing.
    port: int
    path: str


class ToolRuleCreateRequest(BaseModel):
    server: str
    tool: str
    action: str                    # allow | deny | ask
    # Run then ask: make the call before its card and show its held result there
    # (``api_tool._runs_first``). Only under `ask`; refused with any other action.
    run_first: bool = False


class ToolRuleEditRequest(BaseModel):
    # ACTION and run first only. A tool rule's identity is (server, tool): changing
    # either retires one rule and writes another, which is two changes under one audit
    # row.
    action: str
    # The target state of run first. None keeps it while the action stays `ask`; an
    # action that leaves `ask` clears it either way, so moving a rule to allow and
    # back to ask does not quietly start running calls first again.
    run_first: bool | None = None
    # The rule as the caller last saw it, as on ``api_egress.RuleEditRequest``.
    expected_server: str
    expected_tool: str
    expected_action: str


def _server_view(row) -> dict:
    """One `mcp_servers` row as the API serves it: `enabled` as a boolean SQLite
    cannot store, and the auth descriptor nested so it reads as the one object it is
    rather than three flat columns that happen to share a prefix."""
    return {"server": row["server"], "enabled": bool(row["enabled"]),
            "auth": {"type": row["auth_type"], "header": row["auth_header"],
                     "template": row["auth_template"]},
            "endpoint": {"port": row["port"], "path": row["path"]},
            "created_at": row["created_at"]}


def _descriptor(req) -> tuple[str, str, str]:
    """The auth descriptor off a request, normalized. Empty strings rather than None,
    so ``policy._auth_descriptor_error`` has one falsy value to test instead of two."""
    return ((getattr(req, "auth_type", "") or "").strip().lower(),
            (getattr(req, "auth_header", "") or "").strip(),
            (getattr(req, "auth_template", "") or "").strip())


def _endpoint(req) -> tuple[int, str]:
    """The endpoint off a request, the path stripped as the descriptor's fields are."""
    return getattr(req, "port", None), (getattr(req, "path", "") or "").strip()


@router.get("/api/mcp/servers")
def api_mcp_servers() -> list[dict]:
    """The registered servers, with how many tool rules each one carries.

    Unpaginated, like ``api_egress.api_rules``: a truncated view of the complete
    configuration hides what it exists to show. The count is what tells a server with
    no rules, whose every tool is denied, from a broken one."""
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT server, enabled, auth_type, auth_header, auth_template, "
            "created_at, port, path FROM mcp_servers ORDER BY server").fetchall()
        counts = {r["server"]: r["n"] for r in conn.execute(
            "SELECT server, COUNT(*) AS n FROM tool_rules GROUP BY server")}
    return [dict(_server_view(r), tool_rules=counts.get(r["server"], 0)) for r in rows]


@router.post("/api/mcp/servers")
def create_mcp_server(req: ServerCreateRequest, request: Request) -> JSONResponse:
    """Register a server so policy can be written about it. Starts nothing.

    The operator names the server by its container name, as `mcp-servers.yml` or, for a
    server outside the catalogue, a compose project of the operator's own declares it,
    because enumerating what runs would need a docker socket on this container. So only the name's SHAPE
    is checked (``policy._server_name_error``). A typo registers a server with nothing
    behind it, which the inventory reports as unreachable once it is enabled: visible,
    and granting nothing.

    Registered is not enabled. A fresh row is disabled with no tool rules, so the
    gateway will not dial it and would deny every tool if it did."""
    actor = provenance._actor(request)
    server = (getattr(req, "server", "") or "").strip().lower()
    auth_type, header, template = _descriptor(req)
    port, path = _endpoint(req)

    error = policy._server_name_error(server)
    if error is None:
        error = policy._auth_descriptor_error(auth_type, header, template)
    if error is None:
        error = policy._endpoint_error(port, path)
    if error is not None:
        return JSONResponse({"ok": False, "detail": error}, status_code=400)

    with store._connect() as conn:
        if conn.execute("SELECT 1 FROM mcp_servers WHERE server=?",
                        (server,)).fetchone() is not None:
            # Not a silent replace, as ``api_egress.create_rule`` refuses one: it would
            # overwrite an auth descriptor, a credential swap with no before in the
            # record. ``edit_mcp_server`` records one.
            return JSONResponse(
                {"ok": False,
                 "detail": f"server {server!r} is already registered; nothing here "
                           f"replaces a registration. Edit it, or revoke it first."},
                status_code=409)
        conn.execute(
            "INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
            "auth_template, created_at, port, path) VALUES (?, 0, ?, ?, ?, ?, ?, ?)",
            (server, auth_type, header or None, template or None, time.time(),
             port, path))
        conn.commit()

    store._audit("create", stage="mcp-server", server=server, actor=actor,
                 reason=f"MCP server {server} registered; disabled, "
                        f"auth {auth_type}, dialled on :{port}{path}, no tools "
                        f"permitted until rules are written")
    return JSONResponse({"ok": True, "created": True, "server": server,
                         "enabled": False,
                         "auth": {"type": auth_type, "header": header or None,
                                  "template": template or None},
                         "endpoint": {"port": port, "path": path}},
                        status_code=201)


@router.post("/api/mcp/servers/{server}/edit")
def edit_mcp_server(server: str, req: ServerEditRequest,
                    request: Request) -> JSONResponse:
    """Enable or disable a server, and change how and where the gateway dials it.

    One operation, because it is one configuration: enabled with a descriptor that
    does not resolve, a server fails as though policy refused it, and two calls would
    leave that window open in either order. Disabling is the blunt way back: the
    gateway stops dialling the server at all, where revoking a tool rule returns one
    tool to deny."""
    actor = provenance._actor(request)
    server = (server or "").strip().lower()
    enabled = bool(getattr(req, "enabled", False))
    auth_type, header, template = _descriptor(req)
    port, path = _endpoint(req)

    with store._connect() as conn:
        row = conn.execute(
            "SELECT server, enabled, auth_type, auth_header, auth_template, "
            "created_at, port, path FROM mcp_servers WHERE server=?",
            (server,)).fetchone()
        if row is None:
            return JSONResponse({"ok": False, "detail": "unknown server"},
                                status_code=404)
        same_descriptor = (row["auth_type"] == auth_type
                           and (row["auth_header"] or "") == header
                           and (row["auth_template"] or "") == template)
        # Disabling stays possible with a descriptor stored before a check refused it:
        # the UI's toggle echoes the stored one back, and a server that cannot be
        # switched off has lost the blunt way back. Only that echo skips the check; a
        # changed descriptor is validated whatever ``enabled`` says.
        error = None
        if enabled or not same_descriptor:
            error = policy._auth_descriptor_error(auth_type, header, template)
        if error is None:
            error = policy._endpoint_error(port, path)
        if error is not None:
            return JSONResponse({"ok": False, "detail": error}, status_code=400)
        before = _server_view(row)
        if (before["enabled"] == enabled and same_descriptor
                and row["port"] == port and row["path"] == path):
            # Asked for what is already configured — a non-write, reported as one, so
            # the audit trail does not claim the surface moved when it did not.
            return JSONResponse({"ok": True, "changed": False, **before})
        conn.execute(
            "UPDATE mcp_servers SET enabled=?, auth_type=?, auth_header=?, "
            "auth_template=?, port=?, path=? WHERE server=?",
            (1 if enabled else 0, auth_type, header or None, template or None,
             port, path, server))
        conn.commit()
        after = _server_view(conn.execute(
            "SELECT server, enabled, auth_type, auth_header, auth_template, "
            "created_at, port, path FROM mcp_servers WHERE server=?",
            (server,)).fetchone())

    # ONE row carrying both states, as ``api_egress.edit_rule`` writes. The header
    # name and template are recorded as changed or not, never as text: a token pasted
    # into either before the check refused it would otherwise land in the append-only
    # audit. Their values are in `mcp_servers`.
    header_moved = "changed" if (row["auth_header"] or "") != header else "unchanged"
    template_moved = ("changed" if (row["auth_template"] or "") != template
                      else "unchanged")
    store._audit("edit", stage="mcp-server", server=server, actor=actor,
                 reason=f"MCP server {server} edited; "
                        f"enabled {before['enabled']} -> {after['enabled']}, "
                        f"auth {before['auth']['type']} -> {after['auth']['type']} "
                        f"(header {header_moved}, template {template_moved}), "
                        f"endpoint :{before['endpoint']['port']}"
                        f"{before['endpoint']['path']} -> :{after['endpoint']['port']}"
                        f"{after['endpoint']['path']}")
    return JSONResponse({"ok": True, "changed": True, **after,
                         "previous": before})


@router.post("/api/mcp/servers/{server}/revoke")
def revoke_mcp_server(server: str, request: Request) -> JSONResponse:
    """Remove a registration entirely.

    **Refused while the server still has tool rules**, rather than cascading. Deleting
    them could not grant (an unconfigured tool is denied), but it would unmake
    standing policy the operator cannot see from the button, with no undo and only an
    audit row as the record. Disabling stops a server without touching its policy,
    which is usually what is wanted."""
    actor = provenance._actor(request)
    server = (server or "").strip().lower()
    with store._connect() as conn:
        row = conn.execute("SELECT server, enabled FROM mcp_servers WHERE server=?",
                           (server,)).fetchone()
        if row is None:
            return JSONResponse({"ok": False, "detail": "unknown server"},
                                status_code=404)
        rules = conn.execute("SELECT COUNT(*) FROM tool_rules WHERE server=?",
                             (server,)).fetchone()[0]
        if rules:
            return JSONResponse(
                {"ok": False,
                 "detail": f"server {server!r} still has {rules} tool rule(s); "
                           f"nothing here deletes standing policy as a side effect. "
                           f"Revoke them first, or disable the server instead.",
                 "tool_rules": rules},
                status_code=409)
        conn.execute("DELETE FROM mcp_servers WHERE server=?", (server,))
        conn.commit()

    store._audit("revoke", stage="mcp-server", server=server, actor=actor,
                 reason=f"MCP server {server} registration revoked; the "
                        f"gateway will no longer dial it")
    return JSONResponse({"ok": True, "server": server})


@router.get("/api/mcp/inventory")
def api_mcp_inventory() -> dict:
    """What each server last said it exposes, for an operator choosing rules.

    From MEMORY (``inventory`` says why), so empty until a gateway has pushed,
    including after a restart; ``seen_at`` says how fresh each entry is. OBSERVATION,
    not policy: nothing here is permitted. It stays apart from the rules because one
    is a server's claim and the other an operator's decision."""
    return inventory.snapshot()


@router.get("/api/mcp/rules")
def api_mcp_rules() -> list[dict]:
    """Standing tool policy — what each registered server's tools may do.

    Grouped by server, then allow, ask, deny, so the widest grants read first.
    ``api_egress.api_rules`` puts blocks first because a block beats an allow; a tool
    matches at most one rule, so nothing competes here.

    Tools with no rule are absent. They are denied, and they are the ones most in
    need of a decision; the caller finds them by joining against
    ``/api/mcp/inventory``. ``run_first`` is the operator's flag as stored, true only as
    exactly 1, as ``policy._run_first_rule`` reads it; whether it takes effect also
    needs the server's read-only hint, which the inventory carries."""
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT id, server, tool, action, source, created_at, run_first "
            "FROM tool_rules "
            "ORDER BY server, CASE action WHEN 'allow' THEN 0 WHEN 'ask' THEN 1 "
            "ELSE 2 END, tool").fetchall()
    return [dict(r, run_first=r["run_first"] == 1) for r in rows]


def _run_first_error(action: str, run_first: object) -> str | None:
    """Why ``run_first`` cannot be set beside ``action``, or None if it can."""
    if run_first is not None and not isinstance(run_first, bool):
        return "run_first must be true or false"
    if run_first and action != "ask":
        return (f"run first applies only to a rule that asks: a call is made before "
                f"its card and released on approval, and a rule that is {action!r} "
                f"raises no card")
    return None


@router.post("/api/mcp/rules")
def create_mcp_rule(req: ToolRuleCreateRequest, request: Request) -> JSONResponse:
    """Write a standing tool rule.

    An explicit ``deny`` is worth writing though an unconfigured tool is already
    denied: the row tells "reviewed and refused" from "never looked at", which the
    gateway treats alike and an operator does not."""
    actor = provenance._actor(request)
    server = (getattr(req, "server", "") or "").strip().lower()
    tool = (getattr(req, "tool", "") or "").strip()
    action = (getattr(req, "action", "") or "").strip().lower()
    run_first = getattr(req, "run_first", False)

    error = policy._tool_rule_error(tool, action) or _run_first_error(action, run_first)
    if error is not None:
        return JSONResponse({"ok": False, "detail": error}, status_code=400)
    run_first = bool(run_first)

    with store._connect() as conn:
        if conn.execute("SELECT 1 FROM mcp_servers WHERE server=?",
                        (server,)).fetchone() is None:
            # Checked for EXISTENCE, as ``api_egress.create_rule`` refuses an unknown
            # class: a rule for a server nobody registered decides nothing while
            # reading as policy in force.
            return JSONResponse(
                {"ok": False,
                 "detail": f"no MCP server named {server!r} is registered; register "
                           f"it before writing policy about its tools"},
                status_code=400)
        existing = conn.execute(
            "SELECT id, action, run_first FROM tool_rules WHERE server=? AND tool=?",
            (server, tool)).fetchone()
        if existing is not None and (existing["action"] != action
                                     or (existing["run_first"] == 1) != run_first):
            return JSONResponse(
                {"ok": False,
                 "detail": f"a rule for {tool!r} on {server!r} already exists and "
                           f"{_rule_words(existing['action'], existing['run_first'])}; "
                           f"nothing here replaces a rule. Edit it, or revoke it "
                           f"first.",
                 "conflict": {"id": existing["id"], "server": server, "tool": tool,
                              "action": existing["action"],
                              "run_first": existing["run_first"] == 1}},
                status_code=409)
        if existing is not None:
            return JSONResponse({"ok": True, "created": False, "already_present": True,
                                 "id": existing["id"], "server": server, "tool": tool,
                                 "action": action, "run_first": run_first})
        rule_id = conn.execute(
            "INSERT INTO tool_rules(server, tool, action, source, created_at, "
            "run_first) VALUES (?,?,?, 'operator', ?, ?)",
            (server, tool, action, time.time(), 1 if run_first else 0)).lastrowid
        conn.commit()

    store._audit("create", stage="tool-policy", server=server, tool=tool,
                 actor=actor,
                 reason=f"tool rule created; {tool} on {server} now "
                        f"{_rule_words(action, run_first)}")
    return JSONResponse({"ok": True, "created": True, "already_present": False,
                         "id": rule_id, "server": server, "tool": tool,
                         "action": action, "run_first": run_first,
                         "source": "operator"}, status_code=201)


def _rule_words(action: str, run_first: object) -> str:
    """A rule's action as its audit reason says it: "asks", or "asks, running the call
    first" where the flag is exactly 1 or True."""
    return f"{action}s" + (", running the call first" if run_first == 1 else "")


def _tool_rule_changed(rule_id: int, row) -> JSONResponse:
    return JSONResponse(
        {"ok": False,
         "detail": f"rule {rule_id} changed since this page showed it: it is now "
                   f"{row['tool']} on {row['server']}, {row['action']}. Nothing was "
                   f"changed; reload the rules and try again.",
         "current": {"id": rule_id, "server": row["server"], "tool": row["tool"],
                     "action": row["action"]}},
        status_code=409)


@router.post("/api/mcp/rules/{rule_id}/edit")
def edit_mcp_rule(rule_id: int, req: ToolRuleEditRequest,
                  request: Request) -> JSONResponse:
    """Move a tool between deny, ask and allow — the operator's actual workflow.

    Only the action changes (``ToolRuleEditRequest``), so the key is untouched and
    cannot collide with another row. A stale edit is refused, as
    ``api_egress.edit_rule`` refuses one."""
    actor = provenance._actor(request)
    action = (getattr(req, "action", "") or "").strip().lower()
    wanted = getattr(req, "run_first", None)
    if not store._bindable(rule_id):
        return JSONResponse({"ok": False, "detail": "unknown rule"},
                            status_code=404)

    with store._connect() as conn:
        row = conn.execute(
            "SELECT server, tool, action, run_first FROM tool_rules WHERE id=?",
            (rule_id,)).fetchone()
        if row is None:
            return JSONResponse({"ok": False, "detail": "unknown rule"},
                                status_code=404)
        current = (row["server"], row["tool"], row["action"])
        if current != (getattr(req, "expected_server", None),
                       getattr(req, "expected_tool", None),
                       getattr(req, "expected_action", None)):
            return _tool_rule_changed(rule_id, row)
        error = (policy._tool_rule_error(row["tool"], action)
                 or _run_first_error(action, wanted))
        if error is not None:
            return JSONResponse({"ok": False, "detail": error}, status_code=400)
        was_first = row["run_first"] == 1
        # Kept while the rule keeps asking and nothing says otherwise; cleared when it
        # leaves `ask`.
        run_first = (action == "ask" and (was_first if wanted is None else wanted))
        if row["action"] == action and was_first == run_first:
            return JSONResponse({"ok": True, "changed": False, "id": rule_id,
                                 "server": row["server"], "tool": row["tool"],
                                 "action": action, "run_first": run_first})
        # Conditioned on the row as checked, as ``api_egress._stale`` explains, the
        # flag included.
        if not conn.execute(
                "UPDATE tool_rules SET action=?, run_first=? "
                "WHERE id=? AND server=? AND tool=? AND action=? AND run_first IS ?",
                (action, 1 if run_first else 0, rule_id, *current,
                 row["run_first"])).rowcount:
            moved = conn.execute(
                "SELECT server, tool, action FROM tool_rules WHERE id=?",
                (rule_id,)).fetchone()
            if moved is None:
                return JSONResponse({"ok": False, "detail": "unknown rule"},
                                    status_code=404)
            return _tool_rule_changed(rule_id, moved)
        conn.commit()

    store._audit("edit", stage="tool-policy", server=row["server"], tool=row["tool"],
                 actor=actor,
                 reason=f"tool rule edited; {row['tool']} on "
                        f"{row['server']} was {_rule_words(row['action'], was_first)}, "
                        f"now {_rule_words(action, run_first)}")
    return JSONResponse({"ok": True, "changed": True, "id": rule_id,
                         "server": row["server"], "tool": row["tool"],
                         "action": action, "run_first": run_first,
                         "previous": {"action": row["action"],
                                      "run_first": was_first}})


@router.post("/api/mcp/rules/{rule_id}/revoke")
def revoke_mcp_rule(rule_id: int, request: Request) -> JSONResponse:
    """Remove one tool rule, returning that tool to the default: DENY, where a revoked
    egress rule returns its host to a hold. So revoking here can only narrow, and the
    audit reason names where the tool ends up. Nothing seeds this table, so there is
    no seed to refuse, as ``api_egress.revoke_rule`` does.

    **Refused while the tool still has live pins**, as ``revoke_mcp_server`` refuses a
    server with rules. A pin outliving its rule decides nothing, until a rule for the
    same tool comes back as `ask` and brings it back with it. An EXPIRED pin can never
    decide again, so it holds nothing back, and it goes with the rule."""
    actor = provenance._actor(request)
    now = time.time()
    if not store._bindable(rule_id):
        return JSONResponse({"ok": False, "detail": "unknown rule"},
                            status_code=404)
    with store._connect() as conn:
        # One write transaction, so the row the audit describes is the row deleted: an
        # edit in between could otherwise change its action.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT server, tool, action FROM tool_rules WHERE id=?",
            (rule_id,)).fetchone()
        if row is None:
            conn.rollback()
            return JSONResponse({"ok": False, "detail": "unknown rule"},
                                status_code=404)
        # The pin check is IN the delete, so a pin written from a card between a count
        # and the delete cannot be left behind (``holds._resolve_tool_ask_pinned``).
        deleted = conn.execute(
            "DELETE FROM tool_rules WHERE id=? AND NOT EXISTS "
            "(SELECT 1 FROM tool_pins WHERE server=? AND tool=? "
            "AND (expires_at IS NULL OR expires_at > ?))",
            (rule_id, row["server"], row["tool"], now)).rowcount
        if not deleted:
            pins = conn.execute(
                "SELECT COUNT(*) FROM tool_pins WHERE server=? AND tool=? "
                "AND (expires_at IS NULL OR expires_at > ?)",
                (row["server"], row["tool"], now)).fetchone()[0]
            conn.rollback()
            return JSONResponse(
                {"ok": False,
                 "detail": f"{row['tool']} on {row['server']} still has {pins} "
                           f"pin(s); nothing here deletes standing policy as a side "
                           f"effect. Revoke them first, or edit the rule instead.",
                 "tool_pins": pins},
                status_code=409)
        lapsed = conn.execute(
            "DELETE FROM tool_pins WHERE server=? AND tool=? AND expires_at <= ?",
            (row["server"], row["tool"], now)).rowcount
        conn.commit()

    store._audit("revoke", stage="tool-policy", server=row["server"], tool=row["tool"],
                 actor=actor,
                 reason=f"tool rule revoked; {row['tool']} on "
                        f"{row['server']} was {row['action']}, now unconfigured and "
                        f"therefore denied"
                        + (f"; {lapsed} expired pin(s) removed with it" if lapsed
                           else ""))
    return JSONResponse({"ok": True, "id": rule_id, "server": row["server"],
                         "tool": row["tool"], "action": row["action"]})


@router.get("/api/mcp/pins")
def api_mcp_pins() -> list[dict]:
    """Every pinned allow that has not expired, with whether it decides anything now.

    ``decides`` is the conditions ``policy._decide_tool`` reads a pin under, so the
    view cannot call a pin live that the decision passes over: the tool's rule is
    `ask`, its server is enabled, and the row holds a pin set bound to a digest of the
    tool's arguments. ``pins`` is None for a row that holds no pin set
    (``policy._parse_pins``), and ``bound`` false for one with no digest. Which digest
    a call is made under is per call, so it is not among them. ``schema_moved`` is
    display only: the inventory's latest digest for the tool differs from the pin's,
    so calls the gateway makes under it get a card until the pin is pinned again. An
    expired pin is left out rather than listed as deciding nothing, as
    ``api_egress.api_leases`` leaves out an expired lease: nothing will make it decide
    again.

    ``pins_json`` is the row as stored, for the page to show without parsing: a
    browser's JSON.parse rounds an integer past 2^53, and a pin is compared exactly.
    ``expires_at`` is absolute, None for a permanent pin. ``sandbox_prefix`` is which
    sandbox a timed pin answers, as the prefix that sandbox printed at boot, cut in
    the query so the whole id never leaves the store; None for a permanent pin, which
    answers every sandbox."""
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT p.id, p.server, p.tool, p.pins_json, p.approval_id, "
            "p.created_at, p.granted_by, p.expires_at, p.schema_digest, r.action, "
            "s.enabled, NULLIF(substr(p.sandbox, 1, ?), '') AS sandbox_prefix "
            "FROM tool_pins p "
            "LEFT JOIN tool_rules r ON r.server = p.server AND r.tool = p.tool "
            "LEFT JOIN mcp_servers s ON s.server = p.server "
            "WHERE p.expires_at IS NULL OR p.expires_at > ? "
            "ORDER BY p.server, p.tool, p.id",
            (policy.SANDBOX_PREFIX, time.time())).fetchall()
    seen = inventory.snapshot()
    out = []
    for r in rows:
        pins = policy._parse_pins(r["pins_json"])
        bound = r["schema_digest"] is not None
        current = ((seen.get(r["server"]) or {}).get("digests") or {}).get(r["tool"])
        out.append({"id": r["id"], "server": r["server"], "tool": r["tool"],
                    "pins": pins, "pins_json": r["pins_json"], "rule": r["action"],
                    "decides": (pins is not None and bound and r["action"] == "ask"
                                and bool(r["enabled"])),
                    "bound": bound,
                    "schema_moved": (bound and current is not None
                                     and current != r["schema_digest"]),
                    "approval_id": r["approval_id"], "created_at": r["created_at"],
                    "granted_by": r["granted_by"], "expires_at": r["expires_at"],
                    "sandbox_prefix": r["sandbox_prefix"]})
    return out


@router.post("/api/mcp/pins/{pin_id}/revoke")
def revoke_mcp_pin(pin_id: int, request: Request) -> JSONResponse:
    """Remove one pin, so the calls it answered go back to the tool's rule. Revoking a
    pin can only narrow: the most it takes away is an answer a card can give again.

    An ALREADY-EXPIRED pin is removed too and reported as such, not refused, as
    ``api_egress.revoke_lease`` treats a lapsed lease: the pin was listed when the page
    last loaded, and a refusal would look like a bug."""
    actor = provenance._actor(request)
    now = time.time()
    if not store._bindable(pin_id):
        return JSONResponse({"ok": False, "detail": "unknown pin"},
                            status_code=404)
    with store._connect() as conn:
        # One write transaction, so the row the audit describes is the row deleted: a
        # pinned grant in between could otherwise extend it.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT server, tool, pins_json, expires_at, approval_id, sandbox "
            "FROM tool_pins WHERE id=?",
            (pin_id,)).fetchone()
        if row is None:
            conn.rollback()
            return JSONResponse({"ok": False, "detail": "unknown pin"},
                                status_code=404)
        conn.execute("DELETE FROM tool_pins WHERE id=?", (pin_id,))
        conn.commit()

    pins = policy._parse_pins(row["pins_json"])
    fields = ", ".join(sorted(pins)) if pins else "an unreadable pin set"
    expires_at = row["expires_at"]
    was_live = expires_at is None or expires_at > now
    # Which sandboxes it answered, by prefix, as its create, extend and rebind say.
    left = ("" if expires_at is None or not was_live
            else f" with {policy._short_duration(expires_at - now)} left, "
                 f"{policy._sandbox_words(row['sandbox'])}")
    store._audit("revoke", stage="tool-policy", server=row["server"], tool=row["tool"],
                 actor=actor, approval_id=row["approval_id"],
                 reason=(f"pin {pin_id} revoked{left}; {row['tool']} on "
                         f"{row['server']} pinned on {fields} is decided by its rule "
                         f"again" if was_live else
                         f"expired pin {pin_id} removed; it had already stopped "
                         f"answering {row['tool']} on {row['server']} pinned on "
                         f"{fields}"))
    return JSONResponse({"ok": True, "id": pin_id, "server": row["server"],
                         "tool": row["tool"], "was_live": was_live})


# ── Policy export ────────────────────────────────────────────────────────────
# The server registrations, tool rules and permanent pins as one file
# (control-plane/DESIGN.md, "The policy export"). Each pattern below is the shape a
# stored value must have whole to be exported; the reasons for withholding at all are
# there.

_EXPORT_FORMAT = "dockade-policy"
# 2: each tool rule carries `run_first`.
# 3: `tool_pins`, the permanent pinned allows.
_EXPORT_VERSION = 3

# A word of a header name or a path: ASCII letters only, at most 16. Long enough for
# `Authorization` (13) and `Subscription` (12); a run of 17 letters, or any digit, is
# a key rather than a word.
_EXPORT_WORD = "[A-Za-z]{1,16}"
# `{secret}`, or one scheme word, one space, `{secret}`. The scheme word is letters and
# '-', up to 23, so `SharedAccessSignature` (21), `Zoho-oauthtoken` and
# `Klaviyo-API-Key` are kept; 24 is `policy._TOKEN_RUN_MIN`'s pasted token. Nothing
# may follow `{secret}`, which is where a pasted token sits beside the reference.
_EXPORT_TEMPLATE_RE = re.compile(r"(?:[A-Za-z-]{1,23} )?\{secret\}")
# Words joined by single '-'. Narrower than the write-time format
# (`policy._HEADER_CHARS`, up to `policy._HEADER_MAX_LEN`), which admits a hex key, a
# UUID or any alphanumeric token as a header name.
_EXPORT_HEADER_RE = re.compile(rf"{_EXPORT_WORD}(?:-{_EXPORT_WORD})*")
# '/'-separated segments, each words joined by single '-', '_' or '.', or a version
# (`v` and 1 to 3 digits); a trailing '/' allowed. A hosted server's key can sit in a
# path segment, and `policy._PATH_RE` admits it. Every split here is fixed by a
# separator, so a failed match stays linear in the path's length.
_EXPORT_SEGMENT = rf"(?:v[0-9]{{1,3}}|{_EXPORT_WORD}(?:[-_.]{_EXPORT_WORD})*)"
_EXPORT_PATH_RE = re.compile(rf"/(?:{_EXPORT_SEGMENT}(?:/{_EXPORT_SEGMENT})*/?)?")
# A piece of a pinned string value: 1-23 ASCII letters, 1-23 digits, or a version
# (`v` and 1-3 digits, as in `_EXPORT_SEGMENT`). 24 is `policy._TOKEN_RUN_MIN`'s
# pasted token; any other mixed letter-and-digit piece (hex, base64, alphanumeric
# keys, UUIDs) is withheld.
_EXPORT_PIN_PIECE = r"(?:v[0-9]{1,3}|[A-Za-z]{1,23}|[0-9]{1,23})"
# Empty string, `/` alone, or pieces joined by single separators from `-_./:@#`, led
# by at most one of `/`, `#`, `@`, `.`, `./`, `../`, `~/` or a 1-23 letter scheme and
# `://`, with an optional trailing `/`. Every split is fixed by a separator, so a
# failed match stays linear in the value's length.
_EXPORT_PIN_VALUE_RE = re.compile(
    rf"|/|(?:[A-Za-z]{{1,23}}://|\.\./|\./|~/|[/.#@])?{_EXPORT_PIN_PIECE}"
    rf"(?:[-_./:@#]{_EXPORT_PIN_PIECE})*/?"
)


def _withheld(value, pattern) -> tuple:
    """``value`` and False if it is null or a string ``pattern`` matches whole; else
    None and True. SQLite will hold a BLOB in a TEXT column, and the export withholds
    it rather than failing on it."""
    if value is None:
        return None, False
    if isinstance(value, str) and pattern.fullmatch(value):
        return value, False
    return None, True


def _export_server(row) -> dict:
    """``_server_view``'s fields, every one a registration is recreated from, with a
    flag beside each field withheld by shape."""
    header, header_withheld = _withheld(row["auth_header"], _EXPORT_HEADER_RE)
    template, template_withheld = _withheld(row["auth_template"], _EXPORT_TEMPLATE_RE)
    path, path_withheld = _withheld(row["path"], _EXPORT_PATH_RE)
    return {"server": row["server"], "enabled": bool(row["enabled"]),
            "auth": {"type": row["auth_type"],
                     "header": header, "header_withheld": header_withheld,
                     "template": template, "template_withheld": template_withheld},
            "endpoint": {"port": row["port"], "path": path,
                         "path_withheld": path_withheld},
            "created_at": row["created_at"]}


def _export_pin_value(value: object) -> tuple:
    """``value`` and False if it is a bool, an integer of at most 23 digits, or a
    string matching ``_EXPORT_PIN_VALUE_RE``; else None and True."""
    # `bool` subclasses `int` in Python, so check it before `int`.
    if isinstance(value, bool):
        return value, False
    if isinstance(value, int):
        return (value, False) if abs(value) < 10**23 else (None, True)
    if isinstance(value, str) and _EXPORT_PIN_VALUE_RE.fullmatch(value):
        return value, False
    return None, True


def _export_pin(row) -> dict:
    """One permanent pin row, with ``schema_digest`` and each pinned value checked
    by shape and flagged when withheld."""
    digest, digest_withheld = _withheld(row["schema_digest"], inventory._DIGEST_RE)
    # Read as policy reads it (a BLOB of valid JSON included). A token-shaped field
    # name withholds the whole `pins` list rather than dropping one entry, which
    # would widen the pin.
    parsed = policy._parse_pins(row["pins_json"])
    if parsed is None or any(
        policy._token_run(field, policy._HEADER_TOKEN_CHARS) is not None
        for field in parsed
    ):
        pins, pins_withheld = None, True
    else:
        pins_withheld = False
        pins = []
        for field in sorted(parsed):
            val, withheld = _export_pin_value(parsed[field])
            pins.append({"field": field, "value": val, "withheld": withheld})
    return {"server": row["server"], "tool": row["tool"],
            "pins": pins, "pins_withheld": pins_withheld,
            "schema_digest": digest, "schema_digest_withheld": digest_withheld,
            "created_at": row["created_at"]}


def _policy_export(conn) -> dict:
    """The export document, read from ``conn``, which must have no transaction open.

    All reads in one deferred transaction, so a rule or pin written between them
    cannot land in a file whose servers were read before its server was registered.
    Here rather than in the route, so every caller gets the one snapshot. A rule
    carries no `id`: ids are local to a store, and (server, tool) is its key; a
    permanent pin's key is (server, tool, pins_json)."""
    conn.execute("BEGIN")
    try:
        servers = conn.execute(
            "SELECT server, enabled, auth_type, auth_header, auth_template, "
            "created_at, port, path FROM mcp_servers ORDER BY server").fetchall()
        rules = conn.execute(
            "SELECT server, tool, action, source, created_at, run_first "
            "FROM tool_rules ORDER BY server, tool").fetchall()
        pins = conn.execute(
            "SELECT server, tool, pins_json, schema_digest, created_at "
            "FROM tool_pins WHERE expires_at IS NULL AND sandbox = '' "
            "ORDER BY server, tool, pins_json").fetchall()
    finally:
        conn.rollback()
    return {"format": _EXPORT_FORMAT, "format_version": _EXPORT_VERSION,
            "mcp_servers": [_export_server(r) for r in servers],
            "tool_rules": [{"server": r["server"], "tool": r["tool"],
                            "action": r["action"], "run_first": r["run_first"] == 1,
                            "source": r["source"],
                            "created_at": r["created_at"]} for r in rules],
            "tool_pins": [_export_pin(r) for r in pins]}


def _export_bytes(doc: dict) -> bytes:
    """The file: keys in the order built, a two-space indent, ASCII only, a final
    newline. One store gives the same bytes every time."""
    return (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode("ascii")


@router.get("/api/mcp/export")
def api_mcp_export() -> Response:
    """Every server registration, tool rule and permanent pin, as the file the page
    downloads.

    Served as bytes rather than a dict, so the file is exactly what ``_export_bytes``
    wrote and the page saves it unchanged."""
    with store._connect() as conn:
        doc = _policy_export(conn)
    return Response(_export_bytes(doc), media_type="application/json")
