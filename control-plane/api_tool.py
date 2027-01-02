# SPDX-License-Identifier: Apache-2.0
"""The tool bridge — ``/tool/*``, the MCP gateway's side of the control plane.

Three questions, two reports and one retraction: may this call run, what is
configured, may I now run the ask a human approved, what the gateway found on each
server, what a call made before its card returned, and drop an ask the agent no longer
wants. All of it is on ``tool_app``, its own socket on its own network, and none of it
grants (see ``tool_app`` in app.py).

The counterpart of ``/authorize``, and separate from it because the answers differ:
that one resolves a hold by blocking a worker, this one answers `ask` with a resume
token at once, because nothing waits (DESIGN.md, "An ``ask`` answers immediately").

Nothing here hands the agent side an ask's id. The id is the operator's, the one
``resolve`` takes; the agent gets the resume token, the one claim and withdraw take.

The gateway is trusted to report the sandbox address it observed, as the egress proxy
is on ``/authorize``. One that lied could misattribute an ask and spend another
sandbox's per-client budget. It cannot forge a decision: policy is read here, and the
human's answer lands on a row the gateway never writes.
"""
from __future__ import annotations

import re
from typing import Any

import holds
import ingest
import inventory
import policy
import provenance
import store
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

router = APIRouter()


class InventoryRequest(BaseModel):
    # What the gateway observed: a third party's claim, which need only be bounded.
    # ``inventory.record`` bounds it; a shape check here is not a cap.
    servers: dict | None = None


class ToolCallRequest(BaseModel):
    """A tool call the gateway is about to make, as a question rather than a report:
    nothing has run when this arrives, which is what makes a `deny` worth anything."""
    server: str
    tool: str
    # The COMPLETE arguments, as the gateway received them. On the `ask` path they are
    # what a human reads and what the grant binds to (``holds._canonical_args``), so a
    # trimmed payload would bind the approval to a different call. Oversize is
    # refused, not truncated (``holds.TOOL_ARGS_MAX``).
    args: Any = None
    # The sandbox's address as the gateway observed it, like
    # ``AuthorizeRequest.client``. The per-client ask cap counts it and an identical
    # retry joins on it, so the gateway's own address would pool every sandbox.
    client: str | None = None
    # The digest of the tool's arguments the gateway served for this tool
    # (discovery.schema_digest), or None when it has not enumerated it. A pin answers
    # only a call made under the digest it was pinned under, so this can only narrow.
    schema_digest: str | None = None
    # The id the sandbox sent in its header (the gateway's ``app.sandbox_id``), or
    # None. Checked again in ``tool_authorize`` against ``policy.SANDBOX_RE``, as the
    # digest is against its shape, so the store and a card hold only that shape
    # whatever arrives: anything else is a call with no id. An ask records it and
    # joins on it, and a timed pin answers only the id its card recorded.
    sandbox: str | None = None


class ToolAskRequest(BaseModel):
    """A claim or a withdrawal: the agent has come back for an ask it raised."""
    client: str | None = None


class ToolResultRequest(BaseModel):
    """What the gateway holds of a call it made before the card (``tool_result``).
    Every field but ``client`` is a third party's result as the gateway measured it,
    checked before anything is stored."""
    client: str | None = None
    # False when the gateway made the call and holds nothing of it: ``reason`` says why.
    held: bool = False
    # The result's text, cut by the gateway, and whether it is partial (cut, or the
    # result holds more than its text); cut again here.
    view: str | None = None
    cut: bool = False
    # The size and SHA-256 of the result as the agent would be sent it, which a release
    # is checked against (``tool_claim``'s ``result_sha256``).
    size: int | None = None
    sha256: str | None = None
    reason: str | None = None


#: A SHA-256 in hex, the only shape a held result's hash is stored in.
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


#: Statuses no later answer can change. An approved ask closes when it is claimed,
#: which is a column rather than a status (``spent`` in the answers below).
_CLOSED = ("denied", "expired", "withdrawn")


def _runs_first(server: str, tool: str) -> tuple[bool, str | None]:
    """Whether a call to ``tool`` on ``server`` that policy asks about runs before its
    card, and, when the operator set it to and it does not, why not.

    BOTH halves, read now: the operator's flag (``policy._run_first_rule``) and the
    server's ``readOnlyHint`` as the gateway last reported it (``inventory.read_only``).
    The hint narrows and never grants: it can only take run first away, leaving a plain
    ask. It guards against an operator setting the flag on a tool that writes; a server
    that lies about the hint gets past it, which is why the flag is the operator's and
    off by default (DESIGN.md, "Run then ask")."""
    if not policy._run_first_rule(server, tool):
        return False, None
    if not inventory.read_only(server, tool):
        return False, (f"run first is set, but {server} does not flag {tool} "
                       f"readOnlyHint, so it is a plain ask")
    return True, None


def _ask_is_run_first(ask: dict) -> bool:
    """Whether ``ask`` (a ``holds`` lookup) is one whose call ran, or is running,
    before its card: what every answer to the agent side marks, so the gateway never
    says "nothing has run" of it."""
    return ask["status"] == "preparing" or ask["result_sha256"] is not None


@router.post("/tool/authorize")
def tool_authorize(req: ToolCallRequest) -> dict:
    """Decide one tool call: allow, deny, or ask (registered, with a resume token to
    return with).

    Always a 200 and always an answer, like ``authorize``. A malformed name, a request
    with no client, an unregistered or disabled server and an oversized payload come
    back as `deny` with a reason; a saturated queue's `deny` (when waiting can clear
    it) also carries ``refusal: "busy"`` and ``cap``, and the gateway words it apart.

    NOTHING HERE IS CACHEABLE: an operator's `deny` that waits for a TTL is not a deny
    (DESIGN.md, "The gateway pulls"). The roster is the half that may be polled.

    The audit row has the server, the tool and the decision, not the arguments; those
    reach the store only on an ask, where they are what the human approves. How the
    call ended comes later from the gateway's outcome stream, with the size and hash of
    what came back (DESIGN.md, "The response is the channel").

    A FOURTH answer, `run_first`, for an ask whose call is made before its card
    (``_runs_first``): the gateway makes the call, holds the result, and reports it to
    ``tool_result``, which raises the card. An identical call that joins such an ask
    is answered `ask`, marked ``run_first``, and runs nothing. A gateway that does not
    know the word refuses the call, as it refuses any answer it does not know."""
    # For the record only: a tool rule is keyed on (server, tool), never on a class
    # (DESIGN.md, "Per-server identity has two different answers"). Derived now,
    # because nothing later can: `tool_approvals` has no class column.
    client_class = policy._client_class(req.client)
    server = (getattr(req, "server", "") or "").strip().lower()
    tool = (getattr(req, "tool", "") or "").strip()
    # A pin answers only what a card could have, and a card refuses a payload past
    # the ceiling rather than show it in part (``holds._register_tool_ask``), so the
    # pins are not offered one either.
    showable = len(holds._canonical_args(req.args)) <= holds.TOOL_ARGS_MAX
    # Kept only in the inventory's digest shape, so what reaches a card and a pin is
    # fixed-length; anything else is a call with no digest, which no pin answers.
    digest = getattr(req, "schema_digest", None)
    digest = (digest if isinstance(digest, str) and inventory._DIGEST_RE.fullmatch(digest)
              else None)
    sandbox = getattr(req, "sandbox", None)
    sandbox = (sandbox
               if isinstance(sandbox, str) and policy.SANDBOX_RE.fullmatch(sandbox)
               else None)
    # Ahead of policy, which looks the names up. Why, and where ``args`` are refused
    # instead: control-plane/DESIGN.md, "A lone surrogate is refused where it is
    # decided on".
    if store._unencodable(req.server, req.tool, req.client):
        decision, reason, pin_card = "deny", store.UNENCODABLE, None
    elif store._no_client(req.client):
        decision, reason, pin_card = "deny", store.NO_CLIENT, None
    else:
        decision, reason, pin_card = policy._tool_ruling(
            server, tool, req.args if showable else None, digest, sandbox)

    if decision in ("allow", "deny"):
        # A pin answered: the gateway gets a call token to write on the outcome line,
        # which ingest maps back to the pin's card, so the card's id joins how the call
        # ended without the id leaving here. Before the audit row, so a failed mint
        # fails the answer; an audit write failing after it leaves an unspent row,
        # which `make audit-prune` removes.
        call_token = (store._mint_call_token(pin_card, server, tool, req.client)
                      if decision == "allow" and pin_card is not None else None)
        store._audit(decision, stage="tool-call", client=req.client,
                     client_class=client_class, server=server or None, tool=tool or None,
                     approval_id=pin_card,
                     reason=f"{tool or '(no tool)'} on {server or '(no server)'}: "
                            f"{reason}")
        if decision == "allow":
            # The gateway writes how an allowed call ended, so its stream owes a line
            # (``ingest._check_growth``). After the row, not in a ``finally``: a 500
            # is an answer the gateway never acts on, and so never records.
            ingest._expect_line(ingest.TOOL_STREAM.name)
        answer = {"decision": decision, "reason": reason}
        return answer if call_token is None else {**answer, "call_token": call_token}

    # ASK. Registered, not held: the gateway takes the token back at once. An identical
    # ask from the same client and sandbox joins the pending one rather than raising a
    # second card, so a retrying agent cannot fill the queue with copies of one question.
    run_first, inert = _runs_first(server, tool)

    def registered(conn, ask):
        # `hold`, not a new word: the vocabulary (audit.KINDS) is shared with the audit
        # filters and the page's <option> list, with no compiler between them. The
        # reason line says what differs: nothing is blocked. It carries the policy
        # reason as the allow and deny rows do, which names a pin the call met but that
        # did not answer. It names the sandbox by the prefix the card shows, never the
        # whole id. A new ask that runs first says so here, before its call is made:
        # this row precedes the outcome line that held the result and the row that
        # raised the card.
        why = (f"{tool} on {server}: {reason}; registered as tool ask {ask.approval_id}"
               + (f" from sandbox {sandbox[:policy.SANDBOX_PREFIX]}" if sandbox else "")
               + (" (joined an identical ask already pending)" if ask.joined else "")
               + (f"; {inert}" if inert else "")
               + (" — the call runs first: the gateway makes it now and holds its "
                  "result for the card, which appears once the result is reported, and "
                  "releases it to the agent only on approval" if ask.runs_now else
                  " — nothing is blocked; the agent resumes with its resume token"))
        store._audit("hold", conn=conn, stage="tool-call", client=req.client,
                     client_class=client_class, server=server or None, tool=tool or None,
                     approval_id=ask.approval_id, reason=why)

    ask = holds._register_tool_ask(server, tool, req.args, req.client, digest, sandbox,
                                   run_first, registered)
    if ask.refused is not None:
        # Over a cap, or too large to show a human in full: a deny, audited as one.
        # ``holds._refuse_tool`` has already counted a cap refusal for the saturation
        # banner, the only place a refusal that raises no card shows.
        store._audit("deny", stage="tool-call", client=req.client,
                     client_class=client_class, server=server or None, tool=tool or None,
                     reason=f"{tool} on {server}: {ask.refused}")
        answer = {"decision": "deny", "reason": ask.refused}
        if ask.cap is not None:
            answer["refusal"] = "busy"
            answer["cap"] = ask.cap
        return answer

    if ask.runs_now:
        # The gateway writes how the call it makes now ended, as for an allow.
        ingest._expect_line(ingest.TOOL_STREAM.name)
    return {"decision": "run_first" if ask.runs_now else "ask", "reason": reason,
            "resume_token": ask.resume_token,
            # Whether the ask's call ran first, on a join too, so the gateway never
            # tells a joined agent that nothing has run.
            "run_first": ask.run_first,
            # ABSOLUTE, like every other time in a payload here: a remaining-seconds
            # field would tick, which turns the SSE change-detector into a 1 Hz
            # emitter and gives the gateway a number that is stale on arrival.
            "deadline": ask.deadline, "joined": ask.joined,
            # How long an approval stays redeemable once given. A duration, which is
            # fine here because it does not tick: the same number on every answer.
            "grant_window": holds.TOOL_GRANT_TIMEOUT}


@router.get("/tool/roster")
def tool_roster() -> list[dict]:
    """The enabled servers, their auth descriptors and endpoints, and the standing
    policy for each one's tools — everything the gateway needs to know what to dial,
    how, and what to present.

    Pollable, unlike ``tool_authorize``: configuration may be cached, a decision may
    not. The gateway re-reads it on an interval (protocol.py says why `list_changed`
    is not advertised). A disabled server is simply absent; the gateway has nothing to
    do with the fact.

    Every rule ships, `deny` included. The gateway uses them to withhold schemas, but
    a `deny` is enforced at EXECUTION by ``tool_authorize`` whether or not the tool was
    presented, because a tool name can arrive from anywhere — a transcript, a
    `CLAUDE.md`, an earlier tool result.

    The auth descriptor is here and the secret is not. The gateway reads the secret
    from a path DERIVED from the server name, so nothing in this response, or in the
    store behind it, can point one server at another's credential."""
    with store._connect() as conn:
        servers = conn.execute(
            "SELECT server, enabled, auth_type, auth_header, auth_template, "
            "created_at, port, path FROM mcp_servers WHERE enabled=1 "
            "ORDER BY server").fetchall()
        rules: dict[str, list[dict]] = {}
        for row in conn.execute(
                "SELECT server, tool, action FROM tool_rules ORDER BY server, tool"):
            rules.setdefault(row["server"], []).append(
                {"tool": row["tool"], "action": row["action"]})
    # ``api_mcp._server_view`` minus ``enabled``: every server here is enabled by
    # definition, and a constant field invites a reader to believe it varies.
    return [{"server": r["server"],
             "auth": {"type": r["auth_type"], "header": r["auth_header"],
                      "template": r["auth_template"]},
             "endpoint": {"port": r["port"], "path": r["path"]},
             "tools": rules.get(r["server"], [])}
            for r in servers]


@router.post("/tool/inventory")
def tool_inventory(req: InventoryRequest, request: Request) -> JSONResponse:
    """What the gateway found when it dialled each enabled server.

    One of the gateway's two reports, and it grants nothing: it records a claim, in
    memory, that ``policy._decide_tool`` never reads. A tool listed here stays denied
    until a human writes a rule naming it; the one part read at a call, a tool's
    readOnlyHint, can only take run first away (``_runs_first``).

    Pushed, not pulled, because this process must have no leg on the gateway's
    networks: dialling the agent-facing service from here is the lateral edge the
    gateway's bind guard exists to prevent.

    Audits CHANGES only. A row per push would bury the one worth keeping: a server's
    surface moving, such as an image bump that starts exposing a destructive tool."""
    try:
        _, moved = inventory.record({"servers": req.servers or {}})
    except inventory.InventoryError as exc:
        # A 400 rather than a 500, so the gateway logs it instead of retrying every
        # poll. Only this TYPE is relayed: its message holds only the caller's payload
        # shape and inventory's constants, the contract `audit.FilterError` has for
        # `api_views._bad_filter`. Anything else raised is a 500 with no body.
        return JSONResponse({"ok": False, "detail": str(exc)}, status_code=400)
    for server, line in moved:
        store._audit("observe", stage="mcp-tools", actor=provenance._actor(request),
                     server=server, reason=line)
    return JSONResponse({"ok": True, "changed": len(moved)})


def _own_ask(resume_token: str, client: str | None, verb: str,
             stage: str) -> dict | JSONResponse:
    """The ask ``resume_token`` names, if ``client`` raised it; otherwise the 404 to
    answer with. A caller with no client owns nothing, not even an ask stored with none.

    Every refusal is the same 404: every tier shares `sandbox-net`, so a token leaked
    between sandboxes must not confirm it exists. The operator gets a row per kind,
    because each says something different. A FOREIGN token is the one sign a token leaked;
    a request with no client says nothing of the token, so its row claims no leak. An
    OPERATOR ID presented here means the id reached the agent side, which nothing
    should hand it, or is a handle from before the upgrade to resume tokens. These rows
    carry the ask's server, tool and id, so they join that approval's history. An
    unknown value names no ask, so its row has no id."""
    ask = holds._ask_by_token(resume_token)
    no_client = store._no_client(client)
    if ask is not None and not no_client and ask["client"] == client:
        return ask
    if ask is not None:
        why = (store.NO_CLIENT if no_client else
               f"it was raised by {ask['client'] or 'no client'}, not by this caller "
               f"— a leaked or guessed resume token")
        store._audit("deny", stage=stage, client=client,
                     client_class=policy._client_class(client),
                     server=ask["server"], tool=ask["tool"], approval_id=ask["id"],
                     reason=f"{verb} for approval {ask['id']} refused: {why}; "
                            f"answered as unknown")
    elif (presented := holds._get_tool_ask(resume_token)) is not None:
        # A by-id read on the agent path, and only to word this row: the answer is the
        # unknown one whatever it finds, and nothing is resolved by the id.
        store._audit("deny", stage=stage, client=client,
                     client_class=policy._client_class(client),
                     server=presented["server"], tool=presented["tool"],
                     approval_id=presented["id"],
                     reason=f"{verb} presented the operator's approval id "
                            f"{presented['id']} instead of a resume token, refused "
                            f"and answered as unknown — either the id reached the "
                            f"agent side, which nothing should hand it, or this is a "
                            f"handle from before the upgrade to resume tokens, which "
                            f"is harmless")
    else:
        store._audit("deny", stage=stage, client=client,
                     client_class=policy._client_class(client),
                     reason=f"{verb} for unknown resume token {resume_token!r} refused")
    # ``terminal`` here too, so the gateway branches on one field for every refusal:
    # a token unknown to this caller does not become known by asking again.
    return JSONResponse(
        {"ok": False, "detail": "unknown approval", "status": None,
         "spent": False, "terminal": True},
        status_code=404)


@router.post("/tool/asks/{resume_token}/claim")
def tool_claim(resume_token: str, req: ToolAskRequest) -> JSONResponse:
    """Take single-use ownership of an approved ask, and hand back what to run, or,
    for a call run first, the hash of the held result to release.

    The gateway executes only after this succeeds, not at the human's click, so an
    approved call nobody comes back for never runs. A call run first ran at the
    decision; what this releases is its result, and nothing is run again. One token per call and no listing
    (DESIGN.md, "One id at a time"). The ask is found by its resume token and acted
    on by its id, and only the id reaches the audit rows.

    The response carries the ARGUMENTS, in the canonical form the human read and the
    digest covers, so what executes is necessarily what was approved rather than the
    gateway's own copy.

    POLICY IS RE-READ HERE; the approval alone does not release the call. Between the
    decision and the claim the server may have been disabled (``edit_mcp_server``)
    or the rule revoked or flipped to `deny`, and none of those touch
    `tool_approvals`. Without this check the switch an operator reaches for would not
    reach the one surface that releases a side effect."""
    # Its own client's claim on an ask still waiting writes nothing and takes no write
    # lock, unless policy now denies the call and the ask is retired, or the sweep
    # finds an ask whose window has run out. The policy branch below turns it away
    # without touching the claim's UPDATE, and a `preparing` ask answers as pending.
    ask = _own_ask(resume_token, req.client, "claim", "tool-resume")
    if isinstance(ask, JSONResponse):
        return ask
    approval_id = ask["id"]
    # The check above holds ``ask["client"]`` equal to ``req.client``; the stored one
    # is what the card was raised under.
    client_class = policy._client_class(ask["client"])

    # Policy only for an ask a claim could still release: one awaiting a human, or an
    # approval nobody has claimed. Any other ask answers as what it is, whatever
    # policy now says. BEFORE the claim, so a refusal does not consume the grant. A
    # disable landing between this read and the UPDATE below is the same race a
    # disable always has with a call already on the wire; closing it here would only
    # move it.
    if ask["status"] in ("pending", "preparing") or (ask["status"] == "allowed"
                                                     and ask["claimed_at"] is None):
        decision, why = policy._decide_tool(ask["server"], ask["tool"])
        if decision == "deny":
            return _refused_by_policy(ask, client_class, why)
        if ask["status"] in ("pending", "preparing"):
            return _not_claimable(approval_id, ask)

    def released(conn, claimed):
        # An ALLOW here, when capability is released, as well as the resolve row when a
        # human decided. The gap between the two rows is an approved call that never
        # ran, which a record with only the first could not show.
        store._audit("allow", conn=conn, stage="tool-resume", client=claimed["client"],
                     client_class=client_class, server=claimed["server"],
                     tool=claimed["tool"], approval_id=approval_id,
                     reason=f"approved tool ask {approval_id} claimed for execution; "
                            f"{claimed['tool']} on {claimed['server']} — single-use, "
                            f"this claim is the only one that can run it")

    # The claim is one conditional UPDATE (`status='allowed' AND claimed_at IS NULL`),
    # so exactly one resumption performs the side effect. Reading the status first
    # would let two concurrent resumptions both read 'allowed' and both proceed.
    claimed = holds._claim_tool_ask(approval_id, released)
    if claimed is None:
        return _not_claimable(approval_id, holds._get_tool_ask(approval_id) or ask)

    # The call this releases ends in an outcome line, as an allowed one does; a held
    # result's release writes one too.
    ingest._expect_line(ingest.TOOL_STREAM.name)
    return JSONResponse({"ok": True, "status": claimed["status"],
                         "server": claimed["server"], "tool": claimed["tool"],
                         # The canonical string, not re-parsed JSON: it is what the
                         # digest covers and what was shown, so anything that
                         # re-serializes it on the way out could hand the gateway a
                         # payload that differs from the approved one.
                         "args_json": claimed["args_json"],
                         "claimed_at": claimed["claimed_at"],
                         # Set when the call ran first: the gateway releases the
                         # result it holds under this hash and makes no call.
                         "run_first": _ask_is_run_first(claimed),
                         "result_sha256": claimed["result_sha256"]})


def _refused_by_policy(ask: dict, client_class: str, why: str) -> JSONResponse:
    """The claim's answer when policy now denies the call an ask is for.

    TERMINAL, though the state is reversible: if the server comes back on, the right
    move is a fresh ``/tool/authorize`` under the new circumstances, not an agent
    retrying this one in a loop. So a PENDING ask is retired as well, rather than left
    in the operator's queue as a question whose answer its agent will not come back
    for. An unclaimed approval is kept: it costs no attention, and the grant window
    bounds it.

    ``by_policy`` tells the gateway the detail is the reason, not the status."""
    approval_id = ask["id"]
    audited = dict(client=ask["client"], client_class=client_class,
                   server=ask["server"], tool=ask["tool"], approval_id=approval_id)
    run_first = _ask_is_run_first(ask)

    def retired(conn, _ask):
        store._audit("deny", conn=conn, stage="tool-resume", **audited,
                     reason=f"pending tool ask {approval_id} retired unanswered: "
                            f"{why} — "
                            + ("the result of the call it ran first will not be "
                               "released" if run_first else
                               "its call will not run under it"))

    def kept(conn, _ask):
        store._audit("deny", conn=conn, stage="tool-resume", **audited,
                     reason=f"approved tool ask {approval_id} not released: {why} — "
                            f"the approval stands, the server's state does not")

    if ask["status"] in ("pending", "preparing"):
        if holds._retire_tool_ask(approval_id, retired):
            return JSONResponse(
                {"ok": False,
                 "detail": f"not releasable ({why}); the human is no longer asked",
                 "status": "expired", "lapsed": False, "spent": False,
                 "terminal": True, "by_policy": True, "run_first": run_first},
                status_code=409)
        # A human answered between the read and the retire. The deny already read
        # still decides: reading policy again could find it allowing, and this path
        # must never go on to the claim.
        ask = holds._get_tool_ask(approval_id) or ask
        if not (ask["status"] == "allowed" and ask["claimed_at"] is None):
            return _not_claimable(approval_id, ask)
    # For the operator's card, which would otherwise wait on a call its agent has just
    # been told will not run.
    holds._mark_refused(approval_id, kept)
    return JSONResponse(
        {"ok": False, "detail": f"not releasable ({why})", "status": "allowed",
         "lapsed": False, "spent": False, "terminal": True, "by_policy": True,
         "run_first": run_first},
        status_code=409)


def _not_claimable(approval_id: str, current: dict) -> JSONResponse:
    """The claim's answer for an ask it could not take: still pending, closed, or
    spent."""
    # `pending` means come back later; every `_CLOSED` status must read as terminal,
    # or an agent retries it forever. An approval already claimed is SPENT, which is
    # not "its call has run": the claim is written before the call, and a claim whose
    # answer was lost spent the grant with nothing run. A `preparing` ask is pending to
    # the agent: no human has been asked yet, and the gateway knows it ran first by
    # ``run_first``.
    spent = current["status"] == "allowed" and current["claimed_at"] is not None
    status = "pending" if current["status"] == "preparing" else current["status"]
    return JSONResponse(
        {"ok": False,
         "detail": ("this approval has already been claimed, and a claim is "
                    "single-use"
                    if spent else
                    f"not claimable ({status})"),
         "status": status, "lapsed": holds._grant_lapsed(approval_id),
         "spent": spent, "terminal": spent or status in _CLOSED,
         "run_first": _ask_is_run_first(current)},
        status_code=409)


@router.post("/tool/asks/{resume_token}/withdraw")
def tool_withdraw(resume_token: str, req: ToolAskRequest) -> JSONResponse:
    """Drop an ask the agent no longer wants, so it stops costing a human attention.

    The one write on this bridge an AGENT asks for, and it keeps the bridge's criterion
    that none of it grants: a withdrawal only removes a question or an unclaimed grant
    (``holds._withdraw_tool_ask``). Scoped to one token and the client that raised it, as
    the claim is. A compromised gateway calling it can only drop asks, which it can
    already do by never resuming them.

    An ask already closed is a no-op that names its status. A spent one says so,
    because "its call may have run" is the answer an agent must not read as dropped."""
    ask = _own_ask(resume_token, req.client, "withdrawal", "tool-withdraw")
    if isinstance(ask, JSONResponse):
        return ask
    approval_id = ask["id"]

    def withdrawn(conn, retired):
        # Its own word rather than `revoke`, which takes back a standing rule: this is
        # the agent taking back its own question. Worded from ``retired``, never from
        # ``ask``: an approval or a held result may have landed since ``_own_ask`` read
        # that.
        when = ("after approval, before it was claimed"
                if retired["status"] == "allowed" else f"while {retired['status']}")
        store._audit("withdraw", conn=conn, stage="tool-withdraw",
                     client=retired["client"],
                     client_class=policy._client_class(retired["client"]),
                     server=retired["server"], tool=retired["tool"],
                     approval_id=approval_id, result_bytes=retired["result_bytes"],
                     result_sha256=retired["result_sha256"],
                     reason=f"tool ask {approval_id} withdrawn by the agent {when}; "
                            + (f"the result of the call to {retired['tool']} on "
                               f"{retired['server']} it ran first will not be released"
                               if _ask_is_run_first(retired) else
                               f"{retired['tool']} on {retired['server']} will not run "
                               f"under it"))

    retired = holds._withdraw_tool_ask(approval_id, withdrawn)
    if retired is None:
        current = holds._get_tool_ask(approval_id) or ask
        spent = current["status"] == "allowed" and current["claimed_at"] is not None
        return JSONResponse(
            {"ok": False,
             "detail": ("this approval was already claimed, so its call may have run"
                        if spent else f"not withdrawable ({current['status']})"),
             "status": current["status"], "lapsed": holds._grant_lapsed(approval_id),
             "spent": spent, "terminal": True,
             "run_first": _ask_is_run_first(current)},
            status_code=409)
    # ``was`` is the status the audit row above words, so the agent and the operator
    # are told the same thing: whether a human had already approved what was dropped.
    return JSONResponse({"ok": True, "status": "withdrawn", "was": retired["status"],
                         "spent": False, "terminal": True,
                         "run_first": _ask_is_run_first(retired)})


@router.post("/tool/asks/{resume_token}/result")
def tool_result(resume_token: str, req: ToolResultRequest) -> JSONResponse:
    """What the gateway holds of a call it made before the card: run then ask's report.

    The gateway made the call on a `run_first` answer and holds its result. This makes
    the `preparing` ask pending with a cut view of that result, its size and its hash,
    so the card shows what the call read, and Allow releases exactly the result that
    hash names. Otherwise the ask is retired, and the gateway discards what it holds.

    It GRANTS NOTHING: the gateway has the result already, and only a human resolves
    what this makes pending. The owner is checked as the claim checks it, and POLICY
    IS RE-READ: a rule flipped from `ask`, a run-first flag cleared, a read-only hint
    dropped or a server disabled since the decision retires the ask rather than put a
    card up under a rule that no longer asks for one.

    The view is a third party's text, so it is escaped, cut at
    ``holds.TOOL_VIEW_MAX`` and kept only until the ask closes; no audit row carries
    it, only the size and hash."""
    ask = _own_ask(resume_token, req.client, "result report", "tool-held")
    if isinstance(ask, JSONResponse):
        return ask
    approval_id = ask["id"]
    audited = dict(client=ask["client"],
                   client_class=policy._client_class(ask["client"]),
                   server=ask["server"], tool=ask["tool"], approval_id=approval_id)
    if ask["status"] != "preparing":
        # A second report, one for a plain ask, or one for an ask withdrawn or expired
        # first. Changes nothing, so whatever the card shows stays as it is.
        store._audit("deny", stage="tool-held", **audited,
                     reason=f"a held result for tool ask {approval_id} refused: the ask "
                            f"is {ask['status']}, not waiting for one")
        return JSONResponse(
            {"ok": False, "detail": f"not waiting for a result ({ask['status']})",
             "status": ask["status"]}, status_code=409)

    size, sha256 = getattr(req, "size", None), getattr(req, "sha256", None)
    decision, why = policy._decide_tool(ask["server"], ask["tool"])
    runs, inert = _runs_first(ask["server"], ask["tool"])
    if decision != "ask":
        refusal = f"policy now answers {decision!r} ({why})"
    elif not runs:
        refusal = inert or (f"{ask['tool']} on {ask['server']} is no longer set to "
                            f"run first")
    elif not getattr(req, "held", False):
        reason = store._escaped(str(getattr(req, "reason", None) or "no reason given"))
        refusal = f"the gateway holds no result of it ({reason})"
    elif (type(size) is not int or not 0 <= size < 1 << 63
          or not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256)):
        refusal = "the gateway's report of the result was malformed"
        size = sha256 = None
    else:
        refusal = None
    if refusal is not None:
        def no_card(conn, _ask):
            store._audit("deny", conn=conn, stage="tool-held", **audited,
                         reason=f"tool ask {approval_id} retired with no card for its "
                                f"call to {ask['tool']} on {ask['server']}, set to run "
                                f"first: {refusal}; nothing will be released")

        retired = holds._retire_tool_ask(approval_id, no_card)
        return JSONResponse(
            {"ok": False, "detail": f"no card raised: {refusal}", "retired": retired},
            status_code=409)

    view = getattr(req, "view", None)
    view = store._escaped(view if isinstance(view, str) else "")
    cut = bool(getattr(req, "cut", False)) or len(view) > holds.TOOL_VIEW_MAX

    def raised(conn, _ask):
        store._audit("hold", conn=conn, stage="tool-held", **audited, result_bytes=size,
                     result_sha256=sha256,
                     reason=f"tool ask {approval_id} raised its card: its call to "
                            f"{ask['tool']} on {ask['server']} ran first, and the "
                            f"gateway holds its {size}-byte result until a human "
                            f"answers — Allow releases it to the agent, Deny discards "
                            f"it")

    if not holds._held_result(approval_id, view[:holds.TOOL_VIEW_MAX], cut, size,
                              sha256, raised):
        # Closed or expired between the read and the write.
        current = holds._get_tool_ask(approval_id) or ask
        store._audit("deny", stage="tool-held", **audited,
                     reason=f"a held result for tool ask {approval_id} refused: the ask "
                            f"is {current['status']}, not waiting for one")
        return JSONResponse(
            {"ok": False, "detail": f"not waiting for a result ({current['status']})",
             "status": current["status"]}, status_code=409)
    return JSONResponse({"ok": True, "status": "pending"})
