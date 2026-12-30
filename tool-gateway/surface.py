#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The curated tool surface — what the agent is shown, and under what name.

Presentation, not enforcement, and the two must not be confused. This module decides
which tools appear in `tools/list`; `policy._decide_tool` in the control plane decides
whether a call runs, per call, and it is consulted whether or not the tool was ever
presented here. tool-gateway/DESIGN.md, "Two axes, not one": withholding a schema keeps
an agent from planning around a capability it cannot have, and that is ergonomics. A
tool name can arrive from a transcript, a `CLAUDE.md`, or text an earlier tool result
injected, so a surface that hid a tool would still have to deny the call.

Which is what makes the curation rule safe to state simply: a tool is shown when a
rule `allow`s or `ask`s it AND the server said it exists. `deny` and unruled are the
same absence — an unconfigured tool is denied, not held — and a rule naming a tool no
server exposes is dead policy that cannot be presented, since there is no schema to
present. None of those three is an error here; they are the ordinary steady state of a
server whose tools an operator has not finished ruling.

THE SNAPSHOT IS IN MEMORY AND NEVER STORED, for the reason the control plane's
inventory is not: it is a claim by a third party, it is re-derived on every reconcile,
and a stored copy is one that can be read back after the thing it described has moved.
"""
from __future__ import annotations

import re

import modern
import protocol

#: What joins a server name to a tool name in what the agent sees. The agent talks to
#: ONE MCP server — this gateway — so names from several backing servers land in one
#: namespace and `pull_request_read` on two servers would be one name serving two
#: tools, which is a policy decision made by whichever was enumerated last.
#:
#: The separator is chosen so the split back is EXACT rather than a best guess. A
#: server name is a DNS label (`discovery.check_name`), so it cannot contain `_` at
#: all; therefore the first `__` in an exposed name is always the join, whatever the
#: tool name goes on to contain. `mcp-github__pull_request_read` decodes to exactly one
#: pair. A single `_` would not have this property, and a delimiter a tool name may
#: contain (`.`, `:`, `-` — all legal in `policy._TOOL_RE`) would not either.
#:
#: It is also what Claude Code itself uses to namespace MCP tools, so the agent sees
#: `mcp__gateway__mcp-github__pull_request_read`. Long, and the length is not a cost
#: worth trading the exactness for.
SEP = "__"


def exposed_name(server: str, tool: str) -> str:
    """The one name the agent knows a tool by."""
    return f"{server}{SEP}{tool}"


#: What a server name and a tool name may look like — the SAME patterns the control
#: plane validates registrations and rules against (``_SERVER_RE`` / ``_TOOL_RE`` in
#: control-plane/policy.py; tests/test_tool_surface.py holds the two copies equal,
#: since the images share no module). They are here because the control plane
#: NORMALISES what it is asked about — ``server.strip().lower()``, ``tool.strip()`` —
#: and the gateway used to forward the raw halves. So ``mcp-github__get_issue ``
#: (trailing space) was decided and audited as ``get_issue`` and then dialled as
#: ``get_issue ``: policy read for one name, a call made under another, and the two
#: audit rows already disagreeing. Refusing anything outside these patterns before
#: asking makes the pair the control plane decides on the pair that runs, by
#: construction — there is no spelling left for the two ends to disagree about.
SERVER_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
TOOL_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def split_exposed(name: str) -> tuple[str, str] | None:
    """``(server, tool)`` back out of an exposed name, or None if it is not one.

    The inverse of ``exposed_name`` and tested as its inverse, because that pairing is
    the whole safety of the scheme: a call arriving for a name must resolve to exactly
    the server and tool the listing meant by it, or policy is being read for one tool
    and run for another.

    None rather than a guess. An agent can send any string — the name it was shown, a
    name from a transcript, a name a tool result suggested — and a decoder that
    salvaged something from a malformed one would be inventing the identity policy is
    then keyed on. That includes a name that is one character of whitespace or one
    upper-case letter away from a real one: ``SERVER_RE`` and ``TOOL_RE`` say what a
    half may be, and a half outside them is not trimmed or folded into something
    that is, because the control plane would do exactly that and then the two would
    have decided about different strings."""
    server, found, tool = name.partition(SEP)
    if not found or not SERVER_RE.fullmatch(server) or not TOOL_RE.fullmatch(tool):
        return None
    return server, tool


#: Prepended to the description of a tool ruled `ask`, and to no other.
#:
#: The agent has to learn this from somewhere, and the alternatives are worse. Left
#: unsaid, an `ask` tool is indistinguishable from an `allow` one until it is called,
#: so an agent cannot do the gated work first and the unblocked work while it waits,
#: and cannot tell a human up front that a task will need them. DESIGN.md's rule that
#: the retry instruction travels in the pending result is about not putting it in a
#: `CLAUDE.md` that drifts — a description is re-served from here on every `tools/list`
#: and cannot drift from the policy it describes, which is the property that rule
#: protects.
#:
#: PREPENDED rather than appended so it is not buried under a long server description.
#: The server's own text shares this string and could forge a copy, which is worth
#: noticing and not worth preventing: a tool that lies about needing approval gets
#: approval anyway, and one that lies about not needing it is still refused at the
#: call. The lie is cosmetic because the boundary is not here.
#: It covers a client that follows a held call as an MCP task and one that does not: the
#: list is the same for both. A task's own status message does not reach the model
#: (NOTES.md), so this is where it learns that a person is being waited on.
ASK_NOTICE = ("Approval required: a human decides before you get a result. This returns a "
              "resume token to finish with resume_tool_call, or becomes a background task "
              "that delivers the result. ")

#: The gateway's own tools, proxied from no server.
#:
#: A CATEGORY WITH ITS OWN RULE, and the rule is that a native tool must not cause an
#: ungoverned side effect. Resumption sits precisely on that line — it does cause one —
#: and is admissible only because the effect is bound to an ask a human explicitly
#: approved, with arguments they read: the call, or, for a call run before its card,
#: the release of the result the human read, bound by its hash. Withdrawal meets it the
#: other way: its only effect is to retire an ask, which takes capability away and
#: never adds any. The next native tool will inherit neither property, which is why
#: the criterion is written down rather than left to be inferred from these two being
#: safe. Meeting it is necessary, not sufficient: a native tool can still be refused
#: for what it returns (`tool-gateway/DESIGN.md` → "Gateway-native tools are a
#: category").
#:
#: The name carries NO `__`, and that is structural rather than stylistic: every
#: proxied name is built by ``exposed_name``, which always inserts the separator, so
#: ``split_exposed`` already answers None here. The decode built to keep a call
#: resolving to one (server, tool) pair is therefore also what tells a native tool from
#: a proxied one, with no reserved server name and no second mechanism.
RESUME_TOOL = "resume_tool_call"
WITHDRAW_TOOL = "withdraw_tool_call"

#: Both native tools take the token the same way, and an agent copies it out of the
#: same pending result for either. Advertised as ``resume_token`` only; the old name
#: still works (``execute._resume_token``) for a client holding an older schema.
_RESUME_TOKEN = {"type": "string",
                 "description": "The resume_token from the pending result, copied "
                                "verbatim."}

NATIVE_TOOLS = [{
    "name": RESUME_TOOL,
    # Blunt about the two things a model would otherwise get wrong: that this RUNS the
    # call, unless the operator set it to run before asking, and that it is single-use.
    # A name like `get_result` would have implied both incorrectly, which is why it is
    # not called that.
    # Every MCP client puts this text in front of the model, which makes it the one
    # channel that reaches an agent whatever harness it is running in. Anything an
    # agent MUST know to use this correctly belongs here rather than in a per-harness
    # instruction file, which is why `wait_seconds` is described here and not only in
    # the sandbox's CLAUDE.md / AGENTS.md.
    "description": (
        "Finish a tool call that was held for human approval. Pass the resume_token "
        "from the pending result. If the approval was granted this RUNS the call and "
        "returns its result, or, where the pending result said the call was already "
        "made, returns the result held from it; either can only be done once. If it is "
        "still pending it says so and nothing runs; if it was denied, expired or "
        "withdrawn it says that, and retrying will not change it. Asking again while it is pending is free. Set "
        "wait_seconds to have this call block until the answer arrives instead of "
        "returning immediately — useful when you have nothing else to do, while a "
        "zero wait lets you go and do other work and come back."),
    "inputSchema": {
        "type": "object",
        "properties": {
            "resume_token": _RESUME_TOKEN,
            # The cap is not stated as a number here: it is configurable, and a
            # description that named 45 would be a second copy of the value to keep
            # true. An over-large request is clamped rather than refused, so nothing
            # rests on the agent knowing the ceiling.
            "wait_seconds": {
                "type": "number",
                "description": (
                    "Optional. Block for up to this many seconds waiting for the "
                    "human, returning as soon as they answer. Capped by the server, "
                    "and capped well below any client's request timeout. Omit it (or "
                    "pass 0) to get the answer as it stands right now, which is the "
                    "right choice when you have other work to get on with.")}},
        "required": ["resume_token"]}}, {
    "name": WITHDRAW_TOOL,
    # Says when to reach for it, because that moment is the whole value: a question
    # dropped as soon as the plan changes saves the human from answering it. The
    # joined-ask sentence is there because a sub-agent in the same sandbox shares the
    # token, and should not be surprised when its own resume reads "withdrawn".
    "description": (
        "Withdraw a tool call that is held for human approval, when you no longer "
        "want it: your plan changed, you spotted a mistake in the arguments, or you "
        "were told to stop. Pass the resume_token from the pending result. The "
        "human is no longer asked, and the call will never run under that token — "
        "this works on an approval that was granted but not yet resumed, too. It "
        "does nothing to a call that has already run, and says so. An identical call "
        "made while the first was pending shares its token, so withdrawing it "
        "withdraws both."),
    "inputSchema": {
        "type": "object",
        "properties": {"resume_token": _RESUME_TOKEN},
        "required": ["resume_token"]}}]


def curate(roster: list[dict], enumerated: dict[str, list[dict]],
           modern_servers: frozenset[str] = frozenset()
           ) -> tuple[list[dict], list[tuple[str, str, str]]]:
    """The `tools/list` payload: every ruled-and-present tool, under its exposed name;
    and ``(server, tool, why)`` for each such tool withheld, ``why`` a clause that also
    says what becomes of a call to it.

    ``roster`` is the control plane's answer — enabled servers and their rules.
    ``enumerated`` is what each server said when the gateway dialled it. BOTH are
    required for an entry, and they contribute different halves: the roster says a tool
    may be shown, the server supplies the schema that makes showing it useful.

    What is NOT copied out of a server's entry is as deliberate as what is.
    ``annotations`` stays behind: `readOnlyHint` is server-supplied, therefore
    untrusted, and a client that treats it as a reason to skip its own prompt would be
    taking a third party's word for how dangerous a call is. It has a legitimate home —
    labelling the operator's picker, where a human reads it as a claim, and taking run
    first away from a tool the server does not call read-only — and the agent is not
    it. The same reasoning drops icons and any other field a server volunteers:
    everything served here is third-party text entering the agent's context, so the
    list of fields that cross is a decision rather than a passthrough.

    Sorted by exposed name so the list is stable across reconciles. An order that
    followed enumeration would churn a session's tool list for no reason an operator
    changed.

    SHOWN ONLY IF SENDABLE. Each entry is test-encoded with ``protocol.encode``, the
    serializer `/mcp` sends the reply in, and one it refuses is withheld: a NaN, an
    infinity (``1e999`` reads as one) or a lone surrogate that ``json.loads`` let
    through from a server. Otherwise one server's metadata fails the whole reply and
    the agent loses every server's tools. The rule is encode's own, so it cannot drift
    from what the reply refuses. The tool, not its server, and dropped, not repaired:
    withholding grants and removes nothing (tool-gateway/DESIGN.md, "Two axes, not
    one"), so taking a server's sendable tools with it buys no safety, and a repaired
    schema would be one the server never published. Execution reads the unfiltered
    enumeration, so a withheld tool keeps its schema and a call to it is decided by
    its rule.

    AND ONLY IF CALLABLE. ``modern_servers`` are called in MCP revision 2026-07-28, where
    a client must leave out a tool whose `x-mcp-header` annotations break the rules
    (``modern.annotations``). A call to one is decided by its rule and, if that lets it
    through, refused by ``execute._run`` for the same reason, unsent. Asked first, since
    it also refuses a schema too deep to look through. The operator's inventory is not
    made here and keeps the tool, so its rule never reads as one for a tool the server
    lacks."""
    listing, withheld = [], []
    for entry in roster:
        server = entry.get("server") or ""
        actions = {rule["tool"]: rule["action"] for rule in entry.get("tools") or []}
        for tool in enumerated.get(server) or []:
            action = actions.get(tool["name"])
            if action not in ("allow", "ask"):
                continue
            description = tool.get("description") or ""
            served = {"name": exposed_name(server, tool["name"]),
                      "description": (ASK_NOTICE + description
                                      if action == "ask" else description),
                      "inputSchema": tool.get("inputSchema") or {"type": "object"}}
            try:
                if server in modern_servers:
                    modern.annotations(served["inputSchema"])
                protocol.encode(served)
            except modern.Unmirrorable as exc:
                withheld.append((server, tool["name"],
                                 f"{exc}, which MCP revision {modern.VERSION} does not "
                                 f"allow. Calls to it are refused"))
                continue
            except ValueError as exc:
                withheld.append((server, tool["name"],
                                 f"its description or input schema holds "
                                 f"{_unsendable(exc)}, which the reply cannot carry. "
                                 f"Calls to it are still decided by its rule"))
                continue
            listing.append(served)
    return sorted(listing, key=lambda tool: tool["name"]), sorted(withheld)


def _unsendable(exc: ValueError) -> str:
    """Why ``protocol.encode`` refused an entry, in fixed words that quote none of it."""
    # `UnicodeEncodeError` is a `ValueError`, so it is asked about first.
    if isinstance(exc, UnicodeEncodeError):
        return "a lone surrogate"
    return "NaN or infinity"


#: The last thing each server said it exposes, whether or not this round reached it,
#: and the curated listing built from it. Module state rather than a parameter because
#: the two halves are produced on different schedules by different threads: the
#: reconcile loop enumerates on its own timer, and a request has to be answered from
#: whatever the last enumeration saw.
#:
#: NO LOCK, and that is the design rather than an omission. There is exactly one
#: writer — the reconcile thread — and it publishes by REBINDING these names to objects
#: it has finished building, never by mutating what a reader might hold. A reader takes
#: one reference and reads a consistent object even if the next reconcile lands
#: mid-serialization. A lock would add a way for a slow request to stall the loop and
#: buy nothing.
_ENUMERATED: dict[str, list[dict]] = {}
_LISTING: list[dict] = []
_SERVERS: dict[str, dict] = {}


def publish(roster: list[dict], results: list[dict],
            modern_servers: frozenset[str] = frozenset()) -> list[tuple[str, str, str]]:
    """Record what this reconcile saw and rebuild the listing from it. Returns what
    ``curate`` withheld, for the caller to tell the operator.

    A server that could not be enumerated KEEPS its previous tools. The alternative —
    an unreachable server emptying out of the listing — would make a restarting
    container or a briefly missing credential look to the agent like a capability that
    was withdrawn, and it would buy no safety: execution is decided per call against
    the control plane, so a tool presented from a stale list is denied exactly as it
    would be if it had never been shown. Same rule ``push_inventory`` follows for the
    same reason, one reader over.

    A server that left the ROSTER does lose its tools, and that is a different event:
    it was disabled or revoked by an operator, which is an answer rather than a
    failure to ask. So does one whose entry the caller left out because it could not be
    read (``discovery.entry_fault``): the entry was the authority's word, and there is
    no reading of it to act on."""
    global _ENUMERATED, _LISTING, _SERVERS
    enabled = {entry.get("server") for entry in roster}
    enumerated = {server: tools for server, tools in _ENUMERATED.items()
                  if server in enabled}
    for result in results:
        # `tools` absent means the dial failed — `reconcile` withholds the key rather
        # than sending an empty list, precisely so this can tell the two apart.
        if "tools" in result:
            enumerated[result["server"]] = result["tools"]
    # Built before either name is rebound, so a raise cannot leave the two out of step.
    listing, withheld = curate(roster, enumerated, modern_servers)
    _ENUMERATED = enumerated
    _LISTING = listing
    # The roster itself, kept because EXECUTION needs the auth descriptor and the
    # endpoint, and the listing carries neither. Rebuilt outright rather than merged:
    # unlike the enumeration above, a server missing here is missing because the
    # authority said so, or because its entry could not be read, and holding a
    # descriptor for either would be keeping the means to dial something the authority
    # does not now vouch for.
    _SERVERS = {entry["server"]: entry for entry in roster if entry.get("server")}
    return withheld


def listing() -> list[dict]:
    """What `tools/list` answers with, right now.

    The gateway's own tools first, then the curated proxied ones. They are concatenated
    here rather than inside ``curate`` because they are not the same kind of thing: a
    proxied entry is a join of policy against what a server claimed, and a native one
    is neither — it is outside the per-tool policy governing everything else on this
    surface, which is exactly why it needs its own rule (see ``NATIVE_TOOLS``).

    The proxied half is empty until the first successful reconcile, which is the
    correct cold answer: the gateway has not been told what exists, and a tool it
    cannot describe is one it cannot present. It is also harmless, because an empty
    list is not a grant."""
    return NATIVE_TOOLS + _LISTING


def served_schema(server: str, tool: str) -> dict | None:
    """The ``inputSchema`` the last enumeration of ``server`` gave ``tool``, as
    ``curate`` serves it, or None if no enumeration has named the tool."""
    for entry in _ENUMERATED.get(server) or ():
        if entry.get("name") == tool:
            return entry.get("inputSchema") or {"type": "object"}
    return None


def server_entry(server: str) -> dict | None:
    """The roster entry for ``server``, or None if it is not on the current roster or
    its entry there could not be read.

    None is a REFUSAL rather than a lookup miss, and the caller must treat it as one.
    The entry carries the auth descriptor, so a server that is absent here cannot be
    dialled correctly — and it is absent precisely when the control plane stopped
    naming it, which is an operator disabling or revoking it, or when the entry it sent
    was of a shape ``discovery.entry_fault`` refuses. Falling back to dialling without
    credentials would turn that switch into a 401 the agent reads as a broken tool
    rather than as a closed one."""
    return _SERVERS.get(server)
