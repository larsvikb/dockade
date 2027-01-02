#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Running a tool call, and asking permission first.

The executing half of the gateway. Every call the agent makes arrives here, and the
shape of the module is the shape of the rule: NOTHING RUNS BEFORE THE CONTROL PLANE
HAS ANSWERED. There is exactly one function that runs a tool call against a server
(`_run`), it is reached from exactly three places, and each of them has an answer in
hand — an `allow` or a `run_first` from `/tool/authorize`, or a successful claim on an
ask a human approved, by `resume_tool_call` or by a poll of the ask's task (below). When
a server's recorded credential expiry has passed
(`discovery.credential_expiry`), `allow` (including a pin) and `run_first` return a
non-error "credential needed" result and record `credential-needed` without reaching
`_run`, after governance answers; an `ask` that did not run first adds a note to its
pending text; a claimed call dials as today.

NOTHING A CALL RUN FIRST RETURNS REACHES THE AGENT BEFORE A HUMAN APPROVES. A
`run_first` answer, for a tool the operator set to run before asking, makes the call
now and holds the result (``held.py``), and the agent gets a pending answer, as for any
ask; the card shows a cut view, and the resumption a human approved releases the held
result, checked against the hash the card showed, without dialling again
(DESIGN.md, "Run then ask").

THE ANSWER IS NEVER CACHED. A `deny` an operator sets that waits for a TTL is not a
deny, so every call asks, and the roster this reads for auth descriptors is the only
thing here that is polled (DESIGN.md, "The gateway pulls, and what it may cache is not
uniform"). The cost is one request to a sibling per tool call, against a tool call that
is about to cross the internet.

FOUR ANSWERS, not two, and the third is what makes this different from the egress
proxy. `allow` runs; `deny` refuses; `ask` registers a question with the control plane
and answers the AGENT immediately with a resume token; `run_first` is an ask whose call
is made first, its result held (below). Neither the agent's original call nor a
control-plane worker is held open — a `resume_tool_call` with `wait_seconds` holds
only a gateway threadpool worker, bounded by `MAX_RESUME_WAIT` and cut short when the
gateway stops or the client disconnects — so the human's window is free to be an hour
and there is no caller to strand (DESIGN.md, "An `ask` answers immediately").

A HELD CALL CAN BE A TASK, for a client that declared the MCP tasks extension: the ask is
the same, its token is the task's id, and the client's own polls (``poll_task``) come back
for it instead of the model. A poll claims exactly as a resumption does, and the claim,
being single-use, decides between the two. Its call runs after the poll is answered, and
a later poll brings the result (``call_tasks.py``).

HOW IT ENDED IS RECORDED HERE, and only here. The control plane audits the decision,
and structurally cannot audit the outcome: its claim row is written before the call, so
by the time one succeeds or fails the authority has already answered. Every path that
runs a tool call goes through `_run`, which writes to `outcomes.py`'s stream — so an
approved call that failed upstream is a row rather than a silence.

WHAT THE REPLY CARRIED is recorded in the same place. An allowed read-only tool is
intake of the same shape as WebSearch, and the egress proxy sees where a server's
traffic goes, not what it carries. So `_run` encodes the result once
(`protocol.encode`), hands those wire bytes to `outcomes.record` (the outcome line gets
their size and hash and the dial's duration, and the gateway's own content file gets
the body — `outcomes.py` says where each goes and why), and returns them in a
`protocol.EncodedResult` that `protocol.encode` splices verbatim into the reply. A
server's own `resultType` is dropped first: `agent_modern.py` writes the gateway's.

IN WHICH REVISION A SERVER IS CALLED is discovery's finding, never this module's: one
``sessions.modern_servers`` names gets the call in the envelope of 2026-07-28, any other
the request it always got. Whatever a call meets, it is sent ONCE, a refusal the spec
would have a client correct and send again included: an approval buys one call.
"""
from __future__ import annotations

import contextlib
import functools
import hashlib
import http.client
import json
import math
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable

import call_tasks
import discovery
import gateway_settings
import held
import modern
import outcomes
import protocol
import surface

#: The shape of a resume token, checked before it is ever put in a URL, and before
#: one the control plane hands back is passed on to the agent. A call token, minted
#: the same way, is checked against it before it is written on an outcome line.
#:
#: The token is the one thing on this path that comes from the AGENT, and it lands in
#: a request path on the crown-jewel bridge. A percent-encode alone would be enough to
#: keep `../` from traversing, but a bounded charset is the check that does not depend
#: on getting the encoding right — and the token is 32 random hex characters
#: (``store._new_resume_token`` in the control plane), so nothing legitimate is
#: excluded by saying so.
#:
#: The gateway is never given an ask's approval id, which is the operator's: so no
#: result, outcome record or log line of its can carry one.
#:
#: A task's id is the token, and is matched whole (``fullmatch``): ``$`` lets a final
#: newline by.
_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")

#: Prose for the terminal states the control plane names but does not narrate. Keyed on
#: `status` rather than on the detail text, so a reworded message upstream cannot
#: silently stop matching — and anything absent here falls through to whatever the
#: control plane said, which is how the already-claimed case keeps its own sentence.
#:
#: No trailing full stop: the caller supplies one, and the reason each state is worth
#: distinguishing at all is that they name different next moves for a human reading the
#: transcript — one was refused, the other was never answered.
_TERMINAL_TEXT = {
    "denied": "A human refused this request",
    "expired": "This request expired before anyone answered it",
    "withdrawn": "This request was withdrawn",
}

#: An ``expired`` ask a human had approved: the grant lapsed unclaimed. Its own
#: constant rather than a key above, because ``_TERMINAL_TEXT`` is keyed on real
#: statuses and the row's status is still ``expired``; ``_closed_text`` picks it.
_LAPSED_TEXT = "A human approved this request, but the approval lapsed before it was resumed"

#: How long a tool call may take, as a whole: the dial, the reply and every answer the
#: gateway sends on the call's stream (``discovery.Deadline``). Its own number, an
#: order of magnitude above ``discovery.TIMEOUT``, because the two wait for different
#: things: enumeration is a sibling answering from memory, and this is a server making
#: a real internet request through the egress proxy — which may itself be holding the
#: request for a human, for longer than this (DESIGN.md, "A server's own egress can be
#: held while a tool call waits on it").
#:
#: Under the client timer ``MAX_RESUME_WAIT`` below is sized for, so that the gateway's
#: own words for a timeout arrive before the client gives up. That timer starts with the
#: request and this one only after the governance decision, so the default leaves room
#: for the decision as well as the round trip. A value raised near the client's loses
#: that, unless the client's timer is raised too.
CALL_TIMEOUT = gateway_settings.seconds(
    "GATEWAY_CALL_TIMEOUT", 45,
    "It bounds a whole tool call; at 0 the time is up before the call is sent, and an "
    "approval already claimed for it is spent.")

#: What follows a ``timeout``'s own words, in the agent's result and the outcome row's
#: reason alike. "May", because the gateway is not in the server's egress path.
TIMEOUT_ADVICE = (
    "; the call may have run, so call again only if running it twice does no harm. If "
    "the server was reaching the internet, its own request may have been held for "
    "approval, as an egress card from class `mcp`: tell the operator")

#: The control plane's tool bridge. Same address discovery dials, and by ADDRESS for
#: the same reason: the control plane is multi-homed and only its tool-authorize-net
#: leg may be spoken to.
CONTROL_URL = discovery.CONTROL_URL

#: How long the control plane may stay silent over a decision. SHORT, and deliberately
#: not ``CALL_TIMEOUT``: this is one sibling answering two indexed selects, and a
#: governance answer that is slow is a governance answer that is broken. A call whose
#: decision cannot be obtained is refused, so this bound is the one that keeps a wedged
#: control plane from wedging the agent instead of failing it closed. That holds for a
#: silent one only: it bounds each wait on the socket, not the whole request
#: (``_ask_control`` says why that is accepted).
DECIDE_TIMEOUT = gateway_settings.seconds(
    "GATEWAY_DECIDE_TIMEOUT", 10,
    "It bounds the wait for a governance decision; a value no socket can wait would "
    "refuse every call.")

#: The longest ``resume_tool_call`` will hold its own call waiting for a human, and
#: how often it re-asks while it waits.
#:
#: SIZED FOR THE STRICTEST CLIENT WE KNOW OF, not for the one in front of us. A wait
#: is just a tool call that takes a while, which is the only mechanism every MCP
#: client already has — no backgrounding, no server-initiated request, no
#: notification, nothing to negotiate. What bounds it is the tightest per-request
#: timer any client applies, and the lowest documented floor is 60 s (Claude Code's
#: first-byte timer, which cannot be configured below that; NOTES.md). Forty-five
#: leaves room for the round trip inside it and needs no client configuration
#: anywhere. A harness known to tolerate more can be given more — that is what the
#: env var is for — but the DEFAULT has to work on a client nobody can configure.
#:
#: This deliberately stays under Claude Code's two-minute backgrounding threshold,
#: so that feature never engages. It is a better mechanism and it exists in exactly
#: one harness; leaning on it would buy latency at the cost of the property this
#: design is for.
#:
#: The setting bounds the wait, not the request. A call the resume then makes has a
#: whole ``CALL_TIMEOUT`` of its own in the same request, so after a late approval the
#: two together can pass the 60 s timer, and the client may drop the answer of a call
#: that ran. Left so: giving the call only what the wait left could cut it off with its
#: approval spent, and the ways around that take more code than so rare a case has
#: earned.
#:
#: Nothing about governance depends on any of it. The approval row is the authority,
#: the wait is latency, and an expired wait returns precisely what a zero wait
#: returns today.
MAX_RESUME_WAIT = gateway_settings.seconds(
    "GATEWAY_MAX_RESUME_WAIT", 45,
    "It caps how long resume_tool_call may wait, a cap NaN or an infinity would lift; "
    "0 never waits.", zero_ok=True)
#: Re-ask cadence while waiting. A claim answered as pending is a read that changed
#: nothing (the control plane answers "still pending" without touching the row; under
#: a policy that now denies, it retires the ask and answers terminal instead), so this
#: is a cheap indexed select against a sibling — a second is far below what a human's
#: click latency makes worth optimising.
RESUME_POLL_INTERVAL = gateway_settings.seconds(
    "GATEWAY_RESUME_POLL_INTERVAL", 1,
    "It is the wait between a resume's checks for an answer; at 0 they run back to back.")
#: Set by ``app.main`` when uvicorn begins its shutdown, before it waits on in-flight
#: requests. ``resume`` waits on this instead of ``time.sleep`` so an idle agent's
#: ``wait_seconds`` call returns early and uvicorn reaches lifespan shutdown
#: (``sessions.end_all``) inside Docker's stop grace. A poll of a task claims nothing
#: once it is set.
stopping = threading.Event()

#: The most of a held result's text the gateway reports for its card, in characters.
#: The control plane cuts again at its own limit; the hash and size it is sent are
#: always of the whole result.
HELD_VIEW_MAX = 8192

#: What the gateway can say of a run-first ask it holds no result for, on the control
#: plane's word alone (its `run_first` marker): an ask whose report has not landed may
#: be one the gateway refused before dialling, for want of room in ``held``. Where it
#: holds the result, it says plainly that the call was made.
MADE_OR_REFUSED = ("The call was made when it was raised, or refused before it was "
                   "made for want of room to hold its result")

#: How long a held result is kept when the control plane's answer gave no usable
#: deadline or grant window to drop it at: the default ask window plus grant window.
HELD_FALLBACK_KEEP = 3600.0 + 900.0


def text_result(text: str, is_error: bool = False) -> dict:
    """An MCP ``CallToolResult`` carrying one block of text.

    Everything this module produces on its own is one of these. A refusal, a pending
    notice and a transport failure are all RESULTS rather than JSON-RPC errors, and
    that is the choice DESIGN.md makes for the pending case generalised to the rest: an
    agent can act on a result — read the reason, do something else, come back — where a
    protocol error is something it records as a failed call and carries no reason it
    can use."""
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _expired_credential(server: str) -> str | None:
    """The formatted UTC expiry when ``server``'s recorded credential expiry has
    passed, else None. Absent and unusable records return None: only a passed expiry
    changes a call."""
    expires_at, unusable = discovery.credential_expiry(server)
    if unusable or expires_at is None or expires_at > time.time():
        return None
    try:
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(expires_at))
    except (OverflowError, OSError, ValueError):
        return f"epoch {expires_at}"


def _credential_needed_result(server: str, tool: str,
                              expired_at: str) -> tuple[dict, str]:
    """The non-error result and audit reason when a recorded expiry has passed."""
    reason = f"the credential for {server} expired at {expired_at}"
    result = text_result(
        f"Credential needed for {server}: {reason} (recorded on the host), so "
        f"{tool} was not called and nothing ran. This is not a refusal and there is "
        f"nothing to resume — tell the operator to renew the credential for {server} "
        f"(and update its recorded expiry), then call {tool} again once it is "
        f"renewed.")
    return result, reason


def _first_text(result: dict) -> str | None:
    """The first text block of a ``CallToolResult``, for the audit's reason line.

    Defensive about the shape on purpose: this reads a THIRD PARTY's reply on the
    failure path, where the reply is least likely to be well formed, and a record that
    raised while describing an error would lose both the reason and the row. A result
    whose content is absent, empty, not a list, or not text yields None — the status
    still says what happened, and an absent reason is honest where a stringified dict
    would be noise."""
    content = result.get("content")
    if not isinstance(content, list):
        return None
    for block in content:
        if isinstance(block, dict) and isinstance(block.get("text"), str):
            return block["text"]
    return None


#: The `why` a result gets in ``_unsendable`` when its content fails ``_misshapen``.
MISSHAPEN = "its content was not a list of objects, which MCP requires of a tool result"

#: How much of a server's JSON-RPC error a rejected call passes on, in characters.
#: Bounded before it is formatted, since Python's repr can write one byte as four
#: characters: a whole error at the reply cap could cost about 1 GiB.
REJECTION_SHOWN = 65536


def _misshapen(result: dict) -> bool:
    """Whether ``result``'s content is not one the agent's client can take.

    MCP's ``CallToolResult`` makes ``content`` a list of content blocks, and every
    reader of that list assumes at least that much, so that is the line drawn: a list
    of objects. Absent passes, since the schema defaults it to empty; a block's own
    fields are not checked, because the gateway is not an MCP validator.

    TOTAL over anything ``json.loads`` produces — isinstance checks on a dict and
    nothing that can raise — and that is what lets ``recorded`` call it outside its
    encode's catch-all: a raise here would be the 500 with no row that ``recorded``
    exists to rule out. A widened check has to stay total."""
    if "content" not in result:
        return False
    content = result["content"]
    return not (isinstance(content, list)
                and all(isinstance(block, dict) for block in content))


class Unanswered(discovery.DiscoveryError):
    """The request reached the control plane and no usable answer came back, so
    whatever it does on receipt may have happened. For a decision that is one more
    reason to refuse; for a CLAIM it means the approval may be spent."""


def _ask_control(path: str, payload: dict) -> dict:
    """POST to the control plane's tool bridge and return its answer.

    Raises ``DiscoveryError`` when there is no answer to be had, and the subclass
    ``Unanswered`` when the request was DELIVERED first. A decision is refused either
    way, so ``call`` catches the base type; ``resume`` needs them apart, because only an
    undelivered claim leaves the approval certainly untouched. The line between them is
    urllib's own: it wraps a failure to connect or to SEND in ``URLError``, and lets
    everything after the request is out — a read timeout, a reset, an unreadable body —
    through unwrapped. Messages are fit to print, which is the contract that matters.
    One undelivered case is drawn before urllib: a payload too deeply nested to encode
    is never sent, so it is a plain ``DiscoveryError``.

    A NON-200 IS STILL AN ANSWER on this bridge. ``/tool/authorize`` always returns 200
    because a policy question has a policy answer, but the claim endpoint uses 404 and
    409 to distinguish refusals the gateway must tell apart, so the body is read on
    every status and the status itself decides nothing here."""
    try:
        data = json.dumps(payload).encode()
    except RecursionError as exc:
        # The agent's arguments ride in an authorize payload, and the depth this encode
        # allows need not be the depth the parse that read them did.
        # RecursionError is a RuntimeError, not a ValueError.
        raise discovery.DiscoveryError(
            f"the request was nested too deeply to encode, so it was never sent, and "
            f"sending the same arguments again will fail the same way ({exc})") from exc
    request = urllib.request.Request(  # noqa: S310 - fixed http:// scheme, not user input
        f"{CONTROL_URL}{path}", data=data,
        headers={"Content-Type": "application/json"})
    # The timeout bounds each wait on the socket, not the whole request, so a peer that
    # kept sending could hold this worker longer. Accepted for the control plane: it is
    # the trusted authority, its answers are small, and it has easier ways to stop the
    # gateway than trickling.
    try:
        with discovery.CONTROL_OPENER.open(request, timeout=DECIDE_TIMEOUT) as response:
            answer = json.loads(discovery.read_control_reply(response) or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            answer = json.loads(discovery.read_control_reply(exc) or b"{}")
        # RecursionError: a body too deep to parse, a RuntimeError, not a ValueError.
        except (OSError, http.client.HTTPException, ValueError,
                RecursionError) as parse_failure:
            raise Unanswered(f"HTTP {exc.code} with no readable body") from parse_failure
        finally:
            exc.close()
    except urllib.error.URLError as exc:
        raise discovery.DiscoveryError(
            f"the control plane could not be reached ({exc.reason})") from exc
    # RecursionError as above. This try holds the dial and the read too, and that is by
    # design: anything unusable once the request is out is Unanswered.
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise Unanswered(f"{type(exc).__name__}: {exc}") from exc
    if not isinstance(answer, dict):
        raise Unanswered(f"a {type(answer).__name__} where an object was expected")
    return answer


def parse_call(message: dict) -> tuple[dict, str]:
    """The ``CallToolResult`` out of the server's response to ``tools/call``, as
    ``discovery.post`` returns it, WITH the audit status that says which layer
    answered.

    The status is returned rather than derived afterwards because it cannot be derived
    afterwards: a JSON-RPC rejection and a tool that ran and failed both leave here as
    an error-flagged result — they have to, that being the only shape a tool call can
    answer in — and by then the two are indistinguishable. The distinction is
    load-bearing for the record: one says the call never ran, the other says it ran and
    the third party refused it.

    Which message in the reply is the response is ``discovery.read_reply``'s call,
    shared with ``tools/list`` so the two cannot read the same stream differently.

    A JSON-RPC ERROR IS NOT A TOOL FAILURE and is not passed off as one. The protocol
    distinguishes "the call ran and the tool reports a problem" (a result with
    ``isError``) from "the request was rejected" (an error object), and flattening them
    would tell an agent its arguments were wrong when the server was unreachable, or
    the reverse. It becomes an error-flagged result here because that is the only shape
    a tool call can answer in, but the TEXT says which it was, and quotes the error to
    ``REJECTION_SHOWN`` characters."""
    if "error" in message:
        said = discovery.sessions.quoted_error(message["error"], None, REJECTION_SHOWN)
        return text_result(f"the server rejected the call: {said}",
                           is_error=True), "rpc-error"
    result = message.get("result")
    if not isinstance(result, dict):
        raise discovery.DiscoveryError("the reply carried no result")
    # `isError` on a SUCCESSFUL result is the MCP convention for a tool that ran and
    # failed, and it is the case an outcome record exists for: a 403 from GitHub arrives
    # here, inside a 200, in a well-formed result. Anything but a literal True reads as
    # success, because absent and false both mean the tool is not claiming failure.
    return result, "tool-error" if result.get("isError") is True else "ok"


def _post_enveloped(entry: dict, message: dict,
                    deadline: discovery.Deadline) -> dict:
    """The response to ``message``, a `tools/call`, sent once in revision 2026-07-28. An
    error the server put in a 4xx is a response like any other: that is where the revision
    has it put a request it rejects.

    Raises ``DiscoveryError``, having sent nothing, for a call the envelope cannot carry:
    the tool has no known schema, so which arguments its server wants in headers is not
    known, or ``modern.enveloped`` refuses its schema or one of those arguments."""
    schema = surface.served_schema(entry["server"], message["params"]["name"])
    if schema is None:
        raise discovery.DiscoveryError(
            "nothing was sent, because the gateway has no schema for this tool to tell "
            "which arguments its server wants repeated in headers")
    try:
        sent, headers = modern.enveloped(message, discovery.sessions.CLIENT_INFO, schema)
    except modern.Unmirrorable as exc:
        raise discovery.DiscoveryError(
            f"nothing was sent, and sending the same call again will fail the same way: "
            f"{exc}") from exc
    try:
        return discovery.post(entry, sent, deadline, headers)
    except discovery.DiscoveryError as exc:
        if exc.refusal is None:
            raise
        return {"error": exc.refusal}


def _judged(result: dict, status: str) -> tuple[dict, str]:
    """A result of a call in revision 2026-07-28, and its status, once what only that
    revision puts in one is read and taken out.

    `input_required` is a server that stopped to ask: the gateway declares no way to
    answer and makes no second request, so it is an error result that repeats nothing the
    server asked. Any other type but `complete` is one the spec has a client call invalid.

    The server's name and version in `_meta` go, or a card would call every result of a
    call run first partial (``_view``). A `structuredContent` that is no object becomes a
    text block, as JSON: a client on an earlier revision takes only an object there, and a
    result held for a client on one revision can be released to it on the other. One that
    cannot be encoded stays, for ``recorded`` to refuse with its reason."""
    kind = result.get("resultType", modern.COMPLETE)
    if kind == modern.INPUT_REQUIRED:
        return text_result(
            "the server did not finish the call and asked for a further round trip, "
            "which the gateway does not make. The call may have partly run.",
            is_error=True), "tool-error"
    if kind != modern.COMPLETE:
        raise discovery.DiscoveryError(
            "the call was sent and may have run, but its result is of a type the gateway "
            "does not know")
    meta = result.get("_meta")
    if isinstance(meta, dict) and modern.META_SERVER in meta:
        del meta[modern.META_SERVER]
        if not meta:
            del result["_meta"]
    if not isinstance(result.get("structuredContent", {}), dict) \
            and isinstance(result.setdefault("content", []), list):
        with contextlib.suppress(ValueError, RecursionError):
            text = protocol.encode(result["structuredContent"]).decode()
            result["content"].append({"type": "text", "text": text})
            del result["structuredContent"]
    return result, status


def _unencodable(exc: Exception) -> str:
    """The `why` for ``_unsendable`` when ``exc`` is what ``protocol.encode`` raised."""
    # `UnicodeEncodeError` first: it is a `ValueError`.
    if isinstance(exc, UnicodeEncodeError):
        return "it held a lone surrogate, which UTF-8 cannot carry"
    if isinstance(exc, ValueError):
        return "it held NaN or an infinity, which JSON cannot carry"
    return "the gateway failed while encoding it"


def _unsendable(status: str, why: str,
                said: str | None = None) -> tuple[dict, str]:
    """What the agent gets, and the record's reason, in place of a result the gateway
    cannot send: one that ``protocol.encode`` refuses (``_unencodable`` names why), or
    one whose content the agent's client cannot take (``MISSHAPEN``). ``said`` is the
    reason the row would have carried, a tool-error's first text or an rpc-error's
    rejection text, and follows ours when it says anything. It may be the very text
    that failed to encode: it goes only into the record's reason, which
    ``outcomes.record`` escapes, never into the substitute.

    Fixed sentences that never quote the result, so the substitute is encodable by
    construction. Not repaired and delivered instead: escaping or nulling the bad
    values, or reshaping the content, would hand the agent content the server did not
    send. (``_judged`` moves one valid value to where every client reads it, and changes
    none.) A server's own result can fail either way, and an rpc-error text quoting a
    server's string error can fail to encode (every other result is fixed text or
    carries no server-supplied string). Only a server's own result RAN, which the
    agent must hear: an approved write that landed is otherwise taken for one that did
    not."""
    if status in ("ok", "tool-error"):
        text = (f"The call ran on the server, but its result could not be passed on: "
                f"{why}. Do not assume the call did not happen.")
        reason = (f"the call ran on the server; its {status} result could not be "
                  f"passed on: {why}")
    else:
        text = f"The result of this call could not be passed on: {why}."
        reason = f"the {status} result could not be passed on: {why}"
    if said:
        reason = f"{reason}. The server said: {said}"
    return text_result(text, is_error=True), reason


def _run(server: str, tool: str, arguments: object, client: str | None = None,
         resume_token: str | None = None, call_token: str | None = None,
         disposition: str | None = None) -> tuple[protocol.EncodedResult, str]:
    """Dial the server, make the call, and RECORD HOW IT ENDED. The only side effect
    in this file. Returns the ``EncodedResult`` (the result paired with the exact wire
    bytes recorded, and sent within the reply) and the status it was recorded under.

    Deliberately reachable from three places and no others, each of which holds a
    decision — ``call`` on an `allow` or a `run_first`, and ``_redeem`` on a claim the
    control plane granted. It takes no policy argument and performs no check of its
    own, which is the point: a function that decided as well as ran would have two
    reasons to be called, and one of them would eventually be wrong.

    The outcome audit lives HERE for the same reason, and it is what makes the record
    complete rather than best-effort: every path that runs a tool call passes through
    this function, so there is no way to run one without writing how it went. Every
    RETURN below is audited, including those that never reach the wire (a server off the
    roster, a call refused before it was sent) — a spent grant that produced nothing is
    the gap this exists to close, so it cannot be the one case that goes unrecorded.
    (``_redeem`` records one more such path, where the claim succeeded and the approved
    arguments would not parse.)

    ``client``, ``resume_token``, ``call_token`` and ``disposition`` are carried only for
    that record — nothing about the call itself reads them. A ``resume_token`` marks a
    row as having come through a human's card, and a ``call_token`` as answered by a pin
    a human made from one; a row with neither is a call policy allowed outright. A
    ``disposition`` of `held` marks a call run before its card, whose result the
    caller holds rather than returns.

    The ARGUMENTS are the caller's to get right, and are sent as given: a default
    substituted here would run something other than what the approval card showed. A
    header can repeat some of them (``modern.enveloped``) and changes none. On
    the resumption path they are the ones the human read, handed back by the claim
    rather than replayed from anything the agent sent."""
    # The record describes the result returned, on every path: its size, hash and
    # body. ``duration`` describes the dial, so it stays None until one starts.
    started: float | None = None

    def recorded(result: dict, status: str,
                 reason: str | None = None) -> tuple[protocol.EncodedResult, str]:
        # DECIDED HERE, before anything is written: unchecked, a result `app.py` cannot
        # send would get a 500 there after an `ok` row here, and one the agent's client
        # cannot take would be recorded as delivered, so the record would hide the
        # failure it exists to show. On either, the substitute is both what is recorded
        # and what is returned, so the row describes what the agent received. The
        # shape first, and outside the try because `_misshapen` cannot raise. Encoded
        # once with the reply's own serializer, catching any exception, not only the two
        # named: one that escaped here would skip the record and leave a 500 with no
        # row. Those same bytes feed `outcomes.record`, `held.Held`, and the carrier
        # `protocol.encode` splices into the reply.
        wire: bytes | None = None
        if _misshapen(result):
            result, reason = _unsendable(status, MISSHAPEN, reason)
            status = "transport-error"
        else:
            try:
                wire = protocol.encode(result)
            except Exception as exc:  # noqa: BLE001 — must reach the record below
                result, reason = _unsendable(status, _unencodable(exc), reason)
                status = "transport-error"
        if wire is None:
            # `_unsendable` returns fixed ASCII text, encodable by construction.
            wire = protocol.encode(result)
        # A held line carries no reason: on a failure it is the server's text, a
        # result no human has approved, and the line reaches the store for good. The
        # release line carries the held result's text, which for a result replaced
        # above is the substitute's, without what the server said.
        outcomes.record(status, server, tool,
                        reason=None if disposition == "held" else reason,
                        resume_token=resume_token,
                        call_token=call_token, client=client, wire=wire,
                        duration=None if started is None
                        else time.monotonic() - started, disposition=disposition)
        return protocol.EncodedResult(result, wire), status

    entry = surface.server_entry(server)
    if entry is None:
        # Not a lookup miss. Either the roster stopped naming this server, or its
        # entry there could not be read (``discovery.entry_fault``). The first is an
        # operator disabling or revoking it, and the control plane will have said the
        # same thing already, so that is the second of two refusals rather than the
        # only one. For an unreadable entry the control plane still has the server
        # enabled, and this refusal is the only one.
        #
        # Audited as a transport failure rather than passed over: for an approved call
        # this is a grant that was spent and produced nothing, which is precisely the
        # gap between "a human approved it" and "it happened".
        return recorded(
            text_result(
                f"{server!r} is not on the gateway's current roster, or its roster "
                f"entry could not be read, so it cannot be dialled.",
                is_error=True),
            "transport-error",
            f"{server} is not on the gateway's current roster or its roster entry "
            f"could not be read")
    # Asked once, so the reply is read in the revision the call was sent in.
    enveloped = server in discovery.sessions.modern_servers()
    started = time.monotonic()
    try:
        message = {"jsonrpc": "2.0", "method": "tools/call",
                   "params": {"name": tool, "arguments": arguments}}
        deadline = discovery.Deadline(CALL_TIMEOUT)
        if enveloped:
            result, status = _judged(
                *parse_call(_post_enveloped(entry, message, deadline)))
        else:
            result, status = parse_call(
                discovery.post(entry, message, deadline=deadline))
        # The gateway's to say, per revision: kept, a 2026-07-28 reply would hold two, and
        # the recorded hash would depend on it.
        result.pop("resultType", None)
    except discovery.DiscoveryError as exc:
        # No usable reply FROM the server (never sent, unreached, lost after the
        # connect, HTTP error, an answer that is not an MCP reply or of no type the
        # gateway knows, timed out, or too large), told apart from a failure reported BY
        # it. `exc.kind` carries whether it was `timeout`, `too-large` or
        # `transport-error`; a `timeout` or `too-large` call may have landed upstream,
        # and a `transport-error` after the connect may have landed too, with its reason
        # saying so, whereas a refused connection cannot have.
        why = f"{exc}{TIMEOUT_ADVICE}" if exc.kind == "timeout" else str(exc)
        return recorded(
            text_result(f"could not call {tool} on {server}: {why}", is_error=True),
            exc.kind, why)
    except Exception as exc:  # noqa: BLE001 — the record's own last line
        # Anything the two layers above did not foresee. The call may well have run —
        # the request was sent before whatever this is happened — so the one thing
        # that must not follow is silence: an exception here propagated to a 500 with
        # no outcome row, which is exactly the gap this function exists to close.
        # Filed as a transport error because that is the closest word the shared
        # status vocabulary has for "the reply arrived and could not be used".
        return recorded(
            text_result(f"could not read the reply from {tool} on {server}: the "
                        f"gateway failed while handling it ({type(exc).__name__}: "
                        f"{exc})", is_error=True),
            "transport-error",
            f"gateway failed handling the reply ({type(exc).__name__}: {exc})")
    # The reason line for a failure is the server's own text, which is what makes the
    # row worth reading — "Resource not accessible by personal access token" is the
    # sentence that was missing when this was discovered. Capped in `outcomes.record`,
    # because it is third-party text. A result `recorded` replaces keeps that text
    # after the gateway's own sentence saying why.
    return recorded(result, status,
                    None if status == "ok" else _first_text(result))


def _served_digest(server: str, tool: str) -> str | None:
    """The digest of the arguments the gateway last enumerated for ``tool``, which a
    pin in the control plane is bound to, or None when there is none worth binding to.

    None for a tool no enumeration named, and for an ``UNDIGESTIBLE`` schema, whose
    digest stays put whatever changes inside it: a pin bound to that would widen with
    nothing to stop it, where None only sends the call to a card."""
    schema = surface.served_schema(server, tool)
    digest = None if schema is None else discovery.schema_digest(schema)
    return None if digest == discovery.UNDIGESTIBLE else digest


def call(name: str, arguments: object, client: str | None,
         sandbox: str | None = None,
         disconnected: Callable[[], bool] | None = None,
         task: bool = False) -> dict | protocol.EncodedResult | protocol.Task:
    """Decide and then run one tool call. The whole agent-facing path in one function.

    ``name`` is the flattened name the agent was shown. It is resolved back to a
    (server, tool) pair HERE, and the pair — never the flattened string — is what the
    control plane is asked about, so the rule that is read is the rule an operator
    wrote against that server's tool.

    A name that does not resolve is refused without asking anything. That is not an
    optimisation: ``split_exposed`` returning None means the string is not something
    this gateway can have produced, so there is no pair to decide about, and inventing
    one would be the gateway choosing which rule applies.

    The reason text from the control plane is passed through to the agent. It is
    written for a human and names configuration — that a server is disabled, that no
    rule exists — which tells the agent a little about policy shape. Worth it: a
    refusal an agent cannot understand is one it retries, and everything named is
    already discoverable by reading the tool list it was served.

    ``sandbox`` is the id the calling sandbox sent (``app.sandbox_id``), relayed on
    the decision alone: an ask records it. Resume and withdraw do not carry it, since
    the resume token and the client address stay the ownership check there.

    ``disconnected``, when given, is passed to ``resume`` only; without it a client
    counts as connected.

    ``task`` says the client can follow a held call as a task, so wherever this would
    answer with a pending text it answers with the task instead. Nothing else changes."""
    # Routed before the split, because a native tool has no server to decide against.
    # See NATIVE_TOOLS for why the category needs its own rule.
    if name == surface.RESUME_TOOL:
        return resume(arguments, client, disconnected=disconnected)
    if name == surface.WITHDRAW_TOOL:
        return withdraw(arguments, client)
    pair = surface.split_exposed(name)
    if pair is None:
        return text_result(
            f"{name[:protocol.NAME_SHOWN]!r} is not a tool on this gateway. Names are "
            f"'<server>__<tool>' — call tools/list for the ones you may use.",
            is_error=True)
    server, tool = pair

    try:
        answer = _ask_control("/tool/authorize",
                              {"server": server, "tool": tool,
                               "args": arguments, "client": client,
                               "sandbox": sandbox,
                               "schema_digest": _served_digest(server, tool)})
    except discovery.DiscoveryError as exc:
        # FAIL CLOSED, and loudly. A gateway that ran a call because it could not ask
        # would be a default-allow wearing an outage as a disguise.
        return text_result(
            f"refused: the gateway got no answer from governance to decide this call "
            f"({exc}). Nothing ran.", is_error=True)

    decision, why = answer.get("decision"), answer.get("reason") or "no reason given"
    if decision == "allow":
        # No resume token. A call token comes back only when a pin answered, and is
        # kept for the outcome line alone, never shown to the agent; one not in the
        # shape the control plane mints is dropped, and the outcome names no card. An
        # outcome with neither token is a call policy allowed outright: the rows that
        # grow with every tool an operator enables, the unaudited-intake half of the
        # response side.
        call_token = answer.get("call_token")
        if not isinstance(call_token, str) or not _TOKEN_RE.match(call_token):
            call_token = None
        expired_at = _expired_credential(server)
        if expired_at is not None:
            result, reason = _credential_needed_result(server, tool, expired_at)
            wire = protocol.encode(result)
            outcomes.record("credential-needed", server, tool, reason=reason,
                            call_token=call_token, client=client, wire=wire)
            return protocol.EncodedResult(result, wire)
        return _run(server, tool, arguments, client=client, call_token=call_token)[0]
    if decision in ("ask", "run_first"):
        # The token and nothing else: an answer's ``approval_id`` is never read, so a
        # control plane older than resume tokens cannot hand the agent the operator's
        # id through here. It gets this refusal instead, and nothing runs.
        resume_token = answer.get("resume_token")
        if not isinstance(resume_token, str) or not _TOKEN_RE.match(resume_token):
            return text_result(
                f"Held for human approval: {tool} on {server}, but governance gave "
                f"no usable resume token for it, so it cannot be finished from here. "
                f"Nothing has run.", is_error=True)
        if decision == "run_first":
            return _run_first(server, tool, arguments, client, resume_token, answer, task)
        if task:
            return call_tasks.confirm(resume_token, client)
        # A RESULT, not an error, and the instruction travels inside it — where it
        # cannot be forgotten mid-session and cannot drift from the gateway that
        # emitted it. A joined ask that ran first says its call was made.
        ran = answer.get("run_first") is True
        return _pending_text(
            tool, server, resume_token, answer,
            ("An identical request was already waiting, and this joined it: the "
             "operator set this tool to run before a human is asked, so that call "
             "is made first (or refused before it is made, if the gateway has no "
             "room to hold its result), and none of its result reaches you unless "
             "a human approves. This call made no other."
             if ran else "Nothing has run."),
            ran,
            joined_note=bool(answer.get("joined")) and not ran,
            expired_at=None if ran else _expired_credential(server))
    if decision == "deny" and answer.get("refusal") == "busy":
        return _busy_text(why, answer.get("cap"))
    # Every other answer is a deny, INCLUDING one this code does not recognise. The
    # control plane already refuses that way; repeating it here means a bridge that
    # answered something new could not turn into a grant on the way through.
    return text_result(f"Denied: {why}. This will not succeed on retry.", is_error=True)


def _busy_text(why: str, cap: object) -> dict:
    """The result for a capacity refusal (``decision == "deny"`` and
    ``refusal == "busy"``): why, that nothing ran, when it can clear, and the bound
    on retrying. Numbers stay in ``why`` so none here can go stale. A missing or
    unknown ``cap`` gets the global wording."""
    if cap == "client":
        scope = (
            "This was refused because too many held calls are waiting from this "
            "sandbox, pending or recently withdrawn, every session in it counted; this "
            "call can succeed once one is answered or expires, or once a withdrawn "
            "one stops counting where the reason says so.")
    else:
        scope = (
            "This was refused because too many held calls are waiting across all "
            "sandboxes, counting this sandbox's if any; this call can succeed once any "
            "clears.")
    return text_result(
        f"Denied: {why}. Nothing ran. {scope} Collect your own pending calls with "
        f"{surface.RESUME_TOOL}, passing wait_seconds, before calling this again; "
        f"with none pending, retry one refused call once after a minute; refused "
        f"again, say so and send no more held calls until one clears; calling a tool "
        f"again with identical arguments while its first call is pending joins it "
        f"rather than counting.",
        is_error=True)


def _pending_text(tool: str, server: str, resume_token: str, answer: dict,
                  what: str, ran: bool, joined_note: bool = False,
                  expired_at: str | None = None) -> dict:
    """The pending result for an ask: what has happened (``what``), the token, how to
    finish or withdraw it, and the windows. ``ran`` words it for a call made before
    its card, whose result a resumption collects rather than runs. ``expired_at`` notes
    a recorded expiry that has passed, for asks that have not run first."""
    return text_result(
        f"Held for human approval: {tool} on {server}. {what}\n"
        f"resume_token: {resume_token}\n"
        + (f"Call {surface.RESUME_TOOL} with that token to collect the result once a "
           f"human approves. "
           if ran else
           f"Call {surface.RESUME_TOOL} with that token to finish this call. ")
        + "It is waiting on a person, so do other work and come back rather than "
          "retrying immediately; calling this tool again cannot finish it, and "
          "with any change in the arguments it "
        + ("makes the call again and " if ran else "")
        + f"opens a second question for the same human. If you no longer want the "
          f"{'result' if ran else 'call'}, {surface.WITHDRAW_TOOL} with the same token "
          f"takes the question back."
        + _answer_window(answer.get("deadline"), time.time(), ran)
        + _grant_window(answer.get("grant_window"), ran)
        + ("\nAn identical request was already waiting, and this joined it."
           if joined_note else "")
        + (f"\nNote: the credential for {server} expired at {expired_at} (recorded on "
           f"the host); it must be renewed before this call can run once approved."
           if expired_at else ""))


def _run_first(server: str, tool: str, arguments: object, client: str | None,
               resume_token: str, answer: dict,
               task: bool = False) -> dict | protocol.EncodedResult | protocol.Task:
    """Make a call the operator set to run before its card, hold its result, and tell
    governance what is held, so the card can show it. The agent gets a pending answer,
    or with ``task`` the ask's task, and NONE OF THE RESULT, whatever happens here.

    Every result is held, a failure as much as a success: what the operator reads on
    the card is what the call returned, an unknown id included. What follows the call
    is the report (``/tool/asks/{token}/result``):

    - accepted: the card is up, and the agent is told to collect the result later;
    - refused, or never delivered: no card, so the result is discarded and the agent
      is told the call was made and nothing will come of it;
    - delivered and not answered: the card may be up, so the result is kept and the
      agent told to come back, as for a lost claim; an ask that never got its card
      expires in the control plane, and its result is dropped here at the deadline.

    A map already full refuses before the call, so nothing is spent upstream; a result
    that still does not fit ``held``'s bounds is not held, and is reported as such,
    which retires the ask: the call was made, and there is nothing to show for it."""
    _drop_due()
    expired_at = _expired_credential(server)
    if expired_at is not None:
        result, why = _credential_needed_result(server, tool, expired_at)
        wire = protocol.encode(result)
        outcomes.record("credential-needed", server, tool, resume_token=resume_token,
                        client=client, wire=wire, disposition="discarded", reason=why)
        with contextlib.suppress(discovery.DiscoveryError):
            _ask_control(f"/tool/asks/{resume_token}/result",
                         {"client": client, "held": False, "reason": why})
        return protocol.EncodedResult(result, wire)
    if not held.room():
        # Reported, so the ask retires rather than waits out its bound, and a line
        # written, since the decision owed one.
        why = "the gateway had no room to hold a result, so it did not make the call"
        outcomes.record("transport-error", server, tool, resume_token=resume_token,
                        client=client, disposition="discarded", reason=why)
        # Its answer changes nothing here: unanswered, the ask expires on its bound.
        with contextlib.suppress(discovery.DiscoveryError):
            _ask_control(f"/tool/asks/{resume_token}/result",
                         {"client": client, "held": False, "reason": why})
        return text_result(
            f"Refused: {tool} on {server} is set to run before a human is asked, but "
            f"{why}. Nothing ran; try again later.", is_error=True)
    carried, status = _run(server, tool, arguments, client=client,
                           resume_token=resume_token, disposition="held")
    # `_run` already encoded the result once; reuse its wire bytes and drop the dict
    # after taking the view and capped release reason so only wire bytes stay held.
    result, wire = carried.result, carried.wire
    digest = hashlib.sha256(wire).hexdigest()
    reason = None if status == "ok" else _first_text(result)
    if reason is not None:
        reason = reason[:outcomes.FIELD_MAX]
    view, cut = _view(result)
    del result, carried
    kept = held.put(resume_token, held.Held(
        wire, digest, status, reason, server, tool, client,
        _drop_at(answer.get("deadline"), answer.get("grant_window"))))
    if kept:
        report = {"client": client, "held": True, "view": view, "cut": cut,
                  "size": len(wire), "sha256": digest}
    else:
        report = {"client": client, "held": False,
                  "reason": "the gateway had no room to hold it"}
    try:
        reply = _ask_control(f"/tool/asks/{resume_token}/result", report)
    except Unanswered as exc:
        if kept and task:
            return call_tasks.confirm(resume_token, client)
        if kept:
            return _pending_text(
                tool, server, resume_token, answer,
                f"The operator set this tool to run before a human is asked, so the "
                f"call has been made and its result is held, none of it reaching you "
                f"unless a human approves. Governance received the gateway's report "
                f"of it but gave no usable answer ({exc}), so the question may not "
                f"be up; if it is not, the token says so when you come back.",
                True)
        why = f"governance gave no usable answer to the gateway's report ({exc})"
    except discovery.DiscoveryError as exc:
        why = f"governance could not be told what it returned ({exc})"
    else:
        if reply.get("ok") is True and kept and task:
            return call_tasks.confirm(resume_token, client)
        if reply.get("ok") is True and kept:
            return _pending_text(
                tool, server, resume_token, answer,
                "The operator set this tool to run before a human is asked, so the "
                "call has been made and its result is held, none of it reaching you "
                "unless a human approves.", True)
        why = (reply.get("detail") if isinstance(reply.get("detail"), str)
               else "governance raised no question for it")
    if kept:
        _discard(resume_token, client, f"no question was raised for it: {why}")
    else:
        outcomes.record(status, server, tool, resume_token=resume_token, client=client,
                        disposition="discarded",
                        reason="the result of the call run first was not held: the "
                               "gateway had no room for it")
        why = f"the gateway had no room to hold its result; {why}"
    return text_result(
        f"Refused: {tool} on {server} is set to run before a human is asked, and the "
        f"call has been made, but its result will not reach you: {why}. Do not "
        f"assume the call did not happen.", is_error=True)


#: The keys of a ``CallToolResult`` a view shows all of: the text of ``content``, and
#: ``isError``, which the outcome's status carries. Anything else a result holds
#: (``structuredContent``, ``_meta``) is released with it and not shown.
_VIEW_SHOWN = ("content", "isError")


def _resource_view(resource: object) -> tuple[str, bool]:
    """An embedded resource as the view shows it, and whether anything of it went
    unshown. Its ``text`` under a one-line header naming its ``uri`` and
    ``mimeType``, since a server may return what the call read there rather than in a
    text block (mcp-github's ``get_file_contents`` returns the file so); a ``blob`` as a
    placeholder naming the same and its length, unshown. Anything else a resource
    carries is unshown too."""
    if not isinstance(resource, dict):
        return "[a resource block with no resource in it]", True
    uri = resource.get("uri")
    mime = resource.get("mimeType")
    named = ((uri if isinstance(uri, str) else "(no uri)")
             + (f" ({mime})" if isinstance(mime, str) else ""))
    extra = not set(resource) <= {"uri", "mimeType", "text", "blob"}
    if isinstance(resource.get("text"), str):
        return f"[resource {named}]\n{resource['text']}", extra or "blob" in resource
    if isinstance(resource.get("blob"), str):
        return (f"[a binary resource {named}, {len(resource['blob'])} characters of "
                f"base64, not shown]"), True
    return f"[a resource {named} with neither text nor a blob]", True


def _view(result: dict) -> tuple[str, bool]:
    """A held result as its card shows it: the text of its blocks and of its embedded
    resources, one after another, and a named placeholder for anything else, cut at
    ``HELD_VIEW_MAX`` characters; and whether it is PARTIAL — cut, or holding anything
    the view does not show (an image, a binary resource, a key beside ``content``), all
    of which Allow releases too. Plain text, never interpreted: the card sets it as
    text (indenting JSON only by adding whitespace), and it is a third party's words.

    Stops at the block that takes the text past the cut: what is shown is then settled
    and the view partial, whatever follows, and a placeholder for every block of a large
    result could cost more than the result."""
    parts: list[str] = []
    length = -1  # of the joined text: each part brings its separator, the first none
    unshown = any(key not in _VIEW_SHOWN for key in result)
    for block in result.get("content") or []:
        if isinstance(block, dict) and isinstance(block.get("text"), str):
            parts.append(block["text"])
            # A text block's own annotations or _meta are released, not shown.
            unshown = unshown or not set(block) <= {"type", "text"}
        elif isinstance(block, dict) and block.get("type") == "resource":
            shown, partly = _resource_view(block.get("resource"))
            parts.append(shown)
            unshown = unshown or partly or not set(block) <= {"type", "resource"}
        else:
            unshown = True
            kind = block.get("type") if isinstance(block, dict) else None
            parts.append(f"[a {kind if isinstance(kind, str) else 'non-text'} block]")
        length += 1 + len(parts[-1])
        if length > HELD_VIEW_MAX:
            break
    text = "\n".join(parts)
    return text[:HELD_VIEW_MAX], unshown or len(text) > HELD_VIEW_MAX


def _drop_at(deadline: object, grant_window: object) -> float:
    """When a held result nobody collected is dropped: the ask's deadline plus its
    grant window, past which no claim can release it; ``HELD_FALLBACK_KEEP`` from now
    when either is unusable."""
    usable = [value for value in (deadline, grant_window)
              if not isinstance(value, bool) and isinstance(value, (int, float))
              and math.isfinite(value)]
    if len(usable) == 2:
        return float(deadline) + float(grant_window)  # type: ignore[arg-type]
    return time.time() + HELD_FALLBACK_KEEP


def _discard(resume_token: str, client: str | None, why: str) -> bool:
    """Drop what ``resume_token`` holds for ``client``, if anything, and write the line
    saying so. True if something was held."""
    entry = held.take(resume_token, client)
    if entry is None:
        return False
    outcomes.record(entry.status, entry.server, entry.tool, resume_token=resume_token,
                    client=entry.client, disposition="discarded",
                    reason=f"the result of the call run first was discarded: {why}")
    return True


def _drop_due() -> None:
    """Discard every held result nobody collected in time. Run at each call that runs
    first, each resumption, each withdrawal and each poll or cancel of a task, the only
    times the gateway touches what it holds."""
    for token, entry in held.due(time.time()):
        outcomes.record(entry.status, entry.server, entry.tool, resume_token=token,
                        client=entry.client, disposition="discarded",
                        reason="the result of the call run first was discarded: "
                               "nobody collected it before its approval could lapse")


def _answer_window(deadline: object, now: float, ran: bool = False) -> str:
    """The sentence saying until when a human may answer, or "" if ``deadline`` is
    not an instant. ``ran`` words its end for a call run first.

    BOTH FORMS, because each covers the other's weakness: the UTC instant does not go
    stale in the agent's context, and the time left needs no clock arithmetic. Both
    are TRUNCATED, so neither overstates what is left. The time left is reckoned
    against this gateway's clock and ``deadline`` against the control plane's; they
    agree because both are containers on the same Docker host, which is a deployment
    fact rather than a guarantee, and the instant is the authority either way.

    Wording, not authority, as with ``_resume_wait``: a deadline that is missing or
    unreadable drops the sentence and nothing else, because the token is still good."""
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        return ""
    try:
        instant = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(deadline))
    except (OverflowError, OSError, ValueError):  # NaN, infinite, or out of range
        return ""
    hours, minutes = divmod(int((deadline - now) // 60), 60)
    parts = ([_count(hours, "hour")] if hours else []) \
        + ([_count(minutes, "minute")] if minutes else [])
    if deadline <= now:
        left = "now"
    elif not parts:
        left = "less than a minute from now"
    else:
        left = " ".join(parts) + " from now"
    return (f"\nA human can answer until {instant} ({left}); if none has by then, the "
            f"question expires and "
            + ("its result is discarded." if ran else "the call is refused."))


def _grant_window(seconds: object, ran: bool = False) -> str:
    """The sentence saying how long an approval stays redeemable, or "" if ``seconds``
    is not a usable duration.

    Worded as ``_answer_window``'s time left, truncated, with seconds under a minute.
    It promises no new question once the approval lapses: a pinned approval leaves
    its pin, which may let the same call through again without one.

    Wording, not authority: a missing or malformed value drops the sentence only."""
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) \
            or not math.isfinite(seconds) or seconds < 1:
        return ""
    hours, minutes = divmod(int(seconds // 60), 60)
    parts = ([_count(hours, "hour")] if hours else []) \
        + ([_count(minutes, "minute")] if minutes else [])
    within = " ".join(parts) if parts else _count(int(seconds), "second")
    return (f"\nOnce a human approves, resume within {within}; an approval not "
            f"resumed by then lapses, and "
            + ("its result is discarded." if ran else "nothing runs under it."))


def _lapsed(answer: dict) -> bool:
    """True if a refusal is a lapsed grant: approved, then not resumed in time.

    Both it and an unanswered ask are ``expired``, and only the control plane's
    ``lapsed`` flag differs. The flag counts only beside ``expired`` and only as
    ``True``, so a malformed one reads as the status alone."""
    return answer.get("status") == "expired" and answer.get("lapsed") is True


def _closed_text(answer: dict) -> str | None:
    """The prose for a closed ask's answer, or None if its status has none here."""
    return _LAPSED_TEXT if _lapsed(answer) else _TERMINAL_TEXT.get(answer.get("status"))


def _count(n: int, unit: str) -> str:
    return f"{n} {unit}" if n == 1 else f"{n} {unit}s"


def _resume_token(arguments: object) -> str | None:
    """The token an agent passed to a native tool, or None if it is missing or
    malformed.

    Read from ``resume_token``, or from ``approval_id`` when that key is absent. The
    second is an ALIAS for the same value under the parameter's old name, and it is
    needed because a client keeps the schema it fetched at session start (protocol.py
    says why `listChanged` is not advertised): a session that spans the upgrade sends
    every token under the old key. When both keys are present, ``resume_token`` is
    the one read. The alias can go once no client session predates the upgrade.

    STRIPPED before it is checked, and that is safe in a way a looser cleanup would not
    be: the token is bounded hex, so removing surrounding whitespace cannot turn one
    valid token into another and cannot make an invalid one valid. It is worth doing
    because the failure it prevents is a real one — a token copied out of a pending
    result arrives with a stray newline or trailing space often enough, and the cost is
    an approval a human granted that can no longer be redeemed."""
    if not isinstance(arguments, dict):
        return None
    key = "resume_token" if "resume_token" in arguments else "approval_id"
    token = arguments.get(key)
    if isinstance(token, str):
        token = token.strip()
    if not isinstance(token, str) or not _TOKEN_RE.match(token):
        return None
    return token


def _bad_token(tool: str) -> dict:
    """One message for "missing" and for "malformed", because the agent's next move is
    the same either way and neither tells it anything about whether some other token
    exists."""
    return text_result(
        f"{tool} needs the resume_token from a pending result, copied verbatim.",
        is_error=True)


def _resume_wait(arguments: object) -> float:
    """How long this resumption may block, from the agent's request and the cap.

    OUT OF RANGE IS NOT AN ERROR, and neither is the wrong type. This parameter buys
    latency and decides nothing: every value produces the same answers, sooner or
    later, and a resumption refused over its optional argument would cost a round
    trip to say something the agent can do nothing useful with. So it is clamped —
    anything unreadable means "do not wait", which is the behaviour of every caller
    that never heard of it.

    ``bool`` is excluded explicitly because it is an ``int`` in Python, and
    ``wait_seconds: true`` meaning "one second" would be a worse reading of the
    agent's intent than "not a number"."""
    raw = arguments.get("wait_seconds") if isinstance(arguments, dict) else None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return 0.0
    return max(0.0, min(float(raw), MAX_RESUME_WAIT))


#: Resume tokens, each with its client, whose claim was delivered and got no usable
#: answer, in this process. Wording, and whether a poll records the loss again: a later
#: "already claimed" for one of these may be that lost claim, and the agent should hear
#: so rather than assume its call ran, or a run-first call's result was delivered. "May",
#: because a concurrent resumption of the same token could have been the one that won.
#: Each token leaves on its next settled claim; a restart forgets them and costs only the
#: sentence and one more record.
_UNSETTLED: set[tuple[str, str | None]] = set()


def _pending(answer: dict) -> bool:
    """A claim answer that means "a human has not decided yet", and nothing else.
    ``terminal`` is checked as well as the status, so a terminal answer is never read
    as a delay, whatever status it names."""
    return (not answer.get("ok") and not answer.get("terminal")
            and answer.get("status") == "pending")


def _record_lost_claim(resume_token: str, client: str | None, why: str) -> bool:
    """Record a claim the control plane received and did not usably answer. It may have
    landed — the claim is written before its answer is sent — so the grant may be
    spent with nothing run, and that is recorded as an outcome for the reason every
    spent grant is: an approval must not end in silence. Server and tool are the
    claim's to supply and it supplied nothing; the token is what joins the row to the
    ask. True if the call ran first and its result is still held. With no result held,
    the gateway cannot tell whether a call was made earlier, so the row and
    ``_unsettled`` speak only of this claim."""
    _UNSETTLED.add((resume_token, client))
    ran = held.holds(resume_token, client)
    outcomes.record("transport-error", "(unknown)", "(unknown)",
                    reason=f"the claim reached the control plane but got no usable "
                           f"answer ({why}), so "
                           + ("its held result was not released"
                              if ran else "no call was made for it")
                           + "; the approval may be spent",
                    resume_token=resume_token, client=client)
    return ran


def _unsettled(resume_token: str, client: str | None, why: str) -> dict:
    """What a resumption answers for a claim that got no usable answer."""
    ran = _record_lost_claim(resume_token, client, why)
    return text_result(
        f"governance received the claim for {resume_token} but gave no usable answer "
        f"({why}). "
        + ("The call was made when it was raised, and its result is still held; none "
           "of it was released. " if ran else "No call was made for this claim. ")
        + "The claim may have gone through anyway, so try again with the same token; "
          "if that says it was already claimed, the call needs a new approval.",
        is_error=True)


def _closed_result(resume_token: str, client: str | None, answer: dict,
                   task: bool = False) -> dict:
    """What the agent gets for a claim refused for good, and the end of what was held for
    it. Said plainly and finally, because an agent that cannot tell a refusal from a delay
    retries one forever.

    The control plane's `detail` is machine-shaped for the states it has no prose for —
    "not claimable (denied)" — and prose for the one it does. This surface is the one an
    agent reads, so the machine spellings are rendered here and the rest is passed through;
    a gateway that echoed every internal string would be making the control plane
    responsible for wording it cannot see the reader of. A refusal BY POLICY carries its
    reason in the detail, and the status the ask was left in: for a retired one `expired`,
    whose text would say nobody answered rather than why.

    ``task`` words it for a poll, whose agent was never given a pending text: it also says
    whether the call ran. An approval another claim spent leaves that claim its held
    result."""
    by_policy = answer.get("by_policy") is True
    detail = ((by_policy and answer.get("detail")) or _closed_text(answer)
              or answer.get("detail") or "not claimable")
    spent = answer.get("spent") is True and answer.get("status") == "allowed"
    ran_first = answer.get("run_first") is True or held.holds(resume_token, client)
    undone = "its held result being released" if ran_first else "its call running"
    lost = (" An earlier claim of it got no usable answer, so it may have been "
            f"spent by that claim without {undone}."
            if spent and (resume_token, client) in _UNSETTLED else "")
    _UNSETTLED.discard((resume_token, client))
    if spent:
        # No `_discard` here: the claim that spent the approval may be on its way back.
        if task:
            made = (MADE_OR_REFUSED if answer.get("run_first") is True
                    else "Its call may have run")
            lost += (f" {made}. An earlier {surface.RESUME_TOOL} may have returned its "
                     f"result; this task has none, so check before repeating the call.")
        elif held.holds(resume_token, client):
            lost += (" The call was made when it was raised; its held result is left to "
                     "the claim that spent the approval, and none of it is returned "
                     "here.")
        elif answer.get("run_first") is True:
            lost += f" {MADE_OR_REFUSED}; none of it is returned here."
    elif _discard(resume_token, client, f"the ask is closed ({detail})"):
        lost += (" The call was made when it was raised; its held result is "
                 "discarded, and none of it will reach you.")
    elif answer.get("run_first") is True:
        lost += f" {MADE_OR_REFUSED}; none of it will reach you."
    elif task:
        lost += " Nothing ran."
    # A lapsed approval may have left a pin, which lets the same call through
    # again with no question: the tail must not promise one.
    again = ("policy decides it afresh, and it may need a new approval"
             if _lapsed(answer) else "that raises a new question for the human")
    return text_result(
        f"{detail}.{lost} This is final — {resume_token} will not become "
        f"runnable, so do not retry it. Call the tool again if the work is "
        f"still needed; {again}.",
        is_error=True)


def resume(arguments: object, client: str | None,
           disconnected: Callable[[], bool] | None = None
           ) -> dict | protocol.EncodedResult:
    """Finish a call that was held: claim the approval, then run what it released.

    THE CLAIM IS THE GRANT, and it is single-use. The control plane's conditional
    update is what makes exactly one resumption of one approval perform the side
    effect, so a duplicate resumption is answered as spent rather than run twice.

    The arguments come back FROM the claim and are the ones the human read. Nothing the
    agent sends here contributes to the call beyond the token, which is what closes the
    gap between what was approved and what runs.

    A CALL RUN FIRST IS NOT RUN AGAIN. When the claim says the ask ran first, or this
    gateway holds a result for the token, the claim releases the held result if its
    hash is the one the card showed, and otherwise nothing: ``_run`` is never reached
    for such an ask. Every closed answer discards what is held, but one that says the
    approval is spent: the result is left to the claim that spent it, a resumption's or
    a poll's of the ask's task, and to ``_drop_due`` if that claim never releases it.

    MAY WAIT, if the agent asks it to (``wait_seconds``). Re-asking is the whole
    mechanism — a claim answered as pending was free and changed nothing — so waiting
    here is the same question the agent would ask by calling again, asked on its
    behalf. Which of the two happens is the AGENT'S call and deliberately not this
    module's: only the agent knows whether it has other work to do while a human
    decides. Zero is the default and is exactly today's behaviour.

    A wait ends early for ``stopping`` (the gateway is stopping) and checks
    ``disconnected`` right before every claim, the first included. When
    ``disconnected`` returns true it makes no claim and returns a fixed non-error
    text noting that the token is unchanged."""
    resume_token = _resume_token(arguments)
    if resume_token is None:
        return _bad_token(surface.RESUME_TOOL)
    _drop_due()

    wait = _resume_wait(arguments)
    deadline = time.monotonic() + wait
    stopped = False
    while True:
        if disconnected is not None and disconnected():
            return text_result(
                f"The client disconnected, so this resume claimed nothing and "
                f"nothing about {resume_token} changed.")
        try:
            answer = _ask_control(f"/tool/asks/{resume_token}/claim", {"client": client})
        except Unanswered as exc:
            return _unsettled(resume_token, client, str(exc))
        except discovery.DiscoveryError as exc:
            # Never delivered, so this one IS certain: the control plane did not see it.
            middle = ("The call was made when it was raised, and its result is still "
                      "held; "
                      if held.holds(resume_token, client)
                      else "Nothing ran, and ")
            return text_result(
                f"could not reach governance to claim {resume_token} ({exc}). "
                f"{middle}the approval is untouched — try again.", is_error=True)
        # Only PENDING is worth asking again. Re-asking it is the same free question the
        # agent would ask by calling again, which is what lets this loop exist without a
        # second endpoint and without the control plane learning anything about waiting.
        if not _pending(answer):
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        # `Event.wait` returns immediately on NaN or a negative interval where
        # `time.sleep` raises, which would send claims back to back until `deadline`.
        pause = min(RESUME_POLL_INTERVAL, remaining)
        if math.isnan(pause) or pause < 0:
            raise ValueError("sleep length must be non-negative")
        if stopping.wait(pause):
            stopped = True
            break

    if answer.get("ok") is not True:
        if answer.get("terminal"):
            if (answer.get("spent") is True and answer.get("status") == "allowed"
                    and call_tasks.claimed(resume_token, client)):
                return text_result(
                    f"{resume_token} is followed as a task, which has claimed its "
                    f"approval or is asking for it now. The task's result says what "
                    f"became of the call, so there is nothing to resume. Do not call the "
                    f"tool again before it arrives.")
            return _closed_result(resume_token, client, answer)
        if not _pending(answer):
            # Neither a verdict nor a delay. Reading it as pending would tell the agent
            # a human is still deciding; it is the same unknown as a lost answer.
            return _unsettled(resume_token, client, "a reply with no verdict in it")
        # STILL PENDING, and therefore not an error. Nobody has answered yet, nothing
        # has run, and the token is still good. A call run first has run, and says so.
        holds = held.holds(resume_token, client)
        state = ("The call was made when it was raised, and its result is held; none "
                 "of it has reached you."
                 if holds
                 else f"{MADE_OR_REFUSED}; none of it has reached you."
                 if answer.get("run_first") is True
                 else "Nothing has run.")
        if stopped:
            lost = (" That held result is in memory only and will not survive the "
                    "restart." if holds else "")
            after = (f" The gateway is stopping, so the wait ended early; nothing about "
                     f"the token changed.{lost} Come back with the same token once the "
                     f"gateway is back — ")
        else:
            waited = f" Waited {wait:g}s for it." if wait else ""
            after = f"{waited} Come back with the same token later — "
        return text_result(
            f"Still waiting on a human for {resume_token}. {state}{after}"
            f"do not call the tool again, which cannot finish this one and, with any "
            f"change in the arguments, raises a second question for the same person. "
            f"Pass wait_seconds to have this call block until the answer arrives, up to "
            f"{MAX_RESUME_WAIT:g}s, if you have nothing else to do meanwhile. If you "
            f"no longer want the call, {surface.WITHDRAW_TOOL} takes the question "
            f"back.")

    return _redeem(resume_token, answer, client)


def _redeem(resume_token: str, answer: dict,
            client: str | None) -> dict | protocol.EncodedResult:
    """Run what a granted claim released, or release the result of a call run first. For
    a resumption and a task alike, so what runs and what is recorded cannot differ."""
    # The call is authorised and the arguments are the approved ones, parsed from the
    # canonical form the digest covers and the human was shown.
    _UNSETTLED.discard((resume_token, client))
    if answer.get("run_first") is True or held.holds(resume_token, client):
        return _release(resume_token, answer, client)
    try:
        approved_args = json.loads(answer.get("args_json") or "null")
    except (ValueError, RecursionError):
        # The CLAIM ALREADY SUCCEEDED, so the grant is spent and the call never
        # happened — the exact shape of gap this audit exists for, and the reason it is
        # recorded here rather than left to `_run`. It keeps the property whole: every
        # spent grant produces an outcome row, so a human's approval can never end in
        # silence. (The control plane stores the canonical form it serialized itself,
        # so what reaches here is a depth this thread's parse refuses: RecursionError,
        # a RuntimeError, not a ValueError. Rare is precisely why it must not be silent.)
        outcomes.record("transport-error", answer.get("server") or "(unknown)",
                     answer.get("tool") or "(unknown)",
                     reason="the approved arguments could not be parsed, so the call "
                            "was never made",
                     resume_token=resume_token, client=client)
        return text_result(
            f"the approved arguments for {resume_token} could not be read, so nothing "
            f"ran. The approval is spent; raise the call again.", is_error=True)
    # The server and tool come from the CLAIM, so the outcome is filed under what the
    # human approved rather than under anything the agent named — and the token ties this
    # row to the hold, the click and the release the control plane already recorded.
    return _run(answer["server"], answer["tool"], approved_args,
                client=client, resume_token=resume_token)[0]


def _release(resume_token: str, answer: dict,
             client: str | None) -> dict | protocol.EncodedResult:
    """Hand the agent the result a human approved, for a call run first: the one held
    under ``resume_token``, and only if its hash is the one the claim names, which is
    the one the card showed. Never dials. The claim spent the approval either way, so
    a result missing (the gateway restarted, or dropped it) or not matching releases
    nothing and writes the line that ends the card on it. Returns an
    ``EncodedResult`` carrying the held wire bytes and no dict, so what is released is
    byte for byte what the card's hash names."""
    entry = held.take(resume_token, client)
    want = answer.get("result_sha256")
    server = answer.get("server") or (entry.server if entry else "(unknown)")
    tool = answer.get("tool") or (entry.tool if entry else "(unknown)")
    if entry is None or entry.sha256 != want:
        why = ("the gateway no longer holds it: it restarted, or dropped the result"
               if entry is None else
               "the result the gateway holds is not the one the approval names")
        outcomes.record("transport-error", server, tool, resume_token=resume_token,
                        client=client,
                        reason=f"the call was made when it was raised, and nothing is "
                               f"released: {why}")
        return text_result(
            f"A human approved releasing the result of {resume_token}, but {why}, so "
            f"nothing is released. The call was made when it was raised. The approval "
            f"is spent; call the tool again if you still need the result, which makes "
            f"the call again.", is_error=True)
    outcomes.record(entry.status, entry.server, entry.tool, resume_token=resume_token,
                    client=client, wire=entry.wire, disposition="released",
                    reason=entry.reason)
    return protocol.EncodedResult(None, entry.wire)


def _withdraw_ask(resume_token: str, client: str | None) -> tuple[dict, bool]:
    """The control plane's answer to taking an ask back, and whether a held result was
    discarded for it. Only a withdrawal the control plane confirmed ends what is held; any
    other answer leaves it to the claim's answer or the drop. Raises ``DiscoveryError``."""
    _drop_due()
    answer = _ask_control(f"/tool/asks/{resume_token}/withdraw", {"client": client})
    return answer, (answer.get("ok") is True
                    and _discard(resume_token, client, "the agent withdrew the ask"))


def withdraw(arguments: object, client: str | None) -> dict:
    """Take back an ask the agent no longer wants: ``withdraw_tool_call``.

    Nothing runs here, because no grant is spent: the
    control plane retires the ask or answers that it was already closed. Repeating a
    withdrawal is harmless, which is why every failure to get an answer, delivered or
    not, says the same thing — try again. The only outcome lines it writes are
    `discarded` ones: for a held result a confirmed withdrawal ends, and for any that
    fell due (``_discard``, ``_drop_due``)."""
    resume_token = _resume_token(arguments)
    if resume_token is None:
        return _bad_token(surface.WITHDRAW_TOOL)
    try:
        answer, discarded = _withdraw_ask(resume_token, client)
    except discovery.DiscoveryError as exc:
        return text_result(
            f"could not get an answer from governance to withdraw {resume_token} "
            f"({exc}). "
            + ("The call was made when it was raised, and its result is still held; "
               if held.holds(resume_token, client) else "Nothing ran; ")
            + "try again — withdrawing twice is harmless.",
            is_error=True)
    # An unknown token's answer carries no marker, so a foreign caller learns nothing here.
    ran = discarded or answer.get("run_first") is True
    if answer.get("ok"):
        if discarded:
            return text_result(
                f"Withdrawn: {resume_token}. The call was made when it was raised; its "
                f"held result is discarded, and none of it will reach you.")
        if ran:
            return text_result(
                f"Withdrawn: {resume_token}. {MADE_OR_REFUSED}; none of it will reach "
                f"you.")
        if answer.get("was") == "allowed":
            # The human had already answered: what was dropped is their approval.
            return text_result(
                f"Withdrawn: {resume_token}. The approval a human gave is dropped, and "
                f"nothing will run under this token.")
        return text_result(
            f"Withdrawn: {resume_token}. The human is no longer asked, and nothing will "
            f"run under this token.")
    if answer.get("spent"):
        # The one answer that is not "it is gone": the claim is written before the call,
        # so the agent must find out from the result of that resume whether it ran.
        return text_result(
            f"{resume_token} was already resumed, so its call may have run; withdrawing "
            f"it changed nothing.", is_error=True)
    closed = _closed_text(answer)
    if closed:
        # Closed already, which is what the agent wanted: not an error.
        return text_result(
            f"{closed}, so there was nothing left to withdraw. "
            + (f"{MADE_OR_REFUSED}; nothing more will run or be released under "
               f"{resume_token}." if ran else
               f"Nothing will run under {resume_token}."))
    return text_result(
        f"{answer.get('detail') or 'not withdrawable'}: {resume_token}.", is_error=True)


def _unknown_task(answer: dict) -> bool:
    """Whether the control plane knows no such ask for this client. It says the same of
    another client's, so a leaked id tells its finder nothing."""
    return bool(answer.get("terminal")) and answer.get("status") is None


_NO_SUCH_TASK = "no task with this id is known here"


def poll_task(task_id: str, client: str | None,
              disconnected: Callable[[], bool] | None = None
              ) -> tuple[protocol.Task, Callable[[], None] | None]:
    """Where a held call's task stands, for `tasks/get`; and, when this poll's claim was
    granted, the call to make once the poll has been answered.

    A POLL IS THE CLIENT COMING BACK (DESIGN.md, "The gateway executes on resumption, not
    on approval"), so it claims, on ``resume``'s terms: right after asking whether the
    client is still there, and not while the gateway stops. Pending, unreachable and
    unanswered all read as `working`, because the next poll asks again; a claim that may
    have been lost is recorded once, not at every poll. A closed ask ends the task with
    ``_closed_result``'s words, as a result, since `failed` is for JSON-RPC errors; a
    withdrawn one is `cancelled`.

    Raises ``protocol.Refusal`` for an id this client has no ask under."""
    if not _TOKEN_RE.fullmatch(task_id):
        raise protocol.Refusal(protocol.INVALID_PARAMS, _NO_SUCH_TASK)
    _drop_due()
    known = call_tasks.begin(task_id, client)
    if known is not None:
        return known, None
    try:
        return _claim_for_task(task_id, client, disconnected)
    finally:
        call_tasks.end(task_id, client)


def _claim_for_task(task_id: str, client: str | None,
                    disconnected: Callable[[], bool] | None
                    ) -> tuple[protocol.Task, Callable[[], None] | None]:
    """The part of ``poll_task`` one poll of a task does at a time."""
    if stopping.is_set() or (disconnected is not None and disconnected()):
        return call_tasks.current(task_id, client), None
    lost = None
    try:
        answer = _ask_control(f"/tool/asks/{task_id}/claim", {"client": client})
    except Unanswered as exc:
        lost = str(exc)
    except discovery.DiscoveryError:
        return call_tasks.current(task_id, client), None
    else:
        if answer.get("ok") is True:
            return (call_tasks.start(task_id, client),
                    functools.partial(_run_task, task_id, answer, client))
        if _pending(answer):
            # The ask still waits, so no claim lost before this one spent it.
            _UNSETTLED.discard((task_id, client))
            return call_tasks.confirm(task_id, client), None
        if _unknown_task(answer):
            _UNSETTLED.discard((task_id, client))
            raise protocol.Refusal(protocol.INVALID_PARAMS, _NO_SUCH_TASK)
        if not answer.get("terminal"):
            lost = "a reply with no verdict in it"
    if lost is not None:
        if (task_id, client) not in _UNSETTLED:
            _record_lost_claim(task_id, client, lost)
        return call_tasks.current(task_id, client), None
    ended = call_tasks.current(task_id, client)
    call_tasks.forget(task_id, client)
    result = _closed_result(task_id, client, answer, task=True)
    ended = ended._replace(updated=time.time(), message=result["content"][0]["text"])
    if answer.get("status") == "withdrawn":
        return ended._replace(status="cancelled"), None
    return ended._replace(status="completed", result=result), None


def _run_task(task_id: str, answer: dict, client: str | None) -> None:
    """Make the call a poll claimed, and keep its result for the next poll. Whatever
    happens the task ends: one left running would be polled for as long as its client
    lives."""
    wire = protocol.encode(text_result(
        "The gateway failed while making this call, which may have run: check whether it "
        "did before repeating it.", is_error=True))
    try:
        result = _redeem(task_id, answer, client)
        wire = (result.wire if isinstance(result, protocol.EncodedResult)
                else protocol.encode(result))
    finally:
        call_tasks.finish(task_id, client, wire)


def cancel_task(task_id: str, client: str | None) -> None:
    """Take a task's question back, for `tasks/cancel`: ``withdraw``, answered as the
    extension has it. The control plane decides a race with a claim. If the claim won, the
    call runs and the cancel is acknowledged all the same: it asks, and stops nothing.

    Raises ``protocol.Refusal`` for an id this client has no ask under, and when no usable
    answer came, since then the question may still stand."""
    if not _TOKEN_RE.fullmatch(task_id):
        raise protocol.Refusal(protocol.INVALID_PARAMS, _NO_SUCH_TASK)
    try:
        answer, _ = _withdraw_ask(task_id, client)
    except discovery.DiscoveryError as exc:
        raise protocol.Refusal(
            protocol.INTERNAL_ERROR,
            f"governance gave no usable answer, so the question may still stand: cancel "
            f"again ({exc})") from exc
    if _unknown_task(answer):
        raise protocol.Refusal(protocol.INVALID_PARAMS, _NO_SUCH_TASK)
    if not answer.get("ok") and not answer.get("terminal"):
        raise protocol.Refusal(
            protocol.INTERNAL_ERROR,
            "governance gave no verdict, so the question may still stand: cancel again")
