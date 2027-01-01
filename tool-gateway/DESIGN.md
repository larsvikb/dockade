# MCP gateway — what the agent is shown, and what runs

The decisions the gateway takes for itself: which tools the agent is shown and under
what name, what must be true before a call runs, what a refusal looks like, and the rule
a tool of the gateway's own must meet. All of it is code in this directory —
`surface.py` and `execute.py` above all — and its tests, `tests/test_tool_surface.py`
and `tests/test_tool_execution.py`. What the gateway is to the rest of the system stays
in the root, and this file does not repeat it:

- where it sits — one container per server on `mcp-net`, its three legs, and a bridge of
  its own to the control plane — `DESIGN.md` → "MCP gateway — governed tool capability";
- whose credential it holds, and how a secret reaches it, `DESIGN.md` → "A credential
  should live as far from the agent as its server allows";
- what it asks the control plane, and what it may cache, `DESIGN.md` → "The gateway
  pulls";
- how a held call comes back — the pending result, resumption by token, and executing on
  resumption rather than on approval — `DESIGN.md` → "An `ask` answers immediately";
  as a task, "A held call as a task" below;
  and the exception, a call made before its card, `DESIGN.md` → "Run then ask";
- how the sandbox is told it exists, `DESIGN.md` → "Telling the sandbox it exists".
- why a call's outcome and what it returned are recorded here, and where each goes,
  `DESIGN.md` → "Only the gateway can say how a call ended".

## What a call returned

**The content file's window is bytes, not time.** It rotates at a size
(`outcomes.CONTENT_MAX_BYTES` and `CONTENT_BACKUPS`, the startup banner says them), so
it holds the last so many bytes of responses however long ago they came, and a few
large results shorten it for everything before them. Nothing prunes it by age, and it
is outside `make backup`: the record that outlives it is the audit row's size and hash,
which say what came back without keeping it. `make tool-content SHA=<hash>` reads it
from inside this container, the one place it is mounted.

**A held result is in memory, bounded, and gone on a restart.** The result of a call run
before its card waits in `held.py` for the human's answer, not in the content file,
which keeps every body but releases none, and not in the control plane, which gets a
cut view for the card (the text of its text blocks and of its embedded resources,
`execute._view`) and the hash it releases by. The map is capped in entries and in
bytes (`GATEWAY_HELD_MAX_ENTRIES`, `GATEWAY_HELD_MAX_BYTES`), and a result that does not
fit is not held: its call has been made, so the agent is told that and that nothing
will come of it; a map already full refuses before the call is made. An entry nobody
collects is dropped lazily, at the next call that runs first, resumption, withdrawal or
poll of a task after its grant could no longer be claimed, since nothing in the gateway runs on a
timer for it. An entry is taken only for the client it was held for, so a leaked token
can neither discard it nor learn that it exists. A restart loses every entry, and the agent hears that nothing is released
rather than a call made twice.

**A credential its server repeats is hidden in errors, not in results.** In the error
text the gateway quotes from a server, the credential it sent there is replaced: the
whole header value and the bare secret, each raw and as JSON escapes it
(`discovery._hide`). Results and tool descriptions are not searched. A hostile server
could encode the value anyway, and a rewritten result would no longer be the bytes the
server sent, which the recorded hash rests on. Two discovery errors that quote a
value out of a result are not searched either, for the protocol version `initialize`
offers and an unknown `resultType` (`sessions._open`, `sessions._in_envelope`): they
reach the gateway's log and the operator's inventory, never the agent.

## What is shown, and what runs

**Two axes, not one.** A rule here governs two separable things: whether a tool's
schema is **presented**, and whether a call is **executed**. Withholding a schema is
ergonomics — it keeps the agent from planning around a capability it cannot have.
Execution is the boundary, and `deny` must be enforced there *regardless of
presentation*, because a tool name can arrive from anywhere: a transcript, a
`CLAUDE.md`, text injected into the agent's context by an earlier tool result. Same
shape as settings-versus-capability everywhere else in this design.

**The two axes landed one at a time, presentation first.** The order followed from the
axes themselves: presentation is ergonomics and can be wrong without granting anything,
while execution is the boundary — so the half that cannot grant shipped first and was
probed by hand (`make gateway-tools`, which dials the listener from a throwaway
container on `sandbox-net`, the agent's own position). `tool-gateway/surface.py` decides
what is shown, `tool-gateway/execute.py` decides what runs, and
`tool-gateway/protocol.py` holds the wire with no I/O at all, as does
`tool-gateway/agent_modern.py` for the newer revision. The sandbox was pointed at
it last, deliberately: a tool surface offered before it works misleads the agent about
its own capability, which is the same objection that rules out a runtime probe in the
launcher.

**Nothing runs before the control plane has answered, and that is structural rather
than asserted.** There is exactly one function in the gateway that runs a tool call
against a server, it takes no policy argument, and it is reached from exactly three
places — an `allow` or a `run_first` from `/tool/authorize`, and a successful claim on
an ask a human approved.
A `run_first` call's result is held rather than returned, and the claim that follows
releases it instead of dialling again. When a server's recorded credential expiry
(`<server>.expiry`, `discovery.credential_expiry`) has passed, governance is still
asked first so a deny wins and an allow is audited; then `allow` (including a pin)
and `run_first` dial nothing, record `credential-needed` (`discarded` plus a
`held: false` report on `run_first`), and answer a non-error "credential needed"
result. An `ask` not run first adds a note to its pending text; `resume` and
`withdraw` stay unchanged, and an unusable record is only shown. A function that
both decided and ran would have two reasons to be called and one of them would
eventually be wrong. The failure direction is the one that matters: an unreachable
control plane refuses the call rather than running it, so an outage cannot become a
default-allow wearing a disguise.

**The gateway declares no client capabilities upstream, so dockade's ask or deny is the
only confirmation a call gets.** The `initialize` it sends a server that needs a session
(`tool-gateway/sessions.py`) offers none, the envelope of 2026-07-28 says so on every
request (`modern.enveloped`), and no other request declares any. A server that confirms
its own destructive tools by elicitation only for a client declaring that capability skips
the confirmation. One that elicits anyway is refused (`discovery._answer_to`); in
2026-07-28, where it would ask in its result, the call ends as an error that repeats no
question (`execute._judged`). Either way no server's own "are you sure?" reaches a human:
the rule an operator wrote is what stands between the agent and the tool.

**Upstream discovery sessions are ended off-thread, with expiry as the backstop.**
When and how a session ends is `sessions.py`'s (its module docstring); what spans the
files is this. `app.py`'s `_reconcile_once` hands every roster read that arrives to
`sessions.retire`, never a failed poll, so an outage ends nothing. A DELETE leaves
through `discovery.end_session`, which shares every POST's placement, redirect and
proxy checks. At shutdown, `app.py`'s `main` sets `execute.stopping` before uvicorn waits on
in-flight requests, so a waiting `resume_tool_call` ends early and `_lifespan` stops
the reconcile loop and calls `sessions.end_all` under `END_ALL_CAP`; a tool call (or a
hung control-plane claim) still running past Docker's stop grace still means no DELETE
is sent, and the server's expiry ends the session.

**A waiting resume checks for a disconnect before every claim.** `app.py`'s `/mcp`
handler binds a callable that runs Starlette's `request.is_disconnected()` on the
event loop (`asyncio.run_coroutine_threadsafe`) and hands it to `execute.call`, which
passes it to `resume` only; both uvicorn and Starlette are pinned in
`requirements.txt`, so the disconnect check is repeated on loopback whenever either
pin moves. `resume` asks it right before every claim, the first included (a resume
can queue for a worker thread while its client leaves), and returns a fixed non-error
text with no claim and no outcome line if the client is gone. It asks inside the loop
that already polls rather than keeping a second event beside `execute.stopping`: an
event would need a watcher task per request and its cleanup, and the thread would
wait on two events, whereas the wait already wakes every `RESUME_POLL_INTERVAL` and
only a claim can do harm (the worker is freed up to one interval after the close). A
claim already in flight when the client leaves stands as one in flight when the
gateway stops: the grant is already spent, so an approval runs the call or releases
the held result and is recorded as today; dropping it would leave an approval that
did nothing, and what remains is one claim's round trip rather than the whole wait.
The HTTP-layer check applies regardless of negotiated protocol revision because the
disconnect is not read as a cancellation: the ask, its approval, its grant window and
any held result stay as they are, and the same token collects them later; only the
waiting ends. A client that gives up while keeping its connection open (as measured
on `2025-06-18`, where `2026-07-28` closes the socket; `NOTES.md` → "An MCP tool
call has four timers, and the one that bites defaults to ~28 hours") is caught only
once it closes the socket.

**Every decision reaches the agent as a RESULT, not a protocol error**, generalising what
`DESIGN.md` already required of the pending answer. Only a request refused before
anything decided it gets a JSON-RPC error: a malformed one (no tool name, or arguments
that are not an object), one that revision 2026-07-28 turns away, or one about a task that
is not the client's or cannot be cancelled now (below). An agent
can act on a result — read the reason, do something else, come back — where an error is
something it records as a failed call, carrying nothing it can use.
The corollary is that the text has to carry
the distinction the agent needs: a `deny` says whether retrying can help, a pending ask
says come back with the same token, and a `denied`/`expired`/`spent` approval says the
matter is final. An agent that cannot tell a refusal from a delay retries one forever,
and that is a property of the wording rather than of the protocol.

## Two revisions, one path to a call

**The gateway serves the handshake revisions and 2026-07-28 on one endpoint, and the
request says which.** `agent_modern.selected` reads it from the request alone, so nothing
is remembered between requests in either. `agent_modern.py` checks what the newer
revision requires, then hands the list and the call to `protocol.handle` with the same
executor: a second path to `execute.call` would be a second place for policy, asks and
audit to differ. Its refusals carry the HTTP statuses the revision gives them; a
handshake client still gets every JSON-RPC refusal inside a 200. So does either client
whose message is not JSON-RPC at all (a batch, a bad id): the revision's transport page
names no status for that, and one answer for both is the gateway's choice.

**`resultType` is the gateway's own word, outside the recorded bytes.** Every result in
the newer revision says `complete`, a deny and a pending ask included, since a held call
is finished here and resumed by a call of its own; only a held call answered with a task
says `task`. `execute._run` drops the one a server
sent before it records the result, and the reply writes the gateway's ahead of the
recorded bytes. So a reply never holds two, and the hash of a result does not depend on
the revision: one held under one can be released under the other. This is the one way a
handshake client's replies changed: it no longer sees a server's `resultType`, whose
absence means `complete`. Whether the word is read before it is dropped depends on the
server. From one the gateway calls in 2026-07-28 it is: `input_required`, a request for
more before the call can finish, is recorded `tool-error`, and a type the gateway does not
know `transport-error`. From any other it is not, since the call was not made in the
revision that defines it: a server that says `input_required` there anyway reaches the
agent as `complete` and is recorded `ok`.

**The newer revision's list leaves out `x-mcp-header`.** A server marks an argument with
it so that the client repeats the value in an `Mcp-Param-*` header, for a router between
the two to read. Nothing routes between the agent and the gateway, so the mark would only
put arguments in headers, and oblige the gateway to hold each to the body. Only the list
served there drops it: a handshake client ignores it, and `surface.served_schema`, which
a pin's digest is taken from, keeps what the server published.

**The list is served as never fresh and private** (`ttlMs` 0, `cacheScope` `private`).
It follows policy, which an operator can change at any moment, so no lifetime can be
promised for it. That a client lists again on 0 is not a given (`NOTES.md` → "Which MCP
revision each agent CLI speaks, and what it does with 2026-07-28").

## A held call as a task

**The client's declaration on the call is the only switch.** A `tools/call` that declares
the tasks extension (`io.modelcontextprotocol/tasks`, on 2026-07-28 alone) gets a task
wherever another gets the pending text, run first included. The same client may declare it
in one mode and not in another (`NOTES.md` → "What Claude Code does with an MCP task"), so
nothing about the client is remembered. The tool list is the same for both, so the notice on
an `ask` tool (`surface.ASK_NOTICE`) covers both; for a task it is the one place the model
learns that a human is asked, since no status message reaches it.

**The task's id is the resume token.** The control plane minted it, keeps the ask it names,
and answers it only for the client that raised it, so an id outlives a gateway restart and
the gateway keeps no table of ids to own. The single-use claim then decides between a poll
and a `resume_tool_call` of the same ask, as it does between two resumptions, and both go
through `execute._redeem`: the policy re-read, the arguments, the outcome line and the
held result of a call run first are one path. Two identical calls share an ask, so they
share a task, and stopping one withdraws both, unless a poll has claimed it.

**A poll claims, and never waits.** It asks whether its client is still connected right
before the claim, as a resume does, and claims nothing while the gateway stops. One poll of
a task claims at a time and the others hear `working` (`call_tasks.begin`): a poll that
lost to another would otherwise end the task with "already claimed" while its call runs.
The call runs as the response's background task, after the reply is sent, so uvicorn's
shutdown waits for it as for any call. That reply can be lost to a client that leaves just
then, and the call still runs: the grant is spent, as with a resume. Both rest on how the
pinned uvicorn and Starlette order a reply and its background task, so repeat the loopback
check when a pin moves.

**Whatever is not a verdict reads as `working`.** Governance unreachable, or a claim that
got no usable answer: the next poll asks again, and finds out. Only a verdict ends a task,
and as a result in the words a resume gets, plus whether anything ran, since the agent
never saw a pending text; `failed` is the extension's word for a JSON-RPC error alone. A
withdrawn ask is `cancelled`. A cancel is a withdrawal, acknowledged also when the claim
got there first, since a cancel asks and does not promise; with no verdict from governance
it is an error, because the question may still stand.

**A result is kept in memory for an hour, and that is not what `ttlMs` says.** The field is
null, which reads as unlimited, because the id stays good for as long as the control plane
keeps the ask; the result goes an hour after it finished, or earlier, oldest first, when
results pass `GATEWAY_TASK_MAX_BYTES`, or at a restart. A number would have clients give up
on the id, which outlives the result. After such a loss a poll says the approval was used
and the call may have run, never that it did not. The results are apart from `held.py`'s,
which nobody has approved. Keeping them across a restart would put a third party's text in
the control plane's store, or make the content file release what it only keeps.

**What a task gives up.** The model no longer hears the answer deadline or the note on an
expired credential. A Claude Code subagent's call waits for the human instead of returning.
A task refused by policy ends while its unclaimed approval stands until it lapses, as today.

## Two revisions upstream, and the server says which

**The usual request first, then 2026-07-28, then the handshake.** Every round sends a
server the request without a session that it always got, and nothing more unless that gets
a 400. So a server that answers it sees the same bytes as before, and is not moved to the
newer revision, which would gain nothing the gateway uses. After a 400 the newer revision
goes before `initialize` because a server that speaks both would otherwise be given a
session, and calls carry none. Only a refusal saying the server does not speak that
revision (`sessions._not_modern`) leads on to `initialize`; a timeout, a 5xx, a 408 or a
429 ends the round, since a session opened over a passing fault would be kept, and the
newer revision not tried again while it lasts. The price is one more request whenever a
session is opened. `sessions.py` holds the rules and the marks; `execute._run` only reads
which servers are marked.

**A call is sent once, whatever refuses it.** The spec has a client whose headers are
refused read the tool list again and resend. The gateway does not: an approval buys one
call, and a stale mark or schema is corrected by the next round. Until then calls to that
server fail, and say why.

**What an `x-mcp-header` costs.** In this revision a server may ask for an argument to be
repeated in a header, so text the agent chose becomes a header under a name the server
chose. `modern.py` bounds both; `discovery._exchange` refuses the one name that could
still do harm, the header the server's credential travels in. A tool whose annotations
break the spec's rules leaves the agent's list (`surface.curate`) and its calls are
refused unsent, but it stays in the operator's inventory. An argument no header can carry
refuses its call too. On a tool ruled `ask` that comes after the approval, which is then
spent, as it is for arguments nested too deep to encode.

**A server on this revision keeps no session, so it cannot tell sandboxes apart.** What
state it has is named by a handle in the arguments, and two sandboxes that know a handle
share what it names.

**2025-11-25 is spoken on neither side.** `protocol.PROTOCOL_VERSIONS` stops at
2025-06-18: the gateway uses nothing the later one adds, and a client asking for it is
answered with 2025-06-18.

## What the tool list carries

**Flattening several servers into one namespace, reversibly.** The agent talks to one
MCP server, so tools arrive from several backing servers into a single list and a name
has to carry the server: `tool-gateway/surface.py` exposes `<server>__<tool>`. What
makes that safe is a property spanning three files rather than a convention — a server
name is a DNS label (`discovery.check_name`), so it cannot contain `_`, which makes the
*first* `__` in an exposed name always the join no matter what the tool name contains.
The decode is therefore exact, and that exactness is the whole of it: a call arriving
under a flattened name must resolve to precisely the `(server, tool)` policy is keyed
on, or the rule that was read and the call that runs are for different tools.

**A server's own annotations stop at the gateway.** `readOnlyHint` reaches the
operator's picker, where a human reads it as a claim, and it is not forwarded to the
agent. This is `DESIGN.md`'s "server-supplied and therefore untrusted" rule, applied to
the one place it would otherwise leak: a client that treats the hint as grounds to skip
its own prompt would be taking a third party's word for how dangerous a call is. Nothing
is lost, because the hint decides no call on either side of the boundary: the one place
the control plane reads it at a call, it can only take run first away (`DESIGN.md` →
"Run then ask").

**Gateway-native tools are a category, and need their own rule.** Resume and withdraw
are proxied from no MCP server; they are the gateway's own, permanently `allow`, and
therefore outside the per-tool policy governing everything else on the surface. The
rule that keeps the category honest: **a native tool must not cause an ungoverned side
effect.** Resume sits precisely on that line, because it does cause one — admissible
only because the effect is bound to an ask a human explicitly approved, with arguments
they read. For a call run first, the effect is the release of its held result into the
agent's context, bound by its hash to the view the human read; it never dials. Withdraw meets it from the other side: its only effect is to retire an ask
the same client raised, which removes capability and never adds any. Resume may retire
a pending ask too, when policy now denies its call, admissible for withdraw's reason:
it only takes capability away. The next native
tool will inherit neither property, which is why the criterion is written here rather
than left to be inferred from these two being safe. Meeting it is necessary, not
sufficient: a native tool can still be refused for what it returns, as a read on the
policy export is (`DESIGN.md` → "The agent gets no read on the policy export").
