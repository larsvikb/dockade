#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""MCP gateway — the governed tool data plane.

Speaks MCP to the sandbox on one side and to the MCP server containers on the
other, exposing a curated tool set under per-tool allow/deny/ask policy held in
the control plane. It is to tool capability what the egress proxy is to network
capability. See DESIGN.md, "MCP gateway".

THIS MODULE IS THE PLACEMENT. It stands the service up on its three legs and
refuses to start on a configuration that undoes the split; beside that it owns the
reconcile loop and the shutdown lifespan. The wire is `protocol.py`, with
`agent_modern.py` for MCP revision 2026-07-28, what the agent may see is `surface.py`,
and what the servers said is `discovery.py`. That order is deliberate and matches how
both control-plane bridges landed — the surface is asserted while it is still cheap to
change, and the placement is the part that is expensive to retrofit because every
other component's guard has to agree with it.

It presents tools AND runs them, and neither half decides anything: every call
is authorised by the control plane first (`execute.py`), and an unconfigured
tool is denied rather than held.

Three legs, and the asymmetry between them is the whole design:

  sandbox-net (172.30.0.0/24)        the AGENT-facing MCP listener. Binds ONE
                                     address, the pinned leg below.
  mcp-net (172.28.0.0/24)            dialled OUT to reach server containers.
                                     NOTHING is served here.
  tool-authorize-net (172.27.0.0/24) dialled OUT to reach the control plane's
                                     /tool/* bridge. Nothing served here either.

The single-address bind is the load-bearing part. A wildcard would serve the
agent-facing MCP endpoint on mcp-net too, and a server container is exactly the
thing that must not be able to call it: those containers hold write-capable
credentials, and one that could drive the gateway's own tool endpoint would move
laterally into approved tool calls it was never granted. The agent already
reaches this listener by design, so the wildcard buys nothing and costs that.

NO EGRESS LEG, and that is not an omission. The gateway only ever dials siblings.
The SERVERS need real internet — from containers holding credentials — which is
why they go through the egress proxy and why that hop is governed. Giving the
gateway its own route out would put an unaudited path next to the credentials it
brokers.

Concurrency model: a single uvicorn server on one event loop. An `ask` is
registered with the control plane and answered immediately (see DESIGN.md,
"An `ask` answers immediately"). A ``resume_tool_call`` holds a threadpool worker
only when the agent asks it to wait (``wait_seconds``, up to
``execute.MAX_RESUME_WAIT``); a stopping gateway ends that wait via
``execute.stopping`` so shutdown does not stall behind it, and a disconnected
client ends it before the next claim. A poll of a task (`tasks/get`) never waits: the call
it claims runs in the threadpool after the poll's reply is sent.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import sys
import threading
import time
from collections.abc import Callable

import agent_modern
import discovery
import execute
import gateway_settings
import outcomes
import protocol
import surface
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from starlette.background import BackgroundTask

#: The agent-facing MCP listener. Bound to ONE address — see the module docstring
#: for why a wildcard here is a lateral edge rather than a convenience.
AGENT_BIND = os.environ.get("GATEWAY_AGENT_BIND", "")
AGENT_PORT = gateway_settings.count(
    "GATEWAY_AGENT_PORT", 8100,
    "The sandbox dials this port, and 0 would bind one it cannot know.",
    low=1, high=65535)

#: Spellings of "every interface" refused as written. Listed rather than
#: substring-matched, for the reason control-plane/app.py lists them: a substring
#: test calls a legitimate address containing "::" a wildcard. ``_is_wildcard`` also
#: catches any other spelling of the unspecified address (such as ``::0`` or
#: ``0:0:0:0:0:0:0:0``).
_WILDCARDS = ("", "0.0.0.0", "::", "*")  # noqa: S104

#: Networks the agent-facing listener must never be served on. Defaults mirror
#: docker-compose.yml and are held equal to the real subnets by
#: tests/test_topology.py, the same arrangement the control plane's
#: CONTROL_TOOL_BIND_FORBIDDEN uses.
#:
#: mcp-net is the one this guard exists for. The control subnets are listed
#: beside it because the rule is that the agent-facing surface lives on the agent's
#: network and nowhere else — the gateway has no leg on control-net, authorize-net
#: or git-authorize-net at all, so those entries are redundant against today's
#: compose and kept because unroutability is a property of the compose file that
#: this process cannot verify.
_BIND_FORBIDDEN = os.environ.get(
    "GATEWAY_BIND_FORBIDDEN",
    "172.28.0.0/24,172.27.0.0/24,172.29.0.0/24,172.31.0.0/24,172.23.0.0/24")


def _forbidden_nets() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """The networks the agent listener must not be served on, parsed.

    An unparseable entry is FATAL, matching control-plane/app.py's
    ``_forbidden_tool_nets`` and for its reason: this list is short and every member
    is load-bearing, so dropping one silently would remove the guard while leaving a
    process that starts and looks healthy. An empty list is FATAL for the same reason:
    it would forbid nothing."""
    nets = []
    for raw in (part.strip() for part in _BIND_FORBIDDEN.split(",")):
        if not raw:
            continue
        try:
            nets.append(ipaddress.ip_network(raw))
        except ValueError as exc:
            raise SystemExit(
                f"tool-gateway: GATEWAY_BIND_FORBIDDEN entry {raw!r} is not a CIDR "
                f"({exc}), so the bind guard cannot be evaluated. Refusing to start "
                f"(fail closed).") from exc
    if not nets:
        raise SystemExit(
            "tool-gateway: GATEWAY_BIND_FORBIDDEN is empty, so the bind guard cannot be "
            "evaluated. Refusing to start (fail closed).")
    return tuple(nets)


def _is_wildcard(bind: str) -> bool:
    """Whether ``bind`` asks to listen on every interface: a listed spelling in
    ``_WILDCARDS``, or an IP address whose ``is_unspecified`` is true."""
    if bind in _WILDCARDS:
        return True
    try:
        return ipaddress.ip_address(bind).is_unspecified
    except ValueError:
        return False


def _agent_address() -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """``GATEWAY_AGENT_BIND`` as the address the guards test.

    A name is refused, not resolved: a guard that depended on DNS would be the class
    of check the relay guard exists because it cannot trust, and one that let a name
    through would check nothing, since ``localhost`` and the service's own name bind."""
    try:
        return ipaddress.ip_address(AGENT_BIND)
    except ValueError as exc:
        raise SystemExit(
            f"tool-gateway: GATEWAY_AGENT_BIND={AGENT_BIND!r} is not an IP address, and "
            f"a name cannot be checked against the forbidden networks without trusting "
            f"DNS. Bind the sandbox-net address instead. Refusing to start "
            f"(fail closed).") from exc


def _assert_bind_is_agent_facing_only() -> None:
    """Fail closed on a bind that would expose the agent surface elsewhere.

    Two refusals, because the mistake has two spellings and neither check implies
    the other — the same pair control-plane/app.py refuses for its tool bridge. A
    wildcard serves every interface; a concrete address on mcp-net serves exactly
    the one that matters. (A name could be either, so ``_agent_address`` refuses it
    between the two.) Both end with a server container able to reach the
    agent-facing endpoint, and nothing downstream can detect either: the agent's own
    calls keep working and every healthcheck stays green."""
    if _is_wildcard(AGENT_BIND):
        raise SystemExit(
            f"tool-gateway: GATEWAY_AGENT_BIND={AGENT_BIND!r} is a wildcard, which "
            f"would serve the agent-facing MCP endpoint on mcp-net, where the server "
            f"containers can reach it — a compromised server could then drive approved "
            f"tool calls laterally. Bind the sandbox-net address instead. Refusing to "
            f"start (fail closed).")
    address = _agent_address()
    for net in _forbidden_nets():
        if address in net:
            raise SystemExit(
                f"tool-gateway: GATEWAY_AGENT_BIND={AGENT_BIND!r} is inside {net}, "
                f"which is not the agent's network. The agent-facing surface belongs "
                f"on sandbox-net and nowhere else. Refusing to start (fail closed).")


def _assert_mcp_net_excludes_the_agent() -> None:
    """Fail closed when ``discovery.MCP_NET`` holds the gateway's own sandbox-net
    address: server credentials would then be allowed onto the agent's network.

    This catches what strict parsing cannot, a typo that lands on a network boundary
    (``172.28.0.0/14`` for ``/24``). A range that holds part of sandbox-net but not
    this address still passes."""
    if _agent_address() in discovery.MCP_NET:
        raise SystemExit(
            f"tool-gateway: GATEWAY_MCP_NET {discovery.MCP_NET} contains "
            f"GATEWAY_AGENT_BIND={AGENT_BIND!r}, the agent's network, so a server's "
            f"credential could be sent to a container there. Refusing to start "
            f"(fail closed).")


#: Signals ``_reconcile_forever`` to stop. Set during lifespan shutdown so the
#: background loop exits without waiting out ``ROSTER_INTERVAL``.
_reconcile_stop = threading.Event()


@contextlib.asynccontextmanager
async def _lifespan(_app: FastAPI):
    yield
    _reconcile_stop.set()
    # Reached through `discovery.sessions` so a test that swaps `discovery` keeps one
    # session table. Uvicorn runs lifespan shutdown after closing the listener and
    # waiting for in-flight requests, and re-raises SIGTERM once `serve` returns —
    # ending a non-PID-1 process before the server's `run` returns — which is why this
    # lives here rather than in `main`'s `finally`. The `shutdown` hook in `main` sets
    # `execute.stopping` first so waiting `resume_tool_call` calls drain in time.
    # Re-check uvicorn's `Server.shutdown` order whenever the uvicorn pin in
    # requirements.txt moves.
    await run_in_threadpool(
        discovery.sessions.end_all,
        min(discovery.TIMEOUT, discovery.sessions.END_ALL_CAP))


# The schema as well as the pages: /openapi.json is still served with the other two
# off, and this listener faces the agent (tests/test_topology.py).
app = FastAPI(title="dockade MCP gateway",
              openapi_url=None, docs_url=None, redoc_url=None,
              lifespan=_lifespan)


@app.get("/healthz")
async def healthz() -> dict:
    """Liveness only, and reachable by the agent — which is fine and worth saying.

    ``async`` so it is answered ON THE EVENT LOOP and never waits for a worker
    thread. Starlette runs a plain ``def`` endpoint in the same bounded threadpool
    the MCP endpoint hands its blocking work to, and that pool is exactly what a
    slow tool call occupies: enough concurrent calls, each holding a worker for up
    to ``execute.CALL_TIMEOUT``, and the healthcheck queues behind them. Nothing
    restarts an unhealthy container (``docker-compose.yml``), but it reads unhealthy
    in ``docker ps``, ``make up`` (which waits on health), and every sandbox launch
    while it is on the network, which waits on it (``sc_wait_healthy``,
    ``sandbox-lib.sh``). There is nothing to await here, which is what makes the fix
    free: the body is a literal.

    This listener is the agent's by design, so there is no surface here it should
    not see. It reports nothing about policy, nothing about which servers are
    enabled, and nothing about credentials; the roster is a control-plane surface
    and reaches the agent only through a governed tool call.

    Bound to a single address, so the compose healthcheck dials that address rather
    than loopback — see the comment beside it in docker-compose.yml."""
    return {"ok": True}


#: The agent's MCP endpoint. Its own setting: the servers are dialled on whatever path
#: each is registered with (`discovery.check_endpoint`).
MCP_PATH = os.environ.get("GATEWAY_MCP_SERVE_PATH", "/mcp")

#: The most this listener will read of one request, in bytes. The body is the agent's
#: to write, and everything downstream buffers it whole: `json.loads` here, then the
#: complete `arguments` POSTed to the control plane's tool bridge for the decision,
#: then materialized by its request model. With no cap, a few hundred megabytes of
#: `arguments` was a sandbox-reachable OOM kill of the governance authority — not a
#: bypass (egress fails closed while it restarts), but the one lever the sandbox had
#: to take governance down on demand. Fail-closed, so an env var rather than a config
#: surface (control-plane/DESIGN.md, "Hold bounds are fail-closed").
#:
#: It also bounds what requests hold together, since an OOM kill here loses the outcome
#: row of every call in flight. A body is parsed on a worker thread (``mcp``), and there
#: are at most 40, anyio's default. The costliest body found, chained lists with one
#: emoji, is 12.2 MiB parsed at this cap (tracemalloc, Python 3.13): 40 of them and 51
#: MiB idle make about 540 MiB, under docker-compose.yml's default ``mem_limit``. Raising
#: the cap, or a pin bump that raises the 40, means doing that sum again.
BODY_MAX = gateway_settings.count(
    "GATEWAY_BODY_MAX", 256 * 1024,
    "It caps the bytes read of one request; at 0 every request would be refused.", low=1)

#: The header a sandbox names itself in, and the one shape forwarded: each cloud
#: tier's tier-setup.sh mints 32 lowercase hex per boot. Anything else is
#: forwarded as no id rather than refused (DESIGN.md, "A card names its sandbox by an
#: id the sandbox mints").
SANDBOX_HEADER = "x-dockade-sandbox"
_SANDBOX_RE = re.compile(r"[0-9a-f]{32}")


def sandbox_id(request: Request) -> str | None:
    """The sandbox id ``request`` carries, or None when it has none in the shape."""
    value = request.headers.get(SANDBOX_HEADER)
    return value if isinstance(value, str) and _SANDBOX_RE.fullmatch(value) else None


class BodyTooLarge(Exception):
    """The request body passed ``BODY_MAX``. Raised from ``read_body`` so the endpoint
    can answer 413 without having held the oversized part in memory."""


async def read_body(request: Request, cap: int | None = None) -> bytearray:
    """The request body, or ``BodyTooLarge`` the moment it exceeds ``cap``.

    Streamed rather than `await request.body()`, because a Content-Length check alone
    trusts a header the sender controls: a chunked request carries none, and a lying
    one is caught only after the whole body has been buffered. Reading chunk by chunk
    and stopping at the cap bounds the memory this process spends on a request to about
    the cap, whatever the headers said.

    One growing buffer rather than a list of chunks: each chunk is an object of its own,
    so a body sent a few bytes at a time would cost many times the cap while it is read,
    and no worker thread limits how many bodies are being read."""
    cap = BODY_MAX if cap is None else cap
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > cap:
            raise BodyTooLarge(len(body) + len(chunk))
        body += chunk
    return body


@app.post(MCP_PATH)
async def mcp(request: Request) -> Response:
    """One JSON-RPC message in, one out. The decisions are in ``protocol.handle``, or in
    ``agent_modern.handle`` for a request that speaks revision 2026-07-28.

    Deliberately thin, and the thinness is the point: everything worth asserting about
    this surface — what is served, what is refused, what a notification does — is
    reachable from a unit test because none of it is in here.

    NO `GET` COUNTERPART, so a client asking for the server→client SSE stream gets the
    405 the transport specifies for a server that does not offer one. That is honest
    rather than minimal: the stream's only use here would be `list_changed`, which is
    not advertised (see protocol.py), and 2026-07-28 has no such stream at all. An
    unimplemented handler returning 200 and never sending an event would look to a client
    like a healthy stream that says nothing.

    NO ORIGIN CHECK, and the reason it is unnecessary is placement rather than
    diligence. The DNS-rebinding guidance for local MCP servers protects a listener a
    browser can reach; this one binds the sandbox-net address alone, on an internal
    network with no host port published, so the only thing that can reach it is the
    agent — which needs no rebinding trick to send whatever it likes here, and is
    exactly the party this surface exists to govern."""
    try:
        body = await read_body(request)
    except BodyTooLarge:
        # Refused before anything downstream sees it (see ``BODY_MAX``). 413 rather
        # than a JSON-RPC error: the message was never read, so there is no id to
        # answer under and no claim about its content to make.
        return JSONResponse(
            {"error": f"request body exceeds {BODY_MAX} bytes and was not read"},
            status_code=413)
    # The peer this listener observed, relayed to the control plane as the calling
    # SANDBOX — the same arrangement the egress proxy has on `/authorize`, and the same
    # trust: a gateway that reported its own address instead would make one shared
    # bucket of every sandbox's ask cap and let one agent's asks answer another's.
    client = request.client.host if request.client else None
    # Beside the address, which is dynamic and so cannot say which sandbox raised an
    # ask (``sandbox_id``). Relayed on `/tool/authorize`, where an ask records it.
    sandbox = sandbox_id(request)
    # Relies on uvicorn and Starlette reporting a disconnect once the body is read;
    # both are pinned in requirements.txt, so repeat the loopback scratch check
    # when either pin moves (tool-gateway/DESIGN.md).
    loop = asyncio.get_running_loop()

    def disconnected() -> bool:
        return asyncio.run_coroutine_threadsafe(
            request.is_disconnected(), loop).result()

    # The one executor for both revisions.
    def run(name: str, arguments: object, task: bool = False
            ) -> dict | protocol.EncodedResult | protocol.Task:
        return execute.call(name, arguments, client, sandbox, disconnected, task)

    # The call a poll of a task claimed, if it did: run below, after the reply.
    claimed: list[Callable[[], None]] = []

    def poll(task_id: str) -> protocol.Task:
        task, call = execute.poll_task(task_id, client, disconnected)
        if call is not None:
            claimed.append(call)
        return task

    tasks = agent_modern.Tasks(
        poll, lambda task_id: execute.cancel_task(task_id, client))

    def respond() -> tuple[int, dict | None]:
        try:
            message = json.loads(body)
        except (ValueError, RecursionError):
            # A non-200, in either revision: an unparseable body is a transport failure
            # rather than a protocol answer, and there is no id to reply under. A body
            # nested too deep to parse is one: RecursionError is a RuntimeError, not a
            # ValueError, and the depth that raises it is the interpreter's.
            return 400, protocol.parse_error()
        if agent_modern.selected(request.headers, message):
            return agent_modern.handle(
                request.headers, message, surface.listing(), run, tasks)
        return 200, protocol.handle(message, surface.listing(), run)

    # OFF THE EVENT LOOP, for two reasons. A tool call is blocking stdlib HTTP to the
    # control plane and then to a server, and a server call crosses the internet through
    # the egress proxy — which may itself be holding it for a human. Run inline, one slow
    # call would stall every other request this process is serving, `/healthz` included,
    # and the symptom would be an unhealthy gateway rather than a slow tool. And the
    # parse is in there so that the worker threads bound how many parsed bodies exist at
    # once (``BODY_MAX``): a request waiting for a worker holds only its bytes.
    status, answer = await run_in_threadpool(respond)
    if answer is None:
        # A notification. Accepted with no body, which is what the transport asks for
        # and what keeps a client from waiting on a reply that is not coming.
        return Response(status_code=202)
    # Serialized by `protocol.encode`, which splices an `EncodedResult`'s pre-encoded
    # bytes verbatim so the outcome record's hash is over bytes that go out.
    #
    # A claimed call runs as the response's background task: sent after the reply, so no
    # poll is held open for it, and still part of the request, so uvicorn's shutdown
    # waits for it as for any call.
    return Response(protocol.encode(answer), status_code=status,
                    media_type="application/json",
                    background=BackgroundTask(claimed[0]) if claimed else None)


#: The BACKSTOP, not the cadence. A report is normally triggered by the roster
#: changing; this is the longest the gateway will stay silent regardless, so that what
#: changes without an operator — a server restarting, an image bump adding tools, an
#: outage that has not lifted — still surfaces. Long because dialling every container
#: holding a credential is the expensive half, and nothing here is a control: an
#: unconfigured tool is denied whether or not this report has run.
DISCOVERY_INTERVAL = gateway_settings.seconds(
    "GATEWAY_DISCOVERY_INTERVAL", 300,
    "It bounds how long the gateway stays silent about an outage, which NaN or an "
    "infinity would make forever; 0 reports on every roster poll.", zero_ok=True)

#: How often the ROSTER is re-read. Short, because it is one request to a sibling
#: answering two indexed selects — cheaper than the three four-second polls this
#: control plane already serves the UI — and because an operator who has just
#: registered a server is watching for the result.
#:
#: It doubles as the cold-start retry, which is why there is no third number. The
#: gateway has no `depends_on` (deliberately, so it serves whether or not the
#: authority is up) and the control plane's healthcheck probes its authorize listener
#: rather than the tool bridge, so nothing in compose orders the two: the first poll
#: races a cold start and loses. At this cadence it simply wins the next one.
ROSTER_INTERVAL = gateway_settings.seconds(
    "GATEWAY_ROSTER_INTERVAL", 10,
    "It is the wait between roster polls: at 0 the polls run back to back, and one "
    "too long to wait for ends the thread that refreshes the tool list.")


def _reconcile_forever(stop: threading.Event) -> None:
    """Report the gap between what the servers expose and what policy decides.

    A DAEMON loop that cannot fail the process, and — since the process would carry
    on without it — cannot be allowed to die either: ``discovery.poll`` swallows its
    own errors and returns them as text, ``discovery.reconcile_all`` guards each
    server so one server's reply or roster entry cannot stop the round, the rest of
    an iteration (publish, report, push) is guarded below so an exception there costs
    one tick rather than every future one, and the sleep is on an Event so a shutdown
    is not held for the interval. Only the entries ``discovery.entry_fault`` passes
    reach ``surface.publish``.

    POLLING AND SPEAKING ARE DIFFERENT RATES, and the split is the design. The roster
    is re-read every ROSTER_INTERVAL; the servers are dialled — and a report printed —
    only when the roster CHANGED, when reachability flipped, or when DISCOVERY_INTERVAL
    has passed since the last thing said. Enumeration is a request to every container
    holding a credential, so it follows an operator action rather than a short timer,
    while the slow tick still catches what changes without one: a server restarting, or
    an image bump adding tools.

    The quiet is bounded on purpose. A persistent outage is not announced every ten
    seconds, but it IS announced every slow tick, because a diagnostic that goes silent
    exactly when something is broken is the failure this module exists to avoid."""
    enumerated = None   # digest of the roster the last report was built from
    credentials = None  # digest of credential expiry records at that report
    reachable = None    # None until the control plane has ever answered
    deadline = 0.0      # monotonic time the slow tick next falls due
    while True:
        try:
            enumerated, reachable, deadline, credentials = _reconcile_once(
                enumerated, reachable, deadline, credentials)
        except Exception as exc:  # noqa: BLE001 — a dead thread is the failure here
            # The thread is the only thing that refreshes the agent-facing listing and
            # the control plane's inventory. Dead, it leaves both frozen at their last
            # state while `/healthz` stays green — a diagnostic gone silent exactly
            # when something is broken. Say so, on the slow tick like any other
            # persistent fault, and try again next time.
            print(f"tool-gateway: reconcile failed ({type(exc).__name__}: {exc}); "
                  f"the listing and inventory are unchanged until the next attempt",
                  flush=True)
            deadline = time.monotonic() + DISCOVERY_INTERVAL
        if stop.wait(ROSTER_INTERVAL):
            return


def _reconcile_once(enumerated, reachable, deadline, credentials=None):
    """One iteration of ``_reconcile_forever``: poll, retire any discovery sessions
    whose server left the roster or changed endpoint or auth, and speak if there is
    news (including a changed credential expiry record). Returns the four pieces of
    state the next iteration needs. Split out so the loop's guard wraps the whole
    body and nothing else."""
    roster, failure = discovery.poll()
    due = time.monotonic() >= deadline
    if roster is None:
        # Flipping into failure is news; staying there is not, until the tick.
        if reachable is not False or due:
            print(failure, flush=True)
            deadline = time.monotonic() + DISCOVERY_INTERVAL
        reachable = False
    else:
        # Before reconcile_all, and only on a roster read that arrived (never on a
        # failed poll), so an outage ends nothing. Every entry with a string `server`
        # is passed — not only those `entry_fault` passes — so a rules-only fault ends
        # nothing and keeps the server's session and mark.
        discovery.sessions.retire(roster)
        digest = discovery.roster_digest(roster)
        cred_digest = discovery.credential_digest(roster)
        if reachable is not True or digest != enumerated or cred_digest != credentials or due:
            results = discovery.reconcile_all(roster)
            # Published FIRST, before either reader is told. The agent-facing
            # listing is the one consumer served from this process's own memory,
            # so it is the one that must not be left a reconcile behind by a
            # failure in the reporting below.
            #
            # What it withheld is told before the report, so a report that raises
            # cannot swallow it.
            #
            # Only the entries `entry_fault` passes are published (see
            # `surface.publish`); the digest stays over the raw roster, so fixing an
            # entry is a change.
            readable = [entry for entry in roster
                        if discovery.entry_fault(entry) is None]
            for server, tool, why in surface.publish(
                    readable, results, discovery.sessions.modern_servers()):
                print(f"tool-gateway: {surface.exposed_name(server, tool)} is not in "
                      f"the agent's tool list: {why}.", flush=True)
            for line in discovery.format_report(results):
                print(line, flush=True)
            # Pushed on the same trigger as the report, because they are the same
            # observation going to two readers — the log for whoever is watching a
            # terminal, the control plane for whoever is choosing rules in the UI.
            # A refusal is printed rather than raised: the inventory is the
            # convenience half, and losing it must not cost the diagnostic half.
            refused = discovery.push_inventory(results)
            if refused:
                print(refused, flush=True)
            enumerated = digest
            credentials = cred_digest
            deadline = time.monotonic() + DISCOVERY_INTERVAL
        reachable = True
    return enumerated, reachable, deadline, credentials


def main() -> None:
    """Assert placement, then serve.

    The guard runs BEFORE the listener opens, so a misconfigured gateway never
    accepts a connection it should not have accepted. Fail-closed here means the
    container dies and `restart: always` retries it — visible in `docker compose
    ps` as a restart loop, which is the intended operator experience for a
    configuration that cannot be served safely."""
    _assert_bind_is_agent_facing_only()
    _assert_mcp_net_excludes_the_agent()
    # BEFORE the listener too, and for the same reason the bind guard is: a configured
    # audit path that cannot be opened is a misconfiguration, and a gateway that served
    # tool calls while failing to record how they ended would be the quiet version of
    # the gap this stream exists to close. Raises; `restart: always` makes it visible.
    outcomes.setup()

    # Imported here rather than at module scope so the module stays importable by
    # the test suite without pulling in the server. Same reason control-plane/app.py
    # defers its uvicorn import.
    import uvicorn
    import uvicorn.config

    print(f"tool-gateway: serving the agent-facing MCP endpoint on "
          f"{AGENT_BIND}:{AGENT_PORT} (this address only); {outcomes.describe()}",
          flush=True)

    # Started AFTER the guard and before the listener. A daemon thread rather than a
    # FastAPI startup hook: the work is blocking stdlib HTTP, so on the event loop it
    # would stall the listener for as long as a server takes to answer.
    _reconcile_stop.clear()
    execute.stopping.clear()
    threading.Thread(target=_reconcile_forever, args=(_reconcile_stop,),
                     name="reconcile", daemon=True).start()

    # Build the Config and Server directly instead of calling `uvicorn.run` so
    # `shutdown` can set `execute.stopping` before uvicorn waits on in-flight
    # requests (the lifespan runs only after that wait). A waiting resume wakes
    # immediately on the event, then `_lifespan` runs `sessions.end_all` under
    # `END_ALL_CAP`; see `tool-gateway/DESIGN.md` for the in-flight claim
    # (`execute.DECIDE_TIMEOUT`) and running-tool-call tradeoff.
    class _GatewayServer(uvicorn.Server):
        async def shutdown(self, *args, **kwargs) -> None:
            execute.stopping.set()
            await super().shutdown(*args, **kwargs)

    server = _GatewayServer(
        uvicorn.Config(app, host=AGENT_BIND, port=AGENT_PORT, log_level="info"))
    try:
        server.run()
    except KeyboardInterrupt:
        # Mirrors `uvicorn.run`: uvicorn re-raises SIGINT after shutdown completes.
        pass
    finally:
        _reconcile_stop.set()
    # Mirrors `uvicorn.run`'s single-worker startup-failure exit; top-level `uvicorn`
    # does not export `STARTUP_FAILURE`.
    if not server.started:
        sys.exit(uvicorn.config.STARTUP_FAILURE)


if __name__ == "__main__":
    main()
