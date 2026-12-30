# SPDX-License-Identifier: Apache-2.0
"""
Control plane — the governance authority the data plane asks: policy, audit and
hold-for-approval, on internal networks the sandbox is not attached to. The egress
proxy and the MCP gateway ask it before acting, and what policy does not decide is
held for a human, who answers in the UI.

This file is the PROCESS — the listeners, which surface each one serves, their
shared answer to a malformed request, the boot, and the entry point. The routes live
one module per surface, each on its own router, and are mounted on a listener here
and nowhere else:

  - ``api_authorize`` — ``POST /authorize``, the egress proxy's question.
  - ``api_tool``      — ``/tool/*``, the MCP gateway's bridge.
  - ``api_git``       — ``/git/authorize`` and ``/git/push``, the git service's bridge.
  - ``api_approvals`` — the queue and ``resolve``: the endpoint that grants.
  - ``api_egress``    — standing egress rules, and the leases a card granted.
  - ``api_repos``     — standing repo rules for the git surface, its leases and push rules.
  - ``api_mcp``       — MCP servers, tool rules, and the pins that answer asks.
  - ``api_export``    — whole-policy JSON export across every surface.
  - ``api_views``     — the audit record, the UI's settings, /status. Grants nothing.
  - ``provenance``    — ``_actor``: who resolved an approval or changed policy.

The machinery those routes drive lives beside them, one module per concern, and
every call is written qualified (``policy._decide``, ``holds._reserve_hold``) so a
reader can see which one is being asked:

  - ``env_numbers`` — the checked readers every numeric setting goes through.
  - ``store``   — SQLite: the schema, the audit write, the seed. The crown jewel.
  - ``audit``   — the READ side of that store: the two decision views, their shared
    filters and the record view's paging.
  - ``policy``  — what a rule pattern matches, and what a host, a tool call or a
    repo decides to.
  - ``holds``   — the in-process registry a blocked request waits on, its caps
    and its duplicate grouping; the repo and push holds the git service's
    bridge calls; and the tool asks, which block nothing.
  - ``ingest``  — draining the egress proxy's, the MCP gateway's and the git service's
    own audit files into the store, and watching each for a writer that stopped.
  - ``inventory`` — what each MCP server last said it exposes, held in memory.

They import in that order and never back. The ``api_*`` modules import them and
``provenance`` but never each other, and nothing imports this file.

``store_backup`` is not part of the process: nothing imports it, and the image ships it
for ``make backup`` and ``make restore`` to run in a container of their own.
``audit_prune`` is not part of the process either: the image ships it for ``make
audit-prune`` to run by exec in the live service.

FOUR LISTENERS, on four networks, because the dangerous surface is the management
API, not the questions the enforcers ask it. Every way of granting lives on the
management one (`resolve` and every policy write), so anything that reaches it can
self-approve, while an enforcer's bridge can only answer a policy question:

  - the AUTHORIZE listener (CONTROL_AUTHORIZE_PORT, on authorize-net) serves
    exactly POST /authorize and GET /healthz — ``authorize_app`` below. It is the
    only surface the egress proxy has a route to. It keeps a wildcard bind so the
    container's loopback healthcheck reaches it, wrapped in ``OnlyFrom`` so only
    authorize-net (``CONTROL_AUTHORIZE_FROM``) and loopback are answered; every
    other peer — including the gateway and the git service — gets a static 403
    before FastAPI runs.
  - the TOOL listener (CONTROL_TOOL_PORT, on tool-authorize-net) serves the MCP
    gateway's bridge and nothing else — ``tool_app`` below. It binds that network's
    address alone, and ``OnlyFrom`` answers the gateway's address
    (``CONTROL_TOOL_FROM``) and no other.
  - the GIT listener (CONTROL_GIT_PORT, on git-authorize-net) serves exactly
    POST /git/authorize, POST /git/push and GET /healthz — ``git_app`` below. Bound
    and wrapped the same way: ``OnlyFrom`` answers the git service's address
    (``CONTROL_GIT_FROM``) and no other.
  - the MANAGEMENT listener (CONTROL_MANAGE_PORT, bound to the control-net address
    ALONE — a wildcard bind is refused at startup) serves everything else. The bind
    keeps it off the enforcers' bridges; ``OnlyFrom`` answers control-plane-ui
    (``CONTROL_MANAGE_FROM``) and the listener's own address, which is where a
    ``docker exec control-plane`` call to it comes from. Every other peer gets the
    static 403: the host's address on that bridge, a later control-net tenant, and a
    packet for this address that arrived on another leg.

The enforcer bridges are separate networks and sockets, not one shared "ask
policy" surface. The proxy's relay guard is best-effort by construction, and a
bypassed proxy must not gain a route to the gateway's claim endpoint (the one place
a side effect is released) or to the git service's listener, which raises repo and
push holds. That is why the TOOL and GIT listeners bind ONE address where the
authorize listener keeps the wildcard (``_assert_listeners_separated``). ``OnlyFrom``
wraps all four, since a bind says which address is answered on and not who is asking.

This is blast-radius containment, not the primary control: the agent is kept off
this service by network topology, by the proxy's relay guard and by the proxy's
port gate. What the split adds is that those layers failing at once yields a policy
QUERY rather than a self-approval. See DESIGN.md.

Concurrency: a SINGLE uvicorn worker. `/authorize`, `/git/authorize`, `/git/push` and
`resolve` are sync (run in a threadpool), and a held request blocks its worker on a
threading.Event that `resolve` sets. Blocked workers are capped (CONTROL_MAX_WAITERS,
and per client) so one sandbox cannot stall governance for all; cards are capped
separately (CONTROL_MAX_PENDING, and per client) to protect the operator's attention.
holds.py says why the two nouns need four caps. Over any cap, /authorize,
/git/authorize and /git/push fail closed. The SQLite store is the UI's source of truth
(the SSE stream polls it).

Never run more than one worker: the registry a held request waits on is in-process
(holds.py). It is also why the listeners are separate sockets in ONE process rather
than separate services: a held /authorize, /git/authorize or /git/push and the `resolve`
that releases it must share memory, precisely because they must not share a socket.

No egress: this service sits on control-net, authorize-net, tool-authorize-net and
git-authorize-net, all internal. It must never be given an internet route — it is
pure management state (the crown jewel).
"""
from __future__ import annotations

import asyncio
import ipaddress
import math
import os

import api_approvals
import api_authorize
import api_egress
import api_export
import api_git
import api_mcp
import api_repos
import api_tool
import api_views
import env_numbers
import holds
import ingest
import inventory
import policy
import store
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

# ── the listeners (see the module docstring) ────────────────────────────────
# The proxy-facing surface keeps its WILDCARD bind so the container's healthcheck
# reaches it over loopback, and is wrapped in ``OnlyFrom`` so it answers only
# authorize-net (``CONTROL_AUTHORIZE_FROM``) and loopback — every other peer gets a
# static 403 before FastAPI sees it. The management surface binds ONE address, and
# the default is loopback so that a deployment which forgets to set it fails VISIBLY
# (the UI cannot reach the backend) instead of silently re-exposing `resolve` to the
# proxy's network. ``OnlyFrom`` wraps it too (``CONTROL_MANAGE_FROM``), since the bind
# says which address it answers on, not who on control-net may call it.
AUTHORIZE_BIND = os.environ.get("CONTROL_AUTHORIZE_BIND", "0.0.0.0")  # noqa: S104
AUTHORIZE_PORT = env_numbers.count(
    "CONTROL_AUTHORIZE_PORT", "8091",
    "The egress proxy dials this port.", low=1, high=65535)
MANAGE_BIND = os.environ.get("CONTROL_MANAGE_BIND", "127.0.0.1")
MANAGE_PORT = env_numbers.count(
    "CONTROL_MANAGE_PORT", "8090",
    "The approval UI dials this port.", low=1, high=65535)
# The MCP gateway's bridge binds ONE address too, defaulting to loopback for the
# same reason: forgetting to set it fails VISIBLY (the gateway cannot reach it)
# instead of serving the claim endpoint on authorize-net, where the egress proxy
# could burn an approved ask the agent is coming back for.
#
# The other direction is closed by peer address: ``OnlyFrom`` wraps the authorize
# listener so a peer on tool-authorize-net or git-authorize-net (or any other
# control bridge) gets a static 403 before any handler runs, and cannot raise egress
# cards naming another client. It wraps this listener too, for the gateway's address
# alone (``CONTROL_TOOL_FROM``).
TOOL_BIND = os.environ.get("CONTROL_TOOL_BIND", "127.0.0.1")
TOOL_PORT = env_numbers.count(
    "CONTROL_TOOL_PORT", "8092",
    "The MCP gateway dials this port.", low=1, high=65535)
# The git service's bridge binds ONE address too, defaulting to loopback so
# forgetting to set it fails visibly rather than exposing repo and push holds on another
# bridge. ``OnlyFrom`` answers the git service's address alone (``CONTROL_GIT_FROM``).
GIT_BIND = os.environ.get("CONTROL_GIT_BIND", "127.0.0.1")
GIT_PORT = env_numbers.count(
    "CONTROL_GIT_PORT", "8093",
    "The git service dials this port.", low=1, high=65535)
#: Spellings of "listen on every interface" refused as written, including the empty
#: string, which uvicorn treats as one. Listed rather than substring-matched: a
#: substring test would also reject a legitimate address that happens to contain one
#: of these. ``_is_wildcard`` also catches any other spelling of the unspecified
#: address (such as ``::0`` or ``0:0:0:0:0:0:0:0``).
_WILDCARDS = ("", "0.0.0.0", "::", "*")  # noqa: S104
#: Where the tool bridge must NOT be served, as CIDRs. A wildcard is one way to put
#: the claim endpoint on authorize-net; binding that network's address outright is
#: the other, and it passes a wildcard check with every healthcheck green. Checked in
#: the app, not only in tests/test_topology.py, so as not to trust the compose file.
#:
#: Defaults mirror docker-compose.yml, as ``FORBIDDEN_CIDRS`` in
#: proxies/egress/addon.py does, and tests/test_topology.py holds them equal to the
#: real subnets. control-net is listed as well because the rule is one bridge per
#: enforcer: the gateway does not belong on the operator's path either.
_TOOL_BIND_FORBIDDEN = os.environ.get(
    "CONTROL_TOOL_BIND_FORBIDDEN", "172.29.0.0/24,172.31.0.0/24,172.23.0.0/24")
#: The same refusal for the git service's bridge: control-net, authorize-net and
#: tool-authorize-net are listed; git-authorize-net is not, because that is the
#: address this listener is required to bind.
_GIT_BIND_FORBIDDEN = os.environ.get(
    "CONTROL_GIT_BIND_FORBIDDEN", "172.31.0.0/24,172.29.0.0/24,172.27.0.0/24")
#: The same refusal for the management surface, which is the more dangerous one to
#: get wrong: `resolve` lives here. A wildcard check alone let
#: ``CONTROL_MANAGE_BIND=172.29.0.2`` — this container's own authorize-net address —
#: start cleanly and serve `resolve` and `create_rule` to the egress proxy, with
#: every healthcheck green. Every enforcer's network is listed; control-net is
#: not, because that is the address this listener is required to bind.
_MANAGE_BIND_FORBIDDEN = os.environ.get(
    "CONTROL_MANAGE_BIND_FORBIDDEN", "172.29.0.0/24,172.27.0.0/24,172.23.0.0/24")
#: Networks admitted to the authorize listener beside loopback, as CIDRs. Default
#: mirrors authorize-net in docker-compose.yml (held equal by tests/test_topology.py).
#: An allowlist, so a control bridge added later is refused without listing it.
_AUTHORIZE_FROM = os.environ.get("CONTROL_AUTHORIZE_FROM", "172.29.0.0/24")
#: Peers admitted to the management listener beside its own address, as CIDRs. Default
#: mirrors control-plane-ui's pinned control-net leg in docker-compose.yml (held equal
#: by tests/test_topology.py): the relay alone, not the subnet, on which the host can
#: hold an address too. Startup refuses only an enforcer's network here, so an override
#: naming the whole subnet starts, and admits the host.
_MANAGE_FROM = os.environ.get("CONTROL_MANAGE_FROM", "172.31.0.10/32")
#: The one peer each enforcer's bridge exists for, in the same shape and with the same
#: limit on an override: tool-gateway's tool-authorize-net pin and git-service's
#: git-authorize-net pin. The listener's own address is not admitted, unlike the
#: management one's: nothing calls these two from inside this container.
_TOOL_FROM = os.environ.get("CONTROL_TOOL_FROM", "172.27.0.3/32")
_GIT_FROM = os.environ.get("CONTROL_GIT_FROM", "172.23.0.3/32")
#: Always admitted to the authorize listener so the container's own healthcheck
#: reaches /healthz over loopback. Kept out of the bind-overlap check in
#: ``_assert_listeners_separated`` so a bind left at its 127.0.0.1 default fails
#: as before (the peer cannot connect).
_LOOPBACK_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

#: The default body cap for each enforcer-facing listener, in bytes.
#: Each peer relays what the SANDBOX sent, and FastAPI parses the whole body into the
#: request model before a handler can measure it (``holds.TOOL_ARGS_MAX`` applies
#: only after, on the `ask` path). Uncapped, a few hundred megabytes of `args` was
#: an OOM kill of this process under its 512m limit: not a bypass, since egress fails
#: closed while it restarts, but governance down on the sandbox's say-so.
#:
#: Sized to the peer. An egress question is a host, a port and a URL; a git question
#: is four short strings, or for a push what its card shows, which the caps beside
#: ``holds.PUSH_REF_MAX`` keep under this one; the tool bridge carries complete tool
#: arguments, already capped at the gateway's intake (``GATEWAY_BODY_MAX``), so this is
#: the backstop behind that cap. The tool listener's ``/tool/inventory`` route takes
#: ``inventory.MAX_BODY_BYTES`` instead: it carries what the gateway bounded from every
#: server rather than a sandbox's arguments, and a full roster of long names exceeds
#: ``TOOL_BODY_MAX``. Env vars, since they fail closed
#: (control-plane/DESIGN.md, "Hold bounds are fail-closed, so their values stay env vars").
AUTHORIZE_BODY_MAX = env_numbers.count(
    "CONTROL_AUTHORIZE_BODY_MAX", "65536",
    "The most bytes read of an egress question; 0 would refuse every one.", low=1)
TOOL_BODY_MAX = env_numbers.count(
    "CONTROL_TOOL_BODY_MAX", "2097152",
    "The most bytes read of a tool question; 0 would refuse every one.", low=1)
GIT_BODY_MAX = env_numbers.count(
    "CONTROL_GIT_BODY_MAX", "65536",
    "The most bytes read of a git question; 0 would refuse every one.", low=1)
#: How many of a request's faults a 422 names; the rest are counted. A plain constant:
#: it bounds a message and grants nothing, so the env-var rule for bounds does not
#: reach it.
FAULTS_SHOWN = 10


# None of the listeners serves FastAPI's schema or docs pages (/openapi.json, /docs,
# /redoc), which it adds to every app unless told not to; tests/test_topology.py
# holds every app in the repo to that.
#
# Everything but the enforcer bridges: the approvals API, policy, the views, /status.
app = FastAPI(title="dockade control plane",
              openapi_url=None, docs_url=None, redoc_url=None)
# POST /authorize and GET /healthz, and nothing else, ever. Adding a route here
# hands it to the egress proxy — the one component whose compromise this split
# exists to survive — so the question to ask of any new endpoint is not "is it
# read-only" but "would I let a bypassed relay guard call it".
authorize_app = FastAPI(title="dockade control plane (authorize)",
                        openapi_url=None, docs_url=None, redoc_url=None)
# The MCP gateway's bridge (``api_tool``), and nothing else, ever. The question for
# any new route is the one above with a different enforcer: "would I let a
# compromised MCP gateway call it". Nothing on this app may GRANT; `resolve` stays on
# the management app (asserted by tests/test_control_plane_api.py). Nor may anything on
# it carry the policy export, whole or cut, toward the agent: the roster is the
# gateway's own configuration and never reaches it (`DESIGN.md` → "The agent gets no
# read on the policy export").
tool_app = FastAPI(title="dockade control plane (tool)",
                   openapi_url=None, docs_url=None, redoc_url=None)
# POST /git/authorize, POST /git/push and GET /healthz, and nothing else, ever. The
# question for any new route is the same one with the git service: "would I let a
# compromised git service call it". Nothing on this app may GRANT; `resolve` stays on
# the management app (asserted by tests/test_control_plane_api.py).
git_app = FastAPI(title="dockade control plane (git)",
                  openapi_url=None, docs_url=None, redoc_url=None)


def _body_cap(cap: int, paths: dict[str, int] | None = None):
    """Middleware refusing a request body over its route's cap BEFORE FastAPI reads it.

    ``cap`` applies to every path not in ``paths``; ``paths`` maps a path to a limit of
    its own, for a route whose body is sized differently from the listener's other
    routes (``/tool/inventory`` on ``tool_app``).

    Decided from ``Content-Length`` alone, and that is enough here where it would not
    be on the gateway's agent-facing listener: these listeners require every POST (or
    PUT/PATCH) to carry a numeric ``Content-Length`` and never chunk. A request
    without one is refused as a peer this listener does not know (411) rather than
    read to find out how big it is. A GET carries no body and passes untouched — the
    roster is fetched that way."""
    async def middleware(request: Request, call_next):
        if request.method.upper() in ("POST", "PUT", "PATCH"):
            declared = request.headers.get("content-length")
            if declared is None or not declared.isdigit():
                return JSONResponse(
                    {"detail": "Content-Length required on this listener"},
                    status_code=411)
            limit = paths.get(request.url.path, cap) if paths else cap
            if int(declared) > limit:
                return JSONResponse(
                    {"detail": f"request body of {declared} bytes exceeds the "
                               f"{limit}-byte cap for this route"},
                    status_code=413)
        return await call_next(request)
    return middleware


# Registered on the enforcer-facing apps and NOT on the management app: the
# management surface is the operator's, reached through the UI relay, and is not
# what the sandbox can lean on.
authorize_app.middleware("http")(_body_cap(AUTHORIZE_BODY_MAX))
tool_app.middleware("http")(_body_cap(
    TOOL_BODY_MAX, {"/tool/inventory": inventory.MAX_BODY_BYTES}))
git_app.middleware("http")(_body_cap(GIT_BODY_MAX))


#: What the authorize listener answers a peer outside authorize-net and loopback.
#: Static and echoes nothing from the request.
_OFF_NETWORK = (
    b'{"ok": false, "detail": "this listener answers authorize-net and loopback only"}'
)
#: What the management listener answers a peer ``_manage_admitted`` leaves out. Static too.
_OFF_MANAGEMENT = (
    b'{"ok": false, "detail": "the management listener answers control-plane-ui and '
    b'its own address only"}'
)
#: What the tool and git listeners answer every peer but their enforcer. Static too, and
#: neither carries a decision for the enforcer to read.
_OFF_TOOL = b'{"ok": false, "detail": "the tool listener answers the MCP gateway only"}'
_OFF_GIT = b'{"ok": false, "detail": "the git listener answers the git service only"}'


class OnlyFrom:
    """ASGI wrapper answering only peers inside ``networks`` before any app code runs.

    The authorize listener keeps its wildcard bind so the container's loopback
    healthcheck reaches it, which also puts its socket on the other control bridges.
    The other three bind one address each, which any peer on that network can dial, the
    host included if it holds an address there.
    This sits outside FastAPI, so a refused peer reaches no handler, ``_body_cap``,
    validation handler or threadpool worker, and raises no hold, card or audit row; it
    is answered ``refusal``, the listener's own static body.

    A ``::ffff:``-mapped IPv6 peer is judged as its IPv4 address. Written here rather
    than reusing ``ui-common/guards.py``'s ``OnlyFrom``: that one is a UI's
    (text/plain, browser security headers, one network), and this image ships only
    control-plane modules. Uvicorn runs with ``proxy_headers=False``, so the peer is
    the socket's."""

    def __init__(self, app: object,
                 networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
                 refusal: bytes) -> None:
        self.app, self.networks, self.refusal = app, networks, refusal

    def _admits(self, client: object) -> bool:
        try:
            addr = ipaddress.ip_address(client[0])
        except (TypeError, IndexError, ValueError):
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return any(addr in net for net in self.networks)

    async def __call__(self, scope: dict, receive: object, send: object) -> None:
        if scope["type"] != "lifespan" and not self._admits(scope.get("client")):
            if scope["type"] == "http":
                await send({"type": "http.response.start", "status": 403,
                            "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": self.refusal})
            else:
                # Refused before the handshake, which uvicorn answers with a 403.
                await send({"type": "websocket.close"})
            return
        await self.app(scope, receive, send)


def invalid(errors: list[dict]) -> tuple[int, dict]:
    """A request not shaped as its route takes it: each field and what is wrong with
    it, never the value, in the control plane's own refusal shape. FastAPI's own
    answer echoes every rejected input, and one a JSON string can carry but UTF-8
    cannot, a lone surrogate, then fails to encode and answers 500.

    ``msg`` is pydantic's fixed text while no model here has a custom validator; one
    that raised with the input in its message would leak it through here."""
    faults = [f"{_field(e.get('loc', ()))}: {e.get('msg', 'invalid')}"
              for e in errors[:FAULTS_SHOWN]]
    if len(errors) > FAULTS_SHOWN:
        faults.append(f"and {len(errors) - FAULTS_SHOWN} more")
    return 422, {"ok": False, "detail": store._escaped("; ".join(faults))}


def _field(loc: object) -> str:
    # Bounds each loc part in case a typed dict field is added, whose loc would carry
    # a key the request chose.
    return ".".join(str(part)[:100] for part in loc)


@app.exception_handler(RequestValidationError)
@authorize_app.exception_handler(RequestValidationError)
@tool_app.exception_handler(RequestValidationError)
@git_app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, exc: RequestValidationError) -> JSONResponse:
    status, body = invalid(exc.errors())
    return JSONResponse(body, status_code=status)


# ── what each listener serves ───────────────────────────────────────────────
# A surface module does not know which listener it is on; this block decides, and
# ApiSurfaceSplitTests (tests/test_control_plane_api.py) asserts the result.
authorize_app.include_router(api_authorize.router)
tool_app.include_router(api_tool.router)
git_app.include_router(api_git.router)
app.include_router(api_approvals.router)
app.include_router(api_egress.router)
app.include_router(api_repos.router)
app.include_router(api_mcp.router)
app.include_router(api_export.router)
app.include_router(api_views.router)


@app.get("/healthz")
@authorize_app.get("/healthz")
@tool_app.get("/healthz")
@git_app.get("/healthz")
async def healthz() -> dict:
    """``async`` so the probe is answered on the event loop and never queues behind
    a worker thread. ``authorize`` BLOCKS on a hold in Starlette's bounded
    threadpool, which a sync probe would share. ``MAX_WAITERS`` is below the pool's
    size today, but only by coincidence of two numbers in different files. Nothing
    restarts an unhealthy container (``docker-compose.yml``), but a probe queued
    behind holds reads unhealthy in ``docker ps`` and holds up ``make up`` (which
    waits on health — and the egress proxy and UI wait on the control plane's
    ``service_healthy`` gate during ``up``)."""
    return {"status": "ok"}


# ── lifecycle ───────────────────────────────────────────────────────────────

def _bootstrap() -> None:
    """Prepare the store. Called by ``main`` BEFORE any listener binds, so no request
    can observe an unseeded database. Not a startup handler: each app has its own
    lifespan, and the authorize listener would race the management one's seed."""
    # Read before the store is touched, so a boot the seed refuses writes nothing.
    seed = policy._seed_patterns(store.SEED_PATH)
    store._init_db()
    holds._expire_orphaned_holds()
    seeded = store._seed_if_empty(seed)
    if seeded:
        print(f"control-plane: seeded {seeded} allow rules from {store.SEED_PATH}",
              flush=True)
    # The hold caps with their UNITS, once per boot. `CONTROL_MAX_PENDING` used to
    # count blocked requests and now counts cards; naming the noun is what tells an
    # operator who set it under the old meaning.
    print(f"control-plane: hold caps — cards {holds.MAX_PENDING} global / "
          f"{holds.MAX_PENDING_PER_CLIENT} per client, blocked requests "
          f"{holds.MAX_WAITERS} global / {holds.MAX_WAITERS_PER_CLIENT} per client "
          f"(0 = refuse all on a global cap, disabled on a per-client one)", flush=True)
    # The tool surface's bounds on their own line: cards only, since nothing blocks on
    # an ask.
    cooldown = ("for good" if math.isinf(holds.TOOL_WITHDRAW_COOLDOWN)
                else f"for {holds.TOOL_WITHDRAW_COOLDOWN:g}s more")
    print(f"control-plane: tool asks — cards {holds.MAX_TOOL_PENDING} global / "
          f"{holds.MAX_TOOL_PENDING_PER_CLIENT} per client (an ask withdrawn while "
          f"pending counts {cooldown}), ask window "
          f"{holds.TOOL_HOLD_TIMEOUT:g}s, grant window "
          f"{holds.TOOL_GRANT_TIMEOUT:g}s, payload ceiling {holds.TOOL_ARGS_MAX}B, "
          f"an approved card waits {holds.TOOL_OUTCOME_WAIT:g}s for its outcome, "
          f"a call run first has {holds.TOOL_PREPARE_TIMEOUT:g}s to report its result",
          flush=True)
    _warn_on_dead_caps()
    _warn_on_ingest_settings()


def _warn_on_dead_caps() -> None:
    """Name a cap that cannot fire, at the boot that configured it.

    Every card holds at least one blocked request, so a card cap at or above its
    waiter cap never refuses: the waiter cap gets there first.
    ``test_a_card_cap_at_or_above_its_waiter_cap_is_dead`` pins the shipped defaults;
    this covers a cap set by hand.

    A WARNING, where ``_assert_listeners_separated`` exits. A dead cap is no
    containment failure (waiters still bound cards, so the queue stays bounded), and
    refusing to boot would take governance down and deny every sandbox's egress, a
    worse outcome than the misconfiguration. Zero is exempt at both scopes, where it
    is meaningful (``holds.py``).
    """
    for cards, waiters, scope in (
            (holds.MAX_PENDING, holds.MAX_WAITERS, "global"),
            (holds.MAX_PENDING_PER_CLIENT, holds.MAX_WAITERS_PER_CLIENT, "per-client")):
        if cards > 0 and waiters > 0 and cards >= waiters:
            print(f"control-plane: WARNING — the {scope} card cap ({cards}) is at or "
                  f"above the {scope} blocked-request cap ({waiters}), so it can never "
                  f"refuse: every card holds at least one blocked request, so the "
                  f"request cap always fires first. Lower the card cap to make it bind.",
                  flush=True)


def _warn_on_ingest_settings() -> None:
    """Name a drain setting that is in its range and still costs something the operator
    may not expect. Neither applies while ingest is off, which ``main`` says itself."""
    if ingest.DRAIN_INTERVAL <= 0:
        return
    if ingest.DRAIN_INTERVAL > ingest.STALL_GRACE:
        print(f"control-plane: WARNING — CONTROL_AUDIT_DRAIN_INTERVAL "
              f"({ingest.DRAIN_INTERVAL:g}s) is above the {ingest.STALL_GRACE:g}s after "
              f"which a silent audit file is reported, so that report comes late, and an "
              f"approved tool card can stop waiting before its outcome is ingested.",
              flush=True)
    if ingest.DRAIN_BLOCK < 64 * 1024:
        print(f"control-plane: WARNING — CONTROL_AUDIT_DRAIN_BLOCK "
              f"({ingest.DRAIN_BLOCK} bytes) is below 65536: an audit line longer than "
              f"the block is skipped, and its record lost.", flush=True)


def _forbidden_nets(var: str, value: str,
                    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """The networks a listener must not be served on, parsed from one of the
    ``*_BIND_FORBIDDEN`` lists (``var`` names it for the error).

    An unparseable entry is FATAL, as it is in the egress addon's ``_parsed``: these
    lists are short and dropping any entry silently removes the guard. A typo in a
    hand-set override must not read as "nothing is forbidden", and neither may an
    empty list."""
    nets = []
    for raw in (part.strip() for part in value.split(",")):
        if not raw:
            continue
        try:
            nets.append(ipaddress.ip_network(raw))
        except ValueError as exc:
            raise SystemExit(
                f"control-plane: {var} entry {raw!r} is not a CIDR ({exc}), so the "
                f"bind guard cannot be evaluated. Refusing to start (fail closed).") from exc
    if not nets:
        raise SystemExit(
            f"control-plane: {var} is empty, so the bind guard cannot be evaluated. "
            f"Refusing to start (fail closed).")
    return tuple(nets)


def _forbidden_tool_nets() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return _forbidden_nets("CONTROL_TOOL_BIND_FORBIDDEN", _TOOL_BIND_FORBIDDEN)


def _forbidden_git_nets() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return _forbidden_nets("CONTROL_GIT_BIND_FORBIDDEN", _GIT_BIND_FORBIDDEN)


def _forbidden_manage_nets() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return _forbidden_nets("CONTROL_MANAGE_BIND_FORBIDDEN", _MANAGE_BIND_FORBIDDEN)


def _from_nets(var: str, value: str, listener: str,
               ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """The networks an ``OnlyFrom`` allowlist admits to ``listener``, parsed from one
    of the ``CONTROL_*_FROM`` lists (``var`` names it for the error).

    An empty list or an unparseable entry is FATAL (fail closed): each default names
    the one peer the listener serves, so empty cannot mean "admit none" quietly or
    "admit all", and dropping a typo would silently change who may ask."""
    nets = []
    for raw in (part.strip() for part in value.split(",")):
        if not raw:
            continue
        try:
            nets.append(ipaddress.ip_network(raw))
        except ValueError as exc:
            raise SystemExit(
                f"control-plane: {var} entry {raw!r} is not a CIDR ({exc}), so the "
                f"{listener} peer guard cannot be evaluated. Refusing to start "
                f"(fail closed).") from exc
    if not nets:
        raise SystemExit(
            f"control-plane: {var} is empty, so the {listener} peer guard cannot be "
            f"evaluated. Refusing to start (fail closed).")
    return tuple(nets)


def _authorize_from_nets() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return _from_nets("CONTROL_AUTHORIZE_FROM", _AUTHORIZE_FROM, "authorize")


def _manage_from_nets() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return _from_nets("CONTROL_MANAGE_FROM", _MANAGE_FROM, "management")


def _tool_from_nets() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return _from_nets("CONTROL_TOOL_FROM", _TOOL_FROM, "tool")


def _git_from_nets() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return _from_nets("CONTROL_GIT_FROM", _GIT_FROM, "git")


def _manage_admitted() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Who the management listener answers: ``CONTROL_MANAGE_FROM`` and its own
    address, the source of a ``docker exec control-plane`` call to a route the relay
    does not forward."""
    return (*_manage_from_nets(), ipaddress.ip_network(_manage_address()))


def _is_wildcard(bind: str) -> bool:
    """Whether ``bind`` asks to listen on every interface: a listed spelling in
    ``_WILDCARDS``, or an IP address whose ``is_unspecified`` is true."""
    if bind in _WILDCARDS:
        return True
    try:
        return ipaddress.ip_address(bind).is_unspecified
    except ValueError:
        return False


def _bind_address(var: str, bind: str, instead: str,
                  ) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """``bind`` as the address the guards test (``var`` names it for the error, and
    ``instead`` says what to set).

    A name is refused, not resolved: resolving it would make the guard depend on DNS,
    which is the class of check the relay guard exists because it cannot trust, and
    letting it through would check nothing, since ``localhost`` and the service's own
    name bind."""
    try:
        return ipaddress.ip_address(bind)
    except ValueError as exc:
        raise SystemExit(
            f"control-plane: {var}={bind!r} is not an IP address, and a name is not "
            f"resolved, since the bind guard would then trust DNS. Bind "
            f"{instead} instead. Refusing to start (fail closed).") from exc


def _manage_address() -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return _bind_address("CONTROL_MANAGE_BIND", MANAGE_BIND, "the control-net address")


def _assert_listeners_separated() -> None:
    """Fail closed on a configuration that undoes the split.

    The management API is out of the proxy's reach only because it binds ONE address,
    on a network the proxy is not attached to. A bind that undoes that restores the
    self-approval path while every healthcheck and every UI page keeps working, so
    nothing downstream can detect it (the shape of the proxy's
    ``_assert_guard_configured``). There are three ways to do it: a wildcard, an
    address on an enforcer's network, and a shared port. Every one-address bind gets
    all three checks. A bind that is a name, which the address check cannot read, is
    refused on every listener, the authorize one included."""
    if _is_wildcard(MANAGE_BIND):
        raise SystemExit(
            f"control-plane: CONTROL_MANAGE_BIND={MANAGE_BIND!r} is a wildcard, "
            f"which would serve the management API (including "
            f"/approvals/{{id}}/resolve) on authorize-net, where the egress proxy "
            f"can reach it. Bind the control-net address instead. Refusing to "
            f"start (fail closed).")
    if _is_wildcard(TOOL_BIND):
        raise SystemExit(
            f"control-plane: CONTROL_TOOL_BIND={TOOL_BIND!r} is a wildcard, which "
            f"would serve the gateway's bridge (including the claim endpoint that "
            f"releases an approved call) on authorize-net, where the egress proxy "
            f"can reach it — a lateral edge between enforcers. Bind the "
            f"tool-authorize-net address instead. Refusing to start (fail closed).")
    if _is_wildcard(GIT_BIND):
        raise SystemExit(
            f"control-plane: CONTROL_GIT_BIND={GIT_BIND!r} is a wildcard, which "
            f"would serve the git service's bridge on another network — a lateral "
            f"edge between enforcers that can raise git cards under the shared hold "
            f"caps. Bind the git-authorize-net address instead. Refusing to start "
            f"(fail closed).")
    manage_address = _manage_address()
    tool_address = _bind_address("CONTROL_TOOL_BIND", TOOL_BIND,
                                 "the tool-authorize-net address")
    git_address = _bind_address("CONTROL_GIT_BIND", GIT_BIND,
                                "the git-authorize-net address")
    if not _is_wildcard(AUTHORIZE_BIND):
        # Not the authorize-net address: compose's healthcheck probes loopback.
        _bind_address("CONTROL_AUTHORIZE_BIND", AUTHORIZE_BIND, "the wildcard 0.0.0.0")
    # The same mistake spelled as an address on an enforcer's network, which a
    # wildcard test misses.
    for net in _forbidden_manage_nets():
        if manage_address in net:
            raise SystemExit(
                f"control-plane: CONTROL_MANAGE_BIND={MANAGE_BIND!r} is inside {net}, "
                f"which is an enforcer's network — serving the management API "
                f"(including /approvals/{{id}}/resolve) there puts self-approval "
                f"within that enforcer's reach, and nothing downstream can detect "
                f"it. Bind the control-net address instead. Refusing to start "
                f"(fail closed).")
    for net in _forbidden_tool_nets():
        if tool_address in net:
            raise SystemExit(
                f"control-plane: CONTROL_TOOL_BIND={TOOL_BIND!r} is inside {net}, "
                f"which is another enforcer's network — serving the claim endpoint "
                f"there is the lateral edge the separate bridge exists to remove, and "
                f"nothing downstream can detect it. Bind the tool-authorize-net "
                f"address instead. Refusing to start (fail closed).")
    for net in _forbidden_git_nets():
        if git_address in net:
            raise SystemExit(
                f"control-plane: CONTROL_GIT_BIND={GIT_BIND!r} is inside {net}, "
                f"which is another listener's network — serving git holds there is "
                f"the lateral edge the separate bridge exists to remove, and nothing "
                f"downstream can detect it. Bind the git-authorize-net address "
                f"instead. Refusing to start (fail closed).")
    # Every listener gets its OWN PORT, whatever the addresses. With a wildcard in the
    # mix (the authorize listener is one), a shared port means which app answers
    # depends on which bind is more specific for the address dialled, which nobody
    # reading a healthcheck or a firewall rule can see.
    listeners = (
        ("management", MANAGE_BIND, MANAGE_PORT),
        ("authorize", AUTHORIZE_BIND, AUTHORIZE_PORT),
        ("tool", TOOL_BIND, TOOL_PORT),
        ("git", GIT_BIND, GIT_PORT),
    )
    for i, (a_name, a_bind, a_port) in enumerate(listeners):
        for b_name, b_bind, b_port in listeners[i + 1:]:
            if a_port == b_port:
                raise SystemExit(
                    f"control-plane: the {a_name} listener ({a_bind}:{a_port}) and the "
                    f"{b_name} listener ({b_bind}:{b_port}) share a port, so which "
                    f"surface answers depends on which bind is more specific. Give each "
                    f"listener its own port. Refusing to start.")
    # Every one-address listener's bind, in one list so a listener added here is
    # covered without adding another loop. Only CONTROL_AUTHORIZE_FROM is checked
    # against these, not _LOOPBACK_NETS, so a bind left at its 127.0.0.1 default
    # still fails as today (the peer cannot connect) rather than here. This catches
    # 0.0.0.0/0 or a widened /12 at runtime.
    single_binds = (
        ("CONTROL_MANAGE_BIND", manage_address),
        ("CONTROL_TOOL_BIND", tool_address),
        ("CONTROL_GIT_BIND", git_address),
    )
    for net in _authorize_from_nets():
        for var, address in single_binds:
            if address in net:
                raise SystemExit(
                    f"control-plane: CONTROL_AUTHORIZE_FROM entry {net} contains "
                    f"{var}={address}, which is another listener's network — the "
                    f"authorize listener must refuse peers on other bridges. "
                    f"Refusing to start (fail closed).")
    # Each one-address listener's admitted peers against the networks it must not be
    # served on. Overlap, not containment of a bind: one admitted address on another
    # listener's network is enough to hand that peer this surface (`resolve`, the claim
    # endpoint) should a packet of its reach this listener.
    admissions = (
        ("CONTROL_MANAGE_FROM", _manage_from_nets(), _forbidden_manage_nets(),
         "management listener (including /approvals/{id}/resolve)"),
        ("CONTROL_TOOL_FROM", _tool_from_nets(), _forbidden_tool_nets(),
         "tool listener (including the claim endpoint)"),
        ("CONTROL_GIT_FROM", _git_from_nets(), _forbidden_git_nets(),
         "git listener (which raises repo and push holds)"),
    )
    for var, admitted, forbidden_nets, surface in admissions:
        for net in admitted:
            for forbidden in forbidden_nets:
                if net.overlaps(forbidden):
                    raise SystemExit(
                        f"control-plane: {var} entry {net} overlaps {forbidden}, which "
                        f"is another listener's network — the {surface} must refuse "
                        f"every peer there. Refusing to start (fail closed).")


# ── entry point ─────────────────────────────────────────────────────────────

async def main() -> None:
    """Serve the listeners from one process and one event loop.

    ``uvicorn`` is imported HERE rather than at module scope so the module stays
    importable with only the stdlib — the unit suite loads this file directly with
    stub fastapi/pydantic and installs no packages (see tests/_loader.py)."""
    import uvicorn

    _assert_listeners_separated()
    admitted = (*_authorize_from_nets(), *_LOOPBACK_NETS)
    tool_admitted, git_admitted = _tool_from_nets(), _git_from_nets()
    manage_admitted = _manage_admitted()
    _bootstrap()
    print(f"control-plane: authorize on {AUTHORIZE_BIND}:{AUTHORIZE_PORT} "
          f"(from {', '.join(str(n) for n in admitted)}), "
          f"tool on {TOOL_BIND}:{TOOL_PORT} "
          f"(from {', '.join(str(n) for n in tool_admitted)}), "
          f"git on {GIT_BIND}:{GIT_PORT} "
          f"(from {', '.join(str(n) for n in git_admitted)}), "
          f"management on {MANAGE_BIND}:{MANAGE_PORT} "
          f"(from {', '.join(str(n) for n in manage_admitted)})", flush=True)

    # A task on this loop, not a lifespan hook, as with _bootstrap: it belongs to the
    # PROCESS. The supervisor holds it and restarts it if it dies.
    drain = None
    if ingest.DRAIN_INTERVAL > 0:
        drain = ingest._DrainSupervisor()
        drain.start()
    else:
        print("control-plane: audit ingest DISABLED "
              "(CONTROL_AUDIT_DRAIN_INTERVAL=0); locally-decided egress will "
              "appear only in the proxy's own log, and how tool calls ended only in "
              "the gateway's", flush=True)

    # One process means one set of signal handlers, and SIGTERM must stop ALL the
    # servers, or `docker compose down` waits out the grace period and SIGKILLs the
    # governance authority with holds in flight.
    #
    # uvicorn handles it, not obviously: each ``serve()`` wraps itself in
    # ``capture_signals()``, so each server's handler replaces the one before, and on
    # exit restores it and re-raises the signal to it. Measured with
    # all four listeners (NOTES.md): a clean shutdown for each, the process gone in
    # under a second. It leans on a uvicorn internal, so re-measure when the pin moves.
    # Handlers of our own were tried and were inert (uvicorn's ``signal.signal``
    # displaces asyncio's), so there are none.
    servers = [
        uvicorn.Server(uvicorn.Config(
            OnlyFrom(authorize_app, admitted, _OFF_NETWORK),
            host=AUTHORIZE_BIND, port=AUTHORIZE_PORT,
            proxy_headers=False, log_level="info")),
        uvicorn.Server(uvicorn.Config(
            OnlyFrom(tool_app, tool_admitted, _OFF_TOOL),
            host=TOOL_BIND, port=TOOL_PORT,
            proxy_headers=False, log_level="info")),
        uvicorn.Server(uvicorn.Config(
            OnlyFrom(git_app, git_admitted, _OFF_GIT),
            host=GIT_BIND, port=GIT_PORT,
            proxy_headers=False, log_level="info")),
        uvicorn.Server(uvicorn.Config(
            OnlyFrom(app, manage_admitted, _OFF_MANAGEMENT),
            host=MANAGE_BIND, port=MANAGE_PORT,
            proxy_headers=False, log_level="info")),
    ]
    try:
        await asyncio.gather(*(s.serve() for s in servers))
    finally:
        if drain is not None:
            drain.stop()


if __name__ == "__main__":
    asyncio.run(main())
