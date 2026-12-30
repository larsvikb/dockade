# SPDX-License-Identifier: Apache-2.0
"""
Control-plane UI — the human-facing frontend (step 2b-2).

A distinct container from the control-plane BACKEND, with its own lifecycle. It
exists so the backend (policy + audit — the crown-jewel state) can stay on
`control-net` only and fully `internal`, with ZERO non-internal surface. This
frontend takes the one unavoidable non-internal surface (the host-loopback UI
publish on `control-ui-net`) and holds no state of its own.

It does two things:
  - serves the static approval UI at `/`;
  - reverse-proxies the approvals API + SSE stream to the backend over `control-net`.
The task registry has a page of its own (`tasks-ui/`), on another origin and with no
leg here; this page only links to it.

The browser only ever talks to this frontend (same-origin), which relays to the
backend the browser cannot reach. Still deliberately dumb — no policy, no storage,
and a governance decision never depends on it (the egress proxy talks to the
backend directly).

It serves one address, its `control-ui-net` one, which the loopback publish reaches,
and `guards.check_bind` refuses to start on any other. A wildcard would serve the
relay on every leg, and were it ever to gain a leg on a network whose other members
parse agent text, that would be a route from them to the management API.

BUT it is not indifferent to WHO is calling, because it publishes the API that
grants: `POST /approvals/{id}/resolve` is self-approval if reached, and so are the
policy writes it relays (an egress, repo or MCP tool rule, revoking an egress or repo
block, enabling an MCP server that has allow rules). It therefore enforces four
cheap, structural guards: the three every UI here installs from `guards.py` (a Host
allowlist against DNS rebinding, the refusal of a cross-origin state change against
CSRF, and here a cross-origin read of the approvals stream too (`_SAME_ORIGIN_READS`),
the refusal to be embedded against clickjacking; each is explained there), plus the
relay allowlist:

  4. **Relay path allowlist** — the backend surface is NOT all equally suitable for
     a browser. `POST /authorize` is the proxy's decision endpoint; reaching it from
     a page means forged audit rows and consumed hold slots. Only the paths this UI
     actually uses are relayed.

What these guards CANNOT do, stated plainly so the boundary is not overclaimed:
they are BROWSER-ENFORCED. A process running on the host sets any header it likes,
so it can still reach this API. That matters here specifically because the agent's
RW workspace bind mount is an acknowledged (delayed) path to host execution — see
DESIGN.md. Authentication would not fix it either, as any credential at rest on the
host is readable by that same process; a human-presence gesture the host cannot
replay would narrow it, not close it (DESIGN.md, "The ceiling on host-local
forgery"). What this app does instead is strip client-supplied provenance headers
and assert the peer it observed, which the backend records on the approval row and
in the audit row's `actor`, beside the request's self-reported origin and user agent
(`_actor` in control-plane/provenance.py). That makes a forged approval likely to
read differently from a click, not visible: a non-browser caller usually betrays
itself in `origin=` or `ua=`, but a host process copying a browser's Origin and
User-Agent reaches this relay from the same host address a browser does, and its
row matches a click's (DESIGN.md, "Approval provenance — detection where prevention
is not available").
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

import guards
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from starlette.background import BackgroundTask

#: The name every refusal and startup failure here carries.
NAME = "control-plane-ui"
BACKEND = os.environ.get(
    "CONTROL_BACKEND_URL", "http://control-plane:8090").rstrip("/")
#: Where the page's link to the tasks UI points: that page's loopback publish. An
#: address and nothing else; this UI asks the registry nothing.
TASKS_LINK = os.environ.get("CONTROL_UI_TASKS_LINK", "http://127.0.0.1:28091/")
BIND = os.environ.get("CONTROL_UI_BIND", "")
PORT = guards.port("CONTROL_UI_PORT", os.environ.get("CONTROL_UI_PORT", "8090"), name=NAME)
#: The network BIND must sit inside: an allowlist, so a wildcard, a name and an
#: address on any other leg are all refused. The default mirrors docker-compose.yml,
#: and tests/test_topology.py holds it equal to control-ui-net's subnet.
UI_NET = os.environ.get("CONTROL_UI_NET", "172.25.0.0/24")
UI_INDEX = os.environ.get("CONTROL_UI_INDEX", "/opt/control-plane-ui/index.html")
# The page's behaviour, served as separate files rather than inline in the HTML.
# That is what lets the CSP (`CSP` in ui-common/guards.py) say `script-src 'self'`
# instead of `'unsafe-inline'` — an inline-script allowance makes the whole policy
# decorative against injection — and it is what makes the frontend's decision logic
# testable (tests/test_control_plane_ui_js.py).
#
# ES modules, one per surface, and this list is the whole of what the script route
# hands out. A test holds it equal to the files the image copies in, from this
# directory and ui-common/, and to what the modules import from each other.
UI_DIR = os.environ.get("CONTROL_UI_DIR", "/opt/control-plane-ui")
UI_MODULES = frozenset({"app.js", "audit.js", "dom.js", "egress-rules.js", "escape.js",
                        "git.js", "grants.js", "holds.js", "leases.js",
                        "list-status.js", "mcp.js", "payload.js", "policy-export.js",
                        "provenance.js", "saturation.js", "status.js", "stream.js",
                        "time.js"})
# The path behind each name, built here from the list and never from a request: the
# name off the URL only picks an entry, so no string a caller sent reaches the
# filesystem — which is also what lets a scanner see it, rather than having to trust
# a membership check upstream of a join.
_UI_MODULE_PATHS = {name: os.path.join(UI_DIR, name) for name in UI_MODULES}


# Hostnames this app may be addressed as, without the port (`allowed_hostnames` says
# why, and what widening the list costs): valid whatever DOCKADE_UI_PORT publishes. The
# in-container healthcheck dials CONTROL_UI_BIND and names 127.0.0.1 as its Host. A
# request must still arrive from control-ui-net (OnlyFrom), as Docker's userland proxy
# delivers a published port's connections.
ALLOWED_HOSTNAMES = guards.allowed_hostnames("CONTROL_UI_ALLOWED_HOSTS",
                                             "127.0.0.1,localhost,::1")

# Exactly the backend paths this UI needs, as (method, pattern). Everything else —
# above all `POST /authorize` — is refused rather than relayed. The approval id is
# bounded, slash-free AND dot-free (`uuid4().hex` needs none of `./`), so nothing
# path-shaped — no traversal, no dot-segment httpx would resolve upstream — can be
# smuggled through it.
#
# EXACTLY the paths it needs, and that word is the maintenance rule rather than a
# description: a default-deny allowlist is only worth what its entries are worth, and
# an entry with no caller cannot be reasoned about, because nothing would break if it
# were wrong. Two sat here unused. `/status` was a harmless plain-text summary whose
# three counts are either already on the page or prose the frontend would have had to
# parse. `GET /approvals` is the non-streaming form of the pending list, superseded by
# the SSE stream the page actually opens — and unlike /status it carries the pending
# hosts, clients and URLs, so an uncalled route was relaying real data.
#
# Both remain reachable by `docker exec control-plane`, for debugging, which is what they
# are for; only the BROWSER's path to them is gone. Add a route here when a fetch needs
# it, never in anticipation of one — a test asserts this list and the UI modules agree
# in both directions.
_RELAY_ROUTES = (
    ("GET", re.compile(r"^/approvals/stream$")),
    ("POST", re.compile(r"^/approvals/[A-Za-z0-9_-]{1,128}/resolve$")),
    ("GET", re.compile(r"^/api/audit$")),
    # The record view behind the same path prefix, and a SEPARATE entry rather than a
    # loosened one: `^/api/audit` without the anchor would relay every future path
    # under it, which is how a default-deny allowlist stops being one.
    ("GET", re.compile(r"^/api/audit/events$")),
    # Surface-prefixed: policy paths name the governed surface they decide for, so the
    # gateway's `/api/mcp/rules` lands as its own entry rather than widening this one
    # (see "URLs carry the surface" in control-plane/DESIGN.md).
    ("GET", re.compile(r"^/api/egress/rules$")),
    # The write half of that view. A SEPARATE entry from the GET above rather than a
    # method list on one, because the two differ in consequence and not only in verb:
    # this one grants egress (a standing allow decides future requests with no hold and
    # no click), which puts it in the same class as the resolve entry.
    ("POST", re.compile(r"^/api/egress/rules$")),
    # Digits only, and bounded: the id goes straight into a path segment, and a
    # pattern that could match a slash or a dot-segment would be a path-traversal
    # primitive rather than an id.
    ("POST", re.compile(r"^/api/egress/rules/[0-9]{1,19}/revoke$")),
    # Its own entry, not a widened one, for the reason the GET/POST split above gives:
    # an edit can flip a block into an allow, so it grants as directly as the
    # collection POST does. (The revoke above can loosen too, by lifting a block.)
    ("POST", re.compile(r"^/api/egress/rules/[0-9]{1,19}/edit$")),
    # The TIMED grants, under the same surface prefix. Two entries and not three: a
    # lease is only ever created by resolving a card, so there is no collection POST
    # here to allow — the relay surface says that as plainly as the backend does.
    ("GET", re.compile(r"^/api/egress/leases$")),
    # Revoking TIGHTENS — it can only take a grant away — so unlike the rule paths
    # above this one is not in the granting class. It is here on its own terms anyway:
    # the id-bounded shape is what keeps a path segment from becoming a traversal
    # primitive, and that reasoning does not depend on which direction the call moves.
    ("POST", re.compile(r"^/api/egress/leases/[0-9]{1,19}/revoke$")),
    # ── Git surface: standing repo and push rules, and timed repo leases ──────
    # Same class as the egress rules above, except there is no edit route: a change
    # is a revoke and a create.
    ("GET", re.compile(r"^/api/git/rules$")),
    # Grants fetches: a standing allow decides later fetches with no hold.
    ("POST", re.compile(r"^/api/git/rules$")),
    # Digit-bounded, like the egress rule ids. Deleting a block rule LOOSENS policy
    # — unlike revoking an egress rule, this route takes no body (there is no edit
    # that could change what an id names), so only the Sec-Fetch-Site/Origin guard
    # stands in front of a cross-site form POST.
    ("POST", re.compile(r"^/api/git/rules/[0-9]{1,19}/revoke$")),
    # Standing push rules, in the same class: one allows later pushes with no card.
    # Revoking one only takes that away. No edit route, as for the repo rules.
    ("GET", re.compile(r"^/api/git/push-rules$")),
    ("POST", re.compile(r"^/api/git/push-rules$")),
    ("POST", re.compile(r"^/api/git/push-rules/[0-9]{1,19}/revoke$")),
    # Timed repo grants: read, and taken back. No collection POST — a lease is only
    # created by resolving a repo card.
    ("GET", re.compile(r"^/api/git/leases$")),
    # Revoking TIGHTENS: ends a live lease early.
    ("POST", re.compile(r"^/api/git/leases/[0-9]{1,19}/revoke$")),
    # ── MCP servers: which of the running servers policy may be written about ──
    # One of these four can grant: an edit that enables a server whose tool rules
    # already allow makes those calls run with no hold and no click, as `POST
    # /api/egress/rules` above decides future requests outright. The others do not.
    # Registering leaves `enabled=0` with no rules, and enabling a server with no rules
    # still denies every call, since an unconfigured tool is denied rather than held.
    ("GET", re.compile(r"^/api/mcp/servers$")),
    ("POST", re.compile(r"^/api/mcp/servers$")),
    # A NAME in the path segment, where the egress entries carry an id — so the bound
    # is a charset rather than a digit count, and it is the same DNS label
    # `policy._server_name_error` holds a registration to. Spelled out rather than
    # `[^/]+` for the reason the digit bound is spelled out: a segment that can match a
    # slash or a dot-segment is a path-traversal primitive, and this one reaches an
    # endpoint that deletes.
    ("POST", re.compile(r"^/api/mcp/servers/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/edit$")),
    # Revoking TIGHTENS — the gateway stops dialling — and the backend refuses it with
    # a 409 while any tool rule still names the server, so nothing here deletes standing
    # policy as a side effect.
    ("POST",
     re.compile(r"^/api/mcp/servers/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/revoke$")),
    # ── Tool policy: what may be called on those servers ──────────────────────
    # What each server CLAIMS it exposes — read-only, and the only route here that
    # relays third-party text rather than the operator's own decisions. It grants
    # nothing and is not policy: the page uses it to offer real tool names to pick
    # from, and a server that invents one gets it listed, never permitted.
    ("GET", re.compile(r"^/api/mcp/inventory$")),
    ("GET", re.compile(r"^/api/mcp/rules$")),
    # This one GRANTS, and it is the widest thing on this list by consequence: an
    # `allow` here lets the agent call that tool with no hold and no click, on a
    # surface whose payloads are arbitrary JSON. Same class as `POST
    # /api/egress/rules`, and it arrives now rather than with the servers half
    # because writing a rule means naming a tool, and naming one blind is what the
    # inventory above exists to stop.
    ("POST", re.compile(r"^/api/mcp/rules$")),
    # Digit-bounded, like the egress rule ids and for the same reason: the segment
    # lands in a URL path, and a looser class would be a traversal primitive rather
    # than an id. An edit moves a rule between deny, ask and allow, so it grants in
    # exactly the way the collection POST does.
    ("POST", re.compile(r"^/api/mcp/rules/[0-9]{1,19}/edit$")),
    # Revoking a TOOL rule can only narrow — an unconfigured tool is denied, never
    # held — so unlike revoking an egress block this one cannot loosen anything.
    ("POST", re.compile(r"^/api/mcp/rules/[0-9]{1,19}/revoke$")),
    # Pinned allows: read, and taken back. No collection POST, because a pin is only
    # ever written by resolving a card, as a lease is. Revoking one narrows — the calls
    # it answered go back to their rule's card.
    ("GET", re.compile(r"^/api/mcp/pins$")),
    ("POST", re.compile(r"^/api/mcp/pins/[0-9]{1,19}/revoke$")),
    # Whole standing policy across every surface as one JSON file
    # (control-plane/DESIGN.md, "The policy export"). A read, anchored as the views
    # above are, and surface-unprefixed because it spans egress, repo and MCP policy
    # together.
    ("GET", re.compile(r"^/api/policy/export$")),
    ("GET", re.compile(r"^/api/config$")),
    ("POST", re.compile(r"^/api/saturation/ack$")),
)

# Relayed GETs refused cross-origin, as `guards.request_guard` refuses a state change.
# The stream alone, because it never ends: a few held open by another page use up the
# browser's connections to this host, and the operator's own page can no longer open
# its feed. Every other relayed GET ends at once, so it holds nothing.
_SAME_ORIGIN_READS = frozenset({"/approvals/stream"})

# Provenance headers a CLIENT must never be able to set, because the backend reads
# ACTOR_HEADER as this relay's own assertion about the browser. Stripped from every
# inbound request before ACTOR_HEADER is re-added with the real peer address —
# otherwise a caller could self-report as any actor and the audit record would
# faithfully repeat the lie. `host` is stripped for a different reason: httpx must
# set it for the backend.
ACTOR_HEADER = "x-dockade-actor"
_SPOOFABLE = {"host", ACTOR_HEADER, "x-forwarded-for", "x-forwarded-host",
              "x-forwarded-proto", "x-real-ip", "forwarded"}

# Hop-by-hop headers (RFC 9110 §7.6.1). They describe the CONNECTION they arrived on
# rather than the message, so a relay must not copy them onto its own connection —
# in EITHER direction. This used to be applied to responses only, which left the
# request side forwarding whatever the browser sent.
_HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate",
               "proxy-authorization", "te", "trailer", "transfer-encoding",
               "upgrade"}

# Framing this relay owns and must therefore not inherit from its caller.
#
# `content-length` is not hop-by-hop, and that is exactly why it needs saying: this
# relay reads the body and re-sends it, so httpx sets the length from the content it
# is given. A copied value that disagrees with that body is the classic
# request-smuggling primitive, not a cosmetic mismatch — and `transfer-encoding:
# chunked` arriving alongside a fixed-length re-send is the same hazard by the other
# spelling, which is why the hop-by-hop set above is applied to requests now too.
#
# `expect` is here for an unrelated reason: `expect: 100-continue` makes the backend
# wait for an interim response this relay never produces.
_STRIP_FRAMING = {"content-length", "expect"}

_STRIP_REQ = _SPOOFABLE | _HOP_BY_HOP | _STRIP_FRAMING
# Responses need the framing stripped (the body is re-streamed) but not `expect`,
# which is a request header and would be meaningless here.
_STRIP_RESP = _HOP_BY_HOP | {"content-length"}

# No schema or docs pages: what this server hands out stays the list a human wrote
# (tests/test_topology.py).
app = FastAPI(title="dockade control-plane UI",
              openapi_url=None, docs_url=None, redoc_url=None)
guards.install(app, NAME, ALLOWED_HOSTNAMES)

# timeout=None: the SSE stream (/approvals/stream) is long-lived; other calls are
# fast. Reused across requests for connection pooling to the backend.
# trust_env=False: a Docker client's `proxies` config injects proxy variables into every
# container, and the backend is on an internal network such a proxy is normally not on.
_client = httpx.AsyncClient(base_url=BACKEND, trust_env=False, timeout=None)  # noqa: S113 (deliberate — see above)


def _check_tasks_link(url: str) -> str:
    """Fail CLOSED at import on a link that is not an http(s) address: the page puts it
    in an `href`, where a `javascript:` URL would be script the CSP has to stop."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise RuntimeError(
            f"CONTROL_UI_TASKS_LINK={url!r} is not an http(s) address. Refusing to start "
            f"(fail closed). Set it to the tasks UI's, e.g. http://127.0.0.1:28091/.")
    return url


_check_tasks_link(TASKS_LINK)


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


# The two static files must be REVALIDATED on every load, and this is a correctness
# header rather than a performance one — which is why it is not in
# `guards.SECURITY_HEADERS` and not applied to relayed responses.
#
# `FileResponse` sends `Last-Modified` and `ETag` but no `Cache-Control`, and that
# combination is the trap: with no explicit policy a browser is free to apply
# HEURISTIC freshness — commonly a fraction of the file's age — and serve the script
# from cache without asking. So the page's own control logic silently runs a version
# behind, and the symptom is not an error but a MISRENDER. Observed: a page cached
# from before the tool surface drew every tool ask through the egress card builder,
# printing a literal "undefined" for the host it does not have, and offering the four
# egress actions — buttons the backend now refuses with a 400, because the action sets
# are per-surface. That is an operator looking at a real pending decision they cannot
# action, with nothing on screen to explain why.
#
# `no-cache`, NOT `no-store`: store it, but revalidate before use. The validators
# above are already there, so the ordinary case stays a 304 and costs one conditional
# request rather than a refetch of the whole file.
_REVALIDATE = {"cache-control": "no-cache"}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(UI_INDEX, media_type="text/html", headers=_REVALIDATE)


@app.get("/{name}.js")
def script(name: str) -> Response:
    """The page's behaviour, one module per request. Local static files — never a CDN
    reference, for the same reason the favicon is an inline data URI: a governance UI
    must not fetch its own control logic from a third party.

    Which makes staleness these files' failure mode rather than a third party's, and
    `_REVALIDATE` above is the answer to it."""
    path = _UI_MODULE_PATHS.get(f"{name}.js")
    if path is None:
        return PlainTextResponse("not found\n", status_code=404)
    return FileResponse(path, media_type="text/javascript", headers=_REVALIDATE)


def _relay_allowed(method: str, path: str) -> bool:
    return any(method == m and rx.fullmatch(path) for m, rx in _RELAY_ROUTES)


@app.get("/tasks-link")
def tasks_link() -> dict:
    """Where the tasks UI is, for the page's link to it. Served here, before the relay's
    catch-all, and never relayed: the backend has no say in it."""
    return {"url": TASKS_LINK}


# Annotated as the base Response, NOT `StreamingResponse | PlainTextResponse`: this
# handler genuinely returns either (a relay stream, or a guard refusal), but FastAPI
# derives a response MODEL from the return annotation and only skips that for a
# Response SUBCLASS — a union is not one, so annotating the union makes the app raise
# FastAPIError at import and the container never starts. Caught only by exercising
# real FastAPI; the stubbed unit tests ignore annotations entirely.
@app.api_route("/{path:path}", methods=["GET", "POST"])
async def proxy(path: str, request: Request) -> Response:
    """Relay an allowlisted path to the backend, streaming the response so the SSE
    approvals feed flows through unbuffered.

    The upstream is PINNED to BACKEND. `{path:path}` retains a leading slash for a
    request like `//evil.com/x` (captured as `/evil.com/x`), and the old `"/" +
    path` turned that back into `//evil.com/x` — a network-path reference httpx
    resolves against the base as a DIFFERENT authority (`http://evil.com/x`), i.e.
    a caller-controlled host override / SSRF primitive. Collapsing to a single
    leading slash keeps the request a plain absolute-path reference, so the host
    always stays BACKEND."""
    upstream_path = "/" + path.lstrip("/")
    method = request.method.upper()
    if not _relay_allowed(method, upstream_path):
        return guards.refuse(NAME, f"{method} {upstream_path} is not a relayed path")
    # Here and not in middleware, so it judges the path that is sent: `//approvals/stream`
    # relays to the stream too.
    if upstream_path in _SAME_ORIGIN_READS:
        foreign = guards.cross_origin(request)
        if foreign:
            return guards.refuse(NAME, f"cross-origin read of {upstream_path} ({foreign})")
    peer = getattr(request.client, "host", None) or "unknown"
    req = _client.build_request(
        method, upstream_path,
        params=request.query_params,
        content=await request.body(),
        # Strip client-supplied provenance, then assert the real peer ourselves.
        headers=[(k, v) for k, v in request.headers.items()
                 if k.lower() not in _STRIP_REQ] + [(ACTOR_HEADER, peer)],
    )
    try:
        resp = await _client.send(req, stream=True)
    except httpx.RequestError as exc:
        if method == "POST" and not isinstance(exc, _NOT_SENT):
            return _outcome_unknown(exc)
        # The backend is down, restarting, or unresolvable. Answer a clean 502 rather
        # than letting the exception surface as a 500 with a traceback.
        #
        # This is load-bearing for the SSE feed, not just tidiness. An EventSource
        # treats ANY non-200 as a PERMANENT close (readyState CLOSED, no built-in
        # retry), so a backend restart used to leave the page silently blind while its
        # status line still read "reconnecting…". stream.js now reconnects by hand from
        # CLOSED with backoff; a legible 502 is what it reconnects from.
        return PlainTextResponse(
            f"control-plane backend unreachable: {type(exc).__name__}\n",
            status_code=502)
    return StreamingResponse(
        resp.aiter_raw(),
        status_code=resp.status_code,
        headers={k: v for k, v in resp.headers.items()
                 if k.lower() not in _STRIP_RESP},
        background=BackgroundTask(resp.aclose),
    )


# The errors httpx raises before a request is on the wire, so the only ones after which
# a write is known not to have landed. Listed, so an error not named here counts as
# sent. The tasks UI's relay makes the same split; tasks-ui/DESIGN.md has the reasoning.
_NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)


def _outcome_unknown(exc: Exception) -> JSONResponse:
    """A write was sent and no answer came back, so it may have landed or not. JSON,
    since the page shows a refused write's `detail`."""
    return JSONResponse({"ok": False,
                         "detail": f"the control plane did not answer a write it was "
                                   f"sent ({type(exc).__name__}): it may have landed"},
                        status_code=504)


def main() -> None:
    # Here rather than at module scope, so the suite imports this with no uvicorn.
    import uvicorn

    network = guards.check_bind(
        BIND, UI_NET, name=NAME, bind_variable="CONTROL_UI_BIND",
        net_variable="CONTROL_UI_NET",
        why="The relay reaches the management API, so it is served on its control-ui-net "
            "address alone, where the loopback publish arrives, and on no leg another "
            "container shares.")
    # Proxy headers off: the peer the relay asserts as the actor, and the one OnlyFrom
    # admits, is the socket's.
    uvicorn.run(guards.OnlyFrom(app, network, NAME), host=BIND, port=PORT,
                proxy_headers=False, log_level="info")


if __name__ == "__main__":
    main()
