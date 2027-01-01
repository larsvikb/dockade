# SPDX-License-Identifier: Apache-2.0
"""Dependency-free import helpers for the governance modules under test.

The two governance modules import third-party packages at module scope that we
deliberately do NOT want to install just to unit-test pure decision logic:

  - ``proxies/egress/addon.py``  imports ``mitmproxy`` (for hook signatures,
    ``http.Response.make`` inside the async hooks, and the layers ``next_layer`` gives
    a tunnel). What mitmproxy does with those layers, ``tests/_egress_tunnel.py``
    checks on the real one.
  - ``control-plane/app.py``     imports ``fastapi`` / ``pydantic`` and builds a
    ``FastAPI`` app + ``BaseModel`` request models at import time.

So we install minimal stand-ins in ``sys.modules`` before import. The stubs only
need to satisfy the import + module-level construction; every function we assert
on uses the stdlib (``sqlite3``, ``socket``, ``threading``) or plain Python. This
keeps ``python -m unittest`` runnable with no pip installs (see DESIGN.md).

Both modules are loaded by absolute path (``control-plane`` has a hyphen, so it
is not importable as a package name) under a private module name.

``control-plane/app.py`` is itself the top of a small set of sibling modules
(``store``, ``policy``, ``holds``, ``ingest``, the ``api_*`` surfaces) that it
imports by plain name — the way any script does from its own directory. So the
loader puts that directory on
``sys.path`` before executing it, which is exactly what ``python app.py`` does for
the container. Tests reach a sibling through the app module (``cp.holds``), and
that indirection is load-bearing: rebinding a tunable has to happen on the module
whose functions READ it, so ``cp.holds.MAX_PENDING = 2`` works where a re-exported
``cp.MAX_PENDING = 2`` would silently not. The same holds for a handler's own
tunable: ``cp.api_views.AUDIT_GROUP_SCAN``, never ``cp.AUDIT_GROUP_SCAN``.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import types
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _install_mitmproxy_stub() -> None:
    if "mitmproxy" in sys.modules:
        return
    mitm = types.ModuleType("mitmproxy")
    http = types.ModuleType("mitmproxy.http")
    tls = types.ModuleType("mitmproxy.tls")

    class _Response:
        @staticmethod
        def make(*args, **kwargs):  # addon calls http.Response.make(...)
            return object()

    net = types.ModuleType("mitmproxy.net")
    net_tls = types.ModuleType("mitmproxy.net.tls")
    proxy = types.ModuleType("mitmproxy.proxy")
    commands = types.ModuleType("mitmproxy.proxy.commands")
    events = types.ModuleType("mitmproxy.proxy.events")
    layer = types.ModuleType("mitmproxy.proxy.layer")
    layers = types.ModuleType("mitmproxy.proxy.layers")

    class _CloseConnection:
        def __init__(self, connection):
            self.connection = connection

    class _RequestWakeup:
        def __init__(self, delay):
            self.delay = delay

    class _SendData:
        def __init__(self, connection, data):
            self.connection, self.data = connection, data

    class _DataReceived(_SendData):
        pass

    class _Layer:
        def __init__(self, context):  # the real one joins the stack it is built on
            self.context = context
            context.layers.append(self)

        def handle_event(self, event):  # the real one also waits on blocking commands
            return self._handle_event(event)

    class _TCPLayer(_Layer):
        def __init__(self, context, ignore=False):
            super().__init__(context)
            self.ignore = ignore
            self._handle_event = self.relay_messages

        def relay_messages(self, event):  # enough to tell it from a subclass's
            yield ("relayed", event)

    # The real predicate's answer for every input (mitmproxy 12.3.2, net/tls.py).
    net_tls.starts_like_tls_record = (
        lambda d: len(d) > 2 and d[0] == 0x16 and d[1] == 0x03 and d[2] <= 0x03)
    commands.CloseConnection = _CloseConnection
    commands.RequestWakeup = _RequestWakeup
    commands.SendData = _SendData
    events.Event = object
    events.Start = type("Start", (), {})
    events.Wakeup = type("Wakeup", (), {})
    events.DataReceived = _DataReceived
    layer.Layer = _Layer
    layer.NextLayer = object
    layer.CommandGenerator = {None: object}  # only ever subscripted, in annotations
    layers.TCPLayer = _TCPLayer
    layers.ServerTLSLayer = type("ServerTLSLayer", (_Layer,), {})
    layers.ClientTLSLayer = type("ClientTLSLayer", (_Layer,), {})

    http.Response = _Response
    http.HTTPFlow = object
    tls.ClientHello = object
    tls.ClientHelloData = object
    mitm.http = http
    mitm.tls = tls
    sys.modules["mitmproxy"] = mitm
    sys.modules["mitmproxy.http"] = http
    sys.modules["mitmproxy.tls"] = tls
    for module in (net, net_tls, proxy, commands, events, layer, layers):
        sys.modules[module.__name__] = module
        parent, _, name = module.__name__.rpartition(".")
        setattr(sys.modules[parent], name, module)


def _route_recorder(method: str):
    """A stub route decorator that REMEMBERS what it registered.

    The control plane serves separate apps, and which app a handler lands on is a
    security property (see the module docstring in control-plane/app.py). Identity
    decorators would make that partition invisible to the suite, so the stub records
    ``(method, path)`` per app or router instance, ``include_router`` carries a
    router's into the app, and a test asserts the split directly, instead of
    asserting a constant that merely claims to describe the decorators."""
    def route(self, path, *_args, **_kwargs):
        def register(fn):
            self.__dict__.setdefault("routes", []).append((method, path))
            return fn
        return register
    return route


def _record_middleware(self, kind):
    """A stub ``middleware`` that keeps each registered ``(kind, fn)`` in
    ``middlewares``, so a test asserts which apps carry ``_body_cap`` and at which
    cap."""
    def register(fn):
        self.__dict__.setdefault("middlewares", []).append((kind, fn))
        return fn
    return register


def _record_exception_handler(self, exc_class):
    """A stub ``exception_handler`` that keeps what it registered in
    ``exception_handlers``, the attribute FastAPI keeps it in, so a test asserts which
    handler an app answers an exception with."""
    def register(fn):
        self.__dict__.setdefault("exception_handlers", {})[exc_class] = fn
        return fn
    return register


def _include_router(self, router, *_args, **_kwargs) -> None:
    """Copy a router's recorded routes into the app, so the app's ``routes`` is what
    that listener serves. The pinned FastAPI (control-plane/requirements.txt)
    resolves an included router lazily instead; copying gives the same answer
    because every route is registered at import, before app.py includes the router."""
    self.__dict__.setdefault("routes", []).extend(getattr(router, "routes", []))


def _install_recording_routes(klass) -> None:
    """Force the recording decorators onto whichever FastAPI stub exists.

    Deliberately overwrites rather than filling gaps: test discovery order is
    arbitrary, and ``tests/test_control_plane_ui.py`` installs its own stub with
    plain identity decorators. If that one loaded first, the route partition would
    silently stop being asserted — a guard that quietly does nothing is the exact
    failure this repo keeps rejecting elsewhere."""
    klass.get = _route_recorder("GET")
    klass.post = _route_recorder("POST")
    klass.include_router = _include_router
    # `on_event` and `api_route` stay identity; `middleware` is forced below on
    # `FastAPI` so tests can verify `_body_cap` registration.
    for name in ("middleware", "on_event", "api_route"):
        if not hasattr(klass, name):
            setattr(klass, name, staticmethod(lambda *_a, **_k: (lambda fn: fn)))


def _install_lifespan_recorder(klass) -> None:
    """Record ``lifespan`` passed to ``FastAPI(...)``, forced onto whichever stub
    loaded first — same reason ``_install_recording_routes`` overwrites."""
    if getattr(klass.__init__, "_records_lifespan", False):
        return
    orig_init = klass.__init__

    def __init__(self, *args, **kwargs):
        orig_init(self, *args, **kwargs)
        self.lifespan = kwargs.get("lifespan")

    __init__._records_lifespan = True
    klass.__init__ = __init__


def _install_fastapi_stub() -> None:
    """Install — or COMPLETE — the shared fastapi/pydantic stubs.

    Additive, not all-or-nothing. ``tests/test_control_plane_ui.py`` installs a
    fastapi stub of its own (it needs ``api_route`` and ``middleware``, which the
    control plane does not), and whichever test module imports first owns
    ``sys.modules``. This used to return early on finding one, which left the
    control plane unimportable in that order because ``pydantic`` was never
    installed — invisible only because ``test_control_plane_api`` sorts before
    ``test_control_plane_ui``. Filling gaps instead means neither module cares who
    got there first."""
    def _decorator(*_args, **_kwargs):
        return lambda fn: fn

    class FastAPI:
        def __init__(self, *args, **kwargs):
            self.routes: list[tuple[str, str]] = []

        on_event = staticmethod(_decorator)
        get = _route_recorder("GET")
        post = _route_recorder("POST")

    class APIRouter:
        def __init__(self, *args, **kwargs):
            self.routes: list[tuple[str, str]] = []

    class Request:  # only referenced in a handler signature
        pass

    fa = sys.modules.get("fastapi")
    if fa is None:
        fa = types.ModuleType("fastapi")
        sys.modules["fastapi"] = fa
    if not hasattr(fa, "FastAPI"):
        fa.FastAPI = FastAPI
    if not hasattr(fa, "Request"):
        fa.Request = Request
    if not hasattr(fa, "APIRouter"):
        fa.APIRouter = APIRouter
    _install_recording_routes(fa.FastAPI)
    _install_recording_routes(fa.APIRouter)
    _install_lifespan_recorder(fa.FastAPI)
    fa.FastAPI.exception_handler = _record_exception_handler
    fa.FastAPI.middleware = _record_middleware

    responses = sys.modules.get("fastapi.responses")
    if responses is None:
        responses = types.ModuleType("fastapi.responses")

    class _Resp:
        """Enough of a Starlette response to assert on: the handlers return these,
        and tests check the status. ``status_code`` mirrors the real attribute so a
        test never has to reach into ``kwargs`` (and so this stub stays usable by the
        control-plane-ui tests, which share whichever fastapi stub loads first).

        ``headers`` is a plain dict standing in for Starlette's ``MutableHeaders``:
        the UIs' ``security_headers`` middleware writes the CSP onto whatever
        response it wraps, refusals included, so a response object without it is not
        enough of a response to test that path."""

        def __init__(self, *args, **kwargs):
            self.args, self.kwargs = args, kwargs
            self.status_code = kwargs.get("status_code", 200)
            self.body = args[0] if args else None
            self.headers = dict(kwargs.get("headers") or {})

    for name in ("JSONResponse", "PlainTextResponse", "StreamingResponse",
                 "FileResponse", "Response"):
        if not hasattr(responses, name):
            setattr(responses, name, _Resp)
    fa.responses = responses
    sys.modules["fastapi.responses"] = responses

    if "starlette.background" not in sys.modules:
        background = types.ModuleType("starlette.background")

        class BackgroundTask:
            """What a response is given to run once it has been sent. Nothing here sends
            one, so a test calls ``func`` itself, when it means the reply to be out."""

            def __init__(self, func, *args, **kwargs):
                self.func, self.args, self.kwargs = func, args, kwargs

        background.BackgroundTask = BackgroundTask
        sys.modules.setdefault("starlette", types.ModuleType("starlette"))
        sys.modules["starlette.background"] = background

    # The gateway hands its blocking handler to starlette's threadpool so one slow tool
    # call cannot stall the event loop. Only the import needs satisfying here: the
    # handler that uses it is the thin adapter, and everything it calls is tested
    # directly.
    concurrency = sys.modules.get("fastapi.concurrency")
    if concurrency is None:
        concurrency = types.ModuleType("fastapi.concurrency")
    if not hasattr(concurrency, "run_in_threadpool"):
        async def run_in_threadpool(fn, *args, **kwargs):
            return fn(*args, **kwargs)
        concurrency.run_in_threadpool = run_in_threadpool
    fa.concurrency = concurrency
    sys.modules["fastapi.concurrency"] = concurrency

    # The task registry's operator API and the control plane answer FastAPI's
    # validation failures themselves; each handler is tested by calling it with one
    # of these.
    exceptions = sys.modules.get("fastapi.exceptions")
    if exceptions is None:
        exceptions = types.ModuleType("fastapi.exceptions")
    if not hasattr(exceptions, "RequestValidationError"):
        class RequestValidationError(Exception):
            def __init__(self, errors=()):
                super().__init__(errors)
                self._errors = list(errors)

            def errors(self):
                return self._errors
        exceptions.RequestValidationError = RequestValidationError
    fa.exceptions = exceptions
    sys.modules["fastapi.exceptions"] = exceptions

    # And Starlette's own, raised for what it turns away before a route runs (an
    # unknown path, a body it cannot parse), which that API answers in its shape too.
    starlette = sys.modules.setdefault("starlette", types.ModuleType("starlette"))
    starlette_exceptions = sys.modules.get("starlette.exceptions")
    if starlette_exceptions is None:
        starlette_exceptions = types.ModuleType("starlette.exceptions")
    if not hasattr(starlette_exceptions, "HTTPException"):
        class HTTPException(Exception):
            def __init__(self, status_code, detail=None, headers=None):
                super().__init__(status_code, detail)
                self.status_code, self.detail, self.headers = status_code, detail, headers
        starlette_exceptions.HTTPException = HTTPException
    starlette.exceptions = starlette_exceptions
    sys.modules["starlette.exceptions"] = starlette_exceptions

    class BaseModel:
        """Enough of pydantic for the control plane's request/response models to
        be constructed directly in tests: apply class-declared field defaults
        (annotations that have a value, e.g. ``port: int | None = None``) first, then
        override with kwargs. Fields without a default that aren't passed stay
        unset (accessing one raises, mirroring a required field)."""

        def __init__(self, **kwargs):
            for klass in reversed(type(self).__mro__):
                for name in getattr(klass, "__annotations__", {}):
                    if name not in kwargs and hasattr(klass, name):
                        setattr(self, name, getattr(klass, name))
            for k, v in kwargs.items():
                setattr(self, k, v)

    pydantic = sys.modules.get("pydantic")
    if pydantic is None:
        pydantic = types.ModuleType("pydantic")
        sys.modules["pydantic"] = pydantic
    if not hasattr(pydantic, "BaseModel"):
        pydantic.BaseModel = BaseModel
    # Names a model's annotations use; the stub validates nothing, so the plain types
    # stand in for the strict ones, and a config is the dict it is in pydantic.
    for name, stand_in in (("StrictInt", int), ("StrictBool", bool), ("ConfigDict", dict)):
        if not hasattr(pydantic, name):
            setattr(pydantic, name, stand_in)


def _load(name: str, relpath: str) -> types.ModuleType:
    path = ROOT / relpath
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_egress_addon() -> types.ModuleType:
    _install_mitmproxy_stub()
    return _load("dockade_egress_addon", "proxies/egress/addon.py")


def load_instructions_renderer() -> types.ModuleType:
    return _load("dockade_render_instructions", "sandbox-common/instructions/render.py")


def load_control_plane() -> types.ModuleType:
    _install_fastapi_stub()
    # app.py imports its siblings by plain name, so its own directory has to be
    # importable — the position `python app.py` gives it in the container.
    pkg_dir = str(ROOT / "control-plane")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    module = _load("dockade_control_plane", "control-plane/app.py")
    # Every sibling reachable as ``cp.<name>`` whether or not app.py imports it, since
    # app.py imports only what the process needs. These attributes would mask app.py
    # using a name it never imported; `make lint` (pyflakes) is what catches that.
    for path in sorted((ROOT / "control-plane").glob("*.py")):
        if not hasattr(module, path.stem):
            setattr(module, path.stem, importlib.import_module(path.stem))
    return module


def use_control_store(cp: types.ModuleType, db_path: str, seed_path: str) -> None:
    """Point the control plane's store at a test module's own database and seed file.

    ``store`` is imported by plain name, so one process has one, and the
    ``CONTROL_DB``/``CONTROL_SEED`` it read at import are those of whichever test
    module loaded the control plane first. Discovery imports every module before it
    runs any test, so a module calls this from ``setUpModule``, which unittest runs
    before that module's first test, in the suite and run alone.

    It rebinds the two paths rather than reloading ``store``: a reload re-reads the
    environment, which holds the last-imported module's values unless they are set
    back first, and it re-executes all of store.py where only these two paths need
    changing. Nothing restores them afterwards: no later module depends on them, since
    the others that read the store rebind its path per test."""
    cp.store.DB_PATH = db_path
    cp.store.SEED_PATH = seed_path


def load_inventory() -> types.ModuleType:
    """The control plane's in-memory tool inventory, fresh per call.

    A fresh module each time IS the isolation: the inventory is module-level state by
    design (it must be shared across the listeners in the one process), so tests
    that shared one instance would leak a previous case's servers into the next."""
    pkg_dir = str(ROOT / "control-plane")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    return _load(f"dockade_inventory_{len(sys.modules)}", "control-plane/inventory.py")


def load_discovery(env: dict[str, str] | None = None) -> types.ModuleType:
    """The gateway's discovery module alone, without importing the app.

    Separate from ``load_tool_gateway`` because the two read different environments
    and a test that varies one must not have to satisfy the other's bind guard. Same
    fresh-name-per-call rule, and for the same reason: these constants resolve at
    module scope. Its siblings ``outcomes`` and ``sessions`` resolve by plain name, as
    in the container."""
    pkg_dir = str(ROOT / "tool-gateway")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    previous = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    # Its sibling ``sessions`` holds which servers need a session, so a cached one
    # would carry one test's marks into the next: dropped, each load starts with none.
    sys.modules.pop("sessions", None)
    try:
        name = f"dockade_discovery_{len(sys.modules)}"
        return _load(name, "tool-gateway/discovery.py")
    finally:
        for key, was in previous.items():
            if was is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = was


def load_surface() -> types.ModuleType:
    """The gateway's curated tool surface, fresh per call.

    Fresh for the reason ``load_inventory`` is: the published listing is module-level
    state because one thread writes it and another serves from it, so a shared instance
    would let one test's roster answer another's ``listing()``."""
    pkg_dir = str(ROOT / "tool-gateway")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    return _load(f"dockade_surface_{len(sys.modules)}", "tool-gateway/surface.py")


def load_execute(env: dict[str, str] | None = None) -> types.ModuleType:
    """The gateway's executing half, fresh per call.

    Fresh because it imports ``surface``, whose published listing is module state — a
    cached instance would share one roster across tests. ``env`` is applied at import
    for the reason ``load_discovery`` takes one: the timeouts resolve at module scope,
    exactly as they do in the container."""
    pkg_dir = str(ROOT / "tool-gateway")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    previous = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    try:
        return _load(f"dockade_execute_{len(sys.modules)}", "tool-gateway/execute.py")
    finally:
        for key, was in previous.items():
            if was is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = was


def load_outcomes(env: dict[str, str] | None = None) -> types.ModuleType:
    """The gateway's outcome stream, fresh per call.

    Fresh because module state resets per import (``AUDIT_PATH``, the caps and the
    ``_to_file`` / ``_content_to_file`` flags). The ``tool-gateway.audit`` and
    ``tool-gateway.content`` loggers are process-wide, so each test removes the
    handlers it attaches, as ``tests/test_tool_outcomes.py`` does. ``env`` is applied
    at import because ``AUDIT_PATH`` and the caps resolve at module scope, exactly as
    they do in the container.

    The content file is OFF unless ``env`` names one: its default is the container's
    path, which a test process cannot create."""
    env = {"GATEWAY_CONTENT_LOG": "", **(env or {})}
    pkg_dir = str(ROOT / "tool-gateway")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    previous = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    try:
        return _load(f"dockade_outcomes_{len(sys.modules)}",
                     "tool-gateway/outcomes.py")
    finally:
        for key, was in previous.items():
            if was is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = was


def load_gateway_settings() -> types.ModuleType:
    """The gateway's checked readers for numeric settings. They read the environment when
    called, so a test sets it around the call."""
    return _load(f"dockade_gateway_settings_{len(sys.modules)}",
                 "tool-gateway/gateway_settings.py")


def load_held(env: dict[str, str] | None = None) -> types.ModuleType:
    """The gateway's held results, fresh per call, with ``env`` applied at import for the
    reason ``load_discovery`` takes one. ``load_execute``'s own ``held`` is the cached
    plain-name import, which would keep the first load's bounds."""
    pkg_dir = str(ROOT / "tool-gateway")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    previous = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    try:
        return _load(f"dockade_held_{len(sys.modules)}", "tool-gateway/held.py")
    finally:
        for key, was in previous.items():
            if was is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = was


def load_call_tasks(env: dict[str, str] | None = None) -> types.ModuleType:
    """The gateway's held calls followed as tasks, for ``load_held``'s reasons."""
    pkg_dir = str(ROOT / "tool-gateway")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    with mock.patch.dict(os.environ, env or {}):
        return _load(f"dockade_call_tasks_{len(sys.modules)}",
                     "tool-gateway/call_tasks.py")


def load_protocol() -> types.ModuleType:
    """The gateway's MCP wire. Stateless, so one instance is reusable — loaded through
    here anyway so no test has to know where the file lives."""
    return _load("dockade_protocol", "tool-gateway/protocol.py")


def load_agent_modern() -> types.ModuleType:
    """The 2026-07-28 half of the agent's wire. Stateless like ``load_protocol``'s; its
    ``protocol`` and ``modern`` are the plain-name imports it holds."""
    pkg_dir = str(ROOT / "tool-gateway")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    return _load("dockade_agent_modern", "tool-gateway/agent_modern.py")


def load_tool_gateway(env: dict[str, str] | None = None) -> types.ModuleType:
    """The MCP gateway, with its bind-guard environment applied at import.

    Takes an ``env`` because the thing worth testing here resolves at MODULE
    SCOPE: ``GATEWAY_AGENT_BIND`` and ``GATEWAY_BIND_FORBIDDEN`` are read into
    constants when the module executes, exactly as they are in the container,
    where the process is started once with a fixed environment. Rebinding them
    afterwards would test a configuration the gateway can never actually be in.

    Reloaded under a fresh module name per call for the same reason — a cached
    module would carry the previous call's constants and quietly answer for the
    wrong configuration."""
    _install_fastapi_stub()
    # app.py imports `discovery` by plain name, the way any script does from its own
    # directory — the same arrangement load_control_plane makes for its siblings.
    pkg_dir = str(ROOT / "tool-gateway")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    previous = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    try:
        name = f"dockade_tool_gateway_{len(sys.modules)}"
        return _load(name, "tool-gateway/app.py")
    finally:
        for key, was in previous.items():
            if was is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = was


def load_git_service(env: dict[str, str] | None = None) -> types.ModuleType:
    """The git service (``proxies/git/app.py``), stdlib only, with ``env`` applied at
    import, fresh per call: its settings are read into constants when the module
    executes, as ``load_tool_gateway`` says of the gateway's."""
    previous = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    try:
        return _load(f"dockade_git_service_{len(sys.modules)}", "proxies/git/app.py")
    finally:
        for key, was in previous.items():
            if was is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = was


def load_task_registry() -> types.SimpleNamespace:
    """The task registry's store modules, imported by plain name as they import each
    other. The store is wherever ``taskdb.DB_PATH`` points when a call runs, so a test
    rebinds it and calls ``taskdb.init()`` for a store of its own."""
    pkg_dir = str(ROOT / "task-registry")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    return types.SimpleNamespace(**{
        name: importlib.import_module(name)
        for name in ("taskdb", "tasks", "claims", "notes", "plans", "reads",
                     "agent_moves", "operator_moves")})


def load_task_registry_agent_api() -> types.SimpleNamespace:
    """The task registry's store with its agent listener on top: ``agent_api`` imports
    ``fastapi``, so the shared stubs go in first."""
    _install_fastapi_stub()
    reg = load_task_registry()
    reg.agent_tools = importlib.import_module("agent_tools")
    reg.agent_api = importlib.import_module("agent_api")
    return reg


def load_operator_api() -> types.ModuleType:
    """The task registry's operator API, over the shared fastapi stub, whose route
    recorder lets a test pin exactly what the app serves."""
    _install_fastapi_stub()
    load_task_registry()
    return importlib.import_module("operator_api")


def load_task_registry_serve() -> types.ModuleType:
    """The task registry's entry, with both apps under it. It imports uvicorn only
    inside ``main``, so a test puts a recording one in ``sys.modules`` first."""
    load_task_registry_agent_api()
    load_operator_api()
    return importlib.import_module("serve")


def load_task_registry_backup() -> types.SimpleNamespace:
    """The task registry's store with ``backup`` and ``export``, which ``make backup``
    and ``make restore-tasks`` run in a container from its image."""
    reg = load_task_registry()
    reg.backup = importlib.import_module("backup")
    reg.export = importlib.import_module("export")
    return reg
