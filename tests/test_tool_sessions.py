# SPDX-License-Identifier: Apache-2.0
"""Discovery against a server that needs a session (tool-gateway/sessions.py).

Through the real ``reconcile``, ``list_tools`` and ``post``, and urllib over loopback,
against a hand-written stand-in that answers as the reference SDK was measured to
(NOTES.md, "A stateful MCP server refuses a request without its session"): a request
without a session gets a 400, ``initialize`` issues one, an unknown session gets a 404.
Its ``era`` says whether it also, or only, speaks revision 2026-07-28 (NOTES.md, "The
reference SDK's servers and MCP revision 2026-07-28"). getaddrinfo is patched to
loopback, as in tests/test_tool_discovery.py.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import http.server
import io
import json
import sys
import threading
import time
import tracemalloc
import unittest
from unittest import mock

from _loader import load_control_plane, load_discovery

TOOLS = [{"name": "get_widget", "inputSchema": {"type": "object"},
          "annotations": {"readOnlyHint": True}}]

#: ``init_result``'s default: the result built from ``offer``.
_BUILT = object()

#: What the knobs a test turns case by case are set back to.
DEFAULTS = {"offer": None, "issue": "sid-0123456789abcdef", "init_error": False,
            "init_error_id": False, "init_status": None, "initialized_status": 202,
            "init_result": _BUILT, "init_reason": None, "init_body": None,
            "init_raw": None,
            "session_list_error": None, "session_list_body": None,
            "session_list_raw": None, "list_error": None, "answer_raw": None,
            "ping": False}

#: What a request in the envelope of 2026-07-28 is recorded as.
ENVELOPE = "envelope tools/list"

#: The requests of a round that opens a session on a server speaking only the handshake.
OPENING = ["tools/list", ENVELOPE, "initialize", "notifications/initialized",
           "tools/list"]

#: An id ``repr`` and JSON both escape, long enough for a cut to fall inside it.
AWKWARD = "sid-a\\b'c\"d-" + "z" * 60
AWKWARD_HASH = hashlib.sha256(AWKWARD.encode()).hexdigest()[:12]

#: The 400 a stateful server answers a sessionless request with, as the status reads.
REFUSED = "HTTP 400 from mcp-acme — 'Bad Request'"


class _Server:
    """A stand-in streamable-HTTP MCP server on loopback: threaded, HTTP/1.1, each
    reply SSE. Stateful unless ``stateless`` is set. Every POST is recorded, with its
    method (None for an answer to a request the server sent, ``ENVELOPE`` for a
    ``tools/list`` in the envelope), its session headers and its parsed body.

    ``era``: `handshake` refuses the envelope as it does any request without a session;
    `dual` answers it as well as serving sessions; `modern` answers nothing else. The
    last two hold each header of the envelope to the body. ``envelope`` answers it in
    place of either, always: a status, the JSON-RPC message's own members, if any, and
    any headers; or the bytes that answer it in place of an HTTP reply.

    Knobs, read per request: ``issue`` (a session id, or None to issue none), ``offer``
    (the version ``initialize`` counter-offers; None echoes the request's),
    ``init_result`` (what ``initialize`` returns as its result, in place of one built
    from ``offer``), ``init_error`` (True, or the JSON-RPC error itself),
    ``init_error_id`` (that error reply issues ``issue`` too), ``init_status`` (an HTTP
    status ``initialize`` is refused with), ``init_reason`` (that refusal's reason
    phrase, the refusal issuing ``issue`` too), ``init_body`` (what ``initialize``
    answers in place of a message, issuing ``issue``: a Content-Type and the bytes),
    ``init_raw`` (bytes that answer ``initialize`` in place of an HTTP reply),
    ``initialized_status``, ``session_list_status`` (answered once to a ``tools/list``
    under a known session), ``session_list_error`` (a JSON-RPC error answering it, every
    time), ``session_list_body`` (what answers it in place of a message: a Content-Type,
    the bytes and any headers), ``session_list_raw`` (bytes that answer it in place of
    an HTTP reply), ``answer_raw`` (bytes that reply to an answer to a request the
    server sent, in place of a 202), ``list_error`` (a JSON-RPC error answering a
    ``tools/list`` while ``stateless``), ``expire_after_init`` (every session forgotten
    once ``initialized`` lands), ``ping`` (a ping sent on the stream of a ``tools/list``
    under a session, held until answered), ``stall`` (seconds to wait before answering,
    keyed by step: ``list``, ``envelope``, ``refusal`` (after ``envelope``'s bytes),
    ``session-list``, ``initialize``, ``body``, ``initialized``, ``answer``) and
    ``delay`` (the same for every step)."""

    WAIT = 5

    def __init__(self, test):
        self.requests: list[dict] = []
        self.deletes: list[dict] = []
        self.sessions: set[str] = set()
        self.stateless = False
        self.era = "handshake"
        self.envelope = None
        self.issue = "sid-0123456789abcdef"
        self.offer = None
        self.init_result = _BUILT
        self.init_error = False
        self.init_error_id = False
        self.init_status = None
        self.init_reason = None
        self.init_body = None
        self.init_raw = None
        self.session_list_error = None
        self.session_list_body = None
        self.session_list_raw = None
        self.list_error = None
        self.answer_raw = None
        self.initialized_status = 202
        self.session_list_status = None
        self.delete_status = 200
        self.delete_reason = None
        self.delete_hook = None
        self.expire_after_init = False
        self.ping = False
        self.stall: dict[str, float] = {}
        self.delay = 0.0
        self.changed = threading.Condition()
        upstream = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                message = json.loads(raw)
                method = message.get("method")
                if self.headers.get("MCP-Protocol-Version") == "2026-07-28":
                    method = f"envelope {method}"
                sid = self.headers.get("Mcp-Session-Id")
                with upstream.changed:
                    upstream.requests.append({
                        "method": method, "session": sid,
                        "version": self.headers.get("MCP-Protocol-Version"),
                        "headers": list(self.headers.items()), "raw": raw,
                        "message": message})
                    upstream.changed.notify_all()
                self.close_connection = True
                with contextlib.suppress(OSError):
                    upstream.handle(self, method, sid, message)

            def do_DELETE(self):
                sid = self.headers.get("Mcp-Session-Id")
                with upstream.changed:
                    upstream.deletes.append({
                        "path": self.path,
                        "session": sid,
                        "version": self.headers.get("MCP-Protocol-Version"),
                        "auth": self.headers.get("Authorization"),
                        "headers": dict(self.headers.items()),
                        "port": upstream.port,
                    })
                    upstream.changed.notify_all()
                self.close_connection = True
                with contextlib.suppress(OSError):
                    if upstream.delete_hook is not None:
                        upstream.delete_hook(self, sid)
                        return
                    upstream.wait("delete")
                    if isinstance(upstream.delete_status, dict):
                        status = upstream.delete_status.get(sid, 200)
                    else:
                        status = upstream.delete_status
                    reason = (upstream.delete_reason(sid)
                              if callable(upstream.delete_reason)
                              else upstream.delete_reason)
                    if status is None:
                        return
                    if 200 <= status < 300:
                        upstream.sessions.discard(sid)
                    self.send_response(status, reason)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def reply(self, status, message=None, headers=()):
                body = (b"" if message is None
                        else b"data: " + json.dumps(message).encode() + b"\n\n")
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                if message is not None:
                    self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()

            def answer(self, content_type, body, headers=()):
                self.send_response(200)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if "body" in upstream.stall:
                    self.wfile.flush()
                    time.sleep(upstream.stall["body"])
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        server.block_on_close = False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        test.addCleanup(server.server_close)
        test.addCleanup(server.shutdown)
        self.port = server.server_address[1]

    def wait(self, step):
        time.sleep(self.delay + self.stall.get(step, 0.0))

    def handle(self, handler, method, sid, message):
        if method is None:
            self.wait("answer")
            if self.answer_raw is not None:
                handler.wfile.write(self.answer_raw)
                return
            handler.reply(202)
            return
        if method.startswith("envelope "):
            self.wait("envelope")
            self.answer_envelope(handler, message)
            return
        if self.era == "modern":
            self.wait("list")
            handler.reply(400, {"jsonrpc": "2.0", "id": message.get("id"), "error": {
                "code": -32602, "message": "params._meta must carry the envelope"}})
            return
        if method == "initialize":
            self.wait("initialize")
            if self.init_reason is not None:
                handler.send_response(self.init_status, self.init_reason)
                handler.send_header("Mcp-Session-Id", self.issue)
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return
            if self.init_body is not None:
                handler.answer(*self.init_body, [("Mcp-Session-Id", self.issue)])
                return
            if self.init_raw is not None:
                handler.wfile.write(self.init_raw)
                return
            if self.init_status is not None:
                handler.reply(self.init_status)
                return
            params = message.get("params") or {}
            headers = []
            if (not self.stateless and self.issue is not None
                    and (self.init_error_id or not self.init_error)):
                self.sessions.add(self.issue)
                headers.append(("Mcp-Session-Id", self.issue))
            if self.init_error or not isinstance(params.get("clientInfo"), dict):
                handler.reply(200, {"jsonrpc": "2.0", "id": message["id"],
                                    "error": self.init_error
                                    if isinstance(self.init_error, dict)
                                    else {"code": -32602,
                                          "message": "bad initialize"}}, headers)
                return
            result = {"protocolVersion": self.offer or params["protocolVersion"],
                      "capabilities": {"tools": {}},
                      "serverInfo": {"name": "acme", "version": "1"}}
            if self.init_result is not _BUILT:
                result = self.init_result
            handler.reply(200, {"jsonrpc": "2.0", "id": message["id"],
                                "result": result}, headers)
            return
        if method == "notifications/initialized":
            self.wait("initialized")
            if sid not in self.sessions:
                handler.reply(404)
                return
            if self.expire_after_init:
                self.sessions.clear()
            handler.reply(self.initialized_status)
            return
        if self.stateless:
            self.wait("list")
            if self.list_error is not None:
                handler.reply(200, {"jsonrpc": "2.0", "id": message["id"],
                                    "error": self.list_error})
                return
        elif sid is None:
            self.wait("list")
            handler.reply(400, {"jsonrpc": "2.0", "id": "server-error",
                                "error": {"code": -32600,
                                          "message": "Bad Request: Missing session ID"}})
            return
        else:
            self.wait("session-list")
            if sid not in self.sessions:
                handler.reply(404, {"jsonrpc": "2.0", "id": "server-error",
                                    "error": {"code": -32600,
                                              "message": "Session not found"}})
                return
            if self.session_list_status is not None:
                status, self.session_list_status = self.session_list_status, None
                handler.reply(status)
                return
            if self.session_list_error is not None:
                handler.reply(200, {"jsonrpc": "2.0", "id": message["id"],
                                    "error": self.session_list_error})
                return
            if self.session_list_body is not None:
                handler.answer(*self.session_list_body)
                return
            if self.session_list_raw is not None:
                handler.wfile.write(self.session_list_raw)
                return
            if self.ping:
                self.stream_with_ping(handler, message)
                return
        handler.reply(200, {"jsonrpc": "2.0", "id": message["id"],
                            "result": {"tools": TOOLS}})

    def answer_envelope(self, handler, message):
        if isinstance(self.envelope, bytes):
            handler.wfile.write(self.envelope)
            handler.wfile.flush()
            self.wait("refusal")
            return
        if self.envelope is not None:
            status, members, *headers = self.envelope
            handler.reply(status, None if members is None else {
                "jsonrpc": "2.0", "id": message["id"], **members}, headers)
            return
        if self.era == "handshake":
            handler.reply(400, {"jsonrpc": "2.0", "id": "server-error",
                                "error": {"code": -32600,
                                          "message": "Bad Request: Missing session ID"}})
            return
        meta, sent = message["params"]["_meta"], handler.headers
        if (sent.get("Mcp-Session-Id") is not None
                or sent["Mcp-Method"] != message["method"]
                or sent["MCP-Protocol-Version"]
                != meta["io.modelcontextprotocol/protocolVersion"]
                or meta["io.modelcontextprotocol/clientCapabilities"] != {}):
            handler.reply(400, {"jsonrpc": "2.0", "id": message["id"],
                                "error": {"code": -32020, "message": "mismatch"}})
            return
        handler.reply(200, {"jsonrpc": "2.0", "id": message["id"], "result": {
            "resultType": "complete", "tools": TOOLS, "ttlMs": 0,
            "cacheScope": "private"}})

    def stream_with_ping(self, handler, message):
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        handler.send_header("Transfer-Encoding", "chunked")
        handler.end_headers()

        def chunk(data):
            handler.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            handler.wfile.flush()

        def event(body):
            chunk(b"data: " + json.dumps(body).encode() + b"\n\n")

        event({"jsonrpc": "2.0", "id": "ping-1", "method": "ping"})
        with self.changed:
            self.changed.wait_for(lambda: self.answers(), timeout=self.WAIT)
        event({"jsonrpc": "2.0", "id": message["id"], "result": {"tools": TOOLS}})
        handler.wfile.write(b"0\r\n\r\n")

    def answers(self) -> list[dict]:
        return [r for r in self.requests if r["method"] is None]

    def methods(self, since: int = 0) -> list[str | None]:
        return [r["method"] for r in self.requests[since:]]


class SessionTests(unittest.TestCase):

    def setUp(self):
        self.load(timeout="3")
        self.upstream = _Server(self)
        self.entry = {"server": "mcp-acme",
                      "auth": {"type": "header", "header": "Authorization",
                               "template": "Bearer {secret}"},
                      "endpoint": {"port": self.upstream.port, "path": "/mcp"},
                      "tools": [{"tool": "get_widget", "action": "allow"}]}
        patcher = mock.patch(
            "socket.getaddrinfo",
            lambda host, port, *_a, **_k: [(2, 1, 6, "", ("127.0.0.1", port))])
        patcher.start()
        self.addCleanup(patcher.stop)

    def load(self, timeout: str):
        self.discovery = load_discovery({"GATEWAY_MCP_NET": "127.0.0.0/8",
                                         "GATEWAY_DISCOVERY_TIMEOUT": timeout})
        self.discovery.read_secret = lambda server: "token-1"

    def round(self) -> tuple[dict, list[str]]:
        """One reconcile of the entry, with its log lines."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = self.discovery.reconcile(self.entry)
        return result, out.getvalue().splitlines()

    def marked(self) -> bool:
        return self.discovery.sessions.marked("mcp-acme")

    def opened(self, verb: str = "opened", sid: str = "sid-0123456789abcdef",
               version: str = "2025-06-18") -> str:
        digest = hashlib.sha256(sid.encode()).hexdigest()[:12]
        tail = ", the last having expired" if verb == "re-opened" else ""
        return (f"tool-gateway: mcp-acme: {verb} a discovery session {digest} (a hash "
                f"of its id), protocol {version}{tail}")

    def test_a_400_opens_a_session_and_the_tools_reach_the_result_and_the_push(self):
        pushed = []

        class Accepted(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

        def urlopen(request, timeout):
            pushed.append(json.loads(request.data))
            return Accepted(b'{"ok": true}')

        result, lines = self.round()
        self.assertEqual(self.upstream.methods(), OPENING)
        self.assertEqual(result["status"], "ok")
        self.assertEqual([tool["name"] for tool in result["tools"]], ["get_widget"])
        self.assertTrue(self.marked())
        self.assertEqual(lines, [self.opened()])
        initialize = self.upstream.requests[2]["message"]
        self.assertEqual(initialize["params"],
                         {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "dockade-tool-gateway",
                                         "version": "0.1.0"}})
        self.assertNotIn("id", self.upstream.requests[3]["message"])
        with mock.patch.object(self.discovery.CONTROL_OPENER, "open", urlopen):
            self.assertEqual(self.discovery.push_inventory([result]), "")
        [payload] = pushed
        self.assertEqual([tool["name"] for tool in
                          payload["servers"]["mcp-acme"]["tools"]], ["get_widget"])
        self.assertNotIn("sid-0123456789abcdef", json.dumps(payload))

    def test_the_session_is_kept_across_rounds(self):
        self.round()
        result, lines = self.round()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(5), ["tools/list", "tools/list"])
        self.assertEqual(self.upstream.requests[6]["session"], "sid-0123456789abcdef")
        self.assertEqual(lines, [])

    def test_a_404_on_a_kept_session_opens_another(self):
        self.round()
        self.upstream.sessions.clear()
        self.upstream.issue = "sid-second"
        result, lines = self.round()
        self._drain_with_logs()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(5), ["tools/list", *OPENING])
        self.assertEqual(self.upstream.requests[-1]["session"], "sid-second")
        self.assertEqual(lines, [self.opened("re-opened", "sid-second")])
        self.assertTrue(self.marked())
        self.assertEqual(self.upstream.deletes, [])

    def test_a_404_on_a_session_opened_this_round_fails_it_and_keeps_the_mark(self):
        self.upstream.expire_after_init = True
        result, _lines = self.round()
        self.assertEqual(result["status"],
                         f"{REFUSED}; then HTTP 404 from mcp-acme — 'Not Found'")
        self.assertEqual(len(self.upstream.requests), 5)
        self.assertTrue(self.marked())
        self.upstream.expire_after_init = False
        self.round()
        # The session that drew the 404 was not kept.
        self.assertEqual(self.upstream.methods(5), OPENING)

    def _drain_with_logs(self) -> list[str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertTrue(self.discovery.sessions._drain(5.0))
        return out.getvalue().splitlines()

    def test_an_initialize_with_no_session_id_unmarks_the_server(self):
        self.round()
        self.upstream.sessions.clear()
        self.upstream.issue = None
        result, lines = self.round()
        self._drain_with_logs()
        self.assertEqual(result["status"], REFUSED)
        self.assertEqual(self.upstream.methods(5),
                         ["tools/list", "tools/list", ENVELOPE, "initialize"])
        self.assertFalse(self.marked())
        self.assertEqual(lines, [])
        self.assertEqual(self.upstream.deletes, [])

    def test_an_initialize_refused_leaves_a_marked_server_marked(self):
        self.round()
        self.upstream.sessions.clear()
        self.upstream.init_error = True
        result, _lines = self.round()
        self.assertEqual(
            result["status"],
            f"{REFUSED}; then initialize was answered with an error: "
            f"{{'code': -32602, 'message': 'bad initialize'}}")
        self.assertTrue(self.marked())

    def test_a_sessionless_answer_unmarks_and_forgets_the_session(self):
        self.round()
        self.upstream.stateless = True
        result, _lines = self.round()
        self._drain_with_logs()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(5), ["tools/list"])
        self.assertFalse(self.marked())
        self.assertEqual(self.upstream.deletes, [])
        self.upstream.stateless = False
        self.round()
        self.assertEqual(self.upstream.methods(6), OPENING)

    def test_a_json_rpc_error_under_a_session_leads_with_the_400(self):
        for premarked in (False, True):
            with self.subTest(premarked=premarked):
                self.load(timeout="3")
                if premarked:
                    self.round()
                self.upstream.session_list_error = {"code": -32603, "message": "boom"}
                try:
                    result, _lines = self.round()
                finally:
                    self.upstream.session_list_error = None
                self.assertEqual(result["status"],
                                 f"{REFUSED}; then server returned an error: "
                                 f"{{'code': -32603, 'message': 'boom'}}")
                self.assertTrue(self.marked())
                since = len(self.upstream.requests)
                self.round()  # the session is kept
                self.assertEqual(self.upstream.methods(since),
                                 ["tools/list", "tools/list"])

    def test_an_empty_json_rpc_error_under_a_session_is_still_one(self):
        result = self._quoted(session_list_error={})
        self.assertEqual(result["status"],
                         f"{REFUSED}; then server returned an error: {{}}")

    def _quoted(self, premarked: bool = False, **knobs) -> dict:
        """The result of a round, as ``_quoted_round`` runs it."""
        return self._quoted_round(premarked, **knobs)[0]

    def _quoted_round(self, premarked: bool = False, **knobs) -> tuple[dict, list[str]]:
        """The result and the lines of a round against a server issuing ``AWKWARD``,
        ``knobs`` turned for that round only; ``premarked``, under a session kept from
        an earlier one. No line, printed in the round or by the ender, holds any of the
        id."""
        self.load(timeout="3")
        self.upstream.sessions.clear()
        self.upstream.issue = AWKWARD
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                if premarked:
                    self.discovery.reconcile(self.entry)
                for knob, value in knobs.items():
                    setattr(self.upstream, knob, value)
                since = len(self.upstream.requests)
                result = self.discovery.reconcile(self.entry)
                self.assertTrue(self.discovery.sessions._drain(5.0))
        finally:
            for knob in ("issue", *knobs):
                setattr(self.upstream, knob, DEFAULTS[knob])
        self.assertEqual("initialize" in self.upstream.methods(since), not premarked)
        self._assert_no_part_of_the_id(out.getvalue())
        return result, out.getvalue().splitlines()

    def _assert_no_part_of_the_id(self, text: str) -> None:
        self.assertNotIn("sid-a", text)
        self.assertNotIn("z" * 10, text)

    def test_a_json_rpc_error_naming_the_id_shows_its_hash_everywhere(self):
        error = {"code": -32603, "message": f"unknown session {AWKWARD}",
                 "data": {AWKWARD: ["was", {"id": AWKWARD, "live": False}]}}
        pushed = []

        def urlopen(request, timeout):
            pushed.append(json.loads(request.data))
            return contextlib.nullcontext(io.BytesIO(b'{"ok": true}'))

        status = (f"{REFUSED}; then server returned an error: {{'code': -32603, "
                  f"'message': 'unknown session {AWKWARD_HASH}', 'data': "
                  f"{{'{AWKWARD_HASH}': ['was', {{'id': '{AWKWARD_HASH}', "
                  f"'live': False}}]}}}}")
        for premarked in (False, True):
            with self.subTest(premarked=premarked):
                result = self._quoted(premarked, session_list_error=error)
                self.assertEqual(result["status"], status)
                self.assertTrue(self.marked())
                self.assertEqual(self.discovery.format_report([result]), [
                    f"tool-gateway: mcp-acme: NOT ENUMERATED — {status}"])
                with mock.patch.object(self.discovery.CONTROL_OPENER, "open", urlopen):
                    self.assertEqual(self.discovery.push_inventory([result]), "")
                self._assert_no_part_of_the_id(json.dumps(pushed.pop()))

    def test_a_json_rpc_error_whose_message_is_json_naming_the_id_shows_its_hash(self):
        inner = json.dumps({"detail": f"no {AWKWARD}"})
        self.assertNotIn(AWKWARD, inner)  # only its escaped form is there
        result = self._quoted(session_list_error={"code": -32603, "message": inner})
        self.assertEqual(
            result["status"],
            f"{REFUSED}; then server returned an error: {{'code': -32603, 'message': "
            f"'{{\"detail\": \"no {AWKWARD_HASH}\"}}'}}")

    def test_a_reply_that_is_no_message_shows_the_hash_of_the_id_it_names(self):
        # The 200-character cut falls inside each id, and after the hash in its place.
        prose = "p" * 185 + AWKWARD + " is gone"
        said = "not an MCP reply — the server said: "
        shown = f"{said}'{'p' * 185}{AWKWARD_HASH} is'"
        plain, sse = "application/json", "text/event-stream"
        broken = '{"pad": "' + "p" * 170 + '", "' + json.dumps(AWKWARD)[1:-1] + '" oops'
        cases = {
            "prose": ((plain, prose.encode()), shown),
            "prose on a stream": ((sse, f"data: {prose}\n\n".encode()), shown),
            "prose framed as a stream, not labelled one": (
                (plain, f"data: {prose}\n\n".encode()), shown),
            "broken JSON": ((plain, broken.encode()),
                            f"{said}'{{\"pad\": \"{'p' * 170}\", \"{AWKWARD_HASH}\" oop'"),
            "a JSON string": (
                (plain, json.dumps("p" * 180 + AWKWARD).encode()),
                f"not an MCP reply — expected a JSON object, the server sent str: "
                f"'\"{'p' * 180}{AWKWARD_HASH}\"'"),
            "a long JSON string": (
                (plain, json.dumps("p" * 300).encode()),
                f"not an MCP reply — expected a JSON object, the server sent str: "
                f"'\"{'p' * 199}'"),
            "prose, another id in the reply's header": (
                (plain, prose.encode(), [("Mcp-Session-Id", "sid-other")]), shown),
        }
        for name, (body, reason) in cases.items():
            with self.subTest(name):
                result = self._quoted(session_list_body=body)
                self.assertEqual(result["status"], f"{REFUSED}; then {reason}")
        with self.subTest("initialize"):
            result = self._quoted(init_body=(plain, prose.encode()))
            self.assertEqual(result["status"],
                             f"{REFUSED}; then initialize failed: {shown}")

    def test_a_reply_that_is_not_http_shows_the_hash_of_the_id_it_names(self):
        result = self._quoted(
            session_list_raw=f"{'p' * 85} {AWKWARD}\r\n\r\n".encode())
        self.assertEqual(
            result["status"],
            f"{REFUSED}; then not an HTTP reply from mcp-acme; the request was sent and "
            f"may have run: BadStatusLine('{'p' * 85} {AWKWARD_HASH}\\r\\n')")
        result = self._quoted(session_list_raw=b"p" * 300 + b"\r\n\r\n")
        self.assertEqual(
            result["status"],
            f"{REFUSED}; then not an HTTP reply from mcp-acme; the request was sent and "
            f"may have run: BadStatusLine('{'p' * 105}")

    def test_a_reply_cut_short_under_a_session_is_counted_and_not_quoted(self):
        body = f"no {AWKWARD}".encode()
        result = self._quoted(session_list_raw=(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\n\r\n%s" % (len(body) + 7, body)))
        self.assertEqual(
            result["status"],
            f"{REFUSED}; then not an HTTP reply from mcp-acme; the request was sent and "
            f"may have run: IncompleteRead({len(body)} bytes read, 7 more expected)")

    def test_a_failed_initialize_naming_the_id_it_issues_shows_its_hash(self):
        named = {"code": -32602, "message": f"no {AWKWARD}"}
        offered = "initialize offered protocol version {}, which the gateway does not speak"
        cases = {
            "HTTP error": (
                {"init_status": 500, "init_reason": f"no {AWKWARD}"},
                f"initialize failed: HTTP 500 from mcp-acme — 'no {AWKWARD_HASH}'"),
            "HTTP error, a long reason": (
                {"init_status": 500, "init_reason": "p" * 100},
                f"initialize failed: HTTP 500 from mcp-acme — '{'p' * 59}"),
            "JSON-RPC error": (
                {"init_error": named, "init_error_id": True},
                f"initialize was answered with an error: "
                f"{{'code': -32602, 'message': 'no {AWKWARD_HASH}'}}"),
            "version": ({"offer": f"v-{AWKWARD}"}, offered.format(f"'v-{AWKWARD_HASH}'")),
            "version, a list": ({"offer": [f"v-{AWKWARD}"]},
                                offered.format(f"['v-{AWKWARD_HASH}']")),
        }
        for name, (knobs, reason) in cases.items():
            with self.subTest(name):
                self.assertEqual(self._quoted(**knobs)["status"],
                                 f"{REFUSED}; then {reason}")

    #: The two streams a server can put a request on that names the id: that of a
    #: request sent under the session, and that of the reply that issues it.
    STREAMS = ("session_list_body", "init_body")

    def _asked(self, stream: str, method, **knobs) -> list[str]:
        """The lines logged of a server's request for ``method`` on ``stream``, with
        the request answered once and under the session only where the call was."""
        ask = {"jsonrpc": "2.0", "id": "ask-1", "method": method}
        since = len(self.upstream.requests)
        _result, lines = self._quoted_round(**knobs, **{stream: (
            "text/event-stream", f"data: {json.dumps(ask)}\n\n".encode())})
        [answer] = [request for request in self.upstream.requests[since:]
                    if request["method"] is None]
        self.assertEqual(answer["session"],
                         AWKWARD if stream == "session_list_body" else None)
        return [line for line in lines if " request " in line]

    def test_a_servers_request_naming_the_id_is_logged_with_its_hash(self):
        cases = {
            "a string": (f"acme/{AWKWARD}/list", f"acme/{AWKWARD_HASH}/list"),
            "a string of JSON": (json.dumps({"sid": AWKWARD}),
                                 f'{{"sid": "{AWKWARD_HASH}"}}'),
            # The 120-character cut falls inside the id, and inside its hash.
            "across the cut": ("p" * 114 + AWKWARD, "p" * 114 + AWKWARD_HASH[:6]),
            "an object": ({"sid": [AWKWARD]}, f"{{'sid': ['{AWKWARD_HASH}']}}"),
            "longer once escaped": (AWKWARD + "\n" * 100,
                                    AWKWARD_HASH + "\\n" * 54),
        }
        for stream in self.STREAMS:
            for name, (method, shown) in cases.items():
                with self.subTest(name, stream=stream):
                    self.assertEqual(self._asked(stream, method), [
                        f"tool-gateway: mcp-acme: refused its {shown} request on a "
                        f"call's stream; nothing a server asks reaches the agent"])

    def test_an_undelivered_answers_reason_naming_the_id_is_logged_with_its_hash(self):
        cases = {
            # Its own header names another session: the known one is what is hidden.
            "HTTP error": (
                f"HTTP/1.1 500 no {AWKWARD}\r\nMcp-Session-Id: sid-other\r\n"
                f"Content-Length: 0\r\n\r\n",
                f"HTTP 500 from mcp-acme — 'no {AWKWARD_HASH}'"),
            "not HTTP": (
                f"no {AWKWARD}\r\n\r\n",
                f"not an HTTP reply from mcp-acme; the request was sent and may have "
                f"run: BadStatusLine('no {AWKWARD_HASH}\\r\\n')"),
            "redirect": (
                f"HTTP/1.1 302 Found\r\nLocation: http://acme/{AWKWARD}\r\n"
                f"Content-Length: 0\r\n\r\n",
                f"HTTP 302 from mcp-acme, a redirect, not followed: its credential goes "
                f"only to the address it was dialled on; it pointed to "
                f"'http://acme/{AWKWARD_HASH}'"),
        }
        for stream in self.STREAMS:
            for name, (raw, reason) in cases.items():
                with self.subTest(name, stream=stream):
                    self.assertEqual(
                        self._asked(stream, "ping", answer_raw=raw.encode()),
                        [f"tool-gateway: mcp-acme: the answer to its ping request was "
                         f"not delivered — {reason}"])

    #: A redirect urllib cannot parse, its Location naming the id, and what is said of it.
    UNPARSABLE = (f"HTTP/1.1 302 Found\r\nLocation: http://[{AWKWARD}]/\r\n"
                  f"Content-Length: 0\r\n\r\n").encode()
    UNPARSABLE_SAID = (f"HTTP 302 from mcp-acme, a redirect, not followed: its credential "
                       f"goes only to the address it was dialled on; it pointed to "
                       f"'http://[{AWKWARD_HASH}]/'")

    def test_an_unparsable_redirect_of_a_request_fails_the_round_with_the_hash(self):
        result = self._quoted(session_list_raw=self.UNPARSABLE)
        self.assertEqual(result["status"], f"{REFUSED}; then {self.UNPARSABLE_SAID}")

    def test_an_unparsable_redirect_of_an_answer_leaves_the_round_ok(self):
        result, lines = self._quoted_round(ping=True, answer_raw=self.UNPARSABLE)
        self.assertEqual(result["status"], "ok")
        self.assertEqual([line for line in lines if " request " in line], [
            f"tool-gateway: mcp-acme: the answer to its ping request was not delivered "
            f"— {self.UNPARSABLE_SAID}"])

    def test_a_ping_is_answered_as_one_when_the_id_is_part_of_its_name(self):
        self.upstream.issue = "p"
        self.upstream.ping = True
        result, lines = self.round()
        self.assertEqual(result["status"], "ok")
        [answer] = self.upstream.answers()
        self.assertEqual(answer["message"],
                         {"jsonrpc": "2.0", "id": "ping-1", "result": {}})
        self.assertEqual(lines, [self.opened(sid="p")])

    def test_an_error_nested_past_the_recursion_limit_is_quoted_to_a_fixed_depth(self):
        deep = sys.getrecursionlimit() + 100
        body = (b'{"jsonrpc": "2.0", "id": null, "error": {"code": -32603, "data": '
                + b"[" * deep + json.dumps(AWKWARD).encode() + b"]" * deep + b"}}")
        result = self._quoted(session_list_body=("application/json", body))
        self.assertEqual(
            result["status"],
            f"{REFUSED}; then server returned an error: {{'code': -32603, 'data': "
            f"{'[' * 19}'(nested too deeply to show)'{']' * 19}}}")

    def test_redacted_copies_a_value_with_the_id_replaced_in_every_string(self):
        redacted = self.discovery.sessions._redacted
        value = {f"k-{AWKWARD}": [AWKWARD, 1, 1.5, True, None, {"n": f"<{AWKWARD}>"}],
                 "other": "text"}
        before = copy.deepcopy(value)
        self.assertEqual(redacted(value, AWKWARD, 1000), {
            f"k-{AWKWARD_HASH}": [AWKWARD_HASH, 1, 1.5, True, None,
                                  {"n": f"<{AWKWARD_HASH}>"}],
            "other": "text"})
        self.assertEqual(value, before)
        for sid in (None, ""):
            self.assertEqual(redacted(value, sid, 1000), value)
        for sid in (None, "", AWKWARD):  # the depth holds whether or not there is an id
            self.assertEqual(redacted([{"a": {}}, "x", 1], sid, 1000, 2),
                             [{"a": "(nested too deeply to show)"}, "x", 1])

    def test_a_json_rpc_error_with_the_id_across_the_cut_shows_no_part_of_it(self):
        # 200 characters of the error are shown, 29 of them before the message: the id
        # starts at the 195th, so the cut falls inside it, and inside its hash.
        error = {"code": -32603, "message": "p" * 165 + AWKWARD + " is gone"}
        shown = f"{{'code': -32603, 'message': '{'p' * 165}{AWKWARD_HASH[:6]}"
        for premarked in (False, True):
            with self.subTest(premarked=premarked):
                result = self._quoted(premarked, session_list_error=error)
                self.assertEqual(result["status"],
                                 f"{REFUSED}; then server returned an error: {shown}")
        with self.subTest("initialize"):
            result = self._quoted(init_error=error, init_error_id=True)
            self.assertEqual(
                result["status"],
                f"{REFUSED}; then initialize was answered with an error: {shown}")

    def test_an_oversized_error_from_one_server_leaves_the_others_in_the_push(self):
        cap = load_control_plane().TOOL_BODY_MAX
        error = {"code": -32603, "message": "x" * (cap + 1)}
        shown = "{'code': -32603, 'message': '" + "x" * 171
        healthy = _Server(self)
        other = {**self.entry, "server": "mcp-widgets",
                 "endpoint": {"port": healthy.port, "path": "/mcp"}}
        cases = {
            "sessionless": ({"stateless": True, "list_error": error},
                            f"server returned an error: {shown}"),
            "under a session": ({"session_list_error": error},
                                f"{REFUSED}; then server returned an error: {shown}"),
            "initialize": (
                {"init_error": error},
                f"{REFUSED}; then initialize was answered with an error: {shown}"),
        }
        for name, (knobs, status) in cases.items():
            with self.subTest(name):
                self.load(timeout="10")
                # The error is past a listing's cap: it is the quote that is tested.
                self.discovery.LISTING_MAX = self.discovery.REPLY_MAX
                self.upstream.sessions.clear()
                healthy.sessions.clear()
                pushed = []

                def urlopen(request, timeout, pushed=pushed):
                    pushed.append(request.data)
                    return contextlib.nullcontext(io.BytesIO(b'{"ok": true}'))

                try:
                    for knob, value in knobs.items():
                        setattr(self.upstream, knob, value)
                    with contextlib.redirect_stdout(io.StringIO()):
                        results = self.discovery.reconcile_all([self.entry, other])
                finally:
                    self.upstream.stateless = False
                    for knob in knobs.keys() - {"stateless"}:
                        setattr(self.upstream, knob, DEFAULTS[knob])
                with mock.patch.object(self.discovery.CONTROL_OPENER, "open", urlopen):
                    self.assertEqual(self.discovery.push_inventory(results), "")
                [body] = pushed
                self.assertLess(len(body), cap)
                servers = json.loads(body)["servers"]
                self.assertEqual(servers["mcp-acme"]["status"], status)
                self.assertNotIn("tools", servers["mcp-acme"])
                self.assertEqual(servers["mcp-widgets"]["status"], "ok")
                self.assertEqual([tool["name"] for tool in
                                  servers["mcp-widgets"]["tools"]], ["get_widget"])

    def test_a_failure_under_a_session_keeps_its_kind(self):
        self.load(timeout="1")
        self.round()
        self.upstream.stall = {"session-list": 2}
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.discovery.list_tools(self.entry)
        self.assertEqual(str(caught.exception),
                         f"{REFUSED}; then no complete reply from mcp-acme within 1.0s")
        self.assertEqual(caught.exception.kind, "timeout")

    def test_a_timeout_under_a_kept_session_keeps_the_mark_and_the_session(self):
        self.load(timeout="1")
        self.round()
        self.upstream.stall = {"session-list": 2}
        result, _lines = self.round()
        self.assertEqual(result["status"],
                         f"{REFUSED}; then no complete reply from mcp-acme within 1.0s")
        self.assertTrue(self.marked())
        self.upstream.stall = {}
        result, _lines = self.round()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(7), ["tools/list", "tools/list"])

    def test_a_sessionless_timeout_keeps_the_mark_and_the_session(self):
        self.load(timeout="1")
        self.round()
        self.upstream.stall = {"list": 2}
        result, _lines = self.round()
        self.assertEqual(result["status"],
                         "no complete reply from mcp-acme within 1.0s")
        self.assertTrue(self.marked())
        self.upstream.stall = {}
        self.round()
        self.assertEqual(self.upstream.methods(6), ["tools/list", "tools/list"])

    def test_a_4xx_under_a_kept_session_forgets_it_and_keeps_the_mark(self):
        for status in (400, 401, 499):
            with self.subTest(status=status):
                self.load(timeout="3")
                self.upstream.requests.clear()
                self.upstream.deletes.clear()
                self.round()
                self.upstream.session_list_status = status
                result, _lines = self.round()
                self._drain_with_logs()
                self.assertTrue(result["status"].startswith(f"{REFUSED}; then HTTP "
                                                            f"{status} from mcp-acme"))
                self.assertTrue(self.marked())
                self.assertEqual(self.upstream.deletes, [])
                self.round()
                self.assertEqual(self.upstream.methods(7), OPENING)

    def test_a_5xx_under_a_kept_session_keeps_it(self):
        self.round()
        self.upstream.session_list_status = 500
        result, _lines = self.round()
        self.assertEqual(result["status"],
                         f"{REFUSED}; then HTTP 500 from mcp-acme — "
                         f"'Internal Server Error'")
        self.assertTrue(self.marked())
        self.round()
        self.assertEqual(self.upstream.methods(7), ["tools/list", "tools/list"])

    def test_a_sessionless_refusal_other_than_400_opens_no_session(self):
        for status in (401, 404):
            with self.subTest(status=status):
                self.upstream.requests.clear()
                patched = mock.patch.object(
                    self.upstream, "handle",
                    lambda handler, *_a, status=status: handler.reply(status))
                with patched:
                    result, _lines = self.round()
                self.assertTrue(result["status"].startswith(f"HTTP {status} "))
                self.assertEqual(self.upstream.methods(), ["tools/list"])
                self.assertFalse(self.marked())

    def test_a_stateless_server_sees_todays_request_byte_for_byte(self):
        self.upstream.stateless = True
        result, lines = self.round()
        self.assertEqual(result["status"], "ok")
        [request] = self.upstream.requests
        request_id = request["message"]["id"]
        self.assertEqual(
            request["raw"],
            b'{"jsonrpc": "2.0", "method": "tools/list", "params": {}, "id": %d}'
            % request_id)
        self.assertEqual(request["headers"], [
            ("Accept-Encoding", "identity"),
            ("Content-Length", str(len(request["raw"]))),
            ("User-Agent", f"Python-urllib/{sys.version_info[0]}.{sys.version_info[1]}"),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("Host", f"mcp-acme:{self.upstream.port}"),
            ("Authorization", "Bearer token-1"),
            ("Connection", "close")])
        self.assertFalse(self.marked())
        self.assertEqual(lines, [])

    def test_a_refused_handshake_keeps_nothing_and_leaves_the_mark(self):
        """Each case: the knobs, the reason in the status, and what the one DELETE that
        ends the issued id says (id, version, reason logged), None where none is sent."""
        sid, offered, older = DEFAULTS["issue"], "2025-06-18", "2025-03-26"
        spoken = "initialize offered protocol version {}, which the gateway does not speak"
        ascii_only = "initialize issued a session id that is not visible ASCII"
        errored = ("initialize was answered with an error: "
                   "{'code': -32602, 'message': 'bad initialize'}")
        refused = "notifications/initialized was not accepted: HTTP {} from mcp-acme — {!r}"
        on_error = "initialize answered with an error"
        on_version = "an unsupported protocol version"
        on_ascii = "an id not visible ASCII"
        on_initialized = "notifications/initialized failed"
        on_body = "initialize's reply could not be read"
        chunk1 = b": " + b"p" * 124 + b"\n\n"
        chunk2 = b"data: " + b"q" * 150 + b"\n\n"
        streamed = (
            f"HTTP/1.1 200 OK\r\nMcp-Session-Id: {sid}\r\n"
            f"Content-Type: text/event-stream\r\n"
            f"Transfer-Encoding: chunked\r\n\r\n".encode()
            + b"%x\r\n%s\r\n" % (len(chunk1), chunk1)
            + b"%x\r\n%s\r\n" % (len(chunk2), chunk2)
            + b"0\r\n\r\n")
        cut_short = (
            f"HTTP/1.1 200 OK\r\nMcp-Session-Id: {sid}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: 10\r\n\r\n{{ab".encode())
        too_large = ("initialize failed: the reply from mcp-acme passed 256 bytes "
                     "and was not read further; the request was sent and may have run")
        # Room for the refusals before `initialize`, whose bodies are read too.
        caps = {"declared cap": 256, "streamed cap": 256}
        cases = {
            "counter-offer": ({"offer": "2099-01-01"}, spoken.format("'2099-01-01'"),
                              (sid, offered, on_version)),
            "long counter-offer": ({"offer": "2" * 100}, spoken.format("'" + "2" * 59),
                                   (sid, offered, on_version)),
            "null result": ({"init_result": None}, spoken.format("None"),
                            (sid, offered, on_version)),
            "list result": ({"init_result": [offered]}, spoken.format("None"),
                            (sid, offered, on_version)),
            "counter-offer, empty id": ({"offer": "2099-01-01", "issue": ""},
                                        spoken.format("'2099-01-01'"), None),
            "space": ({"issue": "sid with space"}, ascii_only,
                      ("sid with space", offered, on_ascii)),
            "space, older version": ({"issue": "sid with space", "offer": older},
                                     ascii_only, ("sid with space", older, on_ascii)),
            "non-ascii": ({"issue": "sid-naïve"}, ascii_only,
                          ("sid-naïve", offered, on_ascii)),
            "empty id": ({"issue": ""}, ascii_only, None),
            "error": ({"init_error": True}, errored, None),
            "error with an id": ({"init_error": True, "init_error_id": True}, errored,
                                 (sid, offered, on_error)),
            "error, empty id": ({"init_error": True, "init_error_id": True, "issue": ""},
                                errored, None),
            "initialize-status": (
                {"init_status": 500},
                "initialize failed: HTTP 500 from mcp-acme — 'Internal Server Error'",
                None),
            "initialize-status with an id": (
                {"init_status": 500, "init_reason": "boom"},
                "initialize failed: HTTP 500 from mcp-acme — 'boom'",
                None),
            "broken JSON": (
                {"init_body": ("application/json", b"{oops")},
                "initialize failed: not an MCP reply — the server said: '{oops'",
                (sid, offered, on_body)),
            "broken SSE": (
                {"init_body": ("text/event-stream", b"data: {oops\n\n")},
                "initialize failed: not an MCP reply — the server said: '{oops'",
                (sid, offered, on_body)),
            "empty body": (
                {"init_body": ("application/json", b"")},
                "initialize failed: empty reply — not an MCP response",
                (sid, offered, on_body)),
            "declared cap": (
                {"init_body": ("application/json", b"x" * 257)},
                too_large,
                (sid, offered, on_body)),
            "streamed cap": (
                {"init_raw": streamed},
                too_large,
                (sid, offered, on_body)),
            "cut short": (
                {"init_raw": cut_short},
                "initialize failed: not an HTTP reply from mcp-acme; the request was "
                "sent and may have run: IncompleteRead(3 bytes read, 7 more expected)",
                (sid, offered, on_body)),
            "broken JSON, empty id": (
                {"init_body": ("application/json", b"{oops"), "issue": ""},
                "initialize failed: not an MCP reply — the server said: '{oops'",
                None),
            "initialized": ({"initialized_status": 500},
                            refused.format(500, "Internal Server Error"),
                            (sid, offered, on_initialized)),
            "initialized, older version": (
                {"initialized_status": 500, "offer": older},
                refused.format(500, "Internal Server Error"),
                (sid, older, on_initialized)),
            # Unlike a 4xx under an opened session, which sends no DELETE.
            "initialized 404": ({"initialized_status": 404},
                                refused.format(404, "Not Found"),
                                (sid, offered, on_initialized)),
            "initialized 400": ({"initialized_status": 400},
                                refused.format(400, "Bad Request"),
                                (sid, offered, on_initialized)),
        }
        for name, (knobs, reason, ended) in cases.items():
            for premarked in (False, True):
                with self.subTest(name, premarked=premarked):
                    self.load(timeout="3")
                    self.upstream.requests.clear()
                    self.upstream.deletes.clear()
                    if premarked:
                        self.round()
                        self.upstream.sessions.clear()
                    for knob, value in knobs.items():
                        setattr(self.upstream, knob, value)
                    # One redirect: the ender may print during the round, the drain or
                    # between them.
                    out = io.StringIO()
                    try:
                        with contextlib.ExitStack() as stack:
                            if name in caps:
                                stack.enter_context(mock.patch.object(
                                    self.discovery, "REPLY_MAX", caps[name]))
                            stack.enter_context(contextlib.redirect_stdout(out))
                            result = self.discovery.reconcile(self.entry)
                            self.assertTrue(self.discovery.sessions._drain(5.0))
                    finally:
                        for knob in knobs:
                            setattr(self.upstream, knob, DEFAULTS[knob])
                    lines = out.getvalue().splitlines()
                    self.assertEqual(result["status"], f"{REFUSED}; then {reason}")
                    self.assertEqual(self.marked(), premarked)
                    if ended is None:
                        self.assertEqual(self.upstream.deletes, [])
                        self.assertEqual(lines, [])
                    else:
                        issued, version, which = ended
                        self.assertEqual([(d["session"], d["version"])
                                          for d in self.upstream.deletes],
                                         [(issued, version)])
                        digest = hashlib.sha256(issued.encode()).hexdigest()[:12]
                        self.assertEqual(lines, [
                            f"tool-gateway: mcp-acme: ended discovery session {digest} "
                            f"(a hash of its id) (a failed handshake: {which})"])
                    since = len(self.upstream.requests)
                    self.round()
                    self.assertEqual(self.upstream.methods(since), OPENING)

    def test_exchange_skips_issued_callback_without_a_session_header(self):
        self.upstream.stateless = True
        seen = []
        self.discovery._exchange(
            self.entry, {"jsonrpc": "2.0", "method": "tools/list", "params": {}},
            issued=seen.append)
        self.assertEqual(seen, [])

    def test_an_initialize_reply_stalled_mid_body_ends_the_session(self):
        self.load(timeout="1")
        sid = DEFAULTS["issue"]
        self.upstream.init_body = ("application/json", b'{"jsonrpc": "2.0"}')
        self.upstream.stall = {"body": 2}
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                started = time.monotonic()
                result = self.discovery.reconcile(self.entry)
                elapsed = time.monotonic() - started
                self.assertTrue(self.discovery.sessions._drain(5.0))
        finally:
            self.upstream.init_body = None
            self.upstream.stall = {}
        self.assertLess(elapsed, 1 + 0.5)
        self.assertEqual(
            result["status"],
            f"{REFUSED}; then initialize failed: no complete reply from mcp-acme "
            f"within 1.0s")
        self.assertFalse(self.marked())
        self.assertEqual([(d["session"], d["version"]) for d in self.upstream.deletes],
                         [(sid, "2025-06-18")])
        digest = hashlib.sha256(sid.encode()).hexdigest()[:12]
        self.assertEqual(out.getvalue().splitlines(), [
            f"tool-gateway: mcp-acme: ended discovery session {digest} (a hash of "
            f"its id) (a failed handshake: initialize's reply could not be read)"])

    def test_an_initialize_reply_too_deep_to_parse_ends_the_session(self):
        sid = DEFAULTS["issue"]
        marker = '{"jsonrpc": "2.0", "marker": "too-deep"}'
        real_loads = json.loads

        def loads(value, *args, **kwargs):
            if value == marker:
                raise RecursionError("too deep")
            return real_loads(value, *args, **kwargs)

        self.upstream.init_body = ("application/json", marker.encode())
        out = io.StringIO()
        try:
            with mock.patch.object(self.discovery.json, "loads", loads), \
                    contextlib.redirect_stdout(out):
                [result] = self.discovery.reconcile_all([self.entry])
                self.assertTrue(self.discovery.sessions._drain(5.0))
        finally:
            self.upstream.init_body = None
        self.assertEqual(result["status"],
                         "gateway failed reconciling it (RecursionError: too deep)")
        self.assertFalse(self.marked())
        self.assertEqual([(d["session"], d["version"]) for d in self.upstream.deletes],
                         [(sid, "2025-06-18")])
        digest = hashlib.sha256(sid.encode()).hexdigest()[:12]
        self.assertEqual(out.getvalue().splitlines(), [
            f"tool-gateway: mcp-acme: ended discovery session {digest} (a hash of "
            f"its id) (a failed handshake: initialize's reply could not be read)"])

    def test_session_headers_ride_every_request_under_a_session_and_no_other(self):
        self.upstream.offer = "2025-03-26"
        self.upstream.ping = True
        result, lines = self.round()
        self.assertEqual(result["status"], "ok")
        sent = [(r["method"], r["session"], r["version"])
                for r in self.upstream.requests]
        under = ("sid-0123456789abcdef", "2025-03-26")
        self.assertEqual(sent, [("tools/list", None, None),
                                (ENVELOPE, None, "2026-07-28"),
                                ("initialize", None, None),
                                ("notifications/initialized", *under),
                                ("tools/list", *under),
                                (None, *under)])
        self.assertEqual(self.upstream.requests[-1]["message"],
                         {"jsonrpc": "2.0", "id": "ping-1", "result": {}})
        self.assertEqual(lines, [self.opened(version="2025-03-26")])

    def test_a_round_slow_at_every_step_ends_within_one_deadline(self):
        self.load(timeout="1")
        self.upstream.ping = True
        self.upstream.delay = 0.3
        self.upstream.stall = {"answer": 2}
        started = time.monotonic()
        result, _lines = self.round()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1 + 0.5)
        self.assertTrue(result["status"].startswith(f"{REFUSED}; then "),
                        result["status"])

    def test_the_id_reaches_no_log_status_result_or_push(self):
        self.round()
        self.upstream.sessions.clear()
        self.upstream.issue = "sid-second"
        result, lines = self.round()
        self.upstream.delete_status = 500
        self.upstream.delete_reason = lambda sid: f"refused {sid}"
        # One redirect: the ender may print during the retire, the drain or between them.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.discovery.sessions.retire([])
            self.assertTrue(self.discovery.sessions._drain(5.0))
        delete_lines = out.getvalue().splitlines()
        self.upstream.delete_status = 200
        self.upstream.delete_reason = None
        self.round()
        self.upstream.session_list_status = 401
        failed, more = self.round()
        text = json.dumps([result, failed, lines, more, delete_lines])
        for sid in ("sid-0123456789abcdef", "sid-second"):
            self.assertNotIn(sid, text)
        self.assertEqual(lines, [self.opened("re-opened", "sid-second")])
        self.assertEqual(len(delete_lines), 1)
        self.assertIn(hashlib.sha256(b"sid-second").hexdigest()[:12], delete_lines[0])


class EnvelopeTests(unittest.TestCase):
    """Which servers discovery lists in revision 2026-07-28, and which it goes on to
    open a session with. A mark is what sends a server's calls in the envelope."""

    SPEAKS = ("tool-gateway: mcp-acme: speaks MCP revision 2026-07-28, in which it is now "
              "listed and called")
    FAILED = f"{REFUSED}; then tools/list in revision 2026-07-28 "

    setUp = SessionTests.setUp
    load = SessionTests.load
    round = SessionTests.round
    marked = SessionTests.marked

    def modern(self) -> bool:
        return "mcp-acme" in self.discovery.sessions.modern_servers()

    @staticmethod
    def cleared(why: str) -> str:
        return ("tool-gateway: mcp-acme: no longer called in MCP revision 2026-07-28: "
                + why)

    def test_a_server_that_answers_the_envelope_is_listed_with_no_session(self):
        for era in ("modern", "dual"):
            with self.subTest(era):
                self.load(timeout="3")
                self.upstream.requests.clear()
                self.upstream.era = era
                result, lines = self.round()
                self.assertEqual(result["status"], "ok")
                self.assertEqual([tool["name"] for tool in result["tools"]],
                                 ["get_widget"])
                self.assertEqual(self.upstream.methods(), ["tools/list", ENVELOPE])
                self.assertEqual(lines, [self.SPEAKS])
                self.assertTrue(self.modern())
                self.assertFalse(self.marked())
                # The next round is the same two requests, and says nothing.
                _result, lines = self.round()
                self.assertEqual(self.upstream.methods(2), ["tools/list", ENVELOPE])
                self.assertEqual(lines, [])

    def test_the_request_in_the_envelope_is_exactly_this(self):
        self.upstream.era = "modern"
        self.round()
        request = self.upstream.requests[1]
        self.assertEqual(request["message"], {
            "jsonrpc": "2.0", "method": "tools/list", "id": request["message"]["id"],
            "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {
                    "name": "dockade-tool-gateway", "version": "0.1.0"},
                "io.modelcontextprotocol/clientCapabilities": {}}}})
        headers = {name.lower(): value for name, value in request["headers"]}
        self.assertEqual({name: value for name, value in headers.items()
                          if name.startswith("mcp-")},
                         {"mcp-protocol-version": "2026-07-28",
                          "mcp-method": "tools/list"})
        self.assertEqual(headers["authorization"], "Bearer token-1")

    def test_a_result_that_does_not_say_its_type_is_complete(self):
        self.upstream.envelope = (200, {"result": {"tools": TOOLS}})
        self.assertEqual(self.round()[0]["status"], "ok")
        self.assertTrue(self.modern())

    def test_a_kept_session_is_used_with_no_envelope(self):
        self.round()
        self.upstream.era = "dual"
        result, _lines = self.round()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(5), ["tools/list", "tools/list"])
        self.assertFalse(self.modern())
        # Expired, it is not replaced: the envelope comes first, and is answered.
        self.upstream.sessions.clear()
        result, lines = self.round()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(7), ["tools/list", "tools/list", ENVELOPE])
        self.assertEqual(lines, [self.SPEAKS])
        self.assertTrue(self.modern())
        self.assertFalse(self.marked())

    def test_a_changed_credential_ends_the_session_and_tries_the_envelope(self):
        self.round()
        self.upstream.era = "dual"
        self.discovery.read_secret = lambda server: "token-2"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = self.discovery.reconcile(self.entry)
            self.assertTrue(self.discovery.sessions._drain(5.0))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(5), ["tools/list", ENVELOPE])
        self.assertEqual(len(self.upstream.deletes), 1)
        self.assertTrue(self.modern())

    def test_a_refusal_that_is_not_the_revisions_own_goes_on_to_the_handshake(self):
        def refused(code, **error):
            return {"error": {"code": code, "message": "no", **error}}

        version = -32022
        for name, answer in {
                "no body": (400, None), "404": (404, None), "405": (405, None),
                "401": (401, None), "499": (499, None),
                "another code": (400, refused(-32600)),
                "a code that is no number": (400, refused([-32020])),
                "a handshake revision offered": (400, refused(
                    version, data={"supported": ["2027-01-01", "2025-06-18"]})),
                "the oldest offered": (400, refused(
                    version, data={"supported": ["2024-11-05"]}))}.items():
            with self.subTest(name):
                self.load(timeout="3")
                self.upstream.requests.clear()
                self.upstream.envelope = answer
                result, _lines = self.round()
                self.assertEqual(result["status"], "ok")
                self.assertEqual(self.upstream.methods(), OPENING)
                self.assertTrue(self.marked())
                self.assertFalse(self.modern())

    def test_any_other_failure_opens_nothing_and_the_next_round_marks_the_server(self):
        def refused(code, **error):
            return {"error": {"code": code, "message": "no", **error}}

        def http(status, phrase, said=""):
            return f"failed: HTTP {status} from mcp-acme — '{phrase}'{said}"

        for name, answer, reason in (
                ("mismatch", (400, refused(-32020)), http(
                    400, "Bad Request", ": {'code': -32020, 'message': 'no'}")),
                ("capability", (400, refused(-32021)), http(
                    400, "Bad Request", ": {'code': -32021, 'message': 'no'}")),
                ("version", (400, refused(-32022)), http(
                    400, "Bad Request", ": {'code': -32022, 'message': 'no'}")),
                ("version, data no object", (400, refused(-32022, data=["2025-06-18"])),
                 http(400, "Bad Request", ": {'code': -32022, 'message': 'no', "
                      "'data': ['2025-06-18']}")),
                ("version, no list", (400, refused(
                    -32022, data={"supported": "2025-06-18"})),
                 http(400, "Bad Request", ": {'code': -32022, 'message': 'no', "
                      "'data': {'supported': '2025-06-18'}}")),
                ("version, none shared", (400, refused(
                    -32022, data={"supported": ["2025-11-25"]})),
                 http(400, "Bad Request", ": {'code': -32022, 'message': 'no', "
                      "'data': {'supported': ['2025-11-25']}}")),
                ("mismatch listing one", (400, refused(
                    -32020, data={"supported": ["2025-06-18"]})),
                 http(400, "Bad Request", ": {'code': -32020, 'message': 'no', "
                      "'data': {'supported': ['2025-06-18']}}")),
                ("408", (408, None), http(408, "Request Timeout")),
                ("429", (429, None), http(429, "Too Many Requests")),
                ("500", (500, refused(-32600)), http(500, "Internal Server Error")),
                ("an error in a 200", (200, refused(-32600)),
                 "was answered with an error: {'code': -32600, 'message': 'no'}"),
                ("no result", (200, {"result": None}), "was answered with no result"),
                ("input required", (200, {"result": {"resultType": "input_required"}}),
                 "was answered with a result of type 'input_required', not a complete "
                 "one"),
                ("null type", (200, {"result": {"resultType": None, "tools": TOOLS}}),
                 "was answered with a result of type None, not a complete one"),
                ("unknown type", (200, {"result": {"resultType": "x" * 99}}),
                 f"was answered with a result of type '{'x' * 59}, not a complete one")):
            with self.subTest(name):
                self.load(timeout="3")
                self.upstream.requests.clear()
                self.upstream.era, self.upstream.envelope = "dual", answer
                result, lines = self.round()
                self.assertEqual(result["status"], self.FAILED + reason)
                self.assertNotIn("tools", result)
                self.assertEqual(self.upstream.methods(), ["tools/list", ENVELOPE])
                self.assertEqual(lines, [])
                self.assertFalse(self.modern() or self.marked())
                self.upstream.envelope = None
                self.assertEqual(self.round()[0]["status"], "ok")
                self.assertTrue(self.modern())

    @staticmethod
    def unread(status: int, length: int = 64) -> bytes:
        """A refusal ``length`` bytes long by its header, cut off after three."""
        return (f"HTTP/1.1 {status} Refused\r\nContent-Length: {length}\r\n\r\n"
                f"{{\"e").encode()

    def test_a_refusal_that_cannot_be_read_whole_still_goes_on_to_the_handshake(self):
        head = b"HTTP/1.1 400 Refused\r\n"
        for name, answer in {
                "cut short": self.unread(400),
                "cut in a chunk": head + b"Transfer-Encoding: chunked\r\n\r\n40\r\n{",
                "too large by its length": self.unread(400, 4097),
                "too large as read": head + b"\r\n" + b" " * 4097}.items():
            with self.subTest(name):
                self.load(timeout="3")
                self.upstream.requests.clear()
                self.upstream.envelope = answer
                with mock.patch.object(self.discovery, "REPLY_MAX", 4096):
                    self.opens_a_session()

    def test_every_reply_of_the_round_is_held_to_a_listings_cap(self):
        padded = {"tools": TOOLS, "pad": "x" * 4096}
        over = ("the reply from mcp-acme passed 4096 bytes and was not read further; "
                "the request was sent and may have run")
        whole = json.dumps({"jsonrpc": "2.0", "id": 1, "result": padded}).encode()
        for name, knobs, status, methods in (
                ("in the envelope", {"envelope": (200, {"result": padded})},
                 f"{self.FAILED}failed: {over}", OPENING[:2]),
                ("initialize", {"init_body": ("application/json", whole)},
                 f"{REFUSED}; then initialize failed: {over}", OPENING[:3]),
                ("under a session", {"session_list_body": ("application/json", whole)},
                 f"{REFUSED}; then {over}", OPENING)):
            with self.subTest(name):
                self.load(timeout="3")
                self.discovery.LISTING_MAX = 4096
                self.upstream.requests.clear()
                for knob, value in knobs.items():
                    setattr(self.upstream, knob, value)
                try:
                    result, _lines = self.round()
                finally:
                    for knob in knobs:
                        setattr(self.upstream, knob, DEFAULTS.get(knob))
                self.assertEqual(result["status"], status)
                self.assertNotIn("tools", result)
                self.assertEqual(self.upstream.methods(), methods)

    def test_a_refusal_past_a_listings_cap_goes_on_to_the_handshake(self):
        # Read whole, this error is the revision's own and ends the round.
        self.discovery.LISTING_MAX = 4096
        self.upstream.envelope = (400, {"error": {"code": -32020,
                                                  "message": "x" * 4096}})
        self.opens_a_session()

    def opens_a_session(self) -> None:
        result, _lines = self.round()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(), OPENING)
        self.assertTrue(self.marked())
        self.assertFalse(self.modern())

    def test_a_refusal_lost_to_a_reset_still_goes_on_to_the_handshake(self):
        # Raised by a stand-in: a real reset can also discard the headers unread.
        with mock.patch.object(self.discovery, "_refusal",
                               side_effect=ConnectionResetError(104, "reset")):
            self.opens_a_session()

    def test_an_unreadable_refusal_about_the_moment_opens_nothing(self):
        for status in (408, 429):
            for length in (64, 4097):
                with self.subTest(status=status, length=length):
                    self.load(timeout="3")
                    self.upstream.requests.clear()
                    self.upstream.envelope = self.unread(status, length)
                    with mock.patch.object(self.discovery, "REPLY_MAX", 4096):
                        result, _lines = self.round()
                    self.assertTrue(result["status"].startswith(self.FAILED))
                    self.assertEqual(self.upstream.methods(), ["tools/list", ENVELOPE])
                    self.assertFalse(self.modern() or self.marked())

    def test_a_refusal_whose_body_outlasts_the_deadline_ends_the_round(self):
        self.load(timeout="1")
        self.upstream.envelope = self.unread(400)
        self.upstream.stall = {"refusal": 3}
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.discovery.list_tools(self.entry)
        self.assertEqual((caught.exception.kind, caught.exception.status),
                         ("timeout", None))
        self.assertEqual(self.upstream.methods(), ["tools/list", ENVELOPE])
        self.assertFalse(self.marked())

    def test_a_timeout_opens_nothing_and_keeps_its_kind(self):
        self.load(timeout="1")
        self.upstream.era = "dual"
        self.upstream.stall = {"envelope": 2}
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.discovery.list_tools(self.entry)
        self.assertEqual(str(caught.exception),
                         f"{self.FAILED}failed: no complete reply from mcp-acme within "
                         f"1.0s")
        self.assertEqual(caught.exception.kind, "timeout")
        self.assertEqual(self.upstream.methods(), ["tools/list", ENVELOPE])

    def test_a_failure_leaves_a_modern_mark(self):
        self.upstream.era = "modern"
        self.round()
        self.upstream.envelope = (500, None)
        self.round()
        self.assertTrue(self.modern())

    def test_an_id_a_refusal_or_an_answer_issues_is_quoted_as_its_hash(self):
        sid = "sid-0123456789abcdef"
        digest = hashlib.sha256(sid.encode()).hexdigest()[:12]
        for status, members in (
                (400, {"error": {"code": -32020, "message": f"under {sid}"}}),
                (200, {"error": {"code": -32020, "message": f"under {sid}"}}),
                (200, {"result": {"resultType": f"under {sid}"}})):
            with self.subTest(status=status, members=members):
                self.upstream.envelope = (status, members, ("Mcp-Session-Id", sid))
                result, _lines = self.round()
                self.assertNotIn(sid, result["status"])
                self.assertIn(f"under {digest}", result["status"])

    def test_a_long_refusal_is_quoted_to_the_cap(self):
        error = {"code": -32020, "message": "x" * 5000}
        self.upstream.envelope = (400, {"error": error})
        result, _lines = self.round()
        self.assertEqual(
            result["status"],
            f"{self.FAILED}failed: HTTP 400 from mcp-acme — 'Bad Request': "
            f"{str(error)[:200]}")

    def test_a_sessionless_answer_clears_the_modern_mark(self):
        self.upstream.era = "dual"
        self.round()
        self.upstream.stateless = True
        self.upstream.era = "handshake"
        _result, lines = self.round()
        self.assertEqual(lines, [self.cleared("it answered a request made without it")])
        self.assertFalse(self.modern())
        # A server with no mark to lose has nothing said of it.
        _result, lines = self.round()
        self.assertEqual(lines, [])

    def test_an_opened_session_clears_the_modern_mark(self):
        self.upstream.era = "dual"
        self.round()
        self.upstream.era = "handshake"
        result, lines = self.round()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(lines[0], self.cleared(
            "it refused a request made in it, and opened a session"))
        self.assertFalse(self.modern())
        self.assertTrue(self.marked())

    def test_leaving_the_roster_clears_the_modern_mark_and_an_endpoint_change_does_not(
            self):
        self.upstream.era = "modern"
        self.round()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.discovery.sessions.retire(
                [{**self.entry, "endpoint": {"port": 1, "path": "/other"}}])
        self.assertTrue(self.modern())
        self.assertEqual(out.getvalue(), "")
        with contextlib.redirect_stdout(out):
            self.discovery.sessions.retire([])
        self.assertEqual(out.getvalue(), self.cleared("it left the roster") + "\n")
        self.assertFalse(self.modern())

    def test_the_longest_round_is_six_requests_under_one_deadline(self):
        self.load(timeout="2")
        self.round()
        self.upstream.sessions.clear()
        given = []
        real = self.discovery._exchange

        def exchange(entry, message, deadline=None, *rest, **more):
            given.append(deadline)
            return real(entry, message, deadline, *rest, **more)

        with mock.patch.object(self.discovery, "_exchange", exchange):
            result, _lines = self.round()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(5), ["tools/list", *OPENING])
        self.assertEqual(len(given), 6)
        self.assertEqual(len({id(deadline) for deadline in given}), 1)


class SessionEndingTests(unittest.TestCase):
    """Ending discovery sessions via DELETE (tool-gateway/sessions.py)."""

    def setUp(self):
        self.load(timeout="3")
        self.upstream = _Server(self)
        self.entry = {"server": "mcp-acme",
                      "auth": {"type": "header", "header": "Authorization",
                               "template": "Bearer {secret}"},
                      "endpoint": {"port": self.upstream.port, "path": "/mcp"},
                      "tools": [{"tool": "get_widget", "action": "allow"}]}
        self.credential = "token-1"
        self.secrets_read = 0
        self.discovery.read_secret = self._read_secret
        patcher = mock.patch(
            "socket.getaddrinfo",
            lambda host, port, *_a, **_k: [(2, 1, 6, "", ("127.0.0.1", port))])
        patcher.start()
        self.addCleanup(patcher.stop)

    def _read_secret(self, _server):
        self.secrets_read += 1
        return self.credential

    def load(self, timeout: str):
        self.discovery = load_discovery({"GATEWAY_MCP_NET": "127.0.0.0/8",
                                         "GATEWAY_DISCOVERY_TIMEOUT": timeout})

    def _open(self, entry=None, sid="sid-first"):
        self.upstream.issue = sid
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = self.discovery.reconcile(entry or self.entry)
        self.assertEqual(result["status"], "ok")
        return result, out.getvalue().splitlines()

    def _drain_with_logs(self) -> list[str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertTrue(self.discovery.sessions._drain(5.0))
        return out.getvalue().splitlines()

    def _retire_and_drain(self, roster):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.discovery.sessions.retire(roster)
            self.assertTrue(self.discovery.sessions._drain(5.0))
        return out.getvalue().splitlines()

    def _digest(self, sid: str) -> str:
        return hashlib.sha256(sid.encode()).hexdigest()[:12]

    def test_removal_deletes_at_remembered_endpoint_and_clears_mark(self):
        self._open(sid="sid-rem")
        self.assertTrue(self.discovery.sessions.marked("mcp-acme"))
        lines = self._retire_and_drain([])
        self.assertFalse(self.discovery.sessions.marked("mcp-acme"))
        [deleted] = self.upstream.deletes
        self.assertEqual(deleted["session"], "sid-rem")
        self.assertEqual(deleted["version"], "2025-06-18")
        self.assertEqual(deleted["auth"], "Bearer token-1")
        self.assertEqual(deleted["path"], "/mcp")
        self.assertEqual(deleted["port"], self.upstream.port)
        self.assertEqual(len(lines), 1)
        self.assertIn(self._digest("sid-rem"), lines[0])
        self.assertIn("left the roster", lines[0])
        self.assertNotIn("sid-rem", lines[0])

    def test_removal_with_no_kept_session_still_clears_mark(self):
        self._open(sid="sid-gone")
        self.discovery.sessions._forget("mcp-acme")
        self.assertTrue(self.discovery.sessions.marked("mcp-acme"))
        lines = self._retire_and_drain([])
        self.assertFalse(self.discovery.sessions.marked("mcp-acme"))
        self.assertEqual(self.upstream.deletes, [])
        self.assertEqual(lines, [])

    def test_endpoint_change_deletes_old_endpoint_and_keeps_mark(self):
        self._open(sid="sid-ep")
        changed = {**self.entry, "endpoint": {"port": self.upstream.port + 1,
                                              "path": "/other"}}
        lines = self._retire_and_drain([changed])
        self.assertTrue(self.discovery.sessions.marked("mcp-acme"))
        [deleted] = self.upstream.deletes
        self.assertEqual(deleted["session"], "sid-ep")
        self.assertEqual(deleted["path"], "/mcp")
        self.assertEqual(deleted["port"], self.upstream.port)
        self.assertEqual(len(lines), 1)
        self.assertIn("endpoint changed", lines[0])

    def test_endpoint_change_to_non_object_deletes_old_and_keeps_mark(self):
        self._open(sid="sid-ep-bad")
        changed = {**self.entry, "endpoint": "not-an-object"}
        lines = self._retire_and_drain([changed])
        self.assertTrue(self.discovery.sessions.marked("mcp-acme"))
        [deleted] = self.upstream.deletes
        self.assertEqual(deleted["session"], "sid-ep-bad")
        self.assertIn("endpoint changed", lines[0])

    def test_auth_change_deletes_with_remembered_auth_and_keeps_mark(self):
        self._open(sid="sid-auth")
        changed = {**self.entry,
                   "auth": {"type": "header", "header": "X-Api-Key",
                            "template": "{secret}"}}
        lines = self._retire_and_drain([changed])
        self.assertTrue(self.discovery.sessions.marked("mcp-acme"))
        [deleted] = self.upstream.deletes
        self.assertEqual(deleted["session"], "sid-auth")
        self.assertEqual(deleted["auth"], "Bearer token-1")
        self.assertEqual(len(lines), 1)
        self.assertIn("auth changed", lines[0])

    def test_rules_change_malformed_rules_and_non_object_beside_server_send_no_delete(self):
        self._open(sid="sid-keep")
        cases = [
            [{"server": "mcp-acme", "auth": self.entry["auth"],
              "endpoint": self.entry["endpoint"],
              "tools": [{"tool": "get_widget", "action": "deny"}]}],
            [{"server": "mcp-acme", "auth": self.entry["auth"],
              "endpoint": self.entry["endpoint"],
              "tools": [{"tool": "get_widget"}]}],
            [{"server": "mcp-acme", "auth": self.entry["auth"],
              "endpoint": self.entry["endpoint"],
              "tools": "not-a-list"}],
            [self.entry, "not-an-object", {"server": 123}, {"server": ["bad"]}],
        ]
        for roster in cases:
            with self.subTest(roster=roster):
                lines = self._retire_and_drain(roster)
                self.assertEqual(self.upstream.deletes, [])
                self.assertEqual(lines, [])
                self.assertTrue(self.discovery.sessions.marked("mcp-acme"))
        # Session is still kept and reused.
        since = len(self.upstream.requests)
        self._open(sid="sid-unused")
        self.assertEqual(self.upstream.methods(since), ["tools/list", "tools/list"])
        self.assertEqual(self.upstream.requests[-1]["session"], "sid-keep")

    def test_absent_and_null_auth_match_empty_dict_and_send_no_delete(self):
        entry = {"server": "mcp-acme", "auth": None,
                 "endpoint": self.entry["endpoint"], "tools": []}
        self._open(entry=entry, sid="sid-noauth")
        for auth in (None, {}):
            roster = [{"server": "mcp-acme", "endpoint": self.entry["endpoint"],
                       "auth": auth}]
            self._retire_and_drain(roster)
        roster = [{"server": "mcp-acme", "endpoint": self.entry["endpoint"]}]
        self._retire_and_drain(roster)
        self.assertEqual(self.upstream.deletes, [])
        self.assertTrue(self.discovery.sessions.marked("mcp-acme"))

    def test_replaced_secret_deletes_old_and_never_lists_under_it(self):
        self._open(sid="sid-old")
        since = len(self.upstream.requests)
        self.credential = "token-2"
        self.upstream.issue = "sid-new"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = self.discovery.reconcile(self.entry)
            self.assertTrue(self.discovery.sessions._drain(5.0))
        self.assertEqual(result["status"], "ok")
        printed = out.getvalue()
        self.assertIn("replaced for a credential change", printed)
        self.assertIn(self._digest("sid-new"), printed)
        self.assertIn(self._digest("sid-old"), printed)
        self.assertNotIn("sid-old", printed)
        self.assertNotIn("sid-new", printed)
        # Old session was never sent tools/list after rotation.
        sent = [(r["method"], r["session"]) for r in self.upstream.requests[since:]]
        self.assertEqual(sent, [("tools/list", None),
                                (ENVELOPE, None),
                                ("initialize", None),
                                ("notifications/initialized", "sid-new"),
                                ("tools/list", "sid-new")])
        [deleted] = self.upstream.deletes
        self.assertEqual(deleted["session"], "sid-old")
        self.assertEqual(deleted["auth"], "Bearer token-2")

    def test_server_off_mcp_net_reads_secret_zero_times_in_list_tools(self):
        self.secrets_read = 0
        with mock.patch(
                "socket.getaddrinfo",
                lambda host, port, *_a, **_k: [(2, 1, 6, "", ("192.0.2.1", port))]), \
                self.assertRaises(self.discovery.DiscoveryError):
            self.discovery.list_tools(self.entry)
        self.assertEqual(self.secrets_read, 0)

    def test_normal_stateless_list_tools_reads_secret_once(self):
        self.upstream.stateless = True
        self.secrets_read = 0
        tools, _ = self.discovery.list_tools(self.entry)
        self.assertEqual([t["name"] for t in tools], ["get_widget"])
        self.assertEqual(self.secrets_read, 1)

    def test_refused_and_unreachable_deletes_log_one_line_and_drop_session(self):
        # Refused (HTTP 500 with long reason phrase).
        self._open(sid="sid-refused")
        self.upstream.delete_status = 500
        self.upstream.delete_reason = "x" * 500
        lines = self._retire_and_drain([])
        self.assertEqual(len(lines), 1)
        self.assertIn("could not end discovery session", lines[0])
        self.assertIn(self._digest("sid-refused"), lines[0])
        self.assertNotIn("sid-refused", lines[0])
        self.assertNotIn("x" * 250, lines[0])
        self.assertFalse(self.discovery.sessions.marked("mcp-acme"))
        # Unreachable (closed port / connection error).
        self.upstream.delete_status = 200
        self.upstream.delete_reason = None
        self._open(sid="sid-unreach")
        with mock.patch("socket.getaddrinfo",
                        side_effect=OSError("no route")):
            lines = self._retire_and_drain([])
        self.assertEqual(len(lines), 1)
        self.assertIn("could not end discovery session", lines[0])
        self.assertIn(self._digest("sid-unreach"), lines[0])
        self.assertNotIn("sid-unreach", lines[0])
        # Next round opens a fresh session.
        self.assertNotIn("mcp-acme", self.discovery.sessions._SESSIONS)

    def test_an_ender_error_naming_the_id_is_logged_with_its_hash_only(self):
        # `_dial` redacts the id before an error is raised, so this reaches the
        # backstop in `_run_end` with an ender that does not.
        sid = "sid-backstop-0123456789"

        def ender(*_a):
            raise RuntimeError(f"server said: unknown session {sid}")

        session = self.discovery.sessions._Session(
            session_id=sid, version="2025-06-18", endpoint=self.entry["endpoint"],
            auth=self.entry["auth"], auth_tag="t", ender=ender)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.discovery.sessions._run_end("mcp-acme", session, "removal")
        printed = out.getvalue()
        self.assertIn("could not end discovery session", printed)
        self.assertIn(f"server said: unknown session {self._digest(sid)};", printed)
        self.assertNotIn(sid, printed)

    def test_an_ender_error_under_an_empty_id_is_logged_as_it_is(self):
        def ender(*_a):
            raise RuntimeError("bo\x1bom")

        session = self.discovery.sessions._Session(
            session_id="", version="2025-06-18", endpoint=self.entry["endpoint"],
            auth=self.entry["auth"], auth_tag="t", ender=ender)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.discovery.sessions._run_end("mcp-acme", session, "removal")
        self.assertEqual(out.getvalue(), (
            f"tool-gateway: mcp-acme: could not end discovery session {self._digest('')} "
            f"(a hash of its id) after removal: bo\\x1bom; left to the server to expire\n"))

    def _failed_handshake(self) -> tuple[str, float, list[str]]:
        """The status of a round whose handshake fails, how long it took, and its log
        lines with the ender's, which may print during the round or after."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            started = time.monotonic()
            result = self.discovery.reconcile(self.entry)
            elapsed = time.monotonic() - started
            self.assertTrue(self.discovery.sessions._drain(5.0))
        return result["status"], elapsed, out.getvalue().splitlines()

    def test_a_failed_delete_after_a_failed_handshake_changes_only_the_log(self):
        initialized = (
            {"initialized_status": 500}, "sid-half",
            "notifications/initialized was not accepted: HTTP 500 from mcp-acme "
            "— 'Internal Server Error'", "notifications/initialized failed")
        spaced = ({}, "sid with space",
                  "initialize issued a session id that is not visible ASCII",
                  "an id not visible ASCII")
        refused = {"delete_status": 500, "delete_reason": lambda sid: f"no {sid}"}
        stalled = {"stall": {"delete": 3}}
        for name, (knobs, sid, reason, which), failure in (
                ("refused", initialized, refused),
                ("stalled", initialized, stalled),
                ("refused, spaced id", spaced, refused)):
            with self.subTest(name):
                self.load(timeout="2")
                self.discovery.read_secret = self._read_secret
                self.upstream.issue = sid
                digest = self._digest(sid)
                why = (f"HTTP 500 from mcp-acme — 'no {digest}'" if failure is refused
                       else "no complete reply from mcp-acme within 2.0s")
                turned = {**knobs, **failure}
                before = {knob: getattr(self.upstream, knob) for knob in turned}
                for knob, value in turned.items():
                    setattr(self.upstream, knob, value)
                try:
                    status, elapsed, lines = self._failed_handshake()
                finally:
                    for knob, value in before.items():
                        setattr(self.upstream, knob, value)
                self.assertEqual(status, f"{REFUSED}; then {reason}")
                self.assertLess(elapsed, 1.9)  # the DELETE's stall is not the round's
                self.assertEqual(lines, [
                    f"tool-gateway: mcp-acme: could not end discovery session {digest} "
                    f"(a hash of its id) after a failed handshake: {which}: {why}; "
                    f"left to the server to expire"])
                self._open(sid="sid-next")
                self.assertTrue(self.discovery.sessions.marked("mcp-acme"))

    def test_an_ender_thread_that_cannot_start_leaves_the_round_and_the_queue(self):
        real_start = threading.Thread.start

        def start(thread):
            if thread.name == "session-ender":
                raise RuntimeError("can't start new thread")
            real_start(thread)

        for later in ("retire", "end_all"):
            with self.subTest(later):
                self.load(timeout="3")
                self.discovery.read_secret = self._read_secret
                sessions = self.discovery.sessions
                self.upstream.deletes.clear()
                self.upstream.issue = "sid-half"
                self.upstream.initialized_status = 500
                out = io.StringIO()
                try:
                    with mock.patch.object(threading.Thread, "start", start), \
                            contextlib.redirect_stdout(out):
                        result = self.discovery.reconcile(self.entry)
                finally:
                    self.upstream.initialized_status = 202
                self.assertEqual(
                    result["status"],
                    f"{REFUSED}; then notifications/initialized was not accepted: "
                    f"HTTP 500 from mcp-acme — 'Internal Server Error'")
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(self.upstream.deletes, [])
                self._open(sid="sid-next")
                with contextlib.redirect_stdout(io.StringIO()):
                    if later == "retire":
                        sessions.retire([])
                        self.assertTrue(sessions._drain(5.0))
                    else:
                        sessions.end_all(3.0)
                self.assertEqual(sorted(d["session"] for d in self.upstream.deletes),
                                 ["sid-half", "sid-next"])

    def test_a_handshake_failing_after_end_all_sends_no_delete(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.discovery.sessions.end_all(1.0)
        self.upstream.initialized_status = 500
        status, _elapsed, lines = self._failed_handshake()
        self.assertIn("notifications/initialized was not accepted", status)
        self.assertEqual(self.upstream.deletes, [])
        self.assertEqual(lines, [])

    def test_duplicate_end_session_sends_only_one_delete(self):
        self._open(sid="sid-once")
        session = self.discovery.sessions._SESSIONS["mcp-acme"]
        self.discovery.sessions._end_session("mcp-acme", session, "first")
        self.discovery.sessions._end_session("mcp-acme", session, "second")
        self._drain_with_logs()
        self.assertEqual(len(self.upstream.deletes), 1)

    def test_end_all_runs_in_parallel_and_closes_the_table(self):
        stall = 0.6
        self.upstream.stall = {"delete": stall}
        for name, sid in (("mcp-a", "sid-a"), ("mcp-b", "sid-b"), ("mcp-c", "sid-c")):
            entry = {**self.entry, "server": name}
            self._open(entry=entry, sid=sid)
        out = io.StringIO()
        started = time.monotonic()
        with contextlib.redirect_stdout(out):
            self.discovery.sessions.end_all(5.0)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2 * stall)
        self.assertEqual({d["session"] for d in self.upstream.deletes},
                         {"sid-a", "sid-b", "sid-c"})
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 3)
        for sid in ("sid-a", "sid-b", "sid-c"):
            self.assertNotIn(sid, out.getvalue())
            self.assertIn(self._digest(sid), out.getvalue())
        # Session opened after end_all is not kept, and enqueue after end_all is ignored.
        self.upstream.stall = {}
        self._open(entry={**self.entry, "server": "mcp-after"}, sid="sid-after")
        self.assertFalse(self.discovery.sessions.marked("mcp-after"))
        self.assertEqual(self.discovery.sessions._SESSIONS, {})
        dummy = self.discovery.sessions._Session(
            session_id="sid-late", version="2025-06-18",
            endpoint=self.entry["endpoint"], auth=self.entry["auth"],
            auth_tag="t", ender=lambda *_a: self.fail("ender ran after close"))
        with self.discovery.sessions._LOCK:
            self.discovery.sessions._enqueue_locked("mcp-late", dummy, "late")
            self.assertEqual(len(self.discovery.sessions._QUEUE), 0)

    def test_end_all_deletes_an_item_still_queued_without_waiting_on_ender(self):
        first_entered = threading.Event()
        release_first = threading.Event()
        self.addCleanup(release_first.set)

        def hook(handler, sid):
            if sid == "sid-busy":
                first_entered.set()
                release_first.wait(5)
            handler.send_response(200)
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        self.upstream.delete_hook = hook
        self._open(entry={**self.entry, "server": "mcp-busy"}, sid="sid-busy")
        self._open(entry={**self.entry, "server": "mcp-queued"}, sid="sid-queued")
        # Retire mcp-busy first so the ender thread takes it and blocks.
        self.discovery.sessions.retire([{**self.entry, "server": "mcp-queued"}])
        self.assertTrue(first_entered.wait(3))
        # Now retire mcp-queued so it sits in _QUEUE behind mcp-busy.
        self.discovery.sessions.retire([])
        out = io.StringIO()
        started = time.monotonic()
        with contextlib.redirect_stdout(out):
            self.discovery.sessions.end_all(2.0)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.5)
        self.assertIn("sid-queued", {d["session"] for d in self.upstream.deletes})
        self.assertEqual([d["session"] for d in self.upstream.deletes].count("sid-busy"),
                         1)
        release_first.set()
        self._drain_with_logs()
        self.assertEqual([d["session"] for d in self.upstream.deletes].count("sid-queued"),
                         1)

    def test_end_all_returns_at_cap_and_logs_unfinished_hash_only(self):
        release = threading.Event()
        self.addCleanup(release.set)
        self._open(entry=self.entry, sid="sid-hang")
        seen_deadlines = []
        real_end_session = self.discovery.end_session

        def spy_end_session(entry, headers, deadline=None):
            seen_deadlines.append(deadline.budget if deadline is not None else None)
            # Stall past the cap here, not in the socket: the deadline handed in
            # equals the cap, so a real DELETE's own timeout races it and can end
            # the thread first ("could not end"), never reaching the cap's line.
            release.wait(5)
            return real_end_session(entry, headers, deadline)

        out = io.StringIO()
        started = time.monotonic()
        with mock.patch.object(self.discovery, "end_session", spy_end_session), \
                mock.patch.object(self.discovery.sessions, "END_ALL_CAP", 0.3), \
                contextlib.redirect_stdout(out):
            self.discovery.sessions.end_all(10.0)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.0)
        self.assertEqual(len(seen_deadlines), 1)
        self.assertIsNotNone(seen_deadlines[0])
        self.assertLessEqual(seen_deadlines[0], 0.35)
        printed = out.getvalue()
        self.assertIn("did not finish within 0.3s", printed)
        self.assertIn(self._digest("sid-hang"), printed)
        self.assertNotIn("sid-hang", printed)
        release.set()

    def test_end_all_with_no_sessions_closes_table(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.discovery.sessions.end_all(1.0)
        self.assertEqual(out.getvalue(), "")
        self.assertTrue(self.discovery.sessions._CLOSED)

    def test_mutating_entry_after_open_does_not_affect_stored_endpoint_or_auth(self):
        original = copy.deepcopy(self.entry)
        self._open(entry=self.entry, sid="sid-copy")
        self.entry["endpoint"]["path"] = "/mutated"
        self.entry["auth"]["header"] = "X-Mutated"
        # Comparing against the original shape ends nothing.
        lines = self._retire_and_drain([original])
        self.assertEqual(self.upstream.deletes, [])
        self.assertEqual(lines, [])
        # Comparing against the mutated dict triggers DELETE to the original endpoint/auth.
        lines = self._retire_and_drain([self.entry])
        self.assertEqual(len(lines), 1)
        [deleted] = self.upstream.deletes
        self.assertEqual(deleted["session"], "sid-copy")
        self.assertEqual(deleted["path"], "/mcp")
        self.assertEqual(deleted["auth"], "Bearer token-1")

    def test_escaped_and_long_session_id_is_redacted_before_truncation_in_delete_log(self):
        sid = "sid-a\\b'c\"d-" + "z" * 60
        sid_hash = self._digest(sid)
        # 500 reason phrase
        self._open(sid=sid)
        self.upstream.delete_status = 500
        self.upstream.delete_reason = f"refused {sid}"
        lines = self._retire_and_drain([])
        self.assertEqual(len(lines), 1)
        # The line opens with the id's hash whatever the server's text says.
        self.assertIn(f"HTTP 500 from mcp-acme — 'refused {sid_hash}'", lines[0])
        self.assertNotIn("sid-a", lines[0])
        self.assertNotIn("z" * 10, lines[0])
        # 302 Location header
        self.upstream.delete_status = 200
        self.upstream.delete_reason = None
        self._open(sid=sid)

        def redirect_hook(handler, _sid):
            handler.send_response(302)
            handler.send_header("Location", f"http://127.0.0.1:9/{'p' * 20}/{sid}")
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        self.upstream.delete_hook = redirect_hook
        lines = self._retire_and_drain([])
        self.assertEqual(len(lines), 1)
        self.assertIn(f"it pointed to 'http://127.0.0.1:9/{'p' * 20}/{sid_hash}'",
                      lines[0])
        self.assertNotIn("sid-a", lines[0])
        self.assertNotIn("z" * 10, lines[0])

    def test_a_delete_answered_with_no_http_shows_the_ids_hash_in_the_log(self):
        # `repr` escapes the one and the 120-character cut falls inside the other, so
        # `_run_end`'s own replacement, which comes after both, would find neither.
        def echo(handler, sid):
            handler.wfile.write(f"no session {sid}\r\n\r\n".encode("latin-1"))

        self.upstream.delete_hook = echo
        long, unspoken = "sid-" + "z" * 150, "sid\x85SECRET part"
        self._open(sid=long)
        logged = {long: ("left the roster", self._retire_and_drain([]))}
        self.upstream.issue = unspoken
        logged[unspoken] = ("a failed handshake: an id not visible ASCII",
                            self._failed_handshake()[2])
        for sid, (why, lines) in logged.items():
            with self.subTest(sid):
                digest = self._digest(sid)
                self.assertEqual(lines, [
                    f"tool-gateway: mcp-acme: could not end discovery session {digest} "
                    f"(a hash of its id) after {why}: not an HTTP reply from mcp-acme; "
                    f"the request was sent and may have run: BadStatusLine('no session "
                    f"{digest}\\r\\n'); left to the server to expire"])


def _whole(value, sid: str | None):
    """``value`` with every ``sid`` replaced by its hash, escaped form first, and nothing
    cut: what a quote must be the front of."""
    if isinstance(value, str) and sid:
        digest = hashlib.sha256(sid.encode()).hexdigest()[:12]
        for form in dict.fromkeys((json.dumps(sid)[1:-1], sid)):
            value = value.replace(form, digest)
        return value
    if isinstance(value, dict):
        return {_whole(key, sid): _whole(item, sid) for key, item in value.items()}
    if isinstance(value, list):
        return [_whole(item, sid) for item in value]
    return value


class _CountedList(list):
    """A list that counts the members iterated over."""

    visited = 0

    def __iter__(self):
        for item in super().__iter__():
            self.visited += 1
            yield item


class _CountedDict(dict):
    """An object that counts the members iterated over."""

    visited = 0

    def items(self):
        for item in super().items():
            self.visited += 1
            yield item


class QuoteTests(unittest.TestCase):
    """Redacting and cutting a server's text in one step. A quote must equal the text
    redacted whole and then cut, at every cut, so no part of an id shows and nothing
    else is lost, for work that does not grow with the text."""

    LONG = "sid-" + "z" * 40

    def setUp(self):
        self.sessions = load_discovery().sessions

    def test_a_text_is_what_replacing_everything_and_then_cutting_gives(self):
        long, slash = self.LONG, "sid-0123456789\\"
        cases = {
            "one id, longer than its hash": (f"no {long} here", long),
            "one id, shorter than its hash": ("no s-1 here", "s-1"),
            "many ids, longer than the hash": (f"{long} " * 30, long),
            "many ids, nothing between them": (long * 30, long),
            "a one-character id filling the text": ("a" * 60, "a"),
            "an id that overlaps itself": ("a" * 61, "aa"),
            "an id cut short by the text's end": (f"no {long} or {long[:-1]}", long),
            "an escaped id, in both forms": (
                f"{AWKWARD} {json.dumps(AWKWARD)} {AWKWARD}", AWKWARD),
            "an escaped form first": (f"{json.dumps(AWKWARD)} {AWKWARD}", AWKWARD),
            "an id ending in a backslash, escaped": (json.dumps([slash, slash]), slash),
            "an id ending in a backslash, as sent": (f"no {slash} or {slash}.", slash),
            "no id in the text": ("nothing to see", long),
            "no id": (f"no {long} here", None),
            "an empty id": (f"no {long} here", ""),
            "an empty text": ("", long),
        }
        for name, (text, sid) in cases.items():
            whole = _whole(text, sid)
            for shown in range(len(text) + len(whole) + 2):
                with self.subTest(name, shown=shown):
                    self.assertEqual(self.sessions._redact_text(text, sid, shown),
                                     whole[:shown])

    def test_an_id_at_the_cut_is_its_hash_or_out_of_sight(self):
        digest = hashlib.sha256(self.LONG.encode()).hexdigest()[:12]
        for before, shown in {
                8: "p" * 8 + digest[:2],  # across the cut
                9: "p" * 9 + digest[:1],  # starting on the last character shown
                10: "p" * 10,             # starting right after it
        }.items():
            with self.subTest(before=before):
                self.assertEqual(self.sessions._redact_text(
                    "p" * before + self.LONG, self.LONG, 10), shown)

    def _assert_quoted_as_whole(self, value, sid, shown):
        self.assertEqual(str(self.sessions._redacted(value, sid, shown))[:shown],
                         str(_whole(value, sid))[:shown])

    def test_a_value_is_what_redacting_everything_then_formatting_and_cutting_gives(self):
        long = self.LONG
        value = {"code": -32603, "message": f"no {long}, {long}",
                 "data": [{long: [long, 1, 1.5, True, None, "", {}, []]}, [[long]],
                          {"live": False, "ids": [long, f"<{long}>"]}, "end"],
                 "more": {"a": "", "b": {"c": "tail"}}}
        for sid in (long, "z", None, ""):
            for shown in range(1, len(str(value)) + 5):
                with self.subTest(sid=sid, shown=shown):
                    self._assert_quoted_as_whole(value, sid, shown)
        for small in ("plain", long * 3, "", [1, 2, 3], ["a", "b", "c"], {"a": "b", "c": 1}):
            for shown in range(1, 40):
                with self.subTest(value=small, shown=shown):
                    self._assert_quoted_as_whole(small, long, shown)

    def test_a_key_starting_with_an_earlier_one_keeps_both_values(self):
        # Cut to the room left, `codeword` would become `code` at one of these lengths
        # and put its value at the front of the quote.
        for length in range(150, 211):
            value = {"code": -32603, "message": "m" * length, "codeword": 1}
            for sid in (None, self.LONG):
                with self.subTest(length=length, sid=sid):
                    self._assert_quoted_as_whole(value, sid, 200)

    def test_an_error_is_quoted_to_200_characters(self):
        quoted = self.sessions.quoted_error
        self.assertEqual(quoted({"message": "x" * 300}, None),
                         "{'message': '" + "x" * 187)
        # Quote marks, brackets and long numbers are cut too, though not counted.
        self.assertEqual(quoted([10 ** 50] * 100, None), str([10 ** 50] * 100)[:200])
        self.assertEqual(quoted("a" * 300, "a"),
                         (hashlib.sha256(b"a").hexdigest()[:12] * 17)[:200])

    def test_quoting_a_long_error_that_names_a_short_id_takes_little_memory(self):
        for message in ("a" * 2_000_000, "a" + "b" * 2_000_000):
            with self.subTest(message[:2]):
                error = {"code": -32603, "message": message}
                self.sessions.quoted_error(error, "a")
                tracemalloc.start()
                try:
                    self.sessions.quoted_error(error, "a")
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertLess(peak, 200_000)

    def test_only_the_members_that_can_show_are_visited(self):
        for item in (1, "", [], {}, "a"):
            for sid in (None, "a"):
                members = _CountedList([item] * 100_000)
                named = _CountedDict((f"k{n}", item) for n in range(100_000))
                with self.subTest(item=item, sid=sid):
                    self.sessions.quoted_error(members, sid)
                    self.sessions.quoted_error(named, sid)
                    self.assertTrue(0 < members.visited <= 201, members.visited)
                    self.assertTrue(0 < named.visited <= 201, named.visited)
        members = _CountedList(["x" * 100] * 100)
        self.sessions.quoted_error(members, None)
        self.assertLessEqual(members.visited, 3)  # a string counts its length

    def test_the_id_is_hashed_and_escaped_once_per_quote(self):
        # Nothing bounds an id's length, so once per string would multiply it.
        with mock.patch.object(self.sessions, "_mask",
                               wraps=self.sessions._mask) as mask:
            self.sessions.quoted_error([""] * 50, self.LONG)
        self.assertEqual(mask.call_count, 1)


if __name__ == "__main__":
    unittest.main()
