# SPDX-License-Identifier: Apache-2.0
"""Discovery against a server that needs a session (tool-gateway/sessions.py).

Through the real ``reconcile``, ``list_tools`` and ``post``, and urllib over loopback,
against a hand-written stand-in that answers as the reference SDK was measured to
(NOTES.md, "A stateful MCP server refuses a request without its session"): a request
without a session gets a 400, ``initialize`` issues one, an unknown session gets a
404. getaddrinfo is patched to loopback, as in tests/test_tool_discovery.py.
"""
from __future__ import annotations

import contextlib
import hashlib
import http.server
import io
import json
import sys
import threading
import time
import unittest
from unittest import mock

from _loader import load_discovery

TOOLS = [{"name": "get_widget", "inputSchema": {"type": "object"},
          "annotations": {"readOnlyHint": True}}]

#: What the knobs ``test_a_refused_handshake_keeps_nothing_and_leaves_the_mark`` turns
#: are set back to.
#: ``init_result``'s default: the result built from ``offer``.
_BUILT = object()

DEFAULTS = {"offer": None, "issue": "sid-0123456789abcdef", "init_error": False,
            "init_status": None, "initialized_status": 202, "init_result": _BUILT}

#: The 400 a stateful server answers a sessionless request with, as the status reads.
REFUSED = "HTTP 400 from mcp-acme — 'Bad Request'"


class _Server:
    """A stand-in streamable-HTTP MCP server on loopback: threaded, HTTP/1.1, each
    reply SSE. Stateful unless ``stateless`` is set. Every POST is recorded, with its
    method (None for an answer to a request the server sent), its session headers and
    its parsed body.

    Knobs, read per request: ``issue`` (a session id, or None to issue none),
    ``offer`` (the version ``initialize`` counter-offers; None echoes the request's),
    ``init_result`` (what ``initialize`` returns as its result, in place of one built
    from ``offer``), ``init_error``, ``init_status`` (an HTTP status ``initialize`` is
    refused with), ``initialized_status``, ``session_list_status`` (answered once to a
    ``tools/list`` under a known session), ``session_list_error`` (a JSON-RPC error
    answering it, every time), ``expire_after_init`` (every session
    forgotten once ``initialized`` lands), ``ping`` (a ping sent on the stream of a
    ``tools/list`` under a session, held until answered), ``stall`` (seconds to wait
    before answering, keyed by step: ``list``, ``session-list``, ``initialize``,
    ``initialized``, ``answer``) and ``delay`` (the same for every step)."""

    WAIT = 5

    def __init__(self, test):
        self.requests: list[dict] = []
        self.sessions: set[str] = set()
        self.stateless = False
        self.issue = "sid-0123456789abcdef"
        self.offer = None
        self.init_result = _BUILT
        self.init_error = False
        self.init_status = None
        self.session_list_error = None
        self.initialized_status = 202
        self.session_list_status = None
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
            handler.reply(202)
            return
        if method == "initialize":
            self.wait("initialize")
            if self.init_status is not None:
                handler.reply(self.init_status)
                return
            params = message.get("params") or {}
            if self.init_error or not isinstance(params.get("clientInfo"), dict):
                handler.reply(200, {"jsonrpc": "2.0", "id": message["id"],
                                    "error": {"code": -32602,
                                              "message": "bad initialize"}})
                return
            result = {"protocolVersion": self.offer or params["protocolVersion"],
                      "capabilities": {"tools": {}},
                      "serverInfo": {"name": "acme", "version": "1"}}
            if self.init_result is not _BUILT:
                result = self.init_result
            headers = []
            if not self.stateless and self.issue is not None:
                self.sessions.add(self.issue)
                headers.append(("Mcp-Session-Id", self.issue))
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
            if self.ping:
                self.stream_with_ping(handler, message)
                return
        handler.reply(200, {"jsonrpc": "2.0", "id": message["id"],
                            "result": {"tools": TOOLS}})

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
        self.assertEqual(self.upstream.methods(),
                         ["tools/list", "initialize", "notifications/initialized",
                          "tools/list"])
        self.assertEqual(result["status"], "ok")
        self.assertEqual([tool["name"] for tool in result["tools"]], ["get_widget"])
        self.assertTrue(self.marked())
        self.assertEqual(lines, [self.opened()])
        initialize = self.upstream.requests[1]["message"]
        self.assertEqual(initialize["params"],
                         {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "dockade-tool-gateway",
                                         "version": "0.1.0"}})
        self.assertNotIn("id", self.upstream.requests[2]["message"])
        with mock.patch.object(self.discovery.urllib.request, "urlopen", urlopen):
            self.assertEqual(self.discovery.push_inventory([result]), "")
        [payload] = pushed
        self.assertEqual([tool["name"] for tool in
                          payload["servers"]["mcp-acme"]["tools"]], ["get_widget"])
        self.assertNotIn("sid-0123456789abcdef", json.dumps(payload))

    def test_the_session_is_kept_across_rounds(self):
        self.round()
        result, lines = self.round()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(4), ["tools/list", "tools/list"])
        self.assertEqual(self.upstream.requests[5]["session"], "sid-0123456789abcdef")
        self.assertEqual(lines, [])

    def test_a_404_on_a_kept_session_opens_another(self):
        self.round()
        self.upstream.sessions.clear()
        self.upstream.issue = "sid-second"
        result, lines = self.round()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(4),
                         ["tools/list", "tools/list", "initialize",
                          "notifications/initialized", "tools/list"])
        self.assertEqual(self.upstream.requests[-1]["session"], "sid-second")
        self.assertEqual(lines, [self.opened("re-opened", "sid-second")])
        self.assertTrue(self.marked())

    def test_a_404_on_a_session_opened_this_round_fails_it_and_keeps_the_mark(self):
        self.upstream.expire_after_init = True
        result, _lines = self.round()
        self.assertEqual(result["status"],
                         f"{REFUSED}; then HTTP 404 from mcp-acme — 'Not Found'")
        self.assertEqual(len(self.upstream.requests), 4)
        self.assertTrue(self.marked())
        self.upstream.expire_after_init = False
        self.round()
        # The session that drew the 404 was not kept.
        self.assertEqual(self.upstream.methods(4)[:3],
                         ["tools/list", "initialize", "notifications/initialized"])

    def test_an_initialize_with_no_session_id_unmarks_the_server(self):
        self.round()
        self.upstream.sessions.clear()
        self.upstream.issue = None
        result, lines = self.round()
        self.assertEqual(result["status"], REFUSED)
        self.assertEqual(self.upstream.methods(4),
                         ["tools/list", "tools/list", "initialize"])
        self.assertFalse(self.marked())
        self.assertEqual(lines, [])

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
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.upstream.methods(4), ["tools/list"])
        self.assertFalse(self.marked())
        self.upstream.stateless = False
        self.round()
        self.assertEqual(self.upstream.methods(5)[:2], ["tools/list", "initialize"])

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
        self.assertEqual(self.upstream.methods(6), ["tools/list", "tools/list"])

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
        self.assertEqual(self.upstream.methods(5), ["tools/list", "tools/list"])

    def test_a_4xx_under_a_kept_session_forgets_it_and_keeps_the_mark(self):
        for status in (400, 401, 499):
            with self.subTest(status=status):
                self.load(timeout="3")
                self.upstream.requests.clear()
                self.round()
                self.upstream.session_list_status = status
                result, _lines = self.round()
                self.assertTrue(result["status"].startswith(f"{REFUSED}; then HTTP "
                                                            f"{status} from mcp-acme"))
                self.assertTrue(self.marked())
                self.round()
                self.assertEqual(self.upstream.methods(6)[:3],
                                 ["tools/list", "initialize",
                                  "notifications/initialized"])

    def test_a_5xx_under_a_kept_session_keeps_it(self):
        self.round()
        self.upstream.session_list_status = 500
        result, _lines = self.round()
        self.assertEqual(result["status"],
                         f"{REFUSED}; then HTTP 500 from mcp-acme — "
                         f"'Internal Server Error'")
        self.assertTrue(self.marked())
        self.round()
        self.assertEqual(self.upstream.methods(6), ["tools/list", "tools/list"])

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
        cases = {
            "counter-offer": (
                ("offer", "2099-01-01"),
                "initialize offered protocol version '2099-01-01', which the gateway "
                "does not speak"),
            "space": (("issue", "sid with space"),
                      "initialize issued a session id that is not visible ASCII"),
            "non-ascii": (("issue", "sid-naïve"),
                          "initialize issued a session id that is not visible ASCII"),
            "error": (("init_error", True),
                      "initialize was answered with an error: "
                      "{'code': -32602, 'message': 'bad initialize'}"),
            "null result": (
                ("init_result", None),
                "initialize offered protocol version None, which the gateway does not "
                "speak"),
            "list result": (
                ("init_result", ["2025-06-18"]),
                "initialize offered protocol version None, which the gateway does not "
                "speak"),
            "long counter-offer": (
                ("offer", "2" * 100),
                "initialize offered protocol version '" + "2" * 59 + ", which the "
                "gateway does not speak"),
            "initialize-status": (
                ("init_status", 500),
                "initialize failed: HTTP 500 from mcp-acme — 'Internal Server Error'"),
            "initialized": (
                ("initialized_status", 500),
                "notifications/initialized was not accepted: HTTP 500 from mcp-acme "
                "— 'Internal Server Error'"),
        }
        for name, ((knob, value), reason) in cases.items():
            for premarked in (False, True):
                with self.subTest(name, premarked=premarked):
                    self.load(timeout="3")
                    self.upstream.requests.clear()
                    if premarked:
                        self.round()
                        self.upstream.sessions.clear()
                    setattr(self.upstream, knob, value)
                    try:
                        result, lines = self.round()
                    finally:
                        setattr(self.upstream, knob, DEFAULTS[knob])
                    self.assertEqual(result["status"], f"{REFUSED}; then {reason}")
                    self.assertEqual(self.marked(), premarked)
                    self.assertFalse(any("sid" in line for line in lines))
                    since = len(self.upstream.requests)
                    self.round()
                    self.assertEqual(self.upstream.methods(since)[:2],
                                     ["tools/list", "initialize"])

    def test_session_headers_ride_every_request_under_a_session_and_no_other(self):
        self.upstream.offer = "2025-03-26"
        self.upstream.ping = True
        result, lines = self.round()
        self.assertEqual(result["status"], "ok")
        sent = [(r["method"], r["session"], r["version"])
                for r in self.upstream.requests]
        under = ("sid-0123456789abcdef", "2025-03-26")
        self.assertEqual(sent, [("tools/list", None, None),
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
        self.upstream.session_list_status = 401
        failed, more = self.round()
        text = json.dumps([result, failed, lines, more])
        for sid in ("sid-0123456789abcdef", "sid-second"):
            self.assertNotIn(sid, text)
        self.assertEqual(lines, [self.opened("re-opened", "sid-second")])


if __name__ == "__main__":
    unittest.main()
