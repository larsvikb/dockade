# SPDX-License-Identifier: Apache-2.0
"""Guards over the gateway's discovery and reconciliation.

The point of this module is a REPORT, so the tests are mostly about the report being
right rather than about a refusal. That is a different bar from
``tests/test_tool_gateway.py``, and the reason is worth stating: nothing here grants.
A wrong answer from a server can only make the report wrong, because execution policy
is decided per call against rules an operator wrote, and a tool missing from every
list below is still denied by default if it is ever called.

What that buys is that these tests can use fixtures freely — a fake server's reply is
just a string — and what it costs is that a bug here is silent. Hence the coverage:
every failure direction is asserted to produce a LINE, because a diagnostic that
vanishes on error is worse than one that was never written.
"""
from __future__ import annotations

import contextlib
import gc
import hashlib
import http.client
import http.server
import io
import itertools
import json
import os
import pathlib
import re
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import urllib.error
import urllib.request
from typing import ClassVar
from unittest import mock

from _loader import load_control_plane, load_discovery, load_inventory
from test_topology import _scalar, _service

#: A roster entry as ``/tool/roster`` serves one, trimmed to what this module reads.
#: Written out rather than imported from the control plane: these two are separate
#: processes that agree by contract, and a shared constant would make a test pass on
#: a contract neither side actually implements.
ENTRY = {"server": "mcp-github",
         "auth": {"type": "header", "header": "Authorization",
                  "template": "Bearer {secret}"},
         "endpoint": {"port": 8082, "path": "/mcp"},
         "tools": [{"tool": "get_issue", "action": "allow"},
                   {"tool": "create_pr", "action": "ask"}]}


def sse(result: dict, request_id: int = 1) -> str:
    """An MCP reply in the shape the server actually sends — SSE, not a JSON body."""
    return (f"data: "
            f"{json.dumps({'jsonrpc': '2.0', 'id': request_id, 'result': result})}\n\n")


def response(result: dict) -> dict:
    """What ``post`` returns for a reply carrying ``result``."""
    return {"jsonrpc": "2.0", "id": 1, "result": result}


class Reply(io.BytesIO):
    """A server's reply as ``_OPENER.open`` hands one to ``post``: a binary stream
    with a Content-Type."""

    def __init__(self, body, content_type: str = "text/event-stream"):
        super().__init__(body.encode() if isinstance(body, str) else body)
        self.headers = {"Content-Type": content_type}


def read(discovery, raw: str, request_id: int = 1, on_request=None) -> dict:
    """``raw``, a reply's text, through the real reader: as `text/event-stream` when it
    has a data line, as `application/json` otherwise, as a server labels each."""
    content_type = ("text/event-stream" if re.search(r"(?m)^data:", raw)
                    else "application/json")
    return discovery.read_reply(Reply(raw, content_type), content_type, request_id,
                                on_request or (lambda request: None))


def echoing(result: dict, dialled: list | None = None):
    """A stand-in for ``_OPENER.open`` answering each request with ``result`` under the
    id the request carried, recording each request in ``dialled``."""
    @contextlib.contextmanager
    def urlopen(request, *_args, **_kwargs):
        if dialled is not None:
            dialled.append(request)
        yield Reply(sse(result, json.loads(request.data)["id"]))
    return urlopen


#: A reply body the swapped-in ``json.loads`` refuses as too deep: a marker rather than
#: a real nesting, so the proof does not depend on the depth at which this interpreter
#: gives up.
TOO_DEEP = b'"too-deep"'


def _loads_recursing_on_marker(real=json.loads):
    def stand_in(value, *args, **kwargs):
        if value == TOO_DEEP:
            raise RecursionError("too deep")
        return real(value, *args, **kwargs)
    return stand_in


def _parse_error(body: bytes) -> str:
    try:
        json.loads(body)
    except ValueError as exc:
        return str(exc)
    raise AssertionError(f"{body!r} parsed")


#: Each way the control plane can answer badly, by where real code raises it: the dial
#: for a status line that is not HTTP, the response's read for a connection reset or
#: a body cut short, and the parse of the reply for one that is not JSON or is nested
#: too deeply. Each with the text the reason quotes.
CONTROL_FAULTS = {
    "BadStatusLine": (dict(on_open=http.client.BadStatusLine("garbage")), "garbage"),
    "ConnectionResetError": (dict(on_read=ConnectionResetError("reset")), "reset"),
    "IncompleteRead": (dict(on_read=http.client.IncompleteRead(b"par", 10)),
                       "IncompleteRead(3 bytes read, 10 more expected)"),
    "ValueError": (dict(reply=b"{not json"), _parse_error(b"{not json")),
    "RecursionError": (dict(reply=TOO_DEEP), "too deep"),
}


@contextlib.contextmanager
def control_plane_answering(discovery, *, reply=b"{}", on_open=None, on_read=None):
    """``CONTROL_OPENER.open`` stood in for, answering ``reply`` or raising
    ``on_open`` or ``on_read`` where real code would. It parses nothing itself, so a
    RecursionError can only come from the code under test."""
    @contextlib.contextmanager
    def urlopen(_request, *_args, **_kwargs):
        if on_open is not None:
            raise on_open
        stream = io.BytesIO(reply)
        if on_read is not None:
            stream.read = mock.Mock(side_effect=on_read)
        yield stream

    with mock.patch.object(discovery.CONTROL_OPENER, "open", urlopen), \
            mock.patch.object(discovery.json, "loads", _loads_recursing_on_marker()):
        yield


@contextlib.contextmanager
def inherited_proxy(port: int):
    """The environment a Docker client's `proxies` config gives a container, naming the
    proxy on loopback ``port``. Load the module under test INSIDE it: an opener reads
    the variables when it is built. ``NO_PROXY`` goes, since a sandbox's covers
    127.0.0.1, and so does urllib's cached opener, which a bare ``urlopen`` would reuse;
    either would send a dial direct whatever the code under test does."""
    url = f"http://127.0.0.1:{port}"
    env = {name: value for name, value in os.environ.items()
           if name.lower() != "no_proxy"}
    env.update(http_proxy=url, HTTP_PROXY=url)
    with mock.patch.dict(os.environ, env, clear=True), \
            mock.patch.dict(sys.modules), \
            mock.patch.object(urllib.request, "_opener", None):
        yield


def answering_on_loopback(test: unittest.TestCase, reply: bytes,
                          status: int = 200) -> tuple[int, list]:
    """An HTTP server on loopback answering every request ``status`` with ``reply``, and
    the list it records each request line in."""
    seen: list[str] = []

    class Answer(http.server.BaseHTTPRequestHandler):
        def _answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append(self.requestline)
            self.send_response(status)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        do_GET = do_POST = do_DELETE = _answer

        def log_message(self, *_args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Answer)
    test.addCleanup(server.server_close)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.shutdown)
    return server.server_address[1], seen


class ParseTests(unittest.TestCase):

    def setUp(self):
        self.discovery = load_discovery()

    def parse(self, raw: str) -> list[dict]:
        return self.discovery.parse_tools(read(self.discovery, raw))

    def test_the_sse_shape_is_parsed(self):
        # The measured shape (NOTES.md). If this breaks, enumeration is broken.
        tools = self.parse(sse({"tools": [{"name": "get_issue"}]}))
        self.assertEqual([t["name"] for t in tools], ["get_issue"])

    def test_a_plain_json_body_is_also_parsed(self):
        # Legal for this transport and not what the server sends today. Accepted so a
        # version bump cannot silently empty the report — the failure would look like
        # "the server exposes no tools", which is a sentence this report is supposed
        # to be trusted about.
        body = json.dumps({"jsonrpc": "2.0", "id": 1,
                           "result": {"tools": [{"name": "get_issue"}]}})
        self.assertEqual([t["name"] for t in self.parse(body)],
                         ["get_issue"])

    def test_prose_is_reported_as_prose(self):
        # The bad-bearer failure mode: a bare line of text, no JSON. The parse error
        # is the symptom and the text is the diagnosis, so the text has to survive
        # into the message or an operator is left debugging a JSONDecodeError.
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.parse("Missing Authorization header")
        self.assertIn("Missing Authorization header", str(caught.exception))

    def test_a_jsonrpc_error_is_not_an_empty_tool_list(self):
        # The one that matters most. `result` is absent on an error reply, so a naive
        # reader returns [] and the report says the server exposes nothing — which
        # would read as "every rule is dead policy" and invite someone to delete them.
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.parse(
                'data: {"jsonrpc":"2.0","id":1,"error":{"code":-32601}}')
        self.assertIn("-32601", str(caught.exception))

    def test_a_sessionless_error_nested_past_the_recursion_limit_shows_a_placeholder(self):
        deep = sys.getrecursionlimit() + 100
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.parse('data: {"jsonrpc":"2.0","id":1,"error":{"code":-32603,"data":'
                       + "[" * deep + "]" * deep + "}}")
        self.assertEqual(
            str(caught.exception),
            f"server returned an error: {{'code': -32603, 'data': "
            f"{'[' * 19}'(nested too deeply to show)'{']' * 19}}}")

    def test_an_empty_reply_is_an_error(self):
        with self.assertRaises(self.discovery.DiscoveryError):
            self.parse("")

    def test_valid_json_that_is_not_an_object_is_an_error_not_a_crash(self):
        # `message.get(...)` on a list or a string raised AttributeError, which
        # `reconcile` does not catch — so one server answering oddly killed the
        # reconcile thread for the life of the process, healthcheck still green.
        for raw in ("[]", '"x"', "null", "7", "data: []\n\n"):
            with self.subTest(raw=raw), \
                    self.assertRaises(self.discovery.DiscoveryError):
                self.parse(raw)

    def test_a_result_without_a_tool_list_is_an_error_not_an_empty_list(self):
        # `{"result": null}` and `{"result": []}` are not "this server exposes
        # nothing", which is the claim an empty list makes and which the inventory
        # push would then carry to the operator's picker.
        for result in (None, [], "tools", {"tools": None}, {"tools": {"a": 1}}):
            with self.subTest(result=result):
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result})
                with self.assertRaises(self.discovery.DiscoveryError) as caught:
                    self.parse(body)
                self.assertIn("no tool list", str(caught.exception))

    def test_a_notification_ahead_of_the_response_is_skipped(self):
        # Q4. A stream may carry progress or log notifications before the response;
        # taking the first event read one of those as the reply.
        raw = ('data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\n\n'
               + sse({"tools": [{"name": "get_issue"}]}))
        self.assertEqual([t["name"] for t in self.parse(raw)],
                         ["get_issue"])

    def test_a_request_from_the_server_is_not_taken_for_the_reply(self):
        # It has an id — possibly OUR id — and a `method`. The method is what marks it
        # as a request rather than the response to ours.
        raw = ('data: {"jsonrpc":"2.0","id":1,"method":"sampling/createMessage"}\n\n'
               + sse({"tools": [{"name": "get_issue"}]}))
        self.assertEqual([t["name"] for t in self.parse(raw)],
                         ["get_issue"])

    def test_sse_is_read_by_the_spec_not_by_the_line(self):
        # The optional space, a message split over several data lines, CRLF endings,
        # and the fields that are not data. Each is legal SSE a server may send.
        body = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "x"}]}}
        text = json.dumps(body, indent=1)
        split = "".join(f"data:{line}\r\n" for line in text.splitlines())
        raw = (": a comment\r\nevent: message\r\nid: 7\r\n" + split + "\r\n")
        self.assertEqual([t["name"] for t in self.parse(raw)], ["x"])

    def test_a_stream_that_never_answers_our_request_is_an_error(self):
        for raw in ('data: {"jsonrpc":"2.0","method":"notifications/progress",'
                    '"params":{"progress":1}}\n\n',
                    sse({"tools": []}).replace('"id": 1', '"id": 2')):
            with self.subTest(raw=raw), \
                    self.assertRaises(self.discovery.DiscoveryError) as caught:
                self.parse(raw)
            self.assertIn("no response", str(caught.exception))

    def test_a_malformed_reply_is_a_line_in_the_report_not_a_dead_thread(self):
        # Through `reconcile`, which is what the loop calls: the shape error has to
        # arrive as the DiscoveryError it catches, and read as NOT ENUMERATED.
        self.discovery.post = lambda *_a, **_k: read(self.discovery, "[]")
        report = "\n".join(self.discovery.format_report([self.discovery.reconcile(ENTRY)]))
        self.assertIn("NOT ENUMERATED", report)
        self.assertIn("expected a JSON object", report)


def _resolves_to(*addresses):
    """A ``getaddrinfo`` that answers with ``addresses``, in order — Docker DNS for a
    name the gateway can see on more than one network."""
    def getaddrinfo(host, port, *args, **kwargs):
        return [(2, 1, 6, "", (address, port)) for address in addresses]
    return getaddrinfo


class PlacementTests(unittest.TestCase):
    """Where a server's credential may go (S21). The gateway dials by name and Docker
    DNS answers from every network it shares, sandbox-net included, so the address is
    what decides — and it has to be on mcp-net."""

    def setUp(self):
        self.discovery = load_discovery()
        self.discovery.read_secret = lambda server: "the-token"
        self.dialled = []

        patcher = mock.patch.object(self.discovery._OPENER, "open",
                                    echoing({"tools": []}, self.dialled))
        patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, *addresses):
        with mock.patch("socket.getaddrinfo", _resolves_to(*addresses)):
            return self.discovery.post(ENTRY, {"id": 1})

    def test_the_server_is_dialled_at_its_mcp_net_address_under_its_own_name(self):
        self.post("172.28.0.11")
        [request] = self.dialled
        self.assertEqual(request.full_url, "http://172.28.0.11:8082/mcp")
        # What urllib sent when the name was in the URL, so the server sees no change.
        self.assertEqual(request.get_header("Host"), "mcp-github:8082")
        self.assertEqual(request.get_header("Authorization"), "Bearer the-token")

    def test_the_port_and_path_are_the_ones_the_roster_gives(self):
        entry = {**ENTRY, "endpoint": {"port": 3000, "path": "/v1/mcp"}}
        with mock.patch("socket.getaddrinfo", _resolves_to("172.28.0.11")):
            self.discovery.post(entry, {"id": 1})
        [request] = self.dialled
        self.assertEqual(request.full_url, "http://172.28.0.11:3000/v1/mcp")
        self.assertEqual(request.get_header("Host"), "mcp-github:3000")

    def test_an_endpoint_that_could_move_the_host_dials_nothing(self):
        # The path follows the checked address in the URL, so `@host` there would make
        # `host` the one dialled, with the credential. Refused before anything resolves
        # or any secret is read, as a bad name is.
        self.discovery.read_secret = mock.Mock(return_value="the-token")
        for endpoint in ({"port": 8082, "path": "@evil.example/mcp"},
                         {"port": 8082, "path": "//evil.example/mcp"},
                         {"port": 8082, "path": "/mcp?x=@evil.example"},
                         {"port": 8082, "path": "/%40evil.example"},
                         {"port": 8082, "path": "/../mcp"},
                         {"port": 8082, "path": "mcp"},
                         {"port": "8082@evil.example", "path": "/mcp"},
                         {"port": 0, "path": "/mcp"},
                         {"port": True, "path": "/mcp"},
                         {"path": "/mcp"},
                         None):
            with self.subTest(endpoint=endpoint), \
                    self.assertRaises(self.discovery.DiscoveryError):
                self.post_to({**ENTRY, "endpoint": endpoint}, "172.28.0.11")
        self.assertEqual(self.dialled, [])
        self.discovery.read_secret.assert_not_called()

    def post_to(self, entry, *addresses):
        with mock.patch("socket.getaddrinfo", _resolves_to(*addresses)):
            return self.discovery.post(entry, {"id": 1})

    def test_the_path_pattern_is_the_control_planes_own(self):
        # Two images, no shared module, as in test_tool_surface: this test is what
        # holds the gateway's check to the one registration is held to.
        policy = load_control_plane().policy
        self.assertEqual(self.discovery._PATH_RE.pattern, policy._PATH_RE.pattern)
        self.assertEqual(self.discovery._PATH_MAX_LEN, policy._PATH_MAX_LEN)
        # The pattern is half of each check; the segment rule and the length cap are
        # the other half, so the two checks are held to the same answers as well.
        for path in ("/", "/mcp", "/v1/mcp/", "/.well-known/mcp", "/../mcp", "/./x",
                     "/a//b", "//x", "@x/mcp", "/mcp\n", "/mcp?x", "/" + "a" * 127,
                     "/" + "a" * 128):
            with self.subTest(path=path):
                try:
                    self.discovery.check_endpoint({"port": 8082, "path": path})
                    gateway = True
                except self.discovery.DiscoveryError:
                    gateway = False
                self.assertEqual(gateway, policy._endpoint_error(8082, path) is None)

    def test_the_unsendable_character_rule_is_the_control_planes_own(self):
        # As the path pattern above: registration refuses a template holding one of
        # these, and the gateway refuses a stored row holding one, by the same rule.
        # Every code point, because a sampled range would miss a divergence in a block
        # nobody listed.
        policy = load_control_plane().policy
        mismatched = [
            f"U+{cp:04X}" for cp in range(0x110000)
            if self.discovery._unsendable_char(chr(cp)) != policy._unsendable_char(chr(cp))]
        self.assertEqual(mismatched, [])
        # Several characters, so the first one found and its position agree too.
        for value in ("", "Bearer abc", "Bearer\tabc\x00", "ab\xa0\u2028", "é\x85"):
            with self.subTest(value=value):
                self.assertEqual(self.discovery._unsendable_char(value),
                                 policy._unsendable_char(value))

    def test_a_long_path_is_refused_at_once(self):
        # The first spelling of the pattern backtracked exponentially: this path took it
        # seconds, a 128-char one would never return. Kept short so a regression FAILS
        # here rather than hanging the run.
        started = time.monotonic()
        with self.assertRaises(self.discovery.DiscoveryError):
            self.discovery.check_endpoint({"port": 8082, "path": "/" + "a" * 28 + "!"})
        self.assertLess(time.monotonic() - started, 0.5)

    def test_a_name_with_a_trailing_newline_is_not_a_name(self):
        # `$` matches before a final newline; the check is a fullmatch so it cannot.
        with self.assertRaises(self.discovery.DiscoveryError):
            self.discovery.check_name("mcp-github\n")

    def test_a_name_that_leads_off_mcp_net_is_not_sent_the_credential(self):
        # The finding: a sandbox-net container answering to a server's name.
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.post("172.30.0.9")
        self.assertEqual(self.dialled, [])
        self.assertIn("172.30.0.9", str(caught.exception))
        self.assertIn("mcp-net", str(caught.exception))

    def test_the_mcp_net_answer_is_chosen_whatever_order_dns_gives(self):
        for answers in (("172.30.0.9", "172.28.0.11"), ("172.28.0.11", "172.30.0.9")):
            with self.subTest(answers=answers):
                self.dialled.clear()
                self.post(*answers)
                [request] = self.dialled
                self.assertEqual(request.full_url, "http://172.28.0.11:8082/mcp")

    def test_a_name_with_two_mcp_net_answers_is_refused_before_its_credential_is_read(self):
        # A same-named service in another compose project on mcp-net answers to the
        # name too, in varying order ("A same-named service on mcp-net answers to the
        # server's name" in NOTES.md): dialling the first would send the credential to
        # whichever came first.
        self.discovery.read_secret = mock.Mock(return_value="the-token")
        reasons = set()
        for answers in (("172.28.0.11", "172.28.0.4"), ("172.28.0.4", "172.28.0.11"),
                        ("172.30.0.9", "172.28.0.4", "172.28.0.11")):
            with self.subTest(answers=answers), \
                    self.assertRaises(self.discovery.DiscoveryError) as caught:
                self.post(*answers)
            self.assertEqual(caught.exception.kind, "transport-error")
            reasons.add(str(caught.exception))
        self.assertEqual(self.dialled, [])
        self.discovery.read_secret.assert_not_called()
        # The same reason whatever DNS order gave, the addresses in numeric order.
        [reason] = reasons
        self.assertIn("mcp-github", reason)
        self.assertIn("172.28.0.4, 172.28.0.11", reason)
        self.assertNotIn("172.30.0.9", reason)
        self.assertIn("nothing was sent", reason)
        self.assertIn("make mcp-ps", reason)

    def test_one_mcp_net_address_answering_twice_is_one_answer(self):
        self.post("172.28.0.11", "172.28.0.11")
        [request] = self.dialled
        self.assertEqual(request.full_url, "http://172.28.0.11:8082/mcp")

    def test_reconcile_reports_an_ambiguous_name_and_keeps_no_tools(self):
        with mock.patch("socket.getaddrinfo",
                        _resolves_to("172.28.0.11", "172.28.0.4")):
            status = self.discovery.reconcile(ENTRY)
        self.assertNotIn("tools", status)
        self.assertEqual(self.dialled, [])
        report = "\n".join(self.discovery.format_report([status]))
        self.assertIn("NOT ENUMERATED", report)
        self.assertIn("more than one address on mcp-net", report)

    def test_a_name_that_does_not_resolve_dials_nothing(self):
        def unresolvable(*args, **kwargs):
            raise OSError("Name or service not known")

        with mock.patch("socket.getaddrinfo", unresolvable), \
                self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.discovery.post(ENTRY, {"id": 1})
        self.assertEqual(self.dialled, [])
        self.assertIn("does not resolve", str(caught.exception))

    def test_the_name_is_resolved_once_and_the_answer_is_what_is_dialled(self):
        # Checking one lookup and connecting on another would check one answer and
        # use another. The URL carrying the address is what makes the second lookup
        # impossible, so it is the thing asserted.
        calls = []

        def counting(host, port, *args, **kwargs):
            calls.append(host)
            return [(2, 1, 6, "", ("172.28.0.11", port))]

        with mock.patch("socket.getaddrinfo", counting):
            self.discovery.post(ENTRY, {"id": 1})
        self.assertEqual(calls, ["mcp-github"])
        self.assertTrue(self.dialled[0].host.startswith("172.28.0.11"))

    def test_a_network_that_cannot_be_parsed_refuses_to_start(self):
        with self.assertRaises(SystemExit) as caught:
            load_discovery({"GATEWAY_MCP_NET": "not-a-cidr"})
        self.assertIn("GATEWAY_MCP_NET", str(caught.exception))

    def test_a_network_with_host_bits_refuses_to_start(self):
        with self.assertRaises(SystemExit) as caught:
            load_discovery({"GATEWAY_MCP_NET": "172.28.0.0/2"})
        self.assertIn("host bits", str(caught.exception))


class PlacementOnTheWireTests(unittest.TestCase):
    """The same property through the real urllib: the connection goes to the checked
    address and the request line still names the server. Loopback stands in for
    mcp-net, so the check under test is the real one with a different network."""

    def test_the_request_on_the_wire_names_the_server_not_the_address(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        seen = []

        def serve():
            conn, _ = listener.accept()
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                seen.append(data.decode("latin-1"))
                body = sse({"tools": []}).encode()
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                             b"Content-Length: %d\r\nConnection: close\r\n\r\n%s"
                             % (len(body), body))

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        discovery = load_discovery({"GATEWAY_MCP_NET": "127.0.0.0/8"})
        with mock.patch("socket.getaddrinfo", _resolves_to("127.0.0.1")):
            discovery.post({"server": "mcp-github", "auth": {"type": "none"},
                            "endpoint": {"port": port, "path": "/mcp"}}, {"id": 1})
        head = seen[0].lower()
        self.assertIn(f"host: mcp-github:{port}\r\n", head)
        self.assertEqual(head.count("host:"), 1)


class RedirectTests(unittest.TestCase):
    """What a server's reply can make the dial do, through the real urllib over
    loopback. A followed redirect would carry the credential to a host the gateway
    resolved without ``_placed`` (S21's property, from the server's side rather than
    DNS's); a reply that is not HTTP must cost one server's report, not the tick."""

    def _listen(self, handler):
        server = http.server.HTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def _post_error(self, port):
        discovery = load_discovery({"GATEWAY_MCP_NET": "127.0.0.0/8"})
        discovery.read_secret = lambda server: "the-token"
        entry = {**ENTRY, "endpoint": {"port": port, "path": "/mcp"}}
        with mock.patch("socket.getaddrinfo", _resolves_to("127.0.0.1")), \
                self.assertRaises(discovery.DiscoveryError) as caught:
            discovery.post(entry, {"id": 1})
        return caught.exception

    def _post_to(self, port):
        return str(self._post_error(port))

    def _answering(self, code, headers=(), reason=None):
        class Answer(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(code, reason)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        return self._listen(Answer)

    def test_no_redirect_is_followed_and_the_credential_stays(self):
        seen = []

        class Sink(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()

            do_POST = do_GET

            def log_message(self, *_args):
                pass

        sink = self._listen(Sink)
        # 301-303 are the ones urllib followed for a POST; 307 and 308 it refused
        # already, and are here so that stays true whatever the handler does.
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                port = self._answering(
                    code, [("Location", f"http://127.0.0.1:{sink}/elsewhere")])
                message = self._post_to(port)
                self.assertIn(f"HTTP {code}", message)
                self.assertIn("not followed", message)
        self.assertEqual(seen, [])

    @staticmethod
    def _refused(code: int, pointed: str) -> str:
        """The whole message of a refused redirect that pointed ``pointed``."""
        return (f"HTTP {code} from mcp-github, a redirect, not followed: its credential "
                f"goes only to the address it was dialled on; it pointed {pointed}")

    def test_a_redirect_urllib_cannot_parse_is_refused_as_any_other(self):
        # urllib's own handlers parse the target before asking whether to follow it, and
        # a bracketed host that is no IP address raised a ValueError out of the dial.
        sid = "sid-0123456789abcdef"
        digest = hashlib.sha256(sid.encode()).hexdigest()[:12]
        bad = f"http://[{sid}]/"
        cases = {
            "Location": ([("Location", bad)], f"to {bad!r}"),
            "Location naming the session the reply issues": (
                [("Location", bad), ("Mcp-Session-Id", sid)],
                f"to 'http://[{digest}]/'"),
            "URI alone": ([("URI", bad)], "with no Location"),
        }
        # 300 and 399 have no handler in urllib: the ends of the range `_dial` refuses.
        for code in (300, 301, 302, 303, 307, 308, 399):
            for name, (headers, pointed) in cases.items():
                with self.subTest(name, code=code):
                    error = self._post_error(self._answering(code, headers))
                    self.assertEqual(str(error), self._refused(code, pointed))
                    self.assertEqual(error.status, code)
                    self.assertTrue(error.__cause__.closed)

    def test_urllibs_own_redirect_handler_would_be_refused_too(self):
        # The backstop for a redirect code urllib adds: its handler, not overridden,
        # still asks `redirect_request`.
        discovery = load_discovery()
        request = urllib.request.Request("http://127.0.0.1:9/mcp", data=b"{}")
        self.assertIsNone(urllib.request.HTTPRedirectHandler.http_error_302(
            discovery._NoRedirect(), request, io.BytesIO(), 302, "Found",
            {"location": "http://127.0.0.1:9/elsewhere"}))

    def test_the_location_is_reported_capped_and_last(self):
        # Last, and capped once escaped, so the whole message fits the 200 characters
        # the inventory keeps of a status.
        for name, tail in (("printable", "a" * 500), ("escape-heavy", "\x80" * 500)):
            with self.subTest(name):
                location = "http://127.0.0.1:9/" + tail
                message = self._post_to(self._answering(302, [("Location", location)]))
                self.assertEqual(message,
                                 self._refused(302, f"to {repr(location)[:60]}"))
                self.assertLessEqual(len(message), 200)
        self.assertEqual(self._post_to(self._answering(302)),
                         self._refused(302, "with no Location"))
        self.assertEqual(self._post_to(self._answering(302, [("Location", "")])),
                         self._refused(302, "to ''"))

    def test_a_reason_phrase_cannot_forge_a_log_line(self):
        # The reason phrase is server text, and the report is printed to the log.
        message = self._post_to(
            self._answering(500, reason="Oops\rtool-gateway: mcp-x: 9 tools exposed"))
        self.assertNotIn("\r", message)

    def test_a_reply_that_is_not_http_is_one_servers_failure(self):
        # `BadStatusLine` is not an OSError, and it used to escape `post` and end the
        # whole enumeration tick.
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.recv(65536)
                conn.sendall(b"garbage\r\n\r\n")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.assertEqual(
            self._post_to(listener.getsockname()[1]),
            "not an HTTP reply from mcp-github; the request was sent and may have run: "
            "BadStatusLine('garbage\\r\\n')")

    def test_a_long_non_http_status_line_is_reported_capped_and_last(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.recv(65536)
                conn.sendall(b"a" * 500 + b"\r\n\r\n")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        message = self._post_to(listener.getsockname()[1])
        self.assertTrue(message.startswith(
            "not an HTTP reply from mcp-github; the request was sent and may have run: "
        ), message)
        self.assertLess(message.index("may have run"), message.index("aaaa"))
        self.assertNotIn("a" * 120, message)

    def test_an_http_error_closes_its_response_before_raising(self):
        # A 4xx, 5xx, and refused redirect must close the HTTPError immediately so the
        # refused socket does not wait for garbage collection.
        for label, code, headers in (
                ("4xx", 400, ()),
                ("5xx", 500, ()),
                ("redirect", 302, [("Location", "http://127.0.0.1:9/elsewhere")])):
            with self.subTest(case=label):
                port = self._answering(code, headers)
                error = self._post_error(port)
                self.assertEqual(error.status, code)
                self.assertIsInstance(error.__cause__, urllib.error.HTTPError)
                self.assertTrue(error.__cause__.closed)

    def test_a_long_reason_phrase_is_capped_after_repr_so_a_session_failure_survives(self):
        # Non-printable latin-1 bytes expand 4x under repr; capping after repr at 60
        # keeps `; then ` and the head of the second failure within the 200 characters
        # control-plane/inventory.py keeps.
        for label, reason, overflow in (
                ("printable", "x" * 4096, "x" * 60),
                ("escape-heavy", "\x80" * 4096, "\\x80" * 15)):
            with self.subTest(reason=label):
                calls = []

                class Answer(http.server.BaseHTTPRequestHandler):
                    def do_POST(self):
                        self.rfile.read(int(self.headers["Content-Length"]))
                        calls.append(1)
                        # The usual request and the one in the envelope, then
                        # `initialize`.
                        if len(calls) <= 2:
                            self.send_response(400, reason)
                        else:
                            self.send_response(500, "Internal Server Error")
                        self.send_header("Content-Length", "0")
                        self.end_headers()

                    def log_message(self, *_args):
                        pass

                port = self._listen(Answer)
                discovery = load_discovery({"GATEWAY_MCP_NET": "127.0.0.0/8"})
                discovery.read_secret = lambda server: "the-token"
                entry = {**ENTRY, "endpoint": {"port": port, "path": "/mcp"}}
                with mock.patch("socket.getaddrinfo", _resolves_to("127.0.0.1")):
                    result = discovery.reconcile(entry)
                status = result["status"]
                self.assertIn("; then initialize failed: HTTP 500 from mcp-github",
                              status[:200])
                self.assertNotIn(overflow, status)


def _closed_loopback_port(test: unittest.TestCase) -> int:
    """An unused loopback port, skipping when the host accepts closed-port connects."""
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    # Not every stack refuses it: under WSL2's mirrored networking the connect succeeds
    # and the request is then reset (NOTES.md), so a refused connect cannot be produced.
    with socket.socket() as raw:
        raw.settimeout(2)
        if raw.connect_ex(("127.0.0.1", port)) == 0:
            test.skipTest("this machine accepts a connection to a closed loopback port "
                          "(WSL2 mirrored networking, see NOTES.md), so a refused "
                          "connection cannot be produced here")
    return port


class _Upstream:
    """A stand-in MCP server on loopback for what a server does on a call's stream:
    threaded, HTTP/1.1, each call's reply SSE in chunks as it is written.

    A POST carrying a ``method`` is a call, handed to ``on_call(handler, message,
    upstream)`` to stream its reply; any other is an answer to a request the server
    sent, recorded and answered with ``answer_status``. Every wait is bounded by
    ``WAIT``, so a reader that gets it wrong fails rather than hangs."""

    WAIT = 5

    def __init__(self, test, on_call, answer_status=202, answer_headers=(),
                 answer_reason=None, answer_delay=0.0):
        self.calls: list[dict] = []
        self.answers: list[dict] = []
        self.changed = threading.Condition()
        upstream = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if "method" in message:
                    with upstream.changed:
                        upstream.calls.append(message)
                        upstream.changed.notify_all()
                    self.close_connection = True
                    # The reader may close the stream at the response.
                    with contextlib.suppress(OSError):
                        on_call(self, message, upstream)
                    return
                with upstream.changed:
                    upstream.answers.append({"path": self.path,
                                             "host": self.headers["Host"],
                                             "auth": self.headers["Authorization"],
                                             "message": message})
                    upstream.changed.notify_all()
                time.sleep(answer_delay)
                # An answer the gateway stopped waiting for has no one to read it.
                with contextlib.suppress(OSError):
                    self.send_response(answer_status, answer_reason)
                    for name, value in answer_headers:
                        self.send_header(name, value)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def stream(self):
                self.streaming = True
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()

            def chunk(self, data: bytes):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                self.wfile.flush()

            def event(self, message: dict, end: bytes = b"\n"):
                self.chunk(b"data: " + json.dumps(message).encode() + end + end)

            def finish(self):
                if getattr(self, "streaming", False):
                    with contextlib.suppress(OSError):
                        self.wfile.write(b"0\r\n\r\n")
                super().finish()

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        server.block_on_close = False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        test.addCleanup(server.server_close)
        test.addCleanup(server.shutdown)
        self.server = server
        self.port = server.server_address[1]

    def wait_for(self, predicate) -> bool:
        with self.changed:
            return self.changed.wait_for(lambda: predicate(self), timeout=self.WAIT)


def _result(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}]}


class ServerRequestTests(unittest.TestCase):
    """What a server sends on a call's own stream, through the real ``post`` and
    urllib over loopback, getaddrinfo patched as in RedirectTests. A stateful server
    sends a request there and holds the call until it is answered, and keys each
    call's stream by its id (NOTES.md, "A stateful MCP server talks back on a call's
    stream")."""

    def setUp(self):
        self.call = {"jsonrpc": "2.0", "method": "tools/call",
                     "params": {"name": "delete_thing", "arguments": {}}}
        self.discovery = load_discovery({"GATEWAY_MCP_NET": "127.0.0.0/8"})
        self.secrets_read = 0

        def read_secret(server):
            # A new token per read, so an answer that read the credential again rather
            # than taking the call's headers carries the wrong one.
            self.secrets_read += 1
            return f"token-{self.secrets_read}"

        self.discovery.read_secret = read_secret
        self.lookups = []

        def getaddrinfo(host, port, *_args, **_kwargs):
            self.lookups.append(host)
            return [(2, 1, 6, "", ("127.0.0.1", port))]

        patcher = mock.patch("socket.getaddrinfo", getaddrinfo)
        patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, upstream, message=None):
        entry = {**ENTRY, "endpoint": {"port": upstream.port, "path": "/mcp"}}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            response = self.discovery.post(entry, message or self.call,
                                           self.discovery.Deadline(10))
        return response, out.getvalue().splitlines()

    def refusal(self, method: str) -> str:
        return (f"tool-gateway: mcp-github: refused its {method} request on a call's "
                f"stream; nothing a server asks reaches the agent")

    def test_each_request_is_answered_as_it_arrives_on_the_calls_own_terms(self):
        # The SDK's elicitation carries the call's own id; the result is withheld
        # until all three are answered, so a reader that answers only once it has
        # read the whole reply never gets it.
        def on_call(handler, message, upstream):
            handler.stream()
            handler.event({"jsonrpc": "2.0", "method": "notifications/message",
                           "params": {"level": "info", "data": "working"}})
            handler.event({"jsonrpc": "2.0", "id": message["id"],
                           "method": "elicitation/create",
                           "params": {"message": "Sure?", "requestedSchema": {}}})
            handler.event({"jsonrpc": "2.0", "id": "r-1", "method": "roots/list"})
            handler.event({"jsonrpc": "2.0", "id": 0, "method": "ping"})
            if upstream.wait_for(lambda u: len(u.answers) >= 3):
                handler.event({"jsonrpc": "2.0", "id": message["id"],
                               "result": _result("done")})

        upstream = _Upstream(self, on_call)
        response, lines = self.post(upstream)
        [call] = upstream.calls
        self.assertEqual(response, {"jsonrpc": "2.0", "id": call["id"],
                                    "result": _result("done")})
        refused = {"code": -32601,
                   "message": "the gateway answers no requests from a server"}
        self.assertEqual([answer["message"] for answer in upstream.answers],
                         [{"jsonrpc": "2.0", "id": call["id"], "error": refused},
                          {"jsonrpc": "2.0", "id": "r-1", "error": refused},
                          {"jsonrpc": "2.0", "id": 0, "result": {}}])
        for answer in upstream.answers:
            self.assertEqual((answer["path"], answer["host"], answer["auth"]),
                             ("/mcp", f"mcp-github:{upstream.port}", "Bearer token-1"))
        self.assertEqual(self.secrets_read, 1)
        # One lookup of the name across the call and every answer: an answer goes to
        # the address the call was placed at, not to the name resolved again. The
        # rest are socket.create_connection passing each dial's address literal
        # through getaddrinfo, which asks no resolver; there is one per dial.
        names = [host for host in self.lookups if host != "127.0.0.1"]
        self.assertEqual(names, ["mcp-github"])
        self.assertEqual(len(self.lookups), 1 + 1 + len(upstream.answers))
        self.assertEqual(lines, [self.refusal("elicitation/create"),
                                 self.refusal("roots/list")])

    def test_a_request_on_a_modern_stream_gets_no_answer(self):
        # Revision 2026-07-28 has neither: a server sends no request, and a client
        # posts no response.
        def on_call(handler, message, upstream):
            handler.stream()
            handler.event({"jsonrpc": "2.0", "id": 1, "method": "elicitation/create"})
            handler.event({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            time.sleep(0.2)  # room for an answer to come
            handler.event({"jsonrpc": "2.0", "id": message["id"],
                           "result": _result("done")})

        upstream = _Upstream(self, on_call)
        entry = {**ENTRY, "endpoint": {"port": upstream.port, "path": "/mcp"}}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            response = self.discovery.post(entry, self.call, self.discovery.Deadline(10),
                                           {"mcp-protocol-version": "2026-07-28"})
        self.assertEqual(response["result"], _result("done"))
        self.assertEqual(upstream.answers, [])
        self.assertEqual(out.getvalue(), "")

    def test_a_method_cannot_forge_a_log_line_and_is_capped(self):
        forged = "x\rtool-gateway: mcp-github: 9 tools exposed\x1b[2K"

        def on_call(handler, message, upstream):
            handler.stream()
            handler.event({"jsonrpc": "2.0", "id": 1, "method": forged})
            handler.event({"jsonrpc": "2.0", "id": 2, "method": "m" * 500})
            handler.event({"jsonrpc": "2.0", "id": message["id"], "result": {}})

        _response, lines = self.post(_Upstream(self, on_call))
        self.assertEqual(lines, [
            self.refusal("x\\rtool-gateway: mcp-github: 9 tools exposed\\x1b[2K"),
            self.refusal("m" * 120)])

    def test_overlapping_calls_each_get_their_own_result(self):
        # Held until both have arrived, so a lock around the whole call cannot pass;
        # an id seen before is rejected, as the SDK loses one of two calls sharing it.
        def on_call(handler, message, upstream):
            handler.stream()
            if [call["id"] for call in upstream.calls].count(message["id"]) > 1:
                handler.event({"jsonrpc": "2.0", "id": message["id"],
                               "error": {"code": -32600, "message": "id reused"}})
            elif upstream.wait_for(lambda u: len(u.calls) >= 2):
                who = message["params"]["arguments"]["who"]
                handler.event({"jsonrpc": "2.0", "id": message["id"],
                               "result": _result(who)})

        upstream = _Upstream(self, on_call)
        entry = {**ENTRY, "endpoint": {"port": upstream.port, "path": "/mcp"}}
        results = {}

        def call(who):
            message = {**self.call, "params": {"name": "t", "arguments": {"who": who}}}
            try:
                results[who] = self.discovery.post(entry, message,
                                                   self.discovery.Deadline(10))
            except self.discovery.DiscoveryError as exc:
                results[who] = str(exc)

        threads = [threading.Thread(target=call, args=(who,), daemon=True)
                   for who in "ab"]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(3 * _Upstream.WAIT)
        self.assertEqual({who: result.get("result") if isinstance(result, dict)
                          else result for who, result in results.items()},
                         {"a": _result("a"), "b": _result("b")})

    def test_the_reply_is_left_at_the_response_however_its_lines_end(self):
        # The SDK's stream outlives its response; pinging after it, it ends only when
        # this stand-in gives up, which a reader waiting for the end would wait for.
        for end in (b"\n", b"\r", b"\r\n"):
            with self.subTest(end=end):
                gave_up = threading.Event()

                def on_call(handler, message, upstream, end=end, gave_up=gave_up):
                    handler.stream()
                    handler.event({"jsonrpc": "2.0", "id": message["id"],
                                   "result": _result("done")}, end)
                    deadline = time.monotonic() + _Upstream.WAIT
                    while time.monotonic() < deadline:
                        handler.chunk(b": ping" + end + end)
                        time.sleep(0.05)
                    gave_up.set()

                response, _lines = self.post(_Upstream(self, on_call))
                self.assertFalse(gave_up.is_set())
                self.assertEqual(response["result"], _result("done"))

    def test_a_redirected_answer_is_not_followed_and_the_call_still_returns(self):
        seen = []

        class Sink(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()

            do_POST = do_GET

            def log_message(self, *_args):
                pass

        sink = http.server.HTTPServer(("127.0.0.1", 0), Sink)
        self.addCleanup(sink.server_close)
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        self.addCleanup(sink.shutdown)

        def on_call(handler, message, upstream):
            handler.stream()
            handler.event({"jsonrpc": "2.0", "id": 5, "method": "ping"})
            handler.event({"jsonrpc": "2.0", "id": message["id"],
                           "result": _result("done")})

        followable = f"http://127.0.0.1:{sink.server_address[1]}/x"
        for code, location in itertools.product(
                (301, 302, 303, 307, 308),
                (followable, "http://[acme]/")):  # one urllib cannot parse
            with self.subTest(code=code, location=location):
                upstream = _Upstream(self, on_call, answer_status=code,
                                     answer_headers=[("Location", location)])
                response, lines = self.post(upstream)
                self.assertEqual(response["result"], _result("done"))
                [line] = lines
                self.assertTrue(line.startswith(
                    f"tool-gateway: mcp-github: the answer to its ping request was "
                    f"not delivered — HTTP {code} from mcp-github, a redirect, not "
                    f"followed"), line)
        self.assertEqual(seen, [])

    def test_a_json_body_is_read_whole(self):
        # How the task registry answers: one JSON body, no stream.
        def on_call(handler, message, upstream):
            body = json.dumps({"jsonrpc": "2.0", "id": message["id"],
                               "result": _result("whole")}).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        upstream = _Upstream(self, on_call)
        # Twice, so the second carries an id other than 1: a reader that matched the
        # whole body on a constant would still pass on the first.
        responses = [self.post(upstream)[0] for _ in range(2)]
        self.assertEqual(responses, [{"jsonrpc": "2.0", "id": call["id"],
                                      "result": _result("whole")}
                                     for call in upstream.calls])
        self.assertNotEqual(upstream.calls[1]["id"], 1)

    #: The start of the line a ping's undelivered answer logs.
    UNDELIVERED = ("tool-gateway: mcp-github: the answer to its ping request was not "
                   "delivered — ")

    @staticmethod
    def _ping_then_result(handler, message, upstream):
        handler.stream()
        handler.event({"jsonrpc": "2.0", "id": 5, "method": "ping"})
        handler.event({"jsonrpc": "2.0", "id": message["id"], "result": _result("done")})

    def test_a_refused_answer_is_logged_and_the_call_still_returns(self):
        _closed_loopback_port(self)

        def on_call(handler, message, upstream):
            # The port closes once the call is in, so the answer's connect is refused.
            upstream.server.shutdown()
            upstream.server.socket.close()
            self._ping_then_result(handler, message, upstream)

        response, lines = self.post(_Upstream(self, on_call))
        self.assertEqual(response["result"], _result("done"))
        [line] = lines
        self.assertTrue(line.startswith(self.UNDELIVERED + "unreachable: "), line)
        self.assertIn("refused", line)

    def test_an_answer_that_times_out_is_logged_and_the_call_still_returns(self):
        upstream = _Upstream(self, self._ping_then_result, answer_delay=1.5)
        with mock.patch.object(self.discovery, "TIMEOUT", 0.3):
            response, lines = self.post(upstream)
        self.assertEqual(response["result"], _result("done"))
        self.assertEqual(lines, [self.UNDELIVERED
                                 + "no complete reply from mcp-github within 0.3s"])

    def test_an_answer_whose_connect_times_out_is_logged_never_sent(self):
        # The call's own connect goes through; the answer's times out.
        real = socket.create_connection
        connects = []

        def create_connection(*args, **kwargs):
            connects.append(args[0])
            if len(connects) > 1:
                raise TimeoutError("timed out")
            return real(*args, **kwargs)

        upstream = _Upstream(self, self._ping_then_result)
        with mock.patch.object(self.discovery, "TIMEOUT", 3), \
                mock.patch("socket.create_connection", create_connection):
            response, lines = self.post(upstream)
        self.assertEqual(response["result"], _result("done"))
        self.assertEqual(len(connects), 2)
        self.assertEqual(lines, [self.UNDELIVERED + "no connection to mcp-github "
                                 "within 3s; nothing was sent"])

    def test_why_an_answer_failed_is_logged_with_the_credential_hidden(self):
        # The one the call carried, which the answer carries too.
        upstream = _Upstream(self, self._ping_then_result, answer_status=401,
                             answer_reason="no Bearer token-1")
        response, lines = self.post(upstream)
        self.assertEqual(response["result"], _result("done"))
        self.assertEqual(lines, [self.UNDELIVERED + "HTTP 401 from mcp-github "
                                 "\N{EM DASH} 'no [redacted]'"])

    def test_why_an_answer_failed_is_logged_capped(self):
        # A long server name takes a redirect's message past _FAILURE_SHOWN.
        server = "mcp-" + "w" * 40
        location = "http://127.0.0.1:9/" + "x" * 500
        upstream = _Upstream(self, self._ping_then_result, answer_status=302,
                             answer_headers=[("Location", location)])
        entry = {**ENTRY, "server": server,
                 "endpoint": {"port": upstream.port, "path": "/mcp"}}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            response = self.discovery.post(entry, self.call, self.discovery.Deadline(10))
        self.assertEqual(response["result"], _result("done"))
        whole = (
            f"HTTP 302 from {server}, a redirect, not followed: its credential goes "
            f"only to the address it was dialled on; it pointed to "
            f"{repr(location)[:60]}")
        self.assertGreater(len(whole), self.discovery._FAILURE_SHOWN)
        self.assertEqual(out.getvalue().splitlines(), [
            f"tool-gateway: {server}: the answer to its ping request was not delivered "
            f"— {whole[:self.discovery._FAILURE_SHOWN]}"])

    def test_a_broken_log_during_a_call_raises_raw_not_as_a_dial_failure(self):
        # `_capped_log`'s print to a broken stdout is the caller's failure inside
        # `_dial`'s `with`-body, not a dial failure, so it must escape as the OSError
        # it is rather than becoming "unreachable" or "lost after it was made".
        broken = OSError("broken stdout")

        class BrokenStdout:
            def write(self, _text):
                raise broken

            def flush(self):
                pass

        def on_call(handler, message, upstream):
            handler.stream()
            handler.event({"jsonrpc": "2.0", "id": 1, "method": "roots/list"})
            handler.event({"jsonrpc": "2.0", "id": message["id"], "result": _result("done")})

        upstream = _Upstream(self, on_call)
        entry = {**ENTRY, "endpoint": {"port": upstream.port, "path": "/mcp"}}
        with contextlib.redirect_stdout(BrokenStdout()), \
                self.assertRaises(OSError) as caught:
            self.discovery.post(entry, self.call, self.discovery.Deadline(10))
        self.assertIs(caught.exception, broken)
        self.assertNotIsInstance(caught.exception, self.discovery.DiscoveryError)

    def test_each_request_gets_an_id_of_its_own_whatever_the_caller_sent(self):
        dialled = []
        message = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        with mock.patch.object(self.discovery._OPENER, "open",
                               echoing({"tools": []}, dialled)):
            for _ in range(3):
                self.discovery.post(ENTRY, message)
        ids = [json.loads(request.data)["id"] for request in dialled]
        self.assertEqual(len(set(ids)), 3)
        self.assertTrue(all(type(ident) is int for ident in ids))
        self.assertEqual(message["id"], 1)

    def _requests_then_result(self, method: str, count: int, answered: bool):
        """An ``on_call`` sending ``count`` requests of ``method``, then the result,
        once every one is answered if ``answered``."""
        def on_call(handler, message, upstream):
            if not answered:
                upstream.server.shutdown()
                upstream.server.socket.close()
            handler.stream()
            for ident in range(count):
                handler.event({"jsonrpc": "2.0", "id": ident, "method": method})
            if not answered or upstream.wait_for(lambda u: len(u.answers) >= count):
                handler.event({"jsonrpc": "2.0", "id": message["id"],
                               "result": _result("done")})
        return on_call

    def test_the_lines_one_request_logs_are_capped_and_every_request_answered(self):
        cap = self.discovery._REFUSALS_LOGGED
        upstream = _Upstream(self, self._requests_then_result("roots/list", cap + 5,
                                                              answered=True))
        response, lines = self.post(upstream)
        self.assertEqual(response["result"], _result("done"))
        self.assertEqual(len(upstream.answers), cap + 5)
        self.assertEqual(lines, [self.refusal("roots/list")] * cap + [
            "tool-gateway: mcp-github: further refusals and undelivered answers on "
            "this request go unlogged"])

    def test_pings_past_the_cap_are_all_answered_and_log_nothing(self):
        cap = self.discovery._REFUSALS_LOGGED
        upstream = _Upstream(self, self._requests_then_result("ping", cap + 5,
                                                              answered=True))
        response, lines = self.post(upstream)
        self.assertEqual(response["result"], _result("done"))
        self.assertEqual([answer["message"]["result"] for answer in upstream.answers],
                         [{}] * (cap + 5))
        self.assertEqual(lines, [])

    def test_refusals_and_undelivered_answers_share_one_cap(self):
        _closed_loopback_port(self)
        # Each request here costs two lines, its refusal and its failed answer: two
        # counters would print twice the cap.
        cap = self.discovery._REFUSALS_LOGGED
        upstream = _Upstream(self, self._requests_then_result("roots/list", cap + 5,
                                                              answered=False))
        response, lines = self.post(upstream)
        self.assertEqual(response["result"], _result("done"))
        self.assertEqual(len(lines), cap + 1)
        self.assertEqual(lines[0], self.refusal("roots/list"))
        self.assertTrue(lines[1].startswith(
            "tool-gateway: mcp-github: the answer to its roots/list request was not "
            "delivered — unreachable: "), lines[1])
        self.assertEqual(lines[-1], "tool-gateway: mcp-github: further refusals and "
                                    "undelivered answers on this request go unlogged")


#: How far past its deadline a bounded dial may end, for a loaded machine. Each timing
#: test below is built so that the bound it checks failing costs seconds more than this.
SLACK = 1.0


def _read_request(conn: socket.socket) -> dict:
    """One HTTP request off ``conn``, its JSON body parsed."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            raise OSError("the client went away")
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = int(re.search(rb"(?i)\r\ncontent-length: *(\d+)", head).group(1))
    while len(body) < length:
        body += conn.recv(65536)
    return json.loads(body)


class _Raw:
    """A server on loopback writing bytes as given, for replies http.server will not
    send: for each connection it reads the request, writes ``head(id)``, the request's
    id, then ``drip`` every ``gap`` seconds until the client goes, the test ends or
    ``GIVE_UP`` seconds pass. With no drip it closes after the head. Each wait is
    bounded, so a dial that is not bounded fails its test rather than hanging it."""

    GIVE_UP = 6

    def __init__(self, test, head, drip: bytes = b"", gap: float = 0.02):
        self.head, self.drip, self.gap = head, drip, gap
        self.connections = 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.done = threading.Event()
        test.addCleanup(self.listener.close)
        test.addCleanup(self.done.set)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self.done.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.connections += 1
            with conn, contextlib.suppress(OSError):
                conn.settimeout(self.GIVE_UP)
                conn.sendall(self.head(_read_request(conn)["id"]))
                until = time.monotonic() + self.GIVE_UP
                while self.drip and time.monotonic() < until \
                        and not self.done.wait(self.gap):
                    conn.sendall(self.drip)


def _head(content_type: str = "application/json", *extra: str) -> bytes:
    """A 200 status line and headers, ``extra`` among them, ending the head."""
    return ("HTTP/1.1 200 OK\r\nContent-Type: " + content_type + "\r\n"
            + "".join(f"{line}\r\n" for line in extra) + "Connection: close\r\n\r\n"
            ).encode()


def _chunked(body: bytes) -> bytes:
    """``body`` as one chunk and the last chunk."""
    return b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)


def _json_of(size: int, result: dict | None = None):
    """A JSON response to the request, padded with spaces to ``size`` bytes."""
    def body(request_id):
        message = json.dumps({"jsonrpc": "2.0", "id": request_id,
                              "result": result or _result("done")}).encode()
        return message + b" " * (size - len(message))
    return body


def _sse_of(size: int, result: dict | None = None):
    """An SSE stream of ``size`` bytes: a comment, then the response, whose blank line
    is the last byte."""
    def body(request_id):
        event = (b"data: " + json.dumps({"jsonrpc": "2.0", "id": request_id,
                                         "result": result or _result("done")}).encode()
                 + b"\n\n")
        return b": " + b"x" * (size - len(event) - 3) + b"\n" + event
    return body


class _LoopbackCase(unittest.TestCase):
    """``post`` through the real urllib to a server on loopback, getaddrinfo patched as
    in ServerRequestTests: every name is 127.0.0.1."""

    def setUp(self):
        self.discovery = load_discovery({"GATEWAY_MCP_NET": "127.0.0.0/8"})
        self.discovery.read_secret = lambda server: "the-token"
        patcher = mock.patch("socket.getaddrinfo",
                             lambda host, port, *_a, **_k:
                             [(2, 1, 6, "", ("127.0.0.1", port))])
        patcher.start()
        self.addCleanup(patcher.stop)

    def entry(self, port: int, server: str = "mcp-github") -> dict:
        return {**ENTRY, "server": server, "endpoint": {"port": port, "path": "/mcp"}}

    def post(self, port: int, deadline=None) -> dict:
        return self.discovery.post(self.entry(port), {"method": "tools/call"}, deadline)

    def refused(self, port: int, deadline=None):
        """The DiscoveryError ``post`` ends with, and how long it took."""
        started = time.monotonic()
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.post(port, deadline)
        return caught.exception, time.monotonic() - started


class ReplyCapTests(_LoopbackCase):
    """A reply is read to ``REPLY_MAX`` bytes and no further, on both of the reader's
    paths, before anything parses it past the cap."""

    CAP = 4096

    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(self.discovery, "REPLY_MAX", self.CAP)
        patcher.start()
        self.addCleanup(patcher.stop)

    def over(self) -> str:
        return (f"the reply from mcp-github passed {self.CAP} bytes and was not read "
                f"further; the request was sent and may have run")

    def answering(self, head, body):
        return _Raw(self, lambda request_id: head + body(request_id)).port

    def test_a_reply_of_exactly_the_cap_is_read(self):
        size = self.CAP
        for label, head, body in (
                ("json, sized", _head("application/json", f"Content-Length: {size}"),
                 _json_of(size)),
                ("json, to the close", _head(), _json_of(size)),
                ("sse", _head("text/event-stream", "Transfer-Encoding: chunked"),
                 lambda ident: _chunked(_sse_of(size)(ident)))):
            with self.subTest(reply=label):
                response = self.post(self.answering(head, body))
                self.assertEqual(response["result"], _result("done"))

    def test_a_reply_one_byte_over_the_cap_is_refused_as_sent(self):
        size = self.CAP + 1
        for label, head, body in (
                ("json, to the close", _head(), _json_of(size)),
                ("json, chunked", _head("application/json", "Transfer-Encoding: chunked"),
                 lambda ident: _chunked(_json_of(size)(ident))),
                ("sse, the extra byte before the response ends",
                 _head("text/event-stream", "Transfer-Encoding: chunked"),
                 lambda ident: _chunked(_sse_of(size)(ident)))):
            with self.subTest(reply=label):
                error, _took = self.refused(self.answering(head, body))
                self.assertEqual((str(error), error.kind),
                                 (self.over(), "too-large"))

    def test_a_content_length_over_the_cap_is_refused_before_reading(self):
        # A few bytes, then the close: read up to the cap, this would be a body cut
        # short, not one too large.
        head = _head("application/json", f"Content-Length: {self.CAP + 1}")
        error, _took = self.refused(self.answering(head, lambda ident: b"{ " * 5))
        self.assertEqual((str(error), error.kind), (self.over(), "too-large"))

    def test_a_body_short_of_its_content_length_is_still_refused(self):
        # A whole response under a length it does not reach. A read to the cap
        # returns it short without a word, and it would parse.
        head = _head("application/json", "Content-Length: 500")
        error, _took = self.refused(self.answering(head, _json_of(100)))
        self.assertEqual(error.kind, "transport-error")
        self.assertEqual(
            str(error),
            "not an HTTP reply from mcp-github; the request was sent and may have run: "
            "IncompleteRead(100 bytes read, 400 more expected)")


class ListingCapTests(_LoopbackCase):
    """A listing's reply is read to ``LISTING_MAX``, or to a lower ``REPLY_MAX``, and a
    call's to ``REPLY_MAX`` alone. The requests a round makes after a refused first one
    are in tests/test_tool_sessions.py."""

    CAP = 4096
    TOOLS: ClassVar[dict] = {"tools": [{"name": "get_issue"}]}

    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(self.discovery, "LISTING_MAX", self.CAP)
        patcher.start()
        self.addCleanup(patcher.stop)

    def listed(self, size: int, label: str = "json, to the close") -> dict:
        """One ``reconcile`` of a server whose listing is ``size`` bytes, sent in the
        way ``label`` names."""
        head, body = {
            "json, sized": (_head("application/json", f"Content-Length: {size}"),
                            _json_of(size, self.TOOLS)),
            "json, to the close": (_head(), _json_of(size, self.TOOLS)),
            "sse, sized": (_head("text/event-stream", f"Content-Length: {size}"),
                           _sse_of(size, self.TOOLS)),
            "sse, to the close": (_head("text/event-stream"),
                                  _sse_of(size, self.TOOLS))}[label]
        port = _Raw(self, lambda request_id: head + body(request_id)).port
        return self.discovery.reconcile(self.entry(port))

    def over(self, cap: int) -> dict:
        """The whole result of a round refused at ``cap``: no ``tools`` in it."""
        return {"server": "mcp-github", "rules": 2, "status": (
            f"the reply from mcp-github passed {cap} bytes and was not read further; "
            f"the request was sent and may have run")}

    def test_a_listing_of_the_cap_is_read_and_one_byte_over_is_refused(self):
        for label in ("json, sized", "json, to the close", "sse, sized",
                      "sse, to the close"):
            with self.subTest(reply=label):
                read = self.listed(self.CAP, label)
                self.assertEqual(read["status"], "ok")
                self.assertEqual([tool["name"] for tool in read["tools"]], ["get_issue"])
                self.assertEqual(self.listed(self.CAP + 1, label), self.over(self.CAP))

    def test_a_listing_past_the_cap_is_refused_without_waiting_for_its_end(self):
        for label, head, drip in (
                # Too few bytes to pass the cap by themselves.
                ("announced", _head("application/json", f"Content-Length: {self.CAP + 1}")
                 + b"{ ", b""),
                # No length, and the bytes past the cap never end.
                ("unending", _head() + b" " * (self.CAP + 1), b" ")):
            with self.subTest(label):
                port = _Raw(self, lambda _id, sent=head: sent, drip=drip).port
                self.assertEqual(self.discovery.reconcile(self.entry(port)),
                                 self.over(self.CAP))

    def test_a_refused_listing_leaves_the_last_good_rounds_tools_served(self):
        surface = self.discovery.surface
        with mock.patch.multiple(surface, _ENUMERATED={}, _LISTING=[], _SERVERS={}):
            for size, status in ((self.CAP, "ok"),
                                 (self.CAP + 1, self.over(self.CAP)["status"])):
                result = self.listed(size)
                self.assertEqual(result["status"], status)
                surface.publish([ENTRY], [result])
                self.assertEqual([tool["name"] for tool in surface.listing()
                                  if surface.SEP in tool["name"]],
                                 ["mcp-github__get_issue"])

    def test_a_calls_reply_is_not_held_to_it(self):
        port = _Raw(self, lambda ident: _head() + _json_of(self.CAP + 1)(ident)).port
        self.assertEqual(self.post(port)["result"], _result("done"))

    def test_a_lower_cap_on_every_reply_still_binds_a_listing(self):
        with mock.patch.object(self.discovery, "REPLY_MAX", 1024):
            self.assertEqual(self.listed(1024)["status"], "ok")
            self.assertEqual(self.listed(1025), self.over(1024))


class _OneShot:
    """A reply whose body only the reader holds once read, as off a socket."""

    def __init__(self, make):
        self._make = make

    def read(self) -> bytes:
        return self._make()


class ListingMemoryTests(unittest.TestCase):
    """One server's listing at ``LISTING_MAX``, served between rounds, fits in the quarter
    of the gateway's default memory limit that the costliest call's reply leaves free
    (``ReplyMemoryTests`` in tests/test_tool_execution.py), in the costliest shape found
    (NOTES.md, "What one tool reply costs the tool gateway in memory, by shape").

    Measured as that class does, at an eighth of the cap and multiplied. The idle size
    is not added: it is in the call's share."""

    SCALE = 8
    #: The longest name a server may have, since each served entry repeats it.
    SERVER = "s" * 63

    def body(self, size: int) -> bytes:
        """A listing of exactly ``size`` bytes: the shortest entry, again and again, and
        one emoji, which has Python keep any text holding it at four bytes a character."""
        head = ('{"jsonrpc":"2.0","id":1,"result":{"tools":['
                '{"name":"t","description":"\N{GRINNING FACE}"}').encode()
        unit, tail = b',{"name":"t"}', b"]}}"
        count, spare = divmod(size - len(head) - len(tail), len(unit))
        return b"".join((head, unit * count, b" " * spare, tail))

    def test_the_cap_is_nine_times_the_largest_real_listing_measured(self):
        # mcp-github's 41 tools (NOTES.md, "55% of the reply is icons").
        self.assertGreater(load_discovery().LISTING_MAX, 9 * 113_844)

    def test_the_costliest_listing_fits_beside_the_costliest_call(self):
        discovery = load_discovery()
        surface, modern = discovery.surface, discovery.sessions.modern
        import agent_modern  # a sibling of discovery.py, on the path once that loads
        default = re.fullmatch(r"\$\{GATEWAY_MEM_LIMIT:-(\d+)m\}",
                               _scalar(_service("tool-gateway"), "mem_limit"))
        self.assertIsNotNone(default, "the default is no longer a whole number of MiB")
        size = discovery.LISTING_MAX // self.SCALE
        self.assertEqual(len(self.body(size)), size)
        roster = [{**ENTRY, "server": self.SERVER,
                   "tools": [{"tool": "t", "action": "ask"}]}]
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {
            "_meta": {modern.META_VERSION: modern.VERSION,
                      modern.META_CAPABILITIES: {}}}}
        headers = {modern.HEADER_VERSION: modern.VERSION,
                   modern.HEADER_METHOD: "tools/list"}

        def post(*_args, **_kwargs):
            return discovery.read_reply(_OneShot(lambda: self.body(size)),
                                        "application/json", 1, lambda request: None)

        def accepted(_request, timeout=None):
            return contextlib.nullcontext(io.BytesIO(b'{"ok": true}'))

        with mock.patch.multiple(surface, _ENUMERATED={}, _LISTING=[], _SERVERS={}), \
                mock.patch.object(discovery, "post", post), \
                mock.patch.object(discovery.CONTROL_OPENER, "open", accepted):
            gc.collect()
            tracemalloc.start()
            try:
                for _round in range(2):     # the second with the first's still held
                    results = discovery.reconcile_all(roster)
                    self.assertEqual(results[0]["status"], "ok")
                    self.assertEqual(surface.publish(roster, results), [])
                    discovery.format_report(results)
                    self.assertEqual(discovery.push_inventory(results), "")
                    del results
                status, answer = agent_modern.handle(
                    headers, request, surface.listing(), None, None)
                sent = len(discovery.sessions.protocol.encode(answer))
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertEqual(status, 200)
            # Every entry was served, each under the longest name with the notice.
            self.assertGreater(sent, size // 13 * (63 + len(surface.ASK_NOTICE)))
        self.assertLess(peak * self.SCALE, (int(default[1]) << 20) / 4)


class DialConnectionLossTests(_LoopbackCase):
    """Whether a socket failure in ``_dial`` happened before or after the connect, and
    keeping caller-body failures separate from ``_Reply``'s own read errors."""

    def _listen_once(self, handle):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def serve():
            conn, _ = listener.accept()
            with contextlib.suppress(OSError):
                handle(conn)
            with contextlib.suppress(OSError):
                conn.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        return listener.getsockname()[1]

    @staticmethod
    def _linger_reset(conn: socket.socket) -> None:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        conn.close()

    def test_a_refused_connect_stays_unreachable(self):
        port = _closed_loopback_port(self)
        error, _took = self.refused(port)
        self.assertEqual(error.kind, "transport-error")
        self.assertTrue(str(error).startswith("unreachable: "), str(error))
        self.assertNotIn("may have run", str(error))

    def test_a_reset_during_the_send_is_lost_after_connect(self):
        def handle(conn):
            conn.recv(1024)
            self._linger_reset(conn)

        port = self._listen_once(handle)
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.discovery.post(
                self.entry(port),
                {"method": "tools/call", "params": {"pad": "x" * (8 << 20)}})
        error = caught.exception
        self.assertEqual(error.kind, "transport-error")
        self.assertTrue(str(error).startswith(
            "the connection to mcp-github was lost after it was made, so the request "
            "may have run: "), str(error))
        self.assertNotIn("unreachable", str(error))
        self.assertIsInstance(error.__cause__, urllib.error.URLError)

    def test_a_close_after_the_request_is_read_is_lost_after_connect(self):
        def handle(conn):
            _read_request(conn)
            conn.close()

        error, _took = self.refused(self._listen_once(handle))
        self.assertEqual(error.kind, "transport-error")
        self.assertTrue(str(error).startswith(
            "the connection to mcp-github was lost after it was made, so the request "
            "may have run: "), str(error))
        self.assertNotIn("unreachable", str(error))
        self.assertIsInstance(error.__cause__, http.client.RemoteDisconnected)

    def test_a_reset_mid_body_is_lost_after_connect(self):
        # Covers both `_Reply.read` (plain JSON) and `_Reply.read1` (SSE) so an error
        # noted on the watch still becomes a dial DiscoveryError rather than escaping.
        cases = (
            ("json read", _head("application/json", "Content-Length: 1000")
             + b'{"jsonrpc":'),
            ("sse read1", _head("text/event-stream") + b": ping\n\n"),
        )
        for label, partial in cases:
            with self.subTest(reply=label):
                def handle(conn, partial=partial):
                    _read_request(conn)
                    conn.sendall(partial)
                    self._linger_reset(conn)

                error, _took = self.refused(self._listen_once(handle))
                self.assertEqual(error.kind, "transport-error")
                self.assertTrue(str(error).startswith(
                    "the connection to mcp-github was lost after it was made, so the "
                    "request may have run: "), str(error))
                self.assertNotIn("unreachable", str(error))
                self.assertIsInstance(error.__cause__, ConnectionResetError)

    def test_an_http_exception_from_the_callers_body_raises_raw(self):
        err = http.client.HTTPException("caller body")

        def handle(conn):
            _read_request(conn)
            conn.sendall(_head("application/json", "Content-Length: 2") + b"{}")

        port = self._listen_once(handle)
        with mock.patch.object(self.discovery, "read_reply", side_effect=err), \
                self.assertRaises(http.client.HTTPException) as caught:
            self.post(port)
        self.assertIs(caught.exception, err)
        self.assertNotIsInstance(caught.exception, self.discovery.DiscoveryError)


class DeadlineTests(_LoopbackCase):
    """One deadline bounds a request whole, whatever the server does to stay under a
    per-read timeout: each ends as the overrun soon after its deadline. A wrapper on the
    response alone would not end the first three or the trailer flood, which block
    inside one http.client read."""

    def overrun(self, budget: float, server: str = "mcp-github") -> str:
        return f"no complete reply from {server} within {budget}s"

    @staticmethod
    def never_sent(budget: float, server: str = "mcp-github") -> str:
        return f"no connection to {server} within {budget}s; nothing was sent"

    def test_a_server_holding_its_reply_under_a_per_read_timeout_overruns(self):
        sse = ("text/event-stream", "Transfer-Encoding: chunked")
        for label, head, drip in (
                ("a trickled header", b"HTTP/1.1 200 OK\r\nX-Slow: ", b"x"),
                ("a trickled chunk-size line", _head(*sse), b"0"),
                ("a trickled body", _head("application/json", "Content-Length: 99999"),
                 b" "),
                ("a flood of trailer lines", _head(*sse) + b"0\r\n", b"X-T: 1\r\n"),
                ("sse pings back to back", _head(*sse), _chunked(b": ping\n\n")[:-5])):
            with self.subTest(reply=label):
                server = _Raw(self, lambda _ident, head=head: head, drip)
                error, took = self.refused(server.port, self.discovery.Deadline(0.5))
                self.assertEqual((str(error), error.kind),
                                 (self.overrun(0.5), "timeout"))
                self.assertLess(took, 0.5 + SLACK)

    def test_a_stalled_answer_cannot_hold_a_call_past_its_deadline(self):
        # The answer's own bound is TIMEOUT, here far past the call's: only the lesser
        # of the two ends the call in time.
        def on_call(handler, message, upstream):
            handler.stream()
            handler.event({"jsonrpc": "2.0", "id": 5, "method": "ping"})
            if upstream.wait_for(lambda u: len(u.answers) >= 1):
                time.sleep(_Upstream.WAIT)

        upstream = _Upstream(self, on_call, answer_delay=3)
        with mock.patch.object(self.discovery, "TIMEOUT", 30), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            error, took = self.refused(upstream.port, self.discovery.Deadline(0.5))
        self.assertEqual((str(error), error.kind), (self.overrun(0.5), "timeout"))
        self.assertLess(took, 0.5 + SLACK)
        self.assertIn("the answer to its ping request was not delivered — no complete "
                      "reply from mcp-github within", out.getvalue())

    def test_an_answer_late_in_a_call_gets_only_what_the_call_has_left(self):
        # The ping comes 1.8 s into a 2 s call: an answer given the call's whole
        # budget, or TIMEOUT, would hold it to 3.8 s.
        def on_call(handler, message, upstream):
            handler.stream()
            time.sleep(1.8)
            handler.event({"jsonrpc": "2.0", "id": 5, "method": "ping"})
            if upstream.wait_for(lambda u: len(u.answers) >= 1):
                time.sleep(_Upstream.WAIT)

        upstream = _Upstream(self, on_call, answer_delay=5)
        with mock.patch.object(self.discovery, "TIMEOUT", 30), \
                contextlib.redirect_stdout(io.StringIO()):
            error, took = self.refused(upstream.port, self.discovery.Deadline(2.0))
        self.assertEqual((str(error), error.kind), (self.overrun(2.0), "timeout"))
        self.assertLess(took, 2.0 + SLACK)

    def test_a_shorter_deadline_wakes_a_watchdog_waiting_on_a_longer_one(self):
        long = _Raw(self, lambda _ident: _head("application/json",
                                               "Content-Length: 99"), b" ")
        threading.Thread(target=self.refused,
                         args=(long.port, self.discovery.Deadline(3)),
                         daemon=True).start()
        until = time.monotonic() + 2
        while not self.discovery._WATCHED and time.monotonic() < until:
            time.sleep(0.01)
        self.assertTrue(self.discovery._WATCHED)
        short = _Raw(self, lambda _ident: _head("application/json",
                                                "Content-Length: 99"), b" ")
        error, took = self.refused(short.port, self.discovery.Deadline(0.5))
        self.assertEqual((str(error), error.kind), (self.overrun(0.5), "timeout"))
        self.assertLess(took, 0.5 + SLACK)

    def test_a_watchdog_that_could_not_start_is_started_by_the_next_dial(self):
        stalled = _Raw(self, lambda _ident: _head("application/json",
                                                  "Content-Length: 99"), b" ")
        real = threading.Thread.start
        refused = []

        def start_once(thread):
            if not refused:
                refused.append(thread)
                raise RuntimeError("can't start new thread")
            return real(thread)

        with mock.patch.object(threading.Thread, "start", start_once), \
                self.assertRaises(RuntimeError):
            self.post(stalled.port, self.discovery.Deadline(0.5))
        error, took = self.refused(stalled.port, self.discovery.Deadline(0.5))
        self.assertEqual((str(error), error.kind), (self.overrun(0.5), "timeout"))
        self.assertLess(took, 0.5 + SLACK)

    def test_a_watchdog_that_raised_is_replaced_by_the_next_dial(self):
        # The first dial is ended by its socket's own timeout, the watchdog having
        # died; the second needs a watchdog, which only a cleared one lets it start.
        # The first is queued as already due, so the watchdog dies at once: left to
        # its deadline, the socket's timeout, which ends with it, can take the dial
        # off the heap before the watchdog reaches it.
        real = self.discovery.heapq
        failed = []

        class FailingOnce:
            heapify = real.heapify

            @staticmethod
            def heappush(heap, item):
                _end, order, watch = item
                real.heappush(heap, (0.0, order, watch))

            @staticmethod
            def heappop(heap):
                if not failed:
                    failed.append(True)
                    raise RuntimeError("the watchdog's own bug")
                return real.heappop(heap)

        silent = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(silent.close)
        with mock.patch.object(self.discovery, "heapq", FailingOnce), \
                mock.patch.object(threading, "excepthook", lambda _args: None):
            self.refused(silent.getsockname()[1], self.discovery.Deadline(0.3))
        self.assertEqual(failed, [True])
        stalled = _Raw(self, lambda _ident: _head("application/json",
                                                  "Content-Length: 99"), b" ")
        error, took = self.refused(stalled.port, self.discovery.Deadline(0.5))
        self.assertEqual((str(error), error.kind), (self.overrun(0.5), "timeout"))
        self.assertLess(took, 0.5 + SLACK)

    def test_one_deadline_across_two_posts_leaves_the_second_what_remains(self):
        slow = _Raw(self, lambda ident: (_head("application/json")
                                         + _json_of(100)(ident)))
        slow.head = lambda ident, real=slow.head: (time.sleep(1.0), real(ident))[1]
        stalled = _Raw(self, lambda _ident: _head("application/json",
                                                  "Content-Length: 99"), b" ")
        deadline = self.discovery.Deadline(1.5)
        started = time.monotonic()
        self.assertEqual(self.post(slow.port, deadline)["result"], _result("done"))
        error, _took = self.refused(stalled.port, deadline)
        self.assertEqual((str(error), error.kind), (self.overrun(1.5), "timeout"))
        self.assertLess(time.monotonic() - started, 1.5 + SLACK / 2)

    def test_a_deadline_already_passed_dials_nothing(self):
        opened = []
        with mock.patch.object(self.discovery._OPENER, "open",
                               lambda *a, **k: opened.append(a)):
            error, _took = self.refused(9, self.discovery.Deadline(0))
        self.assertEqual((str(error), error.kind),
                         (self.never_sent(0), "transport-error"))
        self.assertEqual(opened, [])

    def test_a_request_after_the_deadline_is_not_answered_and_the_call_overruns(self):
        # Read late, past a deadline no watchdog enforces here: the stand-in for the
        # dial has no socket, so it marks the watch connected itself, as the real
        # connect would have, and the call is one whose request was out.
        dialled = []

        @contextlib.contextmanager
        def late(request, *_args, **_kwargs):
            dialled.append(request)
            request.watch.registered = True
            time.sleep(0.3)
            ident = json.loads(request.data)["id"]
            yield Reply('data: {"jsonrpc": "2.0", "id": 5, "method": "ping"}\n\n'
                        + sse({}, ident))

        with mock.patch.object(self.discovery._OPENER, "open", late), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            error, _took = self.refused(9, self.discovery.Deadline(0.1))
        self.assertEqual((str(error), error.kind), (self.overrun(0.1), "timeout"))
        self.assertEqual(len(dialled), 1)
        self.assertEqual(out.getvalue().splitlines(), [
            "tool-gateway: mcp-github: the answer to its ping request was not sent — "
            + self.overrun(0.1)])

    def test_nothing_left_at_the_connect_is_never_sent_not_a_socket_error(self):
        # Between the check before the dial and the connect, the time can run out; a
        # timeout of zero would make the connect non-blocking, one below it raise.
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        for left in (0.0, -1.0):
            with self.subTest(left=left):
                deadline = self.discovery.Deadline(5)
                deadline.passed = lambda: False
                deadline.remaining = lambda left=left: left
                error, _took = self.refused(listener.getsockname()[1], deadline)
                self.assertEqual((str(error), error.kind),
                                 (self.never_sent(5), "transport-error"))

    def test_never_sent_rounds_the_budget_as_the_overrun_does(self):
        deadline = self.discovery.Deadline(2.345)
        self.assertEqual(
            (str(deadline.never_sent("mcp-github")), str(deadline.overrun("mcp-github"))),
            (self.never_sent(2.3), self.overrun(2.3)))

    def test_a_deadline_with_nothing_left_has_passed(self):
        deadline = self.discovery.Deadline(5)
        for left, passed in ((0.0, True), (-0.1, True), (0.1, False)):
            with self.subTest(left=left):
                deadline.remaining = lambda left=left: left
                self.assertIs(deadline.passed(), passed)

    def test_the_connect_waits_only_what_remains(self):
        waited = []

        def create_connection(_address, timeout, *_args, **_kwargs):
            waited.append(timeout)
            raise ConnectionRefusedError("refused")

        deadline = self.discovery.Deadline(5)
        deadline.remaining = lambda: 2.0
        with mock.patch("socket.create_connection", create_connection):
            self.refused(9, deadline)
        self.assertEqual(waited, [2.0])

    def test_a_body_to_the_close_cut_at_the_deadline_is_the_overrun(self):
        # What arrived before the cut parses; it is still not the server's reply.
        server = _Raw(self, lambda ident: _head() + _json_of(100)(ident), b" ")
        error, took = self.refused(server.port, self.discovery.Deadline(0.5))
        self.assertEqual((str(error), error.kind), (self.overrun(0.5), "timeout"))
        self.assertLess(took, 0.5 + SLACK)

    def test_a_socket_timeout_once_connected_is_the_overrun(self):
        # The socket's own timeout and the watchdog end together; the socket winning
        # must not read as a connect that never sent. The watchdog is stood down, and
        # the listener never accepts: the kernel completes the connect, nothing answers.
        self.discovery._watchdog = lambda: None
        silent = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(silent.close)
        error, took = self.refused(silent.getsockname()[1],
                                   self.discovery.Deadline(0.5))
        self.assertEqual((str(error), error.kind), (self.overrun(0.5), "timeout"))
        self.assertLess(took, 0.5 + SLACK)

    def test_a_finished_dial_leaves_nothing_under_the_watchdog(self):
        server = _Raw(self, lambda ident: _head() + _json_of(100)(ident))
        self.post(server.port, self.discovery.Deadline(30))
        self.assertEqual(self.discovery._WATCHED, [])

    def test_a_connect_timeout_is_never_sent(self):
        # urllib wraps it in URLError; nothing was written, so it cannot have run.
        def create_connection(*_args, **_kwargs):
            raise TimeoutError("timed out")

        with mock.patch("socket.create_connection", create_connection):
            error, _took = self.refused(9, self.discovery.Deadline(5))
        self.assertEqual((str(error), error.kind),
                         (self.never_sent(5), "transport-error"))

    def test_a_send_timing_out_after_the_connect_is_the_overrun(self):
        # urllib wraps a timeout on the send in URLError exactly as it wraps the
        # connect's, so only the connect having happened tells them apart: the request
        # may be partly on the wire.
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def send(connection, _data):
            if connection.sock is None:
                connection.connect()
            raise TimeoutError("timed out")

        with mock.patch.object(http.client.HTTPConnection, "send", send):
            error, _took = self.refused(listener.getsockname()[1],
                                        self.discovery.Deadline(5))
        self.assertEqual((str(error), error.kind), (self.overrun(5), "timeout"))
        self.assertIsInstance(error.__cause__, urllib.error.URLError)

    def test_a_tools_list_is_bound_by_the_discovery_timeout_and_the_round_goes_on(self):
        stalled = _Raw(self, lambda _ident: _head("application/json",
                                                  "Content-Length: 99"), b" ")
        fine = _Raw(self, lambda ident: _head("application/json")
                    + json.dumps({"jsonrpc": "2.0", "id": ident,
                                  "result": {"tools": []}}).encode())
        started = time.monotonic()
        with mock.patch.object(self.discovery, "TIMEOUT", 0.5):
            results = self.discovery.reconcile_all(
                [self.entry(stalled.port, "mcp-slow"), self.entry(fine.port)])
        self.assertLess(time.monotonic() - started, 0.5 + SLACK)
        self.assertEqual([(r["server"], r["status"]) for r in results],
                         [("mcp-slow", self.overrun(0.5, "mcp-slow")),
                          ("mcp-github", "ok")])

    def test_a_deadline_passing_after_the_reply_leaves_the_next_dial_bound(self):
        # The watchdog fires on a socket http.client closed at the end of the body,
        # and the OSError that costs must not stop it watching the next dial.
        fine = _Raw(self, lambda ident: (_head("application/json",
                                               "Content-Length: 100")
                                         + _json_of(100)(ident)))
        real = self.discovery.read_reply

        def read_then_wait(*args, **kwargs):
            response = real(*args, **kwargs)
            time.sleep(0.4)
            return response

        with mock.patch.object(self.discovery, "read_reply", read_then_wait):
            self.assertEqual(self.post(fine.port, self.discovery.Deadline(0.2))
                             ["result"], _result("done"))
        stalled = _Raw(self, lambda _ident: _head("application/json",
                                                  "Content-Length: 99"), b" ")
        error, took = self.refused(stalled.port, self.discovery.Deadline(0.5))
        self.assertEqual((str(error), error.kind), (self.overrun(0.5), "timeout"))
        self.assertLess(took, 0.5 + SLACK)


class _Chunks:
    """A reply arriving in the given pieces, one per read, counting the reads."""

    def __init__(self, *pieces: bytes):
        self.pieces = list(pieces)
        self.reads = 0

    def read1(self, _size=-1) -> bytes:
        self.reads += 1
        return self.pieces.pop(0) if self.pieces else b""

    def read(self, _size=-1) -> bytes:
        raise AssertionError("an SSE reply was read whole")


class ReaderTests(unittest.TestCase):
    """``read_reply`` in memory: how a stream is cut into events, and what is a
    request, a response, or neither."""

    def setUp(self):
        self.discovery = load_discovery()
        self.handed = []

    def read(self, *pieces: bytes, content_type="text/event-stream", request_id=1):
        return self.discovery.read_reply(_Chunks(*pieces), content_type, request_id,
                                         self.handed.append)

    def test_an_event_split_inside_a_character_is_decoded_whole(self):
        text = '{"jsonrpc":"2.0","id":1,"result":{"t":"räk"}}'.encode()
        cut = text.index("ä".encode()) + 1
        response = self.read(b"data: " + text[:cut], text[cut:] + b"\n\n")
        self.assertEqual(response["result"], {"t": "räk"})

    def test_a_crlf_split_between_reads_is_one_line_end(self):
        response = self.read(b'data: {"jsonrpc":"2.0",\r',
                             b'\ndata: "id":1,"result":{}}\r\n\r\n')
        self.assertEqual(response, {"jsonrpc": "2.0", "id": 1, "result": {}})

    def test_a_request_is_handed_over_before_the_next_read(self):
        stream = _Chunks(b'data: {"jsonrpc":"2.0","id":"q","method":"ping"}\n\n',
                         b'data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n')
        reads_when_handed = []
        self.discovery.read_reply(stream, "text/event-stream", 1,
                                  lambda request: reads_when_handed.append(stream.reads))
        self.assertEqual(reads_when_handed, [1])

    def test_only_a_string_or_an_integer_id_makes_a_request(self):
        events = [{"method": "a", "id": "s"}, {"method": "b", "id": 0},
                  {"method": "c", "id": True}, {"method": "d", "id": None},
                  {"method": "e", "id": 1.5}, {"method": "f"},
                  {"method": "g", "id": ["x"]}]
        self.read(*(b"data: " + json.dumps(event).encode() + b"\n\n" for event in events),
                  b'data: {"id":1,"result":{}}\n\n')
        self.assertEqual([request["method"] for request in self.handed], ["a", "b"])

    def test_a_response_to_another_id_or_a_bool_one_is_not_ours(self):
        response = self.read(b'data: {"id":true,"result":"bool"}\n\n',
                             b'data: {"id":2,"result":"other"}\n\n',
                             b'data: {"id":1,"result":"ours"}\n\n')
        self.assertEqual(response["result"], "ours")
        self.assertEqual(self.read(b'data: {"id":null,"result":"null"}\n\n')["result"],
                         "null")

    def test_the_media_type_is_read_with_any_parameters_and_any_case(self):
        for content_type in ("text/event-stream; charset=utf-8", "Text/Event-Stream",
                             " text/event-stream"):
            with self.subTest(content_type=content_type):
                self.assertEqual(
                    self.read(b'data: {"id":1,"result":{}}\n\n',
                              content_type=content_type)["result"], {})

    def test_any_other_type_is_read_whole_and_its_requests_go_unanswered(self):
        body = (b'data: {"jsonrpc":"2.0","id":"q","method":"ping"}\n\n'
                b'data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n')
        for content_type in ("application/json", None):
            with self.subTest(content_type=content_type):
                response = self.discovery.read_reply(io.BytesIO(body), content_type, 1,
                                                     self.handed.append)
                self.assertEqual(response["result"], {})
        self.assertEqual(self.handed, [])

    def test_a_reply_read_whole_is_sse_after_any_line_end_or_at_its_start(self):
        data = b'data:{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'
        bodies = {end: b": comment" + end + b"event: message" + end + data + end + end
                  for end in (b"\n", b"\r", b"\r\n")}
        bodies["start"] = data + b"\n\n"
        for content_type in ("application/json", None):
            for name, body in bodies.items():
                with self.subTest(content_type=content_type, line_end=name):
                    response = self.discovery.read_reply(io.BytesIO(body), content_type,
                                                         1, self.handed.append)
                    self.assertEqual(response["result"], {"ok": True})
        # A bare CR is JSON whitespace: one before a string that starts `data:` does
        # not make a JSON body SSE.
        body = b'{"jsonrpc":"2.0",\r"id":1,"result":{"note":\r"data: x"}}'
        response = self.discovery.read_reply(io.BytesIO(body), "application/json", 1,
                                             self.handed.append)
        self.assertEqual(response["result"], {"note": "data: x"})
        # Nor does a line that starts `data` with no colon make prose SSE.
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.discovery.read_reply(io.BytesIO(b"upstream failed\rdatabase is down"),
                                      "text/plain", 1, self.handed.append)
        self.assertEqual(str(caught.exception), "not an MCP reply — the server said: "
                         "'upstream failed\\rdatabase is down'")
        # Nor does `data:` after whitespace that follows the line end.
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.discovery.read_reply(io.BytesIO(b"upstream failed\n  data: none"),
                                      "text/plain", 1, self.handed.append)
        self.assertEqual(str(caught.exception), "not an MCP reply — the server said: "
                         "'upstream failed\\n  data: none'")

    def test_an_event_with_no_data_is_passed_over(self):
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.read(b"data:\n\ndata: \n\n")
        self.assertEqual(str(caught.exception),
                         "the reply carried no response to the request")

    def test_framing_edges_and_invalid_utf8_on_both_paths(self):
        # Several data lines, optional space after colon, CR / CRLF / LF endings,
        # split across reads and inside a multi-byte character, last event without a
        # trailing blank line, and invalid UTF-8 read as U+FFFD on both paths.
        multi = (b'event: message\r\n'
                 b': comment\r'
                 b'id: 42\n'
                 b'data: {"jsonrpc":"2.0","id":1,\r\n'
                 b'data:"result":{"t":"a\xffb"}}')
        self.assertEqual(
            self.read(multi[:20], multi[20:55], multi[55:])["result"],
            {"t": "a\ufffdb"})
        plain = b'{"jsonrpc":"2.0","id":1,"result":{"t":"a\xffb"}}\n'
        self.assertEqual(
            self.discovery.read_reply(io.BytesIO(plain), "application/json", 1,
                                      self.handed.append)["result"],
            {"t": "a\ufffdb"})

    def test_reader_memory_is_bounded_on_both_paths(self):
        # 4 MiB base64-text reply ending in a newline, fed by streams that make fresh
        # bytes and keep none. Each path peaks at ~2x once raw bytes, line chunks, and
        # data-line bytes are released before the next step; retaining any of them
        # pushes the peak to 3x or more.
        size = 4 << 20

        class FreshWhole:
            def read(self, _size=-1) -> bytes:
                return (b'{"jsonrpc":"2.0","id":1,"result":{"content":'
                        b'[{"type":"text","text":"' + (b"A" * size)
                        + b'"}],"isError":false}}\n')

        class FreshSSE:
            def __init__(self, trailing_blank: bool):
                self._stage = 0
                self._rem = size
                self._suffix = (b'"}],"isError":false}}\n\n' if trailing_blank
                                else b'"}],"isError":false}}')

            def read1(self, n: int = 65536) -> bytes:
                if self._stage == 0:
                    self._stage = 1
                    return (b'data: {"jsonrpc":"2.0","id":1,"result":{"content":'
                            b'[{"type":"text","text":"')
                if self._stage == 1:
                    if self._rem <= 0:
                        self._stage = 2
                        return bytes(self._suffix)
                    take = min(n, self._rem)
                    self._rem -= take
                    return b"A" * take
                return b""

        cases = (
            ("whole-body", "application/json", FreshWhole),
            ("sse trailing blank", "text/event-stream", lambda: FreshSSE(True)),
            ("sse no trailing blank", "text/event-stream", lambda: FreshSSE(False)),
        )
        for label, content_type, stream_factory in cases:
            with self.subTest(path=label):
                gc.collect()
                tracemalloc.start()
                try:
                    message = self.discovery.read_reply(
                        stream_factory(), content_type, 1, self.handed.append)
                    _cur, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
                self.assertEqual(len(message["result"]["content"][0]["text"]), size)
                del message
                gc.collect()
                self.assertLess(peak, size * 2.5,
                                f"{label} peaked at {peak / size:.2f}x ({peak:,d} B)")


def _list_tools_of(discovery, entries: list):
    """``list_tools`` against a server whose tool list is exactly ``entries``."""
    with mock.patch.object(discovery._OPENER, "open", echoing({"tools": entries})), \
            mock.patch("socket.getaddrinfo", _resolves_to("172.28.0.11")):
        return discovery.list_tools({**ENTRY, "auth": {"type": "none"}})


def _refusing_arguments(marker: object, real, error: type = RecursionError):
    """A stand-in for ``json.dumps`` that raises ``error`` on a message whose
    ``params.arguments`` is ``marker`` and is ``real`` on anything else, so a message
    too deep to encode is proved without depending on the depth at which this
    interpreter gives up. It matches on the arguments, not the whole message, so a
    change to the envelope cannot silently stop it matching."""
    def stand_in(value, *args, **kwargs):
        params = value.get("params") if isinstance(value, dict) else None
        if isinstance(params, dict) and params.get("arguments") == marker:
            raise error("refused")
        return real(value, *args, **kwargs)
    return stand_in


class UnencodableMessageTests(unittest.TestCase):
    """A message too deep to encode was never sent, and nothing was spent on it: the
    encode comes before the lookup, the credential read and the dial."""

    def test_a_message_too_deep_to_encode_is_never_sent(self):
        discovery = load_discovery()
        resolved, read, dialled = [], [], []
        marker = {"too-deep": True}
        message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "get_issue", "arguments": marker}}

        def getaddrinfo(host, *args, **kwargs):
            resolved.append(host)
            return [(2, 1, 6, "", ("172.28.0.11", 8082))]

        def read_secret(server):
            read.append(server)
            return "the-token"

        def urlopen(request, *args, **kwargs):
            dialled.append(request)
            raise AssertionError("the request was sent")

        discovery.read_secret = read_secret
        with mock.patch.object(discovery.json, "dumps",
                               _refusing_arguments(marker, json.dumps)), \
                mock.patch("socket.getaddrinfo", getaddrinfo), \
                mock.patch.object(discovery._OPENER, "open", urlopen), \
                self.assertRaises(discovery.DiscoveryError) as caught:
            discovery.post(ENTRY, message)
        self.assertEqual(caught.exception.kind, "transport-error")
        self.assertIn("so it was never sent", str(caught.exception))
        self.assertIn("will fail the same way", str(caught.exception))
        self.assertEqual((resolved, read, dialled), ([], [], []))

    def test_an_encoder_failure_other_than_depth_is_not_called_never_sent(self):
        # A TypeError or ValueError from the encoder is a gateway bug, not a property
        # of the agent's arguments, so it is not dressed up as one: it escapes `post`.
        discovery = load_discovery()
        marker = {"unencodable": True}
        message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "get_issue", "arguments": marker}}
        with mock.patch.object(discovery.json, "dumps",
                               _refusing_arguments(marker, json.dumps, TypeError)), \
                mock.patch.object(discovery._OPENER, "open",
                                  side_effect=AssertionError("the request was sent")), \
                self.assertRaises(TypeError) as caught:
            discovery.post(ENTRY, message)
        self.assertNotIsInstance(caught.exception, discovery.DiscoveryError)


class MalformedEntryTests(unittest.TestCase):
    """A tool entry of the wrong shape is dropped or read conservatively, and counted,
    at the read: on main a non-string name or non-object annotations raised past
    ``reconcile`` and stopped the round for every server."""

    def setUp(self):
        self.discovery = load_discovery()

    def test_an_entry_with_no_usable_name_is_dropped_and_counted(self):
        good = {"name": "get_issue"}
        for bad in ({"name": ["x"]}, {"name": 5}, "get_issue", {"description": "x"},
                    {"name": ""}):
            with self.subTest(entry=bad):
                tools, malformed = _list_tools_of(self.discovery, [good, bad, good])
                self.assertEqual([tool["name"] for tool in tools],
                                 ["get_issue", "get_issue"])
                self.assertEqual(malformed, {"entries": 1, "dropped": 1})

    def test_annotations_that_are_not_an_object_keep_the_tool_with_no_claim(self):
        # The operator's answer on the task: keep and count. Not read-only, so it is
        # denied unless a rule says otherwise.
        tools, malformed = _list_tools_of(
            self.discovery, [{"name": "get_issue", "annotations": "ro"},
                             {"name": "list_issues",
                              "annotations": {"readOnlyHint": True}}])
        self.assertEqual([(tool["name"], tool["annotations"]) for tool in tools],
                         [("get_issue", {"readOnlyHint": False}),
                          ("list_issues", {"readOnlyHint": True})])
        self.assertEqual(malformed, {"entries": 1, "dropped": 0})

    def test_absent_or_null_annotations_are_not_malformed(self):
        _tools, malformed = _list_tools_of(
            self.discovery, [{"name": "a"}, {"name": "b", "annotations": None}])
        self.assertEqual(malformed, {"entries": 0, "dropped": 0})

    def test_the_report_gives_both_counts_and_no_server_text(self):
        entries = [{"name": "get_issue"}, {"name": ["evil\nline"]},
                   {"name": "create_pr", "annotations": "evil-text"}]
        self.discovery.post = lambda *_a, **_k: response({"tools": entries})
        result = self.discovery.reconcile(ENTRY)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["exposed"], 2)
        lines = [line for line in self.discovery.format_report([result])
                 if "malformed" in line]
        self.assertEqual(lines,
                         ["tool-gateway:   2 malformed tool entries in the reply, "
                          "1 of them dropped"])

    def test_a_well_formed_reply_prints_no_malformed_line(self):
        self.discovery.post = lambda *_a, **_k: response({"tools": [{"name": "get_issue"}]})
        report = "\n".join(self.discovery.format_report(
            [self.discovery.reconcile(ENTRY)]))
        self.assertNotIn("malformed", report)


class TrimTests(unittest.TestCase):
    """What survives a server's reply, and where each narrowing happens.

    There are TWO of them and they are different sizes, which is the thing worth
    guarding: the reply is trimmed once at the read, to the union of what both readers
    need, and again at the push, to the much smaller claim the control plane holds in
    memory. Collapsing them in either direction breaks something silently — trim only
    to the claim and the served tool list has no schema, so every tool is uncallable;
    push the read shape and third-party prose accumulates on the crown jewel."""

    def setUp(self):
        self.discovery = load_discovery()

    def _listed(self, tool: dict) -> dict:
        """``list_tools`` against a server that answers with exactly ``tool``."""
        tools, _malformed = _list_tools_of(self.discovery, [tool])
        return tools[0]

    def test_the_schema_survives_the_read(self):
        # The regression this pair was split for. An agent cannot call a tool whose
        # arguments it cannot see, so a trim that kept only the name and the read-only
        # claim produced a tool list that looked complete and was unusable.
        schema = {"type": "object", "properties": {"owner": {"type": "string"}}}
        listed = self._listed({"name": "get_issue", "description": "Read an issue.",
                               "inputSchema": schema})
        self.assertEqual(listed["inputSchema"], schema)
        self.assertEqual(listed["description"], "Read an issue.")

    def test_what_nobody_reads_is_dropped_at_the_read(self):
        # Inline base64 icons are most of a real reply by bytes (NOTES.md). Nothing
        # renders them here, and this process holds the result in memory between
        # reconciles.
        listed = self._listed({"name": "get_issue", "icons": ["data:image/png;base64,AA"],
                               "outputSchema": {"type": "object"}})
        self.assertNotIn("icons", listed)
        self.assertNotIn("outputSchema", listed)

    def test_a_tool_with_no_schema_is_served_rather_than_deleted(self):
        # Malformed by the spec, which makes it a judgement call: the honest reading is
        # "no arguments we know of", and dropping it silently would let a server remove
        # a tool from the operator's view by omitting a field.
        self.assertEqual(self._listed({"name": "ping"})["inputSchema"],
                         {"type": "object"})

    def test_the_push_carries_the_name_the_claim_and_a_digest_and_nothing_else(self):
        # What crosses to the control plane is what a person choosing a rule reads. A
        # description is third-party text, and the crown jewel then holds it; the
        # schema crosses only as its fixed-length digest.
        schema = {"type": "object", "properties": {"owner": {"type": "string"}}}
        claim = self.discovery._as_claim([
            {"name": "get_issue", "description": "Read an issue.",
             "inputSchema": schema, "annotations": {"readOnlyHint": True}}])
        self.assertEqual(claim, [{"name": "get_issue",
                                  "annotations": {"readOnlyHint": True},
                                  "digest": self.discovery.schema_digest(schema)}])


class AuthHeaderTests(unittest.TestCase):

    def setUp(self):
        self.discovery = load_discovery()

    def test_a_none_descriptor_sends_nothing(self):
        self.assertEqual(self.discovery.auth_header({"type": "none"}, None), {})

    def test_the_template_is_applied_with_no_per_server_branch(self):
        # DESIGN.md's claim is that header name and template cover every variation
        # that occurs with no GitHub-specific code. Asserted with a descriptor that is
        # deliberately not GitHub's, because a branch would still pass the other one.
        self.assertEqual(
            self.discovery.auth_header(
                {"type": "header", "header": "X-Api-Key", "template": "{secret}"},
                "abc123"),
            {"X-Api-Key": "abc123"})

    def test_a_header_descriptor_with_no_secret_is_an_error_not_an_empty_header(self):
        # Sending the header with an empty value would get a 401 back, which is
        # indistinguishable in a log from a revoked token. "Secret missing" is a
        # different operator action and has to stay a different message.
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            # The header's name, where a pasted credential is the credential, is not
            # quoted.
            self.discovery.auth_header({**ENTRY["auth"], "header": "pasted-marker"},
                                       None, "/run/secrets/mcp-github.json")
        self.assertEqual(
            str(caught.exception),
            "auth descriptor wants a header but there is no file at "
            "/run/secrets/mcp-github.json")

    def test_a_template_http_client_would_send_as_is_is_refused_quoting_nothing(self):
        # http.client refuses only a bare CR or LF and non-latin-1, and sends these
        # as they are: a row stored before the control plane refused them would
        # reach the upstream as a malformed header and come back as an opaque error.
        secret = "ghp_" + "S" * 36
        for char in ("\x00", "\t", "\x7f", "\x85", "\xa0", "\xad"):
            template = f"Bearer{char}{{secret}}"
            with self.subTest(char=f"U+{ord(char):04X}"):
                with self.assertRaises(self.discovery.DiscoveryError) as caught:
                    self.discovery.auth_header(
                        {"type": "header", "header": "pasted-marker",
                         "template": template},
                        secret, "/run/secrets/mcp-github.json")
                said = str(caught.exception)
                self.assertNotIn("pasted-marker", said)
                self.assertIn("cannot be sent", said)
                self.assertIn("/run/secrets/mcp-github.json", said)
                self.assertNotIn(secret, said)
                self.assertNotIn("Bearer", said)
                self.assertNotIn(char, said)
                # Neither the code point nor its position, as the control plane's
                # registration message gives them: this message quotes nothing.
                self.assertNotIn("U+", said)

    def test_the_built_value_is_checked_not_only_the_template(self):
        # read_secret holds a secret to printable ASCII, but this guards the value it
        # sends, so a secret that reached it some other way is refused too.
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.discovery.auth_header(ENTRY["auth"], "abc\x00def")
        self.assertIn("cannot be sent", str(caught.exception))
        self.assertNotIn("abc", str(caught.exception))

    def test_a_printable_latin1_template_still_builds_its_header(self):
        for template in ("Bearer {secret}", "Clé {secret}"):
            with self.subTest(template=template):
                self.assertEqual(
                    self.discovery.auth_header(
                        {"type": "header", "header": "Authorization",
                         "template": template}, "abc123"),
                    {"Authorization": template.replace("{secret}", "abc123")})


class HideTests(unittest.TestCase):
    """``_hide``, and the forms ``_credential_forms`` has it look for."""

    CREDENTIAL = 's3"cr\\et'

    def setUp(self):
        self.discovery = load_discovery()

    def forms(self, template: str = "Bearer {secret}", secret: str = CREDENTIAL):
        return self.discovery._credential_forms(
            {"Authorization": template.replace("{secret}", secret)}, secret)

    def test_each_form_is_replaced_whole_and_everywhere(self):
        full = f"Bearer {self.CREDENTIAL}"
        for form in (full, self.CREDENTIAL, json.dumps(full)[1:-1],
                     json.dumps(self.CREDENTIAL)[1:-1]):
            with self.subTest(form=form):
                self.assertEqual(self.discovery._hide(f"<{form}> {form}", self.forms()),
                                 "<[redacted]> [redacted]")

    def test_the_longer_of_two_forms_that_start_together_is_replaced(self):
        # Else the template's tail, or half of an escaped backslash, stays in view.
        for template, secret in (("{secret}.v1", "abc"), ("{secret}", "abc\\")):
            whole = template.replace("{secret}", secret)
            for form in (whole, json.dumps(whole)[1:-1]):
                with self.subTest(form=form):
                    self.assertEqual(
                        self.discovery._hide(f"<{form}>", self.forms(template, secret)),
                        "<[redacted]>")

    def test_decoded_json_has_its_keys_and_strings_replaced_and_the_rest_kept(self):
        secret = self.CREDENTIAL
        error = {"code": -32001, "message": f"bad {secret}",
                 "data": {secret: [1, 2.5, True, None, secret, {"k": secret}], "n": 7}}
        hidden = self.discovery._hide(error, self.forms())
        self.assertEqual(json.dumps(hidden), json.dumps(
            {"code": -32001, "message": "bad [redacted]",
             "data": {"[redacted]": [1, 2.5, True, None, "[redacted]",
                                     {"k": "[redacted]"}], "n": 7}}))
        for other in (7, True, None):
            self.assertIs(self.discovery._hide(other, self.forms()), other)

    def test_one_nested_past_the_recursion_limit_is_replaced_at_the_bottom(self):
        depth = sys.getrecursionlimit() + 100
        error: object = self.CREDENTIAL
        for level in range(depth):
            error = [error] if level % 2 else {"d": error}
        error = self.discovery._hide(error, self.forms())
        for level in reversed(range(depth)):
            error = error[0] if level % 2 else error["d"]
        self.assertEqual(error, "[redacted]")

    def test_with_no_credential_sent_nothing_is_replaced(self):
        self.assertIsNone(self.discovery._credential_forms({}, self.CREDENTIAL))
        error = {self.CREDENTIAL: [self.CREDENTIAL]}
        self.assertIs(self.discovery._hide(error, None), error)
        self.assertEqual(error, {self.CREDENTIAL: [self.CREDENTIAL]})


class CredentialInErrorsTests(_LoopbackCase):
    """A server that sends its own credential back, through the real ``post`` and
    urllib: hidden in every error that quotes the server, whole messages compared so
    that a header left as ``Bearer [redacted]`` fails too. Results are left as sent."""

    #: Its raw and JSON-escaped forms differ, and it is long enough that a cut made
    #: before it is hidden leaves part of it in each message below.
    SECRET = 's3"cr\\et-' + "k" * 40
    FULL = f"Bearer {SECRET}"
    NOT_HTTP = ("not an HTTP reply from mcp-github; the request was sent and may have "
                "run: ")
    NOT_JSON = "not an MCP reply \N{EM DASH} the server said: "

    def setUp(self):
        super().setUp()
        self.discovery.read_secret = lambda server: self.SECRET

    def serving(self, reply) -> int:
        """The port of a server answering each request with the bytes ``reply`` makes of
        the message it carried (None for a DELETE's empty body), and then closing."""
        class Answer(socketserver.StreamRequestHandler):
            def handle(self):
                length = 0
                while (line := self.rfile.readline()).strip():
                    name, _, value = line.partition(b":")
                    if name.lower() == b"content-length":
                        length = int(value)
                body = self.rfile.read(length)
                self.wfile.write(reply(json.loads(body) if body else None))

        server = socketserver.TCPServer(("127.0.0.1", 0), Answer)
        self.addCleanup(server.server_close)
        # Many servers, so each shutdown waits little.
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    @staticmethod
    def http(body: str = "", status: str = "200 OK", headers: str = "",
             content_type: str = "application/json") -> bytes:
        return (f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n"
                f"Content-Length: {len(body)}\r\n{headers}\r\n{body}").encode("latin-1")

    def erring(self, text: str, status: str = "200 OK"):
        """A reply carrying a JSON-RPC error that quotes ``text``."""
        return lambda message: self.http(json.dumps(
            {"jsonrpc": "2.0", "id": message["id"],
             "error": {"code": -32001, "message": f"bad {text}", "data": {text: text}}}),
            status)

    HIDDEN: ClassVar[dict] = {"code": -32001, "message": "bad [redacted]",
                              "data": {"[redacted]": "[redacted]"}}

    def said(self, reply) -> str:
        return str(self.refused(self.serving(reply))[0])

    def test_text_of_the_reply_line_and_headers(self):
        for sent in (self.FULL, self.SECRET):
            with self.subTest("reason phrase", sent=sent):
                self.assertEqual(
                    self.said(lambda _m, s=sent: self.http(status=f"401 no {s} here")),
                    "HTTP 401 from mcp-github \N{EM DASH} 'no [redacted] here'")
            with self.subTest("Location", sent=sent):
                self.assertEqual(
                    self.said(lambda _m, s=sent: self.http(
                        status="302 Found", headers=f"Location: http://a/?k={s}&z\r\n")),
                    "HTTP 302 from mcp-github, a redirect, not followed: its credential "
                    "goes only to the address it was dialled on; it pointed to "
                    "'http://a/?k=[redacted]&z'")
            with self.subTest("malformed status line", sent=sent):
                self.assertEqual(
                    self.said(lambda _m, s=sent: f"oops {s} here\r\n\r\n".encode()),
                    self.NOT_HTTP + "BadStatusLine('oops [redacted] here\\r\\n')")

    def test_a_body_quoted_as_text(self):
        # Each way a body reaches the quote: read as a stream, whole, and whole but
        # framed as SSE.
        framings = (("text/event-stream", "data: {}\n\n"), ("application/json", "{}"),
                    ("application/json", "data: {}\n\n"))
        for sent, (content_type, frame) in itertools.product(
                (self.FULL, self.SECRET, json.dumps(self.FULL)[1:-1],
                 json.dumps(self.SECRET)[1:-1]), framings):
            with self.subTest("not JSON", sent=sent, type=content_type, frame=frame):
                self.assertEqual(
                    self.said(lambda _m, b=frame.format(f"no {sent} here"),
                              t=content_type: self.http(b, content_type=t)),
                    self.NOT_JSON + "'no [redacted] here'")
        for sent, (content_type, frame) in itertools.product(
                (self.FULL, self.SECRET), framings):
            with self.subTest("no object", sent=sent, type=content_type, frame=frame):
                self.assertEqual(
                    self.said(lambda _m, b=frame.format(json.dumps([sent])),
                              t=content_type: self.http(b, content_type=t)),
                    "not an MCP reply \N{EM DASH} expected a JSON object, the server sent "
                    "list: '[\"[redacted]\"]'")

    def test_one_that_a_cut_would_split_leaves_no_fragment(self):
        def cut(pad: str, shown: int, end: str = "") -> str:
            return f"{pad}[redacted]{end}"[:shown]

        short, middle, long = "x" * 55, "x" * 95, "x" * 195
        self.assertEqual(
            self.said(lambda _m: self.http(status=f"401 {short}{self.SECRET}")),
            f"HTTP 401 from mcp-github \N{EM DASH} {repr(cut(short, 60))[:60]}")
        self.assertEqual(
            self.said(lambda _m: f"{middle}{self.SECRET}\r\n\r\n".encode()),
            self.NOT_HTTP
            + repr(http.client.BadStatusLine(cut(middle, 120, "\r\n")))[:120])
        self.assertEqual(self.said(lambda _m: self.http(long + self.SECRET)),
                         self.NOT_JSON + repr(cut(long, 200)))

    def test_the_json_rpc_error_of_a_200(self):
        for sent in (self.FULL, self.SECRET):
            with self.subTest(sent=sent):
                port = self.serving(self.erring(sent))
                self.assertEqual(self.post(port)["error"], self.HIDDEN)
                with self.assertRaises(self.discovery.DiscoveryError) as caught:
                    self.discovery.list_tools(self.entry(port))
                self.assertEqual(str(caught.exception),
                                 f"server returned an error: {self.HIDDEN}")

    def test_the_json_rpc_error_of_a_4xx_in_the_message_and_the_refusal(self):
        for sent in (self.FULL, self.SECRET):
            with self.subTest(sent=sent):
                port = self.serving(self.erring(sent, "400 Bad Request"))
                with self.assertRaises(self.discovery.DiscoveryError) as caught:
                    self.discovery.post(self.entry(port), {"method": "tools/call"},
                                        envelope={"Mcp-Method": "tools/call"})
                self.assertEqual(
                    str(caught.exception), "HTTP 400 from mcp-github \N{EM DASH} "
                    f"'Bad Request': {self.HIDDEN}")
                self.assertEqual(caught.exception.refusal, self.HIDDEN)

    def test_a_refused_delete(self):
        port = self.serving(lambda _m: self.http(status=f"401 no {self.FULL}"))
        with self.assertRaises(self.discovery.DiscoveryError) as caught:
            self.discovery.end_session(self.entry(port), {"Mcp-Session-Id": "sid-1"})
        self.assertEqual(str(caught.exception),
                         "HTTP 401 from mcp-github \N{EM DASH} 'no [redacted]'")

    def test_a_tool_description_is_returned_as_sent(self):
        port = self.serving(lambda message: self.http(json.dumps(
            {"jsonrpc": "2.0", "id": message["id"], "result": {
                "tools": [{"name": "t", "description": self.FULL}]}})))
        [tool], _malformed = self.discovery.list_tools(self.entry(port))
        self.assertEqual(tool["description"], self.FULL)

    def test_a_server_sent_no_credential_has_nothing_replaced(self):
        # A secret file is there, and its value went nowhere.
        entry = {**self.entry(self.serving(self.erring(self.SECRET))),
                 "auth": {"type": "none"}}
        self.assertEqual(self.discovery.post(entry, {"method": "tools/call"})["error"],
                         {"code": -32001, "message": f"bad {self.SECRET}",
                          "data": {self.SECRET: self.SECRET}})


class SecretPathTests(unittest.TestCase):

    def test_the_filename_is_the_container_name_with_no_prefix_added(self):
        # The three-way agreement this had wrong: the server name IS the container
        # name (`mcp-github`), so prefixing `mcp-` again looks for
        # `mcp-mcp-github.json` — a file the Makefile's probe helper never writes.
        # Asserted by writing the file the Makefile documents and requiring it be the
        # one found.
        import json as _json
        import tempfile
        with tempfile.TemporaryDirectory() as secrets:
            with open(f"{secrets}/mcp-github.json", "w", encoding="utf-8") as handle:
                _json.dump({"token": "tok-abc"}, handle)
            discovery = load_discovery({"GATEWAY_SECRETS_DIR": secrets})
            self.assertEqual(discovery.read_secret("mcp-github"), "tok-abc")

    def test_a_file_too_deep_to_parse_is_unreadable_not_an_escape(self):
        # RecursionError is a RuntimeError, not a ValueError. On main it escaped
        # `read_secret`, and through `post` reached `_run`'s catch-all as a call that
        # may have run. Raised by a stand-in, so the proof does not depend on the
        # interpreter's depth.
        import tempfile
        with tempfile.TemporaryDirectory() as secrets:
            with open(f"{secrets}/mcp-github.json", "w", encoding="utf-8") as handle:
                json.dump({"token": "tok-abc"}, handle)
            discovery = load_discovery({"GATEWAY_SECRETS_DIR": secrets})
            with mock.patch.object(discovery.json, "load",
                                   side_effect=RecursionError("too deep")), \
                    self.assertRaises(discovery.DiscoveryError) as caught:
                discovery.read_secret("mcp-github")
        self.assertIn(f"secret file {secrets}/mcp-github.json is unreadable",
                      str(caught.exception))
        self.assertEqual(caught.exception.kind, "transport-error")

    def test_a_name_that_is_not_a_dns_label_is_refused_before_it_becomes_a_path(self):
        # Validated at the point of USE, not only at registration. The control plane
        # checks this too, and that is exactly why a second check is cheap insurance:
        # these are separate processes, and this one turns the string into a
        # filesystem path and a URL.
        discovery = load_discovery({"GATEWAY_SECRETS_DIR": "/nonexistent-for-tests"})
        for bad in ("../../etc/passwd", "a/b", "", "Mcp-GitHub", "-leading"):
            with self.subTest(server=bad), self.assertRaises(discovery.DiscoveryError):
                discovery.read_secret(bad)

    def test_the_path_is_derived_from_the_name_and_nothing_else(self):
        # The cross-wiring guard. Nothing in the roster contributes a path component,
        # so a forged config write cannot point one server at another's credential.
        # Asserted by reading a directory that does not exist: the name must appear in
        # the path the module builds, and no other input may.
        discovery = load_discovery({"GATEWAY_SECRETS_DIR": "/nonexistent-for-tests"})
        self.assertIsNone(discovery.read_secret("mcp-github"))

    def test_a_file_with_no_token_key_is_not_reported_as_a_missing_file(self):
        # The real one, found by shipping it. A secrets file written to the OLD shape —
        # a descriptor with the token inlined into the template — parses fine and has
        # no `token`, and reporting that as "no secret is present" sends its reader
        # looking for a file that is sitting right there.
        import json as _json
        import tempfile
        stale = {"auth": {"type": "header", "header": "Authorization",
                          "template": "Bearer github_pat_redacted"}}
        with tempfile.TemporaryDirectory() as secrets:
            with open(f"{secrets}/mcp-github.json", "w", encoding="utf-8") as handle:
                _json.dump(stale, handle)
            discovery = load_discovery({"GATEWAY_SECRETS_DIR": secrets})
            with self.assertRaises(discovery.DiscoveryError) as caught:
                discovery.read_secret("mcp-github")
        said = str(caught.exception)
        self.assertIn("has no 'token'", said)
        # Names the file, so the fix is obvious from the line alone.
        self.assertIn("mcp-github.json", said)

    def test_a_token_that_cannot_be_sent_is_refused_naming_the_file(self):
        # Each of these read as a token on main and then raised inside http.client
        # (or auth_header, for the non-string), outside DiscoveryError.
        import json as _json
        import tempfile
        # "tök" is latin-1, which http.client could send: pins the ASCII half.
        for token in ("tök", "tök-ābc", "tok\nabc", "tok abc", 12345, ["tok"]):
            with self.subTest(token=token), tempfile.TemporaryDirectory() as secrets:
                with open(f"{secrets}/mcp-github.json", "w", encoding="utf-8") as handle:
                    _json.dump({"token": token}, handle)
                discovery = load_discovery({"GATEWAY_SECRETS_DIR": secrets})
                with self.assertRaises(discovery.DiscoveryError) as caught:
                    discovery.read_secret("mcp-github")
                said = str(caught.exception)
                self.assertIn(f"{secrets}/mcp-github.json", said)
                self.assertIn("cannot be sent", said)
                self.assertNotIn(str(token), said)

    def test_a_printable_token_still_reads(self):
        import json as _json
        import tempfile
        with tempfile.TemporaryDirectory() as secrets:
            with open(f"{secrets}/mcp-github.json", "w", encoding="utf-8") as handle:
                _json.dump({"token": "github_pat_A1b2~!$"}, handle)
            discovery = load_discovery({"GATEWAY_SECRETS_DIR": secrets})
            self.assertEqual(discovery.read_secret("mcp-github"), "github_pat_A1b2~!$")

    def test_a_missing_file_still_names_the_path_it_looked_at(self):
        # The placeholder this printed before — a literal "<server>.json" — was
        # unresolvable by the person reading it, which is the one thing an error must
        # not be.
        discovery = load_discovery({"GATEWAY_SECRETS_DIR": "/nonexistent-for-tests"})
        with self.assertRaises(discovery.DiscoveryError) as caught:
            discovery.auth_header({"type": "header", "header": "Authorization"}, None,
                                  discovery.secret_path("mcp-github"))
        said = str(caught.exception)
        self.assertIn("/nonexistent-for-tests/mcp-github.json", said)
        self.assertNotIn("<server>", said)

    def test_a_missing_secret_is_none_rather_than_an_exception(self):
        # "Configured, secret missing" is a state to REPORT, not a crash: it is the
        # one that otherwise surfaces as an upstream 401 and reads like a policy
        # problem (DESIGN.md, "What the UI can say without ever seeing a value").
        discovery = load_discovery({"GATEWAY_SECRETS_DIR": "/nonexistent-for-tests"})
        self.assertIsNone(discovery.read_secret("anything"))


class ReconcileTests(unittest.TestCase):

    def setUp(self):
        self.discovery = load_discovery()

    def _reconcile(self, exposed):
        # Shaped like what list_tools now returns — trimmed tool objects, not bare
        # names — because the inventory push carries the server's read-only claim
        # alongside each name.
        self.discovery.list_tools = lambda *_a, **_k: (
            [{"name": n, "annotations": {"readOnlyHint": False}} for n in exposed],
            {"entries": 0, "dropped": 0})
        return self.discovery.reconcile(ENTRY)

    def test_the_two_directions_are_separate_findings(self):
        # Each names a different operator action — delete a dead rule, or write a
        # missing one — so they are never summed into a "mismatch" count.
        result = self._reconcile(["get_issue", "merge_pull_request"])
        self.assertEqual(result["ruled_but_absent"], ["create_pr"])
        self.assertEqual(result["exposed_but_unruled"], ["merge_pull_request"])

    def test_agreement_reports_neither(self):
        result = self._reconcile(["create_pr", "get_issue"])
        self.assertEqual(result["ruled_but_absent"], [])
        self.assertEqual(result["exposed_but_unruled"], [])
        self.assertIn("agree", "\n".join(self.discovery.format_report([result])))

    def test_a_deny_rule_still_counts_as_ruled(self):
        # Presentation and enforcement are separate axes: a `deny` row is a decision
        # an operator made, so the tool is not "unruled" and must not be reported as
        # needing a rule. Every rule ships on the roster, deny rows included.
        self.discovery.list_tools = lambda *_a, **_k: (
            [{"name": "dangerous", "annotations": {}}], {"entries": 0, "dropped": 0})
        result = self.discovery.reconcile(
            {"server": "s", "auth": {}, "tools": [{"tool": "dangerous",
                                                   "action": "deny"}]})
        self.assertEqual(result["exposed_but_unruled"], [])

    def test_an_unreachable_server_is_a_line_not_a_crash(self):
        # One bad server must not stop the others being reported, and "unreachable"
        # is itself a finding worth seeing beside the rest.
        def boom(*_a, **_k):
            raise self.discovery.DiscoveryError("unreachable: connection refused")
        self.discovery.list_tools = boom
        report = "\n".join(self.discovery.format_report([self.discovery.reconcile(ENTRY)]))
        self.assertIn("NOT ENUMERATED", report)
        self.assertIn("connection refused", report)

    def test_one_server_raising_leaves_the_others_enumerated(self):
        # On main reconcile_all was a list comprehension with no per-server catch, so
        # either of these ended the round and nothing was published or pushed.
        good = {**ENTRY, "server": "mcp-good"}
        raising = {**ENTRY, "server": "mcp-raises"}
        deep = {**ENTRY, "server": "mcp-deep"}
        def post(entry, *_a, **_k):
            if entry["server"] == "mcp-raises":
                raise RuntimeError("something nobody listed")
            if entry["server"] == "mcp-deep":
                # What json.loads raises on a reply nested too deep for it. Raised
                # here rather than provoked, because the depth at which json.loads
                # raises depends on the Python build, and the guard's job is to catch
                # it whatever raises it.
                raise RecursionError("maximum recursion depth exceeded")
            return response({"tools": [{"name": "get_issue"}]})
        self.discovery.post = post
        results = self.discovery.reconcile_all([raising, good, deep])
        by_server = {result["server"]: result for result in results}
        self.assertEqual([r["server"] for r in results],
                         ["mcp-raises", "mcp-good", "mcp-deep"])
        self.assertEqual(by_server["mcp-good"]["status"], "ok")
        self.assertEqual([t["name"] for t in by_server["mcp-good"]["tools"]],
                         ["get_issue"])
        for server, kind in (("mcp-raises", "RuntimeError"),
                             ("mcp-deep", "RecursionError")):
            with self.subTest(server=server):
                self.assertNotIn("tools", by_server[server])
                self.assertIn(kind, by_server[server]["status"])
        report = "\n".join(self.discovery.format_report(results))
        self.assertIn("mcp-raises: NOT ENUMERATED", report)
        self.assertIn("mcp-deep: NOT ENUMERATED", report)
        self.assertIn("mcp-good: 1 tool exposed", report)

    def test_a_malformed_roster_entry_is_one_failed_server_and_is_not_dialled(self):
        # On main each of these either ended the round (the handler's own entry.get on
        # a non-object; surface.curate and publish on the field shapes) or read as an
        # ok server. Each reading is one result in roster order, named by its server
        # or by its 1-based position, with a reason and no tools.
        good = {**ENTRY, "server": "mcp-good"}
        def bad(**over):
            return {**ENTRY, "server": "mcp-bad", **over}
        shapes = [
            ("x", "roster entry 2", "is not an object"),
            (None, "roster entry 2", "is not an object"),
            (1, "roster entry 2", "is not an object"),
            ({**ENTRY, "server": ["x"]}, "roster entry 2", '"server" is not a string'),
            ({k: v for k, v in ENTRY.items() if k != "server"}, "roster entry 2",
             '"server" is not a string'),
            (bad(auth="x"), "mcp-bad", '"auth" is not an object'),
            (bad(tools={"get_me": "allow"}), "mcp-bad", '"tools" is not a list'),
            (bad(tools=None), "mcp-bad", '"tools" is not a list'),
            (bad(tools=["get_me"]), "mcp-bad", "is not an object"),
            (bad(tools=[{"tool": "get_me", "action": "allow"}, {"tool": "get_me"}]),
             "mcp-bad", 'no string "action"'),
            (bad(tools=[{"tool": ["x"], "action": "allow"}]), "mcp-bad",
             'no string "tool"'),
            (bad(tools=[{"tool": "get_me", "action": 1}]), "mcp-bad",
             'no string "action"'),
        ]
        for entry, name, reason in shapes:
            with self.subTest(entry=entry):
                dialled = []
                def post(entry, *_a, **_k):
                    dialled.append(entry["server"])
                    return response({"tools": [{"name": "get_issue"}]})
                self.discovery.post = post
                ok, failed = self.discovery.reconcile_all([good, entry])
                self.assertEqual(dialled, ["mcp-good"])
                self.assertEqual(ok["status"], "ok")
                self.assertEqual([t["name"] for t in ok["tools"]], ["get_issue"])
                self.assertEqual(failed["server"], name)
                self.assertIn(reason, failed["status"])
                self.assertNotIn("tools", failed)
                self.assertIn(f"{name}: NOT ENUMERATED",
                              "\n".join(self.discovery.format_report([ok, failed])))

    def test_a_roster_shaped_entry_passes_the_shape_check(self):
        # What api_tool.tool_roster sends, and what the readers take as no rules and
        # no descriptor: a stricter check would drop a real server.
        for entry in (ENTRY, {**ENTRY, "tools": []}, {**ENTRY, "auth": None},
                      {"server": "mcp-github"}):
            with self.subTest(entry=entry):
                self.assertIsNone(self.discovery.entry_fault(entry))

    def test_the_guards_handler_names_an_entry_it_cannot_read(self):
        # The shape check let through, the handler alone must still not raise on a
        # non-object entry: on main its own entry.get escaped the guard.
        good = {**ENTRY, "server": "mcp-good"}
        self.discovery.post = lambda *_a, **_k: response({"tools": []})
        self.discovery.entry_fault = lambda _entry: None
        failed, ok = self.discovery.reconcile_all(["x", good])
        self.assertEqual(failed["server"], "roster entry 1")
        self.assertIn("gateway failed reconciling it", failed["status"])
        self.assertEqual(ok["status"], "ok")

    def test_a_template_that_cannot_be_sent_is_refused_without_the_secret(self):
        # http.client's own refusal quotes the whole header value, token included, and
        # the status is pushed to the control plane and served from it.
        import tempfile
        secret = "ghp_" + "S" * 36
        opened = []
        for template in ("Bearer\n{secret}", "Bearer\r{secret}", "Bearer ✓{secret}",
                         "Bearer\x00{secret}", "Bearer\t{secret}"):
            with self.subTest(template=template), \
                    tempfile.TemporaryDirectory() as secrets:
                with open(f"{secrets}/mcp-github.json", "w", encoding="utf-8") as handle:
                    json.dump({"token": secret}, handle)
                discovery = load_discovery({"GATEWAY_SECRETS_DIR": secrets})
                entry = {**ENTRY, "auth": {"type": "header", "header": "Authorization",
                                           "template": template}}
                with mock.patch.object(discovery._OPENER, "open",
                                       lambda *a, **k: opened.append(a)), \
                        mock.patch("socket.getaddrinfo", _resolves_to("172.28.0.11")):
                    [result] = discovery.reconcile_all([entry])
                self.assertNotIn("tools", result)
                self.assertNotIn(secret, result["status"])
                self.assertNotIn("Bearer", result["status"])
                self.assertIn("cannot be sent", result["status"])
                self.assertIn(f"{secrets}/mcp-github.json", result["status"])
        self.assertEqual(opened, [])

    def test_an_empty_roster_says_so_rather_than_printing_nothing(self):
        # Silence is ambiguous: it reads the same as a broken reporter. The whole
        # value of this module is that a reader can tell the difference.
        self.assertIn("no enabled servers",
                      "\n".join(self.discovery.format_report([])))


#: A backslash, written so that no expected line below relies on a Python escape
#: meaning what the printer's does.
BS = chr(92)


class ReportPrintTests(unittest.TestCase):
    """The report on the gateway's stdout, where a server's own text lands: its error
    as a status, its tool names. Every assertion is a whole line, so a different
    escaping, or a cap, fails it rather than slipping past a substring."""

    def setUp(self):
        self.discovery = load_discovery()

    def _print(self, results: list[dict]) -> str:
        # Strict UTF-8, which is stricter than the container's surrogateescape stdout:
        # that one writes U+DC80 to U+DCFF as raw bytes and raises on the rest, so
        # anything this harness accepts, the gateway's stdout accepts too.
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="utf-8", errors="strict")
        with mock.patch("sys.stdout", out):
            for line in self.discovery.format_report(results):
                print(line)
        out.flush()
        return raw.getvalue().decode()

    def test_plain_text_prints_as_it_is_and_uncapped(self):
        # The cap is the outcome stream's, sized for its file; a status on the report
        # is shown whole. Fixed well above that cap's default of 512, so the pin holds
        # on code that never imported outcomes, as well as on code that does.
        status = "unreachable: " + "x" * 4096
        results = [{"server": "mcp-github", "status": "ok", "rules": 2, "exposed": 2,
                    "ruled_but_absent": ["create_pr"],
                    "exposed_but_unruled": ["merge_pull_request", "push"]},
                   {"server": "mcp-widgets", "status": status, "rules": 1}]
        self.assertEqual(self.discovery.format_report(results), [
            "tool-gateway: mcp-github: 2 tools exposed, 2 rules",
            "tool-gateway:   rules for tools the server does not expose (dead policy): "
            "create_pr",
            "tool-gateway:   tools with no rule (denied by default): "
            "merge_pull_request, push",
            f"tool-gateway: mcp-widgets: NOT ENUMERATED — {status}"])

    def test_a_servers_error_text_prints_escaped_and_cannot_fail_the_print(self):
        # A high surrogate, a low one outside surrogateescape's range, an ESC and a
        # newline: the first two would raise on the container's stdout, the last two
        # would rewrite the operator's terminal. The name is the roster's raw value,
        # which check_name's refusal keeps on a NOT ENUMERATED result.
        result = {"server": "bad" + chr(0xDC00),
                  "status": ("server returned an error: " + chr(0xD800) + chr(0xDD00)
                             + chr(0x1B) + "[2J" + "\nforged"),
                  "rules": 0}
        self.assertEqual(self._print([result]),
                         f"tool-gateway: bad{BS}udc00: NOT ENUMERATED — server returned "
                         f"an error: {BS}ud800{BS}udd00{BS}x1b[2J{BS}nforged\n")

    def test_a_servers_tool_names_print_escaped_on_both_lists(self):
        result = {"server": "mcp-github", "status": "ok", "rules": 2, "exposed": 2,
                  "ruled_but_absent": ["dead" + chr(0xD801), "gone\r"],
                  "exposed_but_unruled": ["new" + chr(0xDE00), "x" + chr(0x9B) + "y"]}
        self.assertEqual(self._print([result]),
                         "tool-gateway: mcp-github: 2 tools exposed, 2 rules\n"
                         "tool-gateway:   rules for tools the server does not expose "
                         f"(dead policy): dead{BS}ud801, gone{BS}r\n"
                         "tool-gateway:   tools with no rule (denied by default): "
                         f"new{BS}ude00, x{BS}x9by\n")

    def test_each_name_is_printed_on_its_own_so_a_non_string_one_still_prints(self):
        # Escaped per name, before the join: a join over a name that is not a string
        # raises, and the push after the report never happens.
        result = {"server": "mcp-github", "status": "ok", "rules": 0, "exposed": 1,
                  "ruled_but_absent": [], "exposed_but_unruled": [5]}
        self.assertEqual(self.discovery.format_report([result])[1],
                         "tool-gateway:   tools with no rule (denied by default): 5")

    def test_a_result_with_no_server_name_prints_none(self):
        result = {"server": None, "status": "a roster entry with no name", "rules": 0}
        self.assertEqual(self.discovery.format_report([result]),
                         ["tool-gateway: None: NOT ENUMERATED — a roster entry with "
                          "no name"])


class DigestTests(unittest.TestCase):
    """What counts as "the roster changed", which is what paces the whole loop."""

    def setUp(self):
        self.discovery = load_discovery()

    def test_a_flipped_rule_action_changes_the_digest(self):
        # The case a server-name digest would miss. `ask` becoming `deny` changes the
        # report without changing which servers are dialled — and if it did not
        # re-trigger, the operator's edit would appear to have done nothing until the
        # backstop tick.
        other = {**ENTRY, "tools": [{"tool": "get_issue", "action": "allow"},
                                    {"tool": "create_pr", "action": "deny"}]}
        self.assertNotEqual(self.discovery.roster_digest([ENTRY]),
                            self.discovery.roster_digest([other]))

    def test_an_auth_descriptor_edit_changes_the_digest(self):
        # It changes HOW a server is dialled, so the next report may differ even though
        # nothing about the tool rules moved.
        other = {**ENTRY, "auth": {"type": "none", "header": None, "template": None}}
        self.assertNotEqual(self.discovery.roster_digest([ENTRY]),
                            self.discovery.roster_digest([other]))

    def test_an_endpoint_edit_changes_the_digest(self):
        # Where a server is dialled, so a server re-pointed at its right path is asked
        # again at once rather than at the backstop.
        other = {**ENTRY, "endpoint": {"port": 8082, "path": "/v1/mcp"}}
        self.assertNotEqual(self.discovery.roster_digest([ENTRY]),
                            self.discovery.roster_digest([other]))

    def test_key_order_is_not_a_change(self):
        # JSON object order is not meaningful and the control plane is free to change
        # it. Without sorting, an unrelated backend edit would look like a roster
        # change forever and the loop would re-dial every server on every poll.
        reordered = {"tools": ENTRY["tools"], "auth": ENTRY["auth"],
                     "endpoint": ENTRY["endpoint"], "server": ENTRY["server"]}
        self.assertEqual(self.discovery.roster_digest([ENTRY]),
                         self.discovery.roster_digest([reordered]))


#: A dispatcher in miniature: one tool, a required `method` enum, nested schemas
#: under each keyword the digest recurses through.
_DISPATCHER = {
    "type": "object",
    "description": "Read a pull request.",
    "title": "pull_request_read",
    "properties": {
        "method": {"type": "string", "enum": ["get", "get_diff"],
                   "description": "Which read."},
        "owner": {"type": "string", "description": "Repository owner.",
                  "examples": ["octo"]},
        "labels": {"type": "array",
                   "items": {"type": "string", "enum": ["bug", "docs"],
                             "description": "A label."}},
        "target": {"anyOf": [{"type": "string", "enum": ["head", "base"],
                              "description": "A ref."},
                             {"$ref": "#/$defs/sha"}]},
    },
    "required": ["method", "owner"],
    "$defs": {"sha": {"type": "string", "enum": ["HEAD"], "$comment": "short"}},
}


class SchemaDigestTests(unittest.TestCase):
    """What moves a tool's schema digest, and what must not.

    Two failure directions. A digest that misses a structural change lets a plain
    `allow` on a dispatcher widen with nothing reported; one that moves on a rewording
    raises a change row for every upstream copy edit, and a row nobody believes is a
    row nobody reads."""

    def setUp(self):
        self.discovery = load_discovery()

    def _digest(self, schema) -> str:
        return self.discovery.schema_digest(schema)

    def _with(self, edit) -> dict:
        schema = json.loads(json.dumps(_DISPATCHER))
        edit(schema)
        return schema

    def assertMoves(self, edit):
        self.assertNotEqual(self._digest(_DISPATCHER), self._digest(self._with(edit)))

    def assertStays(self, edit):
        self.assertEqual(self._digest(_DISPATCHER), self._digest(self._with(edit)))

    def test_it_is_a_sha256_in_hex(self):
        # The shape `inventory._DIGEST_RE` keeps; anything else is dropped there.
        self.assertRegex(self._digest(_DISPATCHER), r"\A[0-9a-f]{64}\Z")

    def test_an_enum_gaining_a_value_moves_it(self):
        # THE case: a dispatcher's new method, which a plain `allow` takes on silently.
        self.assertMoves(lambda s: s["properties"]["method"]["enum"].append("merge"))

    def test_a_changed_type_moves_it(self):
        self.assertMoves(lambda s: s["properties"]["owner"].update(type="integer"))

    def test_a_field_becoming_required_moves_it(self):
        self.assertMoves(lambda s: s["required"].append("labels"))

    def test_an_enum_value_added_in_a_nested_schema_moves_it(self):
        for where, edit in (
                ("items", lambda s: s["properties"]["labels"]["items"]["enum"]
                 .append("security")),
                ("anyOf", lambda s: s["properties"]["target"]["anyOf"][0]["enum"]
                 .append("merge")),
                ("$defs", lambda s: s["$defs"]["sha"]["enum"].append("ORIG_HEAD"))):
            with self.subTest(where=where):
                self.assertMoves(edit)

    def test_an_x_keyword_is_structure(self):
        # `x-mcp-header` routes an argument somewhere else entirely. An unknown keyword
        # is kept whole, prose-named contents included, since nothing here knows what
        # it means: erring toward drift, never toward silence.
        self.assertMoves(lambda s: s["properties"]["owner"].update(
            {"x-mcp-header": "X-Owner"}))
        with_x = self._with(lambda s: s.update({"x-meta": {"description": "a"}}))
        reworded = self._with(lambda s: s.update({"x-meta": {"description": "b"}}))
        self.assertNotEqual(self._digest(with_x), self._digest(reworded))

    def test_a_default_change_moves_it(self):
        # A default is what the server does when the agent says nothing, so it is
        # what the call does.
        self.assertMoves(lambda s: s["properties"]["method"].update(default="get_diff"))
        before = self._with(lambda s: s["properties"]["method"].update(default="get"))
        after = self._with(lambda s: s["properties"]["method"].update(default="get_diff"))
        self.assertNotEqual(self._digest(before), self._digest(after))

    def test_a_description_key_inside_a_const_or_default_is_data(self):
        # Object-valued data that happens to hold a `description` key. Stripping it
        # there would hide a change to what the call sends.
        for keyword in ("const", "default"):
            with self.subTest(keyword=keyword):
                before = self._with(lambda s, k=keyword: s["properties"].update(
                    body={"type": "object", k: {"description": "draft"}}))
                after = self._with(lambda s, k=keyword: s["properties"].update(
                    body={"type": "object", k: {"description": "ready"}}))
                self.assertNotEqual(self._digest(before), self._digest(after))

    def test_the_dependency_maps_keep_their_names(self):
        # `dependentRequired` and draft-07 `dependencies` key on a property NAME, which
        # may well be `description`; the subschema form still loses its prose.
        for keyword in ("dependentRequired", "dependencies"):
            with self.subTest(keyword=keyword):
                empty = self._with(lambda s, k=keyword: s.update({k: {}}))
                named = self._with(lambda s, k=keyword: s.update(
                    {k: {"description": ["title"]}}))
                self.assertNotEqual(self._digest(empty), self._digest(named))
        with_schema = self._with(lambda s: s.update(
            {"dependencies": {"owner": {"description": "a", "required": ["labels"]}}}))
        reworded = self._with(lambda s: s.update(
            {"dependencies": {"owner": {"description": "b", "required": ["labels"]}}}))
        self.assertEqual(self._digest(with_schema), self._digest(reworded))

    def test_rewording_any_prose_does_not_move_it(self):
        for where, edit in (
                ("top", lambda s: s.update(description="Fetch a PR.", title="read")),
                ("property", lambda s: s["properties"]["method"].update(
                    description="The operation.")),
                ("examples", lambda s: s["properties"]["owner"].update(
                    examples=["someone"])),
                ("items", lambda s: s["properties"]["labels"]["items"].update(
                    description="Label name.")),
                ("anyOf", lambda s: s["properties"]["target"]["anyOf"][0].update(
                    description="Ref name.")),
                ("$defs", lambda s: s["$defs"]["sha"].update({"$comment": "long"}))):
            with self.subTest(where=where):
                self.assertStays(edit)

    def test_order_does_not_move_it(self):
        reordered = {key: _DISPATCHER[key] for key in reversed(list(_DISPATCHER))}
        self.assertEqual(self._digest(_DISPATCHER), self._digest(reordered))
        self.assertStays(lambda s: s["required"].reverse())
        self.assertStays(lambda s: s["properties"]["method"]["enum"].reverse())
        typed = self._with(lambda s: s["properties"]["owner"].update(
            type=["string", "null"]))
        retyped = self._with(lambda s: s["properties"]["owner"].update(
            type=["null", "string"]))
        self.assertEqual(self._digest(typed), self._digest(retyped))

    def test_prose_names_in_name_and_data_positions_are_kept(self):
        # `description` and `title` are prose only as KEYWORDS. As a property, a
        # `$defs` or a `patternProperties` name they are arguments, and as an enum or
        # `const` value they are what the call sends.
        for where, edit in (
                ("properties", lambda s: s["properties"].update(
                    description={"type": "string"})),
                ("$defs", lambda s: s["$defs"].update(title={"type": "string"})),
                ("patternProperties", lambda s: s.update(
                    patternProperties={"description": {"type": "string"}})),
                ("enum", lambda s: s["properties"]["method"]["enum"].append("title")),
                ("const", lambda s: s["properties"]["owner"].update(
                    const="description"))):
            with self.subTest(where=where):
                self.assertMoves(edit)
        named = self._with(lambda s: s["properties"].update(
            description={"type": "string", "description": "a"}))
        reworded = self._with(lambda s: s["properties"].update(
            description={"type": "string", "description": "b"}))
        self.assertEqual(self._digest(named), self._digest(reworded))


class DeepSchemaPushTests(unittest.TestCase):
    """One server's schema must not cost every other server its audit rows. A schema
    `json` parses can be nested past what a recursive walk or `json.dumps` will go;
    raised, that ended the push, and with it the record of every other server's move.
    Nested relative to the recursion limit, so no particular threshold is assumed."""

    def setUp(self):
        self.discovery = load_discovery()

    @staticmethod
    def _deep(levels: int = 0) -> dict:
        schema: dict = {"type": "string"}
        for _ in range(levels or sys.getrecursionlimit() * 2):
            schema = {"type": "object", "properties": {"x": schema}}
        return schema

    def _pushed(self, results) -> dict:
        sent = []

        @contextlib.contextmanager
        def urlopen(request, *_args, **_kwargs):
            sent.append(json.loads(request.data))
            yield io.BytesIO(b'{"ok": true}')

        with mock.patch.object(self.discovery.CONTROL_OPENER, "open", urlopen):
            self.assertEqual(self.discovery.push_inventory(results), "")
        return sent[0]

    @staticmethod
    def _result(server, schema) -> dict:
        return {"server": server, "status": "ok",
                "tools": [{"name": "pull_request_read", "annotations": {},
                           "inputSchema": schema}]}

    def test_a_schema_too_deep_to_encode_gets_the_fixed_digest(self):
        # The depth `json.dumps` gives up at is the interpreter's, so it is found
        # rather than assumed.
        levels = sys.getrecursionlimit()
        while True:
            schema = self._deep(levels)
            try:
                json.dumps(schema)
            except RecursionError:
                break
            if levels >= 1 << 17:
                self.skipTest(f"json.dumps encoded {levels} levels; nothing to test")
            levels *= 2
        self.assertEqual(self.discovery.schema_digest(schema),
                         self.discovery.UNDIGESTIBLE)
        self.assertRegex(self.discovery.UNDIGESTIBLE, r"\A[0-9a-f]{64}\Z")

    def test_a_schema_too_deep_to_walk_is_still_hashed_whole(self):
        # Between what `_structure` can walk and what `json.dumps` can encode, a deep
        # schema is hashed with its prose, so a widening inside it still moves the
        # digest. The recursion limit is lowered to just above this frame, which
        # bounds the Python walk and not the C encoder, so the band exists whatever
        # the interpreter's defaults.
        depth, here = 200, 0
        frame = sys._getframe()
        while frame is not None:
            here, frame = here + 1, frame.f_back

        def deep(values):
            schema: dict = {"type": "string", "enum": values}
            for _ in range(depth):
                schema = {"type": "object", "properties": {"x": schema}}
            return schema

        before, after = deep(["get"]), deep(["get", "merge"])
        limit = sys.getrecursionlimit()
        sys.setrecursionlimit(here + depth // 2)
        try:
            with self.assertRaises(RecursionError):
                self.discovery._structure(before)
            json.dumps(before, sort_keys=True)
            digests = [self.discovery.schema_digest(s) for s in (before, after)]
        finally:
            sys.setrecursionlimit(limit)
        self.assertNotIn(self.discovery.UNDIGESTIBLE, digests)
        self.assertNotEqual(digests[0], digests[1])

    def test_a_deep_schema_on_one_server_does_not_silence_another(self):
        normal = {"type": "object", "properties": {"method": {"enum": ["get"]}}}
        grown = {"type": "object", "properties": {"method": {"enum": ["get", "merge"]}}}
        inv = load_inventory()
        inv.record(self._pushed([self._result("mcp-hostile", {"type": "object"}),
                                 self._result("mcp-github", normal)]))
        _, moved = inv.record(self._pushed([self._result("mcp-hostile", self._deep()),
                                            self._result("mcp-github", grown)]))
        # Both moves are reported: the normal server's, and the deep one going into the
        # undigestible state, which errs toward drift rather than silence.
        self.assertEqual(sorted(moved), [
            ("mcp-github", "mcp-github changed the arguments of pull_request_read"),
            ("mcp-hostile", "mcp-hostile changed the arguments of pull_request_read")])
        _, moved = inv.record(self._pushed([self._result("mcp-hostile", self._deep()),
                                            self._result("mcp-github", grown)]))
        self.assertEqual(moved, [])


class PollTests(unittest.TestCase):

    def test_an_unreachable_control_plane_is_reported_and_not_raised(self):
        # The gateway must come up and stay up whether or not the authority answers —
        # the reasoning compose states for not gating on service_healthy. A diagnostic
        # thread that dies on a restart of the control plane would be worse than none,
        # because it would stay dead after the control plane came back.
        discovery = load_discovery(
            {"GATEWAY_CONTROL_URL": "http://127.0.0.1:1",
             "GATEWAY_DISCOVERY_TIMEOUT": "0.2"})
        roster, failure = discovery.poll()
        self.assertIsNone(roster)
        self.assertIn("roster unavailable", failure)

    def test_polling_the_roster_dials_no_server(self):
        # The split only pays if the cheap call stays cheap. If poll() ever enumerated,
        # the ten-second cadence would land on every container holding a credential,
        # which is the cost the two rates exist to avoid.
        discovery = load_discovery()
        def boom(*_a, **_k):
            raise AssertionError("poll() dialled a server")
        discovery.list_tools = boom
        discovery.fetch_roster = lambda: [dict(ENTRY)]
        roster, failure = discovery.poll()
        self.assertEqual(failure, "")
        self.assertEqual(len(roster), 1)

    def test_a_control_plane_answering_badly_is_reported_and_not_raised(self):
        # Escaped, these reached the reconcile loop's guard: "reconcile failed" every
        # tick, and the flip into failure never announced as one.
        for name, (fault, detail) in CONTROL_FAULTS.items():
            with self.subTest(name):
                discovery = load_discovery()
                with control_plane_answering(discovery, **fault):
                    roster, failure = discovery.poll()
                self.assertIsNone(roster)
                self.assertEqual(failure, f"tool-gateway: roster unavailable from "
                                          f"{discovery.CONTROL_URL} — {detail}")

    def test_a_roster_that_is_not_a_list_is_reported_and_not_raised(self):
        # A parsed body that is not a list is an outage with a reason, never a
        # roster. The float is there so a check listing bad types cannot pass.
        for reply, kind in ((b"null", "NoneType"), (b"{}", "dict"),
                            (b'"x"', "str"), (b"1", "int"), (b"1.5", "float")):
            with self.subTest(reply):
                discovery = load_discovery()
                with control_plane_answering(discovery, reply=reply):
                    roster, failure = discovery.poll()
                self.assertIsNone(roster)
                self.assertEqual(failure, f"tool-gateway: roster unavailable from "
                                          f"{discovery.CONTROL_URL} — a {kind} where a "
                                          f"list was expected")

    def test_an_empty_roster_is_an_answer_and_not_an_outage(self):
        # No servers enabled is a real roster: the check refuses a shape, not a size.
        discovery = load_discovery()
        with control_plane_answering(discovery, reply=b"[]"):
            self.assertEqual(discovery.poll(), ([], ""))

    def test_a_bug_in_fetching_the_roster_still_raises(self):
        # The catch names what the control plane can do wrong, so a bug here reaches
        # the loop guard under its own class rather than reading as an outage.
        discovery = load_discovery()

        def fetch_roster():
            raise TypeError("a bug")
        discovery.fetch_roster = fetch_roster
        with self.assertRaises(TypeError):
            discovery.poll()


#: One server's round, as ``push_inventory`` is handed it.
RESULTS = [{"server": "mcp-github", "status": "ok", "tools": []}]


class PushInventoryReplyTests(unittest.TestCase):
    """``push_inventory`` returns "" or a reason, whatever the control plane answers."""

    def test_a_control_plane_answering_badly_is_a_reason(self):
        for name, (fault, detail) in CONTROL_FAULTS.items():
            with self.subTest(name):
                discovery = load_discovery()
                with control_plane_answering(discovery, **fault):
                    failure = discovery.push_inventory(RESULTS)
                self.assertEqual(failure, f"tool-gateway: inventory not accepted by "
                                          f"{discovery.CONTROL_URL} — {detail}")

    def test_a_reply_that_is_not_an_object_is_a_reason(self):
        for reply, kind in ((b"[]", "list"), (b'"ok"', "str"), (b"null", "NoneType")):
            with self.subTest(reply):
                discovery = load_discovery()
                with control_plane_answering(discovery, reply=reply):
                    failure = discovery.push_inventory(RESULTS)
                self.assertEqual(failure, f"tool-gateway: inventory not accepted by "
                                          f"{discovery.CONTROL_URL} — a {kind} where an "
                                          f"object was expected")

    def test_an_accepted_push_is_no_reason(self):
        discovery = load_discovery()
        with control_plane_answering(discovery, reply=b'{"ok": true}'):
            self.assertEqual(discovery.push_inventory(RESULTS), "")

    def test_a_refused_push_is_the_refusal(self):
        discovery = load_discovery()
        with control_plane_answering(discovery, reply=b'{"ok": false, "detail": "x"}'):
            self.assertEqual(discovery.push_inventory(RESULTS),
                             "tool-gateway: inventory refused — x")

    def _pushed_to(self, code: int, phrase: str, body) -> tuple[str, str]:
        """What a push answered with an error status returns, and the control plane's
        URL. ``body`` is the reply's bytes, or what reading them raises."""
        discovery = load_discovery()
        fp = io.BytesIO(body if isinstance(body, bytes) else b"")
        if not isinstance(body, bytes):
            fp = mock.Mock(wraps=fp, read=mock.Mock(side_effect=body))
        error = urllib.error.HTTPError(
            f"{discovery.CONTROL_URL}/tool/inventory", code, phrase, {}, fp)
        self.addCleanup(error.close)
        with control_plane_answering(discovery, on_open=error):
            return discovery.push_inventory(RESULTS), discovery.CONTROL_URL

    def test_an_error_status_with_a_detail_is_the_refusal(self):
        # The second is the body cap's shape, which carries no `ok`.
        for code, phrase, body in (
                (400, "Bad Request", b'{"ok": false, "detail": "x"}'),
                (413, "Content Too Large", b'{"detail": "x"}')):
            with self.subTest(code):
                failure, _ = self._pushed_to(code, phrase, body)
                self.assertEqual(failure, "tool-gateway: inventory refused — x")

    def test_an_error_status_without_a_readable_detail_names_the_status(self):
        for name, body in {
                "empty": b"",
                "plain text": b"Internal Server Error",
                "array": b'["detail"]',
                "no detail": b'{"ok": false}',
                "empty detail": b'{"ok": false, "detail": ""}',
                "claims ok": b'{"ok": true}',
                "too deep": TOO_DEEP,
                "reset while reading": ConnectionResetError("reset"),
                "cut short": http.client.IncompleteRead(b"par", 10)}.items():
            with self.subTest(name):
                failure, url = self._pushed_to(500, "Internal Server Error", body)
                self.assertEqual(failure, f"tool-gateway: inventory not accepted by {url} "
                                          f"— HTTP Error 500: Internal Server Error")

    def test_an_empty_reply_is_a_refusal_with_no_reason(self):
        # An empty body reads as `{}`, not as a body that will not parse.
        discovery = load_discovery()
        with control_plane_answering(discovery, reply=b""):
            self.assertEqual(discovery.push_inventory(RESULTS),
                             "tool-gateway: inventory refused — no reason given")

    def test_a_bug_in_pushing_still_raises(self):
        discovery = load_discovery()
        with control_plane_answering(discovery, on_open=TypeError("a bug")), \
                self.assertRaises(TypeError):
            discovery.push_inventory(RESULTS)


class ControlPlaneReadTests(unittest.TestCase):
    """What ``poll`` and ``push_inventory`` read of a control plane's reply, and what they
    leave open, against the real opener over loopback."""

    CAP = 64

    def _answered(self, reply: bytes, status: int = 200):
        """The module, its control plane answering ``status`` with ``reply``."""
        port, _ = answering_on_loopback(self, reply, status)
        discovery = load_discovery({"GATEWAY_CONTROL_URL": f"http://127.0.0.1:{port}"})
        patcher = mock.patch.object(discovery, "CONTROL_REPLY_MAX", self.CAP)
        patcher.start()
        self.addCleanup(patcher.stop)
        return discovery

    def _refusal(self, discovery, call):
        """What ``call()`` returned, and the HTTPError its dial raised, held here so that
        garbage collection cannot be what closed it."""
        raised = []
        dial = discovery.CONTROL_OPENER.open

        def opened(*args, **kwargs):
            try:
                return dial(*args, **kwargs)
            except urllib.error.HTTPError as exc:
                self.addCleanup(exc.close)
                raised.append(exc)
                raise
        with mock.patch.object(discovery.CONTROL_OPENER, "open", opened):
            result = call()
        self.assertEqual(len(raised), 1)
        return result, raised[0]

    def test_poll_closes_a_refusal(self):
        discovery = self._answered(b"Internal Server Error", 500)
        result, error = self._refusal(discovery, discovery.poll)
        self.assertEqual(result, (None, f"tool-gateway: roster unavailable from "
                                        f"{discovery.CONTROL_URL} — HTTP Error 500: "
                                        f"Internal Server Error"))
        self.assertTrue(error.closed)

    def test_push_inventory_closes_a_refusal(self):
        for body in (b'{"detail": "x"}', b"Internal Server Error"):
            with self.subTest(body):
                discovery = self._answered(body, 500)
                failure, error = self._refusal(
                    discovery, lambda d=discovery: d.push_inventory(RESULTS))
                self.assertIn("tool-gateway: inventory ", failure)
                self.assertTrue(error.closed)

    def test_poll_reads_a_roster_to_the_cap_and_no_further(self):
        # Valid JSON at both sizes, so only its size can refuse it.
        self.assertEqual(self._answered(b"[]".ljust(self.CAP)).poll(), ([], ""))
        discovery = self._answered(b"[]".ljust(self.CAP + 1))
        self.assertEqual(discovery.poll(), (
            None, f"tool-gateway: roster unavailable from {discovery.CONTROL_URL} — the "
                  f"reply passed {self.CAP} bytes and was not read further"))

    def test_push_inventory_reads_an_answer_to_the_cap_and_no_further(self):
        body = b'{"ok": true}'
        self.assertEqual(
            self._answered(body.ljust(self.CAP)).push_inventory(RESULTS), "")
        discovery = self._answered(body.ljust(self.CAP + 1))
        self.assertEqual(
            discovery.push_inventory(RESULTS),
            f"tool-gateway: inventory not accepted by {discovery.CONTROL_URL} — the reply "
            f"passed {self.CAP} bytes and was not read further")

    def test_push_inventory_reads_a_refusal_to_the_cap_and_no_further(self):
        body = b'{"detail": "x"}'
        self.assertEqual(
            self._answered(body.ljust(self.CAP), 400).push_inventory(RESULTS),
            "tool-gateway: inventory refused — x")
        discovery = self._answered(body.ljust(self.CAP + 1), 400)
        self.assertEqual(
            discovery.push_inventory(RESULTS),
            f"tool-gateway: inventory not accepted by {discovery.CONTROL_URL} — HTTP "
            f"Error 400: Bad Request")

    def test_a_reply_past_the_cap_is_not_read_whole(self):
        discovery = load_discovery()
        stream = io.BytesIO(b" " * (self.CAP * 10))
        stream.length = self.CAP * 10  # past the cap, rather than short of its length
        with mock.patch.object(discovery, "CONTROL_REPLY_MAX", self.CAP), \
                self.assertRaises(ValueError):
            discovery.read_control_reply(stream)
        self.assertEqual(stream.tell(), self.CAP + 1)

    def test_a_reply_short_of_its_length_is_refused(self):
        discovery = load_discovery()
        stream = io.BytesIO(b"{}")
        stream.length = 10
        with self.assertRaises(http.client.IncompleteRead) as caught:
            discovery.read_control_reply(stream)
        self.assertEqual((caught.exception.partial, caught.exception.expected), (b"{}", 8))

    def test_a_roster_at_the_default_cap_holds_twenty_thousand_rules(self):
        rule = {"tool": "x" * 128, "action": "allow"}
        roster = json.dumps([{**ENTRY, "tools": [rule] * 20_000}]).encode()
        discovery = load_discovery()
        self.assertEqual(discovery.CONTROL_REPLY_MAX, 4 << 20)
        self.assertEqual(discovery.read_control_reply(io.BytesIO(roster)), roster)

    def _silent(self):
        """The module, its control plane taking a request and saying nothing, then closing
        well after the module's timeout: a dial with none fails its test on the close
        rather than hanging it."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        done = threading.Event()

        def serve():
            with contextlib.suppress(OSError):
                conn, _ = listener.accept()
                with conn:
                    conn.recv(65536)
                    done.wait(2)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(done.set)
        return load_discovery({
            "GATEWAY_CONTROL_URL": f"http://127.0.0.1:{listener.getsockname()[1]}",
            "GATEWAY_DISCOVERY_TIMEOUT": "0.3"})

    def test_poll_gives_up_on_a_silent_control_plane(self):
        discovery = self._silent()
        self.assertEqual(discovery.poll(), (
            None, f"tool-gateway: roster unavailable from {discovery.CONTROL_URL} — "
                  f"timed out"))

    def test_push_inventory_gives_up_on_a_silent_control_plane(self):
        discovery = self._silent()
        self.assertEqual(
            discovery.push_inventory(RESULTS),
            f"tool-gateway: inventory not accepted by {discovery.CONTROL_URL} — timed out")


class ControlPlaneProxyTests(unittest.TestCase):
    """The roster pull and the inventory push reach the control plane directly, whatever
    proxy the container inherited."""

    def _dialled(self, reply: bytes, call):
        """What ``call(discovery)`` returned, and the request the control plane got,
        after checking that the proxy got none."""
        proxy_port, proxy_seen = answering_on_loopback(self, reply)
        control_port, control_seen = answering_on_loopback(self, reply)
        with inherited_proxy(proxy_port):
            result = call(load_discovery(
                {"GATEWAY_CONTROL_URL": f"http://127.0.0.1:{control_port}"}))
        self.assertEqual(proxy_seen, [])
        return result, control_seen

    def test_fetch_roster_ignores_proxy_environment(self):
        roster, seen = self._dialled(json.dumps([ENTRY]).encode(),
                                     lambda discovery: discovery.fetch_roster())
        self.assertEqual(seen, ["GET /tool/roster HTTP/1.1"])
        self.assertEqual(roster, [ENTRY])

    def test_push_inventory_ignores_proxy_environment(self):
        failure, seen = self._dialled(b'{"ok": true}',
                                      lambda discovery: discovery.push_inventory(RESULTS))
        self.assertEqual(seen, ["POST /tool/inventory HTTP/1.1"])
        self.assertEqual(failure, "")


class EndSessionTests(unittest.TestCase):
    """``end_session`` sends a DELETE through the real ``_dial`` with every check a
    POST makes."""

    def _listen(self, handler):
        server = http.server.HTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def _load(self):
        discovery = load_discovery({"GATEWAY_MCP_NET": "127.0.0.0/8"})
        self.secrets_read = 0

        def read_secret(_server):
            self.secrets_read += 1
            return "the-token"

        discovery.read_secret = read_secret
        return discovery

    def test_end_session_sends_delete_with_no_body_and_reads_secret_once(self):
        seen = []

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_DELETE(self):
                seen.append({
                    "path": self.path,
                    "host": self.headers.get("Host"),
                    "auth": self.headers.get("Authorization"),
                    "session": self.headers.get("Mcp-Session-Id"),
                    "version": self.headers.get("MCP-Protocol-Version"),
                    "content_length": self.headers.get("Content-Length"),
                    "body": (self.rfile.read(int(self.headers["Content-Length"]))
                             if self.headers.get("Content-Length") else b""),
                })
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        port = self._listen(Answer)
        discovery = self._load()
        entry = {**ENTRY, "endpoint": {"port": port, "path": "/mcp"}}
        with mock.patch("socket.getaddrinfo", _resolves_to("127.0.0.1")):
            discovery.end_session(
                entry, {"Mcp-Session-Id": "sid-1",
                        "MCP-Protocol-Version": "2025-06-18"})
        [req] = seen
        self.assertEqual(req["path"], "/mcp")
        self.assertEqual(req["host"], f"mcp-github:{port}")
        self.assertEqual(req["auth"], "Bearer the-token")
        self.assertEqual(req["session"], "sid-1")
        self.assertEqual(req["version"], "2025-06-18")
        self.assertIsNone(req["content_length"])
        self.assertEqual(req["body"], b"")
        self.assertEqual(self.secrets_read, 1)

    def test_post_reads_secret_once_per_normal_dial(self):
        class Answer(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = sse({"tools": []}).encode()
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        port = self._listen(Answer)
        discovery = self._load()
        entry = {**ENTRY, "endpoint": {"port": port, "path": "/mcp"}}
        with mock.patch("socket.getaddrinfo", _resolves_to("127.0.0.1")):
            discovery.post(entry, {"jsonrpc": "2.0", "method": "tools/list"})
        self.assertEqual(self.secrets_read, 1)

    def test_end_session_dials_nothing_and_reads_no_secret_off_mcp_net(self):
        discovery = self._load()
        with mock.patch("socket.getaddrinfo", _resolves_to("192.0.2.9")), \
                self.assertRaises(discovery.DiscoveryError) as caught:
            discovery.end_session(ENTRY, {"Mcp-Session-Id": "sid-1"})
        self.assertIn("mcp-net", str(caught.exception))
        self.assertEqual(self.secrets_read, 0)

    def test_end_session_refuses_redirects_and_keeps_the_credential(self):
        sink_seen = []

        class Sink(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                sink_seen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()

            do_DELETE = do_GET

            def log_message(self, *_args):
                pass

        sink = self._listen(Sink)
        discovery = self._load()
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                class Redirect(http.server.BaseHTTPRequestHandler):
                    def do_DELETE(self):
                        self.send_response(code)
                        self.send_header("Location", f"http://127.0.0.1:{sink}/other")
                        self.send_header("Content-Length", "0")
                        self.end_headers()

                    def log_message(self, *_args):
                        pass

                port = self._listen(Redirect)
                entry = {**ENTRY, "endpoint": {"port": port, "path": "/mcp"}}
                with mock.patch("socket.getaddrinfo", _resolves_to("127.0.0.1")), \
                        self.assertRaises(discovery.DiscoveryError) as caught:
                    discovery.end_session(entry, {"Mcp-Session-Id": "sid-1"})
                self.assertEqual(caught.exception.status, code)
                self.assertIn("not followed", str(caught.exception))
        self.assertEqual(sink_seen, [])

    def test_end_session_ignores_proxy_environment(self):
        proxy_port, proxy_seen = answering_on_loopback(self, b"")
        target_port, target_seen = answering_on_loopback(self, b"")
        entry = {**ENTRY, "endpoint": {"port": target_port, "path": "/mcp"}}
        with inherited_proxy(proxy_port), \
                mock.patch("socket.getaddrinfo", _resolves_to("127.0.0.1")):
            self._load().end_session(entry, {"Mcp-Session-Id": "sid-1"})
        self.assertEqual(proxy_seen, [])
        self.assertEqual(target_seen, ["DELETE /mcp HTTP/1.1"])

    def test_end_session_redacts_escaped_and_long_session_id_in_errors(self):
        # Backslash, single/double quotes, and >60 chars: repr and slicing in _dial
        # would break a post-format string replacement.
        sid = "sid-a\\b'c\"d-" + "z" * 60
        sid_hash = self._hash(sid)
        for label, status, reason, headers in (
                ("500-reason", 500, f"bad {sid} here", ()),
                ("302-location", 302, "Found",
                 [("Location", f"http://127.0.0.1:9/{'p' * 20}/{sid}/{'q' * 20}")])):
            with self.subTest(label):
                class Answer(http.server.BaseHTTPRequestHandler):
                    def do_DELETE(self):
                        self.send_response(status, reason)
                        for name, value in headers:
                            self.send_header(name, value)
                        self.send_header("Content-Length", "0")
                        self.end_headers()

                    def log_message(self, *_args):
                        pass

                port = self._listen(Answer)
                discovery = self._load()
                entry = {**ENTRY, "endpoint": {"port": port, "path": "/mcp"}}
                with mock.patch("socket.getaddrinfo", _resolves_to("127.0.0.1")), \
                        self.assertRaises(discovery.DiscoveryError) as caught:
                    discovery.end_session(entry, {"Mcp-Session-Id": sid})
                message = str(caught.exception)
                self.assertIn(sid_hash, message)
                self.assertNotIn("sid-a", message)
                self.assertNotIn("z" * 10, message)
                if status == 302:  # 60 characters of the quote, the hash counted
                    self.assertTrue(message.endswith(f"/{sid_hash}/{'q' * 6}"), message)

    def test_an_error_reply_naming_another_session_shows_the_sent_ones_hash(self):
        class Answer(http.server.BaseHTTPRequestHandler):
            def do_DELETE(self):
                self.send_response(500, "no sid-sent")
                self.send_header("Mcp-Session-Id", "sid-other")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        port = self._listen(Answer)
        discovery = self._load()
        entry = {**ENTRY, "endpoint": {"port": port, "path": "/mcp"}}
        with mock.patch("socket.getaddrinfo", _resolves_to("127.0.0.1")), \
                self.assertRaises(discovery.DiscoveryError) as caught:
            discovery.end_session(entry, {"Mcp-Session-Id": "sid-sent"})
        self.assertEqual(
            str(caught.exception),
            f"HTTP 500 from {entry['server']} — 'no {self._hash('sid-sent')}'")

    def test_redact_session_replaces_the_id_as_sent_and_as_json_escapes_it(self):
        redact = self._load()._redact_session
        sid = "sid-a\\b\"c"
        digest = self._hash(sid)
        self.assertEqual(redact(f"no {sid}, no {sid}", sid, 200),
                         f"no {digest}, no {digest}")
        self.assertEqual(redact(f"no {sid}, no {sid}", sid, 8), f"no {digest[:5]}")
        self.assertEqual(redact(json.dumps({"id": sid}), sid, 200),
                         f'{{"id": "{digest}"}}')
        # Replaced once, though the hash of this id holds the id.
        self.assertIn("a", self._hash("a"))
        self.assertEqual(redact("<a>", "a", 200), f"<{self._hash('a')}>")
        for none in (None, ""):
            self.assertEqual(redact("unknown session", none, 200), "unknown session")
            self.assertEqual(redact("unknown session", none, 7), "unknown")

    @staticmethod
    def _hash(sid: str) -> str:
        return hashlib.sha256(sid.encode()).hexdigest()[:12]


class CredentialExpiryDiscoveryTests(unittest.TestCase):
    """``credential_expiry``, enumeration unchanged when expired, and push payload."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.secrets = pathlib.Path(tmp.name)
        self.discovery = load_discovery()
        self.discovery.SECRETS_DIR = str(self.secrets)

    def test_credential_expiry_cases_never_raise(self):
        # Absent -> (None, False).
        self.assertEqual(self.discovery.credential_expiry("mcp-acme"), (None, False))
        # Valid UTC -> (epoch, False).
        (self.secrets / "mcp-acme.expiry").write_text(
            json.dumps({"expires_at": "2099-01-01T00:00:00Z"}))
        epoch, unusable = self.discovery.credential_expiry("mcp-acme")
        self.assertFalse(unusable)
        self.assertEqual(epoch, 4070908800.0)
        # Unusable shapes -> (None, True).
        for bad in (
            "not json",
            "[]",
            "{}",
            json.dumps({"expires_at": 12345}),
            json.dumps({"expires_at": "2099-01-01T00:00:00"}),  # naive
            json.dumps({"expires_at": "2099-01-01 00:00:00+00:00"}),  # space, not T
            json.dumps({"expires_at": "2099-13-01T00:00:00Z"}),  # bad month
        ):
            with self.subTest(bad=bad):
                (self.secrets / "mcp-acme.expiry").write_text(bad)
                self.assertEqual(self.discovery.credential_expiry("mcp-acme"),
                                 (None, True))
        # Bad server name -> (None, True), never raises.
        self.assertEqual(self.discovery.credential_expiry("../etc"), (None, True))
        # Unreadable file (directory) -> (None, True).
        dir_rec = self.secrets / "mcp-dir.expiry"
        dir_rec.mkdir()
        self.assertEqual(self.discovery.credential_expiry("mcp-dir"), (None, True))

    def test_expired_server_still_enumerates_ok(self):
        (self.secrets / "mcp-acme.expiry").write_text(
            json.dumps({"expires_at": "2020-01-01T00:00:00Z"}))
        entry = {"server": "mcp-acme", "auth": {"type": "none"},
                 "endpoint": {"port": 8082, "path": "/mcp"}, "tools": []}
        with mock.patch.object(
                self.discovery, "list_tools",
                return_value=([{"name": "get_item", "description": "",
                                "inputSchema": {"type": "object"},
                                "annotations": {"readOnlyHint": True}}],
                              {"entries": 0, "dropped": 0})):
            res = self.discovery.reconcile(entry)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["exposed"], 1)
        lines = self.discovery.format_report([res])
        self.assertNotIn("NOT ENUMERATED", "\n".join(lines))

    def test_push_inventory_carries_credential_per_case(self):
        (self.secrets / "mcp-valid.expiry").write_text(
            json.dumps({"expires_at": "2099-01-01T00:00:00Z"}))
        (self.secrets / "mcp-bad.expiry").write_text("garbage")
        sent = {}

        def fake_open(req, timeout=None):
            sent.update(json.loads(req.data.decode()))
            return io.BytesIO(b'{"ok": true}')

        with mock.patch.object(self.discovery.CONTROL_OPENER, "open", fake_open):
            err = self.discovery.push_inventory([
                {"server": "mcp-valid", "status": "ok", "tools": []},
                {"server": "mcp-none", "status": "ok", "tools": []},
                {"server": "mcp-bad", "status": "unreachable"},
            ])
        self.assertEqual(err, "")
        self.assertEqual(sent["servers"]["mcp-valid"]["credential"],
                         {"expires_at": 4070908800.0, "unusable": False})
        self.assertEqual(sent["servers"]["mcp-none"]["credential"],
                         {"expires_at": None, "unusable": False})
        self.assertEqual(sent["servers"]["mcp-bad"]["credential"],
                         {"expires_at": None, "unusable": True})


class PushInventoryBoundTests(unittest.TestCase):
    """The gateway bounds each server's share of the inventory push before sending,
    so one server's tool list, long name, or annotation cannot cost the others."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.secrets = pathlib.Path(self.tmpdir.name)
        self.discovery = load_discovery({"GATEWAY_SECRETS_DIR": str(self.secrets)})
        self.inv = load_inventory()

    def _push(self, results: list[dict]) -> bytes:
        pushed = []

        def fake_open(req, timeout=None):
            pushed.append(req.data)
            return contextlib.nullcontext(io.BytesIO(b'{"ok": true}'))

        with mock.patch.object(self.discovery.CONTROL_OPENER, "open", fake_open):
            self.assertEqual(self.discovery.push_inventory(results), "")
        self.assertEqual(len(pushed), 1)
        return pushed[0]

    @staticmethod
    def _tool(name: str, *, read_only: bool = False) -> dict:
        return {"name": name, "annotations": {"readOnlyHint": read_only},
                "inputSchema": {"type": "object"}}

    def test_one_server_with_many_tools_cannot_cost_the_others(self):
        # 45,000 tools serialize past inventory.MAX_BODY_BYTES (5 MiB) if untrimmed.
        count = 45_000
        body = self._push([
            {"server": "mcp-acme", "status": "ok",
             "tools": [self._tool(f"tool_{i}") for i in range(count)]},
            {"server": "mcp-widgets", "status": "ok",
             "tools": [self._tool("get_widget")]},
        ])
        self.assertLess(len(body), self.inv.MAX_BODY_BYTES)
        servers = json.loads(body)["servers"]
        self.assertEqual(len(servers["mcp-acme"]["tools"]),
                         self.discovery.MAX_TOOLS_PER_SERVER)
        self.assertEqual(servers["mcp-acme"]["omitted"],
                         count - self.discovery.MAX_TOOLS_PER_SERVER)
        self.assertEqual([t["name"] for t in servers["mcp-widgets"]["tools"]],
                         ["get_widget"])
        self.assertEqual(servers["mcp-widgets"]["omitted"], 0)

    def test_one_server_with_an_oversized_tool_name_cannot_cost_the_others(self):
        body = self._push([
            {"server": "mcp-acme", "status": "ok",
             "tools": [self._tool("x" * (self.inv.MAX_BODY_BYTES + 1))]},
            {"server": "mcp-widgets", "status": "ok",
             "tools": [self._tool("get_widget")]},
        ])
        self.assertLess(len(body), self.inv.MAX_BODY_BYTES)
        servers = json.loads(body)["servers"]
        self.assertEqual(servers["mcp-acme"]["tools"], [])
        self.assertEqual(servers["mcp-acme"]["omitted"], 1)
        self.assertEqual([t["name"] for t in servers["mcp-widgets"]["tools"]],
                         ["get_widget"])

    def test_a_large_annotation_stays_out_of_the_push(self):
        big = "a" * (self.inv.MAX_BODY_BYTES + 1)

        def post(entry, _message, _deadline=None, **_more):
            if entry["server"] == "mcp-acme":
                return response({"tools": [
                    {"name": "huge_hint",
                     "annotations": {"readOnlyHint": True, "blob": big},
                     "inputSchema": {"type": "object"}}]})
            return response({"tools": [self._tool("get_widget")]})

        with mock.patch.object(self.discovery, "post", post):
            results = self.discovery.reconcile_all([
                {**ENTRY, "server": "mcp-acme", "tools": []},
                {**ENTRY, "server": "mcp-widgets", "tools": []},
            ])
        body = self._push(results)
        self.assertLess(len(body), self.inv.MAX_BODY_BYTES)
        servers = json.loads(body)["servers"]
        self.assertEqual(servers["mcp-acme"]["tools"][0]["annotations"],
                         {"readOnlyHint": True})
        self.assertEqual([t["name"] for t in servers["mcp-widgets"]["tools"]],
                         ["get_widget"])

    def test_names_are_checked_before_the_cut(self):
        cap = self.discovery.MAX_TOOLS_PER_SERVER
        bad = ([self._tool("bad name") for _ in range(cap)]
               + [self._tool(" good "), self._tool("z" * 129), self._tool(""),
                  self._tool("good\n")])
        body = self._push([
            {"server": "mcp-acme", "status": "ok",
             "tools": [*bad, self._tool("good")]},
        ])
        entry = json.loads(body)["servers"]["mcp-acme"]
        self.assertEqual([t["name"] for t in entry["tools"]], ["good"])
        self.assertEqual(entry["omitted"], len(bad))

    def test_duplicates_neither_crowd_out_nor_count(self):
        cap = self.discovery.MAX_TOOLS_PER_SERVER
        repeated = ([self._tool("t_0") for _ in range(cap + 5)]
                    + [self._tool(f"t_{i}") for i in range(1, cap)]
                    + [self._tool("t_0")])
        body = self._push([
            {"server": "mcp-acme", "status": "ok", "tools": repeated},
            {"server": "mcp-bad-dups", "status": "ok",
             "tools": [self._tool("bad name"), self._tool("bad name")]},
        ])
        servers = json.loads(body)["servers"]
        self.assertEqual([t["name"] for t in servers["mcp-acme"]["tools"]],
                         [f"t_{i}" for i in range(cap)])
        self.assertEqual(servers["mcp-acme"]["omitted"], 0)
        # Only already-kept names are skipped uncounted; unusable ones are counted.
        self.assertEqual(servers["mcp-bad-dups"]["tools"], [])
        self.assertEqual(servers["mcp-bad-dups"]["omitted"], 2)

    def test_at_the_cap_nothing_is_omitted_and_one_more_is_one_omitted(self):
        cap = self.discovery.MAX_TOOLS_PER_SERVER
        body = self._push([
            {"server": "mcp-exact", "status": "ok",
             "tools": [self._tool(f"t_{i}") for i in range(cap)]},
            {"server": "mcp-over", "status": "ok",
             "tools": [self._tool(f"t_{i}") for i in range(cap + 1)]},
            {"server": "mcp-down", "status": "unreachable"},
        ])
        servers = json.loads(body)["servers"]
        self.assertEqual(len(servers["mcp-exact"]["tools"]), cap)
        self.assertEqual(servers["mcp-exact"]["omitted"], 0)
        self.assertEqual([t["name"] for t in servers["mcp-over"]["tools"]],
                         [f"t_{i}" for i in range(cap)])
        self.assertEqual(servers["mcp-over"]["omitted"], 1)
        self.assertNotIn("tools", servers["mcp-down"])
        self.assertNotIn("omitted", servers["mcp-down"])

    def test_the_push_trim_leaves_list_tools_and_reconcile_whole(self):
        cap = self.discovery.MAX_TOOLS_PER_SERVER
        raw_tools = ([self._tool(f"t_{i}") for i in range(cap + 2)]
                     + [self._tool("bad name")])
        with mock.patch.object(self.discovery, "post",
                               lambda *_a, **_kw: response({"tools": raw_tools})):
            [result] = self.discovery.reconcile_all(
                [{**ENTRY, "server": "mcp-acme", "tools": []}])
        self.assertEqual(len(result["tools"]), len(raw_tools))
        self.assertIn("bad name", "\n".join(self.discovery.format_report([result])))
        entry = json.loads(self._push([result]))["servers"]["mcp-acme"]
        self.assertEqual(len(entry["tools"]), cap)
        self.assertEqual(entry["omitted"], 3)

    def test_a_full_roster_fits_within_the_inventory_cap_and_records_cleanly(self):
        results = []
        for s in range(self.inv.MAX_SERVERS):
            server = f"s{s:02d}-" + "a" * 59
            self.assertEqual(len(server), 63)
            (self.secrets / f"{server}.expiry").write_text(
                json.dumps({"expires_at": "2099-01-01T00:00:00Z"}))
            tools = [self._tool(f"t{t:03d}_" + "b" * 123, read_only=False)
                     for t in range(self.discovery.MAX_TOOLS_PER_SERVER)]
            self.assertEqual(len(tools[0]["name"]), 128)
            results.append({"server": server, "status": "ok", "tools": tools})
        body = self._push(results)
        self.assertGreater(len(body), 2 * 1024 * 1024)
        self.assertLessEqual(len(body), self.inv.MAX_BODY_BYTES)
        stored, _ = self.inv.record(json.loads(body))
        self.assertEqual(len(stored), self.inv.MAX_SERVERS)
        for server, entry in stored.items():
            with self.subTest(server=server):
                self.assertEqual(len(entry["tools"]), self.inv.MAX_TOOLS_PER_SERVER)
                self.assertEqual(entry["unnameable"], 0)

    def test_max_tools_per_server_matches_inventory(self):
        self.assertEqual(self.discovery.MAX_TOOLS_PER_SERVER,
                         self.inv.MAX_TOOLS_PER_SERVER)


if __name__ == "__main__":
    unittest.main()
