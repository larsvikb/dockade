# SPDX-License-Identifier: Apache-2.0
"""The git service (``proxies/git/app.py``) against loopback stubs.

Three stubs stand in for what the service talks to: the control plane's
``/git/authorize`` (a bridge whose answer each test sets), the egress proxy (a CONNECT
tunnel that records its targets and can refuse), and github.com (``git http-backend``
over a bare repo, or a scripted answer). The upstream's origin is rebound to the stub
and TLS is off, so everything but the TLS handshake runs as in the container. Real
``git`` is the client wherever what matters is what git prints.
"""
from __future__ import annotations

import base64
import gzip
import http.client
import http.server
import json
import os
import select
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from _loader import load_control_plane, load_git_service

ROOT = Path(__file__).resolve().parents[1]
_GIT = shutil.which("git")
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

# app.py imports its siblings by plain name, so its own directory has to be importable,
# the position `python app.py` gives it in the container.
sys.path.insert(0, str(ROOT / "proxies" / "git"))
gs = load_git_service()
cp = load_control_plane()

ALLOW = {"decision": "allow", "reason": "standing rule", "refusal": None}


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass    # a client a test let go of mid-answer (the slow bridge) is no failure


def _serve(handler) -> socketserver.TCPServer:
    server = _Server(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    return server


def _stop(server) -> None:
    server.shutdown()
    server.server_close()


class _Quiet(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def reply(self, status: int, body: bytes, headers: dict | None = None) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Bridge:
    """``POST /git/authorize``: records each ask with its headers, answers
    ``answer(ask)`` as (status, JSON-able or bytes) after ``delay`` seconds."""

    def __init__(self):
        self.asks: list[tuple[str, dict, dict]] = []
        self.answer = lambda ask: (200, ALLOW)
        self.delay = 0.0
        bridge = self

        class Handler(_Quiet):
            def do_POST(self):
                data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                ask = json.loads(data)
                bridge.asks.append((self.path, dict(self.headers), ask))
                time.sleep(bridge.delay)
                status, payload = bridge.answer(ask)
                self.reply(status, payload if isinstance(payload, bytes)
                           else json.dumps(payload).encode(),
                           {"Content-Type": "application/json"})

        self.server = _serve(Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def words(self) -> list[str]:
        return [ask["service"] for _, _, ask in self.asks]


class _Upstream:
    """github.com: ``git http-backend`` over ``root``, unless ``script`` answers, which
    it leaves to the backend by returning ``BACKEND``. It is
    also the forward proxy for a git told to reach it through one, which asks for a
    plain ``http://`` URL in absolute form: ``hosts`` has each host asked for."""

    BACKEND = object()

    def __init__(self, root: Path):
        self.requests: list[tuple[str, str, dict, bytes]] = []
        self.hosts: list[str] = []
        self.script = None
        upstream = self

        class Handler(_Quiet):
            def do_GET(self):
                self.serve(b"")

            def do_POST(self):
                self.serve(self.rfile.read(int(self.headers.get("Content-Length", "0"))))

            def serve(self, body: bytes) -> None:
                if self.path.startswith("http://"):
                    host, _, rest = self.path[len("http://"):].partition("/")
                    upstream.hosts.append(host)
                    self.path = f"/{rest}"
                upstream.requests.append((self.command, self.path, dict(self.headers), body))
                if (upstream.script is not None
                        and upstream.script(self) is not upstream.BACKEND):
                    return
                path, _, query = self.path.partition("?")
                env = {"PATH": os.environ["PATH"], "GIT_PROJECT_ROOT": str(root),
                       "GIT_HTTP_EXPORT_ALL": "1", "REQUEST_METHOD": self.command,
                       "PATH_INFO": path, "QUERY_STRING": query,
                       "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                       "CONTENT_LENGTH": str(len(body)), "REMOTE_ADDR": "127.0.0.1",
                       "HOME": str(root), "GIT_CONFIG_NOSYSTEM": "1"}
                for header in ("Content-Encoding", "Git-Protocol"):
                    if self.headers.get(header):
                        env["HTTP_" + header.upper().replace("-", "_")] = self.headers[header]
                out = subprocess.run([_GIT, "http-backend"], input=body, env=env,  # noqa: S603
                                     capture_output=True, check=False, timeout=60).stdout
                head, _, payload = out.partition(b"\r\n\r\n")
                status, headers = 200, {}
                for line in head.decode().splitlines():
                    name, _, value = line.partition(":")
                    if name.lower() == "status":
                        status = int(value.split()[0])
                    else:
                        headers[name.strip()] = value.strip()
                self.reply(status, payload, headers)

        self.server = _serve(Handler)
        self.port = self.server.server_address[1]


class _Proxy:
    """The egress proxy's CONNECT, piping bytes to the target; ``refuse`` answers 403."""

    def __init__(self):
        self.connects: list[str] = []
        self.refuse = False
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                head = b""
                while b"\r\n\r\n" not in head:
                    data = self.request.recv(1)
                    if not data:
                        return
                    head += data
                target = head.split()[1].decode()
                proxy.connects.append(target)
                if proxy.refuse:
                    self.request.sendall(b"HTTP/1.1 403 egress denied by policy\r\n"
                                         b"Content-Length: 0\r\n\r\n")
                    return
                host, _, port = target.rpartition(":")
                with socket.create_connection((host, int(port))) as up:
                    self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    ends = [self.request, up]
                    while True:
                        ready, _, _ = select.select(ends, [], [], 30)
                        if not ready:
                            return
                        for end in ready:
                            data = end.recv(65536)
                            if not data:
                                return
                            (up if end is self.request else self.request).sendall(data)

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


class _Stack(unittest.TestCase):
    """The service in a thread, its control URL, proxy and upstream on the stubs."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "github"
        self.root.mkdir()
        self.secrets = self.tmp / "secrets"
        self.secrets.mkdir()
        self.bridge, self.upstream, self.proxy = _Bridge(), _Upstream(self.root), _Proxy()
        for server in (self.bridge.server, self.upstream.server, self.proxy.server):
            self.addCleanup(_stop, server)
        for name, value in (("CONTROL_URL", self.bridge.url),
                            ("EGRESS_PROXY_URL", self.proxy.url),
                            ("UPSTREAM_HOST", "127.0.0.1"),
                            ("UPSTREAM_PORT", self.upstream.port),
                            ("UPSTREAM_TLS", False), ("SECRETS_DIR", str(self.secrets)),
                            ("CONTROL_TIMEOUT", 5.0), ("UPSTREAM_TIMEOUT", 10.0)):
            patch = mock.patch.object(gs, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        log = mock.patch.object(gs, "_log")
        self.log = log.start()
        self.addCleanup(log.stop)
        shared_log = mock.patch.object(gs.shared, "log", self.log)
        shared_log.start()
        self.addCleanup(shared_log.stop)
        self.service = _serve(gs.Handler)
        self.addCleanup(_stop, self.service)
        self.base = f"http://127.0.0.1:{self.service.server_address[1]}"

    def request(self, method: str, target: str, body: bytes | None = None,
                headers: dict | None = None) -> tuple[int, dict, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.service.server_address[1],
                                          timeout=30)
        try:
            conn.request(method, target, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        finally:
            conn.close()

    def raw_post(self, target: str, head: bytes) -> bytes:
        """The reply to a POST whose framing ``head`` spells, and nothing after it."""
        with socket.create_connection(self.service.server_address[:2], 10) as client:
            client.sendall(f"POST {target} HTTP/1.1\r\nHost: x\r\n".encode() + head)
            client.shutdown(socket.SHUT_WR)
            return client.makefile("rb").read()

    def bad_sizes(self, target: str):
        """Each size that int() might take and HTTP does not, in both framings: the
        size, the reply, and the sizes the service then set out to read."""
        read, real = [], gs.Handler._copy

        def counted(handler, sink, size, short):
            read.append(size)
            return real(handler, sink, size, short)
        with mock.patch.object(gs.Handler, "_copy", counted):
            for size in (b"-1", b"-2", b"+5", b"1_0", b"0x5", b"", b"\xb2", b"9" * 5000):
                for head in (b"Content-Length: " + size + b"\r\n\r\n01234",
                             b"Transfer-Encoding: chunked\r\n\r\n" + size
                             + b"\r\n01234\r\n0\r\n\r\n"):
                    if size.isdigit() and b"chunked" in head:
                        continue    # over the cap there, which its own test covers
                    read.clear()
                    self.bridge.asks.clear()
                    yield head[:40], self.raw_post(target, head), list(read)

    def assertRefused(self, status: int, headers: dict, body: bytes, why: str) -> None:
        """A refusal in one of the shapes git prints, never a 401."""
        if status == 403:
            self.assertTrue(headers["content-type"].startswith("text/plain"), headers)
            self.assertIn(why, body.decode())
        else:
            self.assertEqual(status, 200)
            band = headers["content-type"] == "application/x-git-receive-pack-result"
            opening = b"\x03" if band else b"ERR "
            self.assertTrue(body[4:].startswith(opening + b"dockade git service: "), body)
            self.assertIn(why, body.decode())
            self.assertEqual(int(body[:4], 16), len(body))

    def log_line(self, event: str) -> dict:
        """The latest log line of ``event``, waited for: the service logs after it has
        answered. ``self.log.reset_mock()`` before the request drops an earlier one."""
        deadline = time.monotonic() + 10
        while True:
            lines = [call.kwargs for call in list(self.log.call_args_list)
                     if call.kwargs.get("event") == event]
            if lines:
                return lines[-1]
            self.assertLess(time.monotonic(), deadline, f"no {event} line was logged")
            time.sleep(0.01)

    def assertNothingUpstream(self) -> None:
        self.assertEqual(self.proxy.connects, [])
        self.assertEqual(self.upstream.requests, [])


#: How a body's size that is not plain digits is refused, in either framing.
BAD_SIZE = rb"chunked request body is malformed|Content-Length is not a number"
ADVERTISE = "/github.com/acme/widgets/info/refs?service=git-upload-pack"
UPLOAD = "/github.com/acme/widgets/git-upload-pack"


class RouteTests(unittest.TestCase):
    """``classify``: each served shape to its stage; each refused shape to a word that
    is never ``git-upload-pack`` and the refusal shape git prints for it."""

    def test_the_served_shapes_map_to_their_stages(self):
        for method, target, stage in (("GET", ADVERTISE, "advertise"),
                                      ("POST", UPLOAD, "upload"),
                                      ("GET", "/github.com/AcMe/Widgets.git/info/refs"
                                              "?service=git-upload-pack", "advertise")):
            with self.subTest(target=target):
                route = gs.classify(method, target)
                self.assertEqual((route.stage, route.word, route.why, route.push),
                                 (stage, "git-upload-pack", None, False))
                self.assertEqual(route.repo, "github.com/acme/widgets")

    def test_a_pushs_two_requests_are_served_by_the_push_half_and_asked_as_a_fetch(self):
        for method, target, stage, shape in (
                ("GET", "/github.com/AcMe/Widgets.git/info/refs?service=git-receive-pack",
                 "advertise", "advertise"),
                ("POST", "/github.com/acme/widgets/git-receive-pack", "upload", "band")):
            with self.subTest(target=target):
                route = gs.classify(method, target)
                self.assertEqual((route.stage, route.word, route.why, route.push, route.repo,
                                  route.shape, route.svc),
                                 (stage, "git-upload-pack", None, True,
                                  "github.com/acme/widgets", shape, "git-receive-pack"))

    #: (method, target, word, shape)
    REFUSED = (
        ("GET", "/gitlab.com/acme/widgets/info/refs?service=git-receive-pack",
         "git-receive-pack", "advertise"),
        ("GET", "/github.com/acme/widgets/info/refs?service=git-receive-pack&x=1",
         "git-receive-pack", "advertise"),
        ("POST", "/github.com/acme/widgets/extra/git-receive-pack", "git-receive-pack",
         "band"),
        ("POST", "/github.com/acme/widgets/git-receive-pack?x=1", "git-receive-pack", "band"),
        ("PUT", "/github.com/acme/widgets/git-receive-pack", "git-receive-pack", "plain"),
        ("POST", "/github.com/acme/widgets.git/info/lfs/objects/batch", "git-lfs", "plain"),
        ("GET", "/github.com/acme/widgets.git/info/lfs/locks", "git-lfs", "plain"),
        ("GET", "/github.com/acme/widgets.git/info/lfs", "git-lfs", "plain"),
        ("GET", "/github.com/acme/widgets/info/refs", "none", "plain"),
        ("GET", "/github.com/acme/widgets/HEAD", "none", "plain"),
        ("GET", "/github.com/acme/widgets/objects/info/packs", "none", "plain"),
        ("GET", "/gitlab.com/acme/widgets/info/refs?service=git-upload-pack", "none",
         "advertise"),
        ("GET", "/github.com/acme/widgets/extra/info/refs?service=git-upload-pack", "none",
         "advertise"),
        ("GET", "/github.com/acme/%2e%2e/info/refs?service=git-upload-pack", "none",
         "advertise"),
        ("GET", "/github.com/acme/widgets/info/refs?service=git-upload-pack&x=1", "none",
         "advertise"),
        ("PUT", UPLOAD, "none", "plain"),
        ("GET", UPLOAD, "none", "plain"),
        ("POST", ADVERTISE, "none", "plain"),
        ("POST", UPLOAD + "?x=1", "none", "result"),
        ("POST", "/github.com/acme/../git-upload-pack", "none", "result"),
    )

    def test_each_refused_shape_has_its_word_and_shape(self):
        for method, target, word, shape in self.REFUSED:
            with self.subTest(method=method, target=target):
                route = gs.classify(method, target)
                self.assertEqual((route.word, route.shape), (word, shape))
                self.assertIsNotNone(route.why)
                self.assertIsNone(route.repo)

    def test_the_stage_is_named_by_the_method_and_none_for_another(self):
        self.assertEqual([gs.classify(m, UPLOAD).stage for m in ("GET", "POST", "PUT")],
                         ["advertise", "upload", "none"])

    def test_a_refused_shape_asks_with_the_path_it_named(self):
        self.assertEqual(gs.classify("POST", "/github.com/acme/widgets.git/info/lfs/x")
                         .ask_repo, "github.com/acme/widgets.git")
        self.assertEqual(gs.classify("GET", "/gitlab.com/a/b/info/refs?service=git-upload-"
                                            "pack").ask_repo, "gitlab.com/a/b")
        self.assertEqual(len(gs.classify("GET", "/" + "a" * 5000).ask_repo),
                         gs._ASK_REPO_MAX)


class NormaliserParityTests(unittest.TestCase):
    """The service's copy of the control plane's repo normaliser answers as it does:
    the control plane authorises the repo it normalises, and the service fetches the
    repo it normalises, so the two must be one function."""

    CASES = ("github.com/acme/widgets", "github.com/AcMe/Widgets.git",
             "github.com/acme/widgets.git.git", "github.com/acme/.git",
             "github.com/acme/..", "github.com/acme/.", "github.com/acme/..git",
             "github.com/ac\u212ame/widgets", "github.com/acme/w\u00e9", "gitlab.com/a/b",
             "github.com/acme", "github.com/acme/widgets/extra", "github.com//widgets",
             "github.com/acme/", "github.com/ac_me/widgets", "github.com/acme/wid gets",
             "github.com/" + "a" * 40 + "/w", "github.com/acme/" + "w" * 101,
             "github.com/acme/w\ud800", "", 7, None, "GITHUB.COM/Acme/X.GIT")

    def test_every_case_answers_the_same(self):
        for raw in self.CASES:
            with self.subTest(raw=raw):
                self.assertEqual(gs._normalize_repo(raw), cp.policy._normalize_repo(raw))

    def test_the_copied_constants_are_the_control_planes(self):
        for name in ("REPO_HOST", "_REPO_QUOTE_MAX"):
            self.assertEqual(getattr(gs, name), getattr(cp.policy, name), name)
        for name in ("_REPO_OWNER_RE", "_REPO_NAME_RE"):
            self.assertEqual(getattr(gs, name).pattern, getattr(cp.policy, name).pattern)


class RefusedShapeTests(_Stack):
    """Every refused shape, under a bridge that answers allow, asks once with a word
    that is not ``git-upload-pack``, is refused, and sends nothing upstream."""

    def test_refused_under_allow_asked_once_nothing_upstream(self):
        for method, target, word, _shape in RouteTests.REFUSED:
            with self.subTest(method=method, target=target):
                self.bridge.asks.clear()
                body = b"0000" if method in ("POST", "PUT") else None
                status, headers, data = self.request(method, target, body)
                self.assertNotEqual(status, 401)
                self.assertRefused(status, headers, data, "dockade git service")
                self.assertEqual(self.bridge.words(), [word])
                self.assertNothingUpstream()

    def test_each_refusal_takes_its_content_type(self):
        status, headers, _ = self.request(
            "GET", "/github.com/acme/widgets/info/refs?service=git-receive-pack")
        self.assertEqual((status, headers["content-type"]),
                         (200, "application/x-git-receive-pack-advertisement"))
        status, headers, _ = self.request(
            "GET", "/gitlab.com/acme/widgets/info/refs?service=git-upload-pack")
        self.assertEqual((status, headers["content-type"]),
                         (200, "application/x-git-upload-pack-advertisement"))
        status, headers, _ = self.request("POST", UPLOAD + "?x=1", b"0000")
        self.assertEqual((status, headers["content-type"]),
                         (200, "application/x-git-upload-pack-result"))
        status, headers, data = self.request("POST", "/github.com/a/b.git/info/lfs/objects/"
                                                     "batch", b"{}")
        self.assertEqual((status, headers["content-type"]), (403, "text/plain; charset=utf-8"))
        self.assertIn(b"Git LFS is refused", data)

    def test_a_made_up_method_is_asked_and_refused_not_answered_501(self):
        status, headers, data = self.request("FROB", ADVERTISE)
        self.assertRefused(status, headers, data, "FROB")
        self.assertEqual(self.bridge.words(), ["none"])

    def test_the_ask_names_the_peer_the_path_and_the_stage(self):
        self.request("GET", "/github.com/acme/widgets/info/refs?service=git-receive-pack")
        path, _, ask = self.bridge.asks[0]
        self.assertEqual(path, "/git/authorize")
        self.assertEqual(ask, {"client": "127.0.0.1", "repo": "github.com/acme/widgets",
                               "service": "git-receive-pack", "stage": "advertise"})


class AskingTests(_Stack):
    """The question: one POST with a Content-Length, and only a well-formed allow is
    served."""

    def setUp(self):
        super().setUp()
        self.upstream.script = lambda h: h.reply(200, b"0000", {
            "Content-Type": "application/x-git-upload-pack-advertisement"})

    def test_an_allow_is_served_and_the_ask_carries_a_content_length(self):
        status, headers, data = self.request("GET", ADVERTISE)
        self.assertEqual((status, data), (200, b"0000"))
        self.assertEqual(headers["content-type"], "application/x-git-upload-pack-advertisement")
        _, ask_headers, ask = self.bridge.asks[0]
        self.assertEqual(ask, {"client": "127.0.0.1", "repo": "github.com/acme/widgets",
                               "service": "git-upload-pack", "stage": "advertise"})
        self.assertIn("Content-Length", ask_headers)
        self.assertNotIn("Transfer-Encoding", ask_headers)

    def test_the_ask_carries_the_path_as_named_not_the_normal_form(self):
        # The control plane normalises it itself; normalising twice is not the same:
        # `x.git.git` once is `x.git`, twice `x`.
        self.request("GET", "/github.com/AcMe/X.git.git/info/refs?service=git-upload-pack")
        self.assertEqual(self.bridge.asks[0][2]["repo"], "github.com/AcMe/X.git.git")

    def test_every_answer_but_allow_is_refused_and_nothing_goes_upstream(self):
        cases = {
            "deny": lambda a: (200, {"decision": "deny", "reason": "blocked by rule",
                                     "refusal": "policy"}),
            "unanswered": lambda a: (200, {"decision": "deny", "reason": "no decision "
                                           "within hold timeout", "refusal": "unanswered"}),
            "busy": lambda a: (200, {"decision": "deny", "reason": "too many holds",
                                     "refusal": "busy"}),
            "http-error": lambda a: (500, b"oops"),
            "not-json": lambda a: (200, b"<html>"),
            "odd-decision": lambda a: (200, {"decision": "hold", "reason": "x"}),
            "no-reason": lambda a: (200, {"decision": "allow"}),
            "reason-not-text": lambda a: (200, {"decision": "allow", "reason": 7}),
            "not-an-object": lambda a: (200, b'["allow"]'),
        }
        whys = {"deny": "blocked by rule", "unanswered": "no decision within hold",
                "busy": "too many holds", "http-error": "HTTP 500",
                "not-json": "malformed", "odd-decision": "malformed",
                "no-reason": "malformed", "reason-not-text": "malformed",
                "not-an-object": "malformed"}
        for name, answer in cases.items():
            for method, target in (("GET", ADVERTISE), ("POST", UPLOAD)):
                with self.subTest(answer=name, method=method):
                    self.bridge.answer = answer
                    self.upstream.requests.clear()
                    self.proxy.connects.clear()
                    status, headers, data = self.request(method, target, b"0000"
                                                         if method == "POST" else None)
                    self.assertRefused(status, headers, data, whys[name])
                    self.assertEqual(status, 200, "an advertisement and an upload POST "
                                                  "refuse with an ERR pkt-line")
                    self.assertNothingUpstream()

    def test_a_reason_reaches_git_as_one_line_of_printable_text(self):
        self.bridge.answer = lambda a: (200, {"decision": "deny", "refusal": "policy",
                                              "reason": "one\r\ntwo\x1b[2J\x7fthree"})
        _, _, data = self.request("GET", ADVERTISE)
        self.assertTrue(data.endswith(b": one two [2J three\n"), data)

    def test_a_bridge_that_is_down_refuses(self):
        _stop(self.bridge.server)
        status, headers, data = self.request("GET", ADVERTISE)
        self.assertRefused(status, headers, data, "the control plane is unreachable")
        self.assertNothingUpstream()

    def test_a_bridge_slower_than_the_timeout_refuses(self):
        self.bridge.delay = 1.0
        with mock.patch.object(gs, "CONTROL_TIMEOUT", 0.2):
            status, headers, data = self.request("GET", ADVERTISE)
        self.assertRefused(status, headers, data, "did not answer within 0.2 s")
        self.assertNothingUpstream()

    def test_a_held_answer_within_the_timeout_is_waited_for(self):
        self.bridge.delay = 0.5
        with mock.patch.object(gs, "CONTROL_TIMEOUT", 3.0):
            status, _, data = self.request("GET", ADVERTISE)
        self.assertEqual((status, data), (200, b"0000"))


class UpstreamTests(_Stack):
    """What goes upstream: the normal form's path, git's headers, a token for its own
    owner, the body byte for byte, and the answer streamed back."""

    def setUp(self):
        super().setUp()
        self.upstream.script = lambda h: h.reply(200, b"0000", {
            "Content-Type": "application/x-git-upload-pack-advertisement"})

    def test_the_upstream_path_is_built_from_the_normal_form(self):
        for named, upstream in (
                ("AcMe/Widgets.git", "/acme/widgets.git"),
                ("acme/widgets", "/acme/widgets.git"),
                ("acme/x.git.git", "/acme/x.git.git")):
            with self.subTest(named=named):
                self.upstream.requests.clear()
                self.request("GET", f"/github.com/{named}/info/refs?service=git-upload-pack")
                self.request("POST", f"/github.com/{named}/git-upload-pack", b"0000")
                self.assertEqual([(m, p) for m, p, _, _ in self.upstream.requests], [
                    ("GET", f"{upstream}/info/refs?service=git-upload-pack"),
                    ("POST", f"{upstream}/git-upload-pack")])

    def test_it_tunnels_through_the_proxy_to_the_one_origin(self):
        self.request("GET", ADVERTISE)
        self.assertEqual(self.proxy.connects, [f"127.0.0.1:{self.upstream.port}"])

    def test_only_gits_headers_pass_never_the_clients_credentials(self):
        self.request("POST", UPLOAD, b"0000", {
            "Authorization": "Basic c3RvbGVu", "Cookie": "session=1", "X-Other": "1",
            "Content-Type": "application/x-git-upload-pack-request",
            "Accept": "application/x-git-upload-pack-result", "Git-Protocol": "version=2",
            "User-Agent": "git/2.47.3", "Accept-Encoding": "deflate, gzip",
            "Accept-Language": "en"})
        _, _, headers, _ = self.upstream.requests[0]
        self.assertNotIn("Authorization", headers)
        self.assertNotIn("Cookie", headers)
        self.assertNotIn("X-Other", headers)
        for name, value in (("Content-Type", "application/x-git-upload-pack-request"),
                            ("Accept", "application/x-git-upload-pack-result"),
                            ("Git-Protocol", "version=2"), ("User-Agent", "git/2.47.3"),
                            ("Accept-Encoding", "deflate, gzip"), ("Accept-Language", "en")):
            self.assertEqual(headers.get(name), value, name)

    def test_a_token_goes_only_with_its_owners_repos(self):
        (self.secrets / "acme.read").write_text("ghp_acmetoken\n")
        self.request("GET", ADVERTISE, headers={"Authorization": "Basic c3RvbGVu"})
        self.request("GET", "/github.com/widgets/x/info/refs?service=git-upload-pack")
        sent = [h.get("Authorization") for _, _, h, _ in self.upstream.requests]
        expected = "Basic " + base64.b64encode(b"x-access-token:ghp_acmetoken").decode()
        self.assertEqual(sent, [expected, None])

    def test_an_owner_named_in_capitals_gets_its_token(self):
        (self.secrets / "acme.read").write_text("ghp_acmetoken")
        self.request("GET", "/github.com/ACME/widgets/info/refs?service=git-upload-pack")
        self.assertIsNotNone(self.upstream.requests[0][2].get("Authorization"))

    def test_a_token_that_is_not_one_header_safe_line_is_not_sent(self):
        for text in ("two\nlines", "with space", "", "t\u00e9"):
            with self.subTest(text=text):
                self.upstream.requests.clear()
                (self.secrets / "acme.read").write_text(text)
                self.request("GET", ADVERTISE)
                self.assertNotIn("Authorization", self.upstream.requests[0][2])

    def test_a_gzipped_body_reaches_upstream_byte_for_byte_with_its_encoding(self):
        body = gzip.compress(b"0032want " + b"a" * 40 + b"\n0000" * 50)
        self.request("POST", UPLOAD, body, {"Content-Encoding": "gzip",
                                            "Content-Type": "application/x-git-upload-"
                                                            "pack-request"})
        _, _, headers, received = self.upstream.requests[0]
        self.assertEqual(received, body)
        self.assertEqual(headers.get("Content-Encoding"), "gzip")

    def test_a_chunked_body_is_decoded_and_sent_whole(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.service.server_address[1],
                                          timeout=10)
        conn.request("POST", UPLOAD, body=iter([b"0009done\n", b"0000"]),
                     headers={"Transfer-Encoding": "chunked"}, encode_chunked=True)
        self.assertEqual(conn.getresponse().status, 200)
        conn.close()
        _, _, headers, received = self.upstream.requests[0]
        self.assertEqual(received, b"0009done\n0000")
        self.assertEqual(headers.get("Content-Length"), str(len(received)))

    def test_the_answer_streams_before_upstream_has_finished(self):
        release = threading.Event()

        def slow(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "application/x-git-upload-pack-result")
            handler.send_header("Content-Length", "8")
            handler.end_headers()
            handler.wfile.write(b"first")
            handler.wfile.flush()
            release.wait(10)
            handler.wfile.write(b"end")
        self.upstream.script = slow
        conn = http.client.HTTPConnection("127.0.0.1", self.service.server_address[1],
                                          timeout=5)
        conn.request("POST", UPLOAD, body=b"0000")
        resp = conn.getresponse()
        self.assertEqual(resp.read(5), b"first")   # would time out if buffered whole
        release.set()
        self.assertEqual(resp.read(), b"end")
        conn.close()

    def test_upstream_response_headers_pass_but_not_others(self):
        self.upstream.script = lambda h: h.reply(200, b"0000", {
            "Content-Type": "application/x-git-upload-pack-result",
            "Cache-Control": "no-cache", "Set-Cookie": "a=b"})
        _, headers, _ = self.request("POST", UPLOAD, b"0000")
        self.assertEqual(headers["cache-control"], "no-cache")
        self.assertNotIn("set-cookie", headers)


class UpstreamRefusalTests(_Stack):
    """What upstream or the proxy answers after an allow, refused in the stage's
    shape: never a 401 to git, never a redirect followed."""

    def test_an_upstream_401_or_407_says_not_found_or_no_token(self):
        for code in (401, 407):
            with self.subTest(code=code):
                self.upstream.script = lambda h, c=code: h.reply(c, b"", {
                    "WWW-Authenticate": 'Basic realm="GitHub"'})
                status, headers, data = self.request("GET", ADVERTISE)
                self.assertEqual(status, 200)
                self.assertNotIn("www-authenticate", headers)
                self.assertRefused(status, headers, data,
                                   "no read token is configured for its owner (the "
                                   "file looked for is acme.read in the git secrets "
                                   "directory, named in lowercase)")
        (self.secrets / "acme.read").write_text("ghp_x")
        status, headers, data = self.request("POST", UPLOAD, b"0000")
        self.assertRefused(status, headers, data, "the token configured for it")

    def test_a_redirect_is_not_followed_and_names_where_it_went(self):
        self.upstream.script = lambda h: h.reply(301, b"", {
            "Location": "https://github.com/acme/gadgets.git/info/refs"})
        for method, target in (("GET", ADVERTISE), ("POST", UPLOAD)):
            with self.subTest(method=method):
                self.upstream.requests.clear()
                status, headers, data = self.request(method, target, b"0000"
                                                     if method == "POST" else None)
                self.assertRefused(status, headers, data, "acme/gadgets.git")
                self.assertEqual(len(self.upstream.requests), 1)

    def test_a_token_a_redirect_repeats_is_hidden(self):
        # The backslash is one the quoting doubles: hidden after it, the token would show.
        token = "ghp_acme\\token"  # noqa: S105 (invented)
        (self.secrets / "acme.read").write_text(token)
        sent = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        self.upstream.script = lambda h: h.reply(301, b"", {
            "Location": f"https://elsewhere.invalid/{h.headers['Authorization']}/{token}"})
        for method, target in (("GET", ADVERTISE), ("POST", UPLOAD)):
            with self.subTest(method=method):
                self.log.reset_mock()
                status, headers, data = self.request(method, target, b"0000"
                                                     if method == "POST" else None)
                self.assertEqual(self.upstream.requests[-1][2]["Authorization"],
                                 f"Basic {sent}")
                why = ("redirected github.com/acme/widgets to "
                       "'https://elsewhere.invalid/Basic [redacted]/[redacted]'; ")
                self.assertRefused(status, headers, data, why)
                self.assertIn(why, self.log_line("refused")["why"])

    def test_a_token_found_in_its_own_sent_form_is_hidden_with_it(self):
        token = "eC1"  # noqa: S105 (how every sent form begins)
        self.assertEqual(gs.shared.hide(f"{gs.shared.basic(token)} {token}", token),
                         "[redacted] [redacted]")

    def test_another_status_is_refused_naming_it(self):
        self.upstream.script = lambda h: h.reply(404, b"nope")
        status, headers, data = self.request("GET", ADVERTISE)
        self.assertRefused(status, headers, data, "answered HTTP 404")

    def test_a_refused_connect_names_the_class_git_rule(self):
        self.proxy.refuse = True
        status, headers, data = self.request("GET", ADVERTISE)
        self.assertRefused(status, headers, data, "client class `git`")
        self.assertEqual(self.upstream.requests, [])

    def test_an_unreachable_proxy_is_refused(self):
        _stop(self.proxy.server)
        status, headers, data = self.request("GET", ADVERTISE)
        self.assertRefused(status, headers, data, "could not reach")


class CapTests(_Stack):
    """The body cap is refused and asked; the concurrency cap is refused unasked."""

    def setUp(self):
        super().setUp()
        self.upstream.script = lambda h: h.reply(200, b"0000")

    def test_a_body_over_the_cap_is_refused_and_asked_as_none(self):
        with mock.patch.object(gs, "BODY_MAX", 8):
            status, headers, data = self.request("POST", UPLOAD, b"0" * 9)
            self.assertRefused(status, headers, data, "over the 8-byte cap")
            self.assertEqual(self.bridge.words(), ["none"])
            self.bridge.asks.clear()
            status, _, data = self.request("POST", UPLOAD, b"0" * 8)
            self.assertEqual((status, data), (200, b"0000"))
            self.assertEqual(self.bridge.words(), ["git-upload-pack"])
        self.assertEqual(len(self.upstream.requests), 1)

    def test_a_chunked_body_over_the_cap_is_refused(self):
        with mock.patch.object(gs, "BODY_MAX", 8):
            conn = http.client.HTTPConnection("127.0.0.1",
                                              self.service.server_address[1], timeout=10)
            conn.request("POST", UPLOAD, body=iter([b"00000", b"0000"]),
                         encode_chunked=True)
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
        self.assertRefused(resp.status, {"content-type": resp.getheader("Content-Type")},
                           data, "chunked request body is over the 8-byte cap")
        self.assertEqual(self.upstream.requests, [])

    def test_malformed_bodies_are_refused(self):
        for headers, why in (({"Content-Length": "x"}, "not a number"),
                             ({"Transfer-Encoding": "gzip"}, "is not served")):
            with self.subTest(headers=headers):
                conn = http.client.HTTPConnection(
                    "127.0.0.1", self.service.server_address[1], timeout=10)
                conn.putrequest("POST", UPLOAD)
                for name, value in headers.items():
                    conn.putheader(name, value)
                conn.endheaders()
                resp = conn.getresponse()
                self.assertIn(why, resp.read().decode())
                conn.close()
        self.assertEqual(self.upstream.requests, [])

    def test_a_size_that_is_not_plain_digits_is_refused_unread(self):
        for size, reply, read in self.bad_sizes(UPLOAD):
            with self.subTest(size=size):
                self.assertIn(b"dockade git service: the ", reply)
                self.assertRegex(reply, BAD_SIZE)
                self.assertEqual((read, self.bridge.words()), ([], ["none"]))
        self.assertEqual(self.upstream.requests, [])

    def test_a_chunk_size_in_either_case_and_with_an_extension_is_read(self):
        for size in (b"a", b"A", b"00a;x=1"):
            with self.subTest(size=size):
                reply = self.raw_post(UPLOAD, b"Transfer-Encoding: chunked\r\n\r\n" + size
                                      + b"\r\n0123456789\r\n0\r\n\r\n")
                self.assertTrue(reply.endswith(b"0000"), reply)
                self.assertEqual(self.upstream.requests[-1][3], b"0123456789")

    def test_past_the_concurrency_cap_it_is_refused_and_not_asked(self):
        with mock.patch.object(gs, "_SLOTS", threading.BoundedSemaphore(1)):
            gs._SLOTS.acquire()
            status, headers, data = self.request("GET", ADVERTISE)
            self.assertRefused(status, headers, data, "too many git requests in flight")
            self.assertEqual(self.bridge.asks, [])
            gs._SLOTS.release()
            status, _, _ = self.request("GET", ADVERTISE)
            self.assertEqual(status, 200)


    def test_what_http_server_refuses_itself_is_logged_and_not_asked(self):
        for line, code in ((b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n", 414),
                           (b"GET / HTTP/1.1\r\n" + b"X: y\r\n" * 101 + b"\r\n", 431),
                           (b"GET / HTTP/1.x\r\n\r\n", 400)):
            with self.subTest(code=code):
                self.log.reset_mock()
                with socket.create_connection(self.service.server_address[:2], 10) as s:
                    s.sendall(line)
                    # A request line with no readable version is answered as HTTP/0.9,
                    # a body with no status line, so the code is looked for in it all.
                    reply = s.makefile("rb").read()
                self.assertIn(f"Error code: {code}".encode(), reply)
                self.assertEqual(self.bridge.asks, [])
                # The server logs after the reply is written, so the line can lag it.
                deadline = time.monotonic() + 5
                while not self.log.call_args_list and time.monotonic() < deadline:
                    time.sleep(0.01)
                fields = self.log.call_args.kwargs
                self.assertEqual((fields["event"], fields["asked"], fields["client"]),
                                 ("refused", False, "127.0.0.1"))
                self.assertIn(str(code), fields["why"])


class TlsTests(unittest.TestCase):
    """With the module's defaults the upstream connection verifies github.com's
    certificate and name, through a tunnel to github.com:443."""

    def test_the_default_upstream_connection_verifies_tls(self):
        conn = gs._upstream_connection()
        self.assertIsInstance(conn, http.client.HTTPSConnection)
        self.assertEqual(conn._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(conn._context.check_hostname)
        self.assertEqual((conn._tunnel_host, conn._tunnel_port), ("github.com", 443))
        self.assertEqual((conn.host, conn.port), ("172.22.0.10", 8080))


class StartupTests(unittest.TestCase):
    """Refusing to start: a wildcard or out-of-subnet bind, a setting outside its range."""

    def test_a_wildcard_or_an_address_outside_sandbox_net_will_not_start(self):
        for bind in ("", "0.0.0.0", "::", "*", "172.23.0.3", "172.22.0.2", "172.30.1.12",  # noqa: S104
                     "not-an-address"):
            with self.subTest(bind=bind), mock.patch.object(gs, "BIND", bind), \
                    self.assertRaises(SystemExit):
                gs.check_bind()

    def test_a_wildcard_is_refused_even_inside_a_wide_subnet(self):
        for bind in ("0.0.0.0", ""):  # noqa: S104
            with self.subTest(bind=bind), mock.patch.object(gs, "BIND", bind), \
                    mock.patch.object(gs, "SANDBOX_NET", "0.0.0.0/0"), \
                    self.assertRaisesRegex(SystemExit, "wildcard"):
                gs.check_bind()

    def test_the_sandbox_net_address_starts(self):
        for bind in ("172.30.0.12", "172.30.0.0", "172.30.0.255"):
            with self.subTest(bind=bind), mock.patch.object(gs, "BIND", bind):
                gs.check_bind()

    def test_an_unparsable_subnet_will_not_start(self):
        with mock.patch.object(gs, "BIND", "172.30.0.12"), \
                mock.patch.object(gs, "SANDBOX_NET", "172.30.0.0/33"), \
                self.assertRaises(SystemExit):
            gs.check_bind()

    def assertRange(self, defaults: dict, accepted: tuple, refused: tuple, said: str) -> None:
        """Each setting loads as its default and as each ``accepted`` value, with its type,
        and at each ``refused`` one names itself and its range, ``said``."""
        for name, default in defaults.items():
            attribute, kind = name.removeprefix("GIT_"), type(default)
            for raw, want in ((None, default), *((raw, kind(raw)) for raw in accepted)):
                with self.subTest(setting=name, accepted=raw):
                    value = getattr(load_git_service({} if raw is None else {name: raw}),
                                    attribute)
                    self.assertEqual((type(value), value), (kind, want))
            for raw in refused:
                with self.subTest(setting=name, refused=raw), \
                        self.assertRaises(SystemExit) as caught:
                    load_git_service({name: raw})
                self.assertEqual(str(caught.exception),
                                 f"git-service: {name}={raw!r} is not {said}. "
                                 f"Refusing to start (fail closed).")

    def test_a_port_outside_the_tcp_range_will_not_start(self):
        self.assertRange({"GIT_PORT": 8120}, ("1", "65535"),
                         ("0", "-1", "65536", "1.5", "abc", "", "inf", "nan"),
                         "a whole number from 1 to 65535")

    def test_a_timeout_no_wait_can_take_will_not_start(self):
        self.assertRange(
            {"GIT_CONTROL_TIMEOUT": 130.0, "GIT_UPSTREAM_TIMEOUT": 150.0,
             "GIT_REFRESH_TIMEOUT": 600.0},
            ("0.5", "7.5", str(gs._TIMEOUT_MAX)),
            ("0", "-0.0", "-1", "nan", "inf", "-inf", "1e308", "1e309",
             str(threading.TIMEOUT_MAX), str(gs._TIMEOUT_MAX + 1), "abc", ""),
            f"a number above 0 and at most {gs._TIMEOUT_MAX}")

    def test_a_cap_has_no_ceiling_and_starts_at_one(self):
        self.assertRange(
            {"GIT_BODY_MAX": 16 * 1024 * 1024, "GIT_PUSH_BODY_MAX": 100 * 1024 * 1024,
             "GIT_CONCURRENCY_MAX": 8, "GIT_PUSH_CONCURRENCY_MAX": 4},
            ("1", str(2**70)), ("0", "-1", "1.5", "abc", ""),
            "a whole number from 1 up")

    def test_a_subprocess_can_wait_the_longest_timeout(self):
        # Pipes on both outputs, as push._git has them: without, no poll(2) is reached.
        proc = subprocess.Popen([sys.executable, "-c", "pass"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        self.assertEqual(proc.communicate(timeout=gs._TIMEOUT_MAX), (b"", b""))

    def test_the_timeouts_outlast_the_holds_they_wait_on(self):
        # The control plane holds an advertisement up to CONTROL_HOLD_TIMEOUT (120 s);
        # the egress proxy holds a CONNECT up to EGRESS_CONTROL_TIMEOUT (130 s).
        # tests/test_topology.py holds the same order against the other defaults.
        self.assertGreater(gs.CONTROL_TIMEOUT, cp.holds.HOLD_TIMEOUT)
        self.assertGreater(gs.UPSTREAM_TIMEOUT, gs.CONTROL_TIMEOUT)


@unittest.skipUnless(_GIT or _STRICT, "git is not installed")
class RealGitTests(_Stack):
    """What git prints for each refusal and does through the whole stack, with
    ``git http-backend`` as github.com."""

    def setUp(self):
        super().setUp()
        if not _GIT:
            raise AssertionError("git is not installed and DOCKADE_REQUIRE_TOOLS is set")
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.env = {k: v for k, v in os.environ.items()
                    if not k.lower().endswith("_proxy") and not k.startswith("GIT_")
                    and k not in ("SSH_ASKPASS",)}
        self.env.update(HOME=str(self.home), GIT_CONFIG_NOSYSTEM="1",
                        GIT_TERMINAL_PROMPT="0", no_proxy="*", NO_PROXY="*",
                        GIT_AUTHOR_NAME="Acme", GIT_AUTHOR_EMAIL="acme@example.invalid",
                        GIT_COMMITTER_NAME="Acme",
                        GIT_COMMITTER_EMAIL="acme@example.invalid")
        work = self.tmp / "work"
        self.git("init", "-q", "-b", "main", str(work))
        (work / "README").write_text("widgets\n")
        self.git("-C", str(work), "add", "README")
        self.git("-C", str(work), "commit", "-q", "-m", "first")
        # Enough refs that a clone's want list passes a small http.postBuffer.
        subprocess.run([_GIT, "-C", str(work), "update-ref", "--stdin"],  # noqa: S603
                       input="".join(f"create refs/heads/topic-{n:02d} HEAD\n"
                                     for n in range(60)),
                       env=self.env, text=True, check=True, timeout=60)
        self.git("clone", "-q", "--bare", str(work), str(self.root / "acme" / "widgets.git"))
        self.work = work
        self.url = f"{self.base}/github.com/acme/widgets"

    def git(self, *args: str) -> subprocess.CompletedProcess[str]:
        run = subprocess.run([_GIT, "-c", "credential.helper=", *args],  # noqa: S603
                             env=self.env, capture_output=True, text=True, timeout=60,
                             stdin=subprocess.DEVNULL, check=False)
        return run

    def assertGitRefused(self, run, why: str) -> None:
        self.assertNotEqual(run.returncode, 0, run.stderr)
        self.assertIn("remote error: dockade git service:", run.stderr)
        self.assertIn(why, run.stderr)
        self.assertNotIn("Username", run.stderr)

    def test_an_allowed_repo_lists_and_clones(self):
        run = self.git("ls-remote", self.url)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("refs/heads/main", run.stdout)
        for version in ("0", "2"):
            with self.subTest(protocol=version):
                dest = self.tmp / f"clone-v{version}"
                run = self.git("-c", f"protocol.version={version}", "clone", "-q",
                               self.url, str(dest))
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual((dest / "README").read_text(), "widgets\n")
        self.assertEqual(set(self.bridge.words()), {"git-upload-pack"})

    def test_a_small_post_buffer_fetches_chunked(self):
        real = gs.Handler._read_chunked
        calls = []

        def counted(handler, *args):
            calls.append(1)
            return real(handler, *args)
        with mock.patch.object(gs.Handler, "_read_chunked", counted):
            run = self.git("-c", "http.postBuffer=1024", "-c", "protocol.version=0",
                           "clone", "-q", "--no-single-branch", self.url,
                           str(self.tmp / "chunked"))
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(calls, "git sent no chunked body; the test proves nothing")
        self.assertTrue((self.tmp / "chunked" / "README").exists())

    def test_a_refused_fetch_prints_the_reason(self):
        self.bridge.answer = lambda a: (200, {"decision": "deny", "reason": "repo blocked "
                                              "for client class sandbox",
                                              "refusal": "policy"})
        self.assertGitRefused(self.git("ls-remote", self.url),
                              "repo blocked for client class sandbox")

    def test_a_refused_upload_post_prints_the_reason(self):
        self.bridge.answer = lambda a: (200, ALLOW if a["stage"] == "advertise" else {
            "decision": "deny", "reason": "the lease ran out", "refusal": "policy"})
        for version in ("0", "2"):
            with self.subTest(protocol=version):
                run = self.git("-c", f"protocol.version={version}", "clone", "-q",
                               self.url, str(self.tmp / f"refused-v{version}"))
                self.assertGitRefused(run, "the lease ran out")

    def test_a_push_with_no_write_token_prints_the_file_it_looked_for(self):
        run = self.git("-C", str(self.work), "push", self.url, "main:refs/heads/other")
        self.assertGitRefused(run, "the file looked for is acme.write")
        self.assertEqual(self.bridge.words(), ["git-receive-pack"])
        self.assertNothingUpstream()

    def test_an_upstream_401_never_prompts(self):
        self.upstream.script = lambda h: h.reply(401, b"", {
            "WWW-Authenticate": 'Basic realm="GitHub"'})
        run = self.git("ls-remote", self.url)
        self.assertGitRefused(run, "answered 401")
        self.assertNotIn("could not read", run.stderr)

    def test_a_redirect_is_not_followed(self):
        self.upstream.script = lambda h: h.reply(301, b"", {
            "Location": "https://github.com/acme/gadgets.git/info/refs?service="
                        "git-upload-pack"})
        run = self.git("ls-remote", self.url)
        self.assertGitRefused(run, "redirects are not followed")
        self.assertEqual(len(self.upstream.requests), 1)


if __name__ == "__main__":
    unittest.main()
