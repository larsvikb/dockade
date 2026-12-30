# SPDX-License-Identifier: Apache-2.0
"""The git service — git over smart HTTP on sandbox-net, for repos on github.com.

Four routes, and nothing else:

  GET  /github.com/<owner>/<repo>/info/refs?service=git-upload-pack    a fetch
  POST /github.com/<owner>/<repo>/git-upload-pack
  GET  /github.com/<owner>/<repo>/info/refs?service=git-receive-pack   a push
  POST /github.com/<owner>/<repo>/git-receive-pack

Each request is one question to the control plane's ``POST /git/authorize`` over
git-authorize-net, naming the peer address, the repo as the path named it, the git
service and the stage. A push's two requests are asked as a fetch's, since they show
and use the repo's refs; the push itself is a second question, on ``POST /git/push``.

An allowed fetch is passed through as bytes, through the egress proxy over
git-egress-net, where its ingress network makes it client class ``git``. A push is
received here first, by stock git, and sent on only once allowed (``push.py``).

Every other request is refused here whatever the control plane says, and is still
asked, with a service word that is never ``git-upload-pack`` (``git-receive-pack``,
``git-lfs`` or ``none``), so that the control plane denies and audits it and never
raises a card. Which refusals are not asked, and why, and the shape each refusal
takes so that git prints it: proxies/git/DESIGN.md.

No package beyond the standard library and git itself: the service holds tokens and
has an upstream, so the fewer moving parts the better.
"""
from __future__ import annotations

import base64
import http.client
import http.server
import io
import ipaddress
import os
import re
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from typing import NamedTuple

import push
import shared

#: The most a timeout setting may be, in seconds. Below ``threading.TIMEOUT_MAX``:
#: ``subprocess`` waits on its pipes with ``poll(2)``, whose limit is a 32-bit count of
#: milliseconds, and past it raises ``OverflowError`` in the middle of a push.
_TIMEOUT_MAX = min(int(threading.TIMEOUT_MAX), (2**31 - 1) // 1000)


def _number(name: str, default: str, kind=float, *, high: int | None = None):
    """A number above 0, and at most ``high`` where one is given, from the environment,
    or refuse to start (fail closed)."""
    raw = os.environ.get(name, default)
    try:
        value = kind(raw)
        if not value > 0 or (high is not None and value > high):
            raise ValueError
    except ValueError:
        if kind is int:
            expected = "a whole number from 1 " + ("up" if high is None else f"to {high}")
        else:
            expected = "a number above 0" + ("" if high is None else f" and at most {high}")
        raise SystemExit(f"git-service: {name}={raw!r} is not {expected}. "
                         f"Refusing to start (fail closed).") from None
    return value


#: The sandbox-net address this service listens on, and nothing else: a wildcard
#: would serve it on git-authorize-net and git-egress-net too. ``check_bind`` refuses
#: a wildcard and any address outside ``SANDBOX_NET``.
BIND = os.environ.get("GIT_BIND", "")
PORT = _number("GIT_PORT", "8120", int, high=65535)
#: sandbox-net's subnet; held equal to compose by tests/test_topology.py.
SANDBOX_NET = os.environ.get("GIT_SANDBOX_NET", "172.30.0.0/24")
#: The control plane's git listener, by address (its git-authorize-net pin).
CONTROL_URL = os.environ.get("GIT_CONTROL_URL", "http://172.23.0.2:8093").rstrip("/")
#: How long one question may take. An advertisement may be HELD for a human, up to
#: the control plane's CONTROL_HOLD_TIMEOUT (120 s), so this outlasts it, as the
#: egress proxy's EGRESS_CONTROL_TIMEOUT does (tests/test_topology.py).
CONTROL_TIMEOUT = _number("GIT_CONTROL_TIMEOUT", "130", high=_TIMEOUT_MAX)
#: The egress proxy's git-egress-net pin: never its sandbox-net address, where it
#: refuses this service whatever policy says.
EGRESS_PROXY_URL = os.environ.get("GIT_EGRESS_PROXY_URL", "http://172.22.0.10:8080")
#: A read timeout on the upstream connection. The proxy may HOLD the CONNECT while
#: a human answers a class `git` egress card, up to its EGRESS_CONTROL_TIMEOUT
#: (130 s), so this outlasts that.
UPSTREAM_TIMEOUT = _number("GIT_UPSTREAM_TIMEOUT", "150", high=_TIMEOUT_MAX)
#: The most an upload-pack request body may be, decoded from chunking or not.
BODY_MAX = _number("GIT_BODY_MAX", str(16 * 1024 * 1024), int)
#: How many requests are served at once; a held advertisement holds one.
CONCURRENCY_MAX = _number("GIT_CONCURRENCY_MAX", "8", int)

#: The most a push's request body, its pack, may be. Held on disk, not in memory.
PUSH_BODY_MAX = _number("GIT_PUSH_BODY_MAX", str(100 * 1024 * 1024), int)
#: How many push requests are served at once, apart from the fetches': a held push
#: holds one for as long as its card waits.
PUSH_CONCURRENCY_MAX = _number("GIT_PUSH_CONCURRENCY_MAX", "4", int)
#: How long bringing a repo's mirror up to date may take: the first time, all of it.
REFRESH_TIMEOUT = _number("GIT_REFRESH_TIMEOUT", "600", high=_TIMEOUT_MAX)
#: How long a whole allowed push upstream may take. A constant: the control plane calls
#: a result later than this stalled (control-plane/ingest.py, GIT_PUSH_STALL_GRACE; the
#: two are held in order by tests/test_topology.py).
PUSH_TIMEOUT = 600.0
#: How long a refused push may go on sending before its connection is cut.
LINGER = 30.0

#: Where an owner's tokens are: ``<owner>.read`` and ``<owner>.write``, one line each.
#: Mounted read-only into this service alone (docker-compose.yml, GIT_SECRETS).
SECRETS_DIR = "/run/dockade/git-secrets"
#: The mirrors and the pushes being received, on a volume of this service's alone.
MIRROR_DIR = os.environ.get("GIT_MIRROR_DIR", "/var/lib/git-service")
#: How each allowed push ended, on the volume the control plane drains. Its path is
#: ingest.GIT_PUSH_AUDIT_LOG, held equal by tests/test_topology.py.
PUSH_STREAM = os.environ.get("GIT_PUSH_AUDIT_LOG", "/var/log/git-service/audit.jsonl")
#: GitHub's origin. Constants rather than settings, so the one upstream is not
#: configurable; the tests rebind them to a loopback stub.
UPSTREAM_HOST = "github.com"
UPSTREAM_PORT = 443
UPSTREAM_TLS = True
UPSTREAM_ORIGIN = f"https://{UPSTREAM_HOST}"

SERVICE = "git-upload-pack"
PUSH_SERVICE = "git-receive-pack"
_WILDCARDS = ("", "0.0.0.0", "::", "*")  # noqa: S104
#: The request headers passed upstream: git's own. Never the client's
#: Authorization or Cookie; the token, where there is one, is this service's.
PASS_REQUEST = ("Accept", "Accept-Encoding", "Accept-Language", "Content-Type",
                "Content-Encoding", "Git-Protocol", "User-Agent")
PASS_RESPONSE = ("Content-Type", "Content-Encoding", "Content-Length", "Cache-Control",
                 "Expires", "Pragma")
#: How much of a path an ask carries as its repo; the control plane quotes less.
_ASK_REPO_MAX = 1024
_CHUNK = 64 * 1024
_PUSH_RESULT = f"application/x-{PUSH_SERVICE}-result"


# ── the repo, normalised as the control plane does ─────────────────────────
#
# A copy of control-plane/policy.py's ``_split_repo``, ``_repo_name_error`` and
# ``_normalize_repo``, held equal to them by tests/test_git_service.py: the control
# plane authorises the repo it normalises, so the repo fetched must be built from the
# same normal form (proxies/git/DESIGN.md, "The copy of the normaliser").

REPO_HOST = "github.com"
_REPO_OWNER_RE = re.compile(r"[a-z0-9-]{1,39}")
_REPO_NAME_RE = re.compile(r"[a-z0-9._-]{1,100}")
_REPO_QUOTE_MAX = 200


def _quoted(raw: object) -> str:
    return repr(str(raw)[:_REPO_QUOTE_MAX])


def _unencodable(raw: str) -> bool:
    return raw.encode("utf-8", "backslashreplace").decode() != raw


def _split_repo(raw: object) -> tuple[str, str, str] | str:
    if not isinstance(raw, str):
        return "the repo is not a string"
    if _unencodable(raw):
        return f"the repo {_quoted(raw)} holds a lone surrogate, which has no UTF-8 form"
    if not raw.isascii():
        return (f"{_quoted(raw)} holds a character outside ASCII; GitHub's owner and "
                f"repo names are ASCII")
    parts = raw.lower().split("/")
    if len(parts) != 3:
        return (f"{_quoted(raw)} is not a repo — expected {REPO_HOST}/owner/repo, "
                f"three segments")
    host, owner, name = parts
    if host != REPO_HOST:
        return (f"{_quoted(raw)} names host {_quoted(host)}; the git surface serves "
                f"{REPO_HOST} only")
    if not _REPO_OWNER_RE.fullmatch(owner):
        return (f"{_quoted(raw)} has owner {_quoted(owner)} — an owner takes letters, "
                f"digits and '-', at most 39 characters")
    return host, owner, name


def _repo_name_error(raw: object, name: str) -> str | None:
    if name in (".", "..") or not _REPO_NAME_RE.fullmatch(name):
        return (f"{_quoted(raw)} has repo name {_quoted(name)} — a repo name takes "
                f"letters, digits, '.', '_' and '-', at most 100 characters, and is "
                f"not '.' or '..'")
    return None


def _normalize_repo(raw: object) -> tuple[str | None, str | None]:
    split = _split_repo(raw)
    if isinstance(split, str):
        return None, split
    host, owner, name = split
    if name.endswith(".git"):
        name = name[:-len(".git")]
    error = _repo_name_error(raw, name)
    if error is not None:
        return None, error
    return f"{host}/{owner}/{name}", None


# ── routes ─────────────────────────────────────────────────────────────────

class Route(NamedTuple):
    """What one request is. ``word`` is the service it is asked as; only one with
    ``why`` None is served, and ``push`` says which half serves it. ``shape`` is how a
    refusal is written: ``advertise`` an ERR pkt-line in ``svc``'s advertisement,
    ``result`` an ERR pkt-line in an upload-pack result, ``band`` a side-band message in
    a receive-pack result, ``plain`` a 403 text/plain."""
    stage: str
    word: str
    ask_repo: str
    repo: str | None
    shape: str
    svc: str
    why: str | None
    push: bool = False


_ONLY = ("only git over smart HTTP is served: GET <repo>/info/refs?service=<service> and "
         "POST <repo>/<service>, for git-upload-pack and git-receive-pack")


def classify(method: str, target: str) -> Route:
    """The route of a request line's method and target."""
    path, _, query = target.partition("?")
    stage = {"GET": "advertise", "POST": "upload"}.get(method, "none")
    svc = urllib.parse.parse_qs(query).get("service", [""])[0] if query else ""
    if path.endswith("/info/refs"):
        repo_text, tail = path[1:-len("/info/refs")], "info/refs"
    elif path.endswith(("/git-upload-pack", "/git-receive-pack")):
        repo_text, _, tail = path[1:].rpartition("/")
    else:
        repo_text, tail = path[1:], ""
    ask_repo = repo_text[:_ASK_REPO_MAX]

    if method == "GET" and tail == "info/refs" and svc in (SERVICE, PUSH_SERVICE):
        shape = "advertise"
    elif tail == SERVICE and method == "POST":
        shape, svc = "result", SERVICE
    elif tail == PUSH_SERVICE and method == "POST":
        shape, svc = "band", PUSH_SERVICE
    else:
        shape = "plain"

    def refused(word: str, why: str) -> Route:
        return Route(stage, word, ask_repo, None, shape, svc, why)

    if "/info/lfs/" in f"{path}/":
        lfs_repo = path[1:].split("/info/lfs", 1)[0][:_ASK_REPO_MAX]
        return Route(stage, "git-lfs", lfs_repo, None, "plain", "",
                     "Git LFS is refused: this service serves git fetch and push only")
    is_push = PUSH_SERVICE in (tail, svc)
    service, word = (PUSH_SERVICE, PUSH_SERVICE) if is_push else (SERVICE, "none")
    if (method, tail, query) not in (("GET", "info/refs", f"service={service}"),
                                     ("POST", service, "")):
        return refused(word, f"{method} {path[:200]!r} is refused; {_ONLY}")
    repo, why = _normalize_repo(repo_text)
    if repo is None:
        return refused(word, why)
    # Asked as a fetch either way (the module docstring).
    return Route(stage, SERVICE, ask_repo, repo, shape, svc, None, is_push)


# ── asking the control plane ───────────────────────────────────────────────

class Answer(NamedTuple):
    decision: str
    reason: str


def ask(client: str, repo: str, service: str, stage: str) -> Answer:
    """One ``POST /git/authorize``. Anything but a well-formed allow is a deny, with
    the reason why."""
    body = shared.question(CONTROL_URL, CONTROL_TIMEOUT, "/git/authorize", {
        "client": client, "repo": repo, "service": service, "stage": stage})
    if isinstance(body, str):
        return Answer("deny", body)
    return Answer(body["decision"], body["reason"])


# ── upstream ───────────────────────────────────────────────────────────────

def _token(owner: str, kind: str) -> str | None:
    """The owner's ``kind`` token if it is one header-safe line. The push half reads its
    own (``shared.token``) and base64 makes any text safe there, so a malformed one is
    GitHub's to refuse."""
    token = shared.token(SECRETS_DIR, owner, kind)
    if token is not None and not re.fullmatch(r"[\x21-\x7e]{1,1024}", token):
        _log(event="token-malformed", owner=owner, kind=kind)
        return None
    return token


def _upstream_connection() -> http.client.HTTPConnection:
    proxy = urllib.parse.urlsplit(EGRESS_PROXY_URL)
    if UPSTREAM_TLS:
        conn = http.client.HTTPSConnection(proxy.hostname, proxy.port or 80,
                                           timeout=UPSTREAM_TIMEOUT,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(proxy.hostname, proxy.port or 80,
                                          timeout=UPSTREAM_TIMEOUT)
    conn.set_tunnel(UPSTREAM_HOST, UPSTREAM_PORT)
    return conn


# ── the handler ────────────────────────────────────────────────────────────

_SLOTS = threading.BoundedSemaphore(CONCURRENCY_MAX)
_PUSH_SLOTS = threading.BoundedSemaphore(PUSH_CONCURRENCY_MAX)


_log = shared.log


def _push_config() -> push.Config:
    return push.Config(
        control_url=CONTROL_URL, control_timeout=CONTROL_TIMEOUT,
        proxy_url=EGRESS_PROXY_URL, origin=UPSTREAM_ORIGIN,
        upstream_timeout=UPSTREAM_TIMEOUT, refresh_timeout=REFRESH_TIMEOUT,
        push_timeout=PUSH_TIMEOUT, secrets_dir=SECRETS_DIR, mirror_dir=MIRROR_DIR,
        stream_path=PUSH_STREAM)


def _pkt(data: bytes) -> bytes:
    return b"%04x" % (len(data) + 4) + data


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "dockade-git-service"
    sys_version = ""
    timeout = UPSTREAM_TIMEOUT

    def __getattr__(self, name: str):
        # Every method lands in one handler, so a PUT or a made-up verb is refused
        # and asked like any other shape rather than answered 501 unasked.
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    def log_message(self, format, *args):
        pass

    def log_error(self, format, *args):
        # http.server's own refusals (414, 400, 431, a timed-out request line) are
        # answered before _handle, so they are never asked: logged here instead.
        _log(event="refused", client=self.client_address[0], asked=False,
             why=(format % args)[:300])

    def _handle(self) -> None:
        self.close_connection = True
        route = classify(self.command, self.path)
        client = self.client_address[0]
        slots, cap = ((_PUSH_SLOTS, f"pushes in flight (GIT_PUSH_CONCURRENCY_MAX="
                                    f"{PUSH_CONCURRENCY_MAX})") if route.push else
                      (_SLOTS, f"git requests in flight (GIT_CONCURRENCY_MAX="
                               f"{CONCURRENCY_MAX})"))
        if not slots.acquire(blocking=False):
            # Not asked: asking would spend what the cap protects (DESIGN.md).
            self._refuse(route, f"too many {cap}; try again", client)
            return
        try:
            (self._serve_push if route.push else self._serve)(route, client)
        finally:
            slots.release()

    def _serve(self, route: Route, client: str) -> None:
        if route.why is not None:
            answer = ask(client, route.ask_repo, route.word, route.stage)
            self._refuse(route, route.why, client, answer=answer)
            return
        body = io.BytesIO()
        if route.stage == "upload":
            why = self._read_body(body, BODY_MAX, "GIT_BODY_MAX")
            if why is not None:
                answer = ask(client, route.ask_repo, "none", route.stage)
                self._refuse(route, why, client, answer=answer)
                return
        answer = ask(client, route.ask_repo, SERVICE, route.stage)
        if answer.decision != "allow":
            self._refuse(route, f"fetch of {route.repo} refused: {answer.reason}", client,
                         answer=answer)
            return
        self._forward(route, body.getvalue(), client)

    def _serve_push(self, route: Route, client: str) -> None:
        _, owner, _ = route.repo.split("/")
        if _token(owner, "write") is None:
            self._refuse_push(route, f"push to {route.repo} refused: no write token is "
                                     f"configured for its owner (the file looked for is "
                                     f"{owner}.write in the git secrets directory, named in "
                                     f"lowercase)", client)
            return
        # The answer shows the repo's refs, and the pack may be a delta against them,
        # so this needs what a fetch needs. It is no grant to push.
        answer = ask(client, route.ask_repo, SERVICE, route.stage)
        if answer.decision != "allow":
            self._refuse(route, f"push to {route.repo} refused, as its fetch is: "
                                f"{answer.reason}", client, answer=answer)
        elif route.stage == "advertise":
            self._advertise_push(route, client)
        else:
            self._receive(route, client)

    def _refuse_push(self, route: Route, why: str, client: str) -> None:
        """Refuse a push that ``POST /git/push`` will not hear of, asked as a push on
        the other route so that the control plane audits the refusal."""
        answer = ask(client, route.ask_repo, PUSH_SERVICE, route.stage)
        self._refuse(route, why, client, answer=answer)

    def _advertise_push(self, route: Route, client: str) -> None:
        cfg = _push_config()
        why = push.refresh(cfg, route.repo)
        refs = push.advertise(cfg, route.repo) if why is None else None
        if refs is None:
            self._refuse(route, why or "the repo's mirror could not be read", client,
                         upstream="refresh")
            return
        self._answer(f"application/x-{PUSH_SERVICE}-advertisement",
                     _pkt(f"# service={PUSH_SERVICE}\n".encode()) + b"0000" + refs)
        _log(event="served", client=client, repo=route.repo, stage=route.stage, push=True)

    def _receive(self, route: Route, client: str) -> None:
        cfg = _push_config()
        with push.workspace(cfg) as work:
            with open(os.path.join(work, "body"), "w+b") as body, \
                    open(os.path.join(work, "stderr"), "w+b") as stderr:
                why = self._read_body(body, PUSH_BODY_MAX, "GIT_PUSH_BODY_MAX")
                if why is None and self.headers.get("Content-Encoding") is not None:
                    why = "a push with a Content-Encoding is not served"
                if why is not None:
                    self._refuse_push(route, why, client)
                    return
                body.seek(0)
                if body.read(5) == b"0000":
                    # What git sends ahead of a chunked push, to learn whether it may.
                    self._answer(_PUSH_RESULT, b"")
                    return
                # The descriptor's own position, which git reads from: seek() may move
                # only the buffer's.
                os.lseek(body.fileno(), 0, os.SEEK_SET)
                why = push.clone(cfg, route.repo, work)
                if why is not None:
                    self._refuse_push(route, why, client)
                    return
                proc = push.receive(cfg, route.ask_repo, route.repo, client, work, body, stderr)
                answered = self._relay(proc)
                if not answered:
                    self._refuse_push(route, "the push could not be read", client)
                    return
                stderr.seek(0)
                said = shared.one_line(stderr.read(4096).decode("utf-8", "replace"))
            settled = push.verdict(work)
            if settled is None:
                # Refused by git or the hook before the question: a bad object, a pack
                # cut short, a branch that has moved. Asked here, for the audit.
                ask(client, route.ask_repo, PUSH_SERVICE, route.stage)
                settled = {"event": "push-refused", "why": "before the push question",
                           "git": said}
            _log(client=client, repo=route.repo, **settled)

    def _relay(self, proc: subprocess.Popen) -> bool:
        """Pass git's answer on as it comes, or answer False if there was none. Read to
        its end whether or not the client is still there: an allow given after the
        agent's git has gone still pushes (proxies/git/DESIGN.md, "The push half")."""
        there = started = False
        while chunk := proc.stdout.read1(_CHUNK):
            try:
                if not started:
                    there = started = True
                    self.send_response(200)
                    self.send_header("Content-Type", _PUSH_RESULT)
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                if there:
                    self.wfile.write(chunk)
            except OSError:
                there = False
        proc.wait()
        proc.stdout.close()
        return started

    def _read_body(self, sink, cap: int, setting: str) -> str | None:
        """Write the request body into ``sink``, decoded from chunking, or say why it
        cannot be read. Git chunks a body past its http.postBuffer, after a 4-byte probe
        POST."""
        coding = self.headers.get("Transfer-Encoding")
        if coding is not None:
            if coding.strip().lower() != "chunked":
                return f"Transfer-Encoding {coding[:40]!r} is not served"
            return self._read_chunked(sink, cap, setting)
        declared = self.headers.get("Content-Length", "0").strip()
        if not re.fullmatch(r"[0-9]{1,18}", declared):
            return "the Content-Length is not a number"
        if int(declared) > cap:
            return (f"the request body of {declared} bytes is over the {cap}-byte cap "
                    f"({setting})")
        return self._copy(sink, int(declared), "the request body ended early")

    def _copy(self, sink, size: int, short: str) -> str | None:
        while size:
            part = self.rfile.read(min(size, _CHUNK))
            if not part:
                return short
            sink.write(part)
            size -= len(part)
        return None

    def _read_chunked(self, sink, cap: int, setting: str) -> str | None:
        malformed = "the chunked request body is malformed"
        total = 0
        while True:
            digits = self.rfile.readline(1024).split(b";", 1)[0].strip()
            # int() alone also takes a sign, and a negative size would pass the cap and
            # read to the end of the stream.
            if not re.fullmatch(rb"[0-9A-Fa-f]+", digits):
                return malformed
            size = int(digits, 16)
            if size == 0:
                while self.rfile.readline(1024).strip():
                    pass
                return None
            total += size
            if total > cap:
                return (f"the chunked request body is over the {cap}-byte cap "
                        f"({setting})")
            if self._copy(sink, size, malformed) or self.rfile.readline(1024).strip():
                return malformed

    def _forward(self, route: Route, body: bytes, client: str) -> None:
        _, owner, name = route.repo.split("/")
        path = f"/{owner}/{name}.git/"
        path += f"info/refs?service={SERVICE}" if route.stage == "advertise" else SERVICE
        headers = {h: self.headers[h] for h in PASS_REQUEST if self.headers[h] is not None}
        token = _token(owner, "read")
        if token is not None:
            headers["Authorization"] = "Basic " + base64.b64encode(
                f"x-access-token:{token}".encode()).decode()
        conn = _upstream_connection()
        try:
            try:
                conn.request(self.command, path, body=body, headers=headers)
                resp = conn.getresponse()
            except OSError as exc:
                if str(exc).startswith("Tunnel connection failed"):
                    why = (f"the egress proxy refused the CONNECT to {UPSTREAM_HOST} "
                           f"({exc}); {UPSTREAM_HOST} needs an allow for client class `git` "
                           f"(an egress card's lease or rule, or the rules view)")
                else:
                    why = f"could not reach {UPSTREAM_HOST} through the egress proxy ({exc})"
                self._refuse(route, why, client, upstream="unreachable")
                return
            if resp.status in (401, 407):
                held = "the token configured for it does not reach the repo" if token \
                    else (f"no read token is configured for its owner (the file "
                          f"looked for is {owner}.read in the git secrets directory, "
                          f"named in lowercase)")
                self._refuse(route, f"{UPSTREAM_HOST} answered {resp.status} for "
                                    f"{route.repo}: it does not exist, or it is private "
                                    f"and {held}", client, upstream=resp.status)
                return
            if 300 <= resp.status < 400:
                self._refuse(route, f"{UPSTREAM_HOST} redirected {route.repo} to "
                                    f"{resp.getheader('Location', '(no location)')!r}; "
                                    f"redirects are not followed, so point the remote "
                                    f"there", client, upstream=resp.status)
                return
            if resp.status != 200:
                self._refuse(route, f"{UPSTREAM_HOST} answered HTTP {resp.status} for "
                                    f"{route.repo}", client, upstream=resp.status)
                return
            self._stream(resp)
            _log(event="served", client=client, repo=route.repo, stage=route.stage,
                 upstream=resp.status)
        finally:
            conn.close()

    def _stream(self, resp: http.client.HTTPResponse) -> None:
        """Pass the upstream answer on as it arrives, never buffered whole: a clone's
        pack can be far larger than this container's memory cap."""
        self.send_response(200)
        for name in PASS_RESPONSE:
            value = resp.getheader(name)
            if value is not None:
                self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        while chunk := resp.read1(_CHUNK):
            self.wfile.write(chunk)
        self.wfile.flush()

    def _refuse(self, route: Route, why: str, client: str, *,
                answer: Answer | None = None, upstream: object = None) -> None:
        """Refuse in the shape git prints (proxies/git/DESIGN.md, "Refusal shapes").
        Never 401: git would ask for credentials."""
        message = shared.one_line(f"dockade git service: {why}") + "\n"
        if route.shape == "plain":
            self._answer("text/plain; charset=utf-8", message.encode(), 403)
        elif route.shape == "band":
            # Band 3, a fatal message: an ERR is not printed here.
            self._answer(_PUSH_RESULT, _pkt(b"\x03" + message.encode()))
        else:
            kind = "advertisement" if route.shape == "advertise" else "result"
            self._answer(f"application/x-{route.svc}-{kind}", _pkt(f"ERR {message}".encode()))
        _log(event="refused", client=client, method=self.command, path=self.path[:300],
             word=route.word, stage=route.stage, asked=answer is not None,
             decision=answer.decision if answer else None,
             control=answer.reason if answer else None, upstream=upstream, why=why)
        if route.shape == "band":
            self._linger()

    def _linger(self) -> None:
        """Take in what a refused push is still sending. Closed at once, the connection
        would be reset, and git would print that instead of the reason."""
        try:
            self.connection.settimeout(LINGER)
            until = time.monotonic() + LINGER
            while self.rfile.read1(_CHUNK) and time.monotonic() < until:
                pass
        except OSError:
            pass

    def _answer(self, ctype: str, data: bytes, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)


# ── start ──────────────────────────────────────────────────────────────────

def check_bind() -> None:
    """Refuse to start on a wildcard or an address outside sandbox-net."""
    if BIND in _WILDCARDS:
        raise SystemExit(f"git-service: GIT_BIND={BIND!r} is a wildcard, which would serve "
                         f"git on git-authorize-net and git-egress-net too. Bind the "
                         f"sandbox-net address. Refusing to start (fail closed).")
    try:
        inside = ipaddress.ip_address(BIND) in ipaddress.ip_network(SANDBOX_NET)
    except ValueError as exc:
        raise SystemExit(f"git-service: GIT_BIND={BIND!r} or GIT_SANDBOX_NET="
                         f"{SANDBOX_NET!r} does not parse ({exc}). Refusing to start "
                         f"(fail closed).") from None
    if not inside:
        raise SystemExit(f"git-service: GIT_BIND={BIND!r} is outside sandbox-net "
                         f"({SANDBOX_NET}). Refusing to start (fail closed).")


def main() -> None:
    check_bind()
    push.prepare(_push_config())
    server = http.server.ThreadingHTTPServer((BIND, PORT), Handler)
    server.daemon_threads = True
    _log(event="start", bind=BIND, port=PORT, control=CONTROL_URL,
         egress_proxy=EGRESS_PROXY_URL)
    server.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
