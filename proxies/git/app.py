# SPDX-License-Identifier: Apache-2.0
"""The git service — a fetch-only smart-HTTP pass-through on sandbox-net.

Serves ``git-upload-pack`` and nothing else, for repos on github.com:

  GET  /github.com/<owner>/<repo>/info/refs?service=git-upload-pack   stage advertise
  POST /github.com/<owner>/<repo>/git-upload-pack                     stage upload

Each request is one question to the control plane's ``POST /git/authorize`` over
git-authorize-net, naming the peer address, the repo as the path named it, the git
service and the stage; only an allow goes upstream, through the egress proxy over
git-egress-net, where its ingress network makes it client class ``git``. The request
is passed through as bytes: nothing here parses git's wire protocol.

Every other request is refused here whatever the control plane says, and is still
asked, with a service word that is never ``git-upload-pack`` (``git-receive-pack``,
``git-lfs`` or ``none``), so that the control plane denies and audits it and never
raises a card. Which refusals are not asked, and why, and the shape each refusal
takes so that git prints it: proxies/git/DESIGN.md.

Stdlib only, as the egress proxy's addon is: the service holds read tokens and has
an upstream, so the fewer moving parts the better.
"""
from __future__ import annotations

import base64
import http.client
import http.server
import ipaddress
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.parse
from typing import NamedTuple


def _number(name: str, default: str, kind=float):
    """A positive number from the environment, or refuse to start (fail closed)."""
    raw = os.environ.get(name, default)
    try:
        value = kind(raw)
        if not value > 0:
            raise ValueError
    except ValueError:
        raise SystemExit(f"git-service: {name}={raw!r} is not a number above 0. "
                         f"Refusing to start (fail closed).") from None
    return value


#: The sandbox-net address this service listens on, and nothing else: a wildcard
#: would serve it on git-authorize-net and git-egress-net too. ``check_bind`` refuses
#: a wildcard and any address outside ``SANDBOX_NET``.
BIND = os.environ.get("GIT_BIND", "")
PORT = _number("GIT_PORT", "8120", int)
#: sandbox-net's subnet; held equal to compose by tests/test_topology.py.
SANDBOX_NET = os.environ.get("GIT_SANDBOX_NET", "172.30.0.0/24")
#: The control plane's git listener, by address (its git-authorize-net pin).
CONTROL_URL = os.environ.get("GIT_CONTROL_URL", "http://172.23.0.2:8093").rstrip("/")
#: How long one question may take. An advertisement may be HELD for a human, up to
#: the control plane's CONTROL_HOLD_TIMEOUT (120 s), so this outlasts it, as the
#: egress proxy's EGRESS_CONTROL_TIMEOUT does (tests/test_topology.py).
CONTROL_TIMEOUT = _number("GIT_CONTROL_TIMEOUT", "130")
#: The egress proxy's git-egress-net pin: never its sandbox-net address, where it
#: refuses this service whatever policy says.
EGRESS_PROXY_URL = os.environ.get("GIT_EGRESS_PROXY_URL", "http://172.22.0.10:8080")
#: A read timeout on the upstream connection. The proxy may HOLD the CONNECT while
#: a human answers a class `git` egress card, up to its EGRESS_CONTROL_TIMEOUT
#: (130 s), so this outlasts that.
UPSTREAM_TIMEOUT = _number("GIT_UPSTREAM_TIMEOUT", "150")
#: The most an upload-pack request body may be, decoded from chunking or not.
BODY_MAX = _number("GIT_BODY_MAX", str(16 * 1024 * 1024), int)
#: How many requests are served at once; a held advertisement holds one.
CONCURRENCY_MAX = _number("GIT_CONCURRENCY_MAX", "8", int)

#: Where a read token for an owner is: ``<owner>.read``, one line. Mounted read-only
#: into this service alone (docker-compose.yml, GIT_SECRETS).
SECRETS_DIR = "/run/dockade/git-secrets"
#: GitHub's origin. Constants rather than settings, so the one upstream is not
#: configurable; the tests rebind them to a loopback stub.
UPSTREAM_HOST = "github.com"
UPSTREAM_PORT = 443
UPSTREAM_TLS = True

SERVICE = "git-upload-pack"
_WILDCARDS = ("", "0.0.0.0", "::", "*")  # noqa: S104
#: The request headers passed upstream: git's own. Never the client's
#: Authorization or Cookie; the token, where there is one, is this service's.
PASS_REQUEST = ("Accept", "Accept-Encoding", "Accept-Language", "Content-Type",
                "Content-Encoding", "Git-Protocol", "User-Agent")
PASS_RESPONSE = ("Content-Type", "Content-Encoding", "Content-Length", "Cache-Control",
                 "Expires", "Pragma")
#: How much of a path an ask carries as its repo; the control plane quotes less.
_ASK_REPO_MAX = 1024
_MESSAGE_MAX = 1000
_CHUNK = 64 * 1024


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
    """What one request is. ``word`` is the service it is asked as; only
    ``SERVICE`` with ``why`` None is served. ``shape`` is how a refusal is written:
    ``advertise`` an ERR pkt-line in ``svc``'s advertisement, ``result`` an ERR
    pkt-line in an upload-pack result, ``plain`` a 403 text/plain."""
    stage: str
    word: str
    ask_repo: str
    repo: str | None
    shape: str
    svc: str
    why: str | None


_ONLY = ("only smart-HTTP fetch is served: GET <repo>/info/refs?service=git-upload-pack "
         "and POST <repo>/git-upload-pack")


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

    if method == "GET" and tail == "info/refs" and svc in (SERVICE, "git-receive-pack"):
        shape = "advertise"
    elif tail == SERVICE and method == "POST":
        shape, svc = "result", SERVICE
    else:
        shape = "plain"

    def refused(word: str, why: str) -> Route:
        return Route(stage, word, ask_repo, None, shape, svc, why)

    if "/info/lfs/" in f"{path}/":
        lfs_repo = path[1:].split("/info/lfs", 1)[0][:_ASK_REPO_MAX]
        return Route(stage, "git-lfs", lfs_repo, None, "plain", "",
                     "Git LFS is refused: this service serves git fetch only")
    if tail == "git-receive-pack" or svc == "git-receive-pack":
        return refused("git-receive-pack", "push is refused: this service serves fetch "
                                           "(git-upload-pack) only")
    served = ((method, tail, query) == ("GET", "info/refs", f"service={SERVICE}")
              or (method, tail, query) == ("POST", SERVICE, ""))
    if not served:
        return refused("none", f"{method} {path[:200]!r} is refused; {_ONLY}")
    repo, why = _normalize_repo(repo_text)
    if repo is None:
        return refused("none", why)
    return Route(stage, SERVICE, ask_repo, repo, shape, svc, None)


# ── asking the control plane ───────────────────────────────────────────────

class Answer(NamedTuple):
    decision: str
    reason: str


def ask(client: str, repo: str, service: str, stage: str) -> Answer:
    """One ``POST /git/authorize``. Anything but a well-formed allow is a deny, with
    the reason why. The body is bytes, so it goes with a Content-Length: the listener
    refuses a POST without one (411)."""
    payload = json.dumps({"client": client, "repo": repo, "service": service,
                          "stage": stage}).encode()
    url = urllib.parse.urlsplit(CONTROL_URL)
    conn = http.client.HTTPConnection(url.hostname, url.port or 80,
                                      timeout=CONTROL_TIMEOUT)
    try:
        conn.request("POST", "/git/authorize", body=payload,
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        status, data = resp.status, resp.read(64 * 1024)
    except TimeoutError:
        return Answer("deny", f"the control plane did not answer within "
                              f"{CONTROL_TIMEOUT:g} s (GIT_CONTROL_TIMEOUT)")
    except OSError as exc:
        return Answer("deny", f"the control plane is unreachable ({exc})")
    finally:
        conn.close()
    if status != 200:
        return Answer("deny", f"the control plane refused the question (HTTP {status})")
    try:
        body = json.loads(data)
        decision, reason = body["decision"], body["reason"]
    except (ValueError, TypeError, KeyError):
        decision = reason = None
    if decision not in ("allow", "deny") or not isinstance(reason, str):
        return Answer("deny", "the control plane's answer was malformed")
    return Answer(decision, reason)


# ── upstream ───────────────────────────────────────────────────────────────

def _token(owner: str) -> str | None:
    """The read token configured for ``owner``, read per request so a rotation needs
    no restart; None when there is none or it is not one header-safe line."""
    try:
        with open(os.path.join(SECRETS_DIR, f"{owner}.read"), encoding="utf-8") as fh:
            token = fh.read().strip()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as exc:
        _log(event="token-unreadable", owner=owner, error=str(exc))
        return None
    if not re.fullmatch(r"[\x21-\x7e]{1,1024}", token):
        _log(event="token-malformed", owner=owner)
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


def _log(**fields) -> None:
    """One JSON line to stdout: the service's log, beside the control plane's audit of
    every decision it was asked for."""
    print(json.dumps({"ts": round(time.time(), 3), **fields}), flush=True)


def _pkt(text: str) -> bytes:
    data = text.encode()
    return b"%04x" % (len(data) + 4) + data


def _one_line(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", text)[:_MESSAGE_MAX]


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
        if not _SLOTS.acquire(blocking=False):
            # Not asked: asking would spend what the cap protects (DESIGN.md).
            self._refuse(route, f"too many git requests in flight (GIT_CONCURRENCY_MAX="
                                f"{CONCURRENCY_MAX}); try again", client)
            return
        try:
            self._serve(route, client)
        finally:
            _SLOTS.release()

    def _serve(self, route: Route, client: str) -> None:
        if route.why is not None:
            answer = ask(client, route.ask_repo, route.word, route.stage)
            self._refuse(route, route.why, client, answer=answer)
            return
        body = b""
        if route.stage == "upload":
            body, why = self._read_body()
            if why is not None:
                answer = ask(client, route.ask_repo, "none", route.stage)
                self._refuse(route, why, client, answer=answer)
                return
        answer = ask(client, route.ask_repo, SERVICE, route.stage)
        if answer.decision != "allow":
            self._refuse(route, f"fetch of {route.repo} refused: {answer.reason}", client,
                         answer=answer)
            return
        self._forward(route, body, client)

    def _read_body(self) -> tuple[bytes, str | None]:
        """The request body, decoded from chunking, or why it cannot be read. Git
        chunks a body past its http.postBuffer, after a 4-byte probe POST."""
        coding = self.headers.get("Transfer-Encoding")
        if coding is not None:
            if coding.strip().lower() != "chunked":
                return b"", f"Transfer-Encoding {coding[:40]!r} is not served"
            return self._read_chunked()
        declared = self.headers.get("Content-Length", "0").strip()
        if not declared.isdigit():
            return b"", "the Content-Length is not a number"
        if int(declared) > BODY_MAX:
            return b"", (f"the request body of {declared} bytes is over the "
                         f"{BODY_MAX}-byte cap (GIT_BODY_MAX)")
        body = self.rfile.read(int(declared))
        if len(body) != int(declared):
            return b"", "the request body ended early"
        return body, None

    def _read_chunked(self) -> tuple[bytes, str | None]:
        body = bytearray()
        while True:
            line = self.rfile.readline(1024)
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                return b"", "the chunked request body is malformed"
            if size == 0:
                while self.rfile.readline(1024).strip():
                    pass
                return bytes(body), None
            if len(body) + size > BODY_MAX:
                return b"", (f"the chunked request body is over the {BODY_MAX}-byte cap "
                             f"(GIT_BODY_MAX)")
            chunk = self.rfile.read(size)
            if len(chunk) != size or self.rfile.readline(1024).strip():
                return b"", "the chunked request body is malformed"
            body += chunk

    def _forward(self, route: Route, body: bytes, client: str) -> None:
        _, owner, name = route.repo.split("/")
        path = f"/{owner}/{name}.git/"
        path += f"info/refs?service={SERVICE}" if route.stage == "advertise" else SERVICE
        headers = {h: self.headers[h] for h in PASS_REQUEST if self.headers[h] is not None}
        token = _token(owner)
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
        message = _one_line(f"dockade git service: {why}")
        if route.shape == "plain":
            status, ctype = 403, "text/plain; charset=utf-8"
            data = (message + "\n").encode()
        else:
            status = 200
            ctype = (f"application/x-{route.svc}-advertisement"
                     if route.shape == "advertise" else f"application/x-{SERVICE}-result")
            data = _pkt(f"ERR {message}\n")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        _log(event="refused", client=client, method=self.command, path=self.path[:300],
             word=route.word, stage=route.stage, asked=answer is not None,
             decision=answer.decision if answer else None,
             control=answer.reason if answer else None, upstream=upstream, why=why)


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
    server = http.server.ThreadingHTTPServer((BIND, PORT), Handler)
    server.daemon_threads = True
    _log(event="start", bind=BIND, port=PORT, control=CONTROL_URL,
         egress_proxy=EGRESS_PROXY_URL)
    server.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
