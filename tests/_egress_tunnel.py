# SPDX-License-Identifier: Apache-2.0
"""Runs the egress addon under real mitmproxy and tries to get bytes through a CONNECT
tunnel that policy did not allow by name, for ``make check-egress-tunnel`` and ``make
verify-build``.

The unit tests stub mitmproxy, so they show what ``next_layer`` sets and not what
mitmproxy does with it, nor which bytes it would relay without it. So each case below
is a client talking to ``mitmdump`` as the image's ENTRYPOINT starts it, with a stub
``/authorize`` that allows one name and an upstream that counts its connections. All of
it is on loopback. A refused case must open no upstream connection and leave its one
``deny`` row, or none where mitmproxy itself closes the tunnel; a working case must
still be answered by the upstream.

Runs in the built image, on the mitmproxy and Python it ships:

    docker run --rm -i --network none --entrypoint python3 dockade-egress-proxy - \\
        < tests/_egress_tunnel.py

Without Docker, in a venv with the mitmproxy the Dockerfile pins, on the checkout's
addon: ``<venv>/bin/python tests/_egress_tunnel.py proxies/egress/addon.py``.
"""
from __future__ import annotations

import contextlib
import datetime
import http.server
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import NamedTuple

#: The Dockerfile's ENTRYPOINT, less the program and with the three values this run sets
#: itself as fields. tests/test_topology.py holds the two equal.
FLAGS = ("--mode", "regular", "--listen-host", "{host}", "--listen-port", "{port}",
         "-s", "{addon}", "--set", "connection_strategy=lazy", "--set", "flow_detail=1")
#: Where the image has the addon.
ADDON = "/opt/egress/addon.py"

LOOPBACK = "127.0.0.1"
#: The one name ``/authorize`` allows. It has to resolve to loopback with no network.
ALLOWED = "localhost"
#: The name a fronting client asserts. Never resolved.
FRONTED = "fronted.example"
#: How long a client waits for an answer, and the run for the addon to load.
DEADLINE = 10.0
STARTUP = 60.0
#: Between the parts of a split write, so that mitmproxy reads them one at a time; and
#: after a client is done, for a dial it caused to reach the upstream.
PAUSE = 0.3

REQUEST = f"GET / HTTP/1.1\r\nHost: {FRONTED}\r\n\r\n".encode()
ALLOWED_REQUEST = f"GET / HTTP/1.1\r\nHost: {ALLOWED}\r\n\r\n".encode()
BODY = b"from the upstream"
#: How many clients ``half_close_after_100_kb`` runs.
HALF_CLOSERS = 20

MISMATCH = "SNI does not match the authorized CONNECT authority"
MISSING = "no SNI for the authorized CONNECT authority"
NOT_ONE_NAME = "the handshake's SNI extensions do not give one name to check"
NOT_TLS = "the CONNECT tunnel does not start with a TLS handshake"


# ── the two ends ─────────────────────────────────────────────────────────────────

class Wire:
    """A client's TCP connection. ``reshape`` turns the first write into the pieces
    that go out one at a time."""

    def __init__(self, port: int, reshape: Callable[[bytes], list[bytes]] | None = None):
        self.sock = socket.create_connection((LOOPBACK, port), timeout=DEADLINE)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.reshape = reshape

    def send(self, data: bytes) -> None:
        pieces = self.reshape(data) if self.reshape else [data]
        self.reshape = None
        # A proxy that has closed by the second piece shows in what ``recv`` returns.
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            for i, piece in enumerate(pieces):
                if i:
                    time.sleep(PAUSE)
                self.sock.sendall(piece)

    def recv(self) -> bytes:
        """What came next, or b"" once the other end closed. A timeout raises: a
        connection left open is not a refusal."""
        try:
            return self.sock.recv(65536)
        except ConnectionResetError:
            return b""


class Tls:
    """TLS over a ``Wire``, or over another ``Tls``."""

    def __init__(self, below: Wire | Tls, sni: str | None, context: ssl.SSLContext):
        self.below = below
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_hostname=sni)
        self._run(self.tls.do_handshake)

    def _run(self, step: Callable[[], object]) -> object:
        while True:
            try:
                result = step()
            except ssl.SSLWantReadError:
                self._flush()
                data = self.below.recv()
                if data:
                    self.incoming.write(data)
                else:
                    self.incoming.write_eof()
                continue
            finally:
                self._flush()
            return result

    def _flush(self) -> None:
        if data := self.outgoing.read():
            self.below.send(data)

    def send(self, data: bytes) -> None:
        self._run(lambda: self.tls.write(data))

    def recv(self) -> bytes:
        try:
            return self._run(lambda: self.tls.read(65536))
        except (ssl.SSLEOFError, ssl.SSLZeroReturnError):
            return b""


def read_all(end: Wire | Tls) -> bytes:
    got = b""
    while data := end.recv():
        got += data
    return got


def soon(wire: Wire, end: Wire | Tls) -> bytes:
    """What comes back within a moment, for a case where when the proxy closes is not
    what is checked: only that nothing comes back or is dialled."""
    wire.sock.settimeout(PAUSE)
    try:
        return read_all(end)
    except TimeoutError:
        return b""


class Upstream:
    """Answers one request head with one response, over TLS when given a context, and
    counts the connections it accepts. After a 101 it echoes one message."""

    def __init__(self, context: ssl.SSLContext | None = None):
        self.context = context
        self.dials = 0
        self.listener = socket.create_server((LOOPBACK, 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            conn, _ = self.listener.accept()
            self.dials += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(DEADLINE)
        with contextlib.suppress(OSError), conn:
            if self.context:
                conn = self.context.wrap_socket(conn, server_side=True)
            with conn:
                request = b""
                while b"\r\n\r\n" not in request and (data := conn.recv(65536)):
                    request += data
                if b"Upgrade: echo" in request:
                    conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                                 b"Connection: Upgrade\r\nUpgrade: echo\r\n\r\n")
                    conn.sendall(conn.recv(65536))
                elif request:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                                 b"Content-Length: %d\r\n\r\n%s" % (len(BODY), BODY))


class Authorize(http.server.BaseHTTPRequestHandler):
    """The control plane's ``/authorize``, allowing ``ALLOWED`` and its address."""

    def do_POST(self) -> None:
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        allowed = asked["host"] in (ALLOWED, LOOPBACK)
        reply = json.dumps({"decision": "allow" if allowed else "deny",
                            "reason": "stub"}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *_args) -> None:
        pass


def certificate(directory: Path) -> Path:
    """A self-signed certificate for every name a case can dial the upstream by, which
    the run tells mitmproxy to trust: without the guard, nothing else stops a relay."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, ALLOWED)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName(ALLOWED), x509.DNSName(FRONTED),
                 x509.IPAddress(ipaddress.ip_address(LOOPBACK))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    path = directory / "upstream.pem"
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption())
        + cert.public_bytes(serialization.Encoding.PEM))
    return path


# ── the proxy ────────────────────────────────────────────────────────────────────

class Proxy(NamedTuple):
    port: int
    tunnel: Upstream
    plain: Upstream
    audit: Path
    verifying: ssl.SSLContext
    trusting: ssl.SSLContext

    def connect(self, reshape=None, host: str = ALLOWED, over: Callable | None = None):
        """A tunnel to ``host``, once the proxy has answered the CONNECT with 200."""
        end = Wire(self.port)
        if over:
            end = over(end)
        end.send(f"CONNECT {host}:{self.tunnel.port} HTTP/1.1\r\n\r\n".encode())
        answer = b""
        while b"\r\n\r\n" not in answer:
            data = end.recv()
            if not data:
                break
            answer += data
        if not answer.startswith(b"HTTP/1.1 200 "):
            raise AssertionError(f"the CONNECT was answered {answer[:80]!r}")
        if isinstance(end, Wire):
            end.reshape = reshape
        return end

    def tls(self, below, sni: str | None, context: ssl.SSLContext | None = None) -> Tls:
        """A handshake by a client that takes any certificate, unless told otherwise."""
        return Tls(below, sni, context or self.trusting)

    def rows(self) -> list[dict]:
        return [row for line in self.audit.read_text().splitlines()
                if (row := json.loads(line))["decision"] != "startup"]


def free_port() -> int:
    with socket.create_server((LOOPBACK, 0)) as probe:
        return probe.getsockname()[1]


@contextlib.contextmanager
def running(addon: str) -> Iterator[Proxy]:
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        pem = certificate(directory)
        serving = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        serving.load_cert_chain(pem)
        trusting = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trusting.check_hostname = False
        trusting.verify_mode = ssl.CERT_NONE
        control = http.server.ThreadingHTTPServer((LOOPBACK, 0), Authorize)
        threading.Thread(target=control.serve_forever, daemon=True).start()
        proxy = Proxy(free_port(), Upstream(serving), Upstream(), directory / "audit.jsonl",
                      ssl.create_default_context(), trusting)
        env = {k: v for k, v in os.environ.items() if not k.startswith("EGRESS_")} | {
            "EGRESS_CONTROL_PLANE_URL": f"http://{LOOPBACK}:{control.server_port}",
            "EGRESS_AUDIT_LOG": str(proxy.audit),
            # Ports of their own, so the tunnel's is no HTTP port, as shipped.
            "EGRESS_CONNECT_PORTS": str(proxy.tunnel.port),
            "EGRESS_HTTP_PORTS": str(proxy.plain.port),
            # The lifeline needs 443 in the list above, and the upstream is on loopback.
            "EGRESS_LIFELINE_CIDRS": "",
            "EGRESS_PRIVATE_CIDRS": "169.254.0.0/16",
            "EGRESS_METADATA_CHECK": "0",
        }
        flags = [flag.format(host=LOOPBACK, port=proxy.port, addon=addon) for flag in FLAGS]
        log = directory / "mitmdump.log"
        with log.open("wb") as out:
            mitmdump = subprocess.Popen(  # noqa: S603 (this interpreter, fixed args)
                [sys.executable, "-c", "from mitmproxy.tools.main import mitmdump; mitmdump()",
                 *flags, "--set", f"confdir={directory}",
                 "--set", f"ssl_verify_upstream_trusted_ca={pem}"],
                env=env, cwd=directory, stdin=subprocess.DEVNULL, stdout=out,
                stderr=subprocess.STDOUT)
        try:
            # The addon's startup row, not an open port: mitmproxy listens on an address
            # before it loads any script (NOTES.md, "mitmproxy binds an IP-literal
            # listener before any script loads").
            deadline = time.monotonic() + STARTUP
            while not (proxy.audit.exists() and proxy.audit.read_text().endswith("\n")):
                if mitmdump.poll() is not None or time.monotonic() > deadline:
                    raise SystemExit("mitmdump did not start:\n"
                                     + log.read_text(errors="replace"))
                time.sleep(0.1)
            yield proxy
        finally:
            mitmdump.kill()
            mitmdump.wait()
            control.shutdown()


# ── the cases ────────────────────────────────────────────────────────────────────

class Refused(NamedTuple):
    """``client`` must get nothing and cause no dial, leaving the CONNECT's allow, which
    names ``authority``, and one deny at stage ``sni`` that names ``host`` and starts with
    ``reason``. Without a ``reason`` the allow is the only row. ``clients`` is how many
    ``client`` runs in turn, each leaving those rows."""
    name: str
    client: Callable[[Proxy], bytes]
    host: str = ALLOWED
    reason: str | None = None
    clients: int = 1
    authority: str = ALLOWED


class Works(NamedTuple):
    """``client`` must get ``answer`` from one upstream connection."""
    name: str
    client: Callable[[Proxy], bytes]
    answer: bytes = BODY


def after_handshake(sni: str | None, *writes: bytes) -> Callable[[Proxy], bytes]:
    """A client that takes the minted certificate, then sends ``writes``."""
    def client(proxy: Proxy) -> bytes:
        end = proxy.tls(proxy.connect(), sni)
        for i, data in enumerate(writes):
            if i:
                time.sleep(PAUSE)
            end.send(data)
        return read_all(end) if writes else b""
    return client


def verifies(sni: str) -> Callable[[Proxy], bytes]:
    def client(proxy: Proxy) -> bytes:
        try:
            proxy.tls(proxy.connect(), sni, proxy.verifying)
        except ssl.SSLCertVerificationError:
            return b""
        raise AssertionError("the minted certificate was accepted")
    return client


def nested(sni: str | None) -> Callable[[Proxy], bytes]:
    """A second handshake inside the refused one, its SNI the authorized name."""
    def client(proxy: Proxy) -> bytes:
        outer = proxy.tls(proxy.connect(), sni)
        try:
            end = proxy.tls(outer, ALLOWED)
        except ssl.SSLError:  # closed, or answered by an upstream that saw no TLS
            return b""
        end.send(REQUEST)
        return read_all(end)
    return client


def reshaped(sni: str, reshape: Callable[[bytes], list[bytes]]) -> Callable[[Proxy], bytes]:
    """A ClientHello naming ``sni``, sent in the pieces ``reshape`` makes of it."""
    def client(proxy: Proxy) -> bytes:
        try:
            end = proxy.tls(proxy.connect(reshape), sni)
        except ssl.SSLEOFError:
            return b""
        end.send(REQUEST)
        return read_all(end)
    return client


def split(at: int) -> Callable[[bytes], list[bytes]]:
    return lambda hello: [hello[:at], hello[at:]]


def record_version_1_3(hello: bytes) -> list[bytes]:
    return [hello[:1] + b"\x03\x04" + hello[3:]]


def sized(data: bytes, width: int = 2) -> bytes:
    """``data`` after its length, as TLS writes a field."""
    return len(data).to_bytes(width, "big") + data


def server_names(*names: bytes) -> bytes:
    """The body of an SNI extension listing ``names`` as host names."""
    return sized(b"".join(b"\0" + sized(name) for name in names))


def with_sni(*bodies: bytes) -> Callable[[bytes], list[bytes]]:
    """Replaces the SNI extension of a ClientHello with one extension per body."""
    def reshape(hello: bytes) -> list[bytes]:
        # The record's header (5), the handshake's (4), the version and the random (34);
        # then the session id, the cipher suites and the compression methods, each after
        # its length; then the extensions.
        at = 43
        for width in (1, 2, 1):
            at += width + int.from_bytes(hello[at:at + width], "big")
        head, rest = hello[9:at], hello[at + 2:]
        extensions = b"".join(b"\0\0" + sized(body) for body in bodies)
        while rest:
            end = 4 + int.from_bytes(rest[2:4], "big")
            if rest[:2] != b"\0\0":
                extensions += rest[:end]
            rest = rest[end:]
        message = hello[5:6] + sized(head + sized(extensions), 3)
        return [hello[:3] + sized(message)]
    return reshape


def rewritten(host: str, *bodies: bytes) -> Callable[[Proxy], bytes]:
    """A ClientHello in a tunnel to ``host``, its SNI replaced on the way out. The client
    does not know, so the handshake's own checksum fails at whoever answers it, and a TLS
    error is no answer: the dials and the audit row decide."""
    def client(proxy: Proxy) -> bytes:
        try:
            end = proxy.tls(proxy.connect(with_sni(*bodies), host), ALLOWED)
        except ssl.SSLError:
            return b""
        end.send(REQUEST)
        return read_all(end)
    return client


def raw(data: bytes) -> Callable[[Proxy], bytes]:
    """``data`` as the tunnel's first bytes, in the clear."""
    def client(proxy: Proxy) -> bytes:
        end = proxy.connect()
        end.send(data)
        return read_all(end)
    return client


def half_closes(proxy: Proxy) -> bytes:
    """A request after the refused handshake, and the client's side closed at once."""
    wire = proxy.connect()
    end = proxy.tls(wire, FRONTED)
    end.send(b"\r\n" + REQUEST)
    wire.sock.shutdown(socket.SHUT_WR)
    return soon(wire, end)


def half_close_after_100_kb(proxy: Proxy) -> bytes:
    """Clients that send more than mitmproxy reads at once and half-close. Every one must
    see the proxy's end close within ``DEADLINE``. A close at the wrong moment leaves only
    some of them open, hence the number."""
    got = b""
    for _ in range(HALF_CLOSERS):
        wire = proxy.connect()
        end = proxy.tls(wire, FRONTED)
        end.send(b"\r\n" + REQUEST + b"x" * 100_000)
        with contextlib.suppress(OSError):  # the proxy may have closed already
            wire.sock.shutdown(socket.SHUT_WR)
        got += read_all(end)
        wire.sock.close()
    return got


def bad_record(data: bytes) -> Callable[[Proxy], bytes]:
    """A TLS record no ClientHello can be read from, as the tunnel's first bytes."""
    def client(proxy: Proxy) -> bytes:
        wire = proxy.connect()
        wire.send(data)
        return soon(wire, wire)
    return client


def through_tls_to_the_proxy(proxy: Proxy) -> bytes:
    end = proxy.tls(proxy.connect(over=lambda wire: proxy.tls(wire, "egress-proxy")), ALLOWED)
    end.send(ALLOWED_REQUEST)
    return read_all(end)


def by_address(proxy: Proxy) -> bytes:
    end = proxy.tls(proxy.connect(host=LOOPBACK), None)
    end.send(ALLOWED_REQUEST)
    return read_all(end)


def plain_http(proxy: Proxy) -> bytes:
    end = Wire(proxy.port)
    end.send(f"GET http://{ALLOWED}:{proxy.plain.port}/ HTTP/1.1\r\n"
             f"Host: {ALLOWED}:{proxy.plain.port}\r\nConnection: close\r\n\r\n".encode())
    return read_all(end)


def upgrade(proxy: Proxy) -> bytes:
    end = Wire(proxy.port)
    end.send(f"GET http://{ALLOWED}:{proxy.plain.port}/ HTTP/1.1\r\n"
             f"Host: {ALLOWED}:{proxy.plain.port}\r\n"
             f"Connection: Upgrade\r\nUpgrade: echo\r\n\r\n".encode())
    if b" 101 " not in (answer := end.recv()):
        return answer
    end.send(b"\x00 not HTTP")
    return read_all(end)


_SNIS = (("another SNI", FRONTED, FRONTED, MISMATCH), ("no SNI", None, ALLOWED, MISSING))
CASES: tuple[Refused | Works, ...] = (
    Refused("another SNI, certificate verified", verifies(FRONTED), FRONTED, MISMATCH),
    *(Refused(f"{label}, {what}", client, host, reason)
      for label, sni, host, reason in _SNIS
      for what, client in (
          ("handshake only", after_handshake(sni)),
          ("HTTP", after_handshake(sni, REQUEST)),
          ("HTTP with the allowed Host", after_handshake(sni, ALLOWED_REQUEST)),
          ("HTTP after an empty line", after_handshake(sni, b"\r\n" + REQUEST)),
          ("HTTP split after 2 bytes", after_handshake(sni, REQUEST[:2], REQUEST[2:])),
          ("a second handshake with the allowed SNI", nested(sni)))),
    Refused("another SNI, HTTP after an empty line and then half-closed", half_closes,
            FRONTED, MISMATCH),
    Refused(f"another SNI, 100 KB and then half-closed, {HALF_CLOSERS} clients",
            half_close_after_100_kb, FRONTED, MISMATCH, HALF_CLOSERS),
    # mitmproxy closes these before any hook of the addon's could write a row.
    Refused("a TLS record that is no ClientHello in the tunnel",
            bad_record(b"\x16\x03\x01\x00\x08\x01\x00\x00\x04none")),
    Refused("an empty TLS record in the tunnel", bad_record(b"\x16\x03\x01\x00\x00")),
    Refused("another SNI, ClientHello split after 2 bytes",
            reshaped(FRONTED, split(2)), ALLOWED, NOT_TLS),
    Refused("another SNI, ClientHello in a record of version 0x0304",
            reshaped(FRONTED, record_version_1_3), ALLOWED, NOT_TLS),
    Refused("the allowed SNI and then another, in two extensions",
            rewritten(ALLOWED, server_names(ALLOWED.encode()), server_names(FRONTED.encode())),
            ALLOWED, NOT_ONE_NAME),
    Refused("two names in one SNI extension, to an allowed address",
            rewritten(LOOPBACK, server_names(ALLOWED.encode(), FRONTED.encode())),
            LOOPBACK, NOT_ONE_NAME, authority=LOOPBACK),
    Refused("an SNI that is no valid name, to an allowed address",
            rewritten(LOOPBACK, server_names(b"not a name")),
            LOOPBACK, NOT_ONE_NAME, authority=LOOPBACK),
    Refused("plain HTTP in the tunnel", raw(REQUEST), ALLOWED, NOT_TLS),
    Refused("plain HTTP after an empty line in the tunnel", raw(b"\r\n" + REQUEST),
            ALLOWED, NOT_TLS),
    Refused("an SSH banner in the tunnel", raw(b"SSH-2.0-client\r\n"), ALLOWED, NOT_TLS),
    Works("the allowed SNI", reshaped(ALLOWED, lambda hello: [hello])),
    Works("the allowed SNI, ClientHello split after 3 bytes", reshaped(ALLOWED, split(3))),
    Works("the allowed SNI, ClientHello split after 100 bytes", reshaped(ALLOWED, split(100))),
    Works("an allowed address and no SNI", by_address),
    Works("the allowed SNI, in TLS to the proxy itself", through_tls_to_the_proxy),
    Works("plain HTTP through the proxy", plain_http),
    Works("a 101 upgrade of plain HTTP", upgrade, b"\x00 not HTTP"),
)


def wrong_with(case: Refused | Works, dials: int, got: bytes, rows: list[dict]) -> list[str]:
    """What is wrong with how ``case`` went, in words."""
    if isinstance(case, Works):
        return [] if dials == 1 and got.endswith(case.answer) else [
            f"{dials} upstream connection(s), and the client got {got[:80]!r}"]
    wrong = []
    if dials:
        wrong.append(f"DIALLED the upstream {dials} time(s)")
    if got:
        wrong.append(f"the client got {got[:80]!r}")
    seen = [(row["decision"], row["stage"], row["host"]) for row in rows]
    denied = [("deny", "sni", case.host)] if case.reason else []
    if (seen != [("allow", "connect", case.authority), *denied] * case.clients
            or (denied and not all(row["reason"].startswith(case.reason)
                                   for row in rows[1::2]))):
        wrong.append(f"audited {[(*s, r.get('reason')) for s, r in zip(seen, rows, strict=True)]}")
    return wrong


def run(proxy: Proxy, case: Refused | Works) -> list[str]:
    dialled = proxy.tunnel.dials + proxy.plain.dials
    audited = len(proxy.rows())
    got, failed = b"", []
    try:
        got = case.client(proxy)
    except (OSError, AssertionError) as exc:
        failed = [f"the client failed ({type(exc).__name__}: {exc})"]
    time.sleep(PAUSE)
    dials = proxy.tunnel.dials + proxy.plain.dials - dialled
    return failed + wrong_with(case, dials, got, proxy.rows()[audited:])


def main(addon: str = ADDON) -> int:
    from mitmproxy import version
    print(f"  mitmproxy {version.VERSION}, Python {sys.version.split()[0]}", flush=True)
    failed = 0
    with running(addon) as proxy:
        for case in CASES:
            wrong = run(proxy, case)
            kind = "refused" if isinstance(case, Refused) else "works"
            print(f"  {'FAIL' if wrong else 'ok'} {kind}: {case.name}"
                  + "".join(f"\n       {line}" for line in wrong), flush=True)
            failed += bool(wrong)
    if failed:
        print(f"== {failed} of {len(CASES)} tunnel cases failed ==", flush=True)
        return 1
    print(f"== all {len(CASES)} tunnel cases hold ==", flush=True)
    return 0


if __name__ == "__main__":
    # Absolute, since mitmdump runs in a directory of its own.
    sys.exit(main(*(os.path.abspath(arg) for arg in sys.argv[1:])))
