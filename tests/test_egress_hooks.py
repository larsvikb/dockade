# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the egress proxy's async decision flow — the parts of
``proxies/egress/addon.py`` that ``boundary-check.sh`` cannot reach: the
control-plane call ``_authorize`` (permanent-lifeline short-circuit + fail-closed)
and the mitmproxy hooks that carry the real anti-domain-fronting logic
(``http_connect``, ``tls_clienthello``, ``next_layer``, ``request``,
``client_disconnected``).

Kept dependency-free: mitmproxy is stubbed (``tests/_loader.py``), the flow /
context objects the hooks read are small ``SimpleNamespace`` fakes, ``getaddrinfo``
is mocked so the guard runs offline, and ``_post_authorize`` is monkeypatched so
no network round-trip happens, except in ``PostAuthorizeTests`` and
``ControlPlaneStatusTests``, which make one over loopback. The hooks'
``http.Response.make`` deny sentinel is the stub's object, so "response set" == "denied"."""
from __future__ import annotations

import asyncio
import contextlib
import http.server
import json
import logging
import os
import re
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from _loader import load_egress_addon

addon = load_egress_addon()
# The hooks emit an audit line per decision; silence it so test output is clean.
logging.getLogger("egress").setLevel(logging.CRITICAL)


def run(coro):
    return asyncio.run(coro)


# The default peer is a SANDBOX-NET address, not an arbitrary one, because the
# permanent lifeline is now scoped by client (addon._is_lifeline): a flow claiming
# to come from 1.2.3.4 is not the client these hooks exist to serve, and using one
# as the default would silently turn every lifeline assertion below into an
# assertion about the fallthrough path instead. MCP_PEER is the other side of that
# — an MCP server's address on mcp-net, which this proxy also serves and which must
# NOT inherit the agent's local allow. It is a catalogue server's pin (mcp-github's
# today, under its service in mcp-servers.yml), not the tool gateway's 172.28.0.2,
# which never dials the proxy.
SANDBOX_PEER = "172.30.0.130"
MCP_PEER = "172.28.0.11"


def _connect_flow(host, port=443, cid="conn-1", peer=SANDBOX_PEER):
    return SimpleNamespace(
        request=SimpleNamespace(host=host, port=port),
        client_conn=SimpleNamespace(peername=(peer, 5000), id=cid),
        response=None)


def _http_flow(host, pretty_host, *, scheme="https", port=443, method="GET",
               cid="req-1", peer=SANDBOX_PEER):
    # ``client_conn`` mirrors _connect_flow. Its ABSENCE here is why nothing noticed
    # that the request hook never sent a client to the control plane: the stub could
    # not have exercised the field, so every plaintext-HTTP decision was recorded
    # against no client at all and the tests were satisfied.
    return SimpleNamespace(
        request=SimpleNamespace(
            host=host, pretty_host=pretty_host, scheme=scheme, port=port,
            method=method, pretty_url=f"{scheme}://{pretty_host}/"),
        client_conn=SimpleNamespace(peername=(peer, 5000), id=cid),
        response=None)


class AuthorizeTests(unittest.TestCase):
    """_authorize: lifeline is decided locally; everything else asks the control
    plane and any failure fails CLOSED.

    ``Verdict.central`` reports whether the CONTROL PLANE recorded the decision, and
    it is checked on every path here because it is the control plane's ingest filter:
    a false positive double-counts a governed request in the audit table, a false
    negative loses a decision from it entirely."""

    def test_permanent_lifeline_never_calls_control_plane(self):
        with mock.patch.object(addon, "_post_authorize",
                               side_effect=AssertionError("must not be called")):
            v = run(addon._authorize("api.anthropic.com", stage="connect",
                                     client=SANDBOX_PEER))
        self.assertTrue(v.allowed)
        self.assertIn("permanent lifeline", v.reason)
        # Decided here, so nothing wrote it centrally — this line must be ingested.
        self.assertFalse(v.central)

    def test_the_lifeline_is_the_sandbox_s_and_not_the_mcp_servers(self):
        """THE assertion behind ``_is_lifeline``. The lifeline is the one allow this
        proxy makes without asking the policy authority, and its whole justification
        is that a control-plane outage must not sever *the agent class's* lifeline
        to Anthropic. An MCP server container is on the other side of this proxy for
        a different reason entirely — it is a third-party image holding a credential
        — and it never talks to Anthropic, so inheriting the short-circuit would
        hand exactly the component this topology plans for the one egress path
        nothing holds or centrally records."""
        with mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "deny", "reason": "nope"}):
            v = run(addon._authorize("api.anthropic.com", stage="connect",
                                     client=MCP_PEER))
        # Not short-circuited: the control plane was asked and its answer stands.
        self.assertFalse(v.allowed)
        self.assertTrue(v.central)

    def test_an_unrecognised_client_is_governed_not_exempted(self):
        # peername can be absent (both hooks already guard for it). Falling through
        # to /authorize is the fail-safe direction — an unidentifiable client gets
        # governed rather than handed the local allow.
        for client in (None, "", "not-an-address"):
            with self.subTest(client=client):
                with mock.patch.object(
                        addon, "_post_authorize",
                        return_value={"decision": "allow", "reason": "ok"}) as posted:
                    v = run(addon._authorize("api.anthropic.com", stage="connect",
                                             client=client))
                self.assertTrue(posted.called)
                self.assertTrue(v.central)
                self.assertEqual(v.reason, "ok")

    def test_a_v4_mapped_sandbox_peer_keeps_its_lifeline(self):
        # A dual-stack listener can report the sandbox as ::ffff:172.30.0.130. Same
        # client; losing the lifeline over a spelling would break the outage
        # resilience this exists for. (_in_cidrs folds it, as _blocked_cidr does.)
        with mock.patch.object(addon, "_post_authorize",
                               side_effect=AssertionError("must not be called")):
            v = run(addon._authorize("api.anthropic.com", stage="connect",
                                     client=f"::ffff:{SANDBOX_PEER}"))
        self.assertTrue(v.allowed)
        self.assertIn("permanent lifeline", v.reason)

    def test_the_client_still_reaches_the_control_plane(self):
        # ``client`` became a named parameter when _authorize started READING it.
        # It must still travel in the payload: the control plane is shared across
        # sandboxes and audits by client, so promoting it out of **fields without
        # putting it back would blank the column on every governed decision.
        seen = []

        def capture(payload):
            seen.append(payload)
            return {"decision": "allow", "reason": "ok"}

        with mock.patch.object(addon, "_post_authorize", side_effect=capture):
            run(addon._authorize("example.com", stage="connect", client=MCP_PEER))
        self.assertEqual(seen[0]["client"], MCP_PEER)

    def test_control_plane_allow(self):
        with mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}):
            v = run(addon._authorize("example.com", stage="connect"))
        self.assertTrue(v.allowed)
        self.assertEqual(v.reason, "ok")
        self.assertTrue(v.central)

    def test_control_plane_deny(self):
        with mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "deny", "reason": "nope"}):
            v = run(addon._authorize("example.com", stage="connect"))
        self.assertFalse(v.allowed)
        self.assertEqual(v.reason, "nope")
        self.assertTrue(v.central)

    def test_control_plane_unreachable_fails_closed(self):
        with mock.patch.object(addon, "_post_authorize",
                               side_effect=OSError("connection refused")):
            v = run(addon._authorize("example.com", stage="connect"))
        self.assertFalse(v.allowed)
        self.assertIn("fail-closed", v.reason)
        # The outage case: the control plane wrote nothing, so this local line is
        # the only record and must be ingested once the control plane returns.
        self.assertFalse(v.central)

    def test_a_reply_that_is_not_an_object_is_a_deny_not_a_crash(self):
        """Valid JSON that is not a dict has no ``.get``; before this check it raised
        out of the hook, and a raised hook is a forwarded flow (``_fail_closed``)."""
        for reply in (["allow"], "allow", None, 7):
            with self.subTest(reply=reply):
                with mock.patch.object(addon, "_post_authorize", return_value=reply):
                    v = run(addon._authorize("example.com", stage="connect"))
                self.assertFalse(v.allowed)
                self.assertIn("malformed", v.reason)
                # Nothing usable came back, so nothing was centrally recorded.
                self.assertFalse(v.central)

    def test_unexpected_decision_value_is_not_allow(self):
        # Any decision that isn't exactly "allow" must be treated as deny.
        with mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "hold", "reason": "?"}):
            v = run(addon._authorize("example.com", stage="connect"))
        self.assertFalse(v.allowed)
        # The call still REACHED the control plane, which audits what it returned.
        self.assertTrue(v.central)


class RefusalKindTests(unittest.TestCase):
    """``Verdict.refusal``: what ``_deny`` shapes the response by. Only the kinds that
    mean nobody decided are believed from the reply; anything else that is not an
    allow is a policy refusal, so an outage the proxy saw itself cannot be told as an
    answer, and a control plane that names no kind cannot be read as "retry"."""

    def _verdict(self, reply=None, error=None):
        with mock.patch.object(addon, "_post_authorize", return_value=reply,
                               side_effect=error):
            return run(addon._authorize("example.com", stage="connect"))

    def test_an_unreachable_control_plane_is_unavailable(self):
        v = self._verdict(error=OSError("connection refused"))
        self.assertEqual((v.allowed, v.refusal), (False, "unavailable"))

    def test_a_malformed_reply_is_unavailable(self):
        for reply in (["allow"], None, 7):
            with self.subTest(reply=reply):
                self.assertEqual(self._verdict(reply).refusal, "unavailable")

    def test_unanswered_and_busy_pass_through(self):
        for kind in ("unanswered", "busy"):
            with self.subTest(kind=kind):
                v = self._verdict({"decision": "deny", "reason": "r", "refusal": kind})
                self.assertEqual((v.allowed, v.refusal, v.central), (False, kind, True))

    def test_a_deny_with_no_or_an_unknown_kind_is_policy(self):
        for extra in ({}, {"refusal": None}, {"refusal": "later"},
                      {"refusal": "unavailable"}, {"refusal": 503}):
            with self.subTest(extra=extra):
                v = self._verdict({"decision": "deny", "reason": "r", **extra})
                self.assertEqual(v.refusal, "policy")

    def test_an_allow_carries_no_kind(self):
        # Even one the reply names: an allow is never a refusal.
        v = self._verdict({"decision": "allow", "reason": "ok", "refusal": "busy"})
        self.assertEqual((v.allowed, v.refusal), (True, None))
        lifeline = run(addon._authorize("api.anthropic.com", stage="connect",
                                        client=SANDBOX_PEER))
        self.assertIsNone(lifeline.refusal)


_POLICY_403 = (403, b"egress denied by policy\n",
               {"Content-Type": "text/plain", "x-proxy-error": "blocked-by-allowlist",
                "Connection": "close"})


def _not_decided(why):
    return (503, f"egress not decided: {why} - retry later\n".encode(),
            {"Content-Type": "text/plain", "Retry-After": "60", "Connection": "close"})


# Each way /authorize can end in a refusal, and the response the client then sees.
# The reason is one no client may be shown: a rule's pattern stands in for it.
_RULE_REASON = "blocked by rule (.hidden.example for sandbox)"
_SHAPES = {
    "rule": ({"decision": "deny", "reason": _RULE_REASON, "refusal": "policy"}, None,
             _POLICY_403),
    "no kind": ({"decision": "deny", "reason": _RULE_REASON}, None, _POLICY_403),
    "unanswered": ({"decision": "deny", "reason": _RULE_REASON, "refusal": "unanswered"},
                   None, _not_decided("no one answered the approval in time")),
    "busy": ({"decision": "deny", "reason": _RULE_REASON, "refusal": "busy"}, None,
             _not_decided("too many requests are already waiting for approval")),
    "unreachable": (None, OSError(_RULE_REASON), _not_decided(
        "the policy service could not be reached")),
    "malformed": ([_RULE_REASON], None, _not_decided(
        "the policy service could not be reached")),
    "refused question": (None, urllib.error.HTTPError(
        "http://control-plane:8091/authorize", 413, _RULE_REASON, None, None), _POLICY_403),
}


class RefusalShapeTests(unittest.TestCase):
    """The response each refusal reaches the client as, read through a patched
    ``http.Response.make``: a 403 is an answer, a 503 says nobody decided. What
    each client then shows of either is in NOTES.md, "What a client shows of the
    proxy's two refusals"."""

    def setUp(self):
        addon._conn_authority.clear()

    def _made(self, hook, flow, reply=None, error=None, resolve=None):
        """The (status, body, headers) of the one response ``hook`` made."""
        with mock.patch.object(addon.http.Response, "make") as make, \
             mock.patch.object(addon.socket, "getaddrinfo", side_effect=resolve,
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize", return_value=reply,
                               side_effect=error):
            run(hook(flow))
        make.assert_called_once()
        self.assertIs(flow.response, make.return_value)
        return make.call_args.args

    def _each_shape(self, flow_for):
        for name, (reply, error, expected) in _SHAPES.items():
            for hook_name, hook in (("http_connect", addon.http_connect),
                                    ("request", addon.request)):
                with self.subTest(shape=name, hook=hook_name):
                    made = self._made(hook, flow_for(hook_name), reply, error)
                    self.assertEqual(made, expected)
                    yield made

    @staticmethod
    def _flow(hook_name):
        if hook_name == "http_connect":
            return _connect_flow("held.example")
        return _http_flow("held.example", "held.example", scheme="http", port=80)

    def test_each_refusal_has_its_status_body_and_headers(self):
        list(self._each_shape(self._flow))

    def test_no_body_carries_the_control_plane_s_reason(self):
        for _status, body, headers in self._each_shape(self._flow):
            self.assertNotIn(b"hidden", body)
            self.assertNotIn("hidden", " ".join(headers.values()))

    def test_only_the_403_carries_the_webfetch_header(self):
        for status, _body, headers in self._each_shape(self._flow):
            self.assertEqual("x-proxy-error" in headers, status == 403)
            self.assertEqual("Retry-After" in headers, status == 503)

    def test_every_refusal_closes_the_client_connection(self):
        # mitmproxy closes the client connection after a response that says so; left
        # open, Node's https.get never exits after a refused CONNECT (``_deny``).
        for _status, _body, headers in self._each_shape(self._flow):
            self.assertEqual(headers.get("Connection"), "close")

    def test_a_fronted_request_takes_the_refused_name_s_kind(self):
        # The transport name is allowed, the Host header's card expired: the kind
        # comes from the name that failed.
        def reply(payload):
            if payload["host"] == "allowed.example":
                return {"decision": "allow", "reason": "ok"}
            return {"decision": "deny", "reason": _RULE_REASON, "refusal": "unanswered"}

        flow = _http_flow("allowed.example", "held.example", scheme="http", port=80)
        with mock.patch.object(addon.http.Response, "make") as make, \
             mock.patch.object(addon, "_post_authorize", side_effect=reply):
            run(addon.request(flow))
        self.assertEqual(make.call_args.args,
                         _not_decided("no one answered the approval in time"))

    def test_every_not_decided_body_carries_the_marker_the_instructions_quote(self):
        """The agent's instructions quote it: reworded in ``_deny`` alone, an agent would
        not know a request nobody decided from a refusal."""
        root = Path(__file__).resolve().parents[1]
        rules = (root / "sandbox-common" / "instructions" / "cloud-tier"
                 / "egress.md").read_text()
        quoted = re.findall(r"`(egress not decided[^`]*)`", rules)
        self.assertEqual(quoted, ["egress not decided"])
        for kind in addon.NOT_DECIDED:
            with self.subTest(kind=kind):
                flow = _connect_flow("held.example")
                with mock.patch.object(addon.http.Response, "make") as make:
                    addon._deny(flow, kind)
                status, body, _headers = make.call_args.args
                self.assertEqual(status, 503)
                self.assertTrue(body.decode().startswith(quoted[0]), body)

    def test_the_relay_guard_is_the_policy_403(self):
        self.assertEqual(self._made(addon.http_connect, _connect_flow("control-plane")),
                         _POLICY_403)
        self.assertEqual(self._made(addon.request, _http_flow(
            "control-plane", "control-plane", scheme="http", port=80)), _POLICY_403)

    def test_a_forbidden_resolve_after_an_allow_is_the_policy_403(self):
        allow = {"decision": "allow", "reason": "ok"}
        for hook, flow in ((addon.http_connect, _connect_flow("rebound.example")),
                           (addon.request, _http_flow("rebound.example", "rebound.example",
                                                      scheme="http", port=80))):
            with self.subTest(hook=hook.__name__):
                self.assertEqual(self._made(hook, flow, allow, resolve=lambda *_a, **_k: [
                    (2, 1, 6, "", ("10.0.0.5", 0))]), _POLICY_403)

    def test_the_port_gate_is_the_policy_403(self):
        self.assertEqual(self._made(addon.http_connect,
                                    _connect_flow("example.com", port=22)), _POLICY_403)
        self.assertEqual(self._made(addon.request, _http_flow(
            "example.com", "example.com", scheme="http", port=8080)), _POLICY_403)

    def test_a_hook_error_is_the_policy_403(self):
        # A crashed hook is a bug, not a wait: telling the agent to retry would have
        # it wait on something nobody is deciding.
        for hook, flow in ((addon.http_connect, _connect_flow("example.com")),
                           (addon.request, _http_flow("example.com", "example.com",
                                                      scheme="http", port=80))):
            with self.subTest(hook=hook.__name__), \
                 mock.patch.object(addon, "_authorize",
                                   side_effect=RuntimeError("boom")), \
                 mock.patch.object(addon, "_audit"):
                self.assertEqual(self._made(hook, flow), _POLICY_403)


class HttpConnectTests(unittest.TestCase):
    def setUp(self):
        addon._conn_authority.clear()

    def test_allowed_host_records_authority_and_no_deny(self):
        flow = _connect_flow("example.com", cid="c1")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}):
            run(addon.http_connect(flow))
        self.assertIsNone(flow.response)                     # not denied
        self.assertEqual(addon._conn_authority.get("c1"), "example.com")

    def test_forbidden_host_denied_before_authority_recorded(self):
        flow = _connect_flow("control-plane", cid="c2")
        with mock.patch.object(addon, "_post_authorize") as posted:
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)                  # denied by the guard
        self.assertNotIn("c2", addon._conn_authority)
        posted.assert_not_called()

    def test_bad_port_denied(self):
        flow = _connect_flow("example.com", port=22, cid="c3")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize") as posted:
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        self.assertNotIn("c3", addon._conn_authority)
        posted.assert_not_called()

    def test_control_plane_deny_denies_and_records_nothing(self):
        flow = _connect_flow("blocked.com", cid="c4")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "deny", "reason": "no"}):
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        self.assertNotIn("c4", addon._conn_authority)

    def test_an_mcp_client_connecting_to_a_lifeline_host_is_governed(self):
        """The scoping asserted through the hook rather than through ``_authorize``,
        because the part that can silently break is the PLUMBING: the peer address is
        read at the top of this hook and has to reach the decision. A regression that
        stopped passing it would leave ``_is_lifeline`` correct and useless, and the
        unit tests above would all still pass.

        Exploit shape this closes: a compromised MCP server container opening
        CONNECT api.anthropic.com:443 and posting a stolen credential to an
        attacker's own API key — allowed locally, never held, never centrally
        audited."""
        flow = _connect_flow("api.anthropic.com", cid="c5", peer=MCP_PEER)
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("160.79.104.10", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "deny", "reason": "no"}) as posted:
            run(addon.http_connect(flow))
        self.assertTrue(posted.called, "mcp-net client took the local lifeline")
        self.assertIsNotNone(flow.response)                  # the deny stands
        self.assertNotIn("c5", addon._conn_authority)

    def test_the_sandbox_keeps_its_lifeline_through_the_hook(self):
        # The other half: the same host from sandbox-net is still decided locally,
        # so a control-plane outage cannot sever Anthropic's lifeline.
        flow = _connect_flow("api.anthropic.com", cid="c6")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("160.79.104.10", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               side_effect=OSError("control plane is down")):
            run(addon.http_connect(flow))
        self.assertIsNone(flow.response)                     # allowed anyway
        self.assertEqual(addon._conn_authority.get("c6"), "api.anthropic.com")

    def test_the_allow_row_says_why(self):
        flow = _connect_flow("api.anthropic.com")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("160.79.104.10", 0))]), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        audited.assert_called_once_with(
            "allow", stage="connect", proto="connect", host="api.anthropic.com",
            port=443, client=SANDBOX_PEER, reason="permanent lifeline (local)", central=False)


def _client_hello(sni, *, cid="c1", peer=SANDBOX_PEER, extensions=None):
    """What mitmproxy hands ``tls_clienthello``. Its ``extensions`` agree with ``sni``
    unless given: without them the hook raises, and ``_fail_closed`` refuses for the
    wrong reason."""
    if extensions is None:
        extensions = [] if sni is None else [(0, sni.encode())]
    return SimpleNamespace(
        client_hello=SimpleNamespace(sni=sni, extensions=extensions),
        context=SimpleNamespace(client=SimpleNamespace(id=cid, peername=(peer, 5000))),
        ignore_connection=False)


class TlsClientHelloTests(unittest.TestCase):
    """The SNI-vs-CONNECT-authority check (anti-domain-fronting). Passthrough
    (``ignore_connection``) is granted ONLY when the ClientHello has one SNI and it matches the
    authority recorded at CONNECT, or has none and that authority is an IP literal."""

    def setUp(self):
        addon._conn_authority.clear()

    def test_sni_matches_authority_tunnels(self):
        addon._conn_authority["c1"] = "example.com"
        for sni in ("example.com", "Example.COM"):
            with self.subTest(sni=sni):
                data = _client_hello(sni)
                addon.tls_clienthello(data)
                self.assertTrue(data.ignore_connection)

    def test_sni_absent_for_a_named_authority_refuses_passthrough(self):
        """Leaving the SNI out is fronting by omission: the CDN routes the handshake
        by it, so an authorized CONNECT with no SNI could carry any tenant's Host."""
        addon._conn_authority["c1"] = "example.com"
        data = _client_hello(None)
        addon.tls_clienthello(data)
        self.assertFalse(data.ignore_connection)            # fails closed

    def test_sni_absent_for_an_ip_literal_authority_tunnels(self):
        # RFC 6066 forbids an address in SNI, so a client dialling an IP sends none.
        for authority in ("93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
                          "[2606:2800:21f:cb07:6820:80da:af6b:8b2c]"):
            with self.subTest(authority=authority):
                addon._conn_authority["c1"] = authority
                data = _client_hello(None)
                addon.tls_clienthello(data)
                self.assertTrue(data.ignore_connection)

    def test_sni_absent_with_no_recorded_authority_refuses(self):
        data = _client_hello(None)                           # nothing recorded
        addon.tls_clienthello(data)
        self.assertFalse(data.ignore_connection)

    def test_name_shaped_like_an_ip_is_not_an_ip_literal(self):
        for authority in ("93.184.215.14.nip.io", "1.2.3", "0x5db8d70e"):
            with self.subTest(authority=authority):
                addon._conn_authority["c1"] = authority
                data = _client_hello(None)
                addon.tls_clienthello(data)
                self.assertFalse(data.ignore_connection)

    def test_sni_mismatch_refuses_passthrough(self):
        addon._conn_authority["c1"] = "example.com"
        data = _client_hello("evil.com")
        addon.tls_clienthello(data)
        self.assertFalse(data.ignore_connection)            # fails closed

    def test_no_recorded_authority_refuses_when_sni_present(self):
        data = _client_hello("example.com")                  # nothing recorded
        addon.tls_clienthello(data)
        self.assertFalse(data.ignore_connection)

    def test_refusal_is_audited_in_the_shape_the_control_plane_ingests(self):
        """The fronting refusal is the whole reason the ingest exists, so its line
        has to land in the audit table's own vocabulary — not as a `deny-sni` verb
        the schema and the frontend's tag styling have no rule for."""
        addon._conn_authority["c1"] = "example.com"
        with mock.patch.object(addon, "_audit") as audited:
            addon.tls_clienthello(_client_hello("evil.com"))
        audited.assert_called_once()
        decision, fields = audited.call_args[0][0], audited.call_args[1]
        self.assertEqual(decision, "deny")
        self.assertEqual(fields["stage"], "sni")
        # `host` is the name the CLIENT asserted; the authority it contradicts is
        # named in the reason, so one row carries both sides of the mismatch.
        self.assertEqual(fields["host"], "evil.com")
        self.assertIn("example.com", fields["reason"])
        self.assertEqual(fields["client"], "172.30.0.130")
        # No /authorize call happens on this path at all, by design.
        self.assertFalse(fields["central"])

    def test_refusal_with_no_authority_still_names_a_client_and_reason(self):
        with mock.patch.object(addon, "_audit") as audited:
            addon.tls_clienthello(_client_hello("evil.com", peer="172.30.0.137"))
        fields = audited.call_args[1]
        self.assertEqual(fields["client"], "172.30.0.137")
        self.assertEqual(fields["host"], "evil.com")
        # Must not render as the string "None" where an authority would be.
        self.assertNotIn("None", fields["reason"])

    def test_sni_absent_refusal_names_the_authority_and_is_not_called_fronting(self):
        """No SNI means no asserted name, so the row's `host` is the authority —
        the only name the connection has — and the reason says what was missing
        rather than accusing a mismatch that did not happen."""
        addon._conn_authority["c1"] = "example.com"
        with mock.patch.object(addon, "_audit") as audited:
            addon.tls_clienthello(_client_hello(None))
        audited.assert_called_once()
        decision, fields = audited.call_args[0][0], audited.call_args[1]
        self.assertEqual(decision, "deny")
        self.assertEqual(fields["stage"], "sni")
        self.assertEqual(fields["host"], "example.com")
        self.assertIsNone(fields["sni"])
        self.assertIn("no SNI", fields["reason"])
        self.assertIn("example.com", fields["reason"])
        self.assertNotIn("does not match", fields["reason"])
        self.assertEqual(fields["client"], "172.30.0.130")
        self.assertFalse(fields["central"])

    def test_sni_absent_refusal_with_no_authority_does_not_say_none(self):
        with mock.patch.object(addon, "_audit") as audited:
            addon.tls_clienthello(_client_hello(None, peer="172.30.0.137"))
        fields = audited.call_args[1]
        self.assertEqual(fields["client"], "172.30.0.137")
        self.assertIsNone(fields["host"])
        self.assertNotIn("None", fields["reason"])

    def test_sni_extensions_that_give_no_one_name_are_refused_and_audited(self):
        """``sni`` is the first name mitmproxy can read, or None when it can read none, so
        it does not say that another was sent, or that one was sent at all."""
        named, address = "example.com", "93.184.215.14"
        for what, authority, sni, sent in (
                ("the allowed name first", named, named, 2),
                ("another name first", named, "evil.com", 2),
                ("unreadable, to a name", named, None, 1),
                ("unreadable, to an address", address, None, 1),
                ("two unreadable, to an address", address, None, 2)):
            with self.subTest(what):
                addon._conn_authority["c1"] = authority
                data = _client_hello(sni, extensions=[(0, b"")] * sent)
                with mock.patch.object(addon, "_audit") as audited:
                    addon.tls_clienthello(data)
                self.assertFalse(data.ignore_connection)
                audited.assert_called_once_with(
                    "deny", stage="sni", host=sni or authority, client=SANDBOX_PEER,
                    sni=sni, authority=authority, central=False,
                    reason="the handshake's SNI extensions do not give one name to check "
                           f"({sent} sent) against the authorized CONNECT authority "
                           f"({authority}); refusing passthrough")

    def test_other_extensions_beside_the_sni_are_not_counted(self):
        addon._conn_authority["c1"] = "example.com"
        # 0xfe0d is Encrypted Client Hello, let through on purpose: DESIGN.md,
        # "Inspection stops at the host name".
        data = _client_hello("example.com", extensions=[
            (10, b""), (0, b""), (16, b""), (0xfe0d, b"")])
        addon.tls_clienthello(data)
        self.assertTrue(data.ignore_connection)

    def test_tunnelled_connections_are_not_audited(self):
        """Passthrough is the non-event. Auditing it would put a line per TLS
        connection into a file the control plane now reads every 2 seconds."""
        addon._conn_authority["c1"] = "example.com"
        addon._conn_authority["c2"] = "93.184.215.14"
        with mock.patch.object(addon, "_audit") as audited:
            addon.tls_clienthello(_client_hello("example.com"))
            addon.tls_clienthello(_client_hello(None, cid="c2"))
        audited.assert_not_called()


class TrailingDotTests(unittest.TestCase):
    """``example.com.`` and ``example.com`` are one DNS name, and a client may send the
    dot in the CONNECT, in the SNI, in both or in neither."""

    def setUp(self):
        addon._conn_authority.clear()

    def _tunnelled(self, connect, sni):
        """Whether a CONNECT to ``connect``, then a handshake naming ``sni``, is passed
        through, and the audit rows the handshake wrote."""
        flow = _connect_flow(connect, cid="c1")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize", return_value={
                 "decision": "allow", "reason": "ok"}) as posted, \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        # Only the copy the handshake is compared with loses the dot: the question and
        # the row have the name as the client sent it.
        self.assertEqual(posted.call_args.args[0]["host"], connect)
        audited.assert_called_once_with(
            "allow", stage="connect", proto="connect", host=connect, port=443,
            client=SANDBOX_PEER, reason="ok", central=True)
        data = _client_hello(sni)
        with mock.patch.object(addon, "_audit") as audited:
            addon.tls_clienthello(data)
        return data.ignore_connection, audited.call_args_list

    def test_a_trailing_dot_on_either_side_is_the_same_name(self):
        for connect in ("example.com", "example.com.", "Example.com."):
            for sni in ("example.com", "example.com.", "Example.com."):
                with self.subTest(connect=connect, sni=sni):
                    self.assertEqual(self._tunnelled(connect, sni), (True, []))
                    self.assertEqual(addon._conn_authority["c1"], "example.com")

    def test_an_address_with_a_trailing_dot_needs_no_sni(self):
        self.assertEqual(self._tunnelled("93.184.215.14.", None), (True, []))

    def test_any_other_handshake_is_still_refused(self):
        for connect in ("example.com", "example.com."):
            for sni in ("evil.com", "evil.com.", "example.com..", ".", None):
                with self.subTest(connect=connect, sni=sni):
                    tunnelled, rows = self._tunnelled(connect, sni)
                    self.assertFalse(tunnelled)
                    [row] = rows
                    # The SNI as sent, beside the authority it was compared with.
                    self.assertEqual(
                        (row.args, row.kwargs["host"], row.kwargs["sni"],
                         row.kwargs["authority"]),
                        (("deny",), sni or "example.com", sni, "example.com"))


def _next_layer(data=b"", *, above=("proxy", "http", "stream"), cid="c1",
                peer=SANDBOX_PEER):
    """What mitmproxy hands ``next_layer``: the bytes so far, and the layers already on
    the connection, by default those of a CONNECT just answered."""
    return SimpleNamespace(
        layer=None, data_client=lambda: data,
        context=SimpleNamespace(
            layers=list(above),
            client=SimpleNamespace(id=cid, peername=(peer, 5000) if peer else None)))


_TLS_START = b"\x16\x03\x01"


def _client_tls():
    """mitmproxy's layer for a client's TLS, as found among the layers of a connection."""
    return addon.layers.ClientTLSLayer(SimpleNamespace(layers=[]))


class NextLayerTests(unittest.TestCase):
    """What may follow on a connection: TLS at the start of a tunnel, nothing after a
    refused handshake. ``tests/_egress_tunnel.py`` shows what mitmproxy makes of it."""

    def setUp(self):
        addon._conn_authority.clear()
        addon._conn_authority["c1"] = "example.com"

    def _asked(self, nextlayer):
        with mock.patch.object(addon, "_audit") as audited:
            addon.next_layer(nextlayer)
        return audited.call_args_list

    def assert_closes(self, nextlayer):
        """The layer set closes the client, a moment after Start and not at it, and
        answers nothing else."""
        self.assertIsInstance(nextlayer.layer, addon._ClosedTunnel)
        [command] = nextlayer.layer._handle_event(addon.events.Start())
        self.assertIsInstance(command, addon.commands.RequestWakeup)
        self.assertEqual(command.delay, 0.01)
        [command] = nextlayer.layer._handle_event(addon.events.Wakeup())
        self.assertIsInstance(command, addon.commands.CloseConnection)
        self.assertIs(command.connection, nextlayer.context.client)
        self.assertEqual(list(nextlayer.layer._handle_event(object())), [])

    def test_the_first_layer_is_left_to_mitmproxy(self):
        for data in (b"GET http://example.com/ HTTP/1.1\r\n", b"CONNECT", _TLS_START, b"\r\n"):
            with self.subTest(data=data):
                nextlayer = _next_layer(data, above=("proxy",))
                self.assertEqual(self._asked(nextlayer), [])
                self.assertIsNone(nextlayer.layer)

    def test_a_tls_record_at_the_start_of_a_tunnel_goes_on(self):
        # The second stack is a CONNECT sent over TLS to the proxy itself.
        for above in (("proxy", "http", "stream"),
                      ("proxy", _client_tls(), "http", "stream")):
            with self.subTest(above=above):
                nextlayer = _next_layer(_TLS_START, above=above)
                self.assertEqual(self._asked(nextlayer), [])
                # The pair mitmproxy would choose, but for the check on later hellos.
                self.assertIs(type(nextlayer.layer), addon.layers.ServerTLSLayer)
                self.assertIs(type(nextlayer.layer.child_layer), addon._CheckedClientTLS)
                self.assertEqual(nextlayer.context.layers[len(above):],
                                 [nextlayer.layer, nextlayer.layer.child_layer])

    def test_anything_else_at_the_start_of_a_tunnel_is_closed_and_audited(self):
        for data in (b"\x16\x03", b"\x16\x03\x04", b"GET / HTTP/1.1\r\n",
                     b"\r\nGET / HTTP/1.1\r\n", b"SSH-2.0-client\r\n"):
            with self.subTest(data=data):
                nextlayer = _next_layer(data)
                rows = self._asked(nextlayer)
                self.assert_closes(nextlayer)
                self.assertEqual(rows, [mock.call(
                    "deny", stage="sni", host="example.com", client=SANDBOX_PEER,
                    authority="example.com", central=False,
                    reason="the CONNECT tunnel does not start with a TLS handshake, so it "
                           "names no host to check; closing it")])

    def test_a_connection_with_no_peer_or_authority_is_closed_and_audited(self):
        nextlayer = _next_layer(b"GET", cid="unknown", peer=None)
        [row] = self._asked(nextlayer)
        self.assert_closes(nextlayer)
        self.assertEqual((row.kwargs["host"], row.kwargs["client"]), (None, None))

    def test_bytes_decrypted_in_a_tunnel_are_closed_with_no_second_row(self):
        # Only a refused SNI is decrypted, and ``tls_clienthello`` wrote its row. A TLS
        # start is a handshake nested in the refused one.
        for data in (_TLS_START, b"GET / HTTP/1.1\r\n", b"\r\n"):
            with self.subTest(data=data):
                nextlayer = _next_layer(data, above=(
                    "proxy", "http", "stream", "server-tls", _client_tls()))
                self.assertEqual(self._asked(nextlayer), [])
                self.assert_closes(nextlayer)


def _record(content, kind=22):
    return bytes([kind, 3, 3]) + len(content).to_bytes(2, "big") + content


def _message(kind, body):
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def _hello(name):
    """A ClientHello as ``_parsed_hello`` reads it: a name and nothing else."""
    return _message(1, name.encode())


def _parsed_hello(body):
    return SimpleNamespace(sni=body.decode("ascii"), extensions=[(0, body)])


# The random is RFC 8446's (4.1.3), and the rest of each message is not looked at.
_RETRY = _message(2, b"\x03\x03" + bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C") + b"rest")
_SERVER_HELLO = _message(2, b"\x03\x03" + b"r" * 32 + b"rest")
_CHANGE_CIPHER_SPEC = _record(b"\x01", 20)


@mock.patch.object(addon.tls, "ClientHello", _parsed_hello)
class ClearHandshakeTests(unittest.TestCase):
    """What the relay lets on of a handshake, and when it stops looking. The cases of
    ``tests/_egress_tunnel.py`` do this with real peers; these are what they cannot show."""

    def setUp(self):
        self.handshake = addon._ClearHandshake("example.com")

    def test_the_server_has_answered_once_it_sends_anything_but_a_retry(self):
        for what, data, answered in (
                ("a ServerHello", _record(_SERVER_HELLO), True),
                ("a retry", _record(_RETRY), False),
                ("a retry and its change_cipher_spec", _record(_RETRY) + _CHANGE_CIPHER_SPEC,
                 False),
                ("a ServerHello after a retry", _record(_RETRY) + _CHANGE_CIPHER_SPEC
                 + _record(_SERVER_HELLO), True),
                ("the two in one record", _record(_RETRY + _SERVER_HELLO), True),
                ("another handshake message", _record(_message(0, b"")), True),
                ("an alert", _record(b"\x01\x00", 21), False),
                ("plain text", b"HTTP/1.1 400 Bad Request\r\n\r\n", True),
                ("nothing readable yet", b"\x16", False)):
            with self.subTest(what):
                self.assertEqual(
                    addon._ClearHandshake("example.com").answered(data), answered)

    def test_an_answer_is_judged_once_it_is_whole(self):
        answer = _record(_RETRY[:20]) + _record(_RETRY[20:] + _SERVER_HELLO[:20]) \
            + _record(_SERVER_HELLO[20:])
        seen = [self.handshake.answered(answer[at:at + 1]) for at in range(len(answer))]
        self.assertEqual(seen, [False] * (len(answer) - 1) + [True])

    def test_no_byte_of_a_hello_goes_on_before_all_of_it_has_passed(self):
        early_data = _record(b"x", 23)
        sent = (_record(_hello("example.com")) + _CHANGE_CIPHER_SPEC + early_data
                + _record(_hello("example.com")[:7]) + _record(_hello("example.com")[7:]))
        seen = [self.handshake.checked(sent[at:at + 1]) for at in range(len(sent))]
        self.assertEqual([part for part in seen if part], [
            _record(_hello("example.com")), _CHANGE_CIPHER_SPEC, early_data,
            _record(_hello("example.com")[:7]) + _record(_hello("example.com")[7:])])
        self.assertEqual(self.handshake.held(), b"")

    def test_what_is_held_is_all_that_has_not_gone_on(self):
        begun, cut = _record(_hello("example.com")[:7]), _CHANGE_CIPHER_SPEC[:3]
        self.assertEqual(self.handshake.checked(begun + cut), b"")
        self.assertEqual(self.handshake.held(), begun + cut)

    def test_a_refused_hello_leaves_its_own_name_and_no_earlier_one(self):
        for what, later, sni in (
                ("another name", _record(_hello("evil.com")), "evil.com"),
                ("no hello", _record(_message(11, b"example.com")), None),
                ("two in a record", _record(_hello("example.com") * 2), None),
                ("one that does not parse", _record(_message(1, b"\xff")), None),
                ("one cut by another record",
                 _record(_hello("example.com")[:7]) + _CHANGE_CIPHER_SPEC, None)):
            with self.subTest(what):
                handshake = addon._ClearHandshake("example.com")
                handshake.checked(_record(_hello("example.com")))
                self.assertEqual(handshake.sni, "example.com")
                with self.assertRaises(ValueError):
                    handshake.checked(later)
                self.assertEqual(handshake.sni, sni)


@mock.patch.object(addon.tls, "ClientHello", _parsed_hello)
class CheckedRelayTests(unittest.TestCase):
    """How the relay acts on that: see ``ClearHandshakeTests``."""

    def setUp(self):
        addon._conn_authority.clear()
        addon._conn_authority["c1"] = "example.com"
        self.client = SimpleNamespace(id="c1", peername=(SANDBOX_PEER, 5000))
        self.server = SimpleNamespace()
        self.relay = addon._CheckedRelay(
            SimpleNamespace(layers=[], client=self.client, server=self.server))

    def _received(self, connection, data):
        """The commands for ``data`` from ``connection``, as (kind, connection, data)."""
        return [(type(c), c.connection, getattr(c, "data", None))
                if not isinstance(c, (tuple, addon.commands.RequestWakeup)) else c
                for c in self.relay._handle_event(
                    addon.events.DataReceived(connection, data))]

    def test_the_answer_sends_on_what_is_held_and_leaves_the_rest_to_mitmproxy(self):
        send = addon.commands.SendData
        self.assertTrue(self.relay.ignore)
        hello, answer = _record(_hello("example.com")), _record(_SERVER_HELLO)
        self.assertEqual(self._received(self.client, hello + b"\x17\x03"),
                         [(send, self.server, hello)])
        self.assertEqual(self._received(self.client, b"\x03"), [])
        self.assertEqual(self._received(self.server, answer),
                         [(send, self.client, answer), (send, self.server, b"\x17\x03\x03")])
        event = addon.events.DataReceived(self.client, b"anything")
        self.assertEqual(list(self.relay._handle_event(event)), [("relayed", event)])
        self.assertIsNone(self.relay._handshake)

    def test_an_answer_with_nothing_held_sends_nothing_on(self):
        answer = _record(_SERVER_HELLO)
        self.assertEqual(self._received(self.server, answer),
                         [(addon.commands.SendData, self.client, answer)])

    def test_a_close_is_mitmproxy_s_to_relay(self):
        self._received(self.client, b"\x16")
        closed = object()
        self.assertEqual(list(self.relay._handle_event(closed)), [("relayed", closed)])

    def test_a_refusal_and_any_error_close_both_sides_and_audit_once(self):
        for what, connection, data, broken, sni in (
                ("another name", self.client, _record(_hello("evil.com")), None, "evil.com"),
                ("an error on the client's bytes", self.client, b"x", "checked", None),
                ("an error on the server's", self.server, b"x", "answered", None)):
            with self.subTest(what):
                self.setUp()
                if broken:
                    setattr(self.relay._handshake, broken,
                            mock.Mock(side_effect=RuntimeError("bug")))
                with mock.patch.object(addon, "_audit") as audited:
                    closed, wakeup = self._received(connection, data)
                self.assertEqual(closed,
                                 (addon.commands.CloseConnection, self.server, None))
                self.assertIsInstance(wakeup, addon.commands.RequestWakeup)
                audited.assert_called_once_with(
                    "deny", stage="sni", host=sni or "example.com", client=SANDBOX_PEER,
                    sni=sni, authority="example.com", central=False,
                    reason="after an accepted ClientHello the client sent something other "
                           "than one ClientHello for the authorized CONNECT authority "
                           "(example.com); closing the tunnel")
                self.assertEqual(self._received(self.client, _record(_hello("example.com"))),
                                 [])
                [command] = self.relay._handle_event(addon.events.Wakeup())
                self.assertIsInstance(command, addon.commands.CloseConnection)
                self.assertIs(command.connection, self.client)


class InternationalizedHostTests(unittest.TestCase):
    """One destination must have ONE spelling everywhere.

    mitmproxy IDNA-*decodes* the authority it parses off the wire, so
    ``request.host`` arrives as Unicode (``bücher.de``) while ``request.pretty_host``
    and the TLS SNI stay ASCII. Nothing downstream reconciles those: the approval
    card renders what it is given, a persisted rule keeps that spelling, and the SNI
    check is a plain string compare. ``_a_label`` folds them at the entry points —
    these tests hold that fold in place, because every symptom below is invisible
    until an internationalized host actually appears."""

    # bücher.de — a real IDN. Its A-label is what any client puts on the wire.
    UNICODE = "bücher.de"
    ASCII = "xn--bcher-kva.de"
    # apple.com with its leading letter swapped for U+0430 CYRILLIC SMALL LETTER A.
    # Written as an escape deliberately: spelled literally it is indistinguishable
    # from the real host HERE too, which is the whole complaint about the card.
    HOMOGLYPH = "\u0430pple.com"
    HOMOGLYPH_ASCII = "xn--pple-43d.com"

    def setUp(self):
        addon._conn_authority.clear()

    def test_a_label_folds_unicode_and_leaves_ascii_alone(self):
        self.assertEqual(addon._a_label(self.UNICODE), self.ASCII)
        self.assertEqual(addon._a_label(self.HOMOGLYPH), self.HOMOGLYPH_ASCII)
        # Already-ASCII names, including an A-label, must survive untouched.
        self.assertEqual(addon._a_label("example.com"), "example.com")
        self.assertEqual(addon._a_label(self.ASCII), self.ASCII)
        # The stdlib codec accepts an underscore. An IDNA 2008 encoder would raise,
        # and the fallback would leave this name in Unicode.
        self.assertEqual(addon._a_label("_dmarc." + self.UNICODE), "_dmarc." + self.ASCII)

    def test_a_label_passes_an_unencodable_name_through_to_the_guard(self):
        """An over-long or empty label does not resolve, and still passes through
        unchanged — spelling is this function's job; the relay guard is where such
        a name is denied (see ``FailClosedTests``)."""
        for host in ("a" * 64 + ".example.com", "a..b"):
            self.assertEqual(addon._a_label(host), host)

    def test_connect_asks_the_control_plane_in_ascii(self):
        """The /authorize host is what the operator's card shows and what a persisted
        rule stores. Sent as Unicode, a homoglyph reaches the human looking exactly
        like the host it imitates — and the rule keeps the disguise."""
        flow = _connect_flow(self.HOMOGLYPH, cid="idn1")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(
                 addon, "_post_authorize",
                 return_value={"decision": "allow", "reason": "ok"}) as authorized:
            run(addon.http_connect(flow))
        self.assertEqual(authorized.call_args[0][0]["host"], self.HOMOGLYPH_ASCII)

    def test_connect_audits_in_ascii(self):
        flow = _connect_flow(self.HOMOGLYPH, cid="idn2")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        self.assertEqual(audited.call_args[1]["host"], self.HOMOGLYPH_ASCII)

    def test_an_approved_idn_is_not_then_refused_as_domain_fronting(self):
        """The regression this fold exists for. The SNI is ASCII by RFC 6066 and
        mitmproxy decodes it ``ascii`` only, so an authority remembered in Unicode
        could never equal it: every legitimate IDN was approved at CONNECT and then
        killed at the TLS stage, audited as a fronting attempt it never was."""
        flow = _connect_flow(self.UNICODE, cid="idn3")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}):
            run(addon.http_connect(flow))
        self.assertEqual(addon._conn_authority.get("idn3"), self.ASCII)

        data = _client_hello(self.ASCII, cid="idn3")   # what TLS carries
        addon.tls_clienthello(data)
        self.assertTrue(data.ignore_connection)

    def test_fronting_an_idn_authority_is_still_refused(self):
        """The fold must not become a way through: matching is still exact, it just
        happens in one alphabet."""
        addon._conn_authority["idn4"] = self.ASCII
        data = _client_hello("evil.com", cid="idn4")
        addon.tls_clienthello(data)
        self.assertFalse(data.ignore_connection)

    def test_http_gates_one_destination_once(self):
        """``host`` and ``pretty_host`` disagree on spelling for an IDN, so ungated
        they are two set members — two /authorize calls, and two approval cards, for
        a single request to a single host."""
        flow = _http_flow(self.UNICODE, self.ASCII, scheme="http", port=80)
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(
                 addon, "_post_authorize",
                 return_value={"decision": "allow", "reason": "ok"}) as authorized:
            run(addon.request(flow))
        self.assertIsNone(flow.response)
        authorized.assert_called_once()
        self.assertEqual(authorized.call_args[0][0]["host"], self.ASCII)

    def test_http_still_gates_two_genuinely_different_names(self):
        """Folding spellings must not fold DESTINATIONS: a Host header naming a
        different site than the transport target is the fronting case, and it still
        has to clear the control plane on both names."""
        flow = _http_flow(self.UNICODE, "other.example", scheme="http", port=80)
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(
                 addon, "_post_authorize",
                 return_value={"decision": "allow", "reason": "ok"}) as authorized:
            run(addon.request(flow))
        asked = {c[0][0]["host"] for c in authorized.call_args_list}
        self.assertEqual(asked, {self.ASCII, "other.example"})


class RequestTests(unittest.TestCase):
    """``request`` gates BOTH the transport host and the Host/:authority — this
    is what closes domain-fronting on the decrypted/plain-HTTP path."""

    @staticmethod
    def _authorize_by_host(allow):
        def fake(payload):
            host = payload["host"]
            ok = host in allow
            return {"decision": "allow" if ok else "deny",
                    "reason": "ok" if ok else "not allowed"}
        return fake

    def test_both_names_allowed_passes(self):
        flow = _http_flow("allowed.com", "allowed.com")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               side_effect=self._authorize_by_host({"allowed.com"})):
            run(addon.request(flow))
        self.assertIsNone(flow.response)

    def test_a_partly_local_decision_is_marked_uncentralised(self):
        """Two names are gated, and they can be decided by different authorities: a
        lifeline host short-circuits locally while the other goes to the control
        plane. The flow is centrally recorded only if EVERY consulted name was, so
        the flag is folded with `and` — taking the last name's answer would mark this
        row as already-audited and drop it from the ingest, losing the decision."""
        flow = _http_flow("api.anthropic.com", "other.example",
                          scheme="http", port=80)
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               side_effect=self._authorize_by_host({"other.example"})), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.request(flow))
        self.assertIsNone(flow.response)                    # both names cleared
        self.assertFalse(audited.call_args[1]["central"])

    def test_the_allow_row_has_the_asserted_host_s_reason(self):
        """The row's ``host`` is the Host header's, so its ``reason`` is too. The names are
        decided in alphabetical order, so the lifeline comes first in one fronted case
        and last in the other: neither the first verdict nor the last is right in both."""
        lifeline = "api.anthropic.com"
        for dialled, asserted, reason in (
                (lifeline, lifeline, "permanent lifeline (local)"),
                (lifeline, "other.example", "ok"),
                ("other.example", lifeline, "permanent lifeline (local)"),
                (lifeline, "aaa.example", "ok"),
                ("aaa.example", lifeline, "permanent lifeline (local)")):
            with self.subTest(dialled=dialled, asserted=asserted):
                flow = _http_flow(dialled, asserted, scheme="http", port=80)
                with mock.patch.object(
                        addon.socket, "getaddrinfo",
                        return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
                     mock.patch.object(addon, "_post_authorize", return_value={
                         "decision": "allow", "reason": "ok"}), \
                     mock.patch.object(addon, "_audit") as audited:
                    run(addon.request(flow))
                audited.assert_called_once_with(
                    "allow", stage="http", proto="http", host=asserted, port=80,
                    method="GET", client=SANDBOX_PEER, url=f"http://{asserted}/",
                    reason=reason, central=False)

    def test_a_fully_central_decision_is_not_ingested_twice(self):
        # The other side of the fold: nothing local, so /authorize already wrote it.
        flow = _http_flow("allowed.com", "allowed.com", scheme="http", port=80)
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               side_effect=self._authorize_by_host({"allowed.com"})), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.request(flow))
        self.assertTrue(audited.call_args[1]["central"])

    def test_locally_denied_requests_still_name_their_client(self):
        """The guard and port-gate denials are audited BEFORE /authorize is reached,
        so they are ingested rows — and an ingested row that cannot say who asked is
        half a record. They read the peer only after the guards until this ingest
        made them visible, which is where the omission would have shown up."""
        flow = _http_flow("allowed.com", "allowed.com", scheme="http", port=8080,
                          peer="172.30.0.135")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize") as posted, \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)
        posted.assert_not_called()
        fields = audited.call_args[1]
        self.assertIn("port 8080 not permitted", fields["reason"])
        self.assertEqual(fields["client"], "172.30.0.135")
        self.assertEqual(fields["host"], "allowed.com")
        self.assertFalse(fields["central"])

    def test_the_authorize_call_says_which_sandbox_asked(self):
        """The control plane is SHARED across sandboxes, so an audit row that cannot
        name the client is half a record. ``http_connect`` has always sent it; this
        path never did, so every plaintext-HTTP decision was stored against no client.

        It survived this long because nothing rendered the column — and because the
        flow stub had no ``client_conn`` for a test to have caught it with. Found in
        the first live run after the decisions table grew a client column and showed
        an em dash where the address belonged."""
        seen = []

        def capture(payload):
            seen.append(payload)
            return {"decision": "allow", "reason": "ok"}

        flow = _http_flow("allowed.com", "allowed.com", peer="172.30.0.130")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize", side_effect=capture):
            run(addon.request(flow))
        self.assertTrue(seen, "no authorize call was made")
        self.assertEqual(seen[0]["client"], "172.30.0.130")
        # The stage travels too — it is what the decisions table renders as the
        # qualifier distinguishing a plaintext decision from a tunnelled one.
        self.assertEqual(seen[0]["stage"], "http")

    def test_a_connect_and_a_request_report_the_client_the_same_way(self):
        # One derivation, two hooks. They disagreed silently for as long as only one
        # of them was checked.
        calls = []

        def capture(payload):
            calls.append(payload)
            return {"decision": "allow", "reason": "ok"}

        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize", side_effect=capture):
            run(addon.http_connect(_connect_flow("allowed.com", peer="172.30.0.137")))
            run(addon.request(_http_flow("allowed.com", "allowed.com",
                                         peer="172.30.0.137")))
        self.assertEqual([c["client"] for c in calls], ["172.30.0.137", "172.30.0.137"])

    def test_fronted_host_header_is_denied(self):
        # Transport host is authorized, but the Host header names a different,
        # non-authorized site — must be denied even though request.host is fine.
        flow = _http_flow("allowed.com", "fronted.com")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               side_effect=self._authorize_by_host({"allowed.com"})):
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)

    def test_forbidden_authority_denied_by_guard(self):
        flow = _http_flow("allowed.com", "control-plane")
        with mock.patch.object(addon, "_post_authorize") as posted:
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)
        posted.assert_not_called()

    def test_bad_port_denied(self):
        flow = _http_flow("allowed.com", "allowed.com", scheme="http", port=8080)
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize") as posted:
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)
        posted.assert_not_called()


def _marked(value, limit):
    return f"{value[:limit]}… [cut by the egress proxy, {len(value)} characters in all]"


class LongFieldTests(unittest.TestCase):
    """A request's long fields are cut and marked in what the proxy sends and in the
    line it writes: the URL and method in the ``/authorize`` payload, and every string
    field in the audit line, whose length the control plane's ingest bounds."""

    #: ``ingest.DRAIN_BLOCK``'s default: a longer line is skipped.
    #: ``AuditLineFitsTheDrainBlockTests`` holds the limits themselves to it.
    DRAIN_BLOCK = 1024 * 1024
    ASTRAL = "\U0001f600"               # 12 bytes as JSON escapes it

    def _written(self):
        """Capture the audit lines written meanwhile, for ``_row``."""
        return self.assertLogs(addon.audit_logger, logging.INFO)

    def _row(self, written):
        """The one line written, parsed, once it is known to fit the ingest's block."""
        self.assertEqual(len(written.records), 1)
        line = written.records[0].getMessage()
        self.assertLess(len(line.encode()) + 1, self.DRAIN_BLOCK)
        return json.loads(line)

    def _request(self, host="allowed.com", **request):
        """Run ``request`` over a plain-HTTP flow with these request attributes, and
        return the flow, the payloads sent and the audit row."""
        flow = _http_flow(host, host, scheme="http", port=80)
        for name, value in request.items():
            setattr(flow.request, name, value)
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}) as posted, \
             self._written() as written:
            run(addon.request(flow))
        return flow, [c.args[0] for c in posted.call_args_list], self._row(written)

    def test_a_url_is_cut_at_one_limit_in_the_question_and_another_in_the_line(self):
        for length, asked_whole, audited_whole in (
                (4096, True, True), (4097, False, True),
                (8192, False, True), (8193, False, False), (100_000, False, False)):
            with self.subTest(length=length):
                url = "http://allowed.com/".ljust(length, "x")
                _flow, (asked,), row = self._request(pretty_url=url)
                self.assertEqual(asked["url"], url if asked_whole else _marked(url, 4096))
                self.assertEqual(row["url"], url if audited_whole else _marked(url, 8192))

    def test_a_long_method_is_cut_in_the_question(self):
        for length, whole in ((128, True), (129, False), (8_000_000, False)):
            with self.subTest(length=length):
                method = "M" * length
                _flow, (asked,), _row = self._request(method=method)
                self.assertEqual(asked["method"], method if whole else _marked(method, 128))

    def test_a_method_or_url_that_is_none_or_absent_is_sent_so(self):
        _flow, (asked,), _row = self._request(method=None, pretty_url=None)
        self.assertIsNone(asked["method"])
        self.assertIsNone(asked["url"])
        with mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}) as posted:
            run(addon._authorize("allowed.com", stage="connect", client=SANDBOX_PEER))
        self.assertEqual(posted.call_args.args[0], {
            "host": "allowed.com", "stage": "connect", "client": SANDBOX_PEER})

    def test_every_string_field_of_a_line_is_cut_and_nothing_else_is(self):
        whole, long = "w" * 8192, "l" * 8193
        for name in ("host", "client", "method", "url", "reason", "sni", "authority"):
            for value, kept in ((whole, whole), (long, _marked(long, 8192))):
                with self.subTest(field=name, length=len(value)):
                    with self._written() as written:
                        addon._audit("deny", **{name: value})
                    self.assertEqual(self._row(written)[name], kept)
        others = {"port": 443, "central": False, "method": None,
                  "http_ports": list(range(9000))}
        with self._written() as written, \
             mock.patch.object(addon.time, "time", return_value=1700000000.1234):
            addon._audit("startup", **others)
        self.assertEqual(self._row(written),
                         {"ts": 1700000000.123, "decision": "startup", **others})

    def test_a_line_of_the_widest_characters_fits_the_block(self):
        # Four such fields whole are over 1 MiB: the block check in ``_row`` can fail.
        value = self.ASTRAL * 25_000
        names = ("host", "method", "url", "reason")
        self.assertGreater(len(json.dumps(dict.fromkeys(names, value))), self.DRAIN_BLOCK)
        with self._written() as written:
            addon._audit("deny", stage="http", proto="http", port=80, client=SANDBOX_PEER,
                         central=False, **dict.fromkeys(names, value))
        row = self._row(written)
        for name in names:
            self.assertEqual(row[name], _marked(value, 8192))

    def test_a_lifeline_allow_with_a_huge_url_leaves_a_line_the_ingest_reads(self):
        # Allowed locally, so this line is the central audit's only source.
        url = "http://api.anthropic.com/".ljust(1_100_000, "x")
        flow, asked, row = self._request("api.anthropic.com", pretty_url=url)
        self.assertIsNone(flow.response)
        self.assertEqual(asked, [])
        self.assertEqual(row["decision"], "allow")
        self.assertIs(row["central"], False)
        self.assertEqual(row["url"], _marked(url, 8192))

    def test_a_refused_huge_host_leaves_a_line_the_ingest_reads(self):
        # Over-long label, so the refusal quotes the name: it is in three fields.
        host = "a" * 400_000 + ".example.com"
        url = f"http://{host}/"
        flow, asked, row = self._request(pretty_host=host, pretty_url=url)
        self.assertIsNotNone(flow.response)
        self.assertEqual(asked, [])
        self.assertEqual(row["decision"], "deny")
        self.assertIs(row["central"], False)
        self.assertEqual(row["host"], _marked(host, 8192))
        self.assertEqual(row["url"], _marked(url, 8192))
        self.assertIn("a" * 1000, row["reason"])
        self.assertRegex(row["reason"], r"… \[cut by the egress proxy, 4\d{5} characters in all\]$")


class RefusedClientHookTests(unittest.TestCase):
    """A client that never has egress is refused by both hooks before any other
    check, so nothing it asks for reaches policy: /authorize is patched to allow, and
    is never called. Which addresses those are is ``RefusedClientTests``'s, in
    tests/test_egress_addon.py."""

    REGISTRY = "172.28.0.3"             # in class `mcp`, so a rule could allow it
    GATEWAY = "172.30.0.11"             # in no class, so one approval could

    def setUp(self):
        addon._conn_authority.clear()

    def _refused(self, hook, flow):
        """Run ``hook`` over ``flow``, which must be refused as policy without
        asking, and return the one audit line it wrote."""
        with mock.patch.object(addon.http.Response, "make") as make, \
             mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}
                               ) as posted, \
             mock.patch.object(addon, "_audit") as audited:
            run(hook(flow))
        posted.assert_not_called()
        make.assert_called_once_with(*_POLICY_403)
        self.assertIs(flow.response, make.return_value)
        self.assertEqual(addon._conn_authority, {})
        audited.assert_called_once()
        self.assertEqual(audited.call_args.args, ("deny",))
        return audited.call_args.kwargs

    def test_a_connect_is_refused_and_audited(self):
        for client in (self.REGISTRY, self.GATEWAY, f"::ffff:{self.REGISTRY}"):
            with self.subTest(client=client):
                line = self._refused(addon.http_connect,
                                     _connect_flow("allowed.example", peer=client))
                self.assertEqual(line, {
                    "stage": "connect", "proto": "connect", "host": "allowed.example",
                    "port": 443, "client": client, "central": False,
                    "reason": addon._refused_client(client)})

    def test_a_request_is_refused_and_audited(self):
        # The asserted name is the one recorded, as the port gate records it.
        for client in (self.REGISTRY, self.GATEWAY):
            with self.subTest(client=client):
                flow = _http_flow("transport.example", "asserted.example",
                                  scheme="http", port=80, method="POST", peer=client)
                self.assertEqual(self._refused(addon.request, flow), {
                    "stage": "http", "proto": "http", "host": "asserted.example",
                    "port": 80, "client": client, "method": "POST",
                    "url": "http://asserted.example/", "central": False,
                    "reason": addon._refused_client(client)})

    def test_the_refusal_comes_before_the_relay_guard_and_the_port_gate(self):
        for host, port in (("control-plane", 443), ("allowed.example", 8443)):
            for hook, flow in (
                    (addon.http_connect,
                     _connect_flow(host, port=port, peer=self.REGISTRY)),
                    (addon.request,
                     _http_flow(host, host, port=port, peer=self.REGISTRY))):
                with self.subTest(host=host, port=port, hook=hook.__name__):
                    self.assertEqual(self._refused(hook, flow)["reason"],
                                     addon._refused_client(self.REGISTRY))

    def test_the_audited_host_is_the_a_label(self):
        name = "b\u00fccher.example"
        for hook, flow in (
                (addon.http_connect, _connect_flow(name, peer=self.REGISTRY)),
                (addon.request, _http_flow(name, name, peer=self.REGISTRY))):
            with self.subTest(hook=hook.__name__):
                self.assertEqual(self._refused(hook, flow)["host"],
                                 "xn--bcher-kva.example")


def _unencodable(name, *_args, **_kwargs):
    """What the real resolver does with a name IDNA cannot encode: raise
    ``UnicodeError`` (not ``OSError``) before any query is sent. Verified against
    CPython for an empty label, a 64-character label and a non-encodable character;
    used as a ``getaddrinfo`` side effect so the guard runs offline."""
    if ".." in name or any(len(label) > 63 for label in name.split(".")):
        raise UnicodeError("label empty or too long")
    return [(2, 1, 6, "", ("93.184.216.34", 0))]


class FailClosedTests(unittest.TestCase):
    """A hook that raises must refuse the flow, because mitmproxy will not: its
    addon-error handling logs and lets the flow proceed, which for this addon is a
    request dialled with no port gate, no relay guard, no policy question and no
    audit row. The first instance found was a plaintext request whose ``Host``
    header the resolver could not encode — ``getaddrinfo`` raises ``UnicodeError``,
    ``_forbidden_reason`` caught only ``OSError``. That case is pinned here on its
    own, and then the class it belongs to: ANY exception, in any hook, refuses."""

    def setUp(self):
        addon._conn_authority.clear()

    def test_a_host_header_the_resolver_cannot_encode_is_denied(self):
        """The reproduction: absolute-form request to an arbitrary host,
        ``Host: a..b``. Before the fix the hook raised and mitmproxy relayed it. Now
        the static half refuses it, before the port gate and before policy
        (``ResolveAfterAllowTests``)."""
        flow = _http_flow("exfil.example", "a..b", scheme="http", port=80)
        with mock.patch.object(addon.socket, "getaddrinfo", side_effect=_unencodable), \
             mock.patch.object(addon, "_post_authorize") as posted, \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)
        decision, fields = audited.call_args[0][0], audited.call_args[1]
        self.assertEqual(decision, "deny")
        self.assertEqual(fields["host"], "a..b")
        self.assertIn("not a resolvable hostname", fields["reason"])
        self.assertFalse(fields["central"])
        posted.assert_not_called()

    def test_an_over_long_label_is_denied_by_the_guard(self):
        """``_a_label`` passes it through (that test says why); the guard is where
        it stops. Both the CONNECT authority and a Host header take this path."""
        name = "a" * 64 + ".example.com"
        with mock.patch.object(addon.socket, "getaddrinfo", side_effect=_unencodable):
            self.assertIn("not a resolvable hostname", addon._forbidden_reason(name))
            flow = _connect_flow(name)
            with mock.patch.object(addon, "_post_authorize") as posted:
                run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        posted.assert_not_called()

    def test_a_name_at_dns_s_length_limit_passes_and_one_over_is_refused(self):
        """Literal lengths, so a changed constant fails; every label is within 63
        characters, so the encoding check is not what refuses."""
        longest = ".".join(["a" * 63] * 3 + ["b" * 61])
        self.assertEqual(len(longest), 253)
        self.assertIsNone(addon._forbidden_static(longest))
        self.assertIsNone(addon._forbidden_static(None))
        # The root's trailing dot does not count.
        self.assertIsNone(addon._forbidden_static(longest + "."))
        for name in (longest + "b", longest + "b."):
            with self.subTest(name=name):
                self.assertEqual(
                    addon._forbidden_static(name),
                    "destination name is 254 characters long, over DNS's limit of 253")

    def test_the_length_is_measured_before_trailing_dots_are_stripped(self):
        """Policy and the card get the name with its dots, so the dots count."""
        dots = "." * 40000
        self.assertIn("over DNS's limit", addon._forbidden_static("example.com" + dots))
        # A forbidden host or address keeps its own reason, whatever its length.
        self.assertIn("forbidden destination host",
                      addon._forbidden_static("control-plane" + dots))
        self.assertIn("forbidden destination IP",
                      addon._forbidden_static("169.254.169.254" + dots))

    def test_an_over_long_name_is_refused_by_both_hooks_before_policy(self):
        name = ".".join(["a" * 63] * 3 + ["b" * 62])
        self.assertEqual(len(name), 254)
        for flow, hook in ((_connect_flow(name), addon.http_connect),
                           (_http_flow("example.com", name, scheme="http", port=80),
                            addon.request)):
            with self.subTest(hook=hook.__name__), \
                 mock.patch.object(addon.socket, "getaddrinfo", side_effect=_unencodable), \
                 mock.patch.object(addon, "_post_authorize") as posted, \
                 mock.patch.object(addon, "_audit") as audited:
                run(hook(flow))
                self.assertIsNotNone(flow.response)
                posted.assert_not_called()
                audited.assert_called_once()
                decision, fields = audited.call_args[0][0], audited.call_args[1]
                self.assertEqual(decision, "deny")
                self.assertEqual(fields["host"], name)
                self.assertIn("over DNS's limit", fields["reason"])
                self.assertFalse(fields["central"])

    def test_any_exception_in_http_connect_denies_and_audits(self):
        flow = _connect_flow("example.com", cid="boom-connect")
        with mock.patch.object(addon, "_forbidden", side_effect=RuntimeError("boom")), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        # Nothing was authorized, so nothing may be remembered for the SNI stage.
        self.assertNotIn("boom-connect", addon._conn_authority)
        decision, fields = audited.call_args[0][0], audited.call_args[1]
        self.assertEqual(decision, "deny")
        self.assertEqual(fields["stage"], "connect")
        self.assertEqual(fields["host"], "example.com")
        self.assertEqual(fields["port"], 443)
        self.assertEqual(fields["client"], SANDBOX_PEER)
        self.assertIn("RuntimeError: boom", fields["reason"])
        self.assertFalse(fields["central"])

    def test_any_exception_in_request_denies_and_audits(self):
        flow = _http_flow("example.com", "example.com", scheme="http", port=80,
                          method="POST")
        with mock.patch.object(addon, "_forbidden", side_effect=RuntimeError("boom")), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)
        decision, fields = audited.call_args[0][0], audited.call_args[1]
        self.assertEqual(decision, "deny")
        self.assertEqual(fields["stage"], "http")
        self.assertEqual(fields["host"], "example.com")
        self.assertEqual(fields["method"], "POST")
        self.assertEqual(fields["url"], "http://example.com/")
        self.assertEqual(fields["client"], SANDBOX_PEER)
        self.assertIn("RuntimeError: boom", fields["reason"])

    def test_any_exception_in_tls_clienthello_refuses_passthrough_and_audits(self):
        """The TLS stage has no response to set; refusing means interception stays
        ON, which is the same fail-closed shape the hook already documents."""
        data = _client_hello("example.com")
        with mock.patch.object(addon, "_conn_authority",
                               mock.Mock(get=mock.Mock(side_effect=RuntimeError("boom")))), \
             mock.patch.object(addon, "_audit") as audited:
            addon.tls_clienthello(data)
        self.assertFalse(data.ignore_connection)
        decision, fields = audited.call_args[0][0], audited.call_args[1]
        self.assertEqual(decision, "deny")
        self.assertEqual(fields["stage"], "sni")
        self.assertEqual(fields["host"], "example.com")
        self.assertEqual(fields["client"], SANDBOX_PEER)

    def test_any_exception_in_next_layer_closes_and_audits(self):
        """Left to mitmproxy's own error handling, its addon would choose the layer
        next, and could relay. The object names no host, so the row takes it from the
        authority recorded at the CONNECT."""
        addon._conn_authority["c1"] = "example.com"
        nextlayer = _next_layer()
        nextlayer.data_client = mock.Mock(side_effect=RuntimeError("boom"))
        with mock.patch.object(addon, "_audit") as audited:
            addon.next_layer(nextlayer)
        self.assertIsInstance(nextlayer.layer, addon._ClosedTunnel)
        audited.assert_called_once_with(
            "deny", stage="sni", central=False, host="example.com", client=SANDBOX_PEER,
            reason="addon error, fail-closed (RuntimeError: boom)")

    def test_the_audit_row_survives_a_flow_it_cannot_read(self):
        """The row is what the operator has when the hook did not get to write its
        own, so it must land even when the flow object is itself the problem."""
        flow = SimpleNamespace()  # no request, no client_conn — nothing to read
        with mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        decision, fields = audited.call_args[0][0], audited.call_args[1]
        self.assertEqual(decision, "deny")
        self.assertEqual(fields["stage"], "connect")
        self.assertNotIn("host", fields)
        self.assertNotIn("client", fields)
        self.assertIn("AttributeError", fields["reason"])

    def test_a_healthy_hook_is_unchanged(self):
        """The wrapper is transparent on the happy path: same decision, one audit
        row, and the authority still recorded for the SNI stage."""
        flow = _connect_flow("example.com", cid="fine")
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]), \
             mock.patch.object(addon, "_post_authorize",
                               return_value={"decision": "allow", "reason": "ok"}), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        self.assertIsNone(flow.response)
        self.assertEqual(addon._conn_authority["fine"], "example.com")
        audited.assert_called_once()
        self.assertEqual(audited.call_args[0][0], "allow")


class PortGateOrderTests(unittest.TestCase):
    """The static half of the relay guard (a forbidden hostname or literal IP) runs
    first, so a probe at the control plane is refused for what it is whatever port it
    picked — `boundary-check.sh` relies on that 403. A refused port never resolves."""

    def setUp(self):
        addon._conn_authority.clear()

    def _never_resolve(self):
        """Recording, asserted afterwards, for the reason ``ResolveAfterAllowTests``
        gives."""
        return mock.patch.object(addon.socket, "getaddrinfo",
                                 return_value=[(2, 1, 6, "", ("93.184.216.34", 0))])

    def test_a_refused_connect_port_never_resolves(self):
        flow = _connect_flow("exfil.attacker.example", port=22)
        with self._never_resolve() as resolved, \
             mock.patch.object(addon, "_post_authorize") as posted, \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        self.assertIn("port 22 not permitted", audited.call_args[1]["reason"])
        posted.assert_not_called()
        resolved.assert_not_called()

    def test_a_refused_http_port_never_resolves_either_name(self):
        flow = _http_flow("exfil.attacker.example", "other.attacker.example",
                          scheme="http", port=8080)
        with self._never_resolve() as resolved, \
             mock.patch.object(addon, "_post_authorize") as posted, \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)
        self.assertIn("port 8080 not permitted", audited.call_args[1]["reason"])
        posted.assert_not_called()
        resolved.assert_not_called()

    def test_a_forbidden_name_on_a_refused_port_is_still_refused_as_forbidden(self):
        """Static half first: the audit row names the control plane, not the port."""
        for flow, hook in ((_connect_flow("control-plane", port=8090), addon.http_connect),
                           (_http_flow("control-plane", "control-plane", scheme="http",
                                       port=8090), addon.request)):
            with self.subTest(hook=hook.__name__):
                with self._never_resolve() as resolved, \
                     mock.patch.object(addon, "_audit") as audited:
                    run(hook(flow))
                self.assertIsNotNone(flow.response)
                self.assertIn("forbidden destination host", audited.call_args[1]["reason"])
                resolved.assert_not_called()

    def test_a_literal_forbidden_ip_on_a_refused_port_is_still_refused_as_forbidden(self):
        flow = _connect_flow("172.31.0.2", port=8090)
        with self._never_resolve() as resolved, \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        self.assertIn("forbidden destination IP", audited.call_args[1]["reason"])
        resolved.assert_not_called()

    def test_the_whole_verdict_is_still_one_call(self):
        """``_forbidden_reason`` remains the two halves joined, for callers that
        want it in one place — and the tests that exercise it as such."""
        with self._never_resolve() as resolved:
            self.assertIn("control plane", addon._forbidden_reason("control-plane"))
        resolved.assert_not_called()
        with mock.patch.object(addon.socket, "getaddrinfo",
                               return_value=[(2, 1, 6, "", ("172.31.0.2", 0))]):
            self.assertIn("resolves to", addon._forbidden_reason("rebind.example.com"))


class ResolveAfterAllowTests(unittest.TestCase):
    """The resolving half runs only once policy allowed the name (see
    ``_forbidden_resolved``): a refused or held-then-refused name never resolves; an
    allowed one still cannot reach a forbidden range."""

    REBOUND = ((2, 1, 6, "", ("172.31.0.2", 0)),)
    PUBLIC = ((2, 1, 6, "", ("93.184.216.34", 0)),)

    def setUp(self):
        addon._conn_authority.clear()

    def _resolver(self, **kwargs):
        """A recording resolver, asserted on afterwards. Not one that raises: the
        hooks' fail-closed wrapper turns any exception into a deny, which would let
        a resolve-first regression pass a test that only checks for the deny."""
        kwargs.setdefault("return_value", self.PUBLIC)
        return mock.patch.object(addon.socket, "getaddrinfo", **kwargs)

    def _policy(self, decision, reason="r"):
        return mock.patch.object(addon, "_post_authorize",
                                 return_value={"decision": decision, "reason": reason})

    def test_a_name_policy_refuses_never_resolves(self):
        for reason in ("blocked by rule", "hold capacity exceeded",
                       "no decision within hold timeout — default-deny"):
            with self.subTest(reason=reason):
                flow = _connect_flow("chunk1.attacker.example")
                with self._resolver() as resolved, self._policy("deny", reason):
                    run(addon.http_connect(flow))
                self.assertIsNotNone(flow.response)
                resolved.assert_not_called()

    def test_a_plaintext_request_policy_refuses_never_resolves_either_name(self):
        flow = _http_flow("chunk1.attacker.example", "chunk2.attacker.example",
                          scheme="http", port=80)
        with self._resolver() as resolved, self._policy("deny"):
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)
        resolved.assert_not_called()

    def test_an_unreachable_control_plane_never_resolves(self):
        flow = _connect_flow("chunk1.attacker.example")
        with self._resolver() as resolved, \
             mock.patch.object(addon, "_post_authorize",
                               side_effect=OSError("control plane is down")):
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        resolved.assert_not_called()

    def test_an_allowed_name_is_resolved_and_passes(self):
        flow = _connect_flow("ok.example", cid="ok")
        with self._resolver() as resolved, self._policy("allow"):
            run(addon.http_connect(flow))
        self.assertIsNone(flow.response)
        self.assertEqual(addon._conn_authority["ok"], "ok.example")
        resolved.assert_called_once()

    def test_the_lookup_runs_off_the_event_loop(self):
        # Inline, one slow lookup would stall every connection the proxy carries.
        def resolve(*_args):
            resolved_on.append(threading.get_ident())
            return self.PUBLIC

        async def on_loop(hook, flow):
            await hook(flow)
            return threading.get_ident()

        for hook, flow in (
                (addon.http_connect, _connect_flow("ok.example")),
                (addon.request, _http_flow("ok.example", "ok.example",
                                           scheme="http", port=80))):
            with self.subTest(hook=hook.__name__):
                resolved_on = []
                with self._resolver(side_effect=resolve), self._policy("allow"):
                    loop_thread = run(on_loop(hook, flow))
                self.assertIsNone(flow.response)
                self.assertEqual(len(resolved_on), 1)
                self.assertNotEqual(resolved_on[0], loop_thread)

    def test_an_allowed_name_that_resolves_into_control_net_is_still_refused(self):
        flow = _connect_flow("rebind.example.com", cid="rb")
        with self._resolver(return_value=self.REBOUND), self._policy("allow"), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        self.assertNotIn("rb", addon._conn_authority)
        audited.assert_called_once()
        decision, fields = audited.call_args[0][0], audited.call_args[1]
        self.assertEqual(decision, "deny")
        self.assertIn("resolves to forbidden", fields["reason"])
        # Decided here after the control plane recorded its allow, so it is ingested.
        self.assertFalse(fields["central"])

    def test_an_allowed_plaintext_request_is_refused_if_either_name_is_rebound(self):
        def resolve(name, *_):
            return self.REBOUND if name == "fronted.example" else self.PUBLIC
        flow = _http_flow("ok.example", "fronted.example", scheme="http", port=80)
        with self._resolver(side_effect=resolve), self._policy("allow"), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)
        self.assertEqual(audited.call_args[1]["host"], "fronted.example")
        self.assertIn("resolves to forbidden", audited.call_args[1]["reason"])

    def test_an_allowed_plaintext_request_is_refused_if_the_transport_host_is_rebound(self):
        # The transport host is the one mitmproxy dials, so it must be checked too.
        def resolve(name, *_):
            return self.REBOUND if name == "dialled.example" else self.PUBLIC
        flow = _http_flow("dialled.example", "public.example", scheme="http", port=80)
        with self._resolver(side_effect=resolve), self._policy("allow"), \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.request(flow))
        self.assertIsNotNone(flow.response)
        self.assertEqual(audited.call_args[1]["host"], "dialled.example")
        self.assertIn("resolves to forbidden", audited.call_args[1]["reason"])

    def test_the_lifeline_is_resolved_too(self):
        # Allowed locally, with no control-plane call, and still checked.
        flow = _connect_flow("api.anthropic.com", cid="lf")
        with self._resolver(return_value=self.REBOUND), \
             mock.patch.object(addon, "_post_authorize") as posted:
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        self.assertNotIn("lf", addon._conn_authority)
        posted.assert_not_called()

    def test_an_unencodable_name_is_refused_before_policy(self):
        # The one resolver failure that needs no query stays ahead of policy, so a
        # name that is not a name cannot raise a card.
        flow = _connect_flow("a..b")
        with self._resolver() as resolved, \
             mock.patch.object(addon, "_post_authorize") as posted, \
             mock.patch.object(addon, "_audit") as audited:
            run(addon.http_connect(flow))
        self.assertIsNotNone(flow.response)
        self.assertIn("not a resolvable hostname", audited.call_args[1]["reason"])
        posted.assert_not_called()
        resolved.assert_not_called()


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
                          status: int = 200,
                          hold: threading.Event | None = None) -> tuple[int, list]:
    """An HTTP server on loopback answering every request ``status`` with ``reply``, and
    the list it records each request line in. Given ``hold``, it records the request and
    stays silent until the event is set, then closes the connection unanswered."""
    seen: list[str] = []

    class Answer(http.server.BaseHTTPRequestHandler):
        def _answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append(self.requestline)
            if hold is not None:
                hold.wait(30)
                return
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
    if hold is not None:
        # Last, so it runs first: ``shutdown`` waits for the handler.
        test.addCleanup(hold.set)
    return server.server_address[1], seen


class PostAuthorizeTests(unittest.TestCase):
    def test_post_authorize_ignores_proxy_environment(self):
        reply = {"decision": "allow", "reason": "rule"}
        body = json.dumps(reply).encode()
        proxy_port, proxy_seen = answering_on_loopback(self, body)
        control_port, control_seen = answering_on_loopback(self, body)
        with inherited_proxy(proxy_port):
            fresh = load_egress_addon()
            fresh.AUTHORIZE_URL = f"http://127.0.0.1:{control_port}/authorize"
            answer = fresh._post_authorize({"host": "example.com"})
        self.assertEqual(proxy_seen, [])
        self.assertEqual(control_seen, ["POST /authorize HTTP/1.1"])
        self.assertEqual(answer, reply)

    def test_a_silent_control_plane_is_a_refusal_once_the_timeout_passes(self):
        port, seen = answering_on_loopback(self, b"", hold=threading.Event())

        async def scenario():
            return await asyncio.wait_for(
                addon._authorize("example.com", stage="connect"), 2)

        with mock.patch.object(addon, "AUTHORIZE_URL",
                               f"http://127.0.0.1:{port}/authorize"), \
             mock.patch.object(addon, "CONTROL_TIMEOUT", 0.2):
            verdict = run(scenario())
        self.assertEqual(seen, ["POST /authorize HTTP/1.1"])
        self.assertEqual((verdict.allowed, verdict.central, verdict.refusal),
                         (False, False, "unavailable"))
        self.assertIn("timed out", verdict.reason.lower())


class ControlPlaneStatusTests(unittest.TestCase):
    """What ``_authorize`` makes of an HTTP error status, through the real
    ``_post_authorize``: a 4xx is the control plane refusing the question, any other is
    an outage."""

    def _verdict(self, status):
        port, seen = answering_on_loopback(
            self, b'{"detail": "a detail nobody quotes"}', status)
        with mock.patch.object(addon, "AUTHORIZE_URL",
                               f"http://127.0.0.1:{port}/authorize"):
            verdict = run(addon._authorize("example.com", stage="http"))
        self.assertEqual(seen, ["POST /authorize HTTP/1.1"])
        return verdict

    def test_a_4xx_is_a_policy_refusal_naming_its_status(self):
        for status in (400, 404, 413, 422, 499):
            with self.subTest(status=status):
                self.assertEqual(self._verdict(status), addon.Verdict(
                    False, f"control plane refused the question (HTTP {status}), "
                           f"fail-closed", False, "policy"))

    def test_any_other_error_status_is_an_outage(self):
        # 399 and 500 are the neighbours of the range; urllib raises on both.
        for status in (399, 500):
            with self.subTest(status=status):
                verdict = self._verdict(status)
                self.assertEqual((verdict.allowed, verdict.central, verdict.refusal),
                                 (False, False, "unavailable"))
                self.assertRegex(verdict.reason,
                                 rf"^control-plane unreachable, fail-closed .*{status}")


class AuthorizePoolTests(unittest.TestCase):
    """Held ``/authorize`` calls stay in their own pool and never pin the default
    executor that the lifeline's lookups need."""

    def tearDown(self):
        addon._conn_authority.clear()

    def test_lifeline_completes_while_authorize_pool_is_full(self):
        workers = addon.AUTHORIZE_WORKERS
        release = threading.Event()
        entered = []

        def stuck(payload):
            entered.append(threading.get_ident())
            release.wait(30)
            return {"decision": "deny", "reason": "held"}

        async def scenario():
            from concurrent.futures import ThreadPoolExecutor
            asyncio.get_running_loop().set_default_executor(
                ThreadPoolExecutor(max_workers=2))
            held = []
            try:
                for i in range(workers + 1):
                    flow = _connect_flow("example.com", cid=f"held-{i}")
                    held.append(asyncio.ensure_future(addon.http_connect(flow)))
                for _ in range(200):
                    if len(entered) >= workers:
                        break
                    await asyncio.sleep(0.01)
                await asyncio.sleep(0.05)  # let any extra call past the cap enter
                self.assertEqual(
                    len(entered), workers,
                    "authorize pool did not hold at AUTHORIZE_WORKERS")
                lifeline = _connect_flow(
                    "api.anthropic.com", cid="lifeline", peer=SANDBOX_PEER)
                await asyncio.wait_for(addon.http_connect(lifeline), 2)
                self.assertIsNone(lifeline.response)
                self.assertEqual(
                    addon._conn_authority.get("lifeline"), "api.anthropic.com")
            finally:
                release.set()
                for task in held:
                    task.cancel()
                await asyncio.gather(*held, return_exceptions=True)

        with mock.patch.object(addon, "_post_authorize", side_effect=stuck), \
             mock.patch.object(
                 addon.socket, "getaddrinfo",
                 return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]) as resolved:
            run(scenario())
        resolved.assert_called_once_with("api.anthropic.com", None)


class ClientDisconnectedTests(unittest.TestCase):
    def test_authority_is_dropped(self):
        addon._conn_authority["c9"] = "example.com"
        addon.client_disconnected(SimpleNamespace(id="c9"))
        self.assertNotIn("c9", addon._conn_authority)

    def test_unknown_client_is_harmless(self):
        addon.client_disconnected(SimpleNamespace(id="never-seen"))  # no raise


if __name__ == "__main__":
    unittest.main()
