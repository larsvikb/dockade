# SPDX-License-Identifier: Apache-2.0
"""Guards over the MCP gateway's bind refusal.

``tests/test_topology.py`` asserts that compose gives the gateway the right legs
and that its forbidden-CIDR default matches the real subnets. That is the
configuration side. This file asserts the other half: that the process actually
REFUSES the configurations that list describes, rather than merely carrying a
list which describes them.

The distinction is the one #37 hit on the control plane. A guard that refused only
wildcards was satisfied by `CONTROL_TOOL_BIND=172.29.0.2` — a concrete address on
the other enforcer's network — and every healthcheck stayed green. Both spellings
of the mistake are tested here, because one check does not imply the other.
"""
from __future__ import annotations

import asyncio
import contextlib
import gc
import hashlib
import inspect
import io
import ipaddress
import itertools
import json
import re
import sys
import threading
import time
import tracemalloc
import types
import unittest
from typing import ClassVar
from unittest import mock

from _loader import load_discovery, load_surface, load_tool_gateway
from test_topology import _scalar, _service

#: The configuration compose actually deploys. Written out rather than read from
#: compose: test_topology.py already holds those two equal, and re-deriving it here
#: would make this file pass for whatever compose happens to say.
GOOD = {"GATEWAY_AGENT_BIND": "172.30.0.11"}

#: Two rosters that differ, for the pacing tests. Content is irrelevant —
#: what is under test is whether the loop notices they are not the same.
ROSTER_A = [{"server": "a"}]
ROSTER_B = [{"server": "b"}]


#: What a request adds to speak MCP revision 2026-07-28. Written out rather than read
#: from ``modern``, whose names these tests hold to the published ones.
MODERN_META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
               "io.modelcontextprotocol/clientCapabilities": {}}


def rpc(method: str, params: dict | None = None, modern: bool = False,
        message_id: object = 7) -> tuple[bytes, dict]:
    """The body and headers of one request, in the handshake's shape or 2026-07-28's.
    Header names in lower case, as Starlette stores them."""
    params = dict(params or {})
    headers = {}
    if modern:
        params["_meta"] = MODERN_META
        headers = {"mcp-protocol-version": "2026-07-28", "mcp-method": method}
        if method == "tools/call":
            headers["mcp-name"] = params["name"]
    return json.dumps({"jsonrpc": "2.0", "id": message_id, "method": method,
                       "params": params}).encode(), headers


class BindGuardTests(unittest.TestCase):

    def _guard(self, env: dict[str, str]) -> None:
        load_tool_gateway(env)._assert_bind_is_agent_facing_only()

    def test_the_deployed_configuration_is_accepted(self):
        # The positive control, and it earns its place: every other test here asserts
        # a refusal, so without this one a guard that refused EVERYTHING would pass
        # the whole file while making the gateway unstartable.
        self._guard(GOOD)

    def test_a_wildcard_bind_is_refused(self):
        # A wildcard serves the agent-facing MCP endpoint on mcp-net too, where the
        # server containers live. Each of those holds a write-capable credential.
        for wildcard in ("0.0.0.0", "::", "*", "", "::0", "0:0:0:0:0:0:0:0"):  # noqa: S104
            with self.subTest(bind=wildcard):
                with self.assertRaises(SystemExit) as caught:
                    self._guard({"GATEWAY_AGENT_BIND": wildcard})
                self.assertIn("is a wildcard", str(caught.exception))

    def test_an_address_on_mcp_net_is_refused(self):
        # The OTHER spelling, and the one a wildcard test misses. This is the exact
        # shape of the control plane's escaped case: a concrete, plausible-looking
        # address that happens to be on the network the surface must not reach.
        with self.assertRaises(SystemExit) as caught:
            self._guard({"GATEWAY_AGENT_BIND": "172.28.0.2"})
        self.assertIn("172.28.0.0/24", str(caught.exception))

    def test_an_address_on_a_control_network_is_refused(self):
        # The gateway has a leg on tool-authorize-net and none on the others, so
        # only the first of these is reachable-in-principle today. All are refused
        # anyway: the rule is that the agent surface lives on the agent's network,
        # and a guard that depended on today's topology would need revisiting every
        # time the topology changed — which is when it is least likely to happen.
        for addr in ("172.27.0.3", "172.29.0.2", "172.31.0.2", "172.23.0.2"):
            with self.subTest(bind=addr), self.assertRaises(SystemExit):
                self._guard({"GATEWAY_AGENT_BIND": addr})

    def _refuses_the_name(self, name, call):
        with self.assertRaises(SystemExit) as caught:
            call()
        self.assertIn(f"GATEWAY_AGENT_BIND={name!r} is not an IP address",
                      str(caught.exception))

    def test_a_hostname_is_refused_and_not_resolved(self):
        # A guard that resolved names would depend on DNS, which is the class of
        # check the relay guard exists because it cannot trust. Each of these can bind
        # ("0" as every interface), so none may be left to fail at bind time.
        for name in ("tool-gateway", "localhost", "0"):
            gateway = load_tool_gateway({"GATEWAY_AGENT_BIND": name})
            with self.subTest(bind=name, guard="forbidden networks"):
                self._refuses_the_name(name, gateway._assert_bind_is_agent_facing_only)
            with self.subTest(bind=name, guard="GATEWAY_MCP_NET"):
                self._refuses_the_name(name, gateway._assert_mcp_net_excludes_the_agent)
            with self.subTest(bind=name, guard="main"), \
                    mock.patch.object(gateway.discovery, "MCP_NET",
                                      ipaddress.ip_network("172.28.0.0/14")), \
                    mock.patch.object(gateway.outcomes, "setup",
                                      side_effect=AssertionError("got past the guard")):
                self._refuses_the_name(name, gateway.main)

    def test_main_refuses_a_forbidden_address_before_it_serves(self):
        gateway = load_tool_gateway({"GATEWAY_AGENT_BIND": "172.27.0.3"})
        with mock.patch.object(gateway.outcomes, "setup",
                               side_effect=AssertionError("got past the guard")), \
                self.assertRaises(SystemExit) as caught:
            gateway.main()
        self.assertIn("is inside 172.27.0.0/24", str(caught.exception))

    def test_an_ipv6_address_outside_every_forbidden_net_is_accepted(self):
        self._guard({"GATEWAY_AGENT_BIND": "fd00::11"})

    def test_an_unparseable_forbidden_entry_is_fatal(self):
        # Fail closed. This list has few members and every one is load-bearing, so a
        # typo must not read as "nothing is forbidden" — the failure mode would be a
        # process that starts, serves, and has no guard.
        with self.assertRaises(SystemExit) as caught:
            self._guard({**GOOD, "GATEWAY_BIND_FORBIDDEN": "172.28.0.0/24,not-a-cidr"})
        self.assertIn("not a CIDR", str(caught.exception))

    def test_a_forbidden_entry_with_host_bits_is_fatal(self):
        # Refused, not masked to the network it falls in, as GATEWAY_MCP_NET is.
        with self.assertRaises(SystemExit) as caught:
            self._guard({**GOOD, "GATEWAY_BIND_FORBIDDEN": "172.27.0.0/24,172.28.0.1/24"})
        self.assertIn("GATEWAY_BIND_FORBIDDEN entry '172.28.0.1/24' is not a CIDR",
                      str(caught.exception))

    def test_an_empty_forbidden_list_is_fatal(self):
        for empty in ("", "   ", ", ,"):
            with self.subTest(value=empty):
                with self.assertRaises(SystemExit) as caught:
                    self._guard({**GOOD, "GATEWAY_BIND_FORBIDDEN": empty})
                self.assertIn("GATEWAY_BIND_FORBIDDEN is empty", str(caught.exception))

    def test_an_mcp_net_holding_the_agent_bind_is_refused(self):
        # `/14` for `/24` has no host bits, so only this check stands between it and
        # credentials sent onto sandbox-net. Through main(), which must run it before
        # it serves; the deployed pair passes it.
        gateway = load_tool_gateway(GOOD)
        gateway._assert_mcp_net_excludes_the_agent()
        with mock.patch.object(gateway.discovery, "MCP_NET",
                               ipaddress.ip_network("172.28.0.0/14")), \
                mock.patch.object(gateway.outcomes, "setup",
                                  side_effect=AssertionError("got past the guard")), \
                self.assertRaises(SystemExit) as caught:
            gateway.main()
        self.assertIn("172.30.0.11", str(caught.exception))

    def test_the_guard_is_not_disabled_by_an_empty_forbidden_list(self):
        # The wildcard refusal stands on its own rather than being a special case of
        # the CIDR check: it runs before the list is read, so a wildcard is named as
        # one even beside a list that is refused in its turn.
        with self.assertRaises(SystemExit) as caught:
            self._guard({"GATEWAY_AGENT_BIND": "0.0.0.0",  # noqa: S104
                         "GATEWAY_BIND_FORBIDDEN": ""})
        self.assertIn("wildcard", str(caught.exception))


class ReconcilePacingTests(unittest.TestCase):
    """Polling and SPEAKING happen at different rates, and the gap is the design.

    The roster is cheap — one request to a sibling — so it is re-read often enough
    that a registration shows up while the operator is still looking. Dialling the
    servers is not cheap: every one is a container holding a write-capable credential.
    So a report follows a CHANGE, with a slow tick as the backstop for what changes
    without an operator."""

    def _loop(self, polls, interval=None):
        """Drive the loop once per poll result, capturing what it printed.

        ``polls`` are ``(roster_or_None, failure_text)`` pairs, exactly what
        ``discovery.poll`` returns. The stop Event is faked rather than timed: a test
        that slept would be pacing itself on the thing under test."""
        env = dict(GOOD)
        if interval is not None:
            env["GATEWAY_DISCOVERY_INTERVAL"] = interval
        gateway = load_tool_gateway(env)
        replies = iter(polls)
        pushed = []

        class FakeDiscovery:
            entry_fault = staticmethod(load_discovery().entry_fault)
            sessions = types.SimpleNamespace(
                retire=staticmethod(lambda _roster: None),
                modern_servers=staticmethod(frozenset),
                end_all=staticmethod(lambda _timeout=None: None))

            @staticmethod
            def poll():
                return next(replies)

            @staticmethod
            def roster_digest(roster):
                return json.dumps(roster, sort_keys=True)

            @staticmethod
            def credential_digest(_roster):
                return "{}"

            @staticmethod
            def reconcile_all(roster):
                return list(roster)

            @staticmethod
            def format_report(results):
                return [f"report:{len(results)}"]

            @staticmethod
            def push_inventory(_results):
                pushed.append(1)
                return ""

        class FakeStop:
            def __init__(self):
                self.waits = []

            def wait(self, delay):
                self.waits.append(delay)
                return len(self.waits) >= len(polls)

        gateway.discovery = FakeDiscovery
        stop, out = FakeStop(), io.StringIO()
        self.pushed = pushed
        with contextlib.redirect_stdout(out):
            gateway._reconcile_forever(stop)
        return stop.waits, out.getvalue()

    def test_the_loop_waits_the_roster_interval_not_the_report_interval(self):
        waits, _ = self._loop([(ROSTER_A, "")] * 3)
        gateway = load_tool_gateway(GOOD)
        self.assertEqual(waits, [gateway.ROSTER_INTERVAL] * 3)
        self.assertLess(gateway.ROSTER_INTERVAL, gateway.DISCOVERY_INTERVAL)

    def test_an_unchanged_roster_is_polled_but_not_re_reported(self):
        # The whole point of the split. Three polls, one report — otherwise a ten
        # second cadence would dial every credential-holding container six times a
        # minute to say nothing new.
        _, printed = self._loop([(ROSTER_A, "")] * 3)
        self.assertEqual(printed.count("report:"), 1)

    def test_a_changed_roster_reports_again(self):
        # Registering or enabling a server has to show up at the poll cadence, not at
        # the backstop — which is the papercut that prompted the split.
        _, printed = self._loop([(ROSTER_A, ""), (ROSTER_A, ""), (ROSTER_B, "")])
        self.assertEqual(printed.count("report:"), 2)

    def test_the_cold_start_race_is_reported_once_and_then_recovers(self):
        # No `depends_on`, and the control plane's healthcheck probes a different
        # listener than the tool bridge, so losing the first poll is expected. The
        # retry is the poll interval, so there is no third number for it.
        _, printed = self._loop([(None, "down")] * 3 + [(ROSTER_A, "")])
        self.assertEqual(printed.count("down"), 1)
        self.assertEqual(printed.count("report:"), 1)

    def test_losing_the_control_plane_is_announced_when_it_happens(self):
        # Flipping INTO failure is news. Reporting it only at the backstop would leave
        # up to five minutes in which the last thing said was a healthy report.
        _, printed = self._loop([(ROSTER_A, ""), (None, "down"), (None, "down")])
        self.assertEqual(printed.count("down"), 1)

    def test_a_persistent_outage_is_repeated_on_the_backstop_tick(self):
        # The quiet has to be BOUNDED. `GATEWAY_DISCOVERY_INTERVAL=0` makes every pass
        # due, standing in for a tick that has elapsed — a diagnostic that goes silent
        # exactly while something is broken is the failure this module exists to avoid.
        _, printed = self._loop([(None, "down")] * 3, interval="0")
        self.assertEqual(printed.count("down"), 3)

    def test_an_unchanged_roster_is_still_re_reported_on_the_backstop_tick(self):
        # What changes without an operator — a server restarting, an image bump adding
        # tools — moves nothing in the roster, so the digest alone would never notice.
        _, printed = self._loop([(ROSTER_A, "")] * 3, interval="0")
        self.assertEqual(printed.count("report:"), 3)

    def test_recovery_reports_even_when_the_roster_never_changed(self):
        # `reachable` flipping back has to trigger a report on its own: the digest is
        # unchanged across the outage, so without that check the first thing said after
        # a recovery would wait for the backstop.
        _, printed = self._loop([(ROSTER_A, ""), (None, "down"), (ROSTER_A, "")])
        self.assertEqual(printed.count("report:"), 2)


class ReconcileSurvivalTests(unittest.TestCase):
    """An exception inside one iteration costs one tick, not the thread.

    The loop is the only thing that refreshes the agent-facing listing and the control
    plane's inventory. Before this guard, anything `reconcile` did not catch — a
    server answering with a JSON list, say — propagated out of `_reconcile_forever`
    and ended the daemon thread while the process and `/healthz` stayed green, so a
    newly enabled server was never dialable and a disabled one kept its descriptor
    until a restart."""

    def test_a_raising_iteration_is_reported_and_the_loop_goes_on(self):
        gateway = load_tool_gateway(GOOD)
        calls = []

        class FakeDiscovery:
            entry_fault = staticmethod(load_discovery().entry_fault)
            sessions = types.SimpleNamespace(
                retire=staticmethod(lambda _roster: None),
                modern_servers=staticmethod(frozenset),
                end_all=staticmethod(lambda _timeout=None: None))

            @staticmethod
            def poll():
                return ([{"server": "s", "auth": {}, "tools": []}], "")

            @staticmethod
            def roster_digest(roster):
                return json.dumps(roster, sort_keys=True)

            @staticmethod
            def credential_digest(_roster):
                return "{}"

            @staticmethod
            def reconcile_all(roster):
                calls.append(1)
                if len(calls) == 1:
                    raise AttributeError("'list' object has no attribute 'get'")
                return list(roster)

            @staticmethod
            def format_report(results):
                return [f"report:{len(results)}"]

            @staticmethod
            def push_inventory(_results):
                return ""

        class FakeStop:
            waits = 0

            def wait(self, _delay):
                self.waits += 1
                return self.waits >= 2

        gateway.discovery = FakeDiscovery
        gateway.DISCOVERY_INTERVAL = 0  # the retry falls due at once
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            gateway._reconcile_forever(FakeStop())
        printed = out.getvalue()
        self.assertEqual(len(calls), 2, "the loop did not come back for a second try")
        self.assertIn("reconcile failed (AttributeError", printed)
        self.assertIn("report:1", printed)


class OneBadServerTests(unittest.TestCase):
    """One server whose reply raises something ``reconcile`` did not foresee costs that
    server's enumeration and nothing else. On main it ended ``reconcile_all``, so the
    round published nothing, pushed nothing and left ``enumerated`` where it was."""

    def test_the_good_server_is_published_and_both_are_pushed(self):
        gateway = load_tool_gateway(GOOD)
        gateway.surface = load_surface()
        discovery = load_discovery()
        roster = [{"server": "mcp-good", "auth": {},
                   "tools": [{"tool": "get_issue", "action": "allow"}]},
                  {"server": "mcp-bad", "auth": {}, "tools": []}]
        def post(entry, *_a, **_k):
            if entry["server"] == "mcp-bad":
                raise RuntimeError("something nobody listed")
            return {"jsonrpc": "2.0", "id": 1,
                    "result": {"tools": [{"name": "get_issue"}]}}
        discovery.poll = lambda: (roster, "")
        discovery.post = post
        pushed = []
        discovery.push_inventory = lambda results: pushed.append(results) or ""
        gateway.discovery = discovery

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            enumerated, reachable, _deadline, _creds = gateway._reconcile_once(None, None, 0.0)
        self.assertEqual(enumerated, discovery.roster_digest(roster))
        self.assertTrue(reachable)
        self.assertEqual(len(pushed), 1)
        self.assertEqual([r["server"] for r in pushed[0]], ["mcp-good", "mcp-bad"])
        self.assertNotIn("tools", pushed[0][1])
        self.assertIn("RuntimeError", pushed[0][1]["status"])
        self.assertIn("mcp-good__get_issue",
                      [tool["name"] for tool in gateway.surface.listing()])
        self.assertIn("mcp-bad: NOT ENUMERATED", out.getvalue())

    def _round(self, roster, surface=None):
        """One ``_reconcile_once`` over ``roster`` with the real discovery and
        ``surface`` (a fresh one if not given), every server answering with
        ``get_issue``. Returns the gateway, its discovery, what was pushed, what was
        printed and the digest the round reports it enumerated."""
        gateway = load_tool_gateway(GOOD)
        gateway.surface = surface or load_surface()
        discovery = load_discovery()
        discovery.poll = lambda: (roster, "")
        discovery.post = lambda *_a, **_k: {
            "jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "get_issue"}]}}
        pushed = []
        discovery.push_inventory = lambda results: pushed.append(results) or ""
        gateway.discovery = discovery
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            done, _reachable, _deadline, _creds = gateway._reconcile_once(None, None, 0.0)
        return gateway, discovery, pushed, out.getvalue(), done

    def test_a_malformed_entry_costs_its_server_and_not_the_round(self):
        # On main the non-object ended reconcile_all in its own handler, and the typed
        # rule ended surface.curate: either way the round published and pushed nothing.
        good = {"server": "mcp-good", "auth": {},
                "tools": [{"tool": "get_issue", "action": "allow"}]}
        typed = {"server": "mcp-typed", "auth": {},
                 "tools": [{"tool": ["x"], "action": "allow"}]}
        roster = [good, "x", typed]
        gateway, discovery, pushed, printed, done = self._round(roster)
        self.assertEqual(done, discovery.roster_digest(roster))
        self.assertIn("mcp-good__get_issue",
                      [tool["name"] for tool in gateway.surface.listing()])
        self.assertEqual(len(pushed), 1)
        self.assertEqual([r["server"] for r in pushed[0]],
                         ["mcp-good", "roster entry 2", "mcp-typed"])
        self.assertEqual(set(pushed[0][2]), {"server", "status"})
        self.assertIn("roster entry 2: NOT ENUMERATED", printed)
        self.assertIn("mcp-typed: NOT ENUMERATED", printed)

    def test_an_entry_turned_unreadable_leaves_the_listing_and_the_dialable(self):
        # "auth": "x" is a shape publish takes without raising, so only the filter in
        # front of it can take the server out: the gateway acts on an entry it could
        # wholly read, not on last round's.
        entry = {"server": "mcp-github", "auth": {},
                 "tools": [{"tool": "get_issue", "action": "allow"}]}
        gateway, *_ = self._round([entry])
        surface = gateway.surface
        self.assertIsNotNone(surface.server_entry("mcp-github"))
        self.assertIn("mcp-github__get_issue",
                      [tool["name"] for tool in surface.listing()])
        self._round([{**entry, "auth": "x"}], surface)
        self.assertIsNone(surface.server_entry("mcp-github"))
        self.assertNotIn("mcp-github__get_issue",
                         [tool["name"] for tool in surface.listing()])

    def test_a_malformed_entry_no_longer_needs_the_guard(self):
        discovery = load_discovery()
        discovery.post = lambda *_a, **_k: {
            "jsonrpc": "2.0", "id": 1,
            "result": {"tools": [{"name": ["x"]}, {"name": "ok", "annotations": "ro"}]}}
        result = discovery.reconcile_all([{"server": "mcp-odd", "auth": {},
                                           "tools": []}])[0]
        self.assertEqual(result["status"], "ok")
        self.assertEqual([tool["name"] for tool in result["tools"]], ["ok"])
        self.assertEqual(result["malformed"], {"entries": 2, "dropped": 1})


class ServerTextInTheReportTests(unittest.TestCase):
    """A server's own text in the roster report must not fail the print, which sits
    between publishing the listing and pushing the inventory."""

    def test_a_surrogate_in_a_servers_error_still_reaches_the_push(self):
        gateway = load_tool_gateway(GOOD)
        gateway.surface = load_surface()
        real = gateway.discovery
        roster = [{"server": "mcp-github", "auth": {}, "tools": []}]
        # As `json.loads` hands it over: a server can send an escaped lone surrogate.
        results = [{"server": "mcp-github", "rules": 0,
                    "status": "server returned an error: " + json.loads('"\\ud800"')}]
        pushed = []

        class FakeDiscovery:
            poll = staticmethod(lambda: (roster, ""))
            entry_fault = staticmethod(real.entry_fault)
            roster_digest = staticmethod(real.roster_digest)
            credential_digest = staticmethod(lambda _roster: "{}")
            reconcile_all = staticmethod(lambda _roster: results)
            format_report = staticmethod(real.format_report)
            sessions = types.SimpleNamespace(
                retire=staticmethod(lambda _roster: None),
                modern_servers=staticmethod(frozenset),
                end_all=staticmethod(lambda _timeout=None: None))

            @staticmethod
            def push_inventory(sent):
                pushed.append(sent)
                return ""

        gateway.discovery = FakeDiscovery
        # Strict UTF-8: the container's surrogateescape stdout raises on U+D800 too.
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="utf-8", errors="strict")
        with mock.patch("sys.stdout", out):
            enumerated, _reachable, _deadline, _creds = gateway._reconcile_once(None, None, 0.0)
        out.flush()
        self.assertEqual(pushed, [results])
        self.assertEqual(enumerated, real.roster_digest(roster))
        self.assertIn("NOT ENUMERATED — server returned an error: " + chr(92) + "ud800",
                      raw.getvalue().decode())


class WithheldToolReportTests(unittest.TestCase):
    """A tool the reply cannot carry is withheld from the agent, and the operator is
    told on the reconcile report's cadence, ahead of the report itself."""

    def setUp(self):
        self.out = io.StringIO()

    def run_once(self, format_report=None, extra=(), modern=frozenset()):
        """``extra``: more tools, enumerated after the others and ruled allow.
        ``modern``: the servers marked as called in revision 2026-07-28."""
        gateway = load_tool_gateway(GOOD)
        # A fresh surface: app.py's plain-name `surface` is shared module state.
        gateway.surface = load_surface()
        pushed = []
        roster = [{"server": "mcp-github", "auth": {}, "tools": [
            {"tool": name, "action": "allow"}
            for name in ["bad", "fine", *(tool["name"] for tool in extra)]]}]

        class FakeDiscovery:
            entry_fault = staticmethod(load_discovery().entry_fault)
            sessions = types.SimpleNamespace(
                retire=staticmethod(lambda _roster: None),
                modern_servers=staticmethod(lambda: modern),
                end_all=staticmethod(lambda _timeout=None: None))

            @staticmethod
            def poll():
                return roster, ""

            @staticmethod
            def roster_digest(_roster):
                return "digest"

            @staticmethod
            def credential_digest(_roster):
                return "{}"

            @staticmethod
            def reconcile_all(_roster):
                return [{"server": "mcp-github", "status": "ok", "tools": [
                    {"name": "bad", "description": json.loads('"\\ud800"'),
                     "inputSchema": {"type": "object"}},
                    {"name": "fine", "description": "Fine.",
                     "inputSchema": {"type": "object"}}, *extra]}]

            @staticmethod
            def push_inventory(results):
                pushed.append(results)
                return ""

        FakeDiscovery.format_report = staticmethod(
            format_report or (lambda results: ["report"]))
        gateway.discovery = FakeDiscovery
        with contextlib.redirect_stdout(self.out):
            gateway._reconcile_once(None, None, 0.0)
        return pushed

    def test_the_withheld_tool_is_named_and_the_inventory_still_pushed(self):
        pushed = self.run_once()
        printed = self.out.getvalue()
        withheld = [line for line in printed.splitlines()
                    if "mcp-github__bad" in line]
        self.assertEqual(len(withheld), 1, printed)
        self.assertIn("lone surrogate", withheld[0])
        self.assertNotIn("mcp-github__fine", printed)
        self.assertEqual(len(pushed), 1)
        printed.encode("utf-8")  # strict: the line carries none of the server's text

    def test_a_tool_a_modern_server_annotates_wrongly_is_named_and_in_the_inventory(self):
        extra = [{"name": "odd", "description": "Odd.", "inputSchema": {
            "properties": {"a": {"type": "number", "x-mcp-header": "Secret-Name"}}}}]
        [[pushed]] = self.run_once(extra=extra, modern=frozenset({"mcp-github"}))
        [line] = [line for line in self.out.getvalue().splitlines() if "__odd" in line]
        self.assertEqual(
            line, "tool-gateway: mcp-github__odd is not in the agent's tool list: its "
                  "input schema has x-mcp-header on a property that is no string, integer "
                  "or boolean, which MCP revision 2026-07-28 does not allow. Calls to it "
                  "are refused.")
        self.assertIn("odd", [tool["name"] for tool in pushed["tools"]])
        self.out = io.StringIO()
        self.run_once(extra=extra)
        self.assertNotIn("__odd", self.out.getvalue())

    def test_the_line_prints_even_when_the_report_raises(self):
        def raising(_results):
            raise RuntimeError("format_report failed")

        with self.assertRaises(RuntimeError):
            self.run_once(raising)
        self.assertIn("mcp-github__bad", self.out.getvalue())

    def test_several_withheld_tools_print_in_name_order(self):
        # `abad` is enumerated after `bad`; the lines follow the names, not discovery.
        self.run_once(extra=[{"name": "abad", "description": "Bad.",
                              "inputSchema": {"maximum": json.loads("NaN")}}])
        named = [line.split()[1] for line in self.out.getvalue().splitlines()
                 if "not in the agent's tool list" in line]
        self.assertEqual(named, ["mcp-github__abad", "mcp-github__bad"])


class HealthProbeTests(unittest.TestCase):
    """The probe is answered on the event loop, not from the tool-call threadpool.

    Starlette runs a plain `def` endpoint in a bounded worker pool, and that pool is
    where this process puts its BLOCKING work — a tool call holds a worker for up to
    `execute.CALL_TIMEOUT`, and a held approval would hold one for longer still.
    Sharing it with `/healthz` means enough slow calls queue the probe behind them;
    nothing restarts an unhealthy container (`docker-compose.yml`), but it reads
    unhealthy in `docker ps`, `make up` (which waits on health), and every sandbox
    launch while it is on the network, which waits on it (`sc_wait_healthy`,
    `sandbox-lib.sh`). Asserted on the function rather than through a client, because
    `async def` IS the fix: there is nothing else to observe."""

    def test_healthz_is_answered_on_the_event_loop(self):
        gateway = load_tool_gateway(GOOD)
        self.assertTrue(inspect.iscoroutinefunction(gateway.healthz))

    def test_healthz_still_answers_ok(self):
        gateway = load_tool_gateway(GOOD)
        self.assertEqual(asyncio.run(gateway.healthz()), {"ok": True})


class BodyCapTests(unittest.TestCase):
    """The agent's body is read up to a cap and no further.

    Everything downstream of this listener buffers the whole message — `json.loads`,
    then the complete arguments POSTed to the control plane, then its request model —
    so an uncapped body was a sandbox-reachable OOM kill of the governance authority.
    Streamed, because Content-Length is the sender's claim: a chunked request has none
    and a lying one is caught only after the buffering it was meant to prevent."""

    class _Request:
        def __init__(self, chunks):
            self._chunks = chunks

        async def stream(self):
            for chunk in self._chunks:
                yield chunk

    def _read(self, chunks, cap):
        gateway = load_tool_gateway(GOOD)
        return asyncio.run(gateway.read_body(self._Request(chunks), cap=cap))

    def test_a_body_within_the_cap_is_read_whole(self):
        self.assertEqual(self._read([b"abc", b"def"], cap=6), b"abcdef")

    def test_a_body_over_the_cap_is_refused_at_the_chunk_that_crosses_it(self):
        gateway = load_tool_gateway(GOOD)
        seen = []

        class Counting(self._Request):
            async def stream(self):
                for chunk in self._chunks:
                    seen.append(chunk)
                    yield chunk

        with self.assertRaises(gateway.BodyTooLarge):
            asyncio.run(gateway.read_body(Counting([b"a" * 4, b"b" * 4, b"c" * 4]),
                                          cap=6))
        # The third chunk was never asked for: the read stops where the cap does.
        self.assertEqual(seen, [b"a" * 4, b"b" * 4])

    def test_a_body_in_tiny_chunks_costs_about_its_size_to_read(self):
        # Each chunk is a bytes object of its own, so a list of them costs many times
        # the body, and no worker thread limits how many bodies are being read.
        gateway = load_tool_gateway(GOOD)

        class Trickle:
            async def stream(self):
                for _ in range(gateway.BODY_MAX // 2):
                    yield bytes(bytearray(b"ab"))  # a new object each time

        tracemalloc.start()
        try:
            body = asyncio.run(gateway.read_body(Trickle()))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(len(body), gateway.BODY_MAX)
        self.assertLess(peak, 3 * gateway.BODY_MAX)

    def test_the_default_cap_is_256_kib_and_comes_from_the_environment(self):
        self.assertEqual(load_tool_gateway(GOOD).BODY_MAX, 256 * 1024)
        gateway = load_tool_gateway({**GOOD, "GATEWAY_BODY_MAX": "10"})
        self.assertEqual(gateway.BODY_MAX, 10)
        with self.assertRaises(gateway.BodyTooLarge):
            asyncio.run(gateway.read_body(self._Request([b"x" * 11])))


class ResponseBodyTests(unittest.TestCase):
    """The hash on an outcome line is of bytes the agent received.

    ``execute._run`` encodes a result once in ``protocol.encode`` and returns an
    ``EncodedResult`` carrying both the dict and those bytes; ``outcomes.record``
    hashes those bytes and ``protocol.encode`` splices them verbatim into ``/mcp``'s
    reply envelope, so the recorded hash matches what went out by construction."""

    class _Request:
        client = type("Peer", (), {"host": "172.30.0.5"})()

        def __init__(self, body: bytes, headers: dict | None = None):
            self._body = body
            self.headers = dict(headers or {})

        async def stream(self):
            yield self._body

    def test_the_recorded_hash_is_of_bytes_inside_the_response_body(self):
        gateway = load_tool_gateway(GOOD)
        # Key order as a server might send it, non-ASCII, an astral character and the
        # characters JSON escapes.
        result = {"z": 1, "content": [{"type": "text",
                                       "text": "räk \U0001f600 \"q\" \\ </x>\n"}],
                  "isError": False}
        hashed = gateway.protocol.encode(result)

        def call(name, arguments, client, sandbox=None, disconnected=None, task=False):
            gateway.outcomes.record("ok", "mcp-github", "get_pr", client=client,
                                    wire=hashed)
            return gateway.protocol.EncodedResult(result, hashed)

        request = self._Request(json.dumps(
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
             "params": {"name": "mcp-github__get_pr", "arguments": {}}}).encode())
        out = io.StringIO()
        with mock.patch.object(gateway.execute, "call", call), \
                contextlib.redirect_stdout(out):
            response = asyncio.run(gateway.mcp(request))
        sha = re.search(r"sha256=([0-9a-f]{64})", out.getvalue()).group(1)
        body = response.body
        self.assertIsInstance(body, bytes)
        # A plain `Response` sends no Content-Type unless told one, where
        # `JSONResponse` sent this.
        self.assertEqual(response.kwargs.get("media_type"), "application/json")
        self.assertEqual(json.loads(body)["result"], result)
        self.assertEqual(hashlib.sha256(hashed).hexdigest(), sha)
        self.assertIn(hashed, body)

    def test_a_carrier_is_spliced_verbatim_with_matching_envelope(self):
        gateway = load_tool_gateway(GOOD)
        # Pre-encoded bytes intentionally differ from `encode(dict)` (different key
        # order and spacing), so re-encoding the dict cannot pass.
        dict_result = {"a": 1, "b": 2}
        raw_wire = b'{"b": 2, "a": 1}'
        carried = gateway.protocol.EncodedResult(dict_result, raw_wire)
        response = {"jsonrpc": "2.0", "id": "req-7", "result": carried}
        spliced = gateway.protocol.encode(response)
        self.assertEqual(
            spliced,
            b'{"jsonrpc":"2.0","id":"req-7","result":{"b": 2, "a": 1}}')
        # Plain response with the same id and key order matches byte for byte on the
        # envelope around the result.
        plain = gateway.protocol.encode(
            {"jsonrpc": "2.0", "id": "req-7", "result": {"b": 2, "a": 1}})
        self.assertEqual(
            spliced.replace(raw_wire, b"X"),
            plain.replace(b'{"b":2,"a":1}', b"X"))
        # Also with non-default key order and a carrier carrying no dict (release path).
        reordered = {"result": gateway.protocol.EncodedResult(None, raw_wire),
                     "id": 9, "jsonrpc": "2.0"}
        self.assertEqual(
            gateway.protocol.encode(reordered),
            b'{"result":{"b": 2, "a": 1},"id":9,"jsonrpc":"2.0"}')
        # Passing a carrier directly to `json.dumps` must fail loudly, not emit a list.
        self.assertNotIsInstance(carried, tuple)
        with self.assertRaises(TypeError):
            json.dumps(carried)
        # An unencodable envelope field is still rejected by `_splice_result`.
        with self.assertRaises(ValueError):
            gateway.protocol.encode({"jsonrpc": "2.0", "id": float("nan"),
                                     "result": carried})

    def test_end_to_end_reply_memory_is_bounded_on_both_paths(self):
        # 4 MiB base64-text reply through the real reader, `execute._run`, and
        # `app.mcp`. Before this change, whole-body peaked at ~3.25x, SSE with a
        # trailing blank at ~4.01x, and SSE without one at ~5.01x.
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
        for (label, content_type, stream_factory), modern in itertools.product(
                cases, (False, True)):
            with self.subTest(path=label, modern=modern):
                request = self._Request(*rpc(
                    "tools/call", {"name": "mcp-acme__big", "arguments": {}}, modern))
                gateway = load_tool_gateway({**GOOD, "GATEWAY_AUDIT_LOG": "",
                                             "GATEWAY_CONTENT_LOG": ""})
                gateway.execute.surface.publish(
                    [{"server": "mcp-acme", "auth": {"type": "none"},
                      "endpoint": {"port": 8082, "path": "/mcp"},
                      "tools": [{"tool": "big", "action": "allow"}]}],
                    [{"server": "mcp-acme", "status": "ok", "rules": 1, "exposed": 1,
                      "tools": [{"name": "big", "description": "",
                                 "inputSchema": {"type": "object"}}],
                      "ruled_but_absent": [], "exposed_but_unruled": []}])

                def post(_entry, _message, deadline=None,
                         ct=content_type, sf=stream_factory):
                    return gateway.execute.discovery.read_reply(
                        sf(), ct, 1, lambda _req: None)

                gc.collect()
                tracemalloc.start()
                try:
                    with mock.patch.object(
                            gateway.execute, "_ask_control",
                            lambda _p, _payload: {"decision": "allow", "reason": "ok"}), \
                            mock.patch.object(gateway.execute.discovery, "post", post), \
                            contextlib.redirect_stdout(io.StringIO()):
                        response = asyncio.run(gateway.mcp(request))
                    _cur, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
                self.assertEqual(response.status_code, 200)
                self.assertGreater(len(response.body), size)
                del response
                gc.collect()
                self.assertLess(peak, size * 3.6,
                                f"{label} peaked at {peak / size:.2f}x ({peak:,d} B)")

    def test_a_result_holding_nan_is_answered_and_recorded_as_what_was_sent(self):
        # Only the control plane's answer and the dial are stubbed; `execute`,
        # `outcomes.record` and the encode are real. The defect was an `ok` line with
        # null facts and a 500; now a 200 whose result the line's hash is of.
        gateway = load_tool_gateway(GOOD)
        gateway.execute.surface.publish(
            [{"server": "mcp-github", "auth": {"type": "none"},
              "endpoint": {"port": 8082, "path": "/mcp"},
              "tools": [{"tool": "get_pr", "action": "allow"}]}],
            [{"server": "mcp-github", "status": "ok", "rules": 1, "exposed": 1,
              "tools": [{"name": "get_pr", "description": "", "inputSchema": {
                  "type": "object"}}], "ruled_but_absent": [],
              "exposed_but_unruled": []}])
        reply = (b'data: {"jsonrpc": "2.0", "id": 1, "result": {"content": [], "n": NaN}}'
                 b'\n\n')
        discovery = gateway.execute.discovery

        def post(entry, message, deadline=None):
            # Through the real reader, as the server's bytes would go.
            return discovery.read_reply(io.BytesIO(reply), "text/event-stream", 1,
                                        lambda request: None)
        request = self._Request(json.dumps(
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
             "params": {"name": "mcp-github__get_pr", "arguments": {}}}).encode())
        out = io.StringIO()
        with mock.patch.object(gateway.execute, "_ask_control",
                               lambda path, payload: {"decision": "allow",
                                                      "reason": "ok"}), \
                mock.patch.object(gateway.execute.discovery, "post", post), \
                contextlib.redirect_stdout(out):
            response = asyncio.run(gateway.mcp(request))
        self.assertEqual(response.status_code, 200)
        body = response.body
        result = json.loads(body, parse_constant=self.fail)["result"]
        self.assertTrue(result["isError"])
        line = next(ln for ln in out.getvalue().splitlines() if ln.startswith("OUTCOME"))
        self.assertTrue(line.startswith("OUTCOME transport-error mcp-github__get_pr"))
        # Its reason, and not only its status: a reply the stand-in left unread would
        # reach `_run`'s catch-all, a transport-error too.
        self.assertIn("it held NaN", line)
        sha = re.search(r"sha256=([0-9a-f]{64})", line).group(1)
        hashed = gateway.protocol.encode(result)
        self.assertEqual(hashlib.sha256(hashed).hexdigest(), sha)
        self.assertIn(hashed, body)

    def test_a_tool_error_whose_content_is_not_a_list_is_answered_and_recorded(self):
        # As above, real but for the control plane's answer and the dial. The defect
        # was a TypeError out of `execute`, so a 500 and no outcome line.
        gateway = load_tool_gateway(GOOD)
        gateway.execute.surface.publish(
            [{"server": "mcp-github", "auth": {"type": "none"},
              "endpoint": {"port": 8082, "path": "/mcp"},
              "tools": [{"tool": "get_pr", "action": "allow"}]}],
            [{"server": "mcp-github", "status": "ok", "rules": 1, "exposed": 1,
              "tools": [{"name": "get_pr", "description": "", "inputSchema": {
                  "type": "object"}}], "ruled_but_absent": [],
              "exposed_but_unruled": []}])
        reply = (b'data: {"jsonrpc": "2.0", "id": 1, "result": '
                 b'{"isError": true, "content": 5}}\n\n')
        discovery = gateway.execute.discovery

        def post(entry, message, deadline=None):
            return discovery.read_reply(io.BytesIO(reply), "text/event-stream", 1,
                                        lambda request: None)
        request = self._Request(json.dumps(
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
             "params": {"name": "mcp-github__get_pr", "arguments": {}}}).encode())
        out = io.StringIO()
        with mock.patch.object(gateway.execute, "_ask_control",
                               lambda path, payload: {"decision": "allow",
                                                      "reason": "ok"}), \
                mock.patch.object(gateway.execute.discovery, "post", post), \
                contextlib.redirect_stdout(out):
            response = asyncio.run(gateway.mcp(request))
        self.assertEqual(response.status_code, 200)
        result = json.loads(response.body)["result"]
        self.assertTrue(result["isError"])
        self.assertIn(gateway.execute.MISSHAPEN, result["content"][0]["text"])
        lines = [ln for ln in out.getvalue().splitlines() if ln.startswith("OUTCOME")]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("OUTCOME transport-error mcp-github__get_pr"))
        # Its reason, and not only its status: `_run`'s catch-all is a transport-error
        # too.
        self.assertIn(gateway.execute.MISSHAPEN, lines[0])


class RevisionTests(unittest.TestCase):
    """Both of the agent's MCP revisions through ``/mcp``, with ``execute`` and
    ``outcomes`` real and only the control plane's answers and the dial stubbed: one
    path to a call, two envelopes."""

    TOKEN = "a" * 32
    SANDBOX = "0123456789abcdef" * 2
    RESULT: ClassVar = {"content": [{"type": "text", "text": "räk"}], "isError": False}
    MARK = b'"resultType":"complete"'

    class _Request(ResponseBodyTests._Request):
        async def is_disconnected(self):
            return False

    def setUp(self):
        self.gateway = load_tool_gateway({**GOOD, "GATEWAY_AUDIT_LOG": "",
                                          "GATEWAY_CONTENT_LOG": ""})
        tools = [{"name": "get_pr", "description": "Get.", "inputSchema": {
            "type": "object", "properties": {
                "owner": {"type": "string", "x-mcp-header": "owner"}}}}]
        self.gateway.execute.surface.publish(
            [{"server": "mcp-github", "auth": {"type": "none"},
              "endpoint": {"port": 8082, "path": "/mcp"},
              "tools": [{"tool": "get_pr", "action": "allow"}]}],
            [{"server": "mcp-github", "status": "ok", "tools": tools}])
        self.addCleanup(self.gateway.execute.surface.publish, [], [])
        self.addCleanup(self.gateway.execute.held.clear)
        self.answers: dict = {"authorize": {"decision": "allow", "reason": "ok"}}
        self.asked: list = []
        self.dialled: list = []
        self.result: dict = self.RESULT
        self.out = ""

        def ask_control(path, payload):
            self.asked.append((path, payload))
            return self.answers[path.rsplit("/", 1)[-1]]

        def post(_entry, message, deadline=None):
            self.dialled.append(message["params"])
            return {"jsonrpc": "2.0", "id": 1, "result": dict(self.result)}

        for target, name, stand_in in (
                (self.gateway.execute, "_ask_control", ask_control),
                (self.gateway.execute.discovery, "post", post)):
            patcher = mock.patch.object(target, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)

    def post(self, body: bytes, headers: dict | None = None):
        # On a real worker thread, as deployed: a resume asks the loop whether its client
        # is still there, which the stub that runs in place would deadlock on.
        async def threadpool(fn, *args, **kwargs):
            return await asyncio.to_thread(fn, *args, **kwargs)

        out = io.StringIO()
        with contextlib.redirect_stdout(out), \
                mock.patch.object(self.gateway, "run_in_threadpool", threadpool):
            response = asyncio.run(self.gateway.mcp(self._Request(body, headers)))
        self.out = out.getvalue()
        return response

    def call(self, modern: bool, name: str = "mcp-github__get_pr", **arguments):
        return self.post(*rpc("tools/call", {"name": name, "arguments": arguments},
                              modern))

    def recorded_sha(self) -> str:
        return re.search(r"sha256=([0-9a-f]{64})", self.out).group(1)

    def bare(self, body: bytes, modern: bool) -> bytes:
        """The result's bytes inside a reply, without the marker, which is asserted to be
        there exactly once in the new revision and not at all in the others."""
        self.assertEqual(body.count(b'"resultType"'), int(modern), body)
        envelope = b'{"jsonrpc":"2.0","id":7,"result":'
        self.assertTrue(body.startswith(envelope + b"{" + (self.MARK if modern else b"")),
                        body)
        result = body[len(envelope):-1]
        if modern:
            result = b"{" + result[1 + len(self.MARK):].removeprefix(b",")
        return result

    def test_the_same_call_reaches_the_executor_in_either(self):
        seen = []

        def call(*args):
            seen.append(args[:4])
            self.assertFalse(args[4]())
            return {"content": [], "isError": False}

        for modern in (False, True):
            body, headers = rpc("tools/call", {"name": "mcp-github__get_pr",
                                               "arguments": {"owner": "acme"}}, modern)
            with mock.patch.object(self.gateway.execute, "call", call):
                self.post(body, {**headers, "x-dockade-sandbox": self.SANDBOX})
        self.assertEqual(seen, [("mcp-github__get_pr", {"owner": "acme"},
                                 "172.30.0.5", self.SANDBOX)] * 2)

    def test_a_decision_is_asked_the_same_way_in_either(self):
        for modern in (False, True):
            self.call(modern, owner="acme")
        self.assertEqual(self.asked[0], self.asked[1])
        # The digest a pin is bound to is of the schema with its annotation.
        self.assertEqual(self.asked[1][1]["schema_digest"],
                         self.gateway.execute._served_digest("mcp-github", "get_pr"))
        self.assertEqual(self.dialled, [{"name": "get_pr",
                                         "arguments": {"owner": "acme"}}] * 2)

    def test_allow_deny_ask_and_resume_answer_in_both(self):
        claim = {"ok": True, "server": "mcp-github", "tool": "get_pr",
                 "args_json": "{}"}
        cases = (
            ("allow", {"authorize": {"decision": "allow", "reason": "ok"}},
             "mcp-github__get_pr", {}, "räk", 1),
            ("deny", {"authorize": {"decision": "deny", "reason": "no rule"}},
             "mcp-github__get_pr", {}, "Denied: no rule.", 0),
            ("ask", {"authorize": {"decision": "ask", "resume_token": self.TOKEN}},
             "mcp-github__get_pr", {}, f"resume_token: {self.TOKEN}", 0),
            ("resume", {"claim": claim}, "resume_tool_call",
             {"resume_token": self.TOKEN}, "räk", 1))
        for label, answers, name, arguments, said, dials in cases:
            replies = []
            for modern in (False, True):
                with self.subTest(case=label, modern=modern):
                    self.answers, self.dialled[:] = answers, []
                    response = self.call(modern, name, **arguments)
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(len(self.dialled), dials)
                    replies.append(self.bare(response.body, modern))
                    self.assertIn(said, replies[-1].decode())
            self.assertEqual(replies[0], replies[1], label)

    def test_the_recorded_hash_is_of_the_bytes_after_the_marker(self):
        for result in (self.RESULT, {}, {**self.RESULT, "resultType": "complete"}):
            for modern in (False, True):
                with self.subTest(result=result, modern=modern):
                    self.result = result
                    sent = self.bare(self.call(modern).body, modern)
                    self.assertEqual(hashlib.sha256(sent).hexdigest(),
                                     self.recorded_sha())

    def test_a_result_held_under_one_revision_is_released_under_the_other(self):
        for held_modern in (False, True):
            for result in (self.RESULT, {}):
                with self.subTest(held_modern=held_modern, result=result):
                    self.result, self.asked[:], self.dialled[:] = result, [], []
                    self.answers = {
                        "authorize": {"decision": "run_first", "run_first": True,
                                      "resume_token": self.TOKEN,
                                      "deadline": time.time() + 60, "grant_window": 60},
                        "result": {"ok": True}}
                    pending = self.call(held_modern)
                    self.assertIn(b"resume_token: " + self.TOKEN.encode(),
                                  self.bare(pending.body, held_modern))
                    sha = self.asked[-1][1]["sha256"]
                    self.answers = {"claim": {
                        "ok": True, "run_first": True, "server": "mcp-github",
                        "tool": "get_pr", "result_sha256": sha}}
                    released = self.call(not held_modern, "resume_tool_call",
                                         resume_token=self.TOKEN)
                    sent = self.bare(released.body, not held_modern)
                    self.assertEqual(json.loads(sent), result)
                    self.assertEqual(hashlib.sha256(sent).hexdigest(), sha)
                    self.assertEqual(self.recorded_sha(), sha)
                    self.assertEqual(len(self.dialled), 1)

    def rpc_task(self, method: str, **params):
        """One request that declares the tasks extension."""
        body, headers = rpc(method, params, True)
        message = json.loads(body)
        message["params"]["_meta"] = {**MODERN_META, (
            "io.modelcontextprotocol/clientCapabilities"): {
                "extensions": {"io.modelcontextprotocol/tasks": {}}}}
        headers["mcp-name"] = params.get("taskId") or params["name"]
        return self.post(json.dumps(message).encode(), headers)

    def test_a_held_call_followed_as_a_task_end_to_end(self):
        self.addCleanup(self.gateway.execute.call_tasks.clear)
        self.answers = {"authorize": {"decision": "ask", "resume_token": self.TOKEN},
                        "claim": {"ok": False, "status": "pending"}}
        created = json.loads(self.rpc_task("tools/call", name="mcp-github__get_pr",
                                           arguments={}).body)["result"]
        self.assertEqual((created["resultType"], created["taskId"], created["status"]),
                         ("task", self.TOKEN, "working"))
        waiting = self.rpc_task("tasks/get", taskId=self.TOKEN)
        self.assertEqual(json.loads(waiting.body)["result"]["status"], "working")
        self.assertIsNone(waiting.kwargs["background"])
        self.answers = {"claim": {"ok": True, "server": "mcp-github", "tool": "get_pr",
                                  "args_json": "{}"}}
        # The reply is made before the call is: the call is the reply's background task,
        # which Starlette runs once the reply is sent.
        claimed = self.rpc_task("tasks/get", taskId=self.TOKEN)
        self.assertEqual(json.loads(claimed.body)["result"]["status"], "working")
        self.assertEqual(self.dialled, [])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            claimed.kwargs["background"].func()
        self.assertEqual(len(self.dialled), 1)
        sha = re.search(r"sha256=([0-9a-f]{64})", out.getvalue()).group(1)
        asked = len(self.asked)
        done = self.rpc_task("tasks/get", taskId=self.TOKEN)
        self.assertIsNone(done.kwargs["background"])
        self.assertEqual((len(self.dialled), len(self.asked)), (1, asked))
        # The recorded hash is of the bytes in the task's `result`, to the end of it.
        result = done.body[done.body.rindex(b',"result":') + 10:-2]
        self.assertEqual(json.loads(result), self.RESULT)
        self.assertEqual(hashlib.sha256(result).hexdigest(), sha)
        # The client is the peer, never what a request says.
        self.assertEqual({payload["client"] for _, payload in self.asked}, {"172.30.0.5"})

    def test_a_cancel_reaches_the_control_plane_for_the_calling_client(self):
        self.answers = {"withdraw": {"ok": True, "was": "pending"}}
        reply = self.rpc_task("tasks/cancel", taskId=self.TOKEN)
        self.assertEqual(json.loads(reply.body)["result"], {"resultType": "complete"})
        self.assertEqual(self.asked, [(f"/tool/asks/{self.TOKEN}/withdraw",
                                       {"client": "172.30.0.5"})])

    def test_a_poll_whose_client_has_left_claims_nothing(self):
        self.answers = {}
        with mock.patch.object(self._Request, "is_disconnected",
                               mock.AsyncMock(return_value=True)):
            reply = self.rpc_task("tasks/get", taskId=self.TOKEN)
        self.assertEqual(json.loads(reply.body)["result"]["status"], "working")
        self.assertEqual(self.asked, [])

    def test_a_held_call_with_no_declaration_is_the_same_bytes_in_either(self):
        self.answers = {"authorize": {"decision": "ask", "resume_token": self.TOKEN,
                                      "grant_window": 900}}
        text = (f"Held for human approval: get_pr on mcp-github. Nothing has run.\n"
                f"resume_token: {self.TOKEN}\nCall resume_tool_call with that token to "
                f"finish this call. It is waiting on a person, so do other work and come "
                f"back rather than retrying immediately; calling this tool again cannot "
                f"finish it, and with any change in the arguments it opens a second "
                f"question for the same human. If you no longer want the call, "
                f"withdraw_tool_call with the same token takes the question back.\nOnce a "
                f"human approves, resume within 15 minutes; an approval not resumed by "
                f"then lapses, and nothing runs under it.")
        for modern in (False, True):
            with self.subTest(modern=modern):
                self.assertEqual(
                    self.bare(self.call(modern).body, modern),
                    self.gateway.protocol.encode(
                        {"content": [{"type": "text", "text": text}], "isError": False}))

    def test_the_handshakes_replies_are_unchanged(self):
        # Whole bytes, headers a handshake client sends included.
        tool = (b'{"name":"mcp-github__get_pr","description":"Get.","inputSchema":'
                b'{"type":"object","properties":{"owner":{"type":"string",'
                b'"x-mcp-header":"owner"}}}}')
        natives = self.gateway.protocol.encode(self.gateway.surface.NATIVE_TOOLS)
        head = b'{"jsonrpc":"2.0","id":7,'
        cases = (
            ("initialize", {"protocolVersion": "2025-03-26"},
             head + b'"result":{"protocolVersion":"2025-03-26","capabilities":'
             b'{"tools":{}},"serverInfo":{"name":"gateway","version":"0.1.0"}}}'),
            ("ping", {}, head + b'"result":{}}'),
            ("tools/list", {},
             head + b'"result":{"tools":' + natives[:-1] + b"," + tool + b"]}}"),
            ("tools/call", {"name": "mcp-github__get_pr"},
             head + '"result":{"content":[{"type":"text","text":"räk"}],'
             '"isError":false}}'.encode()),
            ("server/discover", {},
             head + b'"error":{"code":-32601,"message":'
             b'"\'server/discover\' is not served here"}}'),
            ("tools/call", {"name": "mcp-github__get_pr", "arguments": []},
             head + b'"error":{"code":-32602,"message":'
             b'"tools/call needs its arguments as an object"}}'))
        for method, params, reply in cases:
            for version in (None, "2025-06-18", "2025-11-25", "2099-01-01", "junk"):
                with self.subTest(method=method, version=version):
                    body, headers = rpc(method, params)
                    if version is not None:
                        headers["mcp-protocol-version"] = version
                    response = self.post(body, headers)
                    self.assertEqual((response.status_code, response.body), (200, reply))

    def test_initialize_with_the_new_meta_is_still_the_handshake(self):
        response = self.post(*rpc("initialize", {"protocolVersion": "2025-06-18"}, True))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(response.body)["result"]["protocolVersion"],
                         "2025-06-18")

    def test_a_request_that_speaks_half_the_revision_runs_nothing(self):
        params = {"name": "mcp-github__get_pr"}
        _, headers = rpc("tools/call", params, True)
        unversioned = {k: v for k, v in headers.items() if k != "mcp-protocol-version"}
        cases = [("both keys, no version header", MODERN_META, unversioned, -32020),
                 ("the header alone", None, headers, -32602)]
        cases += [(f"{key} alone, no version header", {key: value}, unversioned, -32602)
                  for key, value in MODERN_META.items()]
        for label, meta, sent, code in cases:
            with self.subTest(label):
                body, _ = rpc("tools/call",
                              params if meta is None else {**params, "_meta": meta})
                response = self.post(body, sent)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(json.loads(response.body)["error"]["code"], code)
        self.assertEqual((self.asked, self.dialled), ([], []))

    def test_an_unserved_method_is_a_404_in_the_new_revision(self):
        response = self.post(*rpc("ping", modern=True))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(json.loads(response.body)["error"]["code"], -32601)

    def test_discover_and_the_list_are_served_in_the_new_revision(self):
        discovered = json.loads(self.post(*rpc("server/discover", modern=True)).body)
        self.assertEqual(discovered["result"]["supportedVersions"][0], "2026-07-28")
        listed = json.loads(self.post(*rpc("tools/list", modern=True)).body)["result"]
        self.assertEqual([tool["name"] for tool in listed["tools"]],
                         ["resume_tool_call", "withdraw_tool_call", "mcp-github__get_pr"])
        self.assertEqual(listed["tools"][-1]["inputSchema"]["properties"],
                         {"owner": {"type": "string"}})

    def test_a_malformed_message_is_answered_the_same_in_either(self):
        # Inside a 200 in both, which is the gateway's choice: the revision's transport
        # page names no status for them.
        body, headers = rpc("tools/call", {"name": "mcp-github__get_pr"}, True)
        good = json.loads(body)
        for label, message, code in (
                ("batch", [good], -32600),
                ("not an object", "x", -32600),
                ("an id the reply cannot carry", {**good, "id": "\ud800"}, -32600),
                ("no jsonrpc", {**good, "jsonrpc": "1.0"}, -32600),
                ("no method", {**good, "method": None}, -32600),
                ("arguments not an object", {**good, "params": {
                    **good["params"], "arguments": [1]}}, -32602)):
            sent = json.dumps(message).encode()
            with self.subTest(label):
                modern, handshake = self.post(sent, headers), None
                if label != "arguments not an object":
                    handshake = self.gateway.protocol.encode(
                        self.gateway.protocol.handle(json.loads(sent), []))
                    self.assertEqual(modern.body, handshake)
                self.assertEqual(modern.status_code, 200)
                self.assertEqual(json.loads(modern.body)["error"]["code"], code)
        self.assertEqual((self.asked, self.dialled), ([], []))

    def test_a_notification_is_a_202_with_no_body_in_either(self):
        for modern in (False, True):
            with self.subTest(modern=modern):
                body, headers = rpc("notifications/cancelled", modern=modern)
                message = json.loads(body)
                del message["id"]
                response = self.post(json.dumps(message).encode(), headers)
                self.assertEqual((response.status_code, response.body), (202, None))


class HeldRequestTests(unittest.TestCase):
    """What requests hold together fits the gateway's memory limit: each is parsed on a
    worker thread, so at most ``WORKERS`` parsed ones exist, and no refusal is many
    times the size of the request it answers."""

    #: anyio's default for the pool ``run_in_threadpool`` uses. Written out because the
    #: unit tests run without anyio.
    WORKERS = 40
    IDLE = 51 << 20  # resident size of the gateway under uvicorn before any request

    def post(self, body: bytes, headers: dict | None = None, call=None):
        """The reply to ``body``, from a gateway whose executor is ``call``; with none
        given, reaching the executor fails the test."""
        gateway = load_tool_gateway(GOOD)
        with mock.patch.object(gateway.execute, "call", call or mock.Mock(
                side_effect=AssertionError("the executor was reached"))):
            return asyncio.run(gateway.mcp(ResponseBodyTests._Request(body, headers)))

    def test_requests_at_the_cap_fit_the_default_memory_limit(self):
        default = re.fullmatch(r"\$\{GATEWAY_MEM_LIMIT:-(\d+)m\}",
                               _scalar(_service("tool-gateway"), "mem_limit"))
        self.assertIsNotNone(default, "the default is no longer a whole number of MiB")
        cap = load_tool_gateway(GOOD).BODY_MAX
        # The costliest body found: lists nested in chains, and one emoji, which has
        # Python keep the decoded text at four bytes a character.
        head = ('{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":'
                '"resume_tool_call","arguments":{"junk":["\N{GRINNING FACE}"').encode()
        chain, tail = b"," + b"[" * 200 + b"]" * 200, b"]}}}"
        room = cap - len(head) - len(tail)
        body = head + chain * (room // len(chain)) + b" " * (room % len(chain)) + tail
        self.assertEqual(len(body), cap)
        called = []

        def call(name, *_args):
            called.append(name)
            return {"content": [], "isError": False}

        tracemalloc.start()
        try:
            self.post(body, call=call)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(called, ["resume_tool_call"])
        self.assertLess(peak * self.WORKERS + self.IDLE, int(default[1]) << 20)

    def test_a_long_name_gets_a_short_refusal(self):
        # DEL, which `repr` writes as four characters.
        name = "\x7f" * (load_tool_gateway(GOOD).BODY_MAX - 200)
        real = load_tool_gateway(GOOD).execute.call
        for label, (body, headers), said in (
                ("method", rpc(name), "is not served here"),
                ("method, 2026-07-28", rpc(name, modern=True), "is not served here"),
                ("tool", rpc("tools/call", {"name": name}),
                 "is not a tool on this gateway")):
            with self.subTest(label):
                # One byte a character, where `json.dumps` alone escapes it to six.
                body = body.replace(rb"\u007f", b"\x7f")
                response = self.post(body, headers, call=real)
                self.assertIn(said.encode(), response.body)
                self.assertIn(b"'" + rb"\\x7f" * 200 + b"'", response.body)
                self.assertLess(len(response.body), 4096)

    def test_an_id_that_is_a_list_or_an_object_is_refused_and_not_repeated(self):
        # A list of `1e15` would come back about four times as long.
        for message_id in ([1e15, "mark"], {"mark": 1}, [], {}):
            for modern in (False, True):
                with self.subTest(id=message_id, modern=modern):
                    response = self.post(*rpc(
                        "tools/call", {"name": "mcp-github__get_pr"}, modern, message_id))
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(json.loads(response.body), {
                        "jsonrpc": "2.0", "id": None, "error": {
                            "code": -32600,
                            "message": "a JSON-RPC id is a string, a number or null"}})

    def test_an_id_that_is_a_string_a_number_or_null_is_served(self):
        for message_id in ("a", 7, 1.5, None):
            with self.subTest(id=message_id):
                response = self.post(*rpc("ping", message_id=message_id))
                self.assertEqual(json.loads(response.body),
                                 {"jsonrpc": "2.0", "id": message_id, "result": {}})

    def test_nothing_is_parsed_on_the_event_loop(self):
        gateway = load_tool_gateway(GOOD)
        loads, parsers, loops = json.loads, [], []

        def parse(body, *args, **kwargs):
            parsers.append(threading.get_ident())
            return loads(body, *args, **kwargs)

        async def in_a_thread(fn, *args):
            loops.append(threading.get_ident())
            return await asyncio.to_thread(fn, *args)

        for label, (body, headers) in (
                ("handshake", rpc("ping")),
                ("2026-07-28", rpc("server/discover", modern=True)),
                ("not JSON", (b"{", {}))):
            with self.subTest(label):
                parsers.clear()
                loops.clear()
                with mock.patch.object(gateway.json, "loads", parse), \
                        mock.patch.object(gateway, "run_in_threadpool", in_a_thread):
                    asyncio.run(gateway.mcp(ResponseBodyTests._Request(body, headers)))
                self.assertEqual((len(parsers), len(loops)), (1, 1))
                self.assertNotEqual(parsers, loops)


class SandboxHeaderTests(unittest.TestCase):
    """The id a sandbox sends in ``X-Dockade-Sandbox``, read by ``/mcp`` and relayed
    to ``execute.call``: in the shape claude-sandbox/tier-setup.sh mints, or None.
    That the header name is the one tier-setup.sh writes is held in
    tests/test_sandbox_wiring.py."""

    GOOD_ID = "0123456789abcdef" * 2

    class _Request:
        client = type("Peer", (), {"host": "172.30.0.5"})()

        def __init__(self, headers: dict):
            # Lower-cased as Starlette stores them; its lookup ignores case.
            self.headers = {k.lower(): v for k, v in headers.items()}

        async def stream(self):
            yield json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                              "params": {"name": "mcp-github__get_pr",
                                         "arguments": {}}}).encode()

    def _relayed(self, headers: dict):
        gateway = load_tool_gateway(GOOD)
        seen = []

        def call(name, arguments, client, sandbox=None, disconnected=None, task=False):
            seen.append((client, sandbox))
            return {"content": [], "isError": False}

        with mock.patch.object(gateway.execute, "call", call):
            asyncio.run(gateway.mcp(self._Request(headers)))
        [(client, sandbox)] = seen
        self.assertEqual(client, "172.30.0.5")
        return sandbox

    def test_the_header_is_relayed(self):
        self.assertEqual(self._relayed({"X-Dockade-Sandbox": self.GOOD_ID}),
                         self.GOOD_ID)

    def test_no_header_is_no_id(self):
        self.assertIsNone(self._relayed({}))

    def test_a_malformed_header_is_no_id(self):
        for bad in (self.GOOD_ID.upper(), self.GOOD_ID[:-1], self.GOOD_ID + "0",
                    self.GOOD_ID[:-1] + "g", f" {self.GOOD_ID}", f"{self.GOOD_ID}\n",
                    ""):
            with self.subTest(bad=bad):
                self.assertIsNone(self._relayed({"X-Dockade-Sandbox": bad}))


class DeepBodyTests(unittest.TestCase):
    """A body nested too deep to parse is answered like any other unparseable one.

    The parse raises RecursionError there, a RuntimeError rather than a ValueError,
    and uncaught it was a 500 and a traceback in the gateway's log."""

    class _Request(ResponseBodyTests._Request):
        pass

    def _post(self, gateway, body):
        def call(name, arguments, client, sandbox=None, disconnected=None, task=False):
            raise AssertionError("the executor was reached")  # pragma: no cover

        with mock.patch.object(gateway.execute, "call", call):
            return asyncio.run(gateway.mcp(self._Request(body)))

    def test_a_parse_that_recurses_too_deep_is_a_parse_error(self):
        # Raised directly, on a marker body only, so the proof does not depend on the
        # depth at which this interpreter gives up.
        gateway = load_tool_gateway(GOOD)
        marker, loads = b'"too-deep"', json.loads

        def parse(body, *args, **kwargs):
            if body == marker:
                raise RecursionError("too deep")
            return loads(body, *args, **kwargs)

        with mock.patch.object(gateway.json, "loads", parse):
            response = self._post(gateway, marker)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.body), gateway.protocol.parse_error())

    def test_a_genuinely_deep_body_is_a_parse_error(self):
        gateway = load_tool_gateway(GOOD)
        body = b"[" * 200000
        self.assertLess(len(body), gateway.BODY_MAX)
        response = self._post(gateway, body)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.body), gateway.protocol.parse_error())


class SessionWiringTests(unittest.TestCase):
    """``_reconcile_once`` and ``main`` wire ``retire`` and lifespan shutdown."""

    def _seed_session(self, discovery, server, entry, ender):
        session = discovery.sessions._Session(
            session_id="sid-1",
            version="2025-06-18",
            endpoint=entry["endpoint"],
            auth=entry.get("auth") or {},
            auth_tag="tag-1",
            ender=ender,
        )
        with discovery.sessions._LOCK:
            discovery.sessions._SESSIONS[server] = session
            discovery.sessions._MARKED.add(server)

    def test_reconcile_once_does_not_wait_on_a_blocked_delete(self):
        gateway = load_tool_gateway(GOOD)
        gateway.surface = load_surface()
        discovery = load_discovery()
        entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)
        deleted = []

        def ender(entry, headers, _budget=None):
            entered.set()
            release.wait(5)
            deleted.append((entry["server"], headers["Mcp-Session-Id"]))

        entry = {"server": "mcp-acme", "auth": {},
                 "endpoint": {"port": 8082, "path": "/mcp"}, "tools": []}
        self._seed_session(discovery, "mcp-acme", entry, ender)
        discovery.poll = lambda: ([], "")
        discovery.push_inventory = lambda _results: ""
        gateway.discovery = discovery

        started = time.monotonic()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            gateway._reconcile_once(None, None, 0.0)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.0)
        self.assertTrue(entered.wait(2.0))
        self.assertFalse(discovery.sessions.marked("mcp-acme"))
        release.set()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(discovery.sessions._drain(5.0))
        self.assertEqual(deleted, [("mcp-acme", "sid-1")])

    def test_a_failed_poll_ends_nothing(self):
        gateway = load_tool_gateway(GOOD)
        discovery = load_discovery()
        deleted = []
        entry = {"server": "mcp-acme", "auth": {},
                 "endpoint": {"port": 8082, "path": "/mcp"}, "tools": []}
        self._seed_session(discovery, "mcp-acme", entry,
                           lambda *_a: deleted.append(1))
        discovery.poll = lambda: (None, "down")
        gateway.discovery = discovery

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            gateway._reconcile_once(None, None, 0.0)
        self.assertTrue(discovery.sessions._drain(5.0))
        self.assertEqual(deleted, [])
        self.assertTrue(discovery.sessions.marked("mcp-acme"))
        self.assertIn("mcp-acme", discovery.sessions._SESSIONS)

    def test_malformed_rules_keep_the_session_and_mark_with_no_delete(self):
        # Settled option (b): retire gets every entry with a string `server` and
        # compares only `endpoint` and `auth`, so a rules-only fault ends nothing.
        gateway = load_tool_gateway(GOOD)
        gateway.surface = load_surface()
        discovery = load_discovery()
        deleted = []
        entry = {"server": "mcp-acme", "auth": {},
                 "endpoint": {"port": 8082, "path": "/mcp"},
                 "tools": [{"tool": "get_issue", "action": "allow"}]}
        self._seed_session(discovery, "mcp-acme", entry,
                           lambda *_a: deleted.append(1))
        discovery.reconcile_all = lambda _roster: [
            {"server": "mcp-acme", "status": "ok", "rules": 1, "exposed": 1,
             "tools": [{"name": "get_issue", "description": "",
                        "inputSchema": {"type": "object"}}],
             "ruled_but_absent": [], "exposed_but_unruled": []}]
        discovery.push_inventory = lambda _results: ""
        gateway.discovery = discovery

        # Well-formed rules change: no DELETE, mark and session kept.
        rules_changed = {**entry, "tools": [{"tool": "get_issue", "action": "deny"}]}
        discovery.poll = lambda: ([rules_changed], "")
        with contextlib.redirect_stdout(io.StringIO()):
            gateway._reconcile_once(None, None, 0.0)
        self.assertTrue(discovery.sessions._drain(5.0))
        self.assertEqual(deleted, [])
        self.assertTrue(discovery.sessions.marked("mcp-acme"))
        self.assertIn("mcp-acme", discovery.sessions._SESSIONS)

        # Malformed rules (missing string `action`): no DELETE, mark and session kept.
        bad_rules = {**entry, "tools": [{"tool": "get_issue"}]}
        discovery.poll = lambda: ([bad_rules], "")
        with contextlib.redirect_stdout(io.StringIO()):
            gateway._reconcile_once(None, None, 0.0)
        self.assertTrue(discovery.sessions._drain(5.0))
        self.assertEqual(deleted, [])
        self.assertTrue(discovery.sessions.marked("mcp-acme"))
        self.assertIn("mcp-acme", discovery.sessions._SESSIONS)

    def _fake_uvicorn(self, server_cls, *, startup_failure: int = 3):
        configs = []

        class FakeConfig:
            def __init__(self, app, **kwargs):
                self.app = app
                self.kwargs = kwargs
                configs.append((app, kwargs))

        fake_uvicorn = types.ModuleType("uvicorn")
        fake_uvicorn.__path__ = []
        fake_uvicorn.Config = FakeConfig
        fake_uvicorn.Server = server_cls
        fake_config = types.ModuleType("uvicorn.config")
        fake_config.STARTUP_FAILURE = startup_failure
        fake_uvicorn.config = fake_config
        return {"uvicorn": fake_uvicorn, "uvicorn.config": fake_config}, configs

    def test_main_lifespan_shutdown_ends_sessions_and_sets_reconcile_stop(self):
        gateway = load_tool_gateway(GOOD)
        self.addCleanup(gateway.execute.stopping.clear)
        discovery = load_discovery()
        deleted = []
        entry = {"server": "mcp-acme", "auth": {},
                 "endpoint": {"port": 8082, "path": "/mcp"}, "tools": []}
        self._seed_session(discovery, "mcp-acme", entry,
                           lambda e, h, _b=None: deleted.append(
                               (e["server"], h["Mcp-Session-Id"])))
        discovery.poll = lambda: ([entry], "")
        discovery.reconcile_all = lambda _roster: []
        discovery.format_report = lambda _results: []
        discovery.push_inventory = lambda _results: ""
        gateway.discovery = discovery
        gateway.ROSTER_INTERVAL = 0.05

        seen_inside_run = {}

        class FakeServer:
            def __init__(self, config):
                self.config = config
                self.started = False

            def run(self):
                self.started = True

                async def drive():
                    async with self.config.app.lifespan(self.config.app):
                        seen_inside_run["during_stop_set"] = gateway._reconcile_stop.is_set()
                        seen_inside_run["during_deleted"] = list(deleted)
                        await self.shutdown()
                    seen_inside_run["after_stop_set"] = gateway._reconcile_stop.is_set()
                    seen_inside_run["after_deleted"] = list(deleted)

                asyncio.run(drive())

            async def shutdown(self, sockets=None):
                seen_inside_run["shutdown_stopping_set"] = gateway.execute.stopping.is_set()

        mods, _ = self._fake_uvicorn(FakeServer)
        out = io.StringIO()
        with mock.patch.dict(sys.modules, mods), \
                mock.patch.object(gateway.outcomes, "setup"), \
                mock.patch.object(gateway, "_reconcile_forever",
                                  lambda stop: stop.wait(5)), \
                contextlib.redirect_stdout(out):
            gateway.main()

        self.assertFalse(seen_inside_run["during_stop_set"])
        self.assertEqual(seen_inside_run["during_deleted"], [])
        self.assertTrue(seen_inside_run["shutdown_stopping_set"])
        self.assertTrue(seen_inside_run["after_stop_set"])
        self.assertEqual(seen_inside_run["after_deleted"], [("mcp-acme", "sid-1")])

    def test_main_config_and_shutdown_hook(self):
        gateway = load_tool_gateway(GOOD)
        self.addCleanup(gateway.execute.stopping.clear)
        gateway.execute.stopping.set()
        seen = {}

        class FakeServer:
            def __init__(self, config):
                self.config = config
                self.started = False

            def run(self):
                seen["at_run_start"] = gateway.execute.stopping.is_set()
                self.started = True
                asyncio.run(self.shutdown(sockets=["s1"]))

            async def shutdown(self, sockets=None):
                seen["at_base_shutdown"] = gateway.execute.stopping.is_set()
                seen["sockets"] = sockets

        mods, configs = self._fake_uvicorn(FakeServer)
        with mock.patch.dict(sys.modules, mods), \
                mock.patch.object(gateway.outcomes, "setup"), \
                mock.patch.object(gateway, "_reconcile_forever",
                                  lambda stop: stop.wait(5)), \
                contextlib.redirect_stdout(io.StringIO()):
            gateway.main()

        self.assertEqual(
            configs,
            [(gateway.app,
              {"host": gateway.AGENT_BIND, "port": gateway.AGENT_PORT,
               "log_level": "info"})])
        self.assertFalse(seen["at_run_start"])
        self.assertTrue(seen["at_base_shutdown"])
        self.assertEqual(seen["sockets"], ["s1"])
        self.assertTrue(gateway._reconcile_stop.is_set())

    def test_main_exits_with_startup_failure_when_server_never_started(self):
        gateway = load_tool_gateway(GOOD)
        self.addCleanup(gateway.execute.stopping.clear)

        class FakeServer:
            def __init__(self, config):
                self.config = config
                self.started = False

            def run(self):
                pass

        mods, _ = self._fake_uvicorn(FakeServer, startup_failure=77)
        with mock.patch.dict(sys.modules, mods), \
                mock.patch.object(gateway.outcomes, "setup"), \
                mock.patch.object(gateway, "_reconcile_forever",
                                  lambda stop: stop.wait(5)), \
                contextlib.redirect_stdout(io.StringIO()), \
                self.assertRaises(SystemExit) as caught:
            gateway.main()

        self.assertEqual(caught.exception.code, 77)
        self.assertTrue(gateway._reconcile_stop.is_set())

    def test_main_swallows_keyboard_interrupt_and_stops_reconcile(self):
        gateway = load_tool_gateway(GOOD)
        self.addCleanup(gateway.execute.stopping.clear)

        class FakeServer:
            def __init__(self, config):
                self.config = config
                self.started = False

            def run(self):
                self.started = True
                raise KeyboardInterrupt

        mods, _ = self._fake_uvicorn(FakeServer)
        with mock.patch.dict(sys.modules, mods), \
                mock.patch.object(gateway.outcomes, "setup"), \
                mock.patch.object(gateway, "_reconcile_forever",
                                  lambda stop: stop.wait(5)), \
                contextlib.redirect_stdout(io.StringIO()):
            gateway.main()

        self.assertTrue(gateway._reconcile_stop.is_set())


class CredentialExpiryReconcileTests(unittest.TestCase):
    """Rewriting a server's `.expiry` file pushes even when the roster is unchanged."""

    def test_rewritten_expiry_triggers_push_and_unchanged_does_not(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            secrets = Path(tmp)
            gateway = load_tool_gateway(GOOD)
            gateway.surface = load_surface()
            discovery = load_discovery()
            discovery.SECRETS_DIR = str(secrets)
            roster = [{"server": "mcp-acme", "auth": {"type": "none"},
                       "endpoint": {"port": 8082, "path": "/mcp"}, "tools": []}]
            discovery.poll = lambda: (roster, "")
            discovery.reconcile_all = lambda _r: [
                {"server": "mcp-acme", "status": "ok", "rules": 0, "exposed": 0,
                 "tools": [], "malformed": {"entries": 0, "dropped": 0},
                 "ruled_but_absent": [], "exposed_but_unruled": []}]
            pushed = []
            discovery.push_inventory = lambda res: pushed.append(res) or ""
            gateway.discovery = discovery

            with contextlib.redirect_stdout(io.StringIO()):
                state = gateway._reconcile_once(None, None, 0.0, None)
                self.assertEqual(len(pushed), 1)
                # Same roster, same expiry: no push.
                state = gateway._reconcile_once(*state)
                self.assertEqual(len(pushed), 1)
                # Rewrite .expiry: pushes immediately even with roster unchanged.
                (secrets / "mcp-acme.expiry").write_text(
                    json.dumps({"expires_at": "2099-01-01T00:00:00Z"}))
                state = gateway._reconcile_once(*state)
                self.assertEqual(len(pushed), 2)
                # Unchanged again: no push.
                state = gateway._reconcile_once(*state)
                self.assertEqual(len(pushed), 2)
                # Renew to a later expiry: pushes again.
                (secrets / "mcp-acme.expiry").write_text(
                    json.dumps({"expires_at": "2099-02-01T00:00:00Z"}))
                gateway._reconcile_once(*state)
                self.assertEqual(len(pushed), 3)


class ResumeDisconnectTests(unittest.TestCase):
    """``/mcp`` hands a loop-bound disconnect check to ``execute.call`` on a real
    worker thread, so a waiting resume stops claiming when its request leaves."""

    TOKEN = "b" * 32

    def _run_resume(self, disconnect_during_pause: bool, modern: bool = False):
        gateway = load_tool_gateway(GOOD)
        gateway.execute.surface.publish(
            [{"server": "mcp-github", "auth": {"type": "none"},
              "endpoint": {"port": 8082, "path": "/mcp"},
              "tools": [{"tool": "get_issue", "action": "allow"}]}],
            [{"server": "mcp-github", "status": "ok", "rules": 1, "exposed": 1,
              "tools": [{"name": "get_issue", "description": "",
                         "inputSchema": {"type": "object"}}],
              "ruled_but_absent": [], "exposed_but_unruled": []}])
        gateway.execute.MAX_RESUME_WAIT = 10.0
        gateway.execute.RESUME_POLL_INTERVAL = 5.0
        body, headers = rpc("tools/call", {
            "name": "resume_tool_call",
            "arguments": {"resume_token": self.TOKEN, "wait_seconds": 10}}, modern)
        seen, called, recorded = [], [], []
        loop_threads, worker_threads = [], []
        state = {"gone": False}

        class FakeRequest:
            client = type("Peer", (), {"host": "172.30.0.5"})()

            def __init__(self):
                self.headers = headers

            async def stream(self):
                yield body

            async def is_disconnected(self):
                loop_threads.append(threading.get_ident())
                return state["gone"]

        class FakeStopping:
            def wait(self, _timeout):
                if disconnect_during_pause:
                    state["gone"] = True
                return False

        def ask_control(path, _payload):
            worker_threads.append(threading.get_ident())
            seen.append(path)
            if len(seen) == 1:
                return {"ok": False, "status": "pending"}
            return {"ok": True, "server": "mcp-github", "tool": "get_issue",
                    "args_json": '{"owner":"o"}'}

        def post(entry, message, deadline=None):
            called.append((entry, message))
            raw = (b'data: {"jsonrpc":"2.0","id":1,"result":{"content":'
                   b'[{"type":"text","text":"the issue"}],"isError":false}}\n\n')
            return gateway.execute.discovery.read_reply(
                io.BytesIO(raw), "text/event-stream", 1, lambda _req: None)

        async def real_threadpool(fn, *args, **kwargs):
            return await asyncio.to_thread(fn, *args, **kwargs)

        async def invoke():
            main_tid = threading.get_ident()
            response = await gateway.mcp(FakeRequest())
            return main_tid, response

        with mock.patch.object(gateway, "run_in_threadpool", real_threadpool), \
                mock.patch.object(gateway.execute, "stopping", FakeStopping()), \
                mock.patch.object(gateway.execute, "_ask_control", ask_control), \
                mock.patch.object(gateway.execute.discovery, "post", post), \
                mock.patch.object(gateway.execute.outcomes, "record",
                                  lambda *a, **k: recorded.append((a, k))):
            main_tid, response = asyncio.run(invoke())
        self.assertTrue(loop_threads)
        self.assertTrue(worker_threads)
        self.assertTrue(all(tid == main_tid for tid in loop_threads))
        self.assertTrue(all(tid != main_tid for tid in worker_threads))
        return response, seen, called, recorded

    def test_disconnect_after_first_claim_stops_before_approval(self):
        for modern in (False, True):
            with self.subTest(modern=modern):
                response, seen, called, recorded = self._run_resume(
                    disconnect_during_pause=True, modern=modern)
                self.assertEqual(response.status_code, 200)
                result = json.loads(response.body)["result"]
                self.assertFalse(result["isError"])
                self.assertEqual(
                    result["content"][0]["text"],
                    f"The client disconnected, so this resume claimed nothing and "
                    f"nothing about {self.TOKEN} changed.")
                self.assertEqual(len(seen), 1)
                self.assertEqual(called, [])
                self.assertEqual(recorded, [])

    def test_connected_request_runs_approved_call_and_returns_result(self):
        response, seen, called, recorded = self._run_resume(
            disconnect_during_pause=False)
        self.assertEqual(response.status_code, 200)
        result = json.loads(response.body)["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(result["content"][0]["text"], "the issue")
        self.assertEqual(len(seen), 2)
        self.assertEqual(len(called), 1)
        self.assertEqual(len(recorded), 1)


if __name__ == "__main__":
    unittest.main()
