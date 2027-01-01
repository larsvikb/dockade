# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the egress proxy's security-load-bearing decision helpers
(``proxies/egress/addon.py``): host matching, the permanent lifeline, env
parsing, and — most importantly — the ``_forbidden`` control-plane relay guard
that keeps the agent off the control plane where segmentation cannot.

These assert properties ``boundary-check.sh`` cannot: it observes reachability
from the sandbox, but cannot exercise the guard's name/IP/resolve branches or the
env-parsing edge cases directly. Dependency-free (see ``tests/_loader.py``)."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import logging
import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from _loader import ROOT, load_egress_addon

addon = load_egress_addon()


class MatchTests(unittest.TestCase):
    def test_exact_match(self):
        self.assertTrue(addon._match("example.com", "example.com"))
        self.assertFalse(addon._match("evil.com", "example.com"))

    def test_bare_pattern_is_not_a_suffix_match(self):
        # A bare (dotless) entry must NOT match subdomains — else "example.com"
        # would silently authorize "evil-example.com" / "a.example.com".
        self.assertFalse(addon._match("a.example.com", "example.com"))

    def test_leading_dot_matches_apex_and_subdomains(self):
        self.assertTrue(addon._match("example.com", ".example.com"))
        self.assertTrue(addon._match("a.b.example.com", ".example.com"))
        self.assertFalse(addon._match("example.com", ".other.com"))

    def test_leading_dot_is_not_fooled_by_suffix_lookalike(self):
        # ".example.com" must not match "notexample.com".
        self.assertFalse(addon._match("notexample.com", ".example.com"))


class PermanentLifelineTests(unittest.TestCase):
    def test_default_lifeline_hosts_are_permanent(self):
        self.assertTrue(addon._is_permanent("api.anthropic.com"))
        self.assertTrue(addon._is_permanent("claude.ai"))

    def test_permanent_is_case_insensitive(self):
        self.assertTrue(addon._is_permanent("API.Anthropic.COM"))

    def test_non_lifeline_host_is_not_permanent(self):
        self.assertFalse(addon._is_permanent("example.com"))

    def test_subdomain_of_exact_lifeline_is_not_permanent(self):
        # Defaults are exact (no leading dot), so a subdomain is NOT auto-lifeline
        # — it must go through the control plane like anything else.
        self.assertFalse(addon._is_permanent("evil.api.anthropic.com"))

    def test_empty_host_is_not_permanent(self):
        self.assertFalse(addon._is_permanent(""))


class LifelineScopeTests(unittest.TestCase):
    """``_is_lifeline`` = the host half AND the client half.

    ``_is_permanent`` above says what the lifeline is for; this says who. The two
    were one check until mcp-net gave this proxy a second, differently-trusted
    client population — MCP server containers, which hold credentials and never
    talk to Anthropic. A host-only check hands them the sole allow that skips the
    policy authority."""

    SANDBOX = "172.30.0.130"
    # A catalogue server's pin (mcp-github's today, under its service in
    # mcp-servers.yml): a real server's address, so it reads right beside the
    # compose files. Not 172.28.0.2, the tool gateway's leg, which never dials the
    # proxy.
    MCP = "172.28.0.11"

    def test_the_sandbox_gets_the_lifeline(self):
        self.assertTrue(addon._is_lifeline("api.anthropic.com", self.SANDBOX))

    def test_an_mcp_server_does_not(self):
        self.assertFalse(addon._is_lifeline("api.anthropic.com", self.MCP))

    def test_infra_on_the_agents_network_does_not(self):
        # The llm and the tool gateway share sandbox-net but sit below the sandbox
        # pool, and so does the proxy's own leg.
        for client in ("172.30.0.20", "172.30.0.11", "172.30.0.10"):
            with self.subTest(client=client):
                self.assertFalse(addon._is_lifeline("api.anthropic.com", client))

    def test_the_host_half_still_binds(self):
        # Being in sandbox-net's pool grants the lifeline for lifeline hosts only —
        # everything else the agent asks for is still the control plane's call.
        self.assertFalse(addon._is_lifeline("example.com", self.SANDBOX))

    def test_an_unknown_client_does_not_qualify(self):
        # Falls through to /authorize, which is the fail-safe direction.
        for client in (None, "", "not-an-address", "[::1]"):
            with self.subTest(client=client):
                self.assertFalse(addon._is_lifeline("api.anthropic.com", client))

    def test_a_v4_mapped_sandbox_address_is_the_same_client(self):
        # A dual-stack listener can report the peer this way; the fold in
        # _in_cidrs keeps the grant from turning on a spelling.
        self.assertTrue(addon._is_lifeline("api.anthropic.com",
                                           f"::ffff:{self.SANDBOX}"))

    def test_emptying_the_range_disables_the_lifeline_rather_than_widening_it(self):
        # Deliberately NOT guarded by _assert_guard_configured, unlike
        # EGRESS_FORBIDDEN_CIDRS, because this is the direction it fails in: no
        # client qualifies, so every host goes to the control plane. Losing outage
        # resilience is a cost; it is not a hole, and the difference is why one of
        # these lists is asserted at startup and the other is a knob.
        with mock.patch.object(addon, "LIFELINE_CIDRS", ()):
            self.assertFalse(addon._is_lifeline("api.anthropic.com", self.SANDBOX))


class RefusedClientTests(unittest.TestCase):
    """``_refused_client``: the infra that never has egress, by address. That the
    default is every such compose pin is ``RefusedClientsAgreeWithComposeTests``'s, in
    tests/test_topology.py."""

    INFRA = ("172.28.0.2", "172.30.0.11", "172.30.0.12", "172.30.0.20", "172.28.0.3",
             "172.29.0.2")

    def test_each_infra_address_is_refused_with_a_reason_naming_it(self):
        for client in self.INFRA:
            with self.subTest(client=client):
                self.assertEqual(addon._refused_client(client),
                                 f"client {client} never has egress, whatever policy "
                                 "says (EGRESS_REFUSED_CLIENTS)")

    def test_a_v4_mapped_infra_address_is_the_same_client(self):
        for client in self.INFRA:
            with self.subTest(client=client):
                self.assertIsNotNone(addon._refused_client(f"::ffff:{client}"))

    def test_a_client_that_may_have_egress_is_not_refused(self):
        # A sandbox, a catalogue server, one from the reserved block, the git
        # service's upstream leg.
        for client in ("172.30.0.130", "172.28.0.11", "172.28.0.128", "172.22.0.2"):
            with self.subTest(client=client):
                self.assertIsNone(addon._refused_client(client))

    def test_an_unknown_client_is_left_to_policy(self):
        for client in (None, "", "not-an-address"):
            with self.subTest(client=client):
                self.assertIsNone(addon._refused_client(client))


class InCidrsTests(unittest.TestCase):
    NETS = addon._parse_cidrs("DOCKADE_UNSET_LIFELINE", "172.30.0.0/24")

    def test_inside_and_outside(self):
        self.assertTrue(addon._in_cidrs("172.30.0.99", self.NETS))
        self.assertFalse(addon._in_cidrs("172.31.0.2", self.NETS))

    def test_unparseable_or_absent_is_false(self):
        for value in (None, "", "  ", "example.com", "172.30.0.999"):
            with self.subTest(value=value):
                self.assertFalse(addon._in_cidrs(value, self.NETS))

    def test_no_networks_matches_nothing(self):
        self.assertFalse(addon._in_cidrs("172.30.0.2", ()))


class EnvParsingTests(unittest.TestCase):
    def test_hosts_strips_lowercases_and_drops_empties(self):
        got = addon._hosts("DOCKADE_UNSET_HOSTS", "A.com, .B.com , ,c.COM")
        self.assertEqual(got, ("a.com", ".b.com", "c.com"))

    def test_ports_parses_ints_and_drops_blanks(self):
        self.assertEqual(addon._ports("DOCKADE_UNSET_PORTS", "443, 8443 ,"),
                         frozenset({443, 8443}))

    def test_parse_cidrs_keeps_valid_drops_blanks(self):
        nets = addon._parse_cidrs("DOCKADE_UNSET_CIDRS", "172.31.0.0/24, ,10.0.0.0/8,")
        self.assertEqual({str(n) for n in nets}, {"172.31.0.0/24", "10.0.0.0/8"})

    def test_an_entry_that_does_not_parse_refuses_to_start(self):
        # One bad entry among good ones: dropping it would run the proxy on a list
        # the operator did not write, and in an overridden EGRESS_PRIVATE_CIDRS
        # that un-blocks the range the typo was meant to cover.
        # The refusal carries the parser's own reason.
        for parse, default, reason in (
                (addon._parse_cidrs, "172.31.0.0/24, 172.29.0.O/24",
                 "does not appear to be an IPv4 or IPv6 network"),
                (addon._parse_cidrs, "172.31.0.0/24, 172.30.0.0/2", "has host bits set"),
                (addon._ports, "443, 44x", "invalid literal for int()")):
            with self.subTest(default=default):
                with self.assertRaises(SystemExit) as caught:
                    parse("DOCKADE_UNSET_SETTING", default)
                self.assertIn("DOCKADE_UNSET_SETTING", str(caught.exception))
                self.assertIn(default.split(", ")[1], str(caught.exception))
                self.assertIn(reason, str(caught.exception))

    def test_a_number_that_does_not_parse_refuses_to_start(self):
        self.assertEqual(addon._number("DOCKADE_UNSET_SETTING", "1.5", float, "x"), 1.5)
        with self.assertRaises(SystemExit) as caught:
            addon._number("DOCKADE_UNSET_SETTING", "13O", float, "a number")
        self.assertIn("DOCKADE_UNSET_SETTING: '13O' is not a number",
                      str(caught.exception))

    def test_a_timeout_that_cannot_time_anything_refuses_to_start(self):
        for value in ("0.5", str(threading.TIMEOUT_MAX)):
            self.assertEqual(addon._number("DOCKADE_UNSET_SETTING", value,
                                           addon._seconds, "x"), float(value))
        # Each of these parses as a float and then fails every /authorize call.
        for value in ("nan", "inf", "-inf", "0", "-5", "1e10"):
            with self.subTest(value=value):
                with self.assertRaises(SystemExit) as caught:
                    addon._number("DOCKADE_UNSET_SETTING", value, addon._seconds,
                                  "a number of seconds")
                self.assertEqual(
                    str(caught.exception),
                    f"DOCKADE_UNSET_SETTING: {value!r} is not a number of seconds "
                    '(outside that range every /authorize call fails as '
                    '"control-plane unreachable"). Refusing to start (fail closed).')

    def test_an_integer_setting_takes_its_range_edges(self):
        for parse, values in ((addon._max_bytes, (0, 1, 10**12)),
                              (addon._backups, (1, 1000)),
                              (addon._port, (1, 65535))):
            for value in values:
                with self.subTest(value=value):
                    self.assertEqual(parse(str(value)), value)

    def test_an_integer_setting_outside_its_range_refuses_to_start(self):
        # Read as the module reads each setting, so the refusal is the one the
        # operator sees: the setting, the value, the range and the reason.
        max_bytes = ("an integer of 0 or more (a negative cap would turn rotation off "
                     "without saying so; 0 is the setting for that)")
        backups = ("an integer from 1 to 1000 (0 or below stops rotation, which is what "
                   "EGRESS_AUDIT_MAX_BYTES=0 is for; a rollover checks every backup "
                   "slot, so a huge count stalls all traffic)")
        port = ("a port number from 1 to 65535 (no TCP server listens outside that "
                "range)")
        for env, values, expected in (
                ("EGRESS_AUDIT_MAX_BYTES", ("-1",), max_bytes),
                ("EGRESS_AUDIT_BACKUPS", ("0", "-1", "1001"), backups),
                ("EGRESS_CONNECT_PORTS", ("0", "-1", "65536", "70000"), port),
                ("EGRESS_HTTP_PORTS", ("0", "-1", "65536", "70000"), port)):
            for value in values:
                with self.subTest(env=env, value=value):
                    self.assertEqual(
                        self._refusal_at_import(env, value),
                        f"{env}: {value!r} is not {expected}. "
                        "Refusing to start (fail closed).")

    def test_the_timeout_refusal_names_the_range_its_reason_points_at(self):
        # "outside that range" means something only beside the range, which the
        # setting's own call supplies.
        self.assertEqual(
            self._refusal_at_import("EGRESS_CONTROL_TIMEOUT", "0"),
            "EGRESS_CONTROL_TIMEOUT: '0' is not a number of seconds above 0 and at most "
            f"{threading.TIMEOUT_MAX:.0f} (outside that range every /authorize call "
            'fails as "control-plane unreachable"). Refusing to start (fail closed).')

    def _refusal_at_import(self, env: str, value: str) -> str:
        spec = importlib.util.spec_from_file_location(
            "dockade_egress_addon_typo", ROOT / "proxies/egress/addon.py")
        with mock.patch.dict(os.environ, {env: value}), \
                self.assertRaises(SystemExit) as caught:
            spec.loader.exec_module(importlib.util.module_from_spec(spec))
        return str(caught.exception)

    def test_every_parsed_setting_refuses_a_bad_value_at_import(self):
        # The helpers above are only half of it: each module-level setting has to
        # go through them. SystemExit, not an Exception, because mitmproxy logs and
        # swallows an Exception raised while it imports a script.
        bad = [(env, "O") for env in (
            "EGRESS_AUDIT_MAX_BYTES", "EGRESS_AUDIT_BACKUPS", "EGRESS_CONTROL_TIMEOUT",
            "EGRESS_CONNECT_PORTS", "EGRESS_HTTP_PORTS", "EGRESS_FORBIDDEN_CIDRS",
            "EGRESS_PRIVATE_CIDRS", "EGRESS_LIFELINE_CIDRS", "EGRESS_REFUSED_CLIENTS")]
        bad.append(("EGRESS_CONTROL_TIMEOUT", "0"))
        for env, value in bad:
            with self.subTest(env=env, value=value):
                self.assertIn(env, self._refusal_at_import(env, value))


class ForbiddenGuardTests(unittest.TestCase):
    """The relay guard — the one place segmentation can't cover, so it must be
    airtight. Defaults: FORBIDDEN_HOSTS = control-plane/-ui, FORBIDDEN_CIDRS = every
    control subnet (control-net 172.31.0.0/24, authorize-net 172.29.0.0/24, the
    MCP gateway's bridge tool-authorize-net 172.27.0.0/24, and the git service's
    bridge git-authorize-net 172.23.0.0/24), plus PRIVATE_CIDRS
    (cloud metadata / link-local, loopback,
    RFC1918) which are hard-blocked just the same so the proxy can never be an
    SSRF pivot to the instance-metadata service or the internal net."""

    def test_every_control_subnet_is_forbidden(self):
        # authorize-net is the one the proxy is actually ATTACHED to, so it is the
        # subnet a relayed connection could really land on; the others are listed
        # even though the proxy has no route there, because unroutability is a
        # property of docker-compose.yml that this guard cannot verify. The
        # gateway's bridge is where a relay would be worth most — its claim
        # endpoint releases an approved tool call.
        for ip in ("172.31.0.9", "172.29.0.2", "172.27.0.2", "172.23.0.2"):
            reason = addon._forbidden_reason(ip)
            self.assertIsNotNone(reason, ip)
            self.assertIn("control network", reason, ip)

    def test_the_authorize_listener_is_not_reachable_by_dialing_its_port(self):
        # The split puts /authorize on a port the proxy legitimately talks to, so
        # the guard must refuse the control plane by DESTINATION regardless of
        # port — it never sees one, and must not be understood to allow 8091.
        self.assertIsNotNone(addon._forbidden_reason("172.29.0.2"))
        self.assertIsNotNone(addon._forbidden_reason("control-plane"))

    def test_forbidden_hostname(self):
        self.assertIsNotNone(addon._forbidden_reason("control-plane"))
        self.assertIsNotNone(addon._forbidden_reason("control-plane-ui"))

    def test_forbidden_hostname_normalized(self):
        # Case + a trailing FQDN dot must not slip past the name check.
        self.assertIsNotNone(addon._forbidden_reason("CONTROL-PLANE."))

    def test_literal_ip_in_control_net_is_forbidden(self):
        reason = addon._forbidden_reason("172.31.0.9")
        self.assertIsNotNone(reason)
        self.assertIn("control network", reason)

    def test_cloud_metadata_ip_is_forbidden(self):
        # 169.254.169.254 (the instance-metadata service) is the highest-impact
        # SSRF target reachable via egress-net — it must be hard-blocked, not left
        # to the default-deny policy where one human approval could open it.
        reason = addon._forbidden_reason("169.254.169.254")
        self.assertIsNotNone(reason)
        self.assertIn("private/special-use", reason)

    def test_rfc1918_and_loopback_ips_are_forbidden(self):
        for ip in ("10.0.0.1", "192.168.1.1", "172.16.5.5", "127.0.0.1"):
            self.assertIsNotNone(addon._forbidden_reason(ip), ip)

    def test_public_literal_ip_is_allowed(self):
        # A genuinely public numeric address resolves to itself (no network),
        # so it passes the guard (policy still decides allow/hold/deny).
        self.assertIsNone(addon._forbidden_reason("8.8.8.8"))

    def test_name_resolving_into_control_net_is_forbidden(self):
        # A public name whose DNS is pointed at control-net must be caught by the
        # resolve step, not just the literal-name/IP checks.
        fake = [(2, 1, 6, "", ("172.31.0.5", 0))]
        with mock.patch.object(addon.socket, "getaddrinfo", return_value=fake):
            reason = addon._forbidden_reason("sneaky.example.com")
        self.assertIsNotNone(reason)
        self.assertIn("172.31.0.5", reason)

    def test_name_resolving_into_metadata_ip_is_forbidden(self):
        # DNS-rebinding a name onto the metadata service must be caught by the
        # resolve step too (best-effort, but it covers the private ranges).
        fake = [(2, 1, 6, "", ("169.254.169.254", 0))]
        with mock.patch.object(addon.socket, "getaddrinfo", return_value=fake):
            reason = addon._forbidden_reason("rebind.example.com")
        self.assertIsNotNone(reason)
        self.assertIn("169.254.169.254", reason)

    def test_name_resolving_outside_control_net_is_allowed(self):
        fake = [(2, 1, 6, "", ("93.184.216.34", 0))]
        with mock.patch.object(addon.socket, "getaddrinfo", return_value=fake):
            self.assertIsNone(addon._forbidden_reason("example.com"))

    def test_unresolvable_name_is_not_forbidden_by_resolve_step(self):
        # getaddrinfo failure must not crash the guard; it simply can't add a
        # resolve-based reason (the name/IP checks already ran).
        with mock.patch.object(addon.socket, "getaddrinfo",
                               side_effect=OSError("no such host")):
            self.assertIsNone(addon._forbidden_reason("nonexistent.invalid"))

    def test_a_name_the_resolver_cannot_encode_is_forbidden(self):
        """Distinct from the case above. There the resolver was asked and had no
        answer, which is safe to skip because mitmproxy cannot dial it either. Here
        the resolver refuses to ASK — ``getaddrinfo`` raises ``UnicodeError``, not
        ``OSError``, for an empty or over-long label — and the name may be a Host
        header on a request whose request-line host mitmproxy dials fine. Real
        resolver, no network: the raise happens at encoding, before any query."""
        for name in ("a..b", "x" * 64 + ".example.com"):
            with self.subTest(name=name):
                reason = addon._forbidden_reason(name)
                self.assertIsNotNone(reason)
                self.assertIn("not a resolvable hostname", reason)

    def test_blocked_cidr_classifies_ips(self):
        self.assertIsNone(addon._blocked_cidr("not-an-ip"))
        self.assertIsNone(addon._blocked_cidr("8.8.8.8"))
        # control-net vs private/special-use are labelled distinctly.
        self.assertEqual(addon._cidr_label(addon._blocked_cidr("172.31.0.1")),
                         "control network")
        self.assertEqual(addon._cidr_label(addon._blocked_cidr("169.254.169.254")),
                         "private/special-use")


class EmbeddedIPv4GuardTests(unittest.TestCase):
    """REGRESSION: a blocked v4 destination written as an IPv4-embedding IPv6
    literal must still be caught.

    This was a real bypass of both branches the guard calls deterministic.
    Containment never crosses address families, so ``::ffff:169.254.169.254`` sat
    in none of the v4 PRIVATE_CIDRS; and the resolve branch could not save it
    either, because ``getaddrinfo`` returns that same mapped form straight back —
    while ``connect()`` on a v4-mapped address delivers to the v4 host. One
    approval or allow rule would then have reached cloud metadata (which serves on
    :80, already a permitted HTTP port), and ``boundary-check.sh`` probed only the
    dotted-quad form so nothing failed. Each spelling below must be blocked
    WITHOUT a DNS lookup, so getaddrinfo is patched to raise: these are the
    deterministic branch, not the best-effort one."""

    def _reason_without_dns(self, host):
        with mock.patch.object(addon.socket, "getaddrinfo",
                               side_effect=OSError("no DNS in this test")):
            return addon._forbidden_reason(host)

    def test_v4_mapped_control_net_is_forbidden(self):
        for spelling in ("::ffff:172.31.0.2",      # dotted embedded form
                         "::ffff:ac1f:2",          # same address, hex form
                         "[::ffff:172.31.0.2]",    # bracketed: _unbracket's defence
                         "::172.31.0.2",           # deprecated v4-compatible
                         "64:ff9b::172.31.0.2",    # NAT64
                         "2002:ac1f:2::1"):        # 6to4
            reason = self._reason_without_dns(spelling)
            self.assertIsNotNone(reason, spelling)
            self.assertIn("control network", reason, spelling)

    def test_v4_mapped_metadata_and_loopback_are_forbidden(self):
        for spelling in ("::ffff:169.254.169.254", "::ffff:127.0.0.1",
                         "64:ff9b::a9fe:a9fe", "[::1]"):
            reason = self._reason_without_dns(spelling)
            self.assertIsNotNone(reason, spelling)
            self.assertIn("private/special-use", reason, spelling)

    def test_v4_mapped_public_address_still_passes_to_policy(self):
        # The fold must be PRECISE, not a blanket ban on v6 or on mapped forms:
        # a mapped/6to4-wrapped PUBLIC address carries no local reach, so it goes
        # to policy like any other host (which then holds or denies it).
        for spelling in ("::ffff:8.8.8.8", "2002:0808:0808::1",
                         "2606:4700:4700::1111"):
            self.assertIsNone(self._reason_without_dns(spelling), spelling)

    def test_extra_special_use_v4_ranges_are_forbidden(self):
        # 0.0.0.0 is loopback by another spelling (connect(0.0.0.0) -> localhost);
        # the rest are CGNAT/overlay, protocol assignments, benchmarking,
        # multicast, reserved, and the broadcast address.
        for ip in ("0.0.0.0", "100.64.0.1", "192.0.0.1", "198.18.0.1",  # noqa: S104 (a blocked DESTINATION, not a bind address)
                   "224.0.0.1", "255.255.255.255"):
            self.assertIsNotNone(self._reason_without_dns(ip), ip)

    def test_resolve_branch_also_folds_embedded_v4(self):
        # A name that resolves to a MAPPED control-net address must be caught too
        # — getaddrinfo legitimately returns AF_INET6 results.
        fake = [(10, 1, 6, "", ("::ffff:172.31.0.5", 0, 0, 0))]
        with mock.patch.object(addon.socket, "getaddrinfo", return_value=fake):
            reason = addon._forbidden_reason("rebind6.example.com")
        self.assertIsNotNone(reason)
        self.assertIn("control network", reason)

    def test_embedded_ipv4_returns_none_for_plain_addresses(self):
        import ipaddress
        self.assertIsNone(addon._embedded_ipv4(
            ipaddress.ip_address("2606:4700:4700::1111")))
        self.assertIsNone(addon._embedded_ipv4(ipaddress.ip_address("8.8.8.8")))
        # The unspecified address embeds no v4 host (low 32 bits are zero).
        self.assertIsNone(addon._embedded_ipv4(ipaddress.ip_address("::")))

    def test_unbracket_leaves_ordinary_hosts_alone(self):
        self.assertEqual(addon._unbracket("example.com"), "example.com")
        self.assertEqual(addon._unbracket("[::1]"), "::1")
        self.assertEqual(addon._unbracket(" 172.31.0.2 "), "172.31.0.2")


class GuardConfigTests(unittest.TestCase):
    """Neither local refusal may be silently disabled by configuration: with no
    forbidden CIDRs the relay guard's literal-IP and resolve branches vanish, leaving
    only exact hostname matching, and with no refused clients the infra goes back to
    policy. Startup must fail CLOSED in both cases."""

    def test_startup_ok_with_default_cidrs(self):
        # Defaults include 172.31.0.0/24, so this must not raise.
        addon._assert_guard_configured()

    def test_startup_fails_closed_without_forbidden_cidrs(self):
        with mock.patch.object(addon, "FORBIDDEN_CIDRS", ()), \
                self.assertRaises(SystemExit) as caught:
            addon._assert_guard_configured()
        self.assertIn("EGRESS_FORBIDDEN_CIDRS", str(caught.exception))

    def test_startup_fails_closed_without_refused_clients(self):
        with mock.patch.object(addon, "REFUSED_CLIENTS", ()), \
                self.assertRaises(SystemExit) as caught:
            addon._assert_guard_configured()
        message = str(caught.exception)
        self.assertIn("EGRESS_REFUSED_CLIENTS is empty", message)
        self.assertIn(addon.REFUSED_CLIENTS_DEFAULT, message)


class LifelinePortConfigTests(unittest.TestCase):
    """The port gate runs before ``_is_lifeline``, so an ``EGRESS_CONNECT_PORTS``
    without 443 cuts the lifeline while it is on; ``load()`` must refuse to start
    before opening the audit file or writing the ``startup`` row."""

    def test_startup_ok_with_default_connect_ports_and_with_extra_ports(self):
        addon._assert_lifeline_port()
        with mock.patch.object(addon, "ALLOWED_CONNECT_PORTS", frozenset({443, 8443})):
            addon._assert_lifeline_port()

    def test_startup_fails_closed_when_connect_ports_exclude_443(self):
        for ports, held in ((frozenset({8443}), "holds [8443]"),
                            (frozenset(), "is empty")):
            with self.subTest(ports=ports):
                with mock.patch.object(addon, "ALLOWED_CONNECT_PORTS", ports), \
                        self.assertRaises(SystemExit) as caught:
                    addon._assert_lifeline_port()
                self.assertEqual(
                    str(caught.exception),
                    f"EGRESS_CONNECT_PORTS {held} and does not include 443, which the "
                    "permanent lifeline requires (the list replaces the default rather "
                    "than adding to it). Refusing to start (fail closed). Add 443 to "
                    "EGRESS_CONNECT_PORTS, or empty EGRESS_LIFELINE_CIDRS to run "
                    "without the lifeline.")

    def test_startup_ok_without_443_when_lifeline_is_off(self):
        for setting in ("LIFELINE_CIDRS", "PERMANENT_HOSTS"):
            for ports in (frozenset({8443}), frozenset()):
                with self.subTest(setting=setting, ports=ports), \
                        mock.patch.object(addon, setting, ()), \
                        mock.patch.object(addon, "ALLOWED_CONNECT_PORTS", ports):
                    addon._assert_lifeline_port()

    def test_load_refuses_before_opening_audit_file_or_writing_startup_row(self):
        setup_audit = mock.Mock(return_value=None)
        audit = mock.Mock()
        with mock.patch.object(addon, "_assert_guard_configured"), \
                mock.patch.object(addon, "METADATA_CHECK", False), \
                mock.patch.object(addon, "ALLOWED_CONNECT_PORTS", frozenset({8443})), \
                mock.patch.object(addon, "_setup_audit_file", setup_audit), \
                mock.patch.object(addon, "_audit", audit), \
                self.assertRaises(SystemExit) as caught:
            addon.load(None)
        self.assertRegex(str(caught.exception), r"\b443\b")
        self.assertIn("EGRESS_CONNECT_PORTS", str(caught.exception))
        self.assertIn("EGRESS_LIFELINE_CIDRS", str(caught.exception))
        setup_audit.assert_not_called()
        audit.assert_not_called()


class MetadataProbeTests(unittest.TestCase):
    """The cloud sanity check warns IFF the metadata service is actually reachable from
    the proxy. It is a heads-up, not a control (the relay guard blocks metadata
    regardless); this pins the warn/quiet branch so the signal cannot silently invert."""

    def _run(self, connect):
        log = mock.Mock()
        with mock.patch.object(addon.socket, "create_connection", connect), \
                mock.patch.object(addon, "logger", log):
            addon._probe_metadata_reachable()
        return log

    def test_warns_when_metadata_is_reachable(self):
        log = self._run(mock.Mock(return_value=mock.Mock()))  # connect succeeds
        self.assertTrue(log.warning.called)
        self.assertFalse(log.info.called)

    def test_quiet_when_metadata_is_unreachable(self):
        log = self._run(mock.Mock(side_effect=OSError("no route")))  # both ports fail
        self.assertFalse(log.warning.called)
        self.assertTrue(log.info.called)


class AuditFileRotationTests(unittest.TestCase):
    """The local audit file is size-rotated so it cannot grow without bound on a
    long-lived volume. Pin that _setup_audit_file installs a RotatingFileHandler with
    the configured cap and backup count — a plain FileHandler here would silently
    reintroduce the unbounded growth this closes. (What makes the rename LOSSLESS is
    the control plane's ingest, tested in test_control_plane_ingest.py.)"""

    def test_installs_a_rotating_handler_with_the_configured_caps(self):
        with mock.patch.object(addon.os, "makedirs"), \
                mock.patch.object(addon.audit_logger, "addHandler") as audit_add, \
                mock.patch.object(addon.logger, "addHandler") as log_add, \
                mock.patch.multiple(addon, AUDIT_MAX_BYTES=4096, AUDIT_BACKUPS=3), \
                mock.patch.object(addon, "_LoudFileHandler") as rfh:
            addon._setup_audit_file()
        self.assertTrue(rfh.called)
        audit_add.assert_called_once_with(rfh.return_value)
        log_add.assert_not_called()
        self.assertTrue(issubclass(addon._LoudFileHandler,
                                   logging.handlers.RotatingFileHandler))
        _, kwargs = rfh.call_args
        self.assertEqual(kwargs["maxBytes"], 4096)
        self.assertEqual(kwargs["backupCount"], 3)

    def test_audit_file_failure_is_not_fatal(self):
        # A filesystem error at startup warns and falls back to stdout, never raises:
        # the proxy keeps serving, and the warning says what the central record loses.
        log = mock.Mock()
        with mock.patch.object(addon.os, "makedirs",
                               side_effect=OSError("read-only fs")), \
                mock.patch.object(addon, "logger", log):
            addon._setup_audit_file()
        self.assertTrue(log.warning.called)


class StartupAuditFieldTests(unittest.TestCase):
    """``load()``'s ``startup`` row names ``AUDIT_PATH`` only when the file sink
    attached; when ``_setup_audit_file`` fails, it says so with the error. It also
    carries the numeric settings and the refused clients in effect."""

    def test_startup_reports_the_refused_clients_in_effect(self):
        audit = mock.Mock()
        with mock.patch.object(addon, "_assert_guard_configured"), \
                mock.patch.object(addon, "METADATA_CHECK", False), \
                mock.patch.object(addon, "_setup_audit_file", return_value=None), \
                mock.patch.object(addon, "_audit", audit), \
                mock.patch.object(addon, "REFUSED_CLIENTS",
                                  addon._parse_cidrs("DOCKADE_UNSET", "10.9.0.4/32")):
            addon.load(None)
        audit.assert_called_once()
        self.assertEqual(audit.call_args.kwargs["refused_clients"], ["10.9.0.4/32"])

    def test_startup_reports_the_numeric_settings_in_effect(self):
        # Non-defaults, so a field written from a literal default fails. The ports
        # iterate unsorted, so the row's order is the sort's.
        audit = mock.Mock()
        with mock.patch.object(addon, "_assert_guard_configured"), \
                mock.patch.object(addon, "METADATA_CHECK", False), \
                mock.patch.object(addon, "_setup_audit_file", return_value=None), \
                mock.patch.object(addon, "_audit", audit), \
                mock.patch.multiple(addon, CONTROL_TIMEOUT=45.5,
                                    ALLOWED_CONNECT_PORTS=(8443, 443),
                                    ALLOWED_HTTP_PORTS=(8080, 80),
                                    AUDIT_MAX_BYTES=4096, AUDIT_BACKUPS=3):
            addon.load(None)
        audit.assert_called_once()
        args, kwargs = audit.call_args
        self.assertEqual(args, ("startup",))
        self.assertEqual(
            {k: kwargs.get(k) for k in ("control_timeout", "connect_ports", "http_ports",
                                        "audit_max_bytes", "audit_backups")},
            {"control_timeout": 45.5, "connect_ports": [443, 8443],
             "http_ports": [80, 8080], "audit_max_bytes": 4096, "audit_backups": 3})

    def test_startup_reports_unavailable_with_error_when_audit_file_fails(self):
        audit = mock.Mock()
        with mock.patch.object(addon, "_assert_guard_configured"), \
                mock.patch.object(addon, "_probe_metadata_reachable"), \
                mock.patch.object(addon, "METADATA_CHECK", False), \
                mock.patch.object(addon, "logger", mock.Mock()), \
                mock.patch.object(addon, "_audit", audit), \
                mock.patch.object(addon.os, "makedirs",
                                  side_effect=OSError("read-only fs")):
            addon.load(None)
        audit.assert_called_once()
        args, kwargs = audit.call_args
        self.assertEqual(args, ("startup",))
        self.assertEqual(kwargs["audit"], "unavailable (read-only fs)")

    def test_startup_reports_error_type_when_oserror_has_no_message(self):
        audit = mock.Mock()
        with mock.patch.object(addon, "_assert_guard_configured"), \
                mock.patch.object(addon, "_probe_metadata_reachable"), \
                mock.patch.object(addon, "METADATA_CHECK", False), \
                mock.patch.object(addon, "logger", mock.Mock()), \
                mock.patch.object(addon, "_audit", audit), \
                mock.patch.object(addon.os, "makedirs", side_effect=OSError()):
            addon.load(None)
        audit.assert_called_once()
        args, kwargs = audit.call_args
        self.assertEqual(args, ("startup",))
        self.assertEqual(kwargs["audit"], "unavailable (OSError)")

    def test_startup_reports_path_when_audit_file_attaches(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_path = str(Path(tmpdir) / "audit.jsonl")
            audit = mock.Mock()
            before = set(addon.audit_logger.handlers)
            try:
                with mock.patch.object(addon, "_assert_guard_configured"), \
                        mock.patch.object(addon, "_probe_metadata_reachable"), \
                        mock.patch.object(addon, "METADATA_CHECK", False), \
                        mock.patch.object(addon, "AUDIT_PATH", audit_path), \
                        mock.patch.object(addon, "_audit", audit):
                    addon.load(None)
            finally:
                for handler in list(addon.audit_logger.handlers):
                    if handler not in before:
                        addon.audit_logger.removeHandler(handler)
                        handler.close()
        audit.assert_called_once()
        args, kwargs = audit.call_args
        self.assertEqual(args, ("startup",))
        self.assertEqual(kwargs["audit"], audit_path)


class AuditFileHoldsOnlyJsonTests(unittest.TestCase):
    """``audit.jsonl`` receives only ``_audit``'s JSON lines; plain-text warnings and
    info stay on ``egress`` (stdout only), while ``egress.audit`` still propagates to
    root so stdout carries every audit line too."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.audit_path = Path(self.tmpdir.name) / "audit.jsonl"

        prev_level = addon.logger.level
        addon.logger.setLevel(logging.INFO)
        self.addCleanup(addon.logger.setLevel, prev_level)

        before = set(addon.audit_logger.handlers)
        with mock.patch.object(addon, "AUDIT_PATH", str(self.audit_path)):
            addon._setup_audit_file()
        added = [h for h in addon.audit_logger.handlers if h not in before]
        self.assertEqual(len(added), 1)
        self.handler = added[0]
        self.addCleanup(self._remove_handler, self.handler)

    def _remove_handler(self, handler: logging.Handler) -> None:
        addon.audit_logger.removeHandler(handler)
        handler.close()

    def test_plain_text_warnings_and_info_stay_out_of_audit_file(self):
        @addon._fail_closed("http", lambda _obj: None)
        def _failing_hook(_obj):
            raise RuntimeError("boom")

        flow = SimpleNamespace(
            request=SimpleNamespace(
                pretty_host="boom.example",
                host="boom.example",
                port=80,
                method="GET",
                pretty_url="http://boom.example/",
            ),
            client_conn=SimpleNamespace(peername=("172.30.0.130", 5000)),
        )

        with contextlib.redirect_stderr(io.StringIO()):
            with mock.patch.object(addon.socket, "create_connection",
                                   return_value=mock.Mock()):
                addon._probe_metadata_reachable()
            with mock.patch.object(addon.socket, "create_connection",
                                   side_effect=OSError("no route")):
                addon._probe_metadata_reachable()
            with mock.patch.object(addon.socket, "getaddrinfo",
                                   side_effect=OSError("no dns")):
                addon._forbidden_resolved("example.com")
            _failing_hook(flow)
            addon._audit("allow", stage="connect", host="example.com", central=False)

        raw = self.audit_path.read_text(encoding="utf-8")
        lines = raw.splitlines()
        # Non-empty check prevents vacuous pass if egress is left at CRITICAL.
        self.assertTrue(lines)
        rows = [json.loads(line) for line in lines]
        for row in rows:
            self.assertIsInstance(row, dict)
        self.assertEqual(len(rows), 2)
        self.assertTrue(any(
            row.get("decision") == "deny"
            and row.get("stage") == "http"
            and row.get("host") == "boom.example"
            and "addon error, fail-closed" in row.get("reason", "")
            for row in rows
        ))
        self.assertTrue(any(
            row.get("decision") == "allow"
            and row.get("host") == "example.com"
            for row in rows
        ))
        for text in ("cloud sanity check", "relay-guard resolve check skipped",
                     "hook failed"):
            self.assertNotIn(text, raw)

    def test_audit_records_propagate_to_root(self):
        self.assertTrue(addon.audit_logger.propagate)
        self.assertEqual(addon.audit_logger.level, logging.NOTSET)
        with self.assertLogs(logging.getLogger(), level=logging.INFO) as captured:
            addon._audit("allow", stage="connect", host="prop.example", central=False)
        self.assertEqual(len(captured.records), 1)
        self.assertEqual(captured.records[0].name, "egress.audit")
        row = json.loads(captured.records[0].getMessage())
        self.assertEqual(row["decision"], "allow")
        self.assertEqual(row["host"], "prop.example")


class LoudAuditFileTests(unittest.TestCase):
    """A write the audit file could not take is announced on stdout (see
    ``_LoudFileHandler``). Driven through the real ``emit``, with a stream that fails
    the way a full volume does; a raise out of ``emit`` would error the test."""

    class _FullDisk(io.StringIO):
        def write(self, _):
            raise OSError(28, "No space left on device")

    def setUp(self):
        fd, self.path = tempfile.mkstemp(prefix="egress-audit-test-")
        os.close(fd)
        self.handler = addon._LoudFileHandler(self.path, maxBytes=0, backupCount=0)
        self.addCleanup(os.remove, self.path)
        self.addCleanup(self.handler.close)

    def _emit_into_a_full_disk(self) -> str:
        self.handler.stream.close()
        self.handler.stream = self._FullDisk()
        record = logging.LogRecord("egress.audit", logging.INFO, __file__, 1,
                                   '{"decision": "deny"}', None, None)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            self.handler.emit(record)
        return out.getvalue()

    def test_a_failed_write_is_announced_with_the_path_and_the_error(self):
        out = self._emit_into_a_full_disk()
        self.assertIn("AUDIT FAILED", out)
        self.assertIn(addon.AUDIT_PATH, out)
        self.assertIn("No space left on device", out)


if __name__ == "__main__":
    unittest.main()
