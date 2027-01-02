# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the decision functions in ``sandbox-lib.sh``, run under bash.

``tests/test_sandbox_wiring.py`` text-parses the launchers, and says why: they arm a
firewall and start containers, so running them is what ``make check-boundary`` does on
a host. That reasoning is about the *scripts*. It does not reach the handful of
functions in ``sandbox-lib.sh`` that only decide — they take arguments, ask ``docker``
a question, and either return or refuse. Nothing is armed and nothing is launched, so
the decision can be exercised directly with a stub on ``PATH``, and a stub is the only
way to reach the branch that matters: the answer depends on the *state of the host's
networks*, which no amount of reading the source can vary.

Why that is worth the machinery. ``sc_ensure_network`` is where a no-fallback tier's
"nothing outside except through the data plane" stops being a claim and becomes a
check, and both of its failure modes are silent — adopting a network that should have
been refused launches a sandbox that looks correct and has an egress route, and a
refusal that fires when it should not simply means the launcher never runs. Reading
the function tells you which branch was written; only running it tells you which
branch a given host takes.

The stub records every ``docker`` invocation, so "it refused" is asserted together with
"it created nothing" — the halves are separable, and a refusal that has already created
the bridge would be the worse bug.

``sc_governed_egress`` earns the same machinery for the mode gate: whether the tool
gateway is even looked up depends on whether a proxy answers on the network, so only
running it in each host state shows that standalone mode never inspects the gateway.

``sc_refuse_dual_homed`` earns it because what it refuses is the host's state too:
which containers sit on both the sandbox network and mcp-net. ``DualHomedTests`` runs
it alone; ``LauncherDualHomedTests`` runs every launcher through to ``docker run`` on a
clean stack, and to the refusal, with nothing run, with an offender.

``sc_alloc_container_name`` earns it because its answer depends on how much ``docker
ps`` has left to write when a match is found, which only a listing longer than a pipe
holds can show.

``LauncherProxyEnvTests`` runs ``run-claude-sandbox.sh`` through to ``docker run``,
with every ``docker`` call answered by the stub, to show the function's output
reaches the container, its Tools line says what Claude's tool surface is, and
governed mode keeps ``--dns`` while dropping ``UPSTREAM_DNS`` and its banner line.
``UpstreamDnsTests`` runs ``sc_upstream_dns`` against fixture resolver files.
``ClaudePluginLauncherWiringTests`` runs the launchers with legacy and new
``~/.config/dockade/claude/{plugins,marketplaces}`` layouts through ``_launch``
to verify early refusal, ``--build-only`` bypass, ``/marketplaces:ro`` wiring, and
overlay exclusion. ``LauncherGitIdentityTests`` runs every launcher to show whose git
identity reaches the container. ``AntigravityLauncherTests`` runs
``run-antigravity-sandbox.sh`` the same way, and also to the refusals of a tier with no
standalone fallback. Two other classes run the launchers themselves, but only as far as a refusal:
``LauncherCdpathTests``, the workspace guard's, and ``LauncherMountNameTests``,
``sc_workspace_mount``'s (including a ``:`` in a parent directory). Before them the
launchers run at most ``sc_jdk_variant``
and ``sc_clamp_cpus`` (``nproc``), a ``docker`` stub that fails every call comes first
on ``PATH``, and its log is asserted empty, so a check that stopped refusing, or came
after a ``docker`` call, would show as a failure rather than as a launch.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from typing import ClassVar, NamedTuple
from unittest import mock

from test_launcher_run_flags import _options, launchers
from test_topology import _top

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "sandbox-lib.sh"

_BASH = shutil.which("bash")
_GIT = shutil.which("git")
# Missing bash SKIPS on a dev machine and FAILS under DOCKADE_REQUIRE_TOOLS, which CI
# sets — the same bargain tests/test_control_plane_ui_js.py strikes for node.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

# A `docker` that answers from the environment instead of from the host, and logs what
# it was asked. Deliberately NOT `set -u`: it is standing in for a real binary, which
# tolerates being called with any argv, and a stub that dies on an unexpected call
# would report the launcher's bug as its own.
_DOCKER_STUB = r"""#!/bin/bash
printf '%s\n' "$*" >> "$STUB_LOG"
if [ "$1 $2" = "network inspect" ]; then
    [ "$STUB_NET_EXISTS" = "true" ] || exit 1
    for arg in "$@"; do
        if [ "$arg" = "{{.Internal}}" ]; then
            printf '%s\n' "$STUB_NET_INTERNAL"
            exit 0
        fi
    done
    printf '[]\n'
    exit 0
fi
exit 0
"""

# `set -euo pipefail` is what each launcher sets before sourcing the library, and it is
# load-bearing for this function: under `set -e` a bare `[[ cond ]] && return 0` that
# takes the false branch fails the whole list and kills the launcher outright. Running
# the tests under anything laxer would pass while the real thing exits 1.
_HARNESS = 'set -euo pipefail; source "$1"; sc_ensure_network "$2" "$3"'


class _Run(NamedTuple):
    status: int
    stderr: str
    docker_calls: list[str]


def _ensure_network(*, exists: bool, internal: bool, allow_fallback: bool) -> _Run:
    """Run ``sc_ensure_network`` against a host whose networks are what we say."""
    with tempfile.TemporaryDirectory() as tmp:
        stub = Path(tmp) / "docker"
        stub.write_text(_DOCKER_STUB)
        stub.chmod(0o755)
        log = Path(tmp) / "calls.log"
        log.touch()

        env = dict(os.environ)
        env.update(
            PATH=f"{tmp}{os.pathsep}{env['PATH']}",
            STUB_LOG=str(log),
            STUB_NET_EXISTS="true" if exists else "false",
            STUB_NET_INTERNAL="true" if internal else "false",
        )
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _HARNESS, "sc_ensure_network", str(LIB), "sandbox-net",
             "true" if allow_fallback else "false"],
            capture_output=True, text=True, env=env, timeout=60)
        return _Run(proc.returncode, proc.stderr, log.read_text().splitlines())


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class EnsureNetworkTests(unittest.TestCase):
    """What a tier with no fallback accepts, and what Claude's tier, with the
    fallback, is still allowed to do."""

    def test_a_non_internal_network_is_refused_for_a_tier_with_no_fallback(self):
        # The finding this exists for. A Claude standalone run leaves `sandbox-net`
        # behind as a plain bridge with real egress; it is indistinguishable by name
        # from the compose-owned internal one, so a launch without the fallback that
        # checked only existence would adopt it and quietly gain the egress its design
        # forbids.
        run = _ensure_network(exists=True, internal=False, allow_fallback=False)
        self.assertNotEqual(run.status, 0, f"adopted a non-internal network\n{run.stderr}")
        self.assertIn("NOT internal", run.stderr)

    def test_the_refusal_says_how_to_recover(self):
        # The state is invisible from the error the human would otherwise get (none —
        # the launcher would succeed), so the message carries the remedy.
        run = _ensure_network(exists=True, internal=False, allow_fallback=False)
        self.assertIn("docker network rm sandbox-net", run.stderr)

    def test_an_internal_network_is_accepted_for_a_tier_with_no_fallback(self):
        run = _ensure_network(exists=True, internal=True, allow_fallback=False)
        self.assertEqual(run.status, 0, run.stderr)

    def test_a_missing_network_is_still_refused_for_a_tier_with_no_fallback(self):
        # The original refusal, kept under test because the internal check was added
        # ahead of it and an early `return 0` would swallow this case.
        run = _ensure_network(exists=False, internal=False, allow_fallback=False)
        self.assertNotEqual(run.status, 0)
        self.assertIn("not found", run.stderr)

    def test_no_tier_without_fallback_ever_creates_a_network(self):
        # Both refusals, asserted on the side effect rather than on the exit code:
        # refusing after creating the bridge would leave the next launch to adopt it.
        for exists, internal in ((False, False), (True, False)):
            with self.subTest(exists=exists):
                run = _ensure_network(
                    exists=exists, internal=internal, allow_fallback=False)
                self.assertFalse(
                    [c for c in run.docker_calls if c.startswith("network create")],
                    "refused, but created the network anyway")

    def test_the_fallback_still_creates_the_bridge_when_there_is_none(self):
        # The standalone mode the fallback exists for: degraded, direct, firewall-only
        # egress is a supported configuration of Claude's tier and must keep working.
        run = _ensure_network(exists=False, internal=False, allow_fallback=True)
        self.assertEqual(run.status, 0, run.stderr)
        self.assertIn("network create sandbox-net", run.docker_calls)

    def test_the_fallback_accepts_a_non_internal_network_it_left_behind(self):
        # The same leftover bridge a tier with no fallback refuses is Claude's tier
        # reattaching to its own standalone mode. The check is asymmetric on purpose,
        # so assert the half that would be easy to over-tighten.
        run = _ensure_network(exists=True, internal=False, allow_fallback=True)
        self.assertEqual(run.status, 0, run.stderr)
        self.assertFalse(
            [c for c in run.docker_calls if c.startswith("network create")])

    def test_the_fallback_accepts_the_compose_owned_internal_network(self):
        run = _ensure_network(exists=True, internal=True, allow_fallback=True)
        self.assertEqual(run.status, 0, run.stderr)


# Answers what sc_governed_egress asks, for the one network named STUB_NET and no
# other: a container's address on it (from STUB_IP_<name>, `-` mapped to `_`; unset
# means not on it), its health, and the network's Internal flag. A `ps` filtered to
# mcp-net answers STUB_PS_MCP, the containers on it as `name net,net` lines, or fails
# when STUB_PS_FAIL is set. Overlay calls (`image inspect`, `build`, `create`, `cp`,
# `rm`, `tag`, `rmi`) answer from STUB_BASE_ID / STUB_OVERLAY_* / STUB_BIN_TAR when
# set. Everything else (`run`) succeeds silently, which is what a whole launch needs;
# `run` also writes its argv one per line to STUB_RUN_ARGV when that is set. Logs like
# _DOCKER_STUB, and not `set -u` for its reason.
_EGRESS_STUB = r"""#!/bin/bash
printf '%s\n' "$*" >> "$STUB_LOG"
if [ "$1 $2" = "network inspect" ]; then
    [ "$3" = "$STUB_NET" ] || exit 1
    for arg in "$@"; do
        if [ "$arg" = "{{.Internal}}" ]; then
            printf '%s\n' "$STUB_NET_INTERNAL"
            exit 0
        fi
    done
    printf '[]\n'
    exit 0
fi
if [ "$1 $2" = "image inspect" ]; then
    fmt=""
    prev=""
    for arg in "$@"; do
        if [ "$prev" = "-f" ] || [ "$prev" = "--format" ]; then
            fmt="$arg"
            break
        fi
        prev="$arg"
    done
    case "$fmt" in
        *dockade.overlay.context*)
            [ -n "$STUB_OVERLAY_CONTEXT" ] || exit 1
            printf '%s\0%s\0%s\0%s\0\n' "$STUB_OVERLAY_CONTEXT" "$STUB_OVERLAY_BASE" "$STUB_OVERLAY_GUARD" "$STUB_OVERLAY_MANIFEST"
            exit 0
            ;;
        *RootFS*Layers*)
            ref="${*: -1}"
            printf '%s\n["sha256:l1"]\n["/usr/local/bin/entrypoint.sh"]\n""\nnull\n"PATH=/usr/local/bin"\n' "$ref"
            exit 0
            ;;
        "{{.Id}}")
            printf '%s\n' "${STUB_BASE_ID:-sha256:base}"
            exit 0
            ;;
    esac
    exit 0
fi
if [ "$1" = "build" ]; then
    prev=""
    for arg in "$@"; do
        if [ "$prev" = "--iidfile" ]; then
            printf '%s\n' "${STUB_BUILT_ID:-sha256:built}" > "$arg"
            break
        fi
        prev="$arg"
    done
    if [ "${*: -1}" = "-" ]; then
        cat >/dev/null
    fi
    exit 0
fi
if [ "$1" = "create" ]; then
    printf 'cid-%s\n' "${2:-img}"
    exit 0
fi
if [ "$1" = "cp" ]; then
    [ -z "$STUB_BIN_TAR" ] || cat "$STUB_BIN_TAR"
    exit 0
fi
if [ "$1" = "inspect" ]; then
    name="${*: -1}"
    case "$3" in
        *"Networks \"$STUB_NET\""*)
            var="STUB_IP_${name//-/_}"
            printf '%s' "${!var}"
            ;;
        *Health*)
            if [ "$name" = "$STUB_UNHEALTHY" ]; then printf 'unhealthy\n'; else printf 'healthy\n'; fi
            ;;
    esac
fi
if [ "$1" = "ps" ]; then
    for arg in "$@"; do
        if [ "$arg" = "network=mcp-net" ]; then
            [ -z "$STUB_PS_FAIL" ] || exit 1
            printf '%s' "$STUB_PS_MCP"
            exit 0
        fi
    done
fi
if [ "$1" = "run" ] && [ -n "$STUB_RUN_ARGV" ]; then
    printf '%s\n' "$@" > "$STUB_RUN_ARGV"
fi
exit 0
"""

_EGRESS_HARNESS = (
    'set -euo pipefail; source "$1"; shift; sc_governed_egress "$@"; '
    'for a in ${SC_PROXY_ENV_ARGS[@]+"${SC_PROXY_ENV_ARGS[@]}"}; do '
    'printf "ARG %s\\n" "$a"; done; '
    'printf "EGRESS %s\\nTOOLS %s\\nNOGW %s\\n" '
    '"$SC_EGRESS_DESC" "$SC_TOOLS_DESC" "${SC_NO_GATEWAY:-}"')


class _EgressRun(NamedTuple):
    status: int
    stdout: str
    stderr: str
    docker_calls: list[str]

    def env(self) -> dict[str, str]:
        """The ``-e NAME=value`` pairs SC_PROXY_ENV_ARGS carries."""
        args = [line[4:] for line in self.stdout.splitlines() if line.startswith("ARG ")]
        flags, pairs = args[0::2], args[1::2]
        if set(flags) - {"-e"}:
            raise AssertionError(f"not a list of -e pairs: {args}")
        return dict(a.split("=", 1) for a in pairs)

    def line(self, key: str) -> str:
        # `NOGW ` with an empty value still carries its trailing space.
        return next(ln[len(key) + 1:] for ln in self.stdout.splitlines()
                    if ln.startswith(key + " "))

    def inspected(self, name: str) -> bool:
        return any(c.startswith("inspect ") and c.endswith(" " + name)
                   for c in self.docker_calls)

    def health_checked(self, name: str) -> bool:
        return any("State.Health" in c and c.endswith(" " + name)
                   for c in self.docker_calls)


# Not `sandbox-net`: the stub answers for this network only, so a function that
# ignored its argument and asked about `sandbox-net` would find nothing on it.
_NET = "widgets-net"


def _governed_egress(*, ips: dict[str, str], internal: bool,
                     overrides: dict[str, str] | None = None,
                     hosts: tuple[str, ...] = (),
                     args: tuple[str, ...] | None = None) -> _EgressRun:
    """Run ``sc_governed_egress`` on _NET with these containers on it, naming
    ``hosts`` as the tier's model hosts (or raw ``args`` to pass flags too)."""
    with tempfile.TemporaryDirectory() as tmp:
        stub = Path(tmp) / "docker"
        stub.write_text(_EGRESS_STUB)
        stub.chmod(0o755)
        # sc_wait_healthy polls every 2 s; a health wait that runs out would take 3 min.
        nap = Path(tmp) / "sleep"
        nap.write_text("#!/bin/sh\nexit 0\n")
        nap.chmod(0o755)
        log = Path(tmp) / "calls.log"
        log.touch()

        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("EGRESS_PROXY_", "TOOL_GATEWAY_", "GIT_SERVICE_", "STUB_"))}
        env.update(
            PATH=f"{tmp}{os.pathsep}{env['PATH']}",
            STUB_LOG=str(log),
            STUB_NET=_NET,
            STUB_NET_INTERNAL="true" if internal else "false",
        )
        env.update({f"STUB_IP_{name.replace('-', '_')}": ip for name, ip in ips.items()})
        env.update(overrides or {})
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _EGRESS_HARNESS, "sc_governed_egress", str(LIB), _NET,
             *(hosts if args is None else args)],
            capture_output=True, text=True, env=env, timeout=60)
        return _EgressRun(proc.returncode, proc.stdout, proc.stderr,
                          log.read_text().splitlines())


_PROXY, _GATEWAY, _GIT_SERVICE = "172.30.0.2", "172.30.0.5", "172.30.0.7"


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class GovernedEgressTests(unittest.TestCase):
    """The four host states a governed tier can launch into, and the mode gate."""

    def test_proxy_and_gateway_both_reach_the_container(self):
        run = _governed_egress(
            ips={"egress-proxy": _PROXY, "tool-gateway": _GATEWAY}, internal=True)
        self.assertEqual(run.status, 0, run.stderr)
        env = run.env()
        url = "http://egress-proxy:8080"
        no_proxy = f"localhost,127.0.0.1,::1,egress-proxy,tool-gateway,{_GATEWAY}"
        for var in ("HTTPS_PROXY", "HTTP_PROXY"):
            with self.subTest(variable=var):
                self.assertEqual(env[var], url)
                self.assertEqual(env[var.lower()], url)
        self.assertEqual(env["NO_PROXY"], no_proxy)
        self.assertEqual(env["no_proxy"], no_proxy)
        # Node's fetch and http/https agents read the proxy variables only with it.
        self.assertEqual(env["NODE_USE_ENV_PROXY"], "1")
        self.assertEqual(env["EGRESS_PROXY_IP"], _PROXY)
        self.assertEqual(env["EGRESS_PROXY_PORT"], "8080")
        self.assertEqual(env["TOOL_GATEWAY_IP"], _GATEWAY)
        self.assertEqual(env["TOOL_GATEWAY_PORT"], "8100")
        self.assertTrue(run.health_checked("egress-proxy"))
        self.assertTrue(run.health_checked("tool-gateway"))
        self.assertEqual(run.line("EGRESS"), f"governed via egress-proxy ({_PROXY}:8080)")
        self.assertEqual(run.line("TOOLS"), f"governed via tool-gateway ({_GATEWAY}:8100)")
        self.assertEqual(run.line("NOGW"), "")

    def test_a_proxy_with_no_gateway_launches_and_says_there_is_none(self):
        # What that means for the tool surface is the launcher's to say, as it depends
        # on how the tier's CLI loads MCP servers: LauncherProxyEnvTests holds Claude's.
        run = _governed_egress(ips={"egress-proxy": _PROXY}, internal=True)
        self.assertEqual(run.status, 0, run.stderr)
        env = run.env()
        self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1,::1,egress-proxy")
        self.assertEqual(env["no_proxy"], env["NO_PROXY"])
        self.assertEqual(env["NODE_USE_ENV_PROXY"], "1")
        self.assertNotIn("TOOL_GATEWAY_IP", env)
        self.assertNotIn("TOOL_GATEWAY_PORT", env)
        self.assertFalse(run.health_checked("tool-gateway"))
        self.assertEqual(run.line("TOOLS"), f"NONE (no tool-gateway on {_NET})")
        self.assertEqual(run.line("NOGW"), "true")

    def test_no_proxy_on_an_internal_network_refuses_with_guidance(self):
        # An internal network with no proxy has no route at all; launching would give
        # a sandbox that reaches nothing.
        run = _governed_egress(ips={"tool-gateway": _GATEWAY}, internal=True)
        self.assertEqual(run.status, 1)
        self.assertIn(f"'{_NET}' is internal but no egress proxy is running", run.stderr)
        self.assertIn(f'make -C "{ROOT}" up', run.stderr)
        self.assertFalse(run.inspected("tool-gateway"))

    def test_no_proxy_on_a_plain_bridge_is_standalone_with_no_tool_path(self):
        # The mode gate: a gateway on the network is still never looked up, because
        # standalone mode has no audited egress and the gateway brokers credentials.
        # A stale SC_PROXY_ENV_ARGS or SC_NO_GATEWAY from the environment must not
        # survive into the launch either: the function resets both before deciding.
        run = _governed_egress(
            ips={"tool-gateway": _GATEWAY}, internal=False,
            overrides={"SC_PROXY_ENV_ARGS": "HTTPS_PROXY=http://stale:1",
                       "SC_NO_GATEWAY": "true"})
        self.assertEqual(run.status, 0, run.stderr)
        self.assertEqual(
            [ln for ln in run.stdout.splitlines() if ln.startswith("ARG ")], [])
        self.assertFalse(run.inspected("tool-gateway"))
        self.assertEqual(
            run.line("EGRESS"),
            f"DIRECT (no egress proxy on {_NET}; firewall only, no audit)")
        self.assertEqual(run.line("TOOLS"), "NONE (standalone mode has no governed tool path)")
        self.assertEqual(run.line("NOGW"), "")

    def test_model_hosts_reach_the_container_as_one_space_joined_variable(self):
        ips = {"egress-proxy": _PROXY, "tool-gateway": _GATEWAY}
        run = _governed_egress(ips=ips, internal=True,
                               hosts=("api.widgets.example", "auth.widgets.example"))
        self.assertEqual(run.status, 0, run.stderr)
        args = [ln[4:] for ln in run.stdout.splitlines() if ln.startswith("ARG ")]
        self.assertEqual([a for a in args if a.startswith("SANDBOX_MODEL_HOSTS=")],
                         ["SANDBOX_MODEL_HOSTS=api.widgets.example auth.widgets.example"])
        # Everything else is what a launch naming no hosts gets.
        bare = _governed_egress(ips=ips, internal=True)
        self.assertNotIn("SANDBOX_MODEL_HOSTS", bare.env())
        with_hosts = run.env()
        del with_hosts["SANDBOX_MODEL_HOSTS"]
        self.assertEqual(with_hosts, bare.env())
        self.assertEqual(run.docker_calls, bare.docker_calls)

    def test_standalone_mode_passes_no_model_hosts(self):
        # No proxy to probe them through, so nothing to hand boundary-check.sh.
        run = _governed_egress(ips={}, internal=False, hosts=("api.widgets.example",))
        self.assertEqual(run.status, 0, run.stderr)
        self.assertEqual(
            [ln for ln in run.stdout.splitlines() if ln.startswith("ARG ")], [])

    def test_a_model_host_that_is_not_a_plain_dns_name_is_refused_before_docker(self):
        modes = {"governed": ({"egress-proxy": _PROXY}, True), "standalone": ({}, False)}
        for bad in ("https://api.widgets.example", "api.widgets.example:443",
                    "*.widgets.example", "192.0.2.10", "[2001:db8::1]",
                    "api.widgets.example/v1", "-api.widgets.example", "",
                    "localhost", "egress-proxy"):
            for mode, (ips, internal) in modes.items():
                with self.subTest(host=bad, mode=mode):
                    run = _governed_egress(ips=ips, internal=internal,
                                           hosts=("api.widgets.example", bad))
                    self.assertEqual(run.status, 1, run.stderr)
                    self.assertIn(f"model host '{bad}' is not a plain DNS name", run.stderr)
                    self.assertEqual(run.docker_calls, [])

    def test_no_proxy_flags_append_to_both_cases_with_case_insensitive_dedup(self):
        ips = {"egress-proxy": _PROXY, "tool-gateway": _GATEWAY,
               "git-service": _GIT_SERVICE}
        run = _governed_egress(
            ips=ips, internal=True,
            args=("--no-proxy", "sub.github.com", "--no-proxy", "github.com.example",
                  "--no-proxy", "github.com", "--no-proxy", "GitHub.com",
                  "api.widgets.example"))
        self.assertEqual(run.status, 0, run.stderr)
        raw = [ln[4:] for ln in run.stdout.splitlines() if ln.startswith("ARG ")]
        pairs = raw[1::2]
        no_proxy_args = [p for p in pairs if p.startswith("NO_PROXY=")]
        lower_args = [p for p in pairs if p.startswith("no_proxy=")]
        expected = (f"localhost,127.0.0.1,::1,egress-proxy,tool-gateway,{_GATEWAY},"
                    f"git-service,{_GIT_SERVICE},sub.github.com,github.com.example,github.com")
        self.assertEqual(no_proxy_args, [f"NO_PROXY={expected}"])
        self.assertEqual(lower_args, [f"no_proxy={expected}"])
        self.assertEqual(run.env()["SANDBOX_MODEL_HOSTS"], "api.widgets.example")
        # Accepting --no-proxy after a model host too keeps positional parsing simple.
        after = _governed_egress(
            ips=ips, internal=True,
            args=("api.widgets.example", "--no-proxy", "github.com"))
        self.assertEqual(after.status, 0, after.stderr)
        self.assertTrue(after.env()["NO_PROXY"].endswith(f",{_GIT_SERVICE},github.com"))
        self.assertEqual(after.env()["no_proxy"], after.env()["NO_PROXY"])
        self.assertEqual(after.env()["SANDBOX_MODEL_HOSTS"], "api.widgets.example")

    def test_standalone_mode_validates_no_proxy_and_emits_no_proxy_env(self):
        run = _governed_egress(
            ips={}, internal=False,
            args=("--no-proxy", "github.com", "api.widgets.example"))
        self.assertEqual(run.status, 0, run.stderr)
        self.assertEqual(
            [ln for ln in run.stdout.splitlines() if ln.startswith("ARG ")], [])

    def test_no_proxy_missing_value_is_refused_before_docker(self):
        modes = {"governed": ({"egress-proxy": _PROXY}, True), "standalone": ({}, False)}
        for mode, (ips, internal) in modes.items():
            with self.subTest(mode=mode):
                run = _governed_egress(ips=ips, internal=internal, args=("--no-proxy",))
                self.assertEqual(run.status, 1, run.stderr)
                self.assertIn("--no-proxy requires a host name", run.stderr)
                self.assertEqual(run.docker_calls, [])

    def test_malformed_no_proxy_host_is_refused_before_docker(self):
        modes = {"governed": ({"egress-proxy": _PROXY}, True), "standalone": ({}, False)}
        for bad in ("", "*", "*.github.com", "a.example,b.example",
                    "a.example b.example", ".github.com", "github.com.",
                    "localhost", "egress-proxy", "192.0.2.10", "[2001:db8::1]",
                    "https://github.com", "github.com:443", "github.com/org",
                    "-github.com", "--no-proxy"):
            for mode, (ips, internal) in modes.items():
                with self.subTest(host=bad, mode=mode):
                    run = _governed_egress(
                        ips=ips, internal=internal,
                        args=("--no-proxy", bad, "api.widgets.example"))
                    self.assertEqual(run.status, 1, run.stderr)
                    self.assertIn(f"--no-proxy host '{bad}' is not a plain DNS name",
                                  run.stderr)
                    self.assertEqual(run.docker_calls, [])
        # An all-numeric non-TLD label is still a valid DNS name (not an IP literal).
        ok = _governed_egress(
            ips={"egress-proxy": _PROXY}, internal=True,
            args=("--no-proxy", "123.github.com", "api.widgets.example"))
        self.assertEqual(ok.status, 0, ok.stderr)
        self.assertTrue(ok.env()["NO_PROXY"].endswith(",123.github.com"))

    def test_no_proxy_overlapping_a_model_host_is_refused_before_docker(self):
        modes = {"governed": ({"egress-proxy": _PROXY}, True), "standalone": ({}, False)}
        for np_bad, mh in (("api.widgets.example", "api.widgets.example"),
                           ("API.WIDGETS.EXAMPLE", "api.widgets.example"),
                           ("widgets.example", "api.widgets.example"),
                           ("WIDGETS.EXAMPLE", "api.widgets.example"),
                           ("api.widgets.example", "API.WIDGETS.EXAMPLE")):
            for mode, (ips, internal) in modes.items():
                with self.subTest(np_host=np_bad, model_host=mh, mode=mode):
                    run = _governed_egress(
                        ips=ips, internal=internal,
                        args=("--no-proxy", np_bad, mh))
                    self.assertEqual(run.status, 1, run.stderr)
                    self.assertIn(
                        f"--no-proxy host '{np_bad}' overlaps model host '{mh}'",
                        run.stderr)
                    self.assertEqual(run.docker_calls, [])
        # A subdomain of the model host and a non-dot-bounded suffix do not overlap it.
        for ok in ("sub.api.widgets.example", "gets.example"):
            with self.subTest(ok_host=ok):
                run = _governed_egress(
                    ips={"egress-proxy": _PROXY}, internal=True,
                    args=("--no-proxy", ok, "api.widgets.example"))
                self.assertEqual(run.status, 0, run.stderr)
                self.assertTrue(run.env()["NO_PROXY"].endswith(f",{ok}"))

    def test_a_git_service_found_is_waited_on_exempted_and_passed(self):
        run = _governed_egress(
            ips={"egress-proxy": _PROXY, "tool-gateway": _GATEWAY,
                 "git-service": _GIT_SERVICE}, internal=True)
        self.assertEqual(run.status, 0, run.stderr)
        env = run.env()
        no_proxy = (f"localhost,127.0.0.1,::1,egress-proxy,tool-gateway,{_GATEWAY},"
                    f"git-service,{_GIT_SERVICE}")
        self.assertEqual(env["NO_PROXY"], no_proxy)
        self.assertEqual(env["no_proxy"], no_proxy)
        self.assertEqual(env["GIT_SERVICE_IP"], _GIT_SERVICE)
        self.assertEqual(env["GIT_SERVICE_PORT"], "8120")
        self.assertTrue(run.health_checked("git-service"))
        # It changes nothing the launcher prints: the body asks for no banner line.
        self.assertEqual(run.line("TOOLS"), f"governed via tool-gateway ({_GATEWAY}:8100)")

    def test_a_git_service_with_no_gateway_is_still_passed(self):
        run = _governed_egress(ips={"egress-proxy": _PROXY, "git-service": _GIT_SERVICE},
                               internal=True)
        self.assertEqual(run.status, 0, run.stderr)
        env = run.env()
        self.assertEqual(env["NO_PROXY"],
                         f"localhost,127.0.0.1,::1,egress-proxy,git-service,{_GIT_SERVICE}")
        self.assertEqual(env["GIT_SERVICE_IP"], _GIT_SERVICE)
        self.assertEqual(run.line("NOGW"), "true")

    def test_no_git_service_passes_nothing_and_the_launch_goes_on(self):
        run = _governed_egress(ips={"egress-proxy": _PROXY, "tool-gateway": _GATEWAY},
                               internal=True)
        self.assertEqual(run.status, 0, run.stderr)
        env = run.env()
        self.assertNotIn("git-service", env["NO_PROXY"])
        self.assertNotIn("GIT_SERVICE_IP", env)
        self.assertNotIn("GIT_SERVICE_PORT", env)
        self.assertTrue(run.inspected("git-service"))
        self.assertFalse(run.health_checked("git-service"))

    def test_standalone_never_looks_up_the_git_service(self):
        run = _governed_egress(ips={"git-service": _GIT_SERVICE}, internal=False)
        self.assertEqual(run.status, 0, run.stderr)
        self.assertEqual(
            [ln for ln in run.stdout.splitlines() if ln.startswith("ARG ")], [])
        self.assertFalse(run.inspected("git-service"))

    def test_an_unhealthy_git_service_stops_the_launch(self):
        # As a sick gateway does: a broken stack shows at launch, not at the first fetch.
        run = _governed_egress(
            ips={"egress-proxy": _PROXY, "git-service": _GIT_SERVICE}, internal=True,
            overrides={"STUB_UNHEALTHY": "git-service", "STUB_NO_SLEEP": "1"})
        self.assertEqual(run.status, 1, run.stderr)
        self.assertIn("'git-service' is still 'unhealthy'", run.stderr)
        self.assertIn("github.com fetches", run.stderr)
        # The way out for working without it: a stopped service is not found.
        self.assertIn("docker stop git-service", run.stderr)

    def test_the_git_service_name_and_port_overrides_are_honoured(self):
        run = _governed_egress(
            ips={"egress-proxy": _PROXY, "gs2": _GIT_SERVICE}, internal=True,
            overrides={"GIT_SERVICE_NAME": "gs2", "GIT_SERVICE_PORT": "9120"})
        self.assertEqual(run.status, 0, run.stderr)
        env = run.env()
        self.assertEqual(env["NO_PROXY"],
                         f"localhost,127.0.0.1,::1,egress-proxy,gs2,{_GIT_SERVICE}")
        self.assertEqual(env["GIT_SERVICE_IP"], _GIT_SERVICE)
        self.assertEqual(env["GIT_SERVICE_PORT"], "9120")
        self.assertTrue(run.health_checked("gs2"))
        self.assertFalse(run.inspected("git-service"))

    def test_the_name_and_port_overrides_are_honoured(self):
        run = _governed_egress(
            ips={"ep2": _PROXY, "tg2": _GATEWAY}, internal=True,
            overrides={"EGRESS_PROXY_NAME": "ep2", "EGRESS_PROXY_PORT": "9090",
                       "TOOL_GATEWAY_NAME": "tg2", "TOOL_GATEWAY_PORT": "9100"})
        self.assertEqual(run.status, 0, run.stderr)
        env = run.env()
        self.assertEqual(env["HTTPS_PROXY"], "http://ep2:9090")
        self.assertEqual(env["NO_PROXY"], f"localhost,127.0.0.1,::1,ep2,tg2,{_GATEWAY}")
        self.assertEqual(env["EGRESS_PROXY_PORT"], "9090")
        self.assertEqual(env["TOOL_GATEWAY_PORT"], "9100")
        self.assertFalse(run.inspected("egress-proxy"))
        self.assertFalse(run.inspected("tool-gateway"))


_GATE_HARNESS = 'set -euo pipefail; source "$1"; sc_refuse_dual_homed "$2"'


def _dual_homed(listing: str, *, overrides: dict[str, str] | None = None,
                fail: bool = False) -> _EgressRun:
    """Run ``sc_refuse_dual_homed`` on _NET with Docker answering ``listing``, as
    ``name net,net`` lines, for the containers on mcp-net."""
    with tempfile.TemporaryDirectory() as tmp:
        stub = Path(tmp) / "docker"
        stub.write_text(_EGRESS_STUB)
        stub.chmod(0o755)
        log = Path(tmp) / "calls.log"
        log.touch()
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("EGRESS_PROXY_", "TOOL_GATEWAY_", "GIT_SERVICE_", "STUB_"))}
        env.update(PATH=f"{tmp}{os.pathsep}{env['PATH']}", STUB_LOG=str(log),
                   STUB_NET=_NET, STUB_PS_MCP=listing)
        if fail:
            env["STUB_PS_FAIL"] = "1"
        env.update(overrides or {})
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _GATE_HARNESS, "sc_refuse_dual_homed", str(LIB), _NET],
            capture_output=True, text=True, env=env, timeout=60)
        return _EgressRun(proc.returncode, proc.stdout, proc.stderr,
                          log.read_text().splitlines())


#: What `docker ps` answers for mcp-net on a clean stack: the two services compose puts
#: on both networks, a catalogue server and the task registry on mcp-net alone.
_CLEAN = (f"egress-proxy authorize-net,egress-net,mcp-net,{_NET}\n"
          f"tool-gateway {_NET},mcp-net,tool-authorize-net\n"
          "mcp-github mcp-net\n"
          "tasks mcp-net,tasks-operator-net\n")


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class DualHomedTests(unittest.TestCase):
    """The launch gate on a container on both the sandbox network and mcp-net."""

    def assert_refused(self, run: _EgressRun, *offenders: str) -> None:
        self.assertEqual(run.status, 1, run.stderr)
        self.assertIn(f"on both {_NET} and mcp-net", run.stderr)
        for offender in offenders:
            self.assertIn(f"\n         {offender}\n", run.stderr)

    def test_a_clean_stack_passes_and_is_asked_about_once_with_stopped_containers(self):
        # An LLM on the sandbox network alone would not come back from the filter;
        # one that did is still not on both.
        run = _dual_homed(_CLEAN + f"llm-intel {_NET}\n")
        self.assertEqual(run.status, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        self.assertEqual(run.docker_calls, [
            "ps -a --filter network=mcp-net --format {{.Names}} {{.Networks}}"])

    def test_no_mcp_net_passes(self):
        # Standalone, or the stack never started: Docker answers nothing.
        self.assertEqual(_dual_homed("").status, 0)

    def test_each_offender_is_refused_by_name_with_its_networks(self):
        for line in (f"acme-mcp {_NET},mcp-net",                  # a hand-run server
                     f"claude-sandbox-2 mcp-net,{_NET}",          # a sandbox connected on
                     f"tool-gateway-2 {_NET},mcp-net",            # a near-miss name
                     f"egress-proxy-old mcp-net,{_NET}",
                     # a `docker compose run` one-off of the gateway
                     f"dockade-tool-gateway-run-0a1b2c3d {_NET},mcp-net,tool-authorize-net"):
            with self.subTest(line=line):
                name, nets = line.split(" ")
                self.assert_refused(_dual_homed(_CLEAN + line + "\n"), f"{name} ({nets})")

    def test_every_offender_is_named(self):
        run = _dual_homed(f"acme-a {_NET},mcp-net\n" + _CLEAN + f"acme-b mcp-net,{_NET}\n")
        self.assert_refused(run, f"acme-a ({_NET},mcp-net)", f"acme-b (mcp-net,{_NET})")

    def test_the_refusal_says_why_and_how_to_fix_it(self):
        run = _dual_homed(f"acme-mcp {_NET},mcp-net\n")
        for text in (f"reachable from anything on {_NET}", "a route onto mcp-net",
                     f"docker network disconnect {_NET} <name>",
                     "EGRESS_PROXY_NAME or TOOL_GATEWAY_NAME"):
            with self.subTest(text=text):
                self.assertIn(text, run.stderr)

    def test_an_override_exempts_its_name_and_no_longer_the_default(self):
        for var, default in (("TOOL_GATEWAY_NAME", "tool-gateway"),
                             ("EGRESS_PROXY_NAME", "egress-proxy")):
            with self.subTest(variable=var):
                run = _dual_homed(_CLEAN + f"acme {_NET},mcp-net\n",
                                  overrides={var: "acme"})
                nets = next(ln.split(" ")[1] for ln in _CLEAN.splitlines()
                            if ln.startswith(default + " "))
                self.assert_refused(run, f"{default} ({nets})")
                self.assertNotIn("acme (", run.stderr)

    def test_the_networks_match_exactly(self):
        for line in (f"acme mcp-net-old,{_NET}", f"acme mcp-net,{_NET}-old",
                     f"acme mcp-net,old-{_NET}", "acme mcp-net"):
            with self.subTest(line=line):
                run = _dual_homed(_CLEAN + line + "\n")
                self.assertEqual(run.status, 0, run.stderr)

    def test_the_network_asked_about_is_the_argument(self):
        run = _dual_homed(_CLEAN + "acme sandbox-net,mcp-net\n")
        self.assertEqual(run.status, 0, run.stderr)

    def test_a_query_that_fails_refuses(self):
        run = _dual_homed(_CLEAN, fail=True)
        self.assertEqual(run.status, 1)
        self.assertIn("could not list the containers on mcp-net", run.stderr)

    def test_the_lib_names_mcp_net_as_compose_does(self):
        names = re.findall(r"^SC_MCP_NET=(\S+)$", LIB.read_text(), re.M)
        self.assertEqual(names, [_top("networks")["mcp-net"]["name"]])


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class LauncherDualHomedTests(unittest.TestCase):
    """Each launcher stops at the gate: DualHomedTests show what it refuses, this that
    every tier asks it before anything is started."""

    def test_each_launcher_refuses_an_offender_before_docker_run(self):
        for path in launchers(ROOT):
            with self.subTest(launcher=path.name):
                proc, argv, _ = _launch(
                    path.name, ips={"egress-proxy": _PROXY, "tool-gateway": _GATEWAY,
                                    "llm": "172.30.0.10"},
                    internal=True,
                    env_over={"STUB_PS_MCP": "acme-mcp sandbox-net,mcp-net\n"})
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("\n         acme-mcp (sandbox-net,mcp-net)\n", proc.stderr)
                self.assertIsNone(argv)

    def test_claudes_standalone_launch_refuses_an_offender_too(self):
        # Standalone, no proxy on a plain bridge: the gate is not a governed-mode step.
        proc, argv, _ = _launch("run-claude-sandbox.sh", ips={}, internal=False,
                                env_over={"STUB_PS_MCP": "acme-mcp sandbox-net,mcp-net\n"})
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("\n         acme-mcp (sandbox-net,mcp-net)\n", proc.stderr)
        self.assertIsNone(argv)

    def test_each_launcher_launches_on_a_clean_stack(self):
        clean = _CLEAN.replace(_NET, "sandbox-net")
        for path in launchers(ROOT):
            with self.subTest(launcher=path.name):
                proc, argv, _ = _launch(
                    path.name, ips={"egress-proxy": _PROXY, "tool-gateway": _GATEWAY,
                                    "llm": "172.30.0.10"},
                    internal=True, env_over={"STUB_PS_MCP": clean})
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIsNotNone(argv, "the launcher never reached docker run")


def _minimal_bin_tar() -> bytes:
    """A minimal /usr/local/bin tar archive for _EGRESS_STUB's ``docker cp``."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        d = tarfile.TarInfo("bin")
        d.type = tarfile.DIRTYPE
        d.mode = 0o755
        d.uid = 0
        d.gid = 0
        tf.addfile(d)
        for name in ("entrypoint.sh", "init-firewall.sh", "boundary-check.sh", "tier-setup.sh"):
            data = b"#!/bin/bash\nexit 0\n"
            f = tarfile.TarInfo(f"bin/{name}")
            f.size = len(data)
            f.mode = 0o755
            f.uid = 0
            f.gid = 0
            tf.addfile(f, io.BytesIO(data))
    return buf.getvalue()


def _launch(launcher: str, *, ips: dict[str, str], internal: bool,
            env_over: dict[str, str] | None = None,
            config_files: dict[str, str] | None = None,
            extra_args: tuple[str, ...] = (),
            bin_tar: bytes | None = None,
            cwd: Path | None = None,
            ) -> tuple[subprocess.CompletedProcess, list[str] | None, list[str]]:
    """Run ``launcher`` with every ``docker`` call answered by _EGRESS_STUB on
    ``sandbox-net``: the run, ``docker run``'s argv (or None), and stub calls."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "home").mkdir()
        (root / "ws").mkdir()
        (root / "bin").mkdir()
        stub = root / "bin" / "docker"
        stub.write_text(_EGRESS_STUB)
        stub.chmod(0o755)
        log_file = root / "calls.log"
        log_file.touch()
        argv_file = root / "run.argv"
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("EGRESS_PROXY_", "TOOL_GATEWAY_", "GIT_SERVICE_", "STUB_",
                                    "SANDBOX_", "SC_", "XDG_", "DOCKADE_"))
               and k != "ALLOW_UNSAFE_WORKSPACE"}
        env.update(
            PATH=f"{root / 'bin'}{os.pathsep}{env['PATH']}",
            HOME=str(root / "home"),
            STUB_LOG=str(log_file),
            STUB_RUN_ARGV=str(argv_file),
            STUB_NET="sandbox-net",
            STUB_NET_INTERNAL="true" if internal else "false",
        )
        if config_files is not None:
            cfg = root / "config"
            cfg.mkdir()
            for rel, content in config_files.items():
                p = cfg / rel
                if rel.endswith("/"):
                    p.mkdir(parents=True, exist_ok=True)
                else:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(content, encoding="utf-8")
            env["DOCKADE_CONFIG_HOME"] = str(cfg)
        if bin_tar is not None:
            tar_file = root / "bin.tar"
            tar_file.write_bytes(bin_tar)
            env["STUB_BIN_TAR"] = str(tar_file)
        env.update({f"STUB_IP_{name.replace('-', '_')}": ip for name, ip in ips.items()})
        env.update(env_over or {})
        args = [_BASH, str(ROOT / launcher)]
        if "--build-only" not in extra_args:
            args.append(str(root / "ws"))
        args.extend(extra_args)
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            args, capture_output=True, text=True, env=env, cwd=cwd, timeout=60)
        argv = argv_file.read_text().splitlines() if argv_file.exists() else None
        calls = log_file.read_text().splitlines() if log_file.exists() else []
        return proc, argv, calls


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class LauncherProxyEnvTests(unittest.TestCase):
    """run-claude-sandbox.sh, run through to ``docker run`` with the stub answering.

    GovernedEgressTests prove what the function computes; this proves the launcher
    delivers it. A launcher that called it in a subshell, or reset the array after
    the call, would launch with no proxy env and no EGRESS_PROXY_IP — the standalone
    posture, unaudited — and still pass every test that reads the function alone.

    It also holds the banner's Tools line, whole, in each of the three modes: only
    with no gateway does Claude's launcher add that the MCP surface is empty, which
    is true of it because its wrapper passes ``--strict-mcp-config``. That it reads
    SC_NO_GATEWAY rather than matching the description no output can show.

    It also checks ``--dns``, ``UPSTREAM_DNS`` and the DNS upstreams line across
    governed mode (on both an internal network and a plain bridge with a proxy) and
    standalone mode."""

    def _launch(self, *, ips: dict[str, str], internal: bool,
                env_over: dict[str, str] | None = None) -> tuple[str, list[str]]:
        """Run the launcher to ``docker run``: its stdout, and the run's argv."""
        proc, argv, _ = _launch("run-claude-sandbox.sh", ips=ips, internal=internal,
                                env_over=env_over)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNotNone(argv, "the launcher never reached docker run")
        return proc.stdout, argv

    @staticmethod
    def _tools_line(stdout: str) -> str:
        lines = [ln for ln in stdout.splitlines() if ln.startswith("Tools:")]
        if len(lines) != 1:
            raise AssertionError(f"not one Tools line: {lines}")
        return lines[0]

    def test_with_no_gateway_the_tools_line_says_the_mcp_surface_is_empty(self):
        stdout, _ = self._launch(ips={"egress-proxy": _PROXY}, internal=True)
        self.assertEqual(
            self._tools_line(stdout),
            "Tools:     NONE (no tool-gateway on sandbox-net); MCP surface is empty")

    def test_in_standalone_mode_the_tools_line_has_no_suffix(self):
        stdout, _ = self._launch(ips={"tool-gateway": _GATEWAY}, internal=False)
        self.assertEqual(self._tools_line(stdout),
                         "Tools:     NONE (standalone mode has no governed tool path)")

    def test_the_proxy_env_reaches_docker_run(self):
        stdout, argv = self._launch(
            ips={"egress-proxy": _PROXY, "tool-gateway": _GATEWAY}, internal=True)
        passed = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-e"]
        url = "http://egress-proxy:8080"
        no_proxy = f"localhost,127.0.0.1,::1,egress-proxy,tool-gateway,{_GATEWAY}"
        for pair in (f"HTTPS_PROXY={url}", f"HTTP_PROXY={url}", f"NO_PROXY={no_proxy}",
                     f"https_proxy={url}", f"http_proxy={url}", f"no_proxy={no_proxy}",
                     "NODE_USE_ENV_PROXY=1", f"EGRESS_PROXY_IP={_PROXY}", "EGRESS_PROXY_PORT=8080",
                     f"TOOL_GATEWAY_IP={_GATEWAY}", "TOOL_GATEWAY_PORT=8100"):
            with self.subTest(pair=pair):
                self.assertIn(pair, passed)
        self.assertEqual([p for p in passed if p.startswith("NO_PROXY=")],
                         [f"NO_PROXY={no_proxy}"])
        self.assertEqual([p for p in passed if p.startswith("no_proxy=")],
                         [f"no_proxy={no_proxy}"])
        # Claude's model host is the lifeline boundary-check.sh already probes.
        self.assertFalse([p for p in passed if p.startswith("SANDBOX_MODEL_HOSTS=")])
        self.assertIn(f"Egress:    governed via egress-proxy ({_PROXY}:8080)", stdout)
        self.assertEqual(self._tools_line(stdout),
                         f"Tools:     governed via tool-gateway ({_GATEWAY}:8100)")

    def test_a_git_service_reaches_docker_run(self):
        _, argv = self._launch(
            ips={"egress-proxy": _PROXY, "tool-gateway": _GATEWAY,
                 "git-service": _GIT_SERVICE}, internal=True)
        passed = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-e"]
        no_proxy = (f"localhost,127.0.0.1,::1,egress-proxy,tool-gateway,{_GATEWAY},"
                    f"git-service,{_GIT_SERVICE}")
        for pair in (f"NO_PROXY={no_proxy}", f"no_proxy={no_proxy}",
                     f"GIT_SERVICE_IP={_GIT_SERVICE}", "GIT_SERVICE_PORT=8120"):
            with self.subTest(pair=pair):
                self.assertIn(pair, passed)
        self.assertEqual([p for p in passed if p.startswith("NO_PROXY=")],
                         [f"NO_PROXY={no_proxy}"])
        self.assertEqual([p for p in passed if p.startswith("no_proxy=")],
                         [f"no_proxy={no_proxy}"])

    @staticmethod
    def _dns_values(argv: list[str]) -> list[str]:
        return [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "--dns"]

    def test_governed_mode_keeps_dns_and_drops_upstream_dns_and_its_line(self):
        for internal in (True, False):
            with self.subTest(internal=internal):
                stdout, argv = self._launch(
                    ips={"egress-proxy": _PROXY, "tool-gateway": _GATEWAY},
                    internal=internal, env_over={"SANDBOX_DNS": "192.0.2.53"})
                passed = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-e"]
                self.assertIn(f"EGRESS_PROXY_IP={_PROXY}", passed)
                self.assertEqual([p for p in passed if p.startswith("UPSTREAM_DNS=")], [])
                self.assertEqual(self._dns_values(argv), ["192.0.2.53"])
                self.assertNotIn("DNS upstreams", stdout)

    def test_standalone_mode_passes_upstream_dns_dns_and_prints_its_line(self):
        stdout, argv = self._launch(
            ips={}, internal=False, env_over={"SANDBOX_DNS": "192.0.2.53"})
        passed = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-e"]
        self.assertEqual([p for p in passed if p.startswith("UPSTREAM_DNS=")],
                         ["UPSTREAM_DNS=192.0.2.53"])
        self.assertEqual(self._dns_values(argv), ["192.0.2.53"])
        self.assertEqual(
            [ln for ln in stdout.splitlines() if ln.startswith("DNS upstreams:")],
            ["DNS upstreams: 192.0.2.53 (pinned via --dns; IPv4 entries whitelisted on :53)"])


_UPSTREAM_DNS_HARNESS = r"""
set -euo pipefail
source "$1"
_fn="$(declare -f sc_upstream_dns)"
[[ "$_fn" == *"/run/systemd/resolve/resolv.conf"* ]] || { echo "missing systemd resolv path" >&2; exit 97; }
[[ "$_fn" == *"/etc/resolv.conf"* ]] || { echo "missing /etc/resolv.conf path" >&2; exit 98; }
_fn="${_fn//\/run\/systemd\/resolve\/resolv.conf/$2}"
_fn="${_fn//\/etc\/resolv.conf/$3}"
eval "$_fn"
_shell="$-|$IFS"
sc_upstream_dns
[[ "$-|$IFS" == "$_shell" ]] || { echo "the shell's options or IFS changed" >&2; exit 96; }
printf 'DNS=%s\n' "$SC_UPSTREAM_DNS"
for _a in ${SC_DNS_ARGS[@]+"${SC_DNS_ARGS[@]}"}; do
    printf 'ARG=%s\n' "$_a"
done
"""


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class UpstreamDnsTests(unittest.TestCase):
    """``sc_upstream_dns`` filtering host resolvers, and splitting and warning on
    ``SANDBOX_DNS``."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def run_dns(self, uplink: str | None, etc_resolv: str | None,
                sandbox_dns: str | None = None) -> tuple[str, list[str], str]:
        f1 = self.root / "systemd-resolv.conf"
        f2 = self.root / "etc-resolv.conf"
        if uplink is not None:
            f1.write_text(uplink, encoding="utf-8")
        if etc_resolv is not None:
            f2.write_text(etc_resolv, encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if k != "SANDBOX_DNS"}
        if sandbox_dns is not None:
            env["SANDBOX_DNS"] = sandbox_dns
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _UPSTREAM_DNS_HARNESS, "sc_upstream_dns",
             str(LIB), str(f1), str(f2)],
            capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        self.assertTrue(lines and lines[0].startswith("DNS="), proc.stdout)
        dns = lines[0][len("DNS="):]
        args = [ln[len("ARG="):] for ln in lines[1:]]
        return dns, args, proc.stderr

    def test_ipv6_only_uplink_file_falls_through_to_ipv4_in_second_file(self):
        dns, args, err = self.run_dns(
            "nameserver 2001:db8::53\nnameserver ::1\n",
            "nameserver 192.0.2.53\n")
        self.assertEqual(dns, "192.0.2.53 ")
        self.assertEqual(args, ["--dns", "192.0.2.53"])
        self.assertEqual(err, "")

    def test_ipv6_only_in_both_files_falls_back_to_public_resolvers(self):
        dns, args, err = self.run_dns(
            "nameserver fd00::53\n",
            "nameserver ::1\nnameserver 2001:db8::53\n")
        self.assertEqual(dns, "8.8.8.8 8.8.4.4")
        self.assertEqual(args, ["--dns", "8.8.8.8", "--dns", "8.8.4.4"])
        self.assertEqual(err, "")

    def test_mixed_resolvers_keep_only_non_loopback_ipv4(self):
        # `#nameserver` keeps `nameserver` off line start with an IPv4 $2;
        # `10.127.0.1` and `1270.0.0.1` hold the anchor and literal dot of `^127\.`.
        dns, args, err = self.run_dns(
            "#nameserver 198.51.100.9\n"
            "nameserver 2001:db8::53\nnameserver 127.0.0.53\n"
            "nameserver 192.0.2.53\nnameserver 10.127.0.1\n"
            "nameserver 1270.0.0.1\nnameserver ::1\n",
            "nameserver 198.51.100.1\n")
        self.assertEqual(dns, "192.0.2.53 10.127.0.1 1270.0.0.1 ")
        self.assertEqual(
            args, ["--dns", "192.0.2.53", "--dns", "10.127.0.1", "--dns", "1270.0.0.1"])
        self.assertEqual(err, "")

    def test_missing_uplink_file_falls_through_to_second_file(self):
        dns, args, err = self.run_dns(None, "nameserver 192.0.2.53\n")
        self.assertEqual(dns, "192.0.2.53 ")
        self.assertEqual(args, ["--dns", "192.0.2.53"])
        self.assertEqual(err, "")

    def test_sandbox_dns_keeps_ipv6_and_warns_only_for_non_ipv4(self):
        # Starts with a digit so dropping `$` from `^[0-9.]+$` stops the warning.
        dns, args, err = self.run_dns(
            "nameserver 198.51.100.1\n", None,
            sandbox_dns="192.0.2.53 2001:db8::53")
        self.assertEqual(dns, "192.0.2.53 2001:db8::53")
        self.assertEqual(args, ["--dns", "192.0.2.53", "--dns", "2001:db8::53"])
        self.assertEqual(
            err,
            "WARNING: SANDBOX_DNS entry '2001:db8::53' is not IPv4; "
            "the sandbox firewall never allows DNS to it.\n")

    def test_sandbox_dns_ipv6_only_is_kept_without_public_fallback(self):
        dns, args, err = self.run_dns(
            "nameserver 198.51.100.1\n", None,
            sandbox_dns="fd00::53")
        self.assertEqual(dns, "fd00::53")
        self.assertEqual(args, ["--dns", "fd00::53"])
        self.assertEqual(
            err,
            "WARNING: SANDBOX_DNS entry 'fd00::53' is not IPv4; "
            "the sandbox firewall never allows DNS to it.\n")

    def test_sandbox_dns_ipv4_only_does_not_warn(self):
        dns, args, err = self.run_dns(
            "nameserver 198.51.100.1\n", None,
            sandbox_dns="192.0.2.53 198.51.100.53")
        self.assertEqual(dns, "192.0.2.53 198.51.100.53")
        self.assertEqual(args, ["--dns", "192.0.2.53", "--dns", "198.51.100.53"])
        self.assertEqual(err, "")

    def test_blank_sandbox_dns_counts_as_unset(self):
        for blank in ("   ", " \t\n "):
            with self.subTest(blank=blank):
                dns, args, err = self.run_dns(
                    "nameserver 198.51.100.1\n", None, sandbox_dns=blank)
                self.assertEqual(dns, "198.51.100.1 ")
                self.assertEqual(args, ["--dns", "198.51.100.1"])
                self.assertEqual(err, "")

    def test_sandbox_dns_splits_on_any_whitespace_and_joins_with_one_space(self):
        for given in ("192.0.2.53\t198.51.100.53", "192.0.2.53\n198.51.100.53",
                      "  192.0.2.53   198.51.100.53  "):
            with self.subTest(given=given):
                dns, args, err = self.run_dns(
                    "nameserver 198.51.100.1\n", None, sandbox_dns=given)
                self.assertEqual(dns, "192.0.2.53 198.51.100.53")
                self.assertEqual(args, ["--dns", "192.0.2.53", "--dns", "198.51.100.53"])
                self.assertEqual(err, "")

    def test_sandbox_dns_glob_and_backslash_are_kept_as_typed(self):
        pattern = f"{self.root}/systemd-*"
        backslash = r"192.0.2.53\x"
        dns, args, err = self.run_dns(
            "nameserver 198.51.100.1\n", None, sandbox_dns=f"{pattern} {backslash}")
        self.assertEqual([p.name for p in self.root.glob("systemd-*")],
                         ["systemd-resolv.conf"], "the pattern must match a file")
        self.assertEqual(dns, f"{pattern} {backslash}")
        self.assertEqual(args, ["--dns", pattern, "--dns", backslash])
        self.assertEqual(
            err,
            f"WARNING: SANDBOX_DNS entry '{pattern}' is not IPv4; "
            "the sandbox firewall never allows DNS to it.\n"
            f"WARNING: SANDBOX_DNS entry '{backslash}' is not IPv4; "
            "the sandbox firewall never allows DNS to it.\n")

    def test_sandbox_dns_loopback_is_kept_and_warned_about(self):
        # `10.127.0.1` and `1270.0.0.1` hold the match's anchor and dot.
        dns, args, err = self.run_dns(
            "nameserver 198.51.100.1\n", None,
            sandbox_dns="127.0.0.53 127.0.1.1 10.127.0.1 1270.0.0.1")
        self.assertEqual(dns, "127.0.0.53 127.0.1.1 10.127.0.1 1270.0.0.1")
        self.assertEqual(
            args, ["--dns", "127.0.0.53", "--dns", "127.0.1.1",
                   "--dns", "10.127.0.1", "--dns", "1270.0.0.1"])
        self.assertEqual(
            err,
            "WARNING: SANDBOX_DNS entry '127.0.0.53' is loopback; inside the sandbox "
            "that is the sandbox itself, not the host's resolver.\n"
            "WARNING: SANDBOX_DNS entry '127.0.1.1' is loopback; inside the sandbox "
            "that is the sandbox itself, not the host's resolver.\n")

    def test_sandbox_dns_entry_draws_one_warning_at_most(self):
        _, args, err = self.run_dns(
            "nameserver 198.51.100.1\n", None, sandbox_dns="127.0.0.53:5353")
        self.assertEqual(args, ["--dns", "127.0.0.53:5353"])
        self.assertEqual(
            err,
            "WARNING: SANDBOX_DNS entry '127.0.0.53:5353' is not IPv4; "
            "the sandbox firewall never allows DNS to it.\n")



@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class AntigravityLauncherTests(unittest.TestCase):
    """run-antigravity-sandbox.sh, run through to ``docker run`` as
    LauncherProxyEnvTests runs Claude's: governed only, its model host named, and no
    Google credential or upstream DNS handed in from the host."""

    LAUNCHER = "run-antigravity-sandbox.sh"
    #: What a host may hold that would hand agy a credential or a resolver if passed on.
    HOST_ENV: ClassVar = {"GEMINI_API_KEY": "k", "GOOGLE_API_KEY": "k",
                          "AGY_ADC_AUTH": "true", "GOOGLE_APPLICATION_CREDENTIALS": "/x",
                          "GOOGLE_CLOUD_PROJECT": "p", "SANDBOX_DNS": "192.0.2.53"}

    def test_the_proxy_the_gateway_and_the_model_host_reach_docker_run(self):
        proc, argv, _ = _launch(self.LAUNCHER, ips={"egress-proxy": _PROXY,
                                                    "tool-gateway": _GATEWAY},
                                internal=True, env_over=self.HOST_ENV)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNotNone(argv, "the launcher never reached docker run")
        passed = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-e"]
        url = "http://egress-proxy:8080"
        no_proxy = f"localhost,127.0.0.1,::1,egress-proxy,tool-gateway,{_GATEWAY},github.com"
        for pair in (f"HTTPS_PROXY={url}", f"HTTP_PROXY={url}", f"NO_PROXY={no_proxy}",
                     f"https_proxy={url}", f"http_proxy={url}", f"no_proxy={no_proxy}",
                     "NODE_USE_ENV_PROXY=1", f"EGRESS_PROXY_IP={_PROXY}",
                     "EGRESS_PROXY_PORT=8080", f"TOOL_GATEWAY_IP={_GATEWAY}",
                     "TOOL_GATEWAY_PORT=8100",
                     "SANDBOX_MODEL_HOSTS=daily-cloudcode-pa.googleapis.com"):
            with self.subTest(pair=pair):
                self.assertIn(pair, passed)
        self.assertEqual([p for p in passed if p.startswith("NO_PROXY=")],
                         [f"NO_PROXY={no_proxy}"])
        self.assertEqual([p for p in passed if p.startswith("no_proxy=")],
                         [f"no_proxy={no_proxy}"])
        names = {pair.split("=", 1)[0] for pair in passed}
        self.assertEqual({n for n in names if n.startswith(("GEMINI", "GOOGLE", "AGY"))},
                         set())
        self.assertNotIn("UPSTREAM_DNS", names)
        self.assertNotIn("--dns", argv)
        self.assertIn("antigravity-sandbox-config:/config", argv)
        self.assertEqual(argv[-1], "antigravity-sandbox")
        self.assertIn(f"Tools:     governed via tool-gateway ({_GATEWAY}:8100)",
                      proc.stdout.splitlines())

    def test_a_git_service_keeps_github_com_in_both_no_proxy_vars(self):
        proc, argv, _ = _launch(
            self.LAUNCHER,
            ips={"egress-proxy": _PROXY, "tool-gateway": _GATEWAY,
                 "git-service": _GIT_SERVICE},
            internal=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNotNone(argv, "the launcher never reached docker run")
        passed = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-e"]
        no_proxy = (f"localhost,127.0.0.1,::1,egress-proxy,tool-gateway,{_GATEWAY},"
                    f"git-service,{_GIT_SERVICE},github.com")
        self.assertEqual([p for p in passed if p.startswith("NO_PROXY=")],
                         [f"NO_PROXY={no_proxy}"])
        self.assertEqual([p for p in passed if p.startswith("no_proxy=")],
                         [f"no_proxy={no_proxy}"])
        self.assertIn(f"GIT_SERVICE_IP={_GIT_SERVICE}", passed)
        self.assertIn("GIT_SERVICE_PORT=8120", passed)

    def test_with_no_gateway_the_tools_line_claims_nothing_more(self):
        proc, argv, _ = _launch(self.LAUNCHER, ips={"egress-proxy": _PROXY}, internal=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNotNone(argv)
        self.assertEqual([ln for ln in proc.stdout.splitlines() if ln.startswith("Tools:")],
                         ["Tools:     NONE (no tool-gateway on sandbox-net)"])

    def test_a_plain_bridge_is_refused_before_docker_run(self):
        # A Claude standalone run leaves exactly this behind; a proxy on it changes
        # nothing, since the bridge itself is the direct route.
        for ips in ({}, {"egress-proxy": _PROXY}):
            with self.subTest(ips=ips):
                proc, argv, _ = _launch(self.LAUNCHER, ips=ips, internal=False)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("exists but is NOT internal", proc.stderr)
                self.assertIsNone(argv)

    def test_an_internal_network_with_no_proxy_is_refused_before_docker_run(self):
        proc, argv, _ = _launch(self.LAUNCHER, ips={"tool-gateway": _GATEWAY}, internal=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is internal but no egress proxy is running", proc.stderr)
        self.assertIsNone(argv)


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class LauncherOverlayTests(unittest.TestCase):
    """End-to-end launcher wiring for the operator image overlay across all tiers."""

    TIERS: ClassVar[tuple[tuple[str, str, str, bool], ...]] = (
        ("run-claude-sandbox.sh", "claude", "claude-sandbox", True),
        ("run-opencode-sandbox.sh", "opencode", "opencode-sandbox", False),
        ("run-antigravity-sandbox.sh", "agy", "antigravity-sandbox", True),
    )
    STACK: ClassVar[dict[str, str]] = {
        "egress-proxy": _PROXY, "tool-gateway": _GATEWAY, "llm": "172.30.0.10",
    }

    def test_each_launcher_runs_base_without_dockerfile(self):
        for launcher, _, base_tag, has_image_line in self.TIERS:
            with self.subTest(launcher=launcher):
                proc, argv, _ = _launch(launcher, ips=self.STACK, internal=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIsNotNone(argv)
                self.assertEqual(argv[-1], base_tag)
                self.assertNotIn("Custom:", proc.stdout)
                if has_image_line:
                    self.assertIn(f"Image:     {base_tag}", proc.stdout.splitlines())

    def test_each_launcher_runs_operator_image_with_tier_dockerfile(self):
        tar_bytes = _minimal_bin_tar()
        df_text = "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\nRUN true\n"
        for launcher, tier, base_tag, has_image_line in self.TIERS:
            with self.subTest(launcher=launcher):
                files = {f"{tier}/Dockerfile": df_text}
                # First run off-terminal refuses and prints the snapshot hash.
                refused, argv, _ = _launch(launcher, ips=self.STACK, internal=True,
                                           config_files=files, bin_tar=tar_bytes)
                self.assertEqual(refused.returncode, 1, refused.stderr)
                self.assertIsNone(argv)
                m = re.search(r"SANDBOX_OVERLAY_ALLOW=([0-9a-f]{64})", refused.stderr)
                self.assertIsNotNone(m, refused.stderr)
                snap_hash = m.group(1)

                # Built with matching SANDBOX_OVERLAY_ALLOW.
                built, argv, _ = _launch(launcher, ips=self.STACK, internal=True,
                                         config_files=files, bin_tar=tar_bytes,
                                         env_over={"SANDBOX_OVERLAY_ALLOW": snap_hash})
                self.assertEqual(built.returncode, 0, built.stderr)
                self.assertIsNotNone(argv)
                self.assertEqual(argv[-1], f"{base_tag}-operator")
                self.assertIn(f"-> {base_tag}-operator (built)", built.stdout)
                if has_image_line:
                    self.assertIn(f"Image:     {base_tag}-operator", built.stdout.splitlines())

                # Reused when existing overlay labels match.
                reused, argv, _ = _launch(launcher, ips=self.STACK, internal=True,
                                          config_files=files,
                                          env_over={
                                              "STUB_OVERLAY_CONTEXT": snap_hash,
                                              "STUB_OVERLAY_BASE": "sha256:base",
                                              "STUB_OVERLAY_GUARD": "1",
                                          })
                self.assertEqual(reused.returncode, 0, reused.stderr)
                self.assertIsNotNone(argv)
                self.assertEqual(argv[-1], f"{base_tag}-operator")
                self.assertIn(f"-> {base_tag}-operator (reused)", reused.stdout)
                if has_image_line:
                    self.assertIn(f"Image:     {base_tag}-operator", reused.stdout.splitlines())

    def test_build_only_with_tier_dockerfile_ignores_overlay_and_asks_nothing(self):
        for launcher, tier, base_tag, _ in self.TIERS:
            with self.subTest(launcher=launcher):
                proc, argv, _ = _launch(
                    launcher, ips=self.STACK, internal=True,
                    config_files={f"{tier}/Dockerfile": "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n"},
                    extra_args=("--build-only",))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIsNone(argv)
                self.assertIn(f"Built {base_tag}; not launching (--build-only).", proc.stdout)


def _allocates_tty(options: list[tuple[str, str | None]]) -> bool:
    return any(
        (flag == "--tty" and value != "false")
        or (not flag.startswith("--") and flag.startswith("-") and "t" in flag[1:])
        for flag, value in options
    )


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class LauncherTitleEnvTests(unittest.TestCase):
    """Every launcher passes its own SANDBOX_TIER and allocates a terminal in default
    mode; --boundary-check allocates none."""

    STACK = LauncherOverlayTests.STACK
    TIERS: ClassVar[dict[str, str]] = {
        "run-claude-sandbox.sh": "claude",
        "run-antigravity-sandbox.sh": "agy",
        "run-opencode-sandbox.sh": "opencode",
    }

    def test_each_launcher_passes_its_tier_and_allocates_a_terminal(self):
        found = [p.name for p in launchers(ROOT)]
        self.assertEqual(sorted(found), sorted(self.TIERS))
        for launcher in found:
            with self.subTest(launcher=launcher):
                proc, argv, _ = _launch(launcher, ips=self.STACK, internal=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIsNotNone(argv, "the launcher never reached docker run")
                options = _options(["docker", *argv])
                tier_vars = [
                    v for f, v in options
                    if f in ("-e", "--env") and v is not None
                    and (v == "SANDBOX_TIER" or v.startswith("SANDBOX_TIER="))
                ]
                self.assertEqual(tier_vars, [f"SANDBOX_TIER={self.TIERS[launcher]}"])
                self.assertTrue(_allocates_tty(options), argv)

    def test_boundary_check_allocates_no_terminal(self):
        for launcher in ("run-claude-sandbox.sh", "run-antigravity-sandbox.sh"):
            with self.subTest(launcher=launcher):
                proc, argv, _ = _launch(
                    launcher, ips=self.STACK, internal=True,
                    extra_args=("--boundary-check",))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIsNotNone(argv, "the launcher never reached docker run")
                self.assertFalse(_allocates_tty(_options(["docker", *argv])), argv)


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class ClaudePluginLauncherWiringTests(unittest.TestCase):
    """End-to-end launcher wiring for Claude's plugins and marketplaces under ``claude/``."""

    STACK = LauncherOverlayTests.STACK

    def test_claude_refuses_old_path_before_docker_and_other_tiers_launch(self):
        for rel, content in (("plugins", "a@m\n"),
                             ("marketplaces/m/.claude-plugin/marketplace.json", "{}")):
            with self.subTest(old=rel):
                files = {rel: content, "claude/Dockerfile": "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n"}
                proc, argv, calls = _launch("run-claude-sandbox.sh", ips=self.STACK,
                                            internal=True, config_files=files)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("REFUSING to launch Claude:", proc.stderr)
                self.assertIsNone(argv)
                self.assertEqual(calls, [], "refused launch must not invoke docker")

                for other in ("run-opencode-sandbox.sh", "run-antigravity-sandbox.sh"):
                    proc_o, argv_o, _ = _launch(other, ips=self.STACK, internal=True,
                                                config_files={rel: content})
                    self.assertEqual(proc_o.returncode, 0, proc_o.stderr)
                    self.assertIsNotNone(argv_o)

    def test_build_only_with_old_path_still_builds(self):
        files = {
            "plugins": "a@m\n",
            "marketplaces/m/.claude-plugin/marketplace.json": "{}",
        }
        proc, argv, calls = _launch(
            "run-claude-sandbox.sh", ips=self.STACK, internal=True,
            config_files=files, extra_args=("--build-only",))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNone(argv)
        self.assertTrue(any(c.startswith("build ") for c in calls), calls)
        self.assertIn("Built claude-sandbox; not launching (--build-only).", proc.stdout)

    def test_claude_mounts_new_marketplaces_and_excludes_plugins_from_operator_mounts(self):
        files = {
            "claude/CLAUDE.md": "- Prefer clarity.\n",
            "claude/plugins": "# comment\na@m, b@m\n",
            "claude/marketplaces/m/.claude-plugin/marketplace.json": "{}",
        }
        proc, argv, _ = _launch("run-claude-sandbox.sh", ips=self.STACK, internal=True,
                                config_files=files)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNotNone(argv)
        mounts = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-v"]
        self.assertTrue(any(m.endswith("/claude/marketplaces:/marketplaces:ro") for m in mounts),
                        mounts)
        self.assertTrue(any(m.endswith("/claude/CLAUDE.md:/operator/CLAUDE.md:ro") for m in mounts),
                        mounts)
        for forbidden in ("/operator/plugins", "/operator/marketplaces"):
            self.assertFalse(any(forbidden in m for m in mounts), mounts)
        envs = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-e"]
        self.assertIn("SANDBOX_PLUGINS=a@m b@m", envs)

    def test_claude_overlay_excludes_plugins_and_marketplaces(self):
        # End-to-end check that claude/plugins and claude/marketplaces stay out of
        # both the credential-path scan and the overlay snapshot hash.
        tar_bytes = _minimal_bin_tar()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "home").mkdir()
            (root / "ws").mkdir()
            (root / "bin").mkdir()
            stub = root / "bin" / "docker"
            stub.write_text(_EGRESS_STUB)
            stub.chmod(0o755)
            cfg = root / "config"
            claude_dir = cfg / "claude"
            (claude_dir / "marketplaces" / "m" / ".ssh").mkdir(parents=True)
            (claude_dir / "marketplaces" / "m" / ".ssh" / "id_ed25519").write_text("priv\n")
            (claude_dir / "plugins").write_text("a@m\n")
            (claude_dir / "Dockerfile").write_text("ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\nRUN true\n")
            tar_file = root / "bin.tar"
            tar_file.write_bytes(tar_bytes)
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith(("EGRESS_PROXY_", "TOOL_GATEWAY_", "GIT_SERVICE_", "STUB_",
                                        "SANDBOX_", "SC_", "XDG_", "DOCKADE_"))
                   and k != "ALLOW_UNSAFE_WORKSPACE"}
            env.update(
                PATH=f"{root / 'bin'}{os.pathsep}{env['PATH']}",
                HOME=str(root / "home"),
                DOCKADE_CONFIG_HOME=str(cfg),
                STUB_LOG=str(root / "calls.log"),
                STUB_RUN_ARGV=str(root / "run.argv"),
                STUB_NET="sandbox-net",
                STUB_NET_INTERNAL="true",
                STUB_BIN_TAR=str(tar_file),
                STUB_IP_egress_proxy=_PROXY,
                STUB_IP_tool_gateway=_GATEWAY,
            )
            args = [_BASH, str(ROOT / "run-claude-sandbox.sh"), str(root / "ws")]
            gate = subprocess.run(args, capture_output=True, text=True, env=env, timeout=60)  # noqa: S603
            self.assertEqual(gate.returncode, 1, gate.stderr)
            self.assertNotIn("is credential material", gate.stderr)
            m = re.search(r"SANDBOX_OVERLAY_ALLOW=([0-9a-f]{64})", gate.stderr)
            self.assertIsNotNone(m, gate.stderr)
            snap_hash = m.group(1)

            # Mutating plugins and marketplaces keeps the exact same snapshot hash.
            (claude_dir / "plugins").write_text("b@m\n")
            (claude_dir / "marketplaces" / "m" / "extra.txt").write_text("changed\n")
            reused = subprocess.run(  # noqa: S603
                args, capture_output=True, text=True, timeout=60,
                env={**env,
                     "STUB_OVERLAY_CONTEXT": snap_hash,
                     "STUB_OVERLAY_BASE": "sha256:base",
                     "STUB_OVERLAY_GUARD": "1"})
            self.assertEqual(reused.returncode, 0, reused.stderr)
            self.assertIn("-> claude-sandbox-operator (reused)", reused.stdout)


@unittest.skipUnless((_BASH and _GIT) or _STRICT, "bash or git is not installed")
class LauncherGitIdentityTests(unittest.TestCase):
    """Each launcher forwards the workspace's git identity, or the global one where git
    cannot read the workspace."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.workspace = root / "app"
        self.workspace.mkdir()
        self.config = root / "gitconfig"
        self.config.write_text("[user]\n\tname = Global Example\n"
                               "\temail = global@example.invalid\n")
        # _launch passes on GIT_*: a GIT_DIR or a system config here could answer instead.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=str(self.config), GIT_CONFIG_NOSYSTEM="1")
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _assert_forwarded(self, name: str, email: str, *, cwd: Path | None = None) -> None:
        for path in launchers(ROOT):
            with self.subTest(launcher=path.name):
                proc, argv, _ = _launch(path.name, ips=LauncherOverlayTests.STACK,
                                        internal=True, extra_args=(str(self.workspace),),
                                        cwd=cwd)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIsNotNone(argv, "the launcher never reached docker run")
                passed = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-e"]
                self.assertEqual([p for p in passed if p.startswith("GIT_USER_")],
                                 [f"GIT_USER_NAME={name}", f"GIT_USER_EMAIL={email}"])
                self.assertNotIn("fatal:", proc.stderr)
                self.assertNotIn("no host git identity", proc.stderr)

    def test_a_workspace_git_cannot_read_gets_the_global_identity(self):
        # Launched from inside it, so a second read from $PWD would fail as the first does.
        (self.workspace / ".git").write_text(
            f"gitdir: {self.workspace.parent}/missing/.git/worktrees/app\n")
        self._assert_forwarded("Global Example", "global@example.invalid",
                               cwd=self.workspace)

    def test_the_workspaces_own_identity_wins_from_another_directory(self):
        for args in (("init", "-q"), ("config", "user.name", "Local Example"),
                     ("config", "user.email", "local@example.invalid")):
            subprocess.run([_GIT, "-C", str(self.workspace), *args],  # noqa: S603
                           check=True, capture_output=True, timeout=60)
        self._assert_forwarded("Local Example", "local@example.invalid")

    def test_an_error_in_the_global_config_is_shown_and_does_not_stop_the_launch(self):
        self.config.write_text("[user\n")
        for path in launchers(ROOT):
            with self.subTest(launcher=path.name):
                proc, argv, _ = _launch(path.name, ips=LauncherOverlayTests.STACK,
                                        internal=True, extra_args=(str(self.workspace),))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIsNotNone(argv, "the launcher never reached docker run")
                # Git names the file once for each value it was asked for.
                self.assertEqual(proc.stderr.count(str(self.config)), 2, proc.stderr)


# After `source`: _sc_real_dir fails for $FAIL_DIR, a directory whose earlier checks
# already need the permission `cd` does, so nothing on disk can make it fail there.
_FAIL_REAL_DIR = (
    'eval "_real$(declare -f _sc_real_dir)"; _sc_real_dir() { '
    'if [[ "$2" == "$FAIL_DIR" ]]; then _SC_REAL_DIR=""; return 1; fi; _real_sc_real_dir "$@"; }; ')
# After `source`: _sc_runtime_dir_reason reads $STAND_IN wherever it names $FIXED_DIR, a
# path no test can create or relink.
_STAND_IN_DIR = (
    'eval "$(f="$(declare -f _sc_runtime_dir_reason)"; '
    'printf "%s" "${f//"$FIXED_DIR"/"$STAND_IN"}")"; ')
_WALK_HARNESS = 'set -euo pipefail; source "$1"; _sc_walk_path "$2"'
_GUARD_HARNESS = ('set -euo pipefail; source "$1"; sc_guard_workspace "$2"; '
                  'printf "%s\\n" "$SC_WORKSPACE"')
_MOUNT_HARNESS = ('set -euo pipefail; source "$1"; sc_guard_workspace "$2"; '
                  'sc_workspace_mount "$SC_WORKSPACE"; printf "%s\\n" "$SC_WORKSPACE_MOUNT"')
_MARKETPLACE_HARNESS = ('set -euo pipefail; source "$1"; sc_marketplaces "$2"; '
                        'printf "%s\\n" "${SC_MARKETPLACE_ARGS[@]}"')


# Answers only a listing of every container's name: STUB_PS_FIRST, then about 1 MiB of
# other names when STUB_PS_PAD is set, then STUB_PS_LAST. The padding is built here
# because Linux caps an environment variable at 128 KiB. A write cut off by a reader
# that left ends the stub by SIGPIPE, as it ends docker.
_NAMES_STUB = r"""#!/bin/bash
printf '%s\n' "$*" >> "$STUB_LOG"
[ "$*" = "ps -a --format {{.Names}}" ] || { echo "unexpected docker call: $*" >&2; exit 99; }
if [ -n "$STUB_PS_FAIL" ]; then echo "stub: no daemon" >&2; exit 1; fi
printf '%s' "$STUB_PS_FIRST" || exit 1
if [ -n "$STUB_PS_PAD" ]; then
    pad=$'acme-padding-padding-padding-padding-padding-padding-padding-pad\n'
    for _ in {1..14}; do pad+=$pad; done
    printf '%s' "$pad" || exit 1
fi
printf '%s' "$STUB_PS_LAST" || exit 1
"""

_NAME_HARNESS = ('set -euo pipefail; source "$1"; sc_alloc_container_name "$2"; '
                 'printf "NAME=%s\\n" "$SC_CONTAINER_NAME"')


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class ContainerNameTests(unittest.TestCase):
    """The name a launch takes, given the names already in use."""

    def _alloc(self, first: str = "", last: str = "", *, pad: bool = False,
               fail: bool = False) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "docker"
            stub.write_text(_NAMES_STUB)
            stub.chmod(0o755)
            log = Path(tmp) / "calls.log"
            log.touch()
            env = dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}",
                       STUB_LOG=str(log), STUB_PS_FIRST=first, STUB_PS_LAST=last,
                       STUB_PS_PAD="1" if pad else "", STUB_PS_FAIL="1" if fail else "")
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", _NAME_HARNESS, "sc_alloc_container_name", str(LIB), "acme"],
                capture_output=True, text=True, env=env, timeout=60)
            # Once, and with -a: a stopped container holds its name too.
            self.assertEqual(log.read_text().splitlines(), ["ps -a --format {{.Names}}"])
            return proc

    def assert_named(self, proc: subprocess.CompletedProcess[str], name: str) -> None:
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr),
                         (0, f"NAME={name}\n", ""))

    def test_taken_names_listed_before_a_long_rest_are_taken(self):
        self.assert_named(self._alloc("acme\nacme-2\n", pad=True), "acme-3")

    def test_a_taken_suffix_listed_before_a_long_rest_is_taken(self):
        # The base comes last, so its own match reads the whole listing and only the
        # suffix's can stop early.
        self.assert_named(self._alloc("acme-2\n", "acme\n", pad=True), "acme-3")

    def test_a_listing_that_fails_refuses_the_launch(self):
        proc = self._alloc(fail=True)
        self.assertEqual((proc.returncode, proc.stdout), (1, ""))
        self.assertEqual(proc.stderr, "stub: no daemon\nERROR: could not list the containers, "
                                      "so no free name can be picked — not launching.\n")

    def test_a_free_base_is_kept(self):
        for listing in ("", "widgets\n"):
            with self.subTest(listing=listing):
                self.assert_named(self._alloc(listing), "acme")

    def test_a_name_that_only_contains_the_base_or_a_suffix_is_not_it(self):
        self.assert_named(self._alloc("my-acme\nacme-2\nacme-old\n"), "acme")
        self.assert_named(self._alloc("acme\nmy-acme-2\nacme-20\n"), "acme-2")

    def test_the_first_gap_in_the_suffixes_is_used(self):
        self.assert_named(self._alloc("acme\nacme-2\nacme-3\nacme-5\n"), "acme-4")


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class WorkspaceGuardTests(unittest.TestCase):
    """``sc_guard_workspace`` on a host laid out as we say.

    The Windows half is S30: on WSL the user's Windows profile is mounted at
    ``/mnt/c/Users/<name>``, far from ``$HOME``, so the home-directory checks never
    saw it. The profile is recognised by its registry hive, so the tree below is a
    fake one in a temp directory — which is also why the rule cannot depend on
    WSL being the host."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home" / "alice"
        self.home.mkdir(parents=True)
        self.drive = self.root / "mnt" / "c"
        self.profile = self.drive / "Users" / "Alice"
        self.project = self.profile / "source" / "app"
        self.project.mkdir(parents=True)
        (self.profile / "NTUSER.DAT").touch()

    def guard(self, workspace, cwd=None, after_source="", **env_over):
        env = {k: v for k, v in os.environ.items()
               if k not in ("ALLOW_UNSAFE_WORKSPACE", "XDG_RUNTIME_DIR",
                            "DOCKADE_CONFIG_HOME", "XDG_CONFIG_HOME")}
        env.update(HOME=str(self.home))
        env.update(env_over)
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _GUARD_HARNESS.replace('source "$1"; ', 'source "$1"; ' + after_source),
             "sc_guard_workspace", str(LIB),
             str(workspace)], capture_output=True, text=True, env=env, cwd=cwd, timeout=60)

    def assertRefused(self, proc, why):
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("REFUSING to mount workspace", proc.stderr)
        self.assertIn(why, proc.stderr)

    def test_a_windows_profile_is_refused_like_a_home_directory(self):
        self.assertRefused(self.guard(self.profile), "that is a Windows user profile")

    def test_every_directory_holding_a_profile_is_refused_and_names_it(self):
        # The Users folder, the drive root, and the mount root holding the drives —
        # the three places a WSL user might reasonably `cd` to and launch from.
        for workspace in (self.drive / "Users", self.drive, self.drive.parent):
            with self.subTest(workspace=workspace):
                self.assertRefused(self.guard(workspace), f"({self.profile})")

    def test_a_project_inside_a_profile_is_allowed(self):
        # The ordinary WSL layout, like a project under $HOME: the guard refuses the
        # profile, not everything in it.
        proc = self.guard(self.project)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), str(self.project))

    def test_the_override_still_overrides(self):
        proc = self.guard(self.profile, ALLOW_UNSAFE_WORKSPACE="1")
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_the_home_directory_rules_still_hold(self):
        # Untested until now, and the Windows rule was added beside them.
        self.assertRefused(self.guard(self.home), "that is your home directory")
        self.assertRefused(self.guard(self.home.parent), "your home directory")
        self.assertRefused(self.guard(Path("/")), "that is the filesystem root")

    def test_an_ordinary_directory_is_allowed_and_resolved(self):
        plain = self.root / "work" / "app"
        plain.mkdir(parents=True)
        link = self.root / "link"
        link.symlink_to(plain)
        proc = self.guard(link)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), str(plain))

    def test_cdpath_does_not_steer_a_relative_workspace(self):
        # With CDPATH a plain `cd app` lands in the decoy and prints it, so
        # SC_WORKSPACE would be two lines naming the decoy.
        (self.root / "work" / "app").mkdir(parents=True)
        decoy = self.root / "decoy"
        (decoy / "app").mkdir(parents=True)
        proc = self.guard("app", cwd=self.root / "work", CDPATH=str(decoy))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, f"{self.root / 'work' / 'app'}\n")

    def test_a_backup_in_the_workspace_warns_without_refusing(self):
        # Each is a store a restore installs, or the operator's read of one.
        plain = self.root / "work" / "dockade"
        (plain / "backups").mkdir(parents=True)
        proc = self.guard(plain)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("backups", proc.stderr)
        for name in ("dockade-control-1.db", "dockade-tasks-1.db", "dockade-tasks-1.md"):
            with self.subTest(name=name):
                (plain / "backups" / name).touch()
                proc = self.guard(plain)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("WARNING: workspace contains dockade backups", proc.stderr)
                (plain / "backups" / name).unlink()

    def test_the_runtime_directories_are_refused(self):
        # A host socket there is as reachable read-write as it is read-only.
        runtime = self.root / "run-user"
        (runtime / "bus-dir").mkdir(parents=True)
        # This fixture's home lives under /tmp, which would refuse /tmp and the
        # fixture root for a different reason; a home elsewhere isolates the rule.
        elsewhere = {"HOME": "/nonexistent-home"}
        cases = [(Path("/tmp"), "that is /tmp", elsewhere),  # noqa: S108 (/tmp itself is the rule under test)
                 (runtime, f"that is {runtime}", {}),
                 (runtime / "bus-dir", f"that is {runtime}", {}),
                 (self.root, f"{runtime}, where", elsewhere)]
        for fixed in (Path("/run"), Path("/var/run")):
            if fixed.is_dir():
                cases.append((fixed, f"that is {fixed.resolve()}", {}))
        for workspace, why, env in cases:
            with self.subTest(workspace=workspace):
                self.assertRefused(self.guard(workspace, XDG_RUNTIME_DIR=str(runtime), **env), why)
        # Unlike /tmp, whose children are ordinary scratch: one is allowed as usual.
        scratch = Path("/tmp") / f"dockade-workspace-test-{os.getpid()}"  # noqa: S108 (a child of /tmp is the point)
        scratch.mkdir()
        self.addCleanup(scratch.rmdir)
        proc = self.guard(scratch)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), str(scratch.resolve()))

    def test_the_wslg_directory_is_refused(self):
        wslg = self.root / "wslg"
        (wslg / "runtime-dir").mkdir(parents=True)
        for workspace in (wslg, wslg / "runtime-dir"):
            with self.subTest(workspace=workspace):
                self.assertRefused(
                    self.guard(workspace, after_source=_STAND_IN_DIR,
                               FIXED_DIR="/mnt/wslg", STAND_IN=str(wslg)),
                    f"that is {wslg}, where host processes keep their sockets.")

    def test_a_symlinked_tmp_still_allows_scratch_and_refuses_itself(self):
        # macOS's /tmp -> /private/tmp.
        target = self.root / "private" / "tmp"
        scratch = target / "scratch"
        scratch.mkdir(parents=True)
        link = self.root / "tmp-link"
        link.symlink_to(target)
        stand_in = {"after_source": _STAND_IN_DIR,
                    "FIXED_DIR": "/tmp", "STAND_IN": str(link)}  # noqa: S108 (the rule under test)
        proc = self.guard(scratch, **stand_in)
        self.assertAllowed(proc)
        self.assertEqual(proc.stdout.strip(), str(scratch))
        self.assertRefused(self.guard(target, **stand_in),
                           f"that is {target}, where host processes keep their sockets.")

    def test_a_tmp_that_cannot_be_resolved_refuses_every_workspace(self):
        plain = self.root / "work" / "app"
        plain.mkdir(parents=True)
        self.assertRefused(
            self.guard(plain, after_source=_FAIL_REAL_DIR, FAIL_DIR="/tmp"),  # noqa: S108 (the rule under test)
            "that is , where host processes keep their sockets.")

    def test_a_runtime_dir_spelling_tmp_another_way_still_allows_scratch(self):
        scratch = Path(tempfile.mkdtemp(prefix="dockade-workspace-test-", dir="/tmp"))
        self.addCleanup(scratch.rmdir)
        self.assertAllowed(self.guard(scratch, XDG_RUNTIME_DIR="/tmp/"))  # noqa: S108 (the rule under test)

    def _socket_warning(self, path):
        return (f"WARNING: workspace contains a socket or FIFO ({path}) — "
                "the sandbox agent can use it.\n")

    def _find_shim(self, script):
        """A PATH whose ``find`` runs ``script`` ahead of the real one."""
        stub = self.root / "stub-bin"
        stub.mkdir(exist_ok=True)
        (stub / "find").write_text(f"#!/bin/sh\n{script}")
        (stub / "find").chmod(0o755)
        return f"{stub}{os.pathsep}{os.environ['PATH']}"

    def test_a_socket_or_fifo_near_the_top_warns_without_refusing(self):
        held = self.root / "work" / "app" / "one" / "two"
        held.mkdir(parents=True)
        plain = self.root / "work" / "app"
        sock, fifo = plain / "db.sock", held / "pipe"

        def bind():
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(str(sock))

        for path, make in ((sock, bind), (fifo, lambda: os.mkfifo(fifo))):
            make()
            for env in ({}, {"ALLOW_UNSAFE_WORKSPACE": "1"}):
                with self.subTest(path=path.name, env=env):
                    proc = self.guard(plain, **env)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(proc.stderr, self._socket_warning(path))
                    self.assertEqual(proc.stdout.strip(), str(plain))
            path.unlink()

    def test_several_sockets_give_one_warning_naming_one(self):
        plain = self.root / "work" / "app"
        plain.mkdir(parents=True)
        fifos = [plain / name for name in ("one", "two", "three")]
        for fifo in fifos:
            os.mkfifo(fifo)
        proc = self.guard(plain)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(proc.stderr, [self._socket_warning(fifo) for fifo in fifos])

    def test_control_characters_in_a_socket_name_do_not_reach_the_terminal(self):
        plain = self.root / "work" / "app"
        plain.mkdir(parents=True)
        os.mkfifo(plain / "caf\u00e9\x1b[2K\r\x1b]0;t\x07")
        for locale in ("C", "C.UTF-8"):
            with self.subTest(locale=locale):
                proc = self.guard(plain, LC_ALL=locale)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stderr, self._socket_warning(plain / "caf\u00e9?[2K??]0;t?"))

    def test_no_socket_or_only_one_below_three_levels_gives_no_warning(self):
        plain = self.root / "work" / "app"
        deep = plain / "one" / "two" / "three"
        deep.mkdir(parents=True)
        self.assertEqual(self.guard(plain).stderr, "")
        os.mkfifo(deep / "pipe")
        proc = self.guard(plain)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")

    def test_a_failing_socket_scan_warns_only_of_what_it_found(self):
        plain = self.root / "work" / "app"
        plain.mkdir(parents=True)
        for hit, expected in (("", ""), ("/acme/s", self._socket_warning("/acme/s"))):
            with self.subTest(hit=hit):
                path = self._find_shim(
                    f'[ -z "{hit}" ] || echo "{hit}"\necho "find: broken" >&2\nexit 2\n')
                proc = self.guard(plain, PATH=path)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stderr, expected)
                self.assertEqual(proc.stdout.strip(), str(plain))

    # dockade's config home. A "holds" case is either the fixture's ~/.config, which
    # does not hold $HOME, or sits in self.root / "cfgs", apart from it, so the home
    # rule cannot refuse it first.
    _CONFIG = "dockade's config home"

    def assertAllowed(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("REFUSING", proc.stderr)

    def test_the_config_home_itself_is_refused(self):
        default = self.home / ".config" / "dockade"
        explicit = self.root / "cfgs" / "dockade"
        default.mkdir(parents=True)
        explicit.mkdir(parents=True)
        self.assertRefused(self.guard(default), f"that is {default}, part of {self._CONFIG}")
        self.assertRefused(self.guard(explicit, DOCKADE_CONFIG_HOME=str(explicit)),
                           f"that is {explicit}, part of {self._CONFIG}")

    def test_a_directory_inside_the_config_home_is_refused(self):
        home = self.home / ".config" / "dockade"
        inside = home / "claude" / "marketplaces" / "x"
        inside.mkdir(parents=True)
        self.assertRefused(self.guard(inside), f"it lies inside {home}")

    def test_a_directory_holding_the_config_home_is_refused_before_it_exists(self):
        # The body's case: on a fresh host, a workspace of ~/.config could create
        # dockade/claude/plugins and dockade/claude/marketplaces/ for the next launch to load.
        config = self.home / ".config"
        config.mkdir()
        why = f"{config / 'dockade'} is inside it, and leads to {self._CONFIG}"
        self.assertRefused(self.guard(config), why)
        (config / "dockade").mkdir()
        self.assertRefused(self.guard(config), why)

    def test_the_config_home_follows_the_same_precedence_as_sc_config_home(self):
        xdg = self.root / "cfgs" / "xdg"
        explicit = self.root / "cfgs" / "explicit"
        config = self.home / ".config"
        for d in (xdg, explicit, config / "dockade"):
            d.mkdir(parents=True)
        self.assertRefused(self.guard(xdg, XDG_CONFIG_HOME=str(xdg)),
                           f"{xdg / 'dockade'} is inside it")
        self.assertAllowed(self.guard(config, XDG_CONFIG_HOME=str(xdg)))
        both = {"XDG_CONFIG_HOME": str(xdg), "DOCKADE_CONFIG_HOME": str(explicit)}
        self.assertRefused(self.guard(explicit, **both), f"that is {explicit}")
        self.assertAllowed(self.guard(xdg, **both))
        self.assertAllowed(self.guard(config, **both))

    def test_a_linked_config_dir_refuses_its_target_before_the_home_exists(self):
        dotfiles = self.root / "cfgs" / "dotfiles"
        dotfiles.mkdir(parents=True)
        (self.home / ".config").symlink_to(dotfiles)
        self.assertRefused(self.guard(dotfiles), f"{dotfiles / 'dockade'} is inside it")

    def test_a_linked_config_home_refuses_the_link_and_its_target(self):
        cfgs = self.root / "cfgs"
        config = self.home / ".config"
        config.mkdir()
        target = cfgs / "elsewhere" / "dockade"
        target.parent.mkdir(parents=True)
        (config / "dockade").symlink_to(target)
        # Dangling: the link's holder, and the dir that would hold its target.
        self.assertRefused(self.guard(config), f"{config / 'dockade'} is inside it")
        self.assertRefused(self.guard(target.parent), f"{target} is inside it")
        target.mkdir()
        self.assertRefused(self.guard(config), f"{config / 'dockade'} is inside it")
        self.assertRefused(self.guard(target), f"that is {target}")

    def test_a_link_reached_through_another_link_counts(self):
        cfgs = self.root / "cfgs"
        dot_config = cfgs / "dotfiles" / "config"
        far = cfgs / "far" / "dockade"
        dot_config.mkdir(parents=True)
        far.mkdir(parents=True)
        (self.home / ".config").symlink_to(dot_config)
        # Relative, as dotfiles managers write them: it resolves from the link's dir.
        (dot_config / "dockade").symlink_to(Path("..") / ".." / "far" / "dockade")
        self.assertRefused(self.guard(dot_config), f"{dot_config / 'dockade'} is inside it")
        self.assertRefused(self.guard(far.parent), f"{far} is inside it")

    def test_an_entry_linked_out_of_the_config_home_is_refused_where_it_lands(self):
        home = self.home / ".config" / "dockade"
        home.mkdir(parents=True)
        for entry in ("plugins", "marketplaces", "secrets", "secrets-store", "git-secrets",
                      "backups", "mcp-local"):
            with self.subTest(entry=entry):
                lands = self.root / "cfgs" / f"{entry}-dir"
                lands.mkdir(parents=True)
                (home / entry).symlink_to(lands / entry)
                self.assertRefused(self.guard(lands), f"{lands / entry} is inside it")

    def test_a_relative_config_home_is_taken_from_the_launch_directory(self):
        cfgs = self.root / "cfgs"
        (cfgs / "rel").mkdir(parents=True)
        self.assertRefused(self.guard(cfgs / "rel", cwd=cfgs,
                                      DOCKADE_CONFIG_HOME="rel/dockade"),
                           f"{cfgs / 'rel' / 'dockade'} is inside it")

    def test_dot_components_in_the_config_home_are_resolved(self):
        cfgs = self.root / "cfgs"
        (cfgs / "kept").mkdir(parents=True)
        # `.` on the walked part, and `..` after a missing component.
        for written, workspace in ((f"{cfgs}/./kept", cfgs / "kept"),
                                   (f"{cfgs}/gone/../kept/dockade", cfgs / "kept")):
            with self.subTest(written=written):
                self.assertRefused(self.guard(workspace, DOCKADE_CONFIG_HOME=written),
                                   self._CONFIG)

    def test_a_link_loop_on_the_way_ends_the_walk(self):
        loop = self.root / "cfgs" / "loop"
        loop.mkdir(parents=True)
        (loop / "l1").symlink_to("l2")
        (loop / "l2").symlink_to("l1")
        env = {"DOCKADE_CONFIG_HOME": str(loop / "l1" / "dockade")}
        self.assertRefused(self.guard(loop, **env), f"{loop / 'l1'} is inside it")
        # A refusal stops reading the walk at its first link; an unrelated workspace
        # reads it to the end, which only the hop cap brings.
        other = self.root / "cfgs" / "other"
        other.mkdir()
        self.assertAllowed(self.guard(other, **env))

    def test_the_override_lets_each_config_home_case_through(self):
        cfgs = self.root / "cfgs"
        home = self.home / ".config" / "dockade"
        (home / "claude" / "marketplaces" / "x").mkdir(parents=True)
        (home / "secrets").mkdir()
        (home / "secrets-store").mkdir()
        (home / "git-secrets").mkdir()
        dotfiles = cfgs / "dotfiles"
        dotfiles.mkdir(parents=True)
        for workspace, env in ((home, {}), (home / "claude" / "marketplaces" / "x", {}),
                               (self.home / ".config", {}),
                               (dotfiles, {"XDG_CONFIG_HOME": str(dotfiles)})):
            with self.subTest(workspace=workspace, env=env):
                self.assertRefused(self.guard(workspace, **env), self._CONFIG)
                self.assertAllowed(self.guard(workspace, ALLOW_UNSAFE_WORKSPACE="1", **env))
        proc = self.guard(home, ALLOW_UNSAFE_WORKSPACE="1")
        self.assertIn("WARNING: workspace contains 'secrets'", proc.stderr)
        self.assertIn("WARNING: workspace contains 'secrets-store'", proc.stderr)
        self.assertIn("WARNING: workspace contains 'git-secrets'", proc.stderr)

    def test_a_sibling_or_a_name_prefix_of_the_config_home_is_allowed(self):
        config = self.home / ".config"
        (config / "dockade").mkdir(parents=True)
        for name in ("dockade-old", "dock", "other"):
            (config / name).mkdir()
            with self.subTest(name=name):
                self.assertAllowed(self.guard(config / name))

    @unittest.skipIf(os.geteuid() == 0, "root enters a mode-000 directory anyway")
    def test_an_ancestor_the_guard_cannot_enter_does_not_abort_it(self):
        cfgs = self.root / "cfgs"
        locked = cfgs / "locked"
        (locked / "inner").mkdir(parents=True)
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)
        explicit = locked / "inner" / "dockade"
        proc = self.guard(cfgs, DOCKADE_CONFIG_HOME=str(explicit))
        self.assertRefused(proc, f"{locked} is inside it, and leads to {self._CONFIG}")

    def test_a_detour_through_a_directory_inside_the_workspace_is_refused(self):
        # w/sub/../../cfg ends outside w, but the agent can swap w/sub for a link
        # deeper into w and then create w/cfg, which a later launch would read.
        cfgs = self.root / "cfgs"
        workspace = cfgs / "w"
        (workspace / "sub").mkdir(parents=True)
        (cfgs / "other").mkdir()
        env = {"DOCKADE_CONFIG_HOME": f"{workspace}/sub/../../cfg"}
        self.assertRefused(self.guard(workspace, **env),
                           f"{workspace / 'sub'} is inside it, and leads to {self._CONFIG}")
        self.assertAllowed(self.guard(cfgs / "other", **env))

    def test_a_detour_through_a_missing_name_inside_the_workspace_is_refused(self):
        # The agent can create w/gone as a link, and the `..` after it then lands
        # wherever the link points.
        cfgs = self.root / "cfgs"
        workspace = cfgs / "w"
        workspace.mkdir(parents=True)
        (cfgs / "other").mkdir()
        env = {"DOCKADE_CONFIG_HOME": f"{workspace}/gone/../../cfg"}
        self.assertRefused(self.guard(workspace, **env),
                           f"{workspace / 'gone'} is inside it, and leads to {self._CONFIG}")
        self.assertAllowed(self.guard(cfgs / "other", **env))

    def test_the_marketplaces_mount_is_held_to_the_same_rule(self):
        # Its guard says it refuses what this one refuses; read-only stops the agent
        # writing a profile, not reading one.
        env = {k: v for k, v in os.environ.items()
               if k not in ("DOCKADE_CONFIG_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR",
                            "SANDBOX_MARKETPLACE_STALE_DAYS")}
        env.update(HOME=str(self.home), SANDBOX_MARKETPLACES_DIR=str(self.profile))
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _MARKETPLACE_HARNESS, "sc_marketplaces", str(LIB),
             str(self.project)],
            capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("REFUSING to mount marketplaces", proc.stderr)
        self.assertIn("that is a Windows user profile", proc.stderr)

    # Each tier's folder in the config home, and what is already in it: a workspace
    # that can write a tier's operator file writes the instructions or settings its
    # next launch appends or merges. The guard knows no launching tier, so a sibling tier's folder counts
    # as much as Claude's. The config home here is the default, outside every
    # workspace below, so only the tier walks can refuse.

    def test_a_workspace_a_tier_folder_reaches_through_a_link_is_refused(self):
        home = self.home / ".config" / "dockade"
        home.mkdir(parents=True)
        dotfiles = self.root / "cfgs" / "dotfiles"
        for tier in ("claude", "opencode", "agy"):
            with self.subTest(tier=tier):
                (dotfiles / tier).mkdir(parents=True)
                (home / tier).symlink_to(dotfiles / tier)
                self.assertRefused(self.guard(dotfiles),
                                   f"{dotfiles / tier} is inside it, and leads to {self._CONFIG}")
                (home / tier).unlink()
        self.assertAllowed(self.guard(dotfiles))

    def test_a_workspace_holding_a_link_target_in_a_tier_folder_is_refused(self):
        # Dangling too: the agent can create the file the link names. And a hidden
        # name, which a plain * would not list.
        dotfiles = self.root / "cfgs" / "dotfiles"
        dotfiles.mkdir(parents=True)
        for tier, name in (("claude", "CLAUDE.md"), ("claude", "plugins"),
                           ("claude", "marketplaces"), ("opencode", "AGENTS.md"),
                           ("agy", "AGENTS.md"), ("claude", ".hidden"), ("opencode", "..dots")):
            folder = self.home / ".config" / "dockade" / tier
            folder.mkdir(parents=True, exist_ok=True)
            target = dotfiles / f"{tier}-{name}"
            for exists in (False, True):
                with self.subTest(tier=tier, name=name, exists=exists):
                    if exists:
                        if name == "marketplaces":
                            target.mkdir()
                        else:
                            target.write_text("Mine\n")
                    (folder / name).symlink_to(target)
                    self.assertRefused(self.guard(dotfiles),
                                       f"{target} is inside it, and leads to {self._CONFIG}")
                    (folder / name).unlink()
                    if target.is_dir():
                        target.rmdir()
                    else:
                        target.unlink(missing_ok=True)
        self.assertAllowed(self.guard(dotfiles))

    # mcp-local/ holds one folder per external MCP server whose compose file the
    # operator runs on the host; walking two levels stops a workspace-linked
    # server folder or compose/env file from letting a sandbox write what the host runs.

    def test_a_workspace_an_mcp_local_server_folder_reaches_through_a_link_is_refused(self):
        mcp_local = self.home / ".config" / "dockade" / "mcp-local"
        mcp_local.mkdir(parents=True)
        dotfiles = self.root / "cfgs" / "dotfiles"
        server = dotfiles / "widgets"
        server.mkdir(parents=True)  # empty: depth-2-only cannot see it via inner files
        (mcp_local / "widgets").symlink_to(server)
        self.assertRefused(self.guard(dotfiles),
                           f"{server} is inside it, and leads to {self._CONFIG}")
        (mcp_local / "widgets").unlink()
        self.assertAllowed(self.guard(dotfiles))

    def test_a_workspace_holding_a_link_target_in_an_mcp_local_server_is_refused(self):
        dotfiles = self.root / "cfgs" / "dotfiles"
        dotfiles.mkdir(parents=True)
        server = self.home / ".config" / "dockade" / "mcp-local" / "widgets"
        server.mkdir(parents=True)
        for name in ("compose.yml", ".env", "..dots"):
            target = dotfiles / f"widgets-{name}"
            for exists in (False, True):
                with self.subTest(name=name, exists=exists):
                    try:
                        if exists:
                            target.write_text("name: dockade-local-widgets\n")
                        (server / name).symlink_to(target)
                        self.assertRefused(self.guard(dotfiles),
                                           f"{target} is inside it, and leads to {self._CONFIG}")
                    finally:
                        (server / name).unlink(missing_ok=True)
                        target.unlink(missing_ok=True)
        self.assertAllowed(self.guard(dotfiles))

    def test_a_non_directory_entry_in_mcp_local_is_walked_without_descending(self):
        mcp_local = self.home / ".config" / "dockade" / "mcp-local"
        mcp_local.mkdir(parents=True)
        (mcp_local / "README.txt").write_text("note\n")
        dotfiles = self.root / "cfgs" / "dotfiles"
        dotfiles.mkdir(parents=True)
        self.assertAllowed(self.guard(dotfiles))
        target = dotfiles / "notes.txt"
        (mcp_local / "notes.txt").symlink_to(target)
        try:
            for exists in (False, True):
                with self.subTest(exists=exists):
                    try:
                        if exists:
                            target.write_text("note\n")
                        self.assertRefused(self.guard(dotfiles),
                                           f"{target} is inside it, and leads to {self._CONFIG}")
                    finally:
                        target.unlink(missing_ok=True)
        finally:
            (mcp_local / "notes.txt").unlink(missing_ok=True)
        self.assertAllowed(self.guard(dotfiles))

    def test_the_override_lets_a_linked_mcp_local_case_through(self):
        mcp_local = self.home / ".config" / "dockade" / "mcp-local"
        (mcp_local / "widgets").mkdir(parents=True)
        dotfiles = self.root / "cfgs" / "dotfiles"
        dotfiles.mkdir(parents=True)
        (mcp_local / "widgets" / "compose.yml").symlink_to(dotfiles / "compose.yml")
        self.assertRefused(self.guard(dotfiles), self._CONFIG)
        self.assertAllowed(self.guard(dotfiles, ALLOW_UNSAFE_WORKSPACE="1"))

    # A name may hold a newline, and $(...) drops a trailing one. Each `v\n` or `odd\n`
    # below has a sibling without it, the directory a lossy read would take instead.

    def walk(self, path, **env_over) -> list[str]:
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _WALK_HARNESS, "_sc_walk_path", str(LIB), str(path)],
            capture_output=True, text=True, env={**os.environ, **env_over}, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.endswith("\0"), proc.stdout)
        return proc.stdout[:-1].split("\0")

    def test_the_walk_keeps_newlines_in_paths_and_link_targets(self):
        base = self.root / "walk"
        (base / "a\nb").mkdir(parents=True)
        (base / "t\n").mkdir()
        (base / "t").mkdir()
        (base / "a\nb" / "l").symlink_to("../t\n")
        prefix = [f"dir {p}" for p in (*reversed(base.parents[:-1]), base)]
        self.assertEqual(self.walk(f"{base}/a\nb/l/gone\n/./x\n/../y\n"), [
            *prefix, f"dir {base}/a\nb", f"link {base}/a\nb/l", f"dir {base}/t\n",
            f"stop {base}/t\n/gone\n", f"end {base}/t\n/gone\n/y\n"])
        self.assertEqual(self.walk("/"), ["end /"])

    @unittest.skipIf(os.geteuid() == 0, "root enters a mode-000 directory anyway")
    def test_a_directory_that_cannot_be_entered_stops_the_walk(self):
        locked = self.root / "locked"
        locked.mkdir(mode=0)
        self.addCleanup(locked.chmod, 0o755)
        self.assertEqual(self.walk(locked / "x")[-2:], [f"stop {locked}", f"end {locked}/x"])

    def test_a_link_that_cannot_be_read_stops_the_walk(self):
        link = self.root / "l"
        link.symlink_to(self.drive)
        stubs = self.root / "bin"
        stubs.mkdir()
        # It prints a target too, so only its status says not to follow it.
        (stubs / "readlink").write_text("#!/bin/sh\necho /etc\nexit 1\n")
        (stubs / "readlink").chmod(0o755)
        records = self.walk(link / "x", PATH=f"{stubs}{os.pathsep}{os.environ['PATH']}")
        self.assertEqual(records[-2:], [f"stop {link}", f"end {link}/x"])

    def test_a_config_home_entry_with_a_newline_in_its_name_is_walked(self):
        home = self.home / ".config" / "dockade"
        dotfiles = self.root / "cfgs" / "dotfiles"
        dotfiles.mkdir(parents=True)
        target = dotfiles / "x"
        for name in ("a\nb", "a\n"):
            for parent, entry in (("claude", name), ("mcp-local/widgets", name),
                                  ("mcp-local", name), (f"mcp-local/{name}", "compose.yml")):
                with self.subTest(parent=parent, entry=entry):
                    folder = home / parent
                    folder.mkdir(parents=True, exist_ok=True)
                    (home / parent.replace(name, "a") / entry.replace(name, "a")).mkdir(
                        parents=True, exist_ok=True)
                    self.assertAllowed(self.guard(dotfiles))
                    (folder / entry).symlink_to(target)
                    self.assertRefused(self.guard(dotfiles),
                                       f"{target} is inside it, and leads to {self._CONFIG}")
                    shutil.rmtree(home)

    def test_a_config_home_entry_linked_through_a_newline_name_is_followed(self):
        cfgs = self.root / "cfgs"
        dotfiles = cfgs / "dotfiles"
        below = cfgs / "p\nq" / "w"
        for folder in (dotfiles, below, cfgs / "p", cfgs / "odd", cfgs / "odd\nname"):
            folder.mkdir(parents=True)
        (cfgs / "odd\nname" / "l").symlink_to(dotfiles / "x")
        (cfgs / "odd\n").symlink_to(dotfiles / "x")
        entry = self.home / ".config" / "dockade" / "claude" / "CLAUDE.md"
        entry.parent.mkdir(parents=True)
        for target, workspace, inside in (
                (cfgs / "odd\nname" / "l", dotfiles, dotfiles / "x"),
                (cfgs / "odd\n", dotfiles, dotfiles / "x"),
                (below / "x", below, below / "x")):
            with self.subTest(target=target):
                entry.symlink_to(target)
                self.assertRefused(self.guard(workspace),
                                   f"{inside} is inside it, and leads to {self._CONFIG}")
                entry.unlink()
                self.assertAllowed(self.guard(workspace))

    def test_a_workspace_whose_name_ends_in_a_newline_is_itself(self):
        odd = self.root / "work" / "v\n"
        odd.mkdir(parents=True)
        (self.root / "work" / "v").symlink_to(self.home)
        proc = self.guard(odd)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, f"{odd}\n")

    def test_a_dotdot_after_a_link_returns_to_the_links_own_directory(self):
        # As the operator's shell would `cd`, unlike the marketplaces path.
        (self.root / "work" / "near").mkdir(parents=True)
        (self.root / "work" / "link").symlink_to(self.project)
        proc = self.guard(f"{self.root}/work/link/../near")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, f"{self.root}/work/near\n")

    def test_a_home_whose_name_ends_in_a_newline_is_refused_as_the_home(self):
        odd = self.root / "home" / "v\n"
        odd.mkdir()
        (self.root / "home" / "v").mkdir()
        self.assertRefused(self.guard(odd, HOME=str(odd)), "that is your home directory")

    def test_a_home_that_cannot_be_entered_still_refuses_its_parent(self):
        parent = self.root / "cfgs"
        parent.mkdir()
        self.assertRefused(self.guard(parent, HOME=str(parent / "gone")),
                           f"your home directory ({parent / 'gone'}) is inside it")

    def assertRefusedForGood(self, proc, why):
        """Refused by a rule the override does not lift, so it is not offered."""
        self.assertRefused(proc, why)
        self.assertIn("ALLOW_UNSAFE_WORKSPACE does not change this", proc.stderr)
        self.assertNotIn("set ALLOW_UNSAFE_WORKSPACE=1", proc.stderr)

    def test_a_config_home_whose_name_ends_in_a_newline_is_refused(self):
        plain = self.root / "work" / "app"
        plain.mkdir(parents=True)
        for over in ({}, {"ALLOW_UNSAFE_WORKSPACE": "1"}):
            for name in ("cfg\n", "cfg\n\n"):
                with self.subTest(over=over, name=name):
                    proc = self.guard(plain, DOCKADE_CONFIG_HOME=str(self.root / name), **over)
                    self.assertRefusedForGood(proc, "ends in a newline")
            self.assertAllowed(self.guard(plain, DOCKADE_CONFIG_HOME=f"{self.root}/c\nfg", **over))

    def test_a_workspace_that_cannot_be_entered_is_refused(self):
        for over in ({}, {"ALLOW_UNSAFE_WORKSPACE": "1"}):
            with self.subTest(over=over):
                self.assertRefusedForGood(self.guard(self.root / "gone", **over),
                                          "it is not a directory that can be entered.")


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class WorkspaceMountTests(unittest.TestCase):
    """``sc_workspace_mount`` naming ``/workspace/<folder-name>`` from the guard's path.

    Run after ``sc_guard_workspace``, as the launchers run it, so the name is taken
    from the canonical path the guard resolved."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home" / "alice"
        self.home.mkdir(parents=True)

    def mount(self, workspace: Path, **env_over: str):
        env = {k: v for k, v in os.environ.items()
               if k not in ("ALLOW_UNSAFE_WORKSPACE", "XDG_RUNTIME_DIR", "CDPATH",
                            "DOCKADE_CONFIG_HOME", "XDG_CONFIG_HOME")}
        env.update(HOME=str(self.home), **env_over)
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _MOUNT_HARNESS, "sc_workspace_mount", str(LIB), str(workspace)],
            capture_output=True, text=True, env=env, timeout=60)

    def folder(self, name: str) -> Path:
        path = self.root / "src" / name
        path.mkdir(parents=True)
        return path

    def assertRefused(self, proc, workspace: Path | str, name: str):
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertIn(f"REFUSING to mount workspace: {workspace}\n", proc.stderr)
        self.assertIn(f"Its folder name '{name}' cannot be its path in the sandbox",
                      proc.stderr)
        self.assertIn("a usable name starts with an ASCII letter, a digit\n"
                      "  or '_', and holds only those, '.' and '-'. Rename the folder",
                      proc.stderr)

    def test_a_usable_name_mounts_under_workspace(self):
        for name in ("dockade", "my_repo", "a.b", "_x", "x-", "Acme9"):
            with self.subTest(name=name):
                proc = self.mount(self.folder(name))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout, f"/workspace/{name}\n")

    def test_a_symlink_is_named_by_its_target(self):
        link = self.root / "link-name"
        link.symlink_to(self.folder("target-name"))
        proc = self.mount(link)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "/workspace/target-name\n")

    def test_a_name_docker_or_the_agent_cannot_use_is_refused(self):
        # Each is outside the rule at a different place: the first character ('-',
        # '.', a non-ASCII letter), a later one (a space, ':', a non-ASCII letter),
        # and the whole name ('.', '..' are never folder names on disk).
        for name in ("-x", ".dotfiles", "acme widgets", "a:b", "\u00e9t\u00e9",
                     "caf\u00e9", "x\ty"):
            with self.subTest(name=name):
                workspace = self.folder(name)
                self.assertRefused(self.mount(workspace), workspace, name)

    def test_the_override_does_not_reach_the_rule(self):
        workspace = self.folder(".dotfiles")
        self.assertRefused(self.mount(workspace, ALLOW_UNSAFE_WORKSPACE="1"),
                           workspace, ".dotfiles")
        # `/` passes the guard under the override, and has no folder name at all.
        self.assertRefused(self.mount(Path("/"), ALLOW_UNSAFE_WORKSPACE="1"), "/", "")

    def assertRefusedColon(self, proc, workspace: Path):
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(
            proc.stderr,
            f"REFUSING to mount workspace: {workspace}\n"
            "  Its path contains ':', which docker -v cannot mount. Rename that directory\n"
            "  or move the repo; ALLOW_UNSAFE_WORKSPACE does not change this.\n")

    def test_a_colon_in_a_parent_directory_is_refused(self):
        workspace = self.root / "a:b" / "proj"
        workspace.mkdir(parents=True)
        link = self.root / "clean-link"
        link.symlink_to(workspace)
        for path, env_over in ((workspace, {}),
                               (workspace, {"ALLOW_UNSAFE_WORKSPACE": "1"}),
                               (link, {})):
            with self.subTest(path=path, env_over=env_over):
                self.assertRefusedColon(self.mount(path, **env_over), workspace)

    def test_a_symlink_with_a_colon_to_a_clean_path_is_accepted(self):
        clean = self.folder("proj")
        link = self.root / "a:b"
        link.symlink_to(clean)
        proc = self.mount(link)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "/workspace/proj\n")

    def test_the_workspace_argument_is_required(self):
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", 'set -euo pipefail; source "$1"; sc_workspace_mount',
             "sc_workspace_mount", str(LIB)],
            capture_output=True, text=True, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("sc_workspace_mount needs the canonical workspace", proc.stderr)


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class MarketplaceWorkspaceOverlapTests(unittest.TestCase):
    """``sc_marketplaces`` against the workspace it is launched beside.

    The workspace is mounted read-write, so a marketplaces directory that shares
    files with it is writable through ``/workspace`` whatever its own ``:ro`` says."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.workspace = self.root / "work" / "app"
        self.workspace.mkdir(parents=True)

    def mount(self, marketplaces: Path | str | None, workspace: Path | None = None,
              *, cwd: Path | None = None, **overrides: str):
        """Runs ``sc_marketplaces``; ``marketplaces=None`` leaves the default path."""
        env = {k: v for k, v in os.environ.items()
               if k not in ("DOCKADE_CONFIG_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR",
                            "SANDBOX_MARKETPLACES_DIR", "SANDBOX_MARKETPLACE_STALE_DAYS",
                            "CDPATH")}
        env.update(HOME="/nonexistent-home", **overrides)
        if marketplaces is not None:
            env["SANDBOX_MARKETPLACES_DIR"] = str(marketplaces)
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _MARKETPLACE_HARNESS, "sc_marketplaces", str(LIB),
             str(workspace or self.workspace)],
            capture_output=True, text=True, env=env, cwd=cwd, timeout=60)

    def elsewhere(self, *parts: str) -> Path:
        """A directory outside the workspace, created."""
        path = self.root.joinpath("elsewhere", *parts)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def assert_refused_on_the_way(self, proc, what: str):
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertIn("REFUSING to mount marketplaces", proc.stderr)
        self.assertIn(f"{what} on the way to it is inside the workspace "
                      f"({self.workspace}), which is mounted read-write.", proc.stderr)

    def assert_refused_for_link(self, proc, link: Path):
        self.assert_refused_on_the_way(proc, f"the link {link}")

    def assert_refused_for_directory(self, proc, directory: Path):
        self.assert_refused_on_the_way(proc, f"the directory {directory}")

    def test_the_workspace_itself_is_refused(self):
        proc = self.mount(self.workspace)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("REFUSING to mount marketplaces", proc.stderr)
        self.assertIn("that is the workspace", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_a_directory_inside_the_workspace_is_refused(self):
        inside = self.workspace / "vendor" / "marketplaces"
        inside.mkdir(parents=True)
        proc = self.mount(inside)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"it is inside the workspace ({self.workspace})", proc.stderr)

    def test_a_directory_holding_the_workspace_is_refused(self):
        proc = self.mount(self.root / "work")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"the workspace ({self.workspace}) is inside it", proc.stderr)

    def test_a_symlink_into_the_workspace_is_refused_by_its_target(self):
        link = self.root / "link"
        link.symlink_to(self.workspace)
        proc = self.mount(link)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("that is the workspace", proc.stderr)

    def test_everything_is_inside_a_root_workspace(self):
        # No launcher reaches this: ALLOW_UNSAFE_WORKSPACE=1 lets `/` past the
        # workspace guard, but sc_workspace_mount still refuses it, having no folder
        # name. Kept should that change, since the override must not take this rule
        # with it.
        mkt = self.root / "marketplaces"
        mkt.mkdir()
        proc = self.mount(mkt, Path("/"))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("it is inside the workspace (/)", proc.stderr)

    def test_a_link_reached_through_a_newline_name_counts(self):
        via = self.workspace / "via"
        via.symlink_to(self.elsewhere("mk"))
        odd = self.elsewhere("odd\nname")
        self.elsewhere("odd")
        (odd / "l").symlink_to(via)
        self.assert_refused_for_link(self.mount(odd / "l"), via)

    def test_a_directory_whose_name_ends_in_a_newline_is_mounted_as_itself(self):
        odd = self.elsewhere("v\n")
        (odd.parent / "v").symlink_to(self.workspace)
        proc = self.mount(odd)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, f"-v\n{odd}:/marketplaces:ro\n")

    @unittest.skipIf(os.geteuid() == 0, "root enters a mode-000 directory anyway")
    def test_a_directory_that_cannot_be_entered_is_refused(self):
        locked = self.elsewhere("locked")
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)
        proc = self.mount(locked)
        self.assertEqual((proc.returncode, proc.stdout), (1, ""), proc.stderr)
        self.assertIn(f"REFUSING to mount marketplaces: {locked}\n  it cannot be entered.\n",
                      proc.stderr)

    def test_a_sibling_directory_and_a_name_prefix_are_mounted(self):
        # `app-marketplaces` shares a prefix with `app` and nothing else.
        for name in ("marketplaces", "app-marketplaces"):
            with self.subTest(name=name):
                mkt = self.root / "work" / name
                mkt.mkdir()
                proc = self.mount(mkt)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.split(), ["-v", f"{mkt}:/marketplaces:ro"])

    def test_a_link_the_workspace_holds_to_a_directory_outside_it_is_refused(self):
        # The agent could replace the link with a real directory, which a later
        # launch from another workspace, with the same variable, would mount.
        link = self.workspace / "mk"
        link.symlink_to(self.elsewhere("mk"))
        self.assert_refused_for_link(self.mount(link), link)

    def test_a_link_reached_through_another_link_counts(self):
        # A dotfiles-style relative link outside the workspace whose target runs
        # through a link the workspace holds.
        inner = self.workspace / "via"
        inner.symlink_to(Path("..", "..", "elsewhere"))
        self.elsewhere("mk")
        outer = self.root / "dotfiles-mk"
        outer.symlink_to(Path("work", "app", "via", "mk"))
        self.assert_refused_for_link(self.mount(outer), inner)

    def test_the_first_link_the_workspace_holds_is_named(self):
        first = self.workspace / "first"
        second = self.workspace / "second"
        first.symlink_to("second")
        second.symlink_to(self.elsewhere())
        self.elsewhere("mk")
        proc = self.mount(first / "mk")
        self.assert_refused_for_link(proc, first)
        self.assertNotIn(f"the link {second} ", proc.stderr)

    def test_a_resolved_path_inside_the_workspace_reports_that_rather_than_the_link(self):
        link = self.workspace / "mk"
        link.symlink_to(self.workspace / "vendor")
        (self.workspace / "vendor").mkdir()
        proc = self.mount(link)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"it is inside the workspace ({self.workspace})", proc.stderr)
        self.assertNotIn("the link", proc.stderr)

    def test_a_relative_directory_is_walked_from_the_launch_directory(self):
        link = self.workspace / "mk"
        link.symlink_to(self.elsewhere("mk"))
        self.assert_refused_for_link(self.mount("app/mk", cwd=self.root / "work"), link)

    def test_cdpath_does_not_steer_a_relative_directory(self):
        # With CDPATH a plain `cd mk` would land in the decoy and print it, so
        # the walk and the mount would disagree.
        target = self.elsewhere("mk")
        (self.root / "work" / "mk").symlink_to(target)
        decoy = self.root / "decoy"
        (decoy / "mk").mkdir(parents=True)
        proc = self.mount("mk", cwd=self.root / "work", CDPATH=str(decoy))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.split(), ["-v", f"{target}:/marketplaces:ro"])

    def test_the_default_directory_is_walked_too(self):
        # The workspace guard walks it as well, but yields to ALLOW_UNSAFE_WORKSPACE;
        # this rule does not.
        home = self.workspace / "dockade"
        home.symlink_to(self.elsewhere("dockade"))
        self.elsewhere("dockade", "claude", "marketplaces")
        proc = self.mount(None, DOCKADE_CONFIG_HOME=str(home))
        self.assert_refused_for_link(proc, home)

    def test_the_default_path_is_under_claude_and_ignores_legacy_path(self):
        xdg = self.root / "xdg"
        explicit = self.root / "explicit"
        legacy = explicit / "marketplaces"
        legacy.mkdir(parents=True)
        # Legacy top-level marketplaces is ignored; claude/marketplaces is mounted.
        proc = self.mount(None, DOCKADE_CONFIG_HOME=str(explicit))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "")

        mkt = explicit / "claude" / "marketplaces"
        mkt.mkdir(parents=True)
        proc = self.mount(None, DOCKADE_CONFIG_HOME=str(explicit))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.split(), ["-v", f"{mkt}:/marketplaces:ro"])

        xdg_mkt = xdg / "dockade" / "claude" / "marketplaces"
        xdg_mkt.mkdir(parents=True)
        proc = self.mount(None, XDG_CONFIG_HOME=str(xdg))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.split(), ["-v", f"{xdg_mkt}:/marketplaces:ro"])

    def test_a_refusal_names_the_new_default_path(self):
        cfg = self.root / "cfg"
        proc = self.mount(self.workspace, DOCKADE_CONFIG_HOME=str(cfg))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"default: {cfg / 'claude' / 'marketplaces'}", proc.stderr)

    def test_a_dotdot_after_a_link_is_taken_physically(self):
        # lnk/../mk names out/mk; physically it is the link target's parent's mk.
        out = self.root / "out"
        (out / "mk").mkdir(parents=True)
        with self.subTest("the physical route passes a link the workspace holds"):
            hop = self.workspace / "hop"
            hop.symlink_to(self.elsewhere("held"))
            self.elsewhere("held", "sub")
            self.elsewhere("held", "mk")
            (out / "lnk").symlink_to(hop / "sub")
            self.assert_refused_for_link(self.mount(out / "lnk" / ".." / "mk"), hop)
        with self.subTest("the physical directory is the one mounted"):
            self.elsewhere("free", "sub")
            target = self.elsewhere("free", "mk")
            (out / "lnk2").symlink_to(self.root / "elsewhere" / "free" / "sub")
            proc = self.mount(out / "lnk2" / ".." / "mk")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.split(), ["-v", f"{target}:/marketplaces:ro"])

    def test_a_detour_through_a_directory_inside_the_workspace_is_refused(self):
        # app/sub/../../mk ends outside the workspace, but the agent can swap
        # app/sub for a link deeper into it and then create app/mk.
        (self.workspace / "sub").mkdir()
        (self.root / "work" / "mk").mkdir()
        proc = self.mount(f"{self.workspace}/sub/../../mk")
        self.assert_refused_for_directory(proc, self.workspace / "sub")

    def test_a_link_whose_target_detours_through_the_workspace_is_refused(self):
        (self.workspace / "sub").mkdir()
        (self.root / "work" / "mk").mkdir()
        outer = self.root / "dotfiles-mk"
        outer.symlink_to(Path("work", "app", "sub", "..", "..", "mk"))
        self.assert_refused_for_directory(self.mount(outer), self.workspace / "sub")

    def test_a_detour_the_agent_cannot_swap_still_mounts(self):
        # Through a directory outside the workspace, through the workspace itself,
        # whose mount point the agent cannot replace, and through `app-x`, which
        # shares a prefix with `app` and nothing else.
        target = self.root / "work" / "mk"
        target.mkdir()
        self.elsewhere("x")
        (self.root / "work" / "app-x").mkdir()
        for written in (f"{self.root}/elsewhere/x/../../work/mk",
                        f"{self.workspace}/../mk",
                        f"{self.root}/work/app-x/../mk"):
            with self.subTest(written=written):
                proc = self.mount(written)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.split(), ["-v", f"{target}:/marketplaces:ro"])

    def test_links_outside_the_workspace_still_mount_their_target(self):
        # `app-link` shares a prefix with `app` and nothing else.
        target = self.elsewhere("mk")
        for name in ("mk-link", "app-link"):
            with self.subTest(name=name):
                link = self.root / "work" / name
                link.symlink_to(target)
                proc = self.mount(link)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.split(), ["-v", f"{target}:/marketplaces:ro"])

    def test_the_workspace_argument_is_required(self):
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", 'set -euo pipefail; source "$1"; sc_marketplaces',
             "sc_marketplaces", str(LIB)],
            capture_output=True, text=True, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("sc_marketplaces needs the canonical workspace", proc.stderr)


_FRESHNESS_HARNESS = (
    'set -euo pipefail; source "$1"; sc_marketplaces "$2"; '
    'printf "ARG=%s\\n" "${SC_MARKETPLACE_ARGS[@]}"; '
    'printf "DESC=%s\\n" "$SC_MARKETPLACE_DESC"; '
    'for _l in ${SC_MARKETPLACE_LINES[@]+"${SC_MARKETPLACE_LINES[@]}"}; do '
    'printf "LINE=%s\\n" "$_l"; done'
)


@unittest.skipUnless((_BASH and _GIT) or _STRICT, "bash or git is not installed")
class MarketplaceFreshnessTests(unittest.TestCase):
    """``_sc_marketplace_freshness`` via ``sc_marketplaces`` on fixture git checkouts."""

    NOW = int(time.time())
    RECENT_TS = NOW - 2 * 86400
    OLD_TS = NOW - 30 * 86400

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.workspace = self.root / "work" / "app"
        self.workspace.mkdir(parents=True)
        self.markets = self.root / "markets"
        self.markets.mkdir()

    def _git_env(self, ts: int | None = None) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(
            GIT_AUTHOR_NAME="Acme Bot",
            GIT_AUTHOR_EMAIL="bot@acme.invalid",
            GIT_COMMITTER_NAME="Acme Bot",
            GIT_COMMITTER_EMAIL="bot@acme.invalid",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL="/dev/null",
        )
        if ts is not None:
            env["GIT_AUTHOR_DATE"] = f"{ts} +0000"
            env["GIT_COMMITTER_DATE"] = f"{ts} +0000"
        return env

    def _git(self, cwd: Path, *args: str, ts: int | None = None) -> str:
        proc = subprocess.run(  # noqa: S603
            [_GIT, "-C", str(cwd), *args],
            capture_output=True, text=True, check=True, timeout=30,
            env=self._git_env(ts))
        return proc.stdout.strip()

    def _manifest(self, where: Path, name: str = "widgets") -> None:
        (where / ".claude-plugin").mkdir(parents=True, exist_ok=True)
        (where / ".claude-plugin" / "marketplace.json").write_text(
            json.dumps({"name": name, "plugins": []}))

    def _make_remote_and_clone(self, name: str = "widgets", *, clone_dest: Path | None = None,
                               commit_ts: int | None = None) -> tuple[Path, Path, str]:
        remote = self.root / f"remote-{name}.git"
        remote.mkdir()
        self._git(remote, "init", "--bare", "-q")
        src = self.root / f"src-{name}"
        src.mkdir()
        self._git(src, "init", "-q", "-b", "main")
        self._manifest(src, name)
        self._git(src, "add", ".")
        self._git(src, "commit", "-q", "-m", "init", ts=commit_ts or self.RECENT_TS)
        self._git(src, "remote", "add", "origin", f"file://{remote}")
        self._git(src, "push", "-q", "-u", "origin", "main")
        self._git(remote, "symbolic-ref", "HEAD", "refs/heads/main")
        head = self._git(src, "rev-parse", "HEAD")

        dest = clone_dest or (self.markets / name)
        subprocess.run(  # noqa: S603
            [_GIT, "clone", "-q", f"file://{remote}", str(dest)],
            capture_output=True, text=True, check=True, timeout=30,
            env=self._git_env())
        return remote, dest, head

    def _advance_remote(self, name: str, count: int = 1) -> None:
        src = self.root / f"src-{name}"
        for i in range(count):
            (src / f"extra-{i}.txt").write_text(f"change {i}\n")
            self._git(src, "add", ".")
            self._git(src, "commit", "-q", "-m", f"c{i}", ts=self.RECENT_TS + i + 1)
        self._git(src, "push", "-q", "origin", "main")

    def _set_reflog_ts(self, repo: Path, ts: int | str) -> None:
        logs_head = repo / ".git" / "logs" / "HEAD"
        logs_head.parent.mkdir(parents=True, exist_ok=True)
        sha = "1" * 40
        logs_head.write_text(
            f"{'0' * 40} {sha} Acme <a@acme.invalid> {ts} +0000\tclone: from local\n")

    def _run(self, markets: Path | None = None, *, extra_env: dict[str, str] | None = None,
             timeout: int = 30) -> tuple[subprocess.CompletedProcess, list[str], list[str], str]:
        env = {k: v for k, v in os.environ.items()
               if k not in ("DOCKADE_CONFIG_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR",
                            "SANDBOX_MARKETPLACES_DIR", "SANDBOX_MARKETPLACE_STALE_DAYS",
                            "SANDBOX_MARKETPLACE_STATUS", "CDPATH")
               and not k.startswith("GIT_")}
        env["HOME"] = "/nonexistent-home"
        if markets is not None:
            env["SANDBOX_MARKETPLACES_DIR"] = str(markets)
        else:
            env["SANDBOX_MARKETPLACES_DIR"] = str(self.markets)
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(  # noqa: S603
            [_BASH, "-c", _FRESHNESS_HARNESS, "sc_marketplaces", str(LIB), str(self.workspace)],
            capture_output=True, text=True, env=env, timeout=timeout)
        args = [line[4:] for line in proc.stdout.splitlines() if line.startswith("ARG=")]
        lines = [line[5:] for line in proc.stdout.splitlines() if line.startswith("LINE=")]
        status = ""
        for i, arg in enumerate(args):
            if arg == "-e" and i + 1 < len(args) and args[i + 1].startswith("SANDBOX_MARKETPLACE_STATUS="):
                status = args[i + 1].split("=", 1)[1]
        return proc, args, lines, status

    def _no_git_path(self) -> str:
        bin_dir = self.root / "nogit-bin"
        bin_dir.mkdir()
        for tool in (
            "bash", "cat", "chmod", "cut", "date", "dirname", "basename",
            "env", "find", "grep", "head", "ls", "mkdir", "mktemp", "pwd",
            "readlink", "realpath", "rm", "sed", "sort", "stat", "tail",
            "tr", "wc",
        ):
            found = shutil.which(tool)
            if found:
                (bin_dir / tool).symlink_to(found)
        return str(bin_dir)

    def _git_shim(self, name: str, unset_var: str) -> str:
        shim_dir = self.root / f"shim-{name}"
        shim_dir.mkdir(exist_ok=True)
        shim = shim_dir / "git"
        shim.write_text(f'#!/bin/sh\nunset {unset_var}\nexec "{_GIT}" "$@"\n')
        shim.chmod(0o755)
        return f"{shim_dir}:{os.environ['PATH']}"

    def test_fetch_head_non_empty_fresh_and_stale(self):
        _, repo, head = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        self._git(repo, "fetch", "-q")
        fh = repo / ".git" / "FETCH_HEAD"
        self.assertGreater(fh.stat().st_size, 0)
        os.utime(fh, (self.RECENT_TS, self.RECENT_TS))

        proc, args, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(args[:2], ["-v", f"{self.markets}:/marketplaces:ro"])
        self.assertEqual(len(lines), 1)
        self.assertIn(head[:7], lines[0])
        self.assertIn("last fetch ", lines[0])
        self.assertIn("0 behind", lines[0])
        self.assertTrue(status.startswith(f"acme/{head[:7]}/"), status)
        self.assertTrue(status.endswith("/0/0"), status)

        os.utime(fh, (self.OLD_TS, self.OLD_TS))
        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("NOTE: marketplace 'acme'", proc.stderr)
        self.assertIn("older than 14d", proc.stderr)
        self.assertIn("git pull", proc.stderr)
        self.assertTrue(status.endswith("/0/1"), status)

    def test_fetch_head_empty_reports_failed_and_notes_even_at_threshold_zero(self):
        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        (repo / ".git" / "FETCH_HEAD").write_text("")
        proc, _, lines, status = self._run(extra_env={"SANDBOX_MARKETPLACE_STALE_DAYS": "0"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("last fetch failed", lines[0])
        self.assertIn("last fetch looks failed", proc.stderr)
        self.assertIn("/failed/0/1", status)

    def test_fetch_head_absent_uses_reflog_date_or_warns_when_missing(self):
        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        fh = repo / ".git" / "FETCH_HEAD"
        if fh.exists():
            fh.unlink()

        self._set_reflog_ts(repo, self.RECENT_TS)
        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertIn("never fetched (cloned ", lines[0])
        self.assertIn("/never/0/0", status)

        self._set_reflog_ts(repo, self.OLD_TS)
        proc, _, _, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("never fetched and clone is older than 14d", proc.stderr)
        self.assertIn("/never/0/1", status)

        (repo / ".git" / "logs" / "HEAD").unlink()
        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("never fetched", lines[0])
        self.assertIn("date unknown", proc.stderr)
        self.assertIn("/never/0/1", status)

    def test_fifo_on_logs_head_is_not_opened_and_treated_as_absent(self):
        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        fh = repo / ".git" / "FETCH_HEAD"
        if fh.exists():
            fh.unlink()
        logs_head = repo / ".git" / "logs" / "HEAD"
        logs_head.unlink()
        os.mkfifo(logs_head)
        self.assertTrue(stat.S_ISFIFO(logs_head.lstat().st_mode))

        proc, _, lines, status = self._run(timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("never fetched", lines[0])
        self.assertNotIn("(cloned ", lines[0])
        self.assertIn("date unknown", proc.stderr)
        self.assertIn("/never/0/1", status)

    def test_symlinks_on_fetch_head_and_logs_head_are_ignored(self):
        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        target = self.root / "decoy-file"
        target.write_text("non-empty decoy\n")
        os.utime(target, (self.RECENT_TS, self.RECENT_TS))
        fh = repo / ".git" / "FETCH_HEAD"
        if fh.exists():
            fh.unlink()
        fh.symlink_to(target)

        logs_head = repo / ".git" / "logs" / "HEAD"
        logs_head.unlink()
        logs_decoy = self.root / "logs-decoy"
        logs_decoy.write_text(
            f"{'0' * 40} {'1' * 40} Acme <a@acme.invalid> {self.RECENT_TS} +0000\tclone: from local\n")
        logs_head.symlink_to(logs_decoy)

        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("never fetched", lines[0])
        self.assertNotIn("(cloned ", lines[0])
        self.assertIn("/never/0/1", status)

    def test_behind_upstream_and_no_upstream_and_missing_upstream_ref(self):
        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        self._advance_remote("acme", 2)
        self._git(repo, "fetch", "-q")
        os.utime(repo / ".git" / "FETCH_HEAD", (self.RECENT_TS, self.RECENT_TS))

        proc, _, lines, status = self._run(extra_env={"SANDBOX_MARKETPLACE_STALE_DAYS": "0"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("2 behind", lines[0])
        self.assertIn("2 commit(s) behind upstream", proc.stderr)
        self.assertTrue(status.endswith("/2/1"), status)

        # Configured upstream whose tracking ref is missing -> no upstream.
        ref = self._git(repo, "rev-parse", "--symbolic-full-name", "@{u}")
        self._git(repo, "update-ref", "-d", ref)
        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertIn("no upstream", lines[0])
        self.assertTrue(status.endswith("/-/0"), status)

        # Unset upstream -> no upstream.
        self._git(repo, "branch", "--unset-upstream")
        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertIn("no upstream", lines[0])
        self.assertTrue(status.endswith("/-/0"), status)

    def test_single_layout_uses_dot_key(self):
        _, repo, head = self._make_remote_and_clone(
            "solo", clone_dest=self.root / "single-mkt", commit_ts=self.RECENT_TS)
        self._git(repo, "fetch", "-q")
        os.utime(repo / ".git" / "FETCH_HEAD", (self.RECENT_TS, self.RECENT_TS))
        proc, _, lines, status = self._run(markets=repo)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertTrue(lines[0].startswith(f"  .: {head[:7]} "), lines[0])
        self.assertTrue(status.startswith(f"./{head[:7]}/"), status)

    def test_non_git_child_stray_dir_enclosing_repo_empty_git_and_unborn_head(self):
        # Enclosing repo above self.markets.
        self._git(self.root, "init", "-q")
        # Non-git marketplace child (has manifest, no .git).
        self._manifest(self.markets / "plain", "plain")
        # Stray dir without manifest -> ignored completely.
        (self.markets / "stray").mkdir()
        # Child with empty .git dir -> unreadable (stopped by ceiling).
        empty_git = self.markets / "empty-git"
        self._manifest(empty_git, "empty-git")
        (empty_git / ".git").mkdir()
        # Unborn HEAD -> unreadable.
        unborn = self.markets / "unborn"
        unborn.mkdir()
        self._git(unborn, "init", "-q")
        self._manifest(unborn, "unborn")

        proc, args, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(args, ["-v", f"{self.markets}:/marketplaces:ro"])
        self.assertEqual(status, "")
        self.assertIn("  plain: not a git checkout", lines)
        self.assertIn("  empty-git: unreadable", lines)
        self.assertIn("  unborn: unreadable", lines)
        self.assertFalse(any("stray" in line for line in lines), lines)

        # Single layout inside an enclosing repo without its own .git -> not a git checkout.
        single = self.root / "single-nogit"
        self._manifest(single, "single-nogit")
        proc, args, lines, status = self._run(markets=single)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(args, ["-v", f"{single}:/marketplaces:ro"])
        self.assertEqual(status, "")
        self.assertEqual(lines, ["  .: not a git checkout"])

    def test_core_worktree_elsewhere_is_unreadable(self):
        _, repo, _ = self._make_remote_and_clone("moved", commit_ts=self.RECENT_TS)
        other = self.root / "elsewhere"
        other.mkdir()
        self._git(repo, "config", "core.worktree", str(other))
        proc, args, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(args, ["-v", f"{self.markets}:/marketplaces:ro"])
        self.assertEqual(status, "")
        self.assertEqual(lines, ["  moved: unreadable"])

    def test_a_checkout_whose_name_ends_in_a_newline_does_not_report_its_sibling(self):
        # git's own answer loses the newline too, so no status is the honest one.
        self._make_remote_and_clone("acme", clone_dest=self.workspace)
        odd = self.workspace.with_name(f"{self.workspace.name}\n")
        shutil.copytree(self.workspace, odd)
        (self.markets / "acme").symlink_to(odd)
        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((lines, status), (["  acme: unreadable"], ""))

    def test_a_checkout_that_cannot_be_entered_is_unreadable_and_the_next_is_read(self):
        _, repo, _ = self._make_remote_and_clone("acme")
        self._make_remote_and_clone("widgets")
        harness = _FRESHNESS_HARNESS.replace('source "$1"; ', 'source "$1"; ' + _FAIL_REAL_DIR)
        with mock.patch.dict(globals(), _FRESHNESS_HARNESS=harness):
            proc, _, lines, status = self._run(extra_env={"FAIL_DIR": str(repo)})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(lines[0], "  acme: unreadable")
        self.assertEqual(len(lines), 2, lines)
        self.assertTrue(status.startswith("widgets/"), status)

    def test_bad_child_names_are_not_printed_and_good_sibling_stays_intact(self):
        _, repo, head = self._make_remote_and_clone("good", commit_ts=self.RECENT_TS)
        self._git(repo, "fetch", "-q")
        os.utime(repo / ".git" / "FETCH_HEAD", (self.RECENT_TS, self.RECENT_TS))
        for bad in ("a`b", "a b", "a;b", "a\nb", "abc\n", "caf\u00e9"):
            self._manifest(self.markets / bad, "bad")

        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(lines.count("  (skipped: directory name is outside [A-Za-z0-9._-])"), 6)
        for bad in ("a`b", "a b", "a;b", "a\nb", "abc\n", "caf\u00e9"):
            self.assertNotIn(bad, proc.stdout)
            self.assertNotIn(bad, proc.stderr)
        self.assertTrue(status.startswith(f"good/{head[:7]}/"), status)
        self.assertNotIn(";", status)

    def test_threshold_zero_disables_age_notes_only(self):
        _, repo, _ = self._make_remote_and_clone("aged", commit_ts=self.OLD_TS)
        self._git(repo, "fetch", "-q")
        os.utime(repo / ".git" / "FETCH_HEAD", (self.OLD_TS, self.OLD_TS))
        proc, _, _, status = self._run(extra_env={"SANDBOX_MARKETPLACE_STALE_DAYS": "0"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertTrue(status.endswith("/0/0"), status)

        # Absent FETCH_HEAD and no reflog at threshold 0 -> no age NOTE.
        (repo / ".git" / "FETCH_HEAD").unlink()
        (repo / ".git" / "logs" / "HEAD").unlink()
        proc, _, _, status = self._run(extra_env={"SANDBOX_MARKETPLACE_STALE_DAYS": "0"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertIn("/never/0/0", status)

    def test_malformed_threshold_refuses_even_without_git_or_dir(self):
        nogit = self._no_git_path()
        absent = self.root / "does-not-exist"
        for bad in ("08", "00", "-1", "1.5", "abc", "1000000000000", " 14"):
            with self.subTest(value=bad):
                proc, _, _, _ = self._run(
                    markets=absent,
                    extra_env={"SANDBOX_MARKETPLACE_STALE_DAYS": bad, "PATH": nogit})
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("SANDBOX_MARKETPLACE_STALE_DAYS", proc.stderr)
                self.assertNotIn("command not found", proc.stderr)

    def test_no_git_on_path_emits_no_lines_notes_or_status(self):
        self._make_remote_and_clone("acme", commit_ts=self.OLD_TS)
        nogit = self._no_git_path()
        proc, args, lines, status = self._run(extra_env={"PATH": nogit})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("command not found", proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(args, ["-v", f"{self.markets}:/marketplaces:ro"])
        self.assertEqual(lines, [])
        self.assertEqual(status, "")

    def test_config_markers_never_run_and_abbrev_is_fixed(self):
        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        marker = self.root / "marker"
        hook = self.root / "hook.sh"
        hook.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n")
        hook.chmod(0o755)
        raw = self._git(repo, "cat-file", "commit", "HEAD")
        header, body = raw.split("\n\n", 1)
        signed = (f"{header}\n"
                  "gpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----\n\n"
                  f"{body}\n")
        sig_sha = subprocess.run(  # noqa: S603
            [_GIT, "-C", str(repo), "hash-object", "-t", "commit", "-w", "--stdin"],
            input=signed, capture_output=True, text=True, check=True, timeout=30,
            env=self._git_env()).stdout.strip()
        self._git(repo, "update-ref", "HEAD", sig_sha)
        self._git(repo, "fetch", "-q")
        os.utime(repo / ".git" / "FETCH_HEAD", (self.RECENT_TS, self.RECENT_TS))
        # Set the hostile config keys after fetch so test setup does not trigger fsmonitor.
        self._git(repo, "config", "gpg.program", str(hook))
        self._git(repo, "config", "log.showSignature", "true")
        self._git(repo, "config", "core.fsmonitor", str(hook))
        self._git(repo, "config", "core.abbrev", "40")
        self.assertFalse(marker.exists())

        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(marker.exists(), "gpg.program or core.fsmonitor ran")
        self.assertIn(f"acme: {sig_sha[:7]} ", lines[0])
        self.assertTrue(status.startswith(f"acme/{sig_sha[:7]}/"), status)

    def test_partial_clone_lazy_fetch_blocked_independently_by_both_guards(self):
        remote, _, head = self._make_remote_and_clone(
            "seed", clone_dest=self.root / "seed-clone", commit_ts=self.RECENT_TS)
        pclone = self.markets / "partial"
        subprocess.run(  # noqa: S603
            [_GIT, "clone", "-q", "--filter=blob:none", f"file://{remote}", str(pclone)],
            capture_output=True, text=True, check=True, timeout=30,
            env=self._git_env())
        self._manifest(pclone, "partial")
        # Remove HEAD commit object whether stored loose or in a packfile.
        obj = pclone / ".git" / "objects" / head[:2] / head[2:]
        if obj.exists():
            obj.chmod(0o644)
            obj.unlink()
        pack_dir = pclone / ".git" / "objects" / "pack"
        if pack_dir.is_dir():
            for entry in pack_dir.iterdir():
                entry.chmod(0o644)
                entry.unlink()

        marker = self.root / "lazy-marker"
        hook = self.root / "lazy-hook.sh"
        hook.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n")
        hook.chmod(0o755)
        self._git(pclone, "config", "core.sshCommand", str(hook))
        self._git(pclone, "config", "protocol.ssh.allow", "always")
        self._git(pclone, "config", "protocol.ext.allow", "always")

        paths = [
            ("default", os.environ["PATH"]),
            ("drop_no_lazy_fetch", self._git_shim("no-lazy", "GIT_NO_LAZY_FETCH")),
            ("drop_allow_protocol", self._git_shim("no-proto", "GIT_ALLOW_PROTOCOL")),
        ]
        for url in ("ssh://example.invalid/repo.git", f"ext::{hook}"):
            self._git(pclone, "config", "remote.origin.url", url)
            for label, path in paths:
                with self.subTest(url=url.split(":", 1)[0], guard=label):
                    if marker.exists():
                        marker.unlink()
                    proc, _, lines, status = self._run(extra_env={"PATH": path})
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertFalse(marker.exists(), f"{label} allowed lazy fetch for {url}")
                    self.assertEqual(lines, ["  partial: unreadable"])
                    self.assertEqual(status, "")

    def test_reflog_injection_and_octal_timestamps_are_rejected(self):
        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        fh = repo / ".git" / "FETCH_HEAD"
        if fh.exists():
            fh.unlink()
        marker = self.root / "reflog-marker"
        self._set_reflog_ts(repo, f"a[$(touch '{marker}')]")
        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(marker.exists())
        self.assertIn("never fetched", lines[0])
        self.assertNotIn("(cloned ", lines[0])
        self.assertIn("date unknown", proc.stderr)
        self.assertIn("/never/0/1", status)

        self._set_reflog_ts(repo, "09")
        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("value too great for base", proc.stderr)
        self.assertIn("date unknown", proc.stderr)
        self.assertIn("/never/0/1", status)

    def test_inherited_local_env_vars_are_cleared(self):
        _, repo, head = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        self._git(repo, "fetch", "-q")
        os.utime(repo / ".git" / "FETCH_HEAD", (self.RECENT_TS, self.RECENT_TS))
        _, other, other_head = self._make_remote_and_clone(
            "other", clone_dest=self.root / "other-repo", commit_ts=self.OLD_TS)
        self.assertNotEqual(head, other_head)

        proc, _, lines, status = self._run(extra_env={
            "GIT_DIR": str(other / ".git"),
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.worktree",
            "GIT_CONFIG_VALUE_0": str(self.root / "nowhere"),
        })
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f"acme: {head[:7]} ", lines[0])
        self.assertNotIn(other_head[:7], lines[0])
        self.assertTrue(status.startswith(f"acme/{head[:7]}/"), status)

    @unittest.skipIf(os.geteuid() == 0, "root can read mode-000 files")
    def test_unreadable_logs_head_suppresses_stderr_and_warns_date_unknown(self):
        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        fh = repo / ".git" / "FETCH_HEAD"
        if fh.exists():
            fh.unlink()
        logs_head = repo / ".git" / "logs" / "HEAD"
        logs_head.chmod(0)
        self.addCleanup(lambda: logs_head.exists() and logs_head.chmod(0o644))

        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Permission denied", proc.stderr)
        self.assertIn("never fetched", lines[0])
        self.assertNotIn("(cloned ", lines[0])
        self.assertIn("date unknown", proc.stderr)
        self.assertIn("/never/0/1", status)

    def test_stale_threshold_boundary_is_strictly_greater(self):
        fixed_now = 1768478400
        real_date = shutil.which("date")
        shim_dir = self.root / "date-shim"
        shim_dir.mkdir()
        shim = shim_dir / "date"
        shim.write_text(
            f'#!/bin/sh\nif [ "$1" = "+%s" ] && [ "$#" -eq 1 ]; then\n'
            f'  echo {fixed_now}\n  exit 0\nfi\nexec "{real_date}" "$@"\n')
        shim.chmod(0o755)
        path = f"{shim_dir}:{os.environ['PATH']}"

        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=fixed_now - 86400)
        self._git(repo, "fetch", "-q")
        fh = repo / ".git" / "FETCH_HEAD"

        # Exactly 14 days old: NOT stale.
        at_limit = fixed_now - 14 * 86400
        os.utime(fh, (at_limit, at_limit))
        proc, _, _, status = self._run(extra_env={"PATH": path})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertTrue(status.endswith("/0/0"), status)

        # 14 days + 1 second old: stale.
        past_limit = at_limit - 1
        os.utime(fh, (past_limit, past_limit))
        proc, _, _, status = self._run(extra_env={"PATH": path})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("older than 14d", proc.stderr)
        self.assertTrue(status.endswith("/0/1"), status)

    def test_reflog_without_tab_or_over_4096_bytes_is_ignored(self):
        _, repo, _ = self._make_remote_and_clone("acme", commit_ts=self.RECENT_TS)
        fh = repo / ".git" / "FETCH_HEAD"
        if fh.exists():
            fh.unlink()
        logs_head = repo / ".git" / "logs" / "HEAD"

        # Space instead of tab, followed by a valid-looking <ts> <tz> pair.
        logs_head.write_text(
            f"{'0' * 40} {'1' * 40} Acme <a@acme.invalid> {self.OLD_TS} +0000 "
            f"clone {self.RECENT_TS} +0000\n")
        proc, _, lines, status = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("never fetched", lines[0])
        self.assertNotIn("(cloned ", lines[0])
        self.assertIn("date unknown", proc.stderr)
        self.assertIn("/never/0/1", status)

        # Valid recent line whose prefix pushes the timestamp and tab past byte 4096.
        logs_head.write_text(
            f"{'0' * 40} {'1' * 40} Acme <{'a' * 4100}@acme.invalid> "
            f"{self.RECENT_TS} +0000\tclone: from local\n")
        proc, _, lines, status = self._run(timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("never fetched", lines[0])
        self.assertNotIn("(cloned ", lines[0])
        self.assertIn("date unknown", proc.stderr)
        self.assertIn("/never/0/1", status)


_ALLOWLIST_HARNESS = (
    'set -euo pipefail; source "$1"; sc_plugin_allowlist; '
    'printf "DESC=%s\\n" "$SC_PLUGINS_DESC"; '
    '[ ${#SC_PLUGIN_ARGS[@]} -eq 0 ] || printf "ARG=%s\\n" "${SC_PLUGIN_ARGS[@]}"')
_OLD_PLUGINS_HARNESS = 'set -euo pipefail; source "$1"; sc_refuse_old_claude_plugin_paths'


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class PluginAllowlistTests(unittest.TestCase):
    """``sc_plugin_allowlist`` reading ``<config_home>/claude/plugins`` with env override."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()

    def run_allowlist(self, **env_over: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items()
               if k not in ("DOCKADE_CONFIG_HOME", "XDG_CONFIG_HOME", "SANDBOX_PLUGINS")}
        env.update(HOME=str(self.home))
        env.update(env_over)
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _ALLOWLIST_HARNESS, "sc_plugin_allowlist", str(LIB)],
            capture_output=True, text=True, env=env, timeout=60)

    def test_reads_claude_plugins_with_comments_and_commas_and_ignores_legacy_file(self):
        cfg = self.root / "cfg"
        (cfg / "claude").mkdir(parents=True)
        # Legacy top-level file is ignored.
        (cfg / "plugins").write_text("legacy@m\n", encoding="utf-8")
        proc = self.run_allowlist(DOCKADE_CONFIG_HOME=str(cfg))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "DESC=none\n")

        (cfg / "claude" / "plugins").write_text(
            "# full-line comment\n"
            "\n"
            "a@m1, b@m1 # inline comment\n"
            "  c@m2\td@m2\n",
            encoding="utf-8",
        )
        proc = self.run_allowlist(DOCKADE_CONFIG_HOME=str(cfg))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout,
                         "DESC=a@m1 b@m1 c@m2 d@m2\nARG=-e\nARG=SANDBOX_PLUGINS=a@m1 b@m1 c@m2 d@m2\n")

    def test_sandbox_plugins_overrides_file_and_config_home_moves_default(self):
        xdg = self.root / "xdg"
        (xdg / "dockade" / "claude").mkdir(parents=True)
        (xdg / "dockade" / "claude" / "plugins").write_text("from-xdg@m\n", encoding="utf-8")
        proc = self.run_allowlist(XDG_CONFIG_HOME=str(xdg))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "DESC=from-xdg@m\nARG=-e\nARG=SANDBOX_PLUGINS=from-xdg@m\n")

        proc_over = self.run_allowlist(XDG_CONFIG_HOME=str(xdg), SANDBOX_PLUGINS="env@m, two@m")
        self.assertEqual(proc_over.returncode, 0, proc_over.stderr)
        self.assertEqual(proc_over.stdout,
                         "DESC=env@m two@m\nARG=-e\nARG=SANDBOX_PLUGINS=env@m two@m\n")


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class OldClaudePluginPathsTests(unittest.TestCase):
    """``sc_refuse_old_claude_plugin_paths`` refusing legacy paths and printing runnable fixes."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()

    def _env(self, **env_over: str) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items()
               if k not in ("DOCKADE_CONFIG_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR",
                            "SANDBOX_PLUGINS", "SANDBOX_MARKETPLACES_DIR",
                            "SANDBOX_MARKETPLACE_STALE_DAYS")}
        env.update(HOME=str(self.home))
        env.update(env_over)
        return env

    def run_check(self, *, cwd: Path | None = None, **env_over: str) -> subprocess.CompletedProcess:
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _OLD_PLUGINS_HARNESS, "sc_refuse_old_claude_plugin_paths", str(LIB)],
            capture_output=True, text=True, env=self._env(**env_over), cwd=cwd, timeout=60)

    @staticmethod
    def extract_commands(stderr: str) -> list[str]:
        cmds = []
        for line in stderr.splitlines():
            if ": mkdir -p " in line:
                cmds.append("mkdir -p " + line.split(": mkdir -p ", 1)[1])
        return cmds

    def run_pasted(self, cmd: str, *, cwd: Path | None = None) -> None:
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", cmd], capture_output=True, text=True, cwd=cwd, timeout=60)
        self.assertEqual(proc.returncode, 0, f"cmd failed: {cmd}\nstderr: {proc.stderr}")

    def test_silent_when_no_old_paths_exist(self):
        cfg = self.root / "cfg"
        (cfg / "claude" / "marketplaces").mkdir(parents=True)
        (cfg / "claude" / "plugins").write_text("a@m\n", encoding="utf-8")
        proc = self.run_check(DOCKADE_CONFIG_HOME=str(cfg))
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, "", ""))

    def test_printed_commands_migrate_file_dir_relative_link_and_dangling_link(self):
        # Path holding a space, a single quote, and a dollar sign, with no claude/ yet.
        cfg = self.root / "has space" / "it's" / "cost$1" / "dockade"
        cfg.mkdir(parents=True)
        elsewhere = self.root / "dot"
        elsewhere.mkdir()

        # 1. Old plugins as regular file.
        (cfg / "plugins").write_text("a@m\n", encoding="utf-8")
        proc = self.run_check(DOCKADE_CONFIG_HOME=str(cfg))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")
        cmds = self.extract_commands(proc.stderr)
        self.assertEqual(len(cmds), 1, proc.stderr)
        self.assertIn(" && mv ", cmds[0])
        self.run_pasted(cmds[0])
        self.assertFalse((cfg / "plugins").exists() or (cfg / "plugins").is_symlink())
        self.assertEqual((cfg / "claude" / "plugins").read_text(encoding="utf-8"), "a@m\n")
        self.assertEqual(self.run_check(DOCKADE_CONFIG_HOME=str(cfg)).returncode, 0)
        allow = subprocess.run(  # noqa: S603
            [_BASH, "-c", _ALLOWLIST_HARNESS, "sc_plugin_allowlist", str(LIB)],
            capture_output=True, text=True,
            env=self._env(DOCKADE_CONFIG_HOME=str(cfg)),
            timeout=60)
        self.assertEqual(allow.returncode, 0, allow.stderr)
        self.assertIn("ARG=SANDBOX_PLUGINS=a@m\n", allow.stdout)

        # 2. Old marketplaces as directory.
        shutil.rmtree(cfg / "claude")
        mkt = cfg / "marketplaces" / "m1" / ".claude-plugin"
        mkt.mkdir(parents=True)
        (mkt / "marketplace.json").write_text('{"name":"m1"}', encoding="utf-8")
        proc = self.run_check(DOCKADE_CONFIG_HOME=str(cfg))
        self.assertEqual(proc.returncode, 1)
        cmds = self.extract_commands(proc.stderr)
        self.assertEqual(len(cmds), 1, proc.stderr)
        self.assertIn(" && mv ", cmds[0])
        self.run_pasted(cmds[0])
        self.assertFalse((cfg / "marketplaces").exists() or (cfg / "marketplaces").is_symlink())
        self.assertTrue((cfg / "claude" / "marketplaces" / "m1" / ".claude-plugin"
                         / "marketplace.json").is_file())
        self.assertEqual(self.run_check(DOCKADE_CONFIG_HOME=str(cfg)).returncode, 0)
        ws = self.root / "ws"
        ws.mkdir(exist_ok=True)
        mounted = subprocess.run(  # noqa: S603
            [_BASH, "-c", _MARKETPLACE_HARNESS, "sc_marketplaces", str(LIB), str(ws)],
            capture_output=True, text=True,
            env=self._env(DOCKADE_CONFIG_HOME=str(cfg)),
            timeout=60)
        self.assertEqual(mounted.returncode, 0, mounted.stderr)
        self.assertEqual(mounted.stdout.splitlines(),
                         ["-v", f"{cfg / 'claude' / 'marketplaces'}:/marketplaces:ro"])

        # 3. Old plugins as relative symlink (with no claude/ yet).
        shutil.rmtree(cfg / "claude")
        real_plugins = elsewhere / "plugins"
        real_plugins.write_text("rel@m\n", encoding="utf-8")
        rel_target = Path("..") / ".." / ".." / ".." / "dot" / "plugins"
        (cfg / "plugins").symlink_to(rel_target)
        proc = self.run_check(DOCKADE_CONFIG_HOME=str(cfg))
        self.assertEqual(proc.returncode, 1)
        cmds = self.extract_commands(proc.stderr)
        self.assertEqual(len(cmds), 1, proc.stderr)
        self.assertIn(" && ln -s ", cmds[0])
        self.assertIn(" && rm ", cmds[0])
        self.run_pasted(cmds[0])
        self.assertFalse((cfg / "plugins").is_symlink())
        self.assertTrue((cfg / "claude" / "plugins").is_symlink())
        self.assertEqual(os.readlink(cfg / "claude" / "plugins"), f"{cfg}/{rel_target}")
        self.assertEqual((cfg / "claude" / "plugins").read_text(encoding="utf-8"), "rel@m\n")
        self.assertEqual(self.run_check(DOCKADE_CONFIG_HOME=str(cfg)).returncode, 0)

        # 4. Old marketplaces as dangling symlink (relative and absolute).
        for dangling in (Path("..") / "missing-mkt", self.root / "nonexistent-mkt"):
            with self.subTest(dangling=dangling):
                shutil.rmtree(cfg / "claude")
                (cfg / "marketplaces").symlink_to(dangling)
                proc = self.run_check(DOCKADE_CONFIG_HOME=str(cfg))
                self.assertEqual(proc.returncode, 1)
                cmds = self.extract_commands(proc.stderr)
                self.assertEqual(len(cmds), 1, proc.stderr)
                self.assertIn(" && ln -s ", cmds[0])
                self.run_pasted(cmds[0])
                self.assertFalse((cfg / "marketplaces").is_symlink())
                self.assertTrue((cfg / "claude" / "marketplaces").is_symlink())
                expected_target = str(dangling) if dangling.is_absolute() else f"{cfg}/{dangling}"
                self.assertEqual(os.readlink(cfg / "claude" / "marketplaces"), expected_target)
                self.assertEqual(self.run_check(DOCKADE_CONFIG_HOME=str(cfg)).returncode, 0)

    def test_relative_link_under_symlinked_xdg_config_is_not_lexically_tidied(self):
        dotfiles = self.root / "dotfiles"
        (dotfiles / "config" / "dockade").mkdir(parents=True)
        (dotfiles / "my-plugins").write_text("dot@mkt\n", encoding="utf-8")
        (self.home / ".config").symlink_to(dotfiles / "config")
        old = dotfiles / "config" / "dockade" / "plugins"
        old.symlink_to(Path("..") / ".." / "my-plugins")

        proc = self.run_check()
        self.assertEqual(proc.returncode, 1)
        cmds = self.extract_commands(proc.stderr)
        self.assertEqual(len(cmds), 1, proc.stderr)
        self.assertIn(f"{self.home}/.config/dockade/../../my-plugins", cmds[0])
        self.run_pasted(cmds[0])
        self.assertEqual(self.run_check().returncode, 0)
        new_link = self.home / ".config" / "dockade" / "claude" / "plugins"
        self.assertTrue(new_link.is_symlink())
        self.assertEqual(new_link.read_text(encoding="utf-8"), "dot@mkt\n")

    def test_both_old_and_new_present_refuses_without_command_including_dangling_new(self):
        for name in ("plugins", "marketplaces"):
            for new_dangling in (False, True):
                with self.subTest(name=name, new_dangling=new_dangling):
                    cfg = self.root / f"both-{name}-{new_dangling}"
                    (cfg / "claude").mkdir(parents=True)
                    old = cfg / name
                    new = cfg / "claude" / name
                    if name == "plugins":
                        old.write_text("old@m\n", encoding="utf-8")
                    else:
                        old.mkdir()
                    if new_dangling:
                        new.symlink_to(self.root / "does-not-exist")
                    elif name == "plugins":
                        new.write_text("new@m\n", encoding="utf-8")
                    else:
                        new.mkdir()

                    proc = self.run_check(DOCKADE_CONFIG_HOME=str(cfg))
                    self.assertEqual(proc.returncode, 1)
                    self.assertEqual(proc.stdout, "")
                    self.assertIn(str(old), proc.stderr)
                    self.assertIn(str(new), proc.stderr)
                    self.assertIn(f"only {new} is read", proc.stderr)
                    self.assertIn("merge", proc.stderr)
                    self.assertIn("remove", proc.stderr)
                    self.assertEqual(self.extract_commands(proc.stderr), [], proc.stderr)
                    self.assertNotIn("mv ", proc.stderr)
                    self.assertNotIn("ln -s", proc.stderr)

    def test_both_old_paths_give_one_refusal_with_two_lines_and_env_overrides_still_refuse(self):
        cfg = self.root / "both-old"
        cfg.mkdir()
        (cfg / "plugins").write_text("a@m\n", encoding="utf-8")
        (cfg / "marketplaces").mkdir()
        other = self.root / "other-mkt"
        other.mkdir()

        proc = self.run_check(DOCKADE_CONFIG_HOME=str(cfg),
                              SANDBOX_PLUGINS="x@y",
                              SANDBOX_MARKETPLACES_DIR=str(other))
        self.assertEqual(proc.returncode, 1)
        lines = proc.stderr.splitlines()
        self.assertEqual(sum(1 for ln in lines if ln.startswith("REFUSING ")), 1, proc.stderr)
        cmds = self.extract_commands(proc.stderr)
        self.assertEqual(len(cmds), 2, proc.stderr)
        for cmd in cmds:
            self.run_pasted(cmd)
        self.assertEqual(self.run_check(DOCKADE_CONFIG_HOME=str(cfg)).returncode, 0)

    def test_relative_dockade_config_home_prints_absolute_paths(self):
        (self.root / "rel" / "dockade").mkdir(parents=True)
        (self.root / "rel" / "dockade" / "plugins").write_text("rel@m\n", encoding="utf-8")
        other_cwd = self.root / "other-cwd"
        other_cwd.mkdir()

        proc = self.run_check(cwd=self.root, DOCKADE_CONFIG_HOME="rel/dockade")
        self.assertEqual(proc.returncode, 1)
        expected_old = str(self.root / "rel" / "dockade" / "plugins")
        self.assertIn(expected_old, proc.stderr)
        cmds = self.extract_commands(proc.stderr)
        self.assertEqual(len(cmds), 1, proc.stderr)
        self.run_pasted(cmds[0], cwd=other_cwd)
        self.assertEqual(self.run_check(cwd=self.root, DOCKADE_CONFIG_HOME="rel/dockade").returncode,
                         0)


_REFS_HARNESS = ('set -euo pipefail; source "$1"; sc_refs; '
                 '[ ${#SC_REFS_ARGS[@]} -eq 0 ] || printf "%s\\n" "${SC_REFS_ARGS[@]}"')


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class RefsTests(unittest.TestCase):
    """``sc_refs`` turning ``SANDBOX_REFS`` into read-only ``/refs/<name>`` mounts.

    Every entry is something the operator named, so each failure is asserted to be
    a refusal with the entry in it — a skipped entry would launch a sandbox that
    looks right and is missing what the agent was told to read."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home" / "alice"
        self.home.mkdir(parents=True)
        self.config = self.root / "config"
        (self.config / "secrets").mkdir(parents=True)
        self.src = self.root / "src"
        for d in ("tools/dockade", "games/platformer", "a/docs", "b/docs"):
            (self.src / d).mkdir(parents=True)

    def refs(self, value, cwd=None, **env_over):
        env = {k: v for k, v in os.environ.items() if k not in ("XDG_RUNTIME_DIR", "CDPATH")}
        env.update(HOME=str(self.home), SANDBOX_REFS=value,
                   DOCKADE_CONFIG_HOME=str(self.config))
        env.update(env_over)
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _REFS_HARNESS, "sc_refs", str(LIB)],
            capture_output=True, text=True, env=env, cwd=cwd, timeout=60)

    def mounts(self, value):
        """The ``-v`` operands, after asserting every other word is ``-v``."""
        proc = self.refs(value)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        args = proc.stdout.splitlines()
        self.assertEqual(args[::2], ["-v"] * (len(args) // 2), args)
        return args[1::2]

    def assertRefused(self, value, why):
        proc = self.refs(value)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("REFUSING to mount ref", proc.stderr)
        self.assertIn(why, proc.stderr)

    def test_unset_mounts_nothing(self):
        self.assertEqual(self.mounts(""), [])

    def test_each_path_mounts_read_only_under_its_basename(self):
        value = f"{self.src}/tools/dockade,{self.src}/games/platformer/"
        self.assertEqual(self.mounts(value), [
            f"{self.src}/tools/dockade:/refs/dockade:ro",
            f"{self.src}/games/platformer:/refs/platformer:ro",
        ])

    def test_an_explicit_name_wins(self):
        self.assertEqual(self.mounts(f"docs-b={self.src}/b/docs"),
                         [f"{self.src}/b/docs:/refs/docs-b:ro"])

    def test_two_entries_with_one_name_are_refused_not_suffixed(self):
        self.assertRefused(f"{self.src}/a/docs,{self.src}/b/docs",
                           "/refs/docs is already taken")
        self.assertEqual(len(self.mounts(f"{self.src}/a/docs,b={self.src}/b/docs")), 2)

    def test_blank_entries_and_padding_are_ignored(self):
        self.assertEqual(self.mounts(f" {self.src}/tools/dockade , ,"),
                         [f"{self.src}/tools/dockade:/refs/dockade:ro"])

    def test_a_quoted_tilde_means_home(self):
        (self.home / "notes").mkdir()
        self.assertEqual(self.mounts("~/notes"), [f"{self.home}/notes:/refs/notes:ro"])

    def test_a_symlink_mounts_its_target_under_the_target_name(self):
        link = self.root / "link"
        link.symlink_to(self.src / "tools" / "dockade")
        self.assertEqual(self.mounts(str(link)),
                         [f"{self.src}/tools/dockade:/refs/dockade:ro"])

    def test_a_dotdot_after_a_link_returns_to_the_links_own_directory(self):
        (self.src / "link").symlink_to(self.src / "a" / "docs")
        (self.src / "a" / "tools" / "dockade").mkdir(parents=True)   # where a physical `..` leads
        self.assertEqual(self.mounts(f"{self.src}/link/../tools/dockade"),
                         [f"{self.src}/tools/dockade:/refs/dockade:ro"])

    def test_a_missing_directory_is_refused(self):
        self.assertRefused(f"{self.src}/nope", "is not a directory")

    def test_a_directory_whose_name_ends_in_a_newline_is_mounted_as_itself(self):
        # The entry cannot hold the newline, which separates entries; a link's target can.
        odd = self.src / "v\n"
        odd.mkdir()
        (self.src / "v").symlink_to(self.config / "secrets")
        (self.src / "link").symlink_to(odd)
        proc = self.refs(f"x={self.src}/link")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, f"-v\n{odd}:/refs/x:ro\n")
        self.assertRefused(f"{self.src}/link", "'v\n' is not a usable name under /refs")

    @unittest.skipIf(os.geteuid() == 0, "root enters a mode-000 directory anyway")
    def test_a_directory_that_cannot_be_entered_is_refused(self):
        locked = self.src / "locked"
        locked.mkdir(mode=0)
        self.addCleanup(locked.chmod, 0o755)
        self.assertRefused(str(locked), f"'{locked}' cannot be entered.")

    def test_a_home_that_cannot_be_entered_still_refuses_its_parent(self):
        gone = self.src / "gone"
        proc = self.refs(str(self.src), HOME=str(gone))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"your home directory ({gone}) is inside it", proc.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root enters a mode-000 directory anyway")
    def test_a_protected_directory_that_cannot_be_entered_refuses_every_mount(self):
        ref = f"{self.src}/tools/dockade"
        self.assertEqual(self.refs(ref).returncode, 0)
        locked = self.root / "locked"
        locked.mkdir(mode=0)
        self.addCleanup(locked.chmod, 0o755)
        for name, why in (("secrets", "it lies inside the MCP secrets directory ()"),
                          ("secrets-store", "it lies inside the MCP secrets store ()"),
                          ("git-secrets", "it lies inside the git service's token directory ()"),
                          (None, "where host processes keep their sockets")):
            with self.subTest(name=name):
                config = self.root / f"config-{name}"
                config.mkdir()
                env = {"DOCKADE_CONFIG_HOME": str(config)}
                if name:
                    (config / name).symlink_to(locked)
                else:
                    env["XDG_RUNTIME_DIR"] = str(locked)
                proc = self.refs(ref, **env)
                self.assertEqual((proc.returncode, proc.stdout), (1, ""), proc.stderr)
                self.assertIn(why, proc.stderr)

    def decoy(self, *names: str) -> str:
        """A CDPATH entry holding each relative name the test uses, created."""
        decoy = self.root / "decoy"
        for name in names:
            (decoy / name).mkdir(parents=True, exist_ok=True)
        return str(decoy)

    def test_cdpath_does_not_steer_a_relative_entry(self):
        # With CDPATH a plain `cd alice` lands in the decoy and prints it, so the
        # resolved path is two lines that name nothing, and every check passes it.
        cdpath = self.decoy("alice", "tools/dockade")
        proc = self.refs("alice", cwd=self.home.parent, CDPATH=cdpath)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("REFUSING to mount ref 'alice'", proc.stderr)
        self.assertIn(f"  {self.home}: that is your home directory", proc.stderr)
        proc = self.refs("tools/dockade", cwd=self.src, CDPATH=cdpath)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(),
                         ["-v", f"{self.src}/tools/dockade:/refs/dockade:ro"])

    def test_cdpath_does_not_steer_a_relative_config_home(self):
        # The secrets path would resolve to two lines, so a ref holding it matched
        # neither and mounted with only the credentials warning.
        proc = self.refs(str(self.config), cwd=self.root, DOCKADE_CONFIG_HOME="config",
                         CDPATH=self.decoy("config/secrets"))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"the MCP secrets directory ({self.config / 'secrets'}) is inside it",
                      proc.stderr)

    def test_secrets_store_linked_or_held_is_refused_and_matches_makefile(self):
        makefile = (ROOT / "Makefile").read_text()
        self.assertRegex(makefile, r"SECRETS_STORE\s*=\s*\$\(DOCKADE_CONFIG_HOME\)/secrets-store")
        lands = self.root / "vault" / "age-store"
        lands.mkdir(parents=True)
        (lands / "sub").mkdir()
        (self.config / "secrets-store").symlink_to(lands)
        self.assertRefused(str(lands.parent), f"the MCP secrets store ({lands}) is inside it")
        self.assertRefused(str(lands / "sub"), f"it lies inside the MCP secrets store ({lands})")
        plain_store = self.src / "tools" / "secrets-store"
        plain_store.mkdir(parents=True)
        self.assertRefused(str(plain_store), "is credential material ('secrets-store')")

    def test_git_secrets_linked_or_held_is_refused_and_matches_makefile(self):
        makefile = (ROOT / "Makefile").read_text()
        self.assertRegex(makefile,
                         r"GIT_SECRETS \?= .*,\$\(DOCKADE_CONFIG_HOME\)/git-secrets\)\n")
        lands = self.root / "vault" / "git-tokens"
        (lands / "sub").mkdir(parents=True)
        (self.config / "git-secrets").symlink_to(lands)
        self.assertRefused(str(lands.parent),
                           f"the git service's token directory ({lands}) is inside it")
        self.assertRefused(str(lands / "sub"),
                           f"it lies inside the git service's token directory ({lands})")
        plain = self.src / "tools" / "git-secrets"
        plain.mkdir(parents=True)
        self.assertRefused(str(plain), "is credential material ('git-secrets')")

    def test_the_read_only_mount_rules_hold(self):
        profile = self.root / "mnt" / "c" / "Users" / "Alice"
        profile.mkdir(parents=True)
        (profile / "NTUSER.DAT").touch()
        for value, why in ((str(self.home), "that is your home directory"),
                           (str(self.home.parent), "your home directory"),
                           ("/", "that is the filesystem root"),
                           (str(self.config), "the MCP secrets directory"),
                           (str(profile), "that is a Windows user profile")):
            with self.subTest(value=value):
                self.assertRefused(value, why)

    def test_a_name_docker_or_the_agent_cannot_use_is_refused(self):
        odd = self.src / "has space"
        odd.mkdir()
        self.assertRefused(str(odd), "not a usable name under /refs")
        self.assertEqual(self.mounts(f"spaced={odd}"), [f"{odd}:/refs/spaced:ro"])
        accented = self.src / "caf\u00e9"
        accented.mkdir()
        self.assertRefused(str(accented), "not a usable name under /refs")
        self.assertEqual(self.mounts(f"cafe={accented}"), [f"{accented}:/refs/cafe:ro"])
        # Not a name, so the whole entry is taken for a path.
        self.assertRefused(f"\u00e9={accented}", f"'\u00e9={accented}' is not a directory")
        colon = self.src / "a:b"
        colon.mkdir()
        self.assertRefused(f"ab={colon}", "contains ':'")

    def test_credentials_inside_warn_without_refusing(self):
        (self.src / "tools" / "dockade" / ".ssh").mkdir()
        proc = self.refs(f"{self.src}/tools/dockade")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("WARNING: ref 'dockade' contains '.ssh'", proc.stderr)

    def test_a_ref_that_is_credential_material_is_refused(self):
        (self.home / ".ssh").mkdir()
        (self.home / ".aws" / "sso").mkdir(parents=True)
        self.assertRefused("keys=~/.ssh", "is credential material ('.ssh')")
        self.assertRefused("sso=~/.aws/sso", "is credential material ('.aws')")

    def test_a_newline_separates_entries_like_a_comma(self):
        # `read` alone would stop at the newline and drop the second entry.
        self.assertEqual(self.mounts(f"{self.src}/tools/dockade,\n{self.src}/a/docs"), [
            f"{self.src}/tools/dockade:/refs/dockade:ro",
            f"{self.src}/a/docs:/refs/docs:ro",
        ])

    def test_a_name_with_a_leading_dot_is_refused(self):
        # Hidden from `ls /refs` and from boundary-check.sh's /refs/*/ probe. And
        # `.claude` would put a ref at /refs/.claude, at the root of Claude's read
        # allow, the place a release that loaded from it would look (sc_refs's comment).
        dotted = self.src / ".dotfiles"
        dotted.mkdir()
        for value in (str(dotted), f".x={self.src}/a/docs", f"..={self.src}/a/docs",
                      f".={self.src}/a/docs", f".claude={self.src}/a/docs"):
            with self.subTest(value=value):
                self.assertRefused(value, "not a usable name under /refs")
        self.assertEqual(self.mounts(f"dotfiles={dotted}"),
                         [f"{dotted}:/refs/dotfiles:ro"])

    def test_the_runtime_directories_are_refused(self):
        runtime = self.root / "run-user"
        (runtime / "bus-dir").mkdir(parents=True)
        # This fixture's home and config live under /tmp, which would refuse /tmp
        # for a different reason; a home elsewhere isolates the rule under test.
        elsewhere = {"HOME": "/nonexistent-home", "DOCKADE_CONFIG_HOME": "/nonexistent-cfg"}
        for value, why, env in (("/tmp", "that is /tmp", elsewhere),  # noqa: S108 (/tmp itself is the rule under test)
                                (str(runtime), f"that is {runtime}", {}),
                                (str(runtime / "bus-dir"), f"that is {runtime}", {})):
            with self.subTest(value=value):
                proc = self.refs(value, XDG_RUNTIME_DIR=str(runtime), **env)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(why, proc.stderr)
        # Unlike /tmp, whose children are ordinary scratch: one is mounted as usual.
        scratch = Path("/tmp") / f"dockade-refs-test-{os.getpid()}"  # noqa: S108 (a child of /tmp is the point)
        scratch.mkdir()
        self.addCleanup(scratch.rmdir)
        self.assertEqual(self.mounts(str(scratch)),
                         [f"{scratch.resolve()}:/refs/{scratch.name}:ro"])

    def test_a_socket_or_fifo_near_the_top_is_refused(self):
        # A :ro bind does not stop connect() on a socket or a write to a FIFO.
        sock_dir = self.src / "tools" / "dockade" / "tmux-1000"
        sock_dir.mkdir()
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        server.bind(str(sock_dir / "default"))
        self.assertRefused(f"{self.src}/tools/dockade", "holds a socket or FIFO")
        os.mkfifo(self.src / "a" / "docs" / "pipe")
        self.assertRefused(f"{self.src}/a/docs", "holds a socket or FIFO")

    def test_the_socket_scan_stops_at_three_levels(self):
        # The bound, pinned: deep enough for tmux-<uid>/default and ssh-*/agent.*,
        # shallow enough not to walk a whole checkout on every launch.
        deep = self.src / "b" / "docs" / "one" / "two" / "three"
        deep.mkdir(parents=True)
        os.mkfifo(deep / "pipe")
        self.assertEqual(len(self.mounts(f"{self.src}/b/docs")), 1)
        # Made only now: at depth 3 it would hide a scan that reaches depth 4.
        fifo = deep.parent / "pipe"
        os.mkfifo(fifo)
        self.assertRefused(f"{self.src}/b/docs",
                           f"holds a socket or FIFO ({fifo}), which read-only does not stop the agent using.")

    def _shim(self, name: str, script: str) -> str:
        """A PATH whose ``name`` runs ``script`` ahead of the real one."""
        stub = self.root / "stub-bin"
        stub.mkdir(exist_ok=True)
        path = stub / name
        path.write_text(f"#!/bin/sh\n{script}")
        path.chmod(0o755)
        return f"{stub}{os.pathsep}{os.environ['PATH']}"

    def test_a_find_that_refuses_quit_still_scans(self):
        real_find = shutil.which("find")
        self.assertIsNotNone(real_find)
        path = self._shim("find", (
            'for a in "$@"; do\n'
            '  if [ "$a" = "-quit" ]; then\n'
            '    echo "find: -quit: unknown primary or operator" >&2; exit 1\n'
            '  fi\n'
            'done\n'
            f'exec {real_find} "$@"\n'))
        fifo = self.src / "a" / "docs" / "pipe"
        os.mkfifo(fifo)
        proc = self.refs(f"{self.src}/a/docs", PATH=path)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("REFUSING to mount ref", proc.stderr)
        self.assertIn(f"holds a socket or FIFO ({fifo}), which read-only does not stop the agent using.",
                      proc.stderr)
        self.assertNotIn("unknown primary", proc.stderr)
        clean = self.refs(f"{self.src}/b/docs", PATH=path)
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(clean.stderr, "")
        self.assertEqual(clean.stdout.splitlines(), ["-v", f"{self.src}/b/docs:/refs/docs:ro"])

    def test_a_find_that_fails_refuses_as_unscanned(self):
        path = self._shim("find", 'echo "find: broken" >&2; exit 2\n')
        proc = self.refs(f"{self.src}/b/docs", PATH=path)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertIn("REFUSING to mount ref", proc.stderr)
        self.assertIn("could not be scanned for a socket or FIFO (find exited 2).", proc.stderr)
        self.assertIn("find: broken", proc.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root can list a mode-0100 directory anyway")
    def test_a_directory_searchable_but_not_listable_is_refused_as_unscanned(self):
        locked = self.src / "a" / "docs" / "search-only"
        locked.mkdir()
        locked.chmod(0o100)
        self.addCleanup(locked.chmod, 0o700)
        proc = self.refs(f"{self.src}/a/docs")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("REFUSING to mount ref", proc.stderr)
        self.assertIn("could not be scanned for a socket or FIFO", proc.stderr)
        self.assertIn("search-only", proc.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root can enter a mode-0001 directory anyway")
    def test_a_directory_closed_to_owner_but_open_to_other_is_refused_as_unscanned(self):
        # Stands in for a group-denied directory with "other" search set, which the
        # container's single-group user cannot build.
        other_only = self.src / "a" / "docs" / "other-only"
        other_only.mkdir()
        other_only.chmod(0o001)
        self.addCleanup(other_only.chmod, 0o700)
        proc = self.refs(f"{self.src}/a/docs")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("REFUSING to mount ref", proc.stderr)
        self.assertIn("could not be scanned for a socket or FIFO", proc.stderr)
        self.assertIn("other-only", proc.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root enters a mode-000 directory anyway")
    def test_a_failing_test_does_not_prune_an_unsearchable_directory(self):
        locked = self.src / "a" / "docs" / "locked"
        locked.mkdir()
        locked.chmod(0o000)
        self.addCleanup(locked.chmod, 0o700)
        path = self._shim("test", 'echo "test: cannot answer" >&2; exit 2\n')
        proc = self.refs(f"{self.src}/a/docs", PATH=path)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("REFUSING to mount ref", proc.stderr)
        self.assertIn("could not be scanned for a socket or FIFO", proc.stderr)
        self.assertIn("test: cannot answer", proc.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root enters a mode-000 directory anyway")
    def test_an_unsearchable_directory_is_skipped_and_depth_stays_three(self):
        locked = self.src / "b" / "docs" / "locked"
        locked.mkdir()
        locked.chmod(0o000)
        self.addCleanup(locked.chmod, 0o700)
        deep = self.src / "b" / "docs" / "one" / "two" / "three"
        deep.mkdir(parents=True)
        os.mkfifo(deep / "pipe")
        proc = self.refs(f"{self.src}/b/docs")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(proc.stdout.splitlines(), ["-v", f"{self.src}/b/docs:/refs/docs:ro"])

    def test_a_mode_0700_directory_holding_a_fifo_is_refused(self):
        private = self.src / "a" / "docs" / "private"
        private.mkdir()
        private.chmod(0o700)
        fifo = private / "pipe"
        os.mkfifo(fifo)
        self.assertRefused(f"{self.src}/a/docs",
                           f"holds a socket or FIFO ({fifo}), which read-only does not stop the agent using.")

    def test_a_hit_refuses_as_holding_it_even_when_find_exits_nonzero(self):
        real_find = shutil.which("find")
        self.assertIsNotNone(real_find)
        path = self._shim("find", (
            f'{real_find} "$@"\n'
            'echo "find: late failure" >&2\n'
            'exit 1\n'))
        fifo = self.src / "a" / "docs" / "pipe"
        os.mkfifo(fifo)
        proc = self.refs(f"{self.src}/a/docs", PATH=path)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"holds a socket or FIFO ({fifo}), which read-only does not stop the agent using.",
                      proc.stderr)
        self.assertIn("find: late failure", proc.stderr)
        self.assertNotIn("could not be scanned", proc.stderr)

    def test_multiple_fifos_name_only_the_first(self):
        # Three entries distinguish %% (drops from the first newline) from %
        # (drops only the last line, which leaves two entries here).
        fifos = [self.src / "a" / "docs" / name for name in ("one", "two", "three")]
        for fifo in fifos:
            os.mkfifo(fifo)
        proc = self.refs(f"{self.src}/a/docs")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        match = re.search(r"holds a socket or FIFO \(([^)]*)\)", proc.stderr)
        self.assertIsNotNone(match, proc.stderr)
        expected = [str(fifo) for fifo in fifos]
        self.assertIn(match.group(1), expected)
        for other in expected:
            if other != match.group(1):
                self.assertNotIn(other, proc.stderr)


_TIER_DIR_HARNESS = 'set -euo pipefail; source "$1"; sc_tier_config_dir "$2"; echo "went on"'
_OPERATOR_HARNESS = (
    'set -euo pipefail; source "$1"; sc_operator_config "$2" "$3" "${@:4}"; '
    'printf "DIR=%s\\n" "$SC_OPERATOR_DIR"; printf "DESC=%s\\n" "$SC_CUSTOM_DESC"; '
    '[ ${#SC_OPERATOR_ARGS[@]} -eq 0 ] || printf "ARG=%s\\n" "${SC_OPERATOR_ARGS[@]}"')


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class OperatorConfigTests(unittest.TestCase):
    """``sc_tier_config_dir`` and ``sc_operator_config``: the operator's own files for a
    tier, each mounted alone and read-only at ``/operator/<name>``.

    Each refusal is asserted with its reason and an empty stdout, so a refusal that had
    already set a mount, or a file that was quietly skipped, fails."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home" / "alice"
        self.home.mkdir(parents=True)
        self.config = self.root / "config"
        self.config.mkdir()
        self.folder = self.config / "claude"
        self.workspace = self.root / "work" / "app"
        self.workspace.mkdir(parents=True)

    def env(self, **env_over: str) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items()
               if k not in ("XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "DOCKADE_CONFIG_HOME",
                            "CDPATH", "ALLOW_UNSAFE_WORKSPACE")}
        env.update(HOME=str(self.home), DOCKADE_CONFIG_HOME=str(self.config))
        env.update(env_over)
        return env

    def tier_dir(self, tier: str, **env_over: str):
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _TIER_DIR_HARNESS, "sc_tier_config_dir", str(LIB), tier],
            capture_output=True, text=True, env=self.env(**env_over), timeout=60)

    def operator(self, *names: str, tier: str = "claude", workspace: Path | None = None,
                 **env_over: str):
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _OPERATOR_HARNESS, "sc_operator_config", str(LIB), tier,
             str(workspace or self.workspace), *(names or ("CLAUDE.md",))],
            capture_output=True, text=True, env=self.env(**env_over), timeout=60)

    def outcome(self, proc) -> tuple[str, str, list[str]]:
        """SC_OPERATOR_DIR, SC_CUSTOM_DESC and the docker flags, from a launch that went on."""
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        lines = proc.stdout.split("\n")
        directory = lines[0].removeprefix("DIR=")
        desc_end = next(i for i, line in enumerate(lines) if line.startswith("ARG=") or line == "")
        desc = "\n".join(lines[1:desc_end]).removeprefix("DESC=")
        args = [line.removeprefix("ARG=") for line in lines[desc_end:] if line]
        return directory, desc, args

    def write(self, name: str = "CLAUDE.md", text: str = "Mine\n") -> Path:
        self.folder.mkdir(exist_ok=True)
        path = self.folder / name
        path.write_text(text)
        return path

    def assertRefused(self, proc, why: str, path: Path | None = None):
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertIn(f"REFUSING to mount operator file: {path or self.folder / 'CLAUDE.md'}",
                      proc.stderr)
        self.assertIn(why, proc.stderr)
        self.assertIn("copy it there rather than linking it", proc.stderr)

    def test_the_tier_folder_follows_sc_config_home(self):
        xdg = self.root / "xdg"
        unset = {"DOCKADE_CONFIG_HOME": ""}
        for env, expected in (({}, self.config / "claude"),
                              ({"XDG_CONFIG_HOME": str(xdg)}, self.config / "claude"),
                              ({**unset, "XDG_CONFIG_HOME": str(xdg)}, xdg / "dockade" / "claude"),
                              (unset, self.home / ".config" / "dockade" / "claude")):
            with self.subTest(env=env):
                proc = self.tier_dir("claude", **env)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout, f"{expected}\nwent on\n")
        for tier in ("opencode", "agy"):
            with self.subTest(tier=tier):
                proc = self.tier_dir(tier)
                self.assertEqual(proc.stdout, f"{self.config / tier}\nwent on\n")

    def test_a_tier_not_in_the_list_is_refused(self):
        for tier in ("widgets", "claude2", "", "claude opencode"):
            with self.subTest(tier=tier):
                proc = self.tier_dir(tier)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertEqual(proc.stdout, "")
        self.assertIn("'widgets' is not a tier sandbox-lib.sh knows", self.tier_dir("widgets").stderr)
        proc = self.operator(tier="widgets")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertIn("'widgets' is not a tier", proc.stderr)

    def test_no_folder_or_no_file_mounts_nothing_and_says_nothing(self):
        self.assertEqual(self.outcome(self.operator()), ("", "", []))
        self.folder.mkdir()
        self.write("README")
        self.assertEqual(self.outcome(self.operator()), (str(self.folder), "", []))

    def test_the_file_mounts_alone_and_read_only_with_one_banner_entry(self):
        path = self.write()
        self.assertEqual(self.outcome(self.operator()), (
            str(self.folder), f"{path} -> /operator/CLAUDE.md:ro",
            ["-v", f"{path}:/operator/CLAUDE.md:ro"]))

    def test_each_name_given_mounts_and_adds_its_own_line(self):
        # As a later caller passing a second name would: one absent is skipped.
        first = self.write("CLAUDE.md")
        second = self.write("settings.json", "{}\n")
        self.assertEqual(self.outcome(self.operator("CLAUDE.md", "absent", "settings.json")), (
            str(self.folder),
            f"{first} -> /operator/CLAUDE.md:ro\n           {second} -> /operator/settings.json:ro",
            ["-v", f"{first}:/operator/CLAUDE.md:ro",
             "-v", f"{second}:/operator/settings.json:ro"]))

    def test_the_folder_and_the_file_resolve_through_links(self):
        dotfiles = self.root / "dotfiles"
        (dotfiles / "claude").mkdir(parents=True)
        target = dotfiles / "notes.md"
        target.write_text("Mine\n")
        self.folder.symlink_to(dotfiles / "claude")
        (dotfiles / "claude" / "CLAUDE.md").symlink_to(Path("..") / "notes.md")
        self.assertEqual(self.outcome(self.operator()), (
            str(dotfiles / "claude"), f"{target} -> /operator/CLAUDE.md:ro",
            ["-v", f"{target}:/operator/CLAUDE.md:ro"]))

    def test_a_relative_config_home_is_taken_from_the_launch_directory(self):
        path = self.write()
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _OPERATOR_HARNESS, "sc_operator_config", str(LIB), "claude",
             str(self.workspace), "CLAUDE.md"],
            capture_output=True, text=True, env=self.env(DOCKADE_CONFIG_HOME="config"),
            cwd=self.root, timeout=60)
        self.assertEqual(self.outcome(proc)[2], ["-v", f"{path}:/operator/CLAUDE.md:ro"])

    def test_a_file_reached_through_a_newline_name_is_mounted_from_its_real_path(self):
        self.folder.mkdir()
        dotfiles = self.root / "dotfiles"
        for target in (dotfiles / "odd\nname" / "notes", dotfiles / "notes\n"):
            with self.subTest(target=target):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("Mine\n")
                Path(str(target).split("\n")[0]).write_text("Not mine\n")
                (self.folder / "CLAUDE.md").symlink_to(target)
                proc = self.operator()
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout, (
                    f"DIR={self.folder}\nDESC={target} -> /operator/CLAUDE.md:ro\n"
                    f"ARG=-v\nARG={target}:/operator/CLAUDE.md:ro\n"))
                (self.folder / "CLAUDE.md").unlink()

    def test_credential_material_behind_a_newline_name_is_refused(self):
        key = self.root / "odd\nname" / ".ssh" / "x"
        key.parent.mkdir(parents=True)
        key.write_text("key\n")
        (self.root / "odd").write_text("Not a key\n")
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").symlink_to(key)
        self.assertRefused(self.operator(), f"{key} is credential material ('.ssh')")

    def test_a_file_whose_walk_reports_no_end_is_refused(self):
        # The first file's end must not stand in for the second's.
        self.write()
        second = self.write("settings.json", "{}\n")
        harness = _OPERATOR_HARNESS.replace('source "$1"; ', (
            'source "$1"; _sc_walk_path() { printf "dir /x\\0"; '
            '[[ "$1" == */settings.json ]] || printf "end %s\\0" "$1"; }; '))
        with mock.patch.dict(globals(), _OPERATOR_HARNESS=harness):
            self.assertEqual(self.operator().returncode, 0)
            proc = self.operator("CLAUDE.md", "settings.json")
        self.assertRefused(proc, "its path could not be resolved.", second)

    def test_a_folder_whose_name_ends_in_a_newline_is_itself(self):
        odd = self.root / "v\n"
        odd.mkdir()
        (self.root / "v").symlink_to(self.workspace)
        self.folder.symlink_to(odd)
        proc = self.operator()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, f"DIR={odd}\nDESC=\n")

    def test_a_dotdot_after_a_link_in_the_config_home_is_taken_physically(self):
        # As the kernel opens the files in it: by name alone it is a/cfg, a decoy.
        (self.root / "far" / "deep").mkdir(parents=True)
        for cfg in ("far/cfg", "a/cfg"):
            (self.root / cfg / "claude").mkdir(parents=True)
        (self.root / "a" / "link").symlink_to(self.root / "far" / "deep")
        proc = self.operator(DOCKADE_CONFIG_HOME=f"{self.root}/a/link/../cfg")
        self.assertEqual(self.outcome(proc), (f"{self.root}/far/cfg/claude", "", []))

    @unittest.skipIf(os.geteuid() == 0, "root enters a mode-000 directory anyway")
    def test_a_folder_that_cannot_be_entered_is_refused(self):
        self.folder.mkdir(mode=0)
        self.addCleanup(self.folder.chmod, 0o755)
        proc = self.operator()
        self.assertEqual((proc.returncode, proc.stdout), (1, ""), proc.stderr)
        self.assertIn(f"REFUSING to read operator files: {self.folder}\n  it cannot be entered.\n",
                      proc.stderr)

    def test_a_file_in_a_protected_directory_named_with_a_newline_is_refused(self):
        odd = self.root / "vault" / "v\n"
        odd.mkdir(parents=True)
        (odd.parent / "v").mkdir()
        (odd / "token").write_text("t\n")
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").symlink_to(odd / "token")
        self.assertEqual(self.operator().returncode, 0)
        for name, why in (("secrets", f"it lies inside the MCP secrets directory ({odd})"),
                          ("secrets-store", f"it lies inside the MCP secrets store ({odd})"),
                          ("git-secrets",
                           f"it lies inside the git service's token directory ({odd})")):
            with self.subTest(name=name):
                (self.config / name).symlink_to(odd)
                self.assertRefused(self.operator(), why)
                (self.config / name).unlink()
        self.assertRefused(self.operator(XDG_RUNTIME_DIR=str(odd)),
                           f"that is {odd}, where host processes keep their sockets")

    def test_a_dangling_link_is_refused(self):
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").symlink_to(self.root / "nowhere")
        self.assertRefused(self.operator(), "it is a link to nothing.")

    def test_anything_but_a_regular_file_is_refused(self):
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").mkdir()
        self.assertRefused(self.operator(), "it is not a regular file.")
        (self.folder / "CLAUDE.md").rmdir()
        os.mkfifo(self.folder / "CLAUDE.md")
        self.assertRefused(self.operator(), "it is not a regular file.")

    def test_a_file_the_workspace_holds_is_refused_whatever_the_override_says(self):
        # The config home inside the workspace, and the folder linked into it.
        inside = self.workspace / "cfg"
        (inside / "claude").mkdir(parents=True)
        (inside / "claude" / "CLAUDE.md").write_text("Mine\n")
        for env in ({}, {"ALLOW_UNSAFE_WORKSPACE": "1"}):
            with self.subTest(env=env):
                self.assertRefused(
                    self.operator(DOCKADE_CONFIG_HOME=str(inside), **env),
                    f"it is inside the workspace ({self.workspace}), which is mounted read-write.",
                    inside / "claude" / "CLAUDE.md")

    def test_a_link_on_the_way_inside_the_workspace_is_refused(self):
        # The file is outside; the link that leads to it is the agent's to swap.
        outside = self.root / "elsewhere"
        outside.mkdir()
        (outside / "CLAUDE.md").write_text("Mine\n")
        (self.workspace / "via").symlink_to(outside)
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").symlink_to(self.workspace / "via" / "CLAUDE.md")
        self.assertRefused(self.operator(),
                           f"the link {self.workspace / 'via'} on the way to it is inside the "
                           f"workspace ({self.workspace}), which is mounted read-write.")

    def test_a_dotfiles_workspace_holding_the_target_is_refused(self):
        # The risk the plan names: the operator's file kept in a dotfiles repo,
        # linked in, and that repo the workspace.
        target = self.workspace / "CLAUDE.md"
        target.write_text("Mine\n")
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").symlink_to(target)
        self.assertRefused(self.operator(), f"{target}: it is inside the workspace")

    def test_a_colon_in_the_path_is_refused(self):
        odd = self.root / "a:b"
        odd.mkdir()
        (odd / "CLAUDE.md").write_text("Mine\n")
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").symlink_to(odd / "CLAUDE.md")
        self.assertRefused(self.operator(), "contains ':', which docker -v cannot mount.")

    def test_credential_material_is_refused(self):
        (self.home / ".ssh").mkdir()
        (self.home / ".ssh" / "notes").write_text("Mine\n")
        (self.home / ".netrc").write_text("machine x\n")
        self.folder.mkdir()
        for target, what in ((self.home / ".ssh" / "notes", ".ssh"),
                             (self.home / ".netrc", ".netrc")):
            with self.subTest(target=target):
                (self.folder / "CLAUDE.md").symlink_to(target)
                self.assertRefused(self.operator(), f"is credential material ('{what}')")
                (self.folder / "CLAUDE.md").unlink()

    def test_a_file_in_the_secrets_directory_is_refused_by_its_real_name(self):
        # The secrets directory linked to a folder of another name, and the file
        # linked into that: a credential all the same, named by where it lies.
        creds = self.root / "vault" / "creds"
        creds.mkdir(parents=True)
        (creds / "token").write_text("s3cret\n")
        (self.config / "secrets").symlink_to(creds)
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").symlink_to(creds / "token")
        self.assertRefused(self.operator(),
                           f"{creds / 'token'}: it lies inside the MCP secrets directory ({creds}).")

    def test_a_file_in_the_secrets_store_is_refused_by_its_real_name(self):
        creds = self.root / "vault" / "age-store"
        creds.mkdir(parents=True)
        (creds / "identity.age").write_text("age\n")
        (self.config / "secrets-store").symlink_to(creds)
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").symlink_to(creds / "identity.age")
        self.assertRefused(self.operator(),
                           f"{creds / 'identity.age'}: it lies inside the MCP secrets store ({creds}).")

    def test_a_failing_find_refuses_a_present_operator_file(self):
        path = self.write()
        stub = self.root / "stub-bin"
        stub.mkdir()
        find_shim = stub / "find"
        find_shim.write_text('#!/bin/sh\necho "find: broken" >&2; exit 2\n')
        find_shim.chmod(0o755)
        proc = self.operator(PATH=f"{stub}{os.pathsep}{os.environ['PATH']}")
        self.assertRefused(proc, "could not be scanned for a socket or FIFO (find exited 2).",
                           path=path)
        self.assertIn("find: broken", proc.stderr)

    def test_the_read_only_mount_rules_hold(self):
        # A file under a runtime directory: what every read-only mount refuses.
        runtime = self.root / "run-user"
        runtime.mkdir()
        (runtime / "notes").write_text("Mine\n")
        self.folder.mkdir()
        (self.folder / "CLAUDE.md").symlink_to(runtime / "notes")
        self.assertRefused(self.operator(XDG_RUNTIME_DIR=str(runtime)),
                           f"that is {runtime}, where host processes keep their sockets.")


# What run-claude-sandbox.sh does with them: pick the tag, then build it.
_JDK_HARNESS = ('set -euo pipefail; source "$1"; sc_jdk_variant claude-sandbox; '
                'sc_build_image "$SC_IMAGE" claude-sandbox "$2" '
                '${SC_BUILD_ARGS[@]+"${SC_BUILD_ARGS[@]}"}')


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class JdkVariantTests(unittest.TestCase):
    """``sc_jdk_variant`` and ``sc_build_image``: ``SANDBOX_JDK`` chooses the tag and
    the build, and anything else is the default image exactly as before."""

    def build(self, jdk: str | None, no_cache: str = "") -> _Run:
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "docker"
            stub.write_text(_DOCKER_STUB)
            stub.chmod(0o755)
            log = Path(tmp) / "calls.log"
            log.touch()
            env = {k: v for k, v in os.environ.items() if k != "SANDBOX_JDK"}
            env.update(PATH=f"{tmp}{os.pathsep}{env['PATH']}", STUB_LOG=str(log))
            if jdk is not None:
                env["SANDBOX_JDK"] = jdk
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", _JDK_HARNESS, "sc_jdk_variant", str(LIB), no_cache],
                capture_output=True, text=True, env=env, timeout=60)
            return _Run(proc.returncode, proc.stderr, log.read_text().splitlines())

    @staticmethod
    def expected(tag: str, *, no_cache: bool = False, jdk: str | None = None) -> str:
        parts = ["build", "-t", tag]
        if no_cache:
            parts.append("--no-cache")
        parts += ["--build-arg", f"USER_UID={os.getuid()}",
                  "--build-arg", f"USER_GID={os.getgid()}"]
        if jdk:
            parts += ["--build-arg", f"JDK={jdk}"]
        parts += ["-f", f"{ROOT}/claude-sandbox/Dockerfile", str(ROOT)]
        return " ".join(parts)

    def test_unset_or_empty_builds_the_default_image_as_before(self):
        for jdk in (None, ""):
            with self.subTest(jdk=jdk):
                run = self.build(jdk)
                self.assertEqual(run.status, 0, run.stderr)
                self.assertEqual(run.docker_calls, [self.expected("claude-sandbox")])

    def test_a_major_version_adds_the_build_arg_and_suffixes_the_tag(self):
        run = self.build("21")
        self.assertEqual(run.status, 0, run.stderr)
        self.assertEqual(run.docker_calls, [self.expected("claude-sandbox-jdk21", jdk="21")])

    def test_no_cache_combines_with_the_variant(self):
        run = self.build("21", "--no-cache")
        self.assertEqual(run.status, 0, run.stderr)
        self.assertEqual(run.docker_calls,
                         [self.expected("claude-sandbox-jdk21", no_cache=True, jdk="21")])

    def test_anything_but_a_major_version_is_refused_and_builds_nothing(self):
        # It becomes part of an apt package name and an image tag.
        for jdk in ("latest", "21.0", "021", "0", " 21", "21\n", "21;x", "-1"):
            with self.subTest(jdk=jdk):
                run = self.build(jdk)
                self.assertEqual(run.status, 1, run.stderr)
                self.assertIn("REFUSING SANDBOX_JDK=", run.stderr)
                self.assertEqual(run.docker_calls, [])


_LAUNCHERS = tuple(p.name for p in launchers(ROOT))

# Logs and fails every call: the launchers below must never get as far as docker.
_FAILING_DOCKER_STUB = '#!/bin/bash\nprintf \'%s\\n\' "$*" >> "$STUB_LOG"\nexit 1\n'


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class LauncherCdpathTests(unittest.TestCase):
    """Every launcher, run up to the workspace guard with CDPATH exported.

    The decoy holds every relative name the launch uses, so a plain ``cd`` anywhere on
    the way lands in it and prints it: the guard then gets a two-line path, or the
    launcher cannot find ``sandbox-lib.sh``, and either way never refuses ``$HOME``
    by name."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home" / "alice"
        self.home.mkdir(parents=True)
        (self.home.parent / "dockade").symlink_to(ROOT)
        self.decoy = self.root / "decoy"
        for name in ("alice", "dockade"):
            (self.decoy / name).mkdir(parents=True)
        stubs = self.root / "bin"
        stubs.mkdir()
        (stubs / "docker").write_text(_FAILING_DOCKER_STUB)
        (stubs / "docker").chmod(0o755)
        self.log = self.root / "docker.log"
        self.log.touch()
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("ALLOW_UNSAFE_WORKSPACE", "XDG_RUNTIME_DIR",
                                 "DOCKADE_CONFIG_HOME", "XDG_CONFIG_HOME", "SANDBOX_JDK",
                                 "SANDBOX_IMAGE", "SANDBOX_REFS")}
        self.env.update(HOME=str(self.home), CDPATH=str(self.decoy), STUB_LOG=str(self.log),
                        PATH=f"{stubs}{os.pathsep}{self.env['PATH']}")

    def launch(self, script: str):
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, script, "alice"], capture_output=True, text=True,
            env=self.env, cwd=self.home.parent, timeout=60)

    def assertRefusedHome(self, proc):
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"REFUSING to mount workspace: {self.home}\n", proc.stderr)
        self.assertIn("that is your home directory", proc.stderr)
        self.assertEqual(self.log.read_text(), "", "the launcher reached docker")

    def test_a_relative_workspace_is_taken_from_the_launch_directory(self):
        for launcher in _LAUNCHERS:
            with self.subTest(launcher=launcher):
                self.assertRefusedHome(self.launch(str(ROOT / launcher)))

    def test_a_launcher_run_by_a_relative_path_finds_its_library(self):
        for launcher in _LAUNCHERS:
            with self.subTest(launcher=launcher):
                self.assertRefusedHome(self.launch(f"dockade/{launcher}"))


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class LauncherMountNameTests(unittest.TestCase):
    """Every launcher refuses a folder it cannot name, a path holding ':', or a folder
    it cannot enter, before any ``docker`` call."""

    def assertEachLauncherRefuses(self, root: Path, workspace: Path, why: str):
        (root / "home").mkdir()
        stubs = root / "bin"
        stubs.mkdir()
        (stubs / "docker").write_text(_FAILING_DOCKER_STUB)
        (stubs / "docker").chmod(0o755)
        log = root / "docker.log"
        env = {k: v for k, v in os.environ.items()
               if k not in ("ALLOW_UNSAFE_WORKSPACE", "XDG_RUNTIME_DIR", "CDPATH",
                            "DOCKADE_CONFIG_HOME", "XDG_CONFIG_HOME", "SANDBOX_JDK",
                            "SANDBOX_IMAGE", "SANDBOX_REFS")}
        env.update(HOME=str(root / "home"), STUB_LOG=str(log),
                   PATH=f"{stubs}{os.pathsep}{env['PATH']}")
        for launcher in _LAUNCHERS:
            with self.subTest(launcher=launcher):
                log.write_text("")
                proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                    [_BASH, str(ROOT / launcher), str(workspace)],
                    capture_output=True, text=True, env=env, timeout=60)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"REFUSING to mount workspace: {workspace}\n", proc.stderr)
                self.assertIn(why, proc.stderr)
                self.assertEqual(log.read_text(), "", "the launcher reached docker")

    def test_a_folder_named_with_a_space_is_refused_before_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            workspace = root / "acme widgets"
            workspace.mkdir()
            self.assertEachLauncherRefuses(
                root, workspace, "Its folder name 'acme widgets' cannot be its path")

    def test_a_folder_whose_name_ends_in_a_newline_is_refused_before_docker(self):
        # Not launched as its sibling, whose name is usable.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "v").mkdir()
            workspace = root / "v\n"
            workspace.mkdir()
            self.assertEachLauncherRefuses(
                root, workspace, "Its folder name 'v\n' cannot be its path")

    def test_a_colon_in_a_parent_directory_is_refused_before_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            workspace = root / "a:b" / "proj"
            workspace.mkdir(parents=True)
            self.assertEachLauncherRefuses(
                root, workspace, "Its path contains ':', which docker -v cannot mount.")

    def test_a_folder_that_cannot_be_entered_is_refused_before_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.assertEachLauncherRefuses(
                root, root / "gone", "it is not a directory that can be entered.")


class CdpathStaticTests(unittest.TestCase):
    """Every ``cd`` in the launchers and ``sandbox-lib.sh`` is ``CDPATH='' cd``.

    An exported CDPATH sends a relative ``cd x`` to a CDPATH entry holding ``x`` before
    ``$PWD``, and then ``cd`` prints the directory it chose, so ``$(cd x && pwd)`` is a
    two-line string naming somewhere else and every check against it passes without a
    word. ``cd ./x`` and absolute paths are immune, but nothing at these sites keeps
    their arguments in that shape. The behavioural tests reach most sites; this pins the
    one they cannot (``SANDBOX_REPO_ROOT``, reached only by a relative ``source``), the
    one in ``_sc_real_dir`` that every other site in the library shares, and any ``cd``
    added later. ``pushd`` searches CDPATH the same way, so it
    is held to the same form."""

    def test_every_cd_clears_cdpath(self):
        changes_dir = re.compile(r"(?<![\w-])(cd|pushd)(?=\s|$)")
        for name in ("sandbox-lib.sh", *_LAUNCHERS):
            for number, line in enumerate((ROOT / name).read_text().splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                for match in changes_dir.finditer(line):
                    with self.subTest(at=f"{name}:{number}"):
                        self.assertTrue(line[:match.start()].endswith("CDPATH='' "),
                                        f"{name}:{number}: {line.strip()}")


# The launchers' shell options, then the function with every path in a scratch dir,
# then proof the caller is still running: a `set -e` exit would never reach the echo.
_TZ_HARNESS = ('set -euo pipefail; source "$1"; _sc_host_timezone_from "$2" "$3" "$4"; '
               'printf "SC_TZ=%s\\n" "$SC_TZ"')

# A `readlink` with no `-f`, as on macOS before 12.3: it refuses the option, the only
# one the function passes.
_READLINK_NO_F_STUB = '#!/bin/sh\necho "readlink: illegal option -- f" >&2\nexit 1\n'


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class HostTimezoneTests(unittest.TestCase):
    """``sc_host_timezone`` on the ``/etc/localtime`` symlink branch. The launchers call
    it under ``set -euo pipefail`` on every launch without ``TZ``, so a ``readlink`` that
    rejects ``-f`` must fall to UTC, as the function's comment says a bad guess does,
    rather than end the launch. The tests call ``_sc_host_timezone_from``, which it
    wraps, with the paths passed in, so the branch is reached whatever the runner's own
    ``/etc`` holds, and the zoneinfo root is a scratch directory, so no tzdata is
    needed."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # Resolved, because `readlink -f` answers with the canonical path.
        self.root = Path(tmp.name).resolve()
        self.zoneinfo = self.root / "zoneinfo"
        (self.zoneinfo / "Europe").mkdir(parents=True)
        (self.zoneinfo / "Europe" / "Stockholm").write_text("TZif")
        self.localtime = self.root / "localtime"
        self.localtime.symlink_to(self.zoneinfo / "Europe" / "Stockholm")
        self.bin = self.root / "bin"
        self.bin.mkdir()

    def run_lib(self, *, readlink_has_f: bool, timezone_file: str = "no-timezone",
                localtime: Path | None = None) -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in os.environ.items() if k != "TZ"}
        if not readlink_has_f:
            stub = self.bin / "readlink"
            stub.write_text(_READLINK_NO_F_STUB)
            stub.chmod(0o755)
            env["PATH"] = f"{self.bin}{os.pathsep}{env['PATH']}"
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _TZ_HARNESS, "_sc_host_timezone_from", str(LIB),
             str(self.root / timezone_file), str(localtime or self.localtime),
             str(self.zoneinfo)],
            capture_output=True, text=True, env=env, timeout=60)

    def test_a_working_readlink_yields_the_zone_name(self):
        proc = self.run_lib(readlink_has_f=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "SC_TZ=Europe/Stockholm\n")

    def test_a_readlink_without_f_falls_to_utc_and_the_caller_runs_on(self):
        proc = self.run_lib(readlink_has_f=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "SC_TZ=UTC\n")
        # The shim's complaint stays out of the launcher's output.
        self.assertEqual(proc.stderr, "")

    def test_a_localtime_that_is_not_a_symlink_is_utc(self):
        # A regular file inside the zoneinfo tree: resolving it would name a zone, so
        # only the symlink check keeps a copied-in /etc/localtime at UTC.
        proc = self.run_lib(readlink_has_f=True,
                            localtime=self.zoneinfo / "Europe" / "Stockholm")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "SC_TZ=UTC\n")

    def test_the_launchers_entry_point_passes_the_real_paths(self):
        harness = ('set -euo pipefail; source "$1"; '
                   '_sc_host_timezone_from() { printf "%s\\n" "$*"; }; sc_host_timezone')
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", harness, "sc_host_timezone", str(LIB)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "/etc/timezone /etc/localtime /usr/share/zoneinfo\n")

    def test_a_timezone_file_still_wins_over_the_symlink(self):
        (self.root / "timezone").write_text("America/Denver\n")
        proc = self.run_lib(readlink_has_f=True, timezone_file="timezone")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "SC_TZ=America/Denver\n")


if __name__ == "__main__":
    unittest.main()
