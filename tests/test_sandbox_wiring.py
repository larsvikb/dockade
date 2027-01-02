# SPDX-License-Identifier: Apache-2.0
"""Guards over the three things that point a sandbox at the gateway, the two that
point it at the git service, and the mode gate on each grant the firewall makes.

The wiring is deliberately spread across three files that cannot see each other, so
this is where they are held together:

  init-firewall.sh       grants the route, governed mode only (and, for the git
                         service, writes the github.com rewrites beside its grant)
  sandbox-lib.sh         discovers the gateway, exempts it from the proxy, passes it on
                         (sc_governed_egress, which the governed launchers call), and
                         lets it alone sit on mcp-net too, with the egress proxy
                         (sc_refuse_dual_homed, which every launcher calls)
  tier-setup.sh          writes the file the wrapper points `--mcp-config` at
  claude-wrapper.sh      puts the flags on every invocation

Every failure here is SILENT at runtime, which is why they are worth asserting rather
than leaving to review. A missing firewall grant looks like a gateway that is down. A
missing `NO_PROXY` entry looks like a governance refusal, because the egress proxy
answers "egress denied by policy" for a private address. A wrapper pointed at the wrong
binary looks like Claude Code is not installed. None of them fails loudly, and none is
visible from inside the file that caused it.

Text-parsed rather than executed, for the reason tests/test_topology.py is: these are
shell scripts that arm a firewall and launch containers, and running them is what
`make check-boundary` does on a host.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from typing import ClassVar

from _loader import load_protocol, load_tool_gateway
from test_git_secret_scan import hook_names
from test_launcher_run_flags import launchers
from test_topology import (
    _dockerfile_instructions,
    _environment_of,
    _raw_networks,
    _service,
    _service_names,
    _top,
)

ROOT = Path(__file__).resolve().parents[1]
FIREWALL = (ROOT / "sandbox-common" / "init-firewall.sh").read_text()
LAUNCHER = (ROOT / "run-claude-sandbox.sh").read_text()
LIB = (ROOT / "sandbox-lib.sh").read_text()
TIER_SETUP = (ROOT / "claude-sandbox" / "tier-setup.sh").read_text()
WRAPPER = (ROOT / "claude-sandbox" / "claude-wrapper.sh").read_text()
DOCKERFILE = (ROOT / "claude-sandbox" / "Dockerfile").read_text()


def _function_body(text: str, name: str) -> str:
    """A shell function's text, from ``name() {`` to the ``}`` that closes it."""
    match = re.search(rf"^{name}\(\) {{\n.*?^}}$", text, re.M | re.S)
    if match is None:
        raise AssertionError(f"no function {name}")
    return match.group(0)


def _bash_parsed(src: str) -> str:
    """``src`` as bash prints it with ``declare -f``: continuations joined, comments
    dropped, quoting and heredocs kept, one space between words. Syntax-checked
    standalone with ``bash -n`` first so an unmatched ``}`` cannot close the wrapper
    function early and execute commands before ``declare -f`` runs."""
    bash = shutil.which("bash")
    if bash is None:
        raise AssertionError("bash is required to parse shell hooks")
    subprocess.run(  # noqa: S603 (absolute path from shutil.which; src is a hook or fixture)
        [bash, "-n"], input=src, capture_output=True, text=True, check=True,
    )
    return subprocess.run(  # noqa: S603 (absolute path from shutil.which; src is a hook or fixture)
        [bash, "-c", f"_hook() {{\n{src}\n}}\ndeclare -f _hook"],
        capture_output=True, text=True, check=True,
    ).stdout


class FirewallGrantTests(unittest.TestCase):
    """The route to each data-plane service, and the mode that must not have it."""

    #: Each grant's address variable, with the gate its rule must sit directly under.
    GATES: ClassVar[dict[str, str]] = {
        "EGRESS_PROXY_IP":
            'if [[ "$MODE" != "local" && "${EGRESS_PROXY_IP:-}" =~ ^[0-9.]+$ ]]; then',
        "TOOL_GATEWAY_IP":
            'if [[ "$MODE" = "governed" && "${TOOL_GATEWAY_IP:-}" =~ ^[0-9.]+$ ]]; then',
        "GIT_SERVICE_IP":
            'if [[ "$MODE" = "governed" && "${GIT_SERVICE_IP:-}" =~ ^[0-9.]+$ ]]; then',
        "LLM_IP": 'if [ "$MODE" = "local" ]; then',
    }

    #: Every rule that lets a packet out, in the script's order: the grants above, and
    #: loopback, DNS, standalone's host gateway and allowlist, and replies.
    OUTPUT_ACCEPTS: ClassVar[list[str]] = [
        '-A OUTPUT -o lo -j ACCEPT',
        '-A OUTPUT -p udp --dport 53 -d "$ns" -j ACCEPT',
        '-A OUTPUT -p tcp --dport 53 -d "$ns" -j ACCEPT',
        '-A OUTPUT -d "$HOST_IP" -j ACCEPT',
        '-A OUTPUT -p tcp -d "$EGRESS_PROXY_IP" --dport "${EGRESS_PROXY_PORT:-8080}" -j ACCEPT',
        '-A OUTPUT -p tcp -d "$TOOL_GATEWAY_IP" --dport "${TOOL_GATEWAY_PORT:-8100}" -j ACCEPT',
        '-A OUTPUT -p tcp -d "$GIT_SERVICE_IP" --dport "${GIT_SERVICE_PORT:-8120}" -j ACCEPT',
        '-A OUTPUT -p tcp -d "$LLM_IP" --dport "${LLM_PORT:-8080}" -j ACCEPT',
        '-A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT',
        '-A OUTPUT -p tcp --dport 443 -m set --match-set allowed-domains dst -j ACCEPT',
        '-A OUTPUT -p tcp --dport 80 -m set --match-set allowed-domains dst -j ACCEPT',
    ]

    def test_the_gateway_is_granted_as_a_slash_32_on_its_port(self):
        # Per service, never as a subnet allow — the rule init-firewall.sh states for
        # every data-plane service and the one this is the third instance of.
        self.assertRegex(
            FIREWALL,
            r'iptables -A OUTPUT -p tcp -d "\$TOOL_GATEWAY_IP" \\\n'
            r'\s*--dport "\$\{TOOL_GATEWAY_PORT:-8100\}" -j ACCEPT')

    def test_the_script_lets_out_exactly_the_listed_rules(self):
        # The whole set, so a second grant fails here however it spells its destination:
        # another quoting, a subnet, or none.
        code = "\n".join(ln for ln in FIREWALL.replace("\\\n", " ").splitlines()
                         if not ln.lstrip().startswith("#"))
        rules = [" ".join(rule.split())
                 for rule in re.findall(r"\biptables\s([^\n;&|]*\bACCEPT)\b", code)]
        self.assertEqual([rule for rule in rules if "OUTPUT" in rule], self.OUTPUT_ACCEPTS)

    def test_each_grant_sits_directly_under_its_mode_gate(self):
        # No launcher passes a mode another mode's address, so a lost gate opens nothing
        # until one regresses, and nothing at runtime shows it. The gate and its rule
        # together: `if [ "$MODE" = "local" ]` opens other branches too. An ungated copy
        # elsewhere fails the test above.
        for var, gate in self.GATES.items():
            with self.subTest(grant=var):
                self.assertIn(f'\n{gate}\n    iptables -A OUTPUT -p tcp -d "${var}" \\\n',
                              FIREWALL, f"the {var} grant is not directly under its gate")

    def test_the_grant_needs_an_address_to_have_been_passed(self):
        # An unset variable must not become an `iptables -d ""`, which would either
        # error or — worse — be interpreted as something wider.
        self.assertIn(r'"${TOOL_GATEWAY_IP:-}" =~ ^[0-9.]+$', FIREWALL)


def _git_service_branch() -> str:
    match = re.search(r'^if \[\[ "\$MODE" = "governed" && "\$\{GIT_SERVICE_IP:-\}" '
                      r'=~ \^\[0-9\.\]\+\$ \]\]; then\n.*?^fi$', FIREWALL, re.M | re.S)
    if match is None:
        raise AssertionError("init-firewall.sh has no governed git service branch "
                             "needing an address")
    return match.group(0)


class GitServiceWiringTests(unittest.TestCase):
    """The git service's grant, its rewrites, and the discovery that feeds both.
    tests/test_init_firewall.py runs the branch; this holds it in place."""

    def test_the_grant_is_a_slash_32_on_its_port_in_the_governed_branch(self):
        self.assertRegex(
            _git_service_branch(),
            r'iptables -A OUTPUT -p tcp -d "\$GIT_SERVICE_IP" \\\n'
            r'\s*--dport "\$\{GIT_SERVICE_PORT:-8120\}" -j ACCEPT')

    def test_the_rewrite_is_written_only_in_that_branch(self):
        branch = _git_service_branch()
        self.assertIn("insteadOf", branch)
        self.assertEqual(FIREWALL.count("insteadOf"), branch.count("insteadOf"))
        self.assertFalse("pushInsteadOf" in FIREWALL, "init-firewall.sh writes a push rewrite")

    def test_the_service_is_discovered_on_the_sandbox_network(self):
        body = _function_body(LIB, "sc_governed_egress")
        self.assertIn('git_ip="$(sc_service_ip "$git_name" "$net")"', body)
        self.assertIn('git_name="${GIT_SERVICE_NAME:-$SC_GIT_SERVICE_DEFAULT}"', body)

    def test_the_service_is_exempt_from_the_proxy(self):
        self.assertIn('no_proxy_list="${no_proxy_list},${git_name},${git_ip}"', LIB)

    def test_the_address_and_port_reach_the_container(self):
        for var, local in (("GIT_SERVICE_IP", "git_ip"), ("GIT_SERVICE_PORT", "git_port")):
            with self.subTest(variable=var):
                self.assertIn(f'-e "{var}=${local}"', LIB)

    def test_the_default_name_and_port_are_the_ones_compose_deploys(self):
        names = re.findall(r"^SC_GIT_SERVICE_DEFAULT=(\S+)$", LIB, re.M)
        self.assertEqual(names, [_service("git-service")["container_name"]])
        deployed = _environment_of("git-service")["GIT_PORT"].strip("\"'")
        self.assertIn(f'git_port="${{GIT_SERVICE_PORT:-{deployed}}}"', LIB)
        self.assertIn(f'"${{GIT_SERVICE_PORT:-{deployed}}}"', _git_service_branch())

    def test_opencode_passes_neither_address_nor_port(self):
        # Tier 2 has no route to the service and no git egress: no rewrite, no grant.
        opencode = (ROOT / "run-opencode-sandbox.sh").read_text()
        self.assertNotIn("GIT_SERVICE", opencode)
        self.assertNotIn("sc_governed_egress", opencode)


class LauncherTests(unittest.TestCase):
    """Discovery, the proxy exemption, and what reaches the container."""

    def test_the_gateway_is_discovered_on_the_sandbox_network(self):
        self.assertIn('gateway_ip="$(sc_service_ip "$gateway_name" "$net")"', LIB)

    def test_the_gateway_is_exempt_from_the_proxy(self):
        # THE ONE THAT FAILS MOST CONFUSINGLY. Claude Code's MCP transport honours the
        # proxy environment, and the egress proxy hard-blocks private ranges — so
        # without this the agent gets "egress denied by policy" for its own tool
        # gateway, an error naming the wrong component and a refusal governance never
        # made. Measured from inside a sandbox before the line existed.
        self.assertIn(
            'no_proxy_list="${no_proxy_list},${gateway_name},${gateway_ip}"', LIB)

    def test_both_cases_of_no_proxy_carry_the_same_list(self):
        # curl reads `http_proxy` in lower case only and NO_PROXY in either; the
        # pairing exists for that asymmetry, and a new entry added to one spelling
        # would be absent from whichever tools read the other.
        self.assertIn('-e "NO_PROXY=$no_proxy_list"', LIB)
        self.assertIn('-e "no_proxy=$no_proxy_list"', LIB)

    def test_the_address_and_port_reach_the_container(self):
        for var, local in (("TOOL_GATEWAY_IP", "gateway_ip"),
                           ("TOOL_GATEWAY_PORT", "gateway_port")):
            with self.subTest(variable=var):
                self.assertIn(f'-e "{var}=${local}"', LIB)

    def test_the_default_port_is_the_one_compose_deploys(self):
        # Two ends, no compiler. A drift here points the sandbox at a port nothing
        # serves, and the symptom is an MCP server that fails to connect.
        deployed = _environment_of("tool-gateway")["GATEWAY_AGENT_PORT"].strip("\"'")
        self.assertIn(f'gateway_port="${{TOOL_GATEWAY_PORT:-{deployed}}}"', LIB)

    def test_the_default_names_are_the_containers_compose_puts_on_both_networks(self):
        # One pair of defaults, read by both the discovery that grants the firewall /32
        # and the gate that exempts a container on both networks, so the two cannot
        # name different containers; and that pair is exactly what compose dual-homes.
        defaults = dict(re.findall(r"^SC_(EGRESS_PROXY|TOOL_GATEWAY)_DEFAULT=(\S+)$",
                                   LIB, re.M))
        self.assertEqual(sorted(defaults), ["EGRESS_PROXY", "TOOL_GATEWAY"])
        reads = {var: f'"${{{var}_NAME:-$SC_{var}_DEFAULT}}"' for var in defaults}
        for function in ("sc_governed_egress", "sc_refuse_dual_homed"):
            body = _function_body(LIB, function)
            for var, read in reads.items():
                with self.subTest(function=function, variable=var):
                    self.assertIn(read, body)
        # No other default for either name anywhere in the library.
        self.assertEqual(len(re.findall(r"(?:EGRESS_PROXY|TOOL_GATEWAY)_NAME:-", LIB)), 4)
        networks = {key: body.get("name", key) for key, body in _top("networks").items()}
        both = {"sandbox-net", "mcp-net"}
        dual_homed = {_service(svc).get("container_name", svc) for svc in _service_names()
                      if both <= {networks[n] for n in _raw_networks(svc)}}
        self.assertEqual(dual_homed, set(defaults.values()))

    def test_each_launcher_checks_for_dual_homed_containers_before_any_discovery(self):
        # The gate refuses before anything is waited on or started: right after the
        # network is settled, ahead of the egress discovery and any service lookup.
        call = 'sc_refuse_dual_homed "$SANDBOX_NET"\n'
        for path in launchers(ROOT):
            text = path.read_text()
            with self.subTest(launcher=path.name):
                self.assertEqual(text.count("sc_refuse_dual_homed"), 1)
                ensure = text.index('sc_ensure_network "$SANDBOX_NET" ')
                gate = text.index(call)
                self.assertLess(ensure, gate)
                after = [text.index(step, ensure) for step in
                         ("sc_governed_egress ", "sc_service_ip ", "sc_wait_healthy ",
                          "\ndocker run ") if step in text[ensure:]]
                self.assertLess(gate, min(after))

    def test_a_missing_gateway_is_reported_rather_than_fatal(self):
        # The sandbox still launches: `--strict-mcp-config` goes on unconditionally, so
        # no gateway means a provably empty tool surface rather than a failed start.
        # That is Claude Code's flag, so Claude's launcher says it, not the library.
        self.assertIn("MCP surface is empty", LAUNCHER)
        self.assertNotIn("MCP surface is empty", LIB)

    def test_the_launcher_wires_governed_egress_after_choosing_its_network(self):
        # sc_ensure_network decides whether the network may be the standalone bridge;
        # sc_governed_egress then asks what is on it, so the order matters.
        ensure = LAUNCHER.index('sc_ensure_network "$SANDBOX_NET" true')
        self.assertLess(ensure, LAUNCHER.index('sc_governed_egress "$SANDBOX_NET"'))

    def test_the_launcher_passes_the_proxy_env_to_docker_run(self):
        # The silent failure: a launcher that computes the env and drops it launches
        # with no proxy variables and no EGRESS_PROXY_IP, which the firewall reads as
        # the standalone posture — direct egress, nothing audited.
        run = LAUNCHER[LAUNCHER.index('docker run "${RUN_MODE_ARGS[@]}"'):]
        self.assertIn('${SC_PROXY_ENV_ARGS[@]+"${SC_PROXY_ENV_ARGS[@]}"}', run)

    def test_the_launcher_prints_both_descriptions(self):
        self.assertIn('echo "Egress:    $SC_EGRESS_DESC"', LAUNCHER)
        self.assertIn('echo "Tools:     $SC_TOOLS_DESC; MCP surface is empty"', LAUNCHER)
        self.assertIn('echo "Tools:     $SC_TOOLS_DESC"', LAUNCHER)


class WorkspaceMountWiringTests(unittest.TestCase):
    """Each launcher mounts, starts in and prints the path ``sc_workspace_mount`` names.

    tests/test_launcher_lib.py runs the function and a launcher's refusal; a launcher
    that computed the path and still mounted at ``/workspace`` would pass both, and
    give every project the one memory folder again."""

    MOUNT = '    -v "$WORKSPACE":"$SC_WORKSPACE_MOUNT" \\\n    -w "$SC_WORKSPACE_MOUNT" \\\n'

    def test_each_launcher_mounts_and_starts_in_the_named_path(self):
        for path in launchers(ROOT):
            text = path.read_text()
            with self.subTest(launcher=path.name):
                guard = text.index('sc_guard_workspace "$WORKSPACE"\n'
                                   'WORKSPACE="$SC_WORKSPACE"\n'
                                   'sc_workspace_mount "$WORKSPACE"\n')
                run = text.index("\ndocker run ")
                self.assertLess(guard, run)
                self.assertEqual(text.count(self.MOUNT), 1)
                self.assertGreater(text.index(self.MOUNT), run)
                self.assertEqual(re.findall(r"^\s*-w\b.*", text, re.M),
                                 ['    -w "$SC_WORKSPACE_MOUNT" \\'])
                self.assertIn('echo "Workspace: $WORKSPACE -> $SC_WORKSPACE_MOUNT"', text)
                self.assertNotRegex(text, r":/workspace\b")


class GatewayConfigTests(unittest.TestCase):
    """The file the wrapper points `--mcp-config` at."""

    def config(self, ip: str = "172.30.0.11", port: str = "8100") -> dict:
        """The heredoc tier-setup.sh writes, rendered with its two variables.

        Extracted and substituted rather than executed: running tier-setup.sh means
        running a boot script as root. What is under test is the DOCUMENT, and it is
        parsed as JSON here so a trailing comma or an unquoted value fails loudly
        instead of at a session start on someone's machine."""
        body = re.search(r'install -o root -g root -m 0644 /dev/stdin '
                         r'"\$MCP_GATEWAY_CONFIG" <<EOF\n(.*?)\nEOF',
                         TIER_SETUP, re.S)
        self.assertIsNotNone(body, "tier-setup.sh no longer writes the gateway config")
        rendered = (body.group(1)
                    .replace("${TOOL_GATEWAY_IP}", ip)
                    .replace("${TOOL_GATEWAY_PORT:-8100}", port)
                    .replace("${SANDBOX_ID}", self.SANDBOX_ID))
        return json.loads(rendered)

    SANDBOX_ID = "0123456789abcdef" * 2

    def mint(self) -> str:
        """The line that mints the sandbox id, run alone. Only the pipeline runs, not
        the boot script around it."""
        line = re.search(r'^\s*SANDBOX_ID="\$\((.*)\)"$', TIER_SETUP, re.M)
        self.assertIsNotNone(line, "tier-setup.sh no longer mints a sandbox id")
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which; the line is this repo's)
            [bash, "-c", line.group(1)], capture_output=True, text=True,
            check=True).stdout

    def test_the_document_is_valid_json_with_one_server(self):
        self.assertEqual(list(self.config()["mcpServers"]), ["gateway"])

    def test_the_key_is_the_name_the_gateway_answers_to(self):
        # The agent sees `mcp__<key>__<server>__<tool>`, so a mismatch is invisible —
        # both sides keep working and only the name in a transcript is wrong.
        self.assertIn(load_protocol().SERVER_NAME, self.config()["mcpServers"])

    def test_the_url_is_the_path_the_gateway_serves(self):
        entry = self.config()["mcpServers"]["gateway"]
        self.assertEqual(entry["type"], "http")
        self.assertEqual(entry["url"], "http://172.30.0.11:8100/mcp")

    def test_the_sandbox_id_is_sent_literally_in_the_header_the_gateway_reads(self):
        # Literal: the id is minted in the root phase, in no environment the agent's
        # Claude Code inherits, and expansion can blank a credential-looking value
        # (NOTES.md). Either would send every sandbox as one with no id.
        entry = self.config()["mcpServers"]["gateway"]
        self.assertEqual(entry["headers"], {"X-Dockade-Sandbox": self.SANDBOX_ID})
        self.assertEqual(load_tool_gateway({"GATEWAY_AGENT_BIND": "172.30.0.11"})
                         .SANDBOX_HEADER, "X-Dockade-Sandbox".lower())

    def test_the_id_is_minted_in_the_shape_the_gateway_forwards(self):
        gateway = load_tool_gateway({"GATEWAY_AGENT_BIND": "172.30.0.11"})
        first, second = self.mint(), self.mint()
        self.assertRegex(first, r"\A[0-9a-f]{32}\Z")
        self.assertTrue(gateway._SANDBOX_RE.fullmatch(first))
        self.assertNotEqual(first, second)

    def test_the_id_is_minted_on_every_boot_beside_the_file_it_is_written_to(self):
        # In the root phase, after the stale file is removed and before the new one is
        # written: a fresh id per boot, never one carried over in the config volume.
        mint = TIER_SETUP.index('SANDBOX_ID="$(')
        self.assertLess(TIER_SETUP.index('rm -f "$MCP_GATEWAY_CONFIG"'), mint)
        self.assertLess(mint, TIER_SETUP.index('"$MCP_GATEWAY_CONFIG" <<EOF'))
        self.assertLess(mint, TIER_SETUP.index('exec gosu "$USERNAME" "$0" "$@"'))
        self.assertEqual(TIER_SETUP.count("SANDBOX_ID="), 1)

    def test_the_boot_prints_the_prefix_a_card_shows(self):
        # The prefix and never more: the boot log is not where the whole id belongs.
        printed = [m for line in TIER_SETUP.splitlines()
                   if re.match(r"\s*(echo|printf)\b", line)
                   for m in re.findall(r"\$(?:\{SANDBOX_ID\b[^}]*\}|SANDBOX_ID\b)",
                                       line)]
        self.assertEqual(printed, ["${SANDBOX_ID:0:8}"])

    def test_a_stale_entry_is_removed_before_it_can_be_reused(self):
        # Its ABSENCE is what tells the wrapper there is no gateway, so a file left by
        # an earlier run of the same container is a session pointed at an address that
        # may no longer answer.
        self.assertIn('rm -f "$MCP_GATEWAY_CONFIG"', TIER_SETUP)

    def test_it_is_written_outside_the_config_volume(self):
        # The volume persists across runs; /etc is image layer, so the file lives
        # exactly as long as the container that discovered the address.
        self.assertIn("MCP_GATEWAY_CONFIG=/etc/claude-code/", TIER_SETUP)

    def test_it_is_root_owned_so_the_agent_cannot_repoint_it(self):
        self.assertIn("install -o root -g root -m 0644", TIER_SETUP)


class WrapperTests(unittest.TestCase):
    """`claude`, with the flags attached."""

    def test_the_wrapper_shadows_the_real_binary_on_path(self):
        # It works only because the agent-writable dir is LAST on PATH. If that ever
        # flips, the wrapper stops being reached and nothing announces it.
        self.assertIn("COPY claude-sandbox/claude-wrapper.sh /usr/local/bin/claude",
                      DOCKERFILE)
        self.assertIn('ENV PATH="$PATH:/home/$USERNAME/.local/bin"', DOCKERFILE)

    def test_the_wrapper_execs_where_the_image_installs_claude(self):
        # Hard-coded in the wrapper, because a PATH search would find the wrapper
        # itself. Held equal to the image's user here.
        user = re.search(r"^ENV USERNAME=(\S+)", DOCKERFILE, re.M) or \
            re.search(r"^ARG USERNAME=(\S+)", DOCKERFILE, re.M)
        self.assertIsNotNone(user, "the Dockerfile no longer names its sandbox user")
        self.assertIn(f'REAL="/home/{user.group(1)}/.local/bin/claude"', WRAPPER)

    # The flags it puts on, and their order, are run in tests/test_launch_settings.py.

    def test_the_yolo_alias_resolves_through_the_wrapper(self):
        # An alias that named an absolute path would bypass the flags, which is the
        # whole reason the flags are not in the alias to begin with.
        bashrc = (ROOT / "claude-sandbox" / "dotfiles" / ".bashrc.tier").read_text()
        self.assertIn("alias claude-yolo='claude ", bashrc)


class OfficialMarketplaceTests(unittest.TestCase):
    """Claude Code's official marketplace is not registered unprompted."""

    def test_the_image_opts_out_in_its_process_environment(self):
        # An ENV instruction: a RUN's export ends with its layer, and a settings
        # file's env block can be shadowed (the Dockerfile's comment).
        env = [word for _, instr in _dockerfile_instructions(DOCKERFILE)
               if instr.split(None, 1)[0].upper() == "ENV" for word in instr.split()[1:]]
        self.assertEqual(
            [word for word in env if "MARKETPLACE" in word],
            ["CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1"])


class AntigravityWiringTests(unittest.TestCase):
    """agy's tier, where the files cannot see each other: the Dockerfile, the hook and
    the wrapper. The hook and the wrapper are run in tests/test_antigravity_setup.py;
    these hold what only the text says."""

    DOCKERFILE = (ROOT / "antigravity-sandbox" / "Dockerfile").read_text()
    HOOK = (ROOT / "antigravity-sandbox" / "tier-setup.sh").read_text()
    WRAPPER = (ROOT / "antigravity-sandbox" / "agy-wrapper.sh").read_text()

    def test_the_header_is_the_one_the_gateway_reads(self):
        names = re.findall(r'"(X-[A-Za-z-]+)"', self.HOOK)
        self.assertEqual(names, ["X-Dockade-Sandbox"])
        self.assertEqual(load_tool_gateway({"GATEWAY_AGENT_BIND": "172.30.0.11"})
                         .SANDBOX_HEADER, names[0].lower())

    def test_the_entry_is_keyed_by_the_gateways_name(self):
        self.assertIn(f"{{mcpServers: {{{load_protocol().SERVER_NAME}: ", self.HOOK)

    def test_the_real_binary_is_off_path_where_the_wrapper_execs_it(self):
        real = re.search(r'^REAL="(/[^"]+)"$', self.WRAPPER, re.M)
        self.assertIsNotNone(real, "agy-wrapper.sh no longer names the real binary")
        self.assertIn(f"\"/tmp/agy/$AGY_TARBALL_BINARY\" {real.group(1)} ", self.DOCKERFILE)
        directory = real.group(1).rsplit("/", 1)[0]
        path = re.search(r'^ENV PATH="([^"]+)"$', self.DOCKERFILE, re.M)
        self.assertIsNotNone(path)
        self.assertNotIn(directory, path.group(1))
        self.assertNotIn(directory, ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin",
                                     "/usr/bin", "/sbin", "/bin"))
        self.assertIn(f"install -d -m 0755 {directory} ", self.DOCKERFILE)
        self.assertIn("COPY antigravity-sandbox/agy-wrapper.sh /usr/local/bin/agy\n",
                      self.DOCKERFILE)

    STATE_LINKS: ClassVar = [
        ("/config/antigravity-cli", "/home/$USERNAME/.gemini/antigravity-cli"),
        ("/config/antigravity", "/home/$USERNAME/.config/antigravity"),
    ]

    def _dockerfile_commands(self, dockerfile: str) -> list[str]:
        """Every shell command across ``_dockerfile_instructions``, split on shell
        separators with whitespace normalised."""
        return [" ".join(command.split())
                for _, instruction in _dockerfile_instructions(dockerfile)
                for command in re.split(r"&&|\|\||[;|&()]", instruction)]

    def links_in(self, dockerfile: str) -> list[tuple[str, ...]]:
        """Each ``ln`` command's operands after its options across every instruction
        ``_dockerfile_instructions`` returns, whatever its flags or path. Any further
        ``ln`` (hard link included) or a form read oddly (``-t DIR``, three operands)
        changes the list."""
        found: list[tuple[str, ...]] = []
        for command in self._dockerfile_commands(dockerfile):
            words = command.split()
            for idx, word in enumerate(words):
                if word == "ln" or word.endswith("/ln"):
                    operands: list[str] = []
                    rest = iter(words[idx + 1:])
                    for arg in rest:
                        if arg == "--":
                            operands.extend(rest)
                            break
                        if arg.startswith("-") and arg != "-":
                            continue
                        operands.append(arg)
                    found.append(tuple(operands))
                    break
        return found

    def test_the_state_links_lead_into_the_config_volume(self):
        # The login and settings dirs are links into /config; ~/.gemini/config, which
        # carries the boot's sandbox id, is not, so siblings never share it.
        # Holds the whole set of `ln` commands (any flags, hard link, or path).
        self.assertEqual(self.links_in(self.DOCKERFILE), self.STATE_LINKS)
        self.assertIn("ENV SANDBOX_CONFIG_DIR=/config\n", self.DOCKERFILE)
        self.assertIn('MCP_CONFIG="$HOME/.gemini/config/mcp_config.json"', self.HOOK)

    def test_a_continued_or_respelt_ln_is_reported(self):
        # Every form of an extra `ln` inserted before the chown line changes the list.
        anchor = "    && chown -R $USERNAME:$USERNAME /workspace /config /home/$USERNAME\n"
        self.assertEqual(self.DOCKERFILE.count(anchor), 1, "the fixture edit's anchor moved")
        cases = (
            ("continued", "    && ln -s \\\n        /tmp/x /home/$USERNAME/.gemini/config \\\n",
             ("/tmp/x", "/home/$USERNAME/.gemini/config")),  # noqa: S108 (text fixture, not opened)
            ("sf", "    && ln -sf /a /b \\\n", ("/a", "/b")),
            ("sfn", "    && ln -sfn /a /b \\\n", ("/a", "/b")),
            ("symbolic", "    && ln --symbolic /a /b \\\n", ("/a", "/b")),
            ("hard", "    && ln /a /b \\\n", ("/a", "/b")),
            ("path", "    && /bin/ln -s /a /b \\\n", ("/a", "/b")),
            ("env-prefix", "    && env ln -s /a /b \\\n", ("/a", "/b")),
            ("mid-command", "    && true && ln -s /a /b \\\n", ("/a", "/b")),
            ("double-space", "    && ln  -s  /a  /b \\\n", ("/a", "/b")),
            ("end-of-opts", "    && ln -- -a /b \\\n", ("-a", "/b")),
            ("dash-operand", "    && ln - /b \\\n", ("-", "/b")),
            ("target-dir", "    && ln -t /dir /a \\\n", ("/dir", "/a")),
            ("three-operands", "    && ln -s /a /b /c \\\n", ("/a", "/b", "/c")),
            ("semicolon", "    && ln -s /a /b; true \\\n", ("/a", "/b")),
            ("pipe", "    && ln -s /a /b | cat \\\n", ("/a", "/b")),
        )
        for name, inserted, expected in cases:
            with self.subTest(case=name):
                mutant = self.DOCKERFILE.replace(anchor, inserted + anchor)
                found = self.links_in(mutant)
                self.assertNotEqual(found, self.STATE_LINKS)
                self.assertEqual(found, [*self.STATE_LINKS, expected])

    def test_updates_are_off_by_the_value_measured_to_work(self):
        self.assertIn("ENV AGY_CLI_DISABLE_AUTO_UPDATE=true\n", self.DOCKERFILE)

    def test_the_build_runs_agy_so_a_failure_fails_it_with_updates_off(self):
        # Assigned, not substituted inside echo, whose status hides a failed binary;
        # the switch on the command, since the ENV comes after this layer.
        real = re.search(r'^REAL="(/[^"]+)"$', self.WRAPPER, re.M).group(1)
        runs = [line.strip() for line in self.DOCKERFILE.splitlines()
                if f"{real} --version" in line]
        self.assertEqual(runs, [
            f'&& v="$(AGY_CLI_DISABLE_AUTO_UPDATE=true {real} --version)" \\'])
        self.assertLess(self.DOCKERFILE.index(runs[0]),
                        self.DOCKERFILE.index("ENV AGY_CLI_DISABLE_AUTO_UPDATE=true"))
        self.assertIn('    && echo "agy $version: $v"\n', self.DOCKERFILE)

    def test_the_download_is_checked_against_the_manifest_before_it_is_unpacked(self):
        check = self.DOCKERFILE.index('&& echo "${sha}  /tmp/agy.tar.gz" | sha512sum -c - \\')
        self.assertLess(self.DOCKERFILE.index('sha="$(jq -er \'.sha512\''), check)
        self.assertLess(check, self.DOCKERFILE.index("&& tar -xzf /tmp/agy.tar.gz"))

    SANDBOX_CHOWNS: ClassVar = [["/workspace", "/config", "/home/$USERNAME"]]

    def binary_dir(self) -> str:
        return re.search(r'^REAL="(/[^"]+)/[^/"]+"$', self.WRAPPER, re.M).group(1)

    def expected_binary_dir_commands(self) -> list[str]:
        directory = self.binary_dir()
        return [
            f"install -d -m 0755 {directory}",
            f'install -m 0755 "/tmp/agy/$AGY_TARBALL_BINARY" {directory}/agy',
            f"AGY_CLI_DISABLE_AUTO_UPDATE=true {directory}/agy --version",
        ]

    def commands_naming_the_binary_dir(self, dockerfile: str) -> list[str]:
        """Each shell command (a RUN's, or a COPY instruction) that names the binary's
        directory or /opt anywhere, or has / itself, bare or quoted, as a word. Read
        whole and joined as the builder joins it, so a target continued onto a line of
        its own stays in the command."""
        directory = self.binary_dir()
        return [command for command in self._dockerfile_commands(dockerfile)
                if directory in command or "/opt" in command
                or any(word in ("/", '"/"', "'/'") for word in command.split())]

    def recursive_chowns(self, dockerfile: str) -> list[list[str]]:
        """Targets of every ``chown -R $USERNAME:$USERNAME`` command, so a target
        such as ``/o*`` that reaches the directory without spelling it is caught."""
        return [match.group(1).split()
                for command in self._dockerfile_commands(dockerfile)
                if (match := re.search(r"chown -R \$USERNAME:\$USERNAME (.*)", command))]

    def test_the_binary_dir_stays_root_owned(self):
        # A sandbox-writable dir would let the agent, or agy's updater, replace the
        # binary. Holding the exact command list covers install -o, chmod,
        # COPY --chmod and writes after USER $USERNAME alike; checking every
        # recursive chown catches targets such as /o* that do not spell it.
        self.assertEqual(
            self.commands_naming_the_binary_dir(self.DOCKERFILE),
            self.expected_binary_dir_commands(),
        )
        self.assertEqual(self.recursive_chowns(self.DOCKERFILE), self.SANDBOX_CHOWNS)

    def test_a_write_or_mode_change_to_the_binary_dir_is_reported(self):
        # Each route to a sandbox-writable binary dir fails either the command list
        # or the recursive-chown check. second-chown-root and second-chown-glob put
        # their chown in its own RUN after the existing one so second-chown-glob
        # proves every match is compared.
        directory = self.binary_dir()
        base = self.expected_binary_dir_commands()
        after_chown = "    && chown -R $USERNAME:$USERNAME /workspace /config /home/$USERNAME\n"
        after_user = "USER $USERNAME\n"
        binary_install = (f'    && install -m 0755 "/tmp/agy/$AGY_TARBALL_BINARY" '
                          f'{directory}/agy \\\n')
        for anchor in (after_chown, after_user, binary_install):
            self.assertEqual(self.DOCKERFILE.count(anchor), 1,
                             f"the fixture edit's anchor moved: {anchor!r}")
        cases = (
            ("install-dir-owner", after_chown,
             f"{after_chown}\nRUN install -d -o $USERNAME {directory}\n",
             [*base, f"RUN install -d -o $USERNAME {directory}"], self.SANDBOX_CHOWNS),
            ("install-binary-owner", after_chown,
             f"{after_chown}\nRUN install -o $USERNAME /a {directory}/agy\n",
             [*base, f"RUN install -o $USERNAME /a {directory}/agy"], self.SANDBOX_CHOWNS),
            ("chmod-dir-0777", after_chown,
             f"{after_chown}\nRUN chmod 0777 {directory}\n",
             [*base, f"RUN chmod 0777 {directory}"], self.SANDBOX_CHOWNS),
            ("chmod-binary-o+w", after_chown,
             f"{after_chown}\nRUN chmod o+w {directory}/agy\n",
             [*base, f"RUN chmod o+w {directory}/agy"], self.SANDBOX_CHOWNS),
            ("run-after-user-writes-binary", after_user,
             f"{after_user}\nRUN echo x > {directory}/agy\n",
             [*base, f"RUN echo x > {directory}/agy"], self.SANDBOX_CHOWNS),
            ("copy-chmod-binary", after_chown,
             f"{after_chown}\nCOPY --chmod=0777 antigravity-sandbox/agy-wrapper.sh "
             f"{directory}/agy\n",
             [*base, f"COPY --chmod=0777 antigravity-sandbox/agy-wrapper.sh {directory}/agy"],
             self.SANDBOX_CHOWNS),
            ("chmod-root-quoted", after_chown,
             f'{after_chown}\nRUN chmod -R o+w "/"\n',
             [*base, 'RUN chmod -R o+w "/"'], self.SANDBOX_CHOWNS),
            ("chmod-root-single-quoted", after_chown,
             f"{after_chown}\nRUN chmod -R o+w '/'\n",
             [*base, "RUN chmod -R o+w '/'"], self.SANDBOX_CHOWNS),
            ("install-binary-0777", binary_install,
             binary_install.replace("0755", "0777"),
             [base[0], base[1].replace("0755", "0777"), base[2]], self.SANDBOX_CHOWNS),
            ("second-chown-root", after_chown,
             f"{after_chown}\nRUN chown -R $USERNAME:$USERNAME /\n",
             [*base, "RUN chown -R $USERNAME:$USERNAME /"], [*self.SANDBOX_CHOWNS, ["/"]]),
            ("second-chown-glob", after_chown,
             f"{after_chown}\nRUN chown -R $USERNAME:$USERNAME /o*\n",
             base, [*self.SANDBOX_CHOWNS, ["/o*"]]),
        )
        for name, anchor, replacement, expected_cmds, expected_chowns in cases:
            with self.subTest(case=name):
                mutant = self.DOCKERFILE.replace(anchor, replacement)
                self.assertEqual(self.commands_naming_the_binary_dir(mutant), expected_cmds)
                self.assertEqual(self.recursive_chowns(mutant), expected_chowns)

    def test_a_continued_chown_target_is_read_as_the_chowns(self):
        # A line with no "chown" of its own, inserted inside the chmod/chown RUN's
        # chown after its .bashrc.tier line.
        # The second splits "/opt" unindented, which only a join with no separator,
        # the builder's, reads as "/opt"; it names no directory, so it alone holds
        # the "/opt" clause. The first is caught by either clause.
        anchor = "/home/$USERNAME/.bashrc.tier \\\n"
        self.assertEqual(self.DOCKERFILE.count(anchor), 1, "the fixture edit's anchor moved")
        base = self.commands_naming_the_binary_dir(self.DOCKERFILE)
        for inserted, target in (
            (f"       {self.binary_dir()} \\\n", self.binary_dir()),
            ("/op\\\nt \\\n", "/opt"),
        ):
            with self.subTest(inserted=inserted):
                mutant = self.DOCKERFILE.replace(anchor, anchor + inserted)
                found = self.commands_naming_the_binary_dir(mutant)
                self.assertEqual(found[:len(base)], base)
                self.assertEqual(len(found), len(base) + 1)
                self.assertIn("/home/$USERNAME/.bashrc.tier", found[-1])
                self.assertIn(target, found[-1].split())

    def test_a_chown_of_the_binary_dir_outside_opt_is_reported(self):
        # The "/opt" clause catches today's directory too; this holds the other one.
        self.WRAPPER = self.WRAPPER.replace(f'REAL="{self.binary_dir()}/',
                                            'REAL="/usr/lib/widgets/', 1)
        self.assertEqual(self.binary_dir(), "/usr/lib/widgets")
        anchor = " /home/$USERNAME/.gitconfig\n"
        self.assertEqual(self.DOCKERFILE.count(anchor), 1, "the fixture edit's anchor moved")
        base = self.commands_naming_the_binary_dir(self.DOCKERFILE)
        mutant = self.DOCKERFILE.replace(anchor, " /home/$USERNAME/.gitconfig /usr/lib/widgets\n")
        found = self.commands_naming_the_binary_dir(mutant)
        self.assertEqual(found[:len(base)], base)
        self.assertEqual(len(found), len(base) + 1)
        self.assertIn("/usr/lib/widgets", found[-1].split())

    def test_the_shared_settings_are_renamed_into_place(self):
        # The volume is every sibling's: a write in place could be read half-done.
        # The trust carried over is read before the temp file is written, and the
        # operator's merge follows the rename and renames its own result into place
        # (tests/test_operator_settings.py). What the read keeps is
        # tests/test_antigravity_setup.py's.
        lines = [ln.strip() for ln in self.HOOK.splitlines()
                 if "settings" in ln and not ln.lstrip().startswith("#")]
        self.assertEqual(lines, [
            'settings="$CONFIG_DIR/antigravity-cli/settings.json"',
            'if [ -f "$settings" ] && [ ! -L "$settings" ]; then',
            'trusted="$(timeout 5 jq -cs "$TRUST_JQ" -- "$settings" 2>/dev/null)" '
            '|| trusted=\'[]\'',
            'printf \'%s\\n\' "$trusted" | jq --slurpfile image "$IMAGE_DIR/settings.json" \\',
            '| install -m 0600 /dev/stdin "$settings.tmp.$$"',
            'mv -f "$settings.tmp.$$" "$settings"',
            'source /usr/local/lib/dockade/operator-settings.sh',
            'merge_operator_settings "/operator/settings.json" "$settings" '
            '"$OPERATOR_SETTINGS_SPEC"'])


class StatusLineWiringTests(unittest.TestCase):
    """Each tier's settings point at the path its Dockerfile bakes the one shared
    status-line script to, root-owned. The script is run in
    tests/test_antigravity_setup.py."""

    SOURCE = "sandbox-common/statusline.sh"

    def tiers(self):
        """(image dir, its settings file, the path the settings point at)."""
        for image_dir, settings in (("claude-sandbox", "user-settings.json"),
                                    ("antigravity-sandbox", "settings.json")):
            doc = json.loads((ROOT / image_dir / settings).read_text())
            yield image_dir, settings, doc["statusLine"]

    def test_each_settings_points_at_a_command_under_its_image_dir(self):
        self.assertEqual({image_dir: line for image_dir, _, line in self.tiers()}, {
            "claude-sandbox": {"type": "command",
                               "command": "/etc/claude-code/statusline.sh"},
            "antigravity-sandbox": {"type": "command",
                                    "command": "/etc/antigravity/statusline.sh"}})

    def test_each_dockerfile_bakes_the_shared_script_where_its_settings_point(self):
        # A plain COPY, with no --chown, leaves the file root's; the chmod runs as
        # root, the last USER before it.
        for image_dir, _, line in self.tiers():
            with self.subTest(image=image_dir):
                path = line["command"]
                dockerfile = (ROOT / image_dir / "Dockerfile").read_text()
                copy = f"\nCOPY {self.SOURCE} {path}\n"
                self.assertEqual(dockerfile.count(copy), 1)
                self.assertEqual(dockerfile.count(path), 2)
                chmod = dockerfile.index(f"&& chmod 0755 {path} \\\n")
                self.assertLess(dockerfile.index(copy), chmod)
                users = re.findall(r"^USER .*", dockerfile[:chmod], re.M)
                self.assertEqual(users[-1], "USER root")


class JdkVariantWiringTests(unittest.TestCase):
    """The opt-in JDK across the Dockerfile, the boot hook and the launcher.

    No automated build runs the variant (neither `make verify-build` nor CI), so an
    edit that breaks only it shows at its next manual build; these hold its shape."""

    GUARD = 'RUN if [ -z "$JDK" ]; then exit 0; fi \\\n'
    VERSION_FILE = "/etc/claude-code/jdk-version"
    BUILD = ('sc_build_image "$IMAGE_NAME" "$IMAGE_DIR" "$CACHE_FLAG" '
             '${SC_BUILD_ARGS[@]+"${SC_BUILD_ARGS[@]}"}')

    def run_text(self) -> str:
        start = DOCKERFILE.index(self.GUARD)
        return DOCKERFILE[start:DOCKERFILE.index("\n\n", start)]

    def test_the_layer_sits_below_the_toolchain_and_above_the_copies(self):
        # Above the pipx RUN it would rebuild the toolchain per variant; below the
        # COPYs every script edit would refetch the JDK.
        order = [DOCKERFILE.index('RUN pipx install "ruff==${RUFF_VERSION}"'),
                 DOCKERFILE.index("\nUSER root\n"),
                 DOCKERFILE.index('\nARG JDK=""\n'),
                 DOCKERFILE.index(self.GUARD),
                 DOCKERFILE.index("COPY sandbox-common/dotfiles/")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(re.findall(r"^USER .*", DOCKERFILE, re.M)[-1], "USER root")

    def test_an_empty_arg_makes_the_layer_do_nothing(self):
        self.assertEqual(len(re.findall(r"^ARG JDK=", DOCKERFILE, re.M)), 1)
        self.assertEqual(DOCKERFILE.count('if [ -z "$JDK" ]'), 1)

    def test_the_jar_is_checked_before_it_is_installed(self):
        run = self.run_text()
        fetched = run.index("-o /tmp/junit.jar")
        # Adjacent lines, so nothing between them (an `|| true`) can make the digest
        # advisory.
        checked = run.index('echo "${JUNIT_CONSOLE_SHA256}  /tmp/junit.jar" | sha256sum -c - \\\n'
                            '    && install -D -m 0644 /tmp/junit.jar "$jar" \\\n')
        self.assertLess(fetched, checked)
        self.assertRegex(DOCKERFILE, r"(?m)^ARG JUNIT_CONSOLE_SHA256=[0-9a-f]{64}$")

    def test_the_layer_keeps_the_apt_hygiene_and_tests_itself(self):
        run = self.run_text()
        man = run.index("mkdir -p /usr/share/man/man1")
        update = run.index("apt-get update")
        install = run.index('apt-get install -y --no-install-recommends "openjdk-${JDK}-jdk-headless"')
        clean = run.index("apt-get clean && rm -rf /var/lib/apt/lists/*")
        self.assertEqual([man, update, install, clean], sorted([man, update, install, clean]))
        for step in ("java -version", "javac -d", "--fail-if-no-tests", "--scan-class-path",
                     "javac -version", '"$jar" --version | sed -n \'1{', "mkdir -p /etc/claude-code \\",
                     f"> {self.VERSION_FILE} \\", "rm /tmp/junit.jar \\", 'rm -rf "$t" \\'):
            with self.subTest(step=step):
                self.assertIn(step, run)

    def test_the_boot_note_reads_the_file_the_build_writes_as_root(self):
        root_phase, user_phase = TIER_SETUP.split(TierHookPrivilegeTests.REEXEC, 1)
        call = f"jdk_note {self.VERSION_FILE}"
        self.assertEqual(root_phase.count(call), 1)
        self.assertNotIn("jdk_note", user_phase)
        joined = root_phase.index(call)
        self.assertLess(root_phase.index('plugin_note="$(launch_note "$launch" "$marketplace_status")"'), joined)
        self.assertLess(joined, root_phase.index('"$MANAGED_NOTE" <<<"$note"'))

    def test_the_launcher_uses_the_variant_tag_for_every_build_and_the_run(self):
        variant = LAUNCHER.index('sc_jdk_variant "${SANDBOX_IMAGE:-claude-sandbox}"')
        self.assertLess(variant, LAUNCHER.index('if [[ "$BUILD_ONLY" == "true" ]]'))
        self.assertEqual(re.findall(r"^IMAGE_NAME=.*", LAUNCHER, re.M),
                         ['IMAGE_NAME="$SC_IMAGE"'])
        builds = [line.strip() for line in LAUNCHER.splitlines()
                  if line.strip().startswith("sc_build_image")]
        self.assertEqual(builds, [self.BUILD, self.BUILD])
        self.assertIn('! docker image inspect "$IMAGE_NAME"', LAUNCHER)
        self.assertIn('"$SC_RUN_IMAGE" ${RUN_CMD_ARGS[@]+"${RUN_CMD_ARGS[@]}"}', LAUNCHER)
        self.assertIn('echo "Image:     $SC_RUN_IMAGE"', LAUNCHER)

    def test_opencode_never_takes_the_variant(self):
        opencode = (ROOT / "run-opencode-sandbox.sh").read_text()
        self.assertNotIn("sc_jdk_variant", opencode)
        self.assertNotIn("SC_BUILD_ARGS", opencode)


class GitHookWiringTests(unittest.TestCase):
    """The commit hook in both tier-1 images. A name missing from the list silently
    stops that hook of every repo, and tier 2, which has no scanner, gets none of it.
    tests/test_git_secret_scan.py runs the hook."""

    DIR = "/usr/local/lib/dockade/git-hooks"
    TIER_1 = ("claude-sandbox", "antigravity-sandbox")

    @staticmethod
    def dockerfile(tier: str) -> str:
        return (ROOT / tier / "Dockerfile").read_text()

    def layer(self, tier: str) -> str:
        """From the config's COPY to the end of the RUN that installs the copies."""
        text = self.dockerfile(tier)
        start = text.index("COPY sandbox-common/gitconfig ")
        return text[start:text.index("\n\n", start)]

    def test_both_images_install_the_same_layer_as_root(self):
        layer = self.layer("claude-sandbox")
        self.assertEqual(self.layer("antigravity-sandbox"), layer)
        for step in ("COPY sandbox-common/gitconfig /etc/gitconfig\n",
                     "COPY sandbox-common/git-hook.sh /usr/local/lib/dockade/git-hook.sh\n",
                     "RUN chmod 0644 /etc/gitconfig \\\n",
                     f"&& install -d -m 0755 {self.DIR} \\\n",
                     "install -m 0755 /usr/local/lib/dockade/git-hook.sh \\\n"
                     f'           "{self.DIR}/$hook" || exit 1; \\\n'):
            with self.subTest(step=step):
                self.assertEqual(layer.count(step), 1)
        self.assertNotIn("chown", layer)
        for tier in self.TIER_1:
            text = self.dockerfile(tier)
            users = re.findall(r"^USER (.*)$", text[:text.index(layer)], re.M)
            self.assertEqual(users[-1], "root")

    def test_the_config_names_the_directory_the_copies_are_in(self):
        config = (ROOT / "sandbox-common" / "gitconfig").read_text()
        settings = [line.strip() for line in config.splitlines()
                    if line.strip() and not line.startswith("#")]
        self.assertEqual(settings, ["[core]", f"hooksPath = {self.DIR}"])

    def test_every_hook_git_runs_by_name_is_installed_but_push_to_checkout(self):
        # githooks(5) for the images' git 2.47.
        self.assertEqual(sorted(hook_names(self.dockerfile("claude-sandbox"))), sorted((
            "applypatch-msg", "commit-msg", "fsmonitor-watchman", "p4-changelist",
            "p4-post-changelist", "p4-pre-submit", "p4-prepare-changelist", "post-applypatch",
            "post-checkout", "post-commit", "post-index-change", "post-merge", "post-receive",
            "post-rewrite", "post-update", "pre-applypatch", "pre-auto-gc", "pre-commit",
            "pre-merge-commit", "pre-push", "pre-rebase", "pre-receive", "prepare-commit-msg",
            "proc-receive", "reference-transaction", "sendemail-validate", "update")))

    def test_the_build_ends_with_a_commit_that_must_be_refused_by_its_rule(self):
        layer = self.layer("claude-sandbox")
        for step in ('if [ -n "$out" ]; then', 'if out="$(smoke commit -q -m secret)"; then',
                     '"$out" != *file:github-pat:1*'):
            with self.subTest(step=step):
                self.assertIn(step, layer)

    def test_tier_2_installs_neither(self):
        text = self.dockerfile("opencode-sandbox")
        for name in ("gitleaks", "git-hook", "sandbox-common/gitconfig", "/etc/gitconfig"):
            with self.subTest(name=name):
                self.assertNotIn(name, text)


class TierHookPrivilegeTests(unittest.TestCase):
    """Root touches the image layer; the sandbox user touches the volume.

    The config volume is agent-owned and shared by every concurrent sandbox of a
    tier, so a sibling's agent can be rearranging it while a boot runs. A root
    process writing there follows whatever symlink it finds — `install -d` chowns the
    target, `>>` appends through the link, `jq file` reads through it — and a
    check-then-act guard only narrows the window. Each hook therefore re-execs itself
    as the sandbox user before its first volume write. Read from the source, the way
    the other tests in this file read the heredoc: running the hooks means a root
    container."""

    REEXEC = 'exec gosu "$USERNAME" "$0" "$@"'
    HOOKS: ClassVar = {
        "claude-sandbox": TIER_SETUP,
        "opencode-sandbox": (ROOT / "opencode-sandbox" / "tier-setup.sh").read_text(),
        "antigravity-sandbox": (ROOT / "antigravity-sandbox" / "tier-setup.sh").read_text(),
    }

    def test_every_hook_hands_itself_to_the_sandbox_user(self):
        for tier, src in self.HOOKS.items():
            with self.subTest(tier=tier):
                self.assertIn(self.REEXEC, src)

    @staticmethod
    def _names_user(value: str, user_names: set[str], *, split_colon: bool) -> bool:
        clean = value.replace('"', "").replace("'", "")
        parts = clean.split(":") if split_colon else [clean]
        return any(part in user_names for part in parts)

    def owner_writes_of(self, hook: str) -> list[str]:
        """Each simple command in ``hook`` (read through bash's ``declare -f``) that
        gives a file to the sandbox user via ``chown``, ``chgrp``, or ``install``.
        Asserts exactly one plain ``USERNAME=word`` assignment so the literal user
        name is never silently dropped."""
        parsed = _bash_parsed(hook)
        names = re.findall(r"(?m)^\s*USERNAME=([A-Za-z0-9_.-]+);?\s*$", parsed)
        self.assertEqual(len(names), 1, f"expected one USERNAME= assignment, got {names!r}")
        user_names = {"$USERNAME", "${USERNAME}", names[0]}
        found: list[str] = []
        for segment in re.split(r"[;|&()\n]", parsed):
            words = segment.split()
            for idx, word in enumerate(words):
                cmd = word.rsplit("/", 1)[-1]
                if cmd in ("chown", "chgrp"):
                    rest = iter(words[idx + 1:])
                    for arg in rest:
                        if arg == "--":
                            owner = next(rest, "")
                            break
                        if len(arg) >= 3 and (
                            "--from".startswith(arg) or "--reference".startswith(arg)
                        ):
                            # GNU getopt_long accepts separate words for --from/--reference
                            # (and unambiguous prefixes). Consuming --reference's operand
                            # leaves the next word inspected loudly rather than treated as
                            # the reference file.
                            next(rest, "")
                            continue
                        if arg.startswith("-") and arg != "-":
                            continue
                        owner = arg
                        break
                    else:
                        owner = ""
                    if self._names_user(owner, user_names, split_colon=True):
                        found.append(segment.strip())
                    break
                if cmd == "install":
                    rest = iter(words[idx + 1:])
                    for arg in rest:
                        if arg == "--":
                            break
                        if arg.startswith("--"):
                            opt, sep, attached = arg.partition("=")
                            if len(opt) >= 3 and (
                                "--owner".startswith(opt) or "--group".startswith(opt)
                            ):
                                value = attached if sep else next(rest, "")
                            else:
                                continue
                        elif (match := re.fullmatch(r"-[A-Za-z]*?[og](.*)", arg)):
                            value = match.group(1) or next(rest, "")
                        else:
                            continue
                        if self._names_user(value, user_names, split_colon=False):
                            found.append(segment.strip())
                            break
                    break
        return found

    # What names the config volume or the agent's home, both the user's side of the
    # entrypoint's contract (sandbox-common/entrypoint.sh, "THE HOOK'S CONTRACT"):
    # the config directory by any of its variables, in any spelling; the literal
    # paths; `~` where bash expands it (at a word's start, an assignment's value, or
    # after a `:`, which expands in an assignment and is reported anywhere; not the
    # `=~` operator); and a bare `cd`, which goes to `$HOME`.
    VOLUME_REF = re.compile(
        r"\$\{?(?:SANDBOX_|CLAUDE_)?CONFIG_DIR\b"
        r"|\$\{?HOME\b"
        r"|(?<![\w.}])/(?:config|home)(?![\w.-])"
        r"|(?:(?<=[\s(:])|(?<=\w=))~"
        r"|\bcd\s*(?=[;&)])")

    def root_phase_volume_refs(self, hook: str) -> list[str]:
        """Each reference to the config volume or the agent's home in ``hook``'s root
        phase: everything before the re-exec, read through bash's ``declare -f``, so
        the functions defined above the ``if`` count too. The one ``CONFIG_DIR=``
        assignment is the only line allowed to name it, and is asserted to be
        exactly one. A match in prose (a heredoc, a function only the user phase
        calls) is fixed by moving it below the re-exec or rewording."""
        parsed = _bash_parsed(hook)
        self.assertEqual(parsed.count(self.REEXEC), 1,
                         "expected the re-exec exactly once")
        root_phase = parsed.split(self.REEXEC, 1)[0]
        anchors = re.findall(r"(?m)^\s*CONFIG_DIR=.*", root_phase)
        self.assertEqual(len(anchors), 1,
                         f"expected one CONFIG_DIR= assignment, got {anchors!r}")
        return self.VOLUME_REF.findall(root_phase.replace(anchors[0], "", 1))

    def test_no_root_phase_names_the_volume_or_home(self):
        for tier, src in self.HOOKS.items():
            with self.subTest(tier=tier):
                self.assertEqual(self.root_phase_volume_refs(src), [])

    def test_a_respelt_volume_reference_is_reported(self):
        hook = self.HOOKS["claude-sandbox"]
        reexec = self.REEXEC + "\n"
        self.assertEqual(hook.count(reexec), 1, "the fixture edit's anchor moved")
        reported = (
            ("quoted-var-then-slash", 'touch "$CONFIG_DIR"/x'),
            ("braces", "touch ${CONFIG_DIR}/x"),
            ("quoted-braces", 'touch "${CONFIG_DIR}/x"'),
            ("literal", "touch /config/x"),
            ("control", 'touch "$CONFIG_DIR/x"'),
            ("bare", 'cd "$CONFIG_DIR"'),
            ("alias", "d=$CONFIG_DIR"),
            ("default", 'touch "${CONFIG_DIR:-/config}/x"'),
            ("sandbox-var", 'touch "$SANDBOX_CONFIG_DIR"/x'),
            ("claude-var", 'touch "$CLAUDE_CONFIG_DIR"/x'),
            ("continued", 'touch \\\n    "$CONFIG_DIR"/x'),
            ("home", 'touch "$HOME"/x'),
            ("home-braces", "touch ${HOME}/x"),
            ("tilde", "touch ~/x"),
            ("tilde-assign", "d=~/x"),
            ("home-literal", "touch /home/sandbox/x"),
            ("tilde-array", "a=(~/x)"),
            ("tilde-after-colon", "P=/a:~/b"),
            ("bare-cd", "cd"),
            ("bare-cd-and", "cd && touch x"),
            ("bare-cd-subst", "d=$(cd)"),
        )
        for name, cmd in reported:
            with self.subTest(reported=name):
                self.assertNotEqual(
                    self.root_phase_volume_refs(hook.replace(reexec, f"{cmd}\n{reexec}")), [])
        # Above the assignment, which a scan starting at `CONFIG_DIR=` never read.
        above = "USERNAME=sandbox\n"
        self.assertEqual(hook.count(above), 1, "the fixture edit's anchor moved")
        with self.subTest(reported="above-assignment"):
            self.assertNotEqual(self.root_phase_volume_refs(
                hook.replace(above, above + "touch /config/x\n")), [])

        not_reported = (
            ("comment", '# touch "$CONFIG_DIR"/x'),
            ("regex-match", "[[ $x =~ y ]]"),
            ("cd-elsewhere", "cd /etc"),
            ("cd-suffix", "echo abcd"),
            ("etc-config", "touch /etc/config"),
            ("configure", "touch /configure"),
            ("config-d", "touch /config.d"),
            ("config-dash", "touch /config-x"),
            ("relative", "touch ./config"),
            ("under-other-var", 'touch "${IMAGE_DIR}/config"'),
            ("other-var", "echo $CONFIG_DIRS"),
            ("other-home-var", "echo $HOMEDIR"),
        )
        for name, cmd in not_reported:
            with self.subTest(not_reported=name):
                self.assertEqual(self.root_phase_volume_refs(
                    f"CONFIG_DIR=/config\n{cmd}\n{self.REEXEC}\n"), [])

    def test_volume_refs_requires_one_config_dir_assignment(self):
        for name, script in (
            ("none", f"{self.REEXEC}\n"),
            ("two", f"CONFIG_DIR=/config\nCONFIG_DIR=/other\n{self.REEXEC}\n"),
            ("prefixed-only", f"SANDBOX_CONFIG_DIR=x\n{self.REEXEC}\n"),
            ("no-reexec", "CONFIG_DIR=/config\ntouch /config/x\n"),
            ("two-reexecs",
             f"CONFIG_DIR=/config\n{self.REEXEC}\ntouch /config/x\n{self.REEXEC}\n"),
        ):
            with self.subTest(case=name), self.assertRaises(AssertionError):
                self.root_phase_volume_refs(script)

    def test_no_hook_writes_agent_owned_files_as_root(self):
        # Read through bash's `declare -f` so a continued command (such as `chown \`
        # followed by `-h "$USERNAME"`) is seen whole. The re-exec check is not
        # redundant with `test_every_hook_hands_itself_to_the_sandbox_user`: that test
        # reads raw text, so `true # exec gosu "$USERNAME" "$0" "$@"` passes it and is
        # caught only here once bash drops comments.
        for tier, src in self.HOOKS.items():
            with self.subTest(tier=tier):
                self.assertIn(self.REEXEC, _bash_parsed(src))
                self.assertEqual(self.owner_writes_of(src), [])

    def test_a_continued_or_respelt_owner_write_is_reported(self):
        # Repro: a continued `chown \` / `-h "$USERNAME"` before antigravity's re-exec.
        hook = self.HOOKS["antigravity-sandbox"]
        anchor = 'if [ "$(id -u)" -eq 0 ]; then\n'
        self.assertEqual(hook.count(anchor), 1, "the fixture edit's anchor moved")
        continued = 'chown \\\n    -h "$USERNAME" /config/x\n'
        self.assertEqual(self.owner_writes_of(hook.replace(anchor, continued + anchor)),
                         ['chown -h "$USERNAME" /config/x'])

        reported = (
            ('install-order', 'install -m 0644 -o "$USERNAME" a b'),
            ('install-attached', 'install -o"$USERNAME" a b'),
            ('install-attached-literal', 'install -osandbox a b'),
            ('install-clustered', 'install -Do "$USERNAME" a b'),
            ('install-owner-eq', 'install --owner="$USERNAME" a b'),
            ('install-owner-sep', 'install --owner "$USERNAME" a b'),
            ('install-owner-abbrev-eq', 'install --own="$USERNAME" a b'),
            ('install-owner-abbrev-sep', 'install --own "$USERNAME" a b'),
            ('install-group-short', 'install -g "$USERNAME" a b'),
            ('install-group-long', 'install --group "$USERNAME" a b'),
            ('install-group-eq', 'install --group="$USERNAME" a b'),
            ('install-group-abbrev-eq', 'install --gro="$USERNAME" a b'),
            ('install-group-abbrev-sep', 'install --gro "$USERNAME" a b'),
            ('chown-no-h', 'chown "$USERNAME" x'),
            ('chown-literal', 'chown -R sandbox:sandbox x'),
            ('chown-single-quote', "chown 'sandbox' x"),
            ('chown-group-braces', 'chown root:"${USERNAME}" x'),
            ('chown-colon-only', 'chown :$USERNAME x'),
            ('chown-unquoted-braces', 'chown ${USERNAME} x'),
            ('chown-end-of-opts', 'chown -- "$USERNAME" x'),
            ('chown-from-sep', 'chown --from root "$USERNAME" x'),
            ('chown-from-abbrev', 'chown --fr root "$USERNAME" x'),
            ('chown-deref-from-sep', 'chown --dereference --from root $USERNAME x'),
            ('chown-reference-sep', 'chown --reference /etc/passwd "$USERNAME"'),
            ('chgrp', 'chgrp "$USERNAME" x'),
            ('chgrp-from-sep', 'chgrp --from root "$USERNAME" x'),
            ('command-chown', 'command chown "$USERNAME" x'),
            ('path-chown', '/bin/chown "$USERNAME" x'),
            ('extra-spaces', 'install  -m  0644  -o  "$USERNAME"  a  b'),
        )
        for name, cmd in reported:
            with self.subTest(reported=name):
                self.assertEqual(len(self.owner_writes_of(f"USERNAME=sandbox\n{cmd}\n")), 1)

        not_reported = (
            ('install-root', 'install -o root -g root -m 0644 a b'),
            ('install-end-of-opts', 'install -o root -- -o "$USERNAME" b'),
            ('chown-end-of-opts-dash-owner', 'chown -- -root "$USERNAME"'),
            ('chown-dash-owner', 'chown - "$USERNAME"'),
            ('chown-root-user-path', 'chown root:root "/home/$USERNAME/x"'),
            ('comment', '# chown "$USERNAME" x'),
            ('chown-flags-only', 'chown -h'),
        )
        for name, cmd in not_reported:
            with self.subTest(not_reported=name):
                self.assertEqual(self.owner_writes_of(f"USERNAME=sandbox\n{cmd}\n"), [])

    def test_owner_writes_requires_one_username_assignment(self):
        for name, script in (
            ("none", 'chown "$USERNAME" x\n'),
            ("two", 'USERNAME=sandbox\nUSERNAME=other\nchown "$USERNAME" x\n'),
        ):
            with self.subTest(case=name), self.assertRaises(AssertionError):
                self.owner_writes_of(script)

    def test_bash_parsed_rejects_unmatched_brace_without_running_code(self):
        # Leading `:` keeps `_hook()` non-empty so without `bash -n` bash closes it,
        # executes `echo`, and exits 0.
        with self.assertRaises(subprocess.CalledProcessError):
            _bash_parsed(":\n}\necho should-not-run\n_dummy() {\n:\n")

    def test_root_owned_artefacts_live_only_in_the_image_layer(self):
        # Claude's gateway pointer, launch settings and managed note are what root
        # writes, and they must be written BEFORE the re-exec and OUTSIDE the volume;
        # that the root phase names no volume path is
        # `test_no_root_phase_names_the_volume_or_home`.
        root_phase, user_phase = TIER_SETUP.split(self.REEXEC, 1)
        self.assertIn("MCP_GATEWAY_CONFIG=/etc/claude-code/", root_phase)
        self.assertIn("LAUNCH_SETTINGS=/etc/claude-code/launch-settings.json", root_phase)
        self.assertIn("MANAGED_NOTE=/etc/claude-code/", root_phase)
        self.assertIn("install -o root -g root -m 0644", root_phase)
        self.assertNotIn("install -o root", user_phase)

    @staticmethod
    def _code(src: str) -> list[str]:
        return [line for line in src.splitlines() if not line.lstrip().startswith("#")]

    def test_root_opens_no_marketplace_and_renders_only_as_the_user(self):
        # A sibling whose workspace holds this launch's marketplaces checkout can
        # write it, so root reading a manifest is a root read through the sibling.
        root_phase = TIER_SETUP.split(self.REEXEC, 1)[0]
        self.assertNotIn("marketplace.json", root_phase)
        self.assertNotIn("render_launch_settings", root_phase)
        calls = [line for line in self._code(root_phase) if "--render-launch-settings" in line]
        self.assertEqual(len(calls), 1, calls)
        self.assertIn('gosu "$USERNAME" "$0" --render-launch-settings', calls[0])

    def test_the_launch_settings_are_cleared_then_installed_root_owned(self):
        root_phase = TIER_SETUP.split(self.REEXEC, 1)[0]
        cleared = root_phase.index('rm -f "$LAUNCH_SETTINGS"')
        rendered = root_phase.index('gosu "$USERNAME" "$0" --render-launch-settings')
        written = root_phase.index(
            'install -o root -g root -m 0644 /dev/stdin "$LAUNCH_SETTINGS"')
        self.assertLess(cleared, rendered)
        self.assertLess(rendered, written)

    def test_the_user_phase_writes_no_launch_state_into_the_volume(self):
        # settings.json in the volume is the image's template with the operator's
        # per-machine settings merged over it, and CLAUDE.md the template with the
        # operator's per-machine text after it; the launch's plugins and their note
        # are root's, in /etc.
        user_phase = TIER_SETUP.split(self.REEXEC, 1)[1]
        code = self._code(user_phase)
        self.assertEqual(
            [line for line in code if "settings.json" in line and "launch-settings" not in line],
            ['install -m 0644 /etc/claude-code/user-settings.json "$CONFIG_DIR/settings.json"',
             'merge_operator_settings "/operator/settings.json" "$CONFIG_DIR/settings.json" '
             '"$OPERATOR_SETTINGS_SPEC"'])
        self.assertEqual(
            [line for line in code if "CLAUDE.md" in line],
            ['install -m 0644 /etc/claude-code/CLAUDE.md.template "$CONFIG_DIR/CLAUDE.md"',
             'append_operator_instructions "/operator/CLAUDE.md" "$CONFIG_DIR/CLAUDE.md"'])
        self.assertEqual([line for line in code if "launch-settings.json" in line],
                         ["plugin_advisory /etc/claude-code/launch-settings.json \\"])
        self.assertNotIn(">>", "\n".join(code))


class OperatorInstructionsWiringTests(unittest.TestCase):
    """The operator's instructions file, from each launcher's mount to its tier's boot.

    tests/test_launcher_lib.py runs ``sc_operator_config`` and
    tests/test_operator_instructions.py the append; a launcher that dropped the flags,
    named a file its hook does not read, or a hook that wrote the file anywhere else,
    would pass both. Each launcher names its instructions file, then its settings
    file, whose merge OperatorSettingsWiringTests holds."""

    HELPER = "/usr/local/lib/dockade/operator-instructions.sh"
    GUARD = ('sc_guard_workspace "$WORKSPACE"\nWORKSPACE="$SC_WORKSPACE"\n'
             'sc_workspace_mount "$WORKSPACE"\n')
    CALL = re.compile(r'^sc_operator_config (\S+) "\$WORKSPACE" (\S+) (\S+)$', re.M)

    def tiers(self) -> list[str]:
        found = re.findall(r"^_SC_TIERS=\((.*)\)$", LIB, re.M)
        self.assertEqual(len(found), 1, found)
        return found[0].split()

    def wiring(self):
        """(launcher name, its text, tier, instructions file, settings file, image dir)
        for each launcher."""
        for path in launchers(ROOT):
            text = path.read_text()
            calls = self.CALL.findall(text)
            self.assertEqual(len(calls), 1, f"{path.name}: {calls}")
            image_dir = re.findall(r'^IMAGE_DIR="([^"]+)"$', text, re.M)
            self.assertEqual(len(image_dir), 1, path.name)
            yield path.name, text, *calls[0], image_dir[0]

    def test_each_launcher_names_a_known_tier_once_and_tiers_are_not_shared(self):
        seen = [tier for _, _, tier, _, _, _ in self.wiring()]
        self.assertTrue(seen)
        self.assertEqual(sorted(seen), sorted(set(seen)))
        for tier in seen:
            with self.subTest(tier=tier):
                self.assertIn(tier, self.tiers())

    def test_each_launcher_passes_its_workspace_after_the_guard_set_it(self):
        for name, text, _, _, _, _ in self.wiring():
            with self.subTest(launcher=name):
                guard = text.index(self.GUARD)
                call = self.CALL.search(text).start()
                self.assertLess(guard, call)
                # Nothing reassigns WORKSPACE between the guard and the call.
                self.assertNotRegex(text[guard + len(self.GUARD):call], r"(?m)^\s*WORKSPACE=")
                self.assertLess(call, text.index("\ndocker run "))

    def test_each_launcher_mounts_the_flags_and_prints_the_custom_line(self):
        for name, text, _, _, _, _ in self.wiring():
            with self.subTest(launcher=name):
                run = text[text.index("\ndocker run "):]
                self.assertEqual(text.count("SC_OPERATOR_ARGS"), 2)
                self.assertIn('    ${SC_OPERATOR_ARGS[@]+"${SC_OPERATOR_ARGS[@]}"} \\\n', run)
                self.assertIn('[[ -z "$SC_CUSTOM_DESC" ]] || echo "Custom:    $SC_CUSTOM_DESC"\n',
                              text)

    def test_the_mount_is_at_operator_never_where_a_cli_loads_on_its_own(self):
        # Claude Code loads a CLAUDE.md from /etc/claude-code and from its config
        # directory, opencode from its config directory: a file mounted there would
        # load once as mounted and again as appended.
        self.assertEqual(re.findall(r"SC_OPERATOR_ARGS\+=.*", LIB),
                         ['SC_OPERATOR_ARGS+=(-v "$real":/operator/"$name":ro)'])
        for path in [*launchers(ROOT), ROOT / "sandbox-lib.sh"]:
            for target in re.findall(r'-v "[^"]*":("?/[^: ]*)', path.read_text()):
                with self.subTest(file=path.name, target=target):
                    self.assertFalse(target.startswith(("/etc/", "/config/", "/home/")), target)

    def test_each_dockerfile_copies_the_helper_where_its_hook_sources_it(self):
        for _, _, _, _, _, image_dir in self.wiring():
            with self.subTest(image=image_dir):
                dockerfile = (ROOT / image_dir / "Dockerfile").read_text()
                self.assertEqual(dockerfile.count(
                    f"COPY sandbox-common/operator-instructions.sh {self.HELPER}\n"), 1)
                self.assertIn(f"               {self.HELPER} \\\n", dockerfile)

    def test_each_hook_appends_the_launchers_file_onto_its_install_and_nothing_else(self):
        for _, _, _, file, settings, image_dir in self.wiring():
            with self.subTest(image=image_dir):
                hook = (ROOT / image_dir / "tier-setup.sh").read_text()
                root_phase, user_phase = hook.split(TierHookPrivilegeTests.REEXEC, 1)
                self.assertNotIn("/operator/", root_phase)
                self.assertNotIn("append_operator_instructions", root_phase)
                code = TierHookPrivilegeTests._code(user_phase)
                named = [line for line in code if file in line]
                self.assertEqual(len(named), 2, named)
                # From the image (/etc, or agy's $IMAGE_DIR, which is /etc/antigravity)
                # into the config volume or, for agy, the container's own home.
                install = re.fullmatch(
                    r'install -m 0644 ("?(?:/etc/|\$IMAGE_DIR/)\S+\.template"?) '
                    r'("\$(?:CONFIG_DIR|HOME)/\S+")', named[0])
                self.assertIsNotNone(install, named[0])
                self.assertTrue(install.group(2).endswith(f'/{file}"'), named[0])
                self.assertEqual(named[1],
                                 f"append_operator_instructions \"/operator/{file}\" {install.group(2)}")
                sources = [line for line in code if self.HELPER in line]
                self.assertEqual(sources, [f"source {self.HELPER}"])
                self.assertLess(code.index(sources[0]), code.index(named[1]))
                # And the settings merge, the hook's one other operator file.
                dest = OperatorSettingsWiringTests.SETTINGS_INSTALL[image_dir][1]
                self.assertCountEqual([line for line in code if "/operator/" in line],
                                      [named[1], f'merge_operator_settings "/operator/{settings}" '
                                                 f'{dest} "$OPERATOR_SETTINGS_SPEC"'])
                self.assertNotIn(">>", "\n".join(code))


class MarketplacesWiringTests(unittest.TestCase):
    """The workspace each launcher hands ``sc_marketplaces``.

    The function compares the marketplaces directory with the path it is given, and
    tests/test_launcher_lib.py runs it with whatever it is handed: a launcher passing
    the path as typed, which may be a symlink, would pass there and could mount a
    directory that lies in the workspace."""

    LINE = re.compile(r"^(?!\s*#).*\bsc_marketplaces\b.*$", re.M)

    def test_each_launcher_calling_it_passes_its_workspace_after_the_guard_set_it(self):
        guard = OperatorInstructionsWiringTests.GUARD
        callers = []
        for path in launchers(ROOT):
            text = path.read_text()
            lines = list(self.LINE.finditer(text))
            if not lines:
                continue
            callers.append(path.name)
            with self.subTest(launcher=path.name):
                self.assertEqual([line.group() for line in lines],
                                 ['sc_marketplaces "$WORKSPACE"'])
                guarded = text.index(guard) + len(guard)
                call = lines[0].start()
                self.assertLessEqual(guarded, call)
                # Nothing reassigns WORKSPACE between the guard and the call.
                self.assertNotRegex(text[guarded:call], r"(?m)^\s*WORKSPACE=")
        self.assertTrue(callers, "no launcher calls sc_marketplaces")


class OperatorSettingsWiringTests(unittest.TestCase):
    """The operator's settings file, from each launcher's mount to its tier's merge.

    tests/test_operator_settings.py runs the merge on each tier's template with the
    spec lifted from its hook; a launcher that named another file, a hook that merged
    before its install or onto another file, or an image without the helper or the
    credential names it sources, would pass it."""

    CALL = OperatorInstructionsWiringTests.CALL
    wiring = OperatorInstructionsWiringTests.wiring
    HELPERS = ("/usr/local/lib/dockade/operator-settings.sh",
               "/usr/local/lib/dockade/credential-names.sh")
    # Each hook's install of its settings, which the merge must follow, and where
    # it lands. agy's is installed beside its place and renamed over it.
    SETTINGS_INSTALL: ClassVar[dict[str, tuple[str, str]]] = {
        "claude-sandbox": ('install -m 0644 /etc/claude-code/user-settings.json '
                           '"$CONFIG_DIR/settings.json"', '"$CONFIG_DIR/settings.json"'),
        "opencode-sandbox": ('install -m 0644 /etc/opencode/opencode.json '
                             '"$CONFIG_DIR/opencode/opencode.json"',
                             '"$CONFIG_DIR/opencode/opencode.json"'),
        "antigravity-sandbox": ('mv -f "$settings.tmp.$$" "$settings"', '"$settings"'),
    }

    def test_each_launcher_names_its_tiers_settings_file(self):
        self.assertEqual({image_dir: settings for *_, settings, image_dir in self.wiring()},
                         {"claude-sandbox": "settings.json",
                          "opencode-sandbox": "opencode.json",
                          "antigravity-sandbox": "settings.json"})

    def test_each_dockerfile_copies_both_helpers_side_by_side_and_chmods_them(self):
        for *_, image_dir in self.wiring():
            dockerfile = (ROOT / image_dir / "Dockerfile").read_text()
            for helper in self.HELPERS:
                with self.subTest(image=image_dir, helper=helper):
                    source = "sandbox-common/" + helper.rsplit("/", 1)[1]
                    self.assertEqual(dockerfile.count(f"COPY {source} {helper}\n"), 1)
                    self.assertIn(f"               {helper} \\\n", dockerfile)
        # operator-settings.sh finds the names beside itself.
        self.assertIn('source "$(dirname -- "${BASH_SOURCE[0]}")/credential-names.sh"\n',
                      (ROOT / "sandbox-common" / "operator-settings.sh").read_text())

    def test_each_hook_merges_once_after_its_install_and_nowhere_as_root(self):
        for *_, settings, image_dir in self.wiring():
            with self.subTest(image=image_dir):
                hook = (ROOT / image_dir / "tier-setup.sh").read_text()
                root_phase, user_phase = hook.split(TierHookPrivilegeTests.REEXEC, 1)
                self.assertNotIn("merge_operator_settings", root_phase)
                self.assertNotIn("OPERATOR_SETTINGS_SPEC", root_phase)
                code = TierHookPrivilegeTests._code(user_phase)
                install, dest = self.SETTINGS_INSTALL[image_dir]
                merge = (f'merge_operator_settings "/operator/{settings}" {dest} '
                         '"$OPERATOR_SETTINGS_SPEC"')
                self.assertEqual([line for line in code if "merge_operator_settings" in line],
                                 [merge])
                sources = [line for line in code if self.HELPERS[0] in line]
                self.assertEqual(sources, [f"source {self.HELPERS[0]}"])
                self.assertEqual(code.count(install), 1)
                self.assertLess(code.index(install), code.index(sources[0]))
                self.assertLess(code.index(sources[0]), code.index(merge))
                spec = [line for line in code if line.startswith("OPERATOR_SETTINGS_SPEC=")]
                self.assertEqual(len(spec), 1, spec)
                self.assertLess(code.index(spec[0]), code.index(merge))


class OperatorImageWiringTests(unittest.TestCase):
    """The operator's image overlay, from each launcher's prepare/build calls to
    ``SC_RUN_IMAGE`` in ``docker run`` and the ``Image:`` banner."""

    PREPARE = re.compile(
        r'^sc_operator_image_prepare (\S+) "\$WORKSPACE" "\$IMAGE_NAME" (.+)$',
        re.M)
    EXTRA_LEFT_OUT: ClassVar[dict[str, tuple[str, ...]]] = {
        "claude": ("plugins", "marketplaces"),
    }

    def test_each_launcher_prepares_after_build_only_and_builds_after_base(self):
        for path in launchers(ROOT):
            text = path.read_text()
            with self.subTest(launcher=path.name):
                config_calls = OperatorInstructionsWiringTests.CALL.findall(text)
                prep_calls = self.PREPARE.findall(text)
                self.assertEqual(len(config_calls), 1, config_calls)
                self.assertEqual(len(prep_calls), 1, prep_calls)
                tier, instr, settings = config_calls[0]
                prep_tier, rest = prep_calls[0]
                self.assertEqual(prep_tier, tier)
                self.assertEqual(tuple(rest.split()),
                                 (instr, settings, *self.EXTRA_LEFT_OUT.get(tier, ())))
                build_only_exit = text.index('echo "Built $IMAGE_NAME; not launching (--build-only)."')
                prep_pos = self.PREPARE.search(text).start()
                base_build = text.index('sc_build_image "$IMAGE_NAME" "$IMAGE_DIR"', build_only_exit)
                overlay_build = text.index('sc_operator_image "$REBUILD" "$CACHE_FLAG"')
                run_pos = text.index("\ndocker run ")
                self.assertLess(build_only_exit, prep_pos)
                # Above the guard, WORKSPACE is still the path as typed.
                self.assertLess(text.index(OperatorInstructionsWiringTests.GUARD), prep_pos)
                self.assertLess(prep_pos, base_build)
                self.assertLess(base_build, overlay_build)
                self.assertLess(overlay_build, run_pos)
                self.assertIn('"$SC_RUN_IMAGE"', text[run_pos:])
                self.assertNotIn('"$IMAGE_NAME"', text[run_pos:])
                if 'echo "Image:' in text:
                    self.assertIn('echo "Image:     $SC_RUN_IMAGE"', text)
                    self.assertNotIn('echo "Image:     $IMAGE_NAME"', text)


if __name__ == "__main__":
    unittest.main()
