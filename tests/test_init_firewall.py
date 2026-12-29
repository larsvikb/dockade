# SPDX-License-Identifier: Apache-2.0
"""Four blocks of ``init-firewall.sh``: the :53 allow rules, the standalone allowlist
(its allowed-domains loop also on its own), the host gateway allow and the git service's
grant with its github.com rewrites.

Only the blocks run, lifted out of the script: the rest arms a firewall as root.
bash runs for real, and so does git, writing a temporary file in place of
``/etc/gitconfig``; iptables, ipset, curl, dig and ip are stubbed as shell functions
that log what they are given or answer per domain or per case.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "sandbox-common" / "init-firewall.sh").read_text()

_BASH = shutil.which("bash")
_GIT = shutil.which("git")
# Missing tools SKIP on a dev machine and FAIL under DOCKADE_REQUIRE_TOOLS, which CI
# sets — as in tests/test_launcher_lib.py.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

_PRELUDE = "set -euo pipefail\nIFS=$'\\n\\t'\n"


def _lift(pattern: str, what: str) -> str:
    match = re.search(pattern, SCRIPT, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"init-firewall.sh no longer has the {what}")
    return match.group(0)


def _dns_block(resolv_conf: Path) -> str:
    block = _lift(r"^mapfile -t DNS_SERVERS .*?^done\n", "DNS allow block")
    swapped = block.replace("/etc/resolv.conf", str(resolv_conf))
    # Without the swap the result would depend on the machine running the test.
    if block.count("/etc/resolv.conf") != 1 or str(resolv_conf) not in swapped:
        raise AssertionError("the DNS allow block no longer reads /etc/resolv.conf once")
    return swapped


def _standalone_block() -> str:
    # From the set's creation to the `fi` that closes the mode branch.
    return _lift(r"^    if ! ipset create allowed-domains .*?^    done\n(?=fi\n)",
                 "standalone allowlist block")


def _domain_loop() -> str:
    # Ends at the outer loop's `done` (4 spaces), past the inner `done <<< "$ips"`.
    return _lift(r'^    for domain in "\$\{ALLOWED_DOMAINS\[@\]\}"; do\n.*?^    done\n',
                 "allowed-domains loop")


def _gateway_block() -> str:
    return _lift(r'^if \[ "\$DIRECT_EGRESS" -eq 1 \]; then\n.*?^fi\n',
                 "host gateway block")


def _git_service_block() -> str:
    return _lift(r'^if \[\[ "\$MODE" = "governed" && "\$\{GIT_SERVICE_IP:-\}" .*?^fi\n',
                 "git service block")


def _run(script: str, env: dict[str, str], cwd: str) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
        [_BASH, "-c", _PRELUDE + script], cwd=cwd, env=env,
        capture_output=True, text=True, timeout=60)


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class DnsAllowTests(unittest.TestCase):

    def _rules(self, direct_egress: int, nameservers: list[str], upstream: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            resolv = Path(tmp) / "resolv.conf"
            resolv.write_text("".join(f"nameserver {ns}\n" for ns in nameservers)
                              + "options ndots:0\n")
            log = Path(tmp) / "iptables.log"
            stub = f'iptables() {{ local IFS=" "; echo "$*" >> {log}; }}\n'
            env = dict(os.environ, DIRECT_EGRESS=str(direct_egress), UPSTREAM_DNS=upstream)
            script = stub + _dns_block(resolv)
            proc = _run(script, env, tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return log.read_text().splitlines() if log.exists() else []

    @staticmethod
    def _expected(*addresses: str) -> list[str]:
        return [f"-A OUTPUT -p {proto} --dport 53 -d {ns} -j ACCEPT"
                for ns in addresses for proto in ("udp", "tcp")]

    def test_standalone_allows_each_resolver_once_in_first_seen_order(self):
        # sandbox-net's resolv.conf names 127.0.0.11, which the script also appends,
        # and an UPSTREAM_DNS that repeats an address must not double it either.
        # Its IPv6 and junk entries get no rule at all.
        rules = self._rules(1, ["127.0.0.11"], "192.0.2.53 2001:db8::53 198.51.100.53 not-an-ip 192.0.2.53")
        self.assertEqual(rules, self._expected("127.0.0.11", "192.0.2.53", "198.51.100.53"))

    def test_governed_allows_only_the_embedded_resolver(self):
        rules = self._rules(0, ["127.0.0.11"], "192.0.2.53")
        self.assertEqual(rules, self._expected("127.0.0.11"))


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class StandaloneAllowlistTests(unittest.TestCase):
    """What standalone mode may reach directly: the listed names' addresses, no GitHub
    host among them, and no range fetched from anywhere."""

    def test_only_the_listed_names_are_added_and_none_is_githubs(self):
        with tempfile.TemporaryDirectory() as tmp:
            err, queries, log, fetched = (Path(tmp) / n for n in (
                "ipset.err", "dig.log", "ipset.log", "curl.log"))
            block = _standalone_block()
            self.assertEqual(block.count("/tmp/ipset.err"), 2)  # noqa: S108 (read, not used)
            block = block.replace("/tmp/ipset.err", str(err))  # noqa: S108
            stubs = (f'ipset() {{ local IFS=" "; echo "$*" >> {log}; }}\n'
                     f'curl() {{ echo called >> {fetched}; }}\n'
                     f'dig() {{ echo "${{!#}}" >> {queries}; '
                     f'echo "${{!#}}. 60 IN A 192.0.2.$(wc -l < {queries})"; }}\n')
            proc = _run(stubs + block, dict(os.environ), tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            names = queries.read_text().splitlines()
            added = log.read_text().splitlines()
            self.assertFalse(fetched.exists(), "the block fetched something")
        self.assertIn("api.anthropic.com", names)
        self.assertEqual([n for n in names if "github" in n], [])
        self.assertEqual(added, ["create allowed-domains hash:net"]
                         + [f"add allowed-domains 192.0.2.{n + 1}"
                            for n in range(len(names))])

    def test_the_set_is_filled_nowhere_else(self):
        self.assertEqual(SCRIPT.count("ipset add "), _standalone_block().count("ipset add "))
        self.assertNotIn("api.github.com", SCRIPT)


# A dig stub answering per domain with these stdout lines and this exit status. The
# failing domains come first, so the loop going on past them shows in what reaches
# ipset; the rc-9 one with an A row on stdout is the partial answer to discard.
_DIG = {
    "dead.example": ([], 9),
    "partial.example": (["partial.example. 60 IN A 203.0.113.9"], 9),
    "empty.example": ([], 0),
    # The CNAME's target passes the script's IPv4 check, so only the `$4 == "A"`
    # filter keeps it out of ipset.
    "good.example": (["good.example. 60 IN CNAME 203.0.113.77.",
                      "edge.example. 60 IN A 198.51.100.1",
                      "edge.example. 60 IN A not-an-ip",
                      "edge.example. 60 IN A 198.51.100.2"], 0),
}


def _dig_stub() -> str:
    arms = []
    for name, (rows, rc) in _DIG.items():
        echoes = "".join(f'echo "{row}"; ' for row in rows)
        arms.append(f"    {name}) {echoes}return {rc};;\n")
    # The domain is dig's last argument.
    return 'dig() {\n  case "${!#}" in\n' + "".join(arms) + "  esac\n}\n"


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class AllowedDomainsTests(unittest.TestCase):

    def test_a_failed_lookup_warns_and_the_loop_goes_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "ipset.log"
            stubs = (_dig_stub()
                     + f'ipset() {{ local IFS=" "; echo "$*" >> {log}; }}\n'
                     + f"ALLOWED_DOMAINS=({' '.join(_DIG)})\n")
            proc = _run(stubs + _domain_loop(), dict(os.environ), tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            added = log.read_text().splitlines() if log.exists() else []
        self.assertEqual(added, ["add allowed-domains 198.51.100.1",
                                 "add allowed-domains 198.51.100.2"])
        failed = ("WARNING: failed to resolve {} "
                  "(the lookup exited non-zero, usually no resolver replied)")
        self.assertEqual(proc.stdout.splitlines(), [
            failed.format("dead.example"),
            failed.format("partial.example"),
            "WARNING: failed to resolve empty.example",
        ])


# Reached only when the block lets the boot go on: the script after it still runs
# under set -e and pipefail.
_STRICT_AFTER = ('[[ $- == *e* && -o pipefail ]] || '
                 '{ echo "strict mode is off past the block" >&2; exit 97; }\n')
_DEFAULT_ROW = "default via 192.0.2.1 dev eth0"
_LOOKUP_FAILED = "WARNING: host gateway not allowed (the route lookup exited non-zero)"
_NO_ROUTE = "WARNING: host gateway not allowed (no IPv4 default route)"


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class HostGatewayTests(unittest.TestCase):

    def _run_block(self, rows: list[str], rc: int, direct_egress: int = 1):
        """Run the block with ``ip`` printing ``rows`` and returning ``rc``.

        Returns the iptables calls, stdout, and whether ``ip`` ran at all.
        """
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "iptables.log"
            ran = Path(tmp) / "ip.ran"
            # A file, not an environment variable: one string in the environment
            # is capped at 128 KiB, below what the long-table case needs. A real
            # `ip` dies of a SIGPIPE; the stub passes on cat's, since set -e is off
            # inside the script's `if !`.
            routes = Path(tmp) / "routes"
            routes.write_text("".join(f"{row}\n" for row in rows))
            stubs = (f'ip() {{ : > {ran}; cat {routes} || return; return "$IP_RC"; }}\n'
                     f'iptables() {{ local IFS=" "; echo "$*" >> {log}; }}\n')
            env = dict(os.environ, DIRECT_EGRESS=str(direct_egress), IP_RC=str(rc))
            proc = _run(stubs + _gateway_block() + _STRICT_AFTER, env, tmp)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            calls = log.read_text().splitlines() if log.exists() else []
            return calls, proc.stdout, ran.exists()

    def test_a_failed_lookup_warns_and_allows_nothing(self):
        for rows in ([], [_DEFAULT_ROW]):
            with self.subTest(rows=rows):
                calls, out, _ = self._run_block(rows, 2)
                self.assertEqual(calls, [])
                self.assertEqual(out.splitlines(), [_LOOKUP_FAILED])

    def test_no_ipv4_default_route_warns_and_allows_nothing(self):
        for rows in (["192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.5"],
                     ["default dev wg0 scope link"]):
            with self.subTest(rows=rows):
                calls, out, _ = self._run_block(rows, 0)
                self.assertEqual(calls, [])
                self.assertEqual(out.splitlines(), [_NO_ROUTE])

    def test_the_first_default_route_is_allowed_both_ways(self):
        calls, out, _ = self._run_block(
            ["192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.5",
             _DEFAULT_ROW, "default via 198.51.100.1 dev eth1"], 0)
        self.assertEqual(calls, ["-A INPUT -s 192.0.2.1 -j ACCEPT",
                                 "-A OUTPUT -d 192.0.2.1 -j ACCEPT"])
        self.assertEqual(out, "")

    def test_a_long_route_table_after_the_default_row_is_read_to_the_end(self):
        # About 490 KB, well past a pipe's buffer plus awk's read block: an awk that
        # stopped at the default row would leave `ip` writing into a closed pipe,
        # and pipefail would fail the lookup on its SIGPIPE.
        filler = [f"198.51.100.{i % 256} dev eth0 proto kernel scope link src 192.0.2.5"
                  for i in range(8000)]
        calls, out, _ = self._run_block([_DEFAULT_ROW, *filler], 0)
        self.assertEqual(calls, ["-A INPUT -s 192.0.2.1 -j ACCEPT",
                                 "-A OUTPUT -d 192.0.2.1 -j ACCEPT"])
        self.assertEqual(out, "")

    def test_without_direct_egress_the_route_is_never_looked_up(self):
        calls, out, ran = self._run_block([_DEFAULT_ROW], 0, direct_egress=0)
        self.assertEqual((calls, out, ran), ([], "", False))


_GS_IP, _GS_PORT = "192.0.2.12", "8120"
_GS_URL = f"http://{_GS_IP}:{_GS_PORT}/github.com/acme/widgets"
_HOOKS = "[core]\n\thooksPath = /usr/local/lib/acme/git-hooks\n"


@unittest.skipUnless((_BASH and _GIT) or _STRICT, "bash or git is not installed")
class GitServiceRewriteTests(unittest.TestCase):
    """The git service's grant and the rewrites that point git at it: one branch, so
    neither exists without the other. Real git reads back what the block wrote, from a
    temporary system config, with the machine's own global config kept out."""

    def _env(self, tmp: str, system: Path, **extra: str) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(HOME=tmp, GIT_CONFIG_SYSTEM=str(system), GIT_CONFIG_GLOBAL="/dev/null",
                   **extra)
        return env

    def _block(self, tmp: str, system: Path, *, mode: str = "governed",
               ip: str | None = _GS_IP, port: str | None = _GS_PORT,
               cwd: str | None = None) -> tuple[subprocess.CompletedProcess, list[str]]:
        log = Path(tmp) / "iptables.log"
        stub = f'iptables() {{ local IFS=" "; echo "$*" >> {log}; }}\n'
        extra = {"MODE": mode}
        if ip is not None:
            extra["GIT_SERVICE_IP"] = ip
        if port is not None:
            extra["GIT_SERVICE_PORT"] = port
        script = stub + _git_service_block()
        proc = _run(script, self._env(tmp, system, **extra), cwd or tmp)
        calls = log.read_text().splitlines() if log.exists() else []
        return proc, calls

    def _url(self, tmp: str, system: Path, remote: str, *push: str, **extra: str) -> str:
        """What ``git remote get-url`` makes of ``remote`` in a fresh repo."""
        repo = Path(tmp) / "repo"
        env = self._env(tmp, system, **extra)
        if not repo.exists():
            subprocess.run([_GIT, "init", "-q", str(repo)], env=env, check=True)  # noqa: S603
        subprocess.run([_GIT, "-C", str(repo), "remote", "remove", "origin"],  # noqa: S603
                       env=env, capture_output=True)
        subprocess.run([_GIT, "-C", str(repo), "remote", "add", "origin", remote],  # noqa: S603
                       env=env, check=True)
        return subprocess.run(  # noqa: S603
            [_GIT, "-C", str(repo), "remote", "get-url", *push, "origin"],
            env=env, check=True, capture_output=True, text=True).stdout.strip()

    def test_the_grant_is_the_services_slash_32_on_its_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, calls = self._block(tmp, Path(tmp) / "gitconfig")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(calls, [f"-A OUTPUT -p tcp -d {_GS_IP} --dport {_GS_PORT} -j ACCEPT"])

    def test_the_port_defaults_to_the_services(self):
        with tempfile.TemporaryDirectory() as tmp:
            system = Path(tmp) / "gitconfig"
            proc, calls = self._block(tmp, system, port=None)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(calls, [f"-A OUTPUT -p tcp -d {_GS_IP} --dport 8120 -j ACCEPT"])
            self.assertEqual(self._url(tmp, system, "git@github.com:acme/widgets"),
                             f"http://{_GS_IP}:8120/github.com/acme/widgets")

    def test_each_github_form_is_rewritten_for_fetch_and_push(self):
        forms = {"git@github.com:acme/widgets.git": f"{_GS_URL}.git",
                 "git@github.com:acme/widgets": _GS_URL,
                 "ssh://git@github.com/acme/widgets": _GS_URL,
                 "https://github.com/acme/widgets": _GS_URL}
        with tempfile.TemporaryDirectory() as tmp:
            system = Path(tmp) / "gitconfig"
            proc, _ = self._block(tmp, system)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for remote, want in forms.items():
                for push in ((), ("--push",)):
                    with self.subTest(remote=remote, push=push):
                        self.assertEqual(self._url(tmp, system, remote, *push), want)

    def test_no_push_rewrite_is_written(self):
        # A push follows insteadOf to the service, which holds it for approval.
        with tempfile.TemporaryDirectory() as tmp:
            system = Path(tmp) / "gitconfig"
            proc, _ = self._block(tmp, system)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            text = system.read_text()
        self.assertNotIn("pushinsteadof", text.lower())
        self.assertEqual(text.lower().count("insteadof"), 3)

    def test_another_spelling_and_nosystem_are_not_rewritten(self):
        # Mistake-prevention, not a boundary: both step around it (DESIGN.md).
        with tempfile.TemporaryDirectory() as tmp:
            system = Path(tmp) / "gitconfig"
            proc, _ = self._block(tmp, system)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(self._url(tmp, system, "https://GitHub.com/acme/widgets"),
                             "https://GitHub.com/acme/widgets")
            self.assertEqual(self._url(tmp, system, "git@github.com:acme/widgets",
                                       GIT_CONFIG_NOSYSTEM="1"),
                             "git@github.com:acme/widgets")

    def test_a_line_already_in_the_system_config_survives(self):
        with tempfile.TemporaryDirectory() as tmp:
            system = Path(tmp) / "gitconfig"
            system.write_text(_HOOKS)
            proc, _ = self._block(tmp, system)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            got = subprocess.run(  # noqa: S603
                [_GIT, "config", "--system", "core.hooksPath"],
                env=self._env(tmp, system), capture_output=True, text=True, cwd=tmp)
        self.assertEqual(got.stdout.strip(), "/usr/local/lib/acme/git-hooks")

    def test_it_writes_from_a_directory_whose_git_file_names_a_missing_path(self):
        # A host-made worktree's .git names a host path; from there git dies unless
        # the block runs it from /.
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "workspace"
            work.mkdir()
            (work / ".git").write_text("gitdir: /nonexistent/acme/.git/worktrees/widgets\n")
            system = Path(tmp) / "gitconfig"
            proc, _ = self._block(tmp, system, cwd=str(work))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(system.read_text().lower().count("insteadof"), 3)

    def test_a_failed_write_fails_the_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, _ = self._block(tmp, Path(tmp) / "missing" / "gitconfig")
        self.assertNotEqual(proc.returncode, 0)

    def test_nothing_happens_outside_governed_mode_or_without_an_address(self):
        cases = {"local": {"mode": "local"}, "standalone": {"mode": "standalone"},
                 "unset": {"ip": None}, "empty": {"ip": ""},
                 "not an address": {"ip": "git-service"}}
        for name, kwargs in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                system = Path(tmp) / "gitconfig"
                proc, calls = self._block(tmp, system, **kwargs)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual((calls, proc.stdout, system.exists()), ([], "", False))


if __name__ == "__main__":
    unittest.main()
