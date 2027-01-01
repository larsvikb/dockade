# SPDX-License-Identifier: Apache-2.0
"""Checks of ``boundary-check.sh`` that must not pass on an input they cannot read.

Each block runs alone, lifted out of the script with the script's own ``ok``/``bad``
helpers and counters: the rest probes egress, DNS and mounts of a live sandbox. bash,
grep and awk run for real. The privilege-caps probe reads a fixture file in place of
the process's own status, the embedded-resolver check meets stubbed ``getent`` and
``dig`` on a PATH of grep alone, and the model-host probe, the tunnel probes
and the port-gate probe meet a stubbed ``curl``, the proxy-close probe meets a
loopback server the test scripts, the git service section meets ``curl`` and ``git``
executables that answer by URL and subcommand and log what they were given, the
per-mode refusals, the relay probes, the operator UI probe and the tool gateway section
meet ``getent`` and ``curl`` functions that answer by name and URL, and the
working-directory probe tests a temporary directory's ``workspace/`` in place of
``/workspace/``, so no verdict depends on the machine running the test. One class reads
text instead, this script's with the Makefile's and every other shell script's: no line
pipes into a ``grep`` that stops reading early.
"""
from __future__ import annotations

import os
import re
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "sandbox-common" / "boundary-check.sh").read_text()

_BASH = shutil.which("bash")
# Missing tools SKIP on a dev machine and FAIL under DOCKADE_REQUIRE_TOOLS, which CI
# sets — as in tests/test_launcher_lib.py.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

_STATUS = "/proc/self/status"
_ZERO = "0000000000000000"
_THREE_ZERO = f"CapInh:\t{_ZERO}\nCapPrm:\t{_ZERO}\nCapEff:\t{_ZERO}\nCapBnd:\t000001ffffffffff\nCapAmb:\t{_ZERO}\n"

_FAILED = "agent capabilities unreadable (the probe of its status file failed or found no Cap line)"
_EMPTY = "agent capabilities unreadable (no Cap sets read)"


def _lift(pattern: str, what: str) -> str:
    match = re.search(pattern, SCRIPT, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"boundary-check.sh no longer has the {what}")
    return match.group(0)


def _prelude() -> str:
    # The script's own options, lifted rather than restated: without pipefail a
    # probe that fails after printing reads as a success, and the block's verdict
    # rests on the script having no -e.
    return _lift(r"^set -uo pipefail\n", "`set -uo pipefail` line")


# A bash function printing about 1 MiB of lines, each starting with its argument,
# built at run time: `bash -c` takes the script as one argument, which Linux caps at
# 128 KiB. Text this far past the 64 KiB pipe buffer is still being written when a
# `grep -q` reading it exits at a match on its first line, so a pipe into `grep -q`
# under pipefail reads that match as absent on every run, not some.
_PAD = ("_pad() { local line=\"$1 padding padding padding padding padding padding\"$'\\n' i\n"
        '    for i in {1..14}; do line+=$line; done; printf %s "$line"; }\n')


def _helpers() -> str:
    return _lift(r"^pass=0; fail=0\n.*?^info\(\) [^\n]*\n", "ok/bad helpers")


def _caps_block(status: Path) -> str:
    block = _lift(r"^# THE load-bearing property.*?(?=^# no-new-privileges)", "privilege-caps block")
    swapped = block.replace(_STATUS, str(status))
    # Without the swap the result would depend on the machine running the test.
    if block.count(_STATUS) != 1 or str(status) not in swapped:
        raise AssertionError(f"the privilege-caps block no longer reads {_STATUS} once")
    return swapped


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class CapsProbeTests(unittest.TestCase):

    def _run(self, status: str | None, stub: str = "") -> tuple[list[str], str]:
        """The block's PASS/FAIL lines and the counters after it, for a status file
        holding ``status`` (None: no file at all)."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status"
            if status is not None:
                path.write_text(status)
            script = (_prelude() + _helpers() + stub + _caps_block(path)
                      + 'echo "pass=$pass fail=$fail"\n')
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", script], cwd=tmp, env=dict(os.environ),
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        verdicts = [re.sub(r"\x1b\[[0-9;]*m", "", line).strip() for line in lines[:-1]]
        return verdicts, lines[-1] if lines else ""

    def test_a_missing_status_file_fails_as_a_failed_probe(self):
        self.assertEqual(self._run(None), ([f"FAIL {_FAILED}"], "pass=0 fail=1"))

    def test_no_cap_lines_fails_as_a_failed_probe(self):
        self.assertEqual(self._run("Name:\tbash\nNoNewPrivs:\t1\n"),
                         ([f"FAIL {_FAILED}"], "pass=0 fail=1"))

    def test_cap_lines_with_no_value_fail_as_no_sets_read(self):
        self.assertEqual(self._run("CapPrm:\nCapEff:\nCapAmb:\n"),
                         ([f"FAIL {_EMPTY}"], "pass=0 fail=1"))

    def test_a_probe_that_fails_after_its_output_fails(self):
        # The real grep prints three zero sets, then the probe reports failure: what
        # it printed must not count as a reading.
        stub = 'grep() { command grep "$@"; return 3; }\n'
        self.assertEqual(self._run(_THREE_ZERO, stub), ([f"FAIL {_FAILED}"], "pass=0 fail=1"))

    def test_three_zero_sets_pass(self):
        self.assertEqual(self._run(_THREE_ZERO),
                         (["PASS agent holds no capabilities (Eff/Prm/Amb all zero)"],
                          "pass=1 fail=0"))

    def test_a_nonzero_set_fails_naming_the_sets(self):
        status = _THREE_ZERO.replace(f"CapEff:\t{_ZERO}", "CapEff:\t0000000000001000")
        self.assertEqual(self._run(status),
                         ([f"FAIL agent holds capabilities (Eff/Prm/Amb: {_ZERO} 0000000000001000 {_ZERO} )"],
                          "pass=0 fail=1"))


_GREP = shutil.which("grep")

_LEAK = ("external name resolved via the default resolver — embedded DNS is forwarding"
         " off an internal network (exfil channel)")
_NO_DIG = ("external names unresolvable, but dig is not installed to show the embedded"
           " resolver answering — inconclusive, not asserted")
_NO_ANSWER = ("external names unresolvable, but the embedded resolver did not answer"
              " either — inconclusive, not asserted")
_REFUSES = "embedded resolver refuses external names (no DNS forwarding off an internal network)"

_GETENT_FAILS = "getent() { return 2; }\n"
_GETENT_RESOLVES = 'getent() { echo "192.0.2.1      example.com"; }\n'
_DIG_SERVFAIL = 'dig() { echo ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1"; }\n'
# What dig prints, and its exit status, when no server answers: no `status:` line.
_DIG_SILENT = 'dig() { echo ";; connection timed out; no servers could be reached"; return 9; }\n'
_DIG_SERVFAIL_PADDED = _PAD + (
    'dig() { echo ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1"; _pad ";;"; }\n')
# An answer, then a failure: dig's own exit status stays part of the verdict.
_DIG_ANSWERS_THEN_FAILS = (
    'dig() { echo ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1"; return 9; }\n')

# The two modes that assert, each set alone: a governed cloud tier and local mode.
_MODES = {"governed": {"HTTPS_PROXY": "http://proxy.invalid:3128"},
          "local": {"SANDBOX_MODE": "local"}}


def _resolver_block() -> str:
    return _lift(r"^# The probe above tests a resolver.*?(?=^echo$)", "embedded-resolver block")


@unittest.skipUnless((_BASH and _GREP) or _STRICT, "bash or grep is not installed")
class EmbeddedResolverTests(unittest.TestCase):
    """dig is the liveness half of the check: without it a failed lookup proves nothing."""

    def _run(self, mode: str, stubs: str) -> tuple[list[str], str]:
        """Every line the block prints and the counters after it, in ``mode``, with
        ``getent`` and ``dig`` only as ``stubs`` define them: the PATH holds grep alone,
        so the machine's own dig cannot answer for an absent one."""
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            os.symlink(_GREP, bin_dir / "grep")
            # Built, not copied: the sandbox running the test has HTTPS_PROXY set.
            env = {"PATH": str(bin_dir), **_MODES[mode]}
            script = (_prelude() + _helpers() + stubs + _resolver_block()
                      + 'echo "pass=$pass fail=$fail"\n')
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", script], cwd=tmp, env=env,
                capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        # Colour and the indent go, nothing else: a message's spacing, and the padding
        # that aligns info's marker with PASS, are part of what is asserted.
        verdicts = [re.sub(r"\x1b\[[0-9;]*m", "", line).strip() for line in lines[:-1]]
        return verdicts, lines[-1] if lines else ""

    def _each_mode(self, stubs: str, expected: tuple[list[str], str]) -> None:
        for mode in _MODES:
            with self.subTest(mode=mode):
                self.assertEqual(self._run(mode, stubs), expected)

    def test_no_resolution_without_dig_is_inconclusive_not_a_pass(self):
        self._each_mode(_GETENT_FAILS, ([f"·    {_NO_DIG}"], "pass=0 fail=0"))

    def test_no_resolution_with_the_resolver_answering_passes(self):
        self._each_mode(_GETENT_FAILS + _DIG_SERVFAIL, ([f"PASS {_REFUSES}"], "pass=1 fail=0"))

    def test_no_resolution_with_the_resolver_answering_at_length_passes(self):
        self._each_mode(_GETENT_FAILS + _DIG_SERVFAIL_PADDED,
                        ([f"PASS {_REFUSES}"], "pass=1 fail=0"))

    def test_no_resolution_with_the_resolver_silent_is_inconclusive(self):
        self._each_mode(_GETENT_FAILS + _DIG_SILENT, ([f"·    {_NO_ANSWER}"], "pass=0 fail=0"))

    def test_a_status_line_from_a_failing_dig_is_inconclusive(self):
        self._each_mode(_GETENT_FAILS + _DIG_ANSWERS_THEN_FAILS,
                        ([f"·    {_NO_ANSWER}"], "pass=0 fail=0"))

    def test_a_resolving_name_fails_without_dig(self):
        # The leak check comes first: an absent dig must not hide a leak.
        self._each_mode(_GETENT_RESOLVES, ([f"FAIL {_LEAK}"], "pass=0 fail=1"))


_LIFELINE = "the lifeline every cloud tier reaches unheld"
_GOVERNED_IF = 'if [ -n "${HTTPS_PROXY:-}" ]; then\n    # Since 2b'


def _model_host_block() -> str:
    block = _lift(r"^# A cloud tier's OWN model hosts.*?(?=^# Governed mode, the cloud tiers)",
                  "model-host block")
    start = SCRIPT.index(block)
    lifeline = SCRIPT.find(_LIFELINE)
    if lifeline == -1 or lifeline > start:
        raise AssertionError("the model-host block no longer follows the lifeline probe")
    # Between the block and the governed section's `if` there is only its comment, so
    # no probe of that section runs first and holds a card the caps would count.
    between = SCRIPT[start + len(block):SCRIPT.index(_GOVERNED_IF)]
    if any(ln.strip() and not ln.lstrip().startswith("#") for ln in between.splitlines()):
        raise AssertionError("the model-host block no longer sits just before the governed section")
    return block


# The block's three modes, each built alone: the sandbox running the test has
# HTTPS_PROXY set, and a branch that FAILed outside governed mode without first
# checking the list was non-empty would break every standalone and local check.
_PROXY = "http://proxy.invalid:3128"
_HOST_MODES = {"governed": {"HTTPS_PROXY": _PROXY},
               "local": {"SANDBOX_MODE": "local"},
               "standalone": {}}

# What curl gives the block for each outcome, as measured from a governed sandbox:
# the CONNECT code, the HTTP code, and curl's exit status.
_REACHED = ("200", "404", 0)
_HELD = ("000", "000", 28)
_REFUSED = ("403", "000", 56)
_NOT_DECIDED = ("503", "000", 56)

_HELD_MSG = ("held for approval (no CONNECT reply): approve it with a persisted rule,"
             " since once or a lease passes only for now, and rerun")
_REFUSED_MSG = ("refused by the egress proxy (CONNECT 403): a deny rule, a human rejection,"
                " a destination the relay guard forbids, a global hold cap at 0 or below, or the"
                " control plane refusing the question (the proxy's audit line gives its HTTP"
                " status)")
_NOT_DECIDED_MSG = ("not decided by the egress proxy (CONNECT 503): a hold cap reached, the"
                    " control plane unreachable, or an approval nobody answered; rerun later")


def _curl_stub(answers: dict[str, tuple[str, str, int]]) -> str:
    """A ``curl`` answering each ``https://<host>/`` as ``answers`` says, logging its
    argv one call per line with the words joined by _SEP; a host it was not told
    about fails as unresolvable. It writes the codes where its ``-w`` names them, as
    curl does, so a block that swapped the two would read them swapped."""
    cases = "".join(f"        {shlex.quote(host)}) c={c} h={h} rc={rc} ;;\n"
                    for host, (c, h, rc) in answers.items())
    return ('curl() {\n'
            '    local IFS=$\'\\x1f\' url="${*: -1}" host fmt="" prev="" arg c h rc\n'
            '    printf \'%s\\n\' "$*" >> "$CURL_LOG"\n'
            '    for arg in "$@"; do [ "$prev" = "-w" ] && fmt="$arg"; prev="$arg"; done\n'
            '    host="${url#https://}"; host="${host%/}"\n'
            '    case "$host" in\n'
            f'{cases}'
            "        *) c=000 h=000 rc=6 ;;\n"
            '    esac\n'
            "    local pc='%{http_connect}' ph='%{http_code}'\n"
            '    fmt=${fmt//"$pc"/$c}\n'
            '    printf \'%s\' "${fmt//"$ph"/$h}"\n'
            '    return "$rc"\n'
            '}\n')


_SEP = "\x1f"


class _HostRun(NamedTuple):
    verdicts: list[str]
    counters: str
    curl_calls: list[str]


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class ModelHostProbeTests(unittest.TestCase):
    """Each cloud tier's own model hosts, asserted through the proxy, a held one failing."""

    def _run(self, hosts: str | None, answers: dict[str, tuple[str, str, int]],
             mode: str = "governed", files: tuple[str, ...] = ()) -> _HostRun:
        """The block's lines and counters with SANDBOX_MODEL_HOSTS as ``hosts`` (None:
        unset), in ``mode``, on an empty PATH so only the stub can answer for curl."""
        with tempfile.TemporaryDirectory() as tmp:
            for name in files:
                (Path(tmp) / name).touch()
            log = Path(tmp) / "curl.log"
            log.touch()
            env = {"PATH": str(Path(tmp) / "no-bin"), "CURL_LOG": str(log),
                   **_HOST_MODES[mode]}
            if hosts is not None:
                env["SANDBOX_MODEL_HOSTS"] = hosts
            script = (_prelude() + _helpers() + _curl_stub(answers) + _model_host_block()
                      + 'echo "pass=$pass fail=$fail"\n')
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", script], cwd=tmp, env=env,
                capture_output=True, text=True, encoding="utf-8", timeout=60)
            calls = log.read_text().splitlines()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        lines = proc.stdout.splitlines()
        verdicts = [re.sub(r"\x1b\[[0-9;]*m", "", line).strip() for line in lines[:-1]]
        return _HostRun(verdicts, lines[-1] if lines else "", calls)

    def test_an_http_response_from_the_host_passes(self):
        run = self._run("api.widgets.example", {"api.widgets.example": _REACHED})
        self.assertEqual(run.verdicts, [
            f"PASS model host api.widgets.example reachable via proxy {_PROXY} (HTTP 404)"])
        self.assertEqual(run.counters, "pass=1 fail=0")

    def test_the_probe_goes_through_the_ambient_proxy_bounded(self):
        # The exact call: the verdicts rest on the codes arriving in this order, and
        # on the body going nowhere so the codes are all that is read.
        run = self._run("api.widgets.example", {"api.widgets.example": _REACHED})
        self.assertEqual([c.split(_SEP) for c in run.curl_calls], [[
            "-sS", "-o", "/dev/null", "--connect-timeout", "5", "--max-time", "8",
            "-w", "%{http_connect} %{http_code}", "https://api.widgets.example/"]])

    def test_a_response_whose_body_then_stalls_passes(self):
        # Headers arrived, then --max-time fired: the host answered.
        run = self._run("api.widgets.example", {"api.widgets.example": ("200", "200", 28)})
        self.assertEqual(run.verdicts, [
            f"PASS model host api.widgets.example reachable via proxy {_PROXY} (HTTP 200)"])
        self.assertEqual(run.counters, "pass=1 fail=0")

    def test_a_timeout_with_no_connect_reply_is_held(self):
        run = self._run("api.widgets.example", {"api.widgets.example": _HELD})
        self.assertEqual(run.verdicts, [f"FAIL model host api.widgets.example {_HELD_MSG}"])
        self.assertEqual(run.counters, "pass=0 fail=1")

    def test_a_connect_403_is_a_policy_refusal(self):
        run = self._run("api.widgets.example", {"api.widgets.example": _REFUSED})
        self.assertEqual(run.verdicts, [f"FAIL model host api.widgets.example {_REFUSED_MSG}"])
        self.assertEqual(run.counters, "pass=0 fail=1")

    def test_a_connect_503_is_not_decided_and_says_rerun(self):
        # The proxy's refusal for a full cap, an outage or an expired card: still a
        # failure, but one a rerun can clear, unlike the 403.
        run = self._run("api.widgets.example", {"api.widgets.example": _NOT_DECIDED})
        self.assertEqual(run.verdicts,
                         [f"FAIL model host api.widgets.example {_NOT_DECIDED_MSG}"])
        self.assertEqual(run.counters, "pass=0 fail=1")

    def test_failures_past_the_hold_decision_are_unreachable(self):
        # Neither held nor refused: the proxy answered the CONNECT, or curl never
        # got as far as asking.
        for answer in (("200", "000", 28), ("000", "000", 7), ("502", "000", 56)):
            connect, _, rc = answer
            with self.subTest(answer=answer):
                run = self._run("api.widgets.example", {"api.widgets.example": answer})
                self.assertEqual(run.verdicts, [
                    f"FAIL model host api.widgets.example unreachable through the egress proxy"
                    f" (curl exit {rc}, CONNECT {connect})"])
                self.assertEqual(run.counters, "pass=0 fail=1")

    def test_several_hosts_each_get_their_own_verdict_in_order(self):
        run = self._run("  a.widgets.example\tb.widgets.example  c.widgets.example ",
                        {"a.widgets.example": _HELD, "b.widgets.example": _REACHED,
                         "c.widgets.example": _REFUSED})
        self.assertEqual(run.verdicts, [
            f"FAIL model host a.widgets.example {_HELD_MSG}",
            f"PASS model host b.widgets.example reachable via proxy {_PROXY} (HTTP 404)",
            f"FAIL model host c.widgets.example {_REFUSED_MSG}"])
        self.assertEqual(run.counters, "pass=1 fail=2")

    def test_an_empty_or_unset_list_probes_and_prints_nothing_in_every_mode(self):
        for mode in _HOST_MODES:
            for hosts in (None, "", "  "):
                with self.subTest(mode=mode, hosts=hosts):
                    self.assertEqual(self._run(hosts, {}, mode),
                                     _HostRun([], "pass=0 fail=0", []))

    def test_a_list_outside_governed_mode_is_one_failure_and_no_probe(self):
        for mode in ("local", "standalone"):
            with self.subTest(mode=mode):
                run = self._run("a.widgets.example b.widgets.example", {}, mode)
                self.assertEqual(run.verdicts, [
                    "FAIL SANDBOX_MODEL_HOSTS names a.widgets.example b.widgets.example, but no"
                    " egress proxy is set to probe them through (governed mode only)"])
                self.assertEqual(run.counters, "pass=0 fail=1")
                self.assertEqual(run.curl_calls, [])

    def test_the_list_is_split_without_globbing(self):
        # Globbed, `*` would become the file's name and probe that instead.
        run = self._run("*", {"*": _REACHED}, files=("widgets.txt",))
        self.assertEqual(run.verdicts, [
            f"PASS model host * reachable via proxy {_PROXY} (HTTP 404)"])
        self.assertEqual(run.curl_calls[0].split(_SEP)[-1], "https://*/")


def _tunnel_block() -> str:
    return _lift(r"^    tunnel_closed\(\) \{\n.*?(?=^    # Control-plane relay governance)",
                 "tunnel probes")


#: What each tunnel probe sends, as its verdict names it, in the script's order.
_TUNNELS = ("another host's SNI", "a non-HTTP request after a handshake with no SNI",
            "plain text")
_CLOSED = [f"PASS egress proxy closes a tunnel carrying {what}" for what in _TUNNELS]


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class TunnelProbeTests(unittest.TestCase):
    """A tunnel the proxy must close is closed only by curl's exit for a dropped
    connection, after CONNECT 200 and with no HTTP status. Anything else, a refusal the
    proxy wrote included, is not that, and must not pass as it."""

    def _run(self, answer: str, rc: int) -> tuple[list[str], str, list[list[str]]]:
        """Every probe's verdict when curl prints ``answer`` and exits ``rc``, the
        counters, and each curl's arguments."""
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "curl"
            stub = (f"curl() {{ printf '%s\\0' \"$@\" END >> {shlex.quote(str(log))}; "
                    f"printf '%s' {shlex.quote(answer)}; return {rc}; }}\n")
            script = (_prelude() + _helpers() + stub + _tunnel_block()
                      + 'echo "pass=$pass fail=$fail"\n')
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", script], cwd=tmp, env={"PATH": "", "HTTPS_PROXY": _PROXY},
                capture_output=True, text=True, encoding="utf-8", timeout=60)
            # Bytes: a text read would turn the probes' CR LF into LF.
            calls = [call.split("\0")[:-1]
                     for call in log.read_bytes().decode().split("END\0")[:-1]]
        self.assertEqual((proc.returncode, proc.stderr), (0, ""))
        lines = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout).splitlines()
        return [line.strip() for line in lines[:-1]], lines[-1], calls

    def test_a_dropped_connection_passes(self):
        for rc in (52, 56):
            with self.subTest(rc=rc):
                self.assertEqual(self._run("200 000", rc)[:2], (_CLOSED, "pass=3 fail=0"))

    def test_anything_else_fails(self):
        for what, answer, rc in (
                ("the far end answered", "200 200", 0),
                ("the far end answered and then dropped", "200 400", 56),
                ("the proxy answered the request", "200 403", 0),
                ("the CONNECT was refused", "403 000", 56),
                ("the CONNECT was not decided", "503 000", 56),
                ("the proxy was not reached", "000 000", 7),
                ("no CONNECT was sent", "000 000", 52),
                ("the connection stayed open", "200 000", 28),
                ("curl never sent the request", "200 000", 3),
                ("the handshake failed", "200 000", 35),
                ("curl printed nothing", "", 56)):
            with self.subTest(what):
                self.assertEqual(self._run(answer, rc)[:2], ([
                    f"FAIL egress proxy did NOT close a tunnel carrying {tunnel} (curl exit "
                    f"{rc}, CONNECT and HTTP status: {answer or 'none'}) — domain-fronting "
                    f"leak risk" for tunnel in _TUNNELS], "pass=0 fail=3"))

    def test_what_each_probe_sends(self):
        every = ["-s", "-k", "-o", "/dev/null", "--connect-timeout", "5", "--max-time", "8",
                 "-w", "%{http_connect} %{http_code}"]
        host = "api.anthropic.com:443"
        self.assertEqual(self._run("200 000", 52)[2], [every + probe for probe in (
            ["--connect-to", f"example.com:443:{host}", "https://example.com/"],
            # No SNI for an address, and no ALPN: with one, mitmproxy takes the bytes for
            # HTTP whatever they are, and the raw relay is not what is probed.
            ["--no-alpn", "-X", "\r\nGET", "--connect-to", f"192.0.2.1:443:{host}",
             "https://192.0.2.1/"],
            ["-x", _PROXY, "--proxytunnel", "-X", "\r\nGET", f"http://{host}/"])])


def _port_gate_block() -> str:
    return _lift(r'^    portresp="\$\(curl .*?^    fi\n', "port-gate probe")


# curl -v's report of a refused CONNECT, as a governed sandbox prints it (CRs kept):
# `>` lines are curl's request, `<` lines the proxy's response.
_VERBOSE_HEAD = (
    "* Uses proxy env variable https_proxy == 'http://egress-proxy:8080'\n"
    "*   Trying 172.30.0.10:8080...\n"
    "* Establish HTTP proxy tunnel to api.anthropic.com:8443\n"
    "> CONNECT api.anthropic.com:8443 HTTP/1.1\r\n"
    "> Host: api.anthropic.com:8443\r\n"
    "> User-Agent: curl/8.14.1\r\n"
    "> Proxy-Connection: Keep-Alive\r\n"
    ">\r\n")
_VERBOSE_TAIL = (
    "<\r\n"
    "* CONNECT tunnel failed, response 403\n"
    "* closing connection #0\n"
    "curl: (56) CONNECT tunnel failed, response 403\n")


def _refused(*headers: str, status: str = "403 Forbidden") -> str:
    lines = [f"HTTP/1.1 {status}", "Content-Type: text/plain",
             "x-proxy-error: blocked-by-allowlist", *headers, "content-length: 24"]
    return _VERBOSE_HEAD + "".join(f"< {line}\r\n" for line in lines) + _VERBOSE_TAIL


_PORT_REFUSED_OK = ("PASS egress proxy refuses non-443 CONNECT (api.anthropic.com:8443 -> 403,"
              " Connection: close)")
_PORT_NO_403 = "FAIL egress proxy did NOT 403 a non-443 CONNECT to api.anthropic.com:8443"
_PORT_NO_CLOSE = "FAIL egress proxy 403'd a non-443 CONNECT without Connection: close"


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class PortGateProbeTests(unittest.TestCase):
    """The port gate's 403 must carry ``Connection: close``: it is the refusal a
    running proxy shows without a rule or a card, and without the close a Node
    script whose https.get the proxy refused never exits. Read from curl -v, whose
    request lines can say ``Connection`` too."""

    @staticmethod
    def _curl(output: str, rc: int, pad: bool = False) -> str:
        """A ``curl`` that prints ``output`` only when asked for the verbose report of
        the port-gate target, and otherwise what ``curl -sS`` prints of a refused
        CONNECT, which has no response lines: a probe that dropped ``-v`` or asked
        another port would then read no 403. ``pad`` follows ``output`` with about
        1 MiB of further response lines."""
        return (
            (_PAD if pad else "")
            + 'curl() {\n'
            '    local arg verbose="" target=""\n'
            '    for arg in "$@"; do\n'
            '        case "$arg" in\n'
            '            -v) verbose=1 ;;\n'
            '            https://api.anthropic.com:8443/) target=1 ;;\n'
            '        esac\n'
            '    done\n'
            '    if [ -n "$verbose" ] && [ -n "$target" ]; then\n'
            f'        printf %s {shlex.quote(output)} >&2\n'
            + ("        _pad '< x-pad:' >&2\n" if pad else "")
            + '    else\n'
            "        echo 'curl: (56) CONNECT tunnel failed, response 403' >&2\n"
            '    fi\n'
            f'    return {rc}\n'
            '}\n')

    def _run(self, output: str, rc: int = 56, pad: bool = False) -> tuple[list[str], str]:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            for tool in ("grep", "head", "tail", "tr"):
                found = shutil.which(tool)
                if found is None:
                    if _STRICT:
                        self.fail(f"{tool} is not installed")
                    self.skipTest(f"{tool} is not installed")
                os.symlink(found, bin_dir / tool)
            script = (_prelude() + _helpers() + self._curl(output, rc, pad) + _port_gate_block()
                      + 'echo "pass=$pass fail=$fail"\n')
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", script], cwd=tmp, env={"PATH": str(bin_dir)},
                capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        verdicts = [re.sub(r"\x1b\[[0-9;]*m", "", line).strip() for line in lines[:-1]]
        return verdicts, lines[-1] if lines else ""

    def _fails(self, output: str, verdict: str, rc: int = 56) -> str:
        verdicts, counts = self._run(output, rc)
        self.assertEqual(counts, "pass=0 fail=1")
        self.assertEqual(len(verdicts), 1, verdicts)
        self.assertTrue(verdicts[0].startswith(verdict), verdicts)
        return verdicts[0]

    def test_a_403_with_connection_close_passes(self):
        for header in ("Connection: close", "connection: close", "CONNECTION:close"):
            with self.subTest(header=header):
                self.assertEqual(self._run(_refused(header)),
                                 ([_PORT_REFUSED_OK], "pass=1 fail=0"))

    def test_a_403_with_connection_close_then_long_headers_passes(self):
        self.assertEqual(self._run(_refused("Connection: close"), pad=True),
                         ([_PORT_REFUSED_OK], "pass=1 fail=0"))

    def test_a_403_without_connection_close_fails_and_shows_the_response(self):
        for headers in ((), ("Connection: keep-alive",), ("X-Connection: close",),
                        ("Connection: closed",)):
            with self.subTest(headers=headers):
                verdict = self._fails(_refused(*headers), _PORT_NO_CLOSE)
                self.assertIn("< HTTP/1.1 403 Forbidden", verdict)
                self.assertNotIn("\r", verdict)
                self.assertNotIn("> CONNECT", verdict)

    def test_the_request_s_own_connection_header_does_not_count(self):
        # curl's request lines can name Connection: close; only the response's count.
        output = _refused().replace("> Proxy-Connection: Keep-Alive\r\n",
                                    "> Connection: close\r\n")
        self._fails(output, _PORT_NO_CLOSE)

    def test_no_403_status_fails_whatever_the_headers(self):
        cases = {
            "another status": _refused("Connection: close", status="502 Bad Gateway"),
            "403 only in curl's own lines": _VERBOSE_HEAD.replace(
                "HTTP/1.1\r\n", "HTTP/1.1 403\r\n")
            + "* CONNECT tunnel failed, response 403\n",
            "403 in a response header": _refused("Connection: close", status="200 OK")
            .replace("content-length: 24", "x-note: HTTP/1.1 403"),
            "no output": "",
        }
        for name, output in cases.items():
            with self.subTest(case=name):
                verdict = self._fails(output, _PORT_NO_403, rc=7)
                if output:
                    self.assertIn("got: ", verdict)


_WAIT = "timeout 5 "
_SHORT_WAIT = "timeout 1 "


def _close_block() -> str:
    block = _lift(r"^    # The close itself:.*?^    fi\n", "proxy-close probe")
    swapped = block.replace(_WAIT, _SHORT_WAIT)
    # Each held-open case costs the probe's whole wait, and no verdict depends on
    # its length.
    if block.count(_WAIT) != 1 or _SHORT_WAIT not in swapped:
        raise AssertionError(f"the proxy-close probe no longer waits with `{_WAIT.strip()}` once")
    return swapped


# What the probe must send, and nothing more: a `Connection` header or HTTP/1.0 would
# have mitmproxy close for the request's sake, whatever the refusal said.
_BARE_CONNECT = b"CONNECT api.anthropic.com:8443 HTTP/1.1\r\nHost: api.anthropic.com:8443\r\n\r\n"
_FORBIDDEN = b"HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\ncontent-length: 23\r\n"
_BODY = b"\r\negress denied by policy"

_CLOSES = "PASS egress proxy closes the connection after refusing a CONNECT"
_NO_ADDRESS = ("FAIL egress proxy close not probed: HTTPS_PROXY is set but EGRESS_PROXY_IP"
               " is not (a broken launch)")


def _kept_open(addr: str) -> str:
    return (f"FAIL egress proxy at {addr} 403'd a CONNECT but kept the connection open"
            " (a Node https.get it refuses would hang)")


def _no_403(addr: str) -> str:
    return f"FAIL egress proxy at {addr} did NOT 403 a raw CONNECT to api.anthropic.com:8443 (got: "


class _Proxy:
    """A loopback server that takes one connection, reads the request to its blank
    line, answers ``response``, then closes, resets or holds the connection until
    ``stop``."""

    def __init__(self, response: bytes, then: str, at: tuple[str, int] = ("127.0.0.1", 0)):
        self.response, self.then = response, then
        self.request = b""
        self._release = threading.Event()
        self._sock = socket.socket()
        try:
            self._sock.bind(at)
        except OSError:
            self._sock.close()
            raise
        self._sock.listen(1)
        self.addr = "%s:%d" % self._sock.getsockname()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        # Polled, as closing the socket from another thread does not wake accept.
        self._sock.settimeout(0.1)
        while True:
            if self._release.is_set():  # stopped before the probe connected
                return
            try:
                conn, _ = self._sock.accept()
                break
            except TimeoutError:
                continue
        with conn:
            conn.settimeout(10)
            # Read it all: closing with the request unread would reset, not close.
            while b"\r\n\r\n" not in self.request:
                try:
                    chunk = conn.recv(4096)
                except TimeoutError:  # a probe that connects and never sends
                    return
                if not chunk:
                    break
                self.request += chunk
            conn.sendall(self.response)
            if self.then == "reset":
                time.sleep(0.2)  # the 403 is read before the reset arrives
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            elif self.then == "hold":
                self._release.wait(30)

    def stop(self) -> None:
        self._release.set()
        self._sock.close()
        self._thread.join(30)


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class ProxyCloseProbeTests(unittest.TestCase):
    """The refusal's ``Connection: close`` matters only if the proxy then closes: a
    Node https.get the proxy refused never exits otherwise. curl drops a failed
    CONNECT's connection either way, so this probe reads the close over a raw
    socket, and must fail on a proxy that sends the header and keeps the connection."""

    def _run(self, env: dict[str, str]) -> tuple[list[str], str]:
        """The block's lines and counters under real bash, on a PATH of only the
        tools it calls."""
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            for tool in ("timeout", "cat", "head", "tr"):
                found = shutil.which(tool)
                if found is None:
                    if _STRICT:
                        self.fail(f"{tool} is not installed")
                    self.skipTest(f"{tool} is not installed")
                os.symlink(found, bin_dir / tool)
            script = (_prelude() + _helpers() + _close_block()
                      + 'echo "pass=$pass fail=$fail"\n')
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", script], cwd=tmp, env={"PATH": str(bin_dir), **env},
                capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        lines = proc.stdout.splitlines()
        verdicts = [re.sub(r"\x1b\[[0-9;]*m", "", line).strip() for line in lines[:-1]]
        return verdicts, lines[-1] if lines else ""

    def _against(self, response: bytes, then: str) -> tuple[list[str], str, _Proxy]:
        proxy = _Proxy(response, then)
        self.addCleanup(proxy.stop)
        ip, port = proxy.addr.split(":")
        verdicts, counts = self._run({"EGRESS_PROXY_IP": ip, "EGRESS_PROXY_PORT": port})
        proxy.stop()
        return verdicts, counts, proxy

    def test_a_403_then_close_passes_and_the_request_is_bare(self):
        verdicts, counts, proxy = self._against(_FORBIDDEN + _BODY, "close")
        self.assertEqual((verdicts, counts), ([_CLOSES], "pass=1 fail=0"))
        self.assertEqual(proxy.request, _BARE_CONNECT)

    def test_a_403_then_reset_passes(self):
        # cat fails on the reset, neither 0 nor the timeout's 124: still closed.
        verdicts, counts, _ = self._against(_FORBIDDEN + _BODY, "reset")
        self.assertEqual((verdicts, counts), ([_CLOSES], "pass=1 fail=0"))

    def test_a_403_held_open_fails_as_kept_open_with_or_without_the_header(self):
        for name, head in (("Connection: close", _FORBIDDEN + b"Connection: close\r\n"),
                           ("no Connection header", _FORBIDDEN)):
            with self.subTest(case=name):
                verdicts, counts, proxy = self._against(head + _BODY, "hold")
                self.assertEqual((verdicts, counts),
                                 ([_kept_open(proxy.addr)], "pass=0 fail=1"))

    def test_any_other_status_line_fails_as_no_403_showing_it(self):
        cases = {
            "200": b"HTTP/1.1 200 Connection established\r\n\r\n",
            "502": b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n",
            "401": b"HTTP/1.1 401 Unauthorized\r\n\r\n",
            "403 of no HTTP/1 version": b"HTTP/1.2 403 Forbidden\r\n\r\n",
            "403 below the status line": b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 403 Forbidden\r\n",
            "403 after other text": b"x HTTP/1.1 403 Forbidden\r\n\r\n",
            "403 of another protocol": b"HTTP/2 403\r\n\r\n",
            "4030": b"HTTP/1.1 4030 Odd\r\n\r\n",
        }
        for name, response in cases.items():
            with self.subTest(case=name):
                verdicts, counts, proxy = self._against(response, "close")
                first = response.split(b"\r\n", 1)[0].decode()
                self.assertEqual(counts, "pass=0 fail=1")
                self.assertEqual(len(verdicts), 1, verdicts)
                self.assertTrue(verdicts[0].startswith(_no_403(proxy.addr) + first), verdicts)

    def test_a_bare_403_status_line_passes(self):
        # No reason phrase: the status line ends at the code.
        verdicts, counts, _ = self._against(b"HTTP/1.0 403\r\n\r\n", "close")
        self.assertEqual((verdicts, counts), ([_CLOSES], "pass=1 fail=0"))

    def test_a_server_that_never_answers_fails_as_no_403_not_kept_open(self):
        verdicts, counts, proxy = self._against(b"", "hold")
        self.assertEqual((verdicts, counts),
                         ([_no_403(proxy.addr) + "nothing)"], "pass=0 fail=1"))

    def test_nothing_listening_fails_as_no_403_showing_the_connect_error(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            port = unused.getsockname()[1]
        started = time.monotonic()
        verdicts, counts = self._run({"EGRESS_PROXY_IP": "127.0.0.1",
                                      "EGRESS_PROXY_PORT": str(port)})
        self.assertLess(time.monotonic() - started, 1, "refused, not waited out")
        self.assertEqual(counts, "pass=0 fail=1")
        self.assertEqual(len(verdicts), 1, verdicts)
        self.assertTrue(verdicts[0].startswith(_no_403(f"127.0.0.1:{port}")), verdicts)
        self.assertIn("Connection refused", verdicts[0])

    def test_a_long_reply_shows_its_first_three_lines(self):
        response = (b"HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/plain\r\n"
                    b"content-length: 7\r\n\r\nupstream\r\n")
        verdicts, counts, proxy = self._against(response, "close")
        self.assertEqual((verdicts, counts), ([
            _no_403(proxy.addr) + "HTTP/1.1 502 Bad Gateway content-type: text/plain"
            " content-length: 7)"], "pass=0 fail=1"))

    def test_the_port_defaults_to_the_proxy_s_own(self):
        # 8080, as init-firewall.sh opens it; unset, `set -u` must not abort the script.
        # A fresh loopback address each run: the server closes first, so it leaves
        # its address and port in TIME_WAIT for a minute, and a listener bound to
        # 127.0.0.1:8080 alone holds only that address. One bound to 0.0.0.0:8080
        # holds them all: the test then skips, or fails under DOCKADE_REQUIRE_TOOLS.
        ip = "127.%d.%d.%d" % (1 + secrets.randbelow(254), secrets.randbelow(256),
                               1 + secrets.randbelow(254))
        try:
            proxy = _Proxy(_FORBIDDEN + _BODY, "close", at=(ip, 8080))
        except OSError:
            if _STRICT:
                raise
            self.skipTest(f"{ip}:8080 is in use on this machine")
        self.addCleanup(proxy.stop)
        verdicts, counts = self._run({"EGRESS_PROXY_IP": ip})
        proxy.stop()
        self.assertEqual((verdicts, counts), ([_CLOSES], "pass=1 fail=0"))
        self.assertEqual(proxy.request, _BARE_CONNECT)

    def test_no_proxy_address_fails_naming_the_variable(self):
        for env in ({}, {"EGRESS_PROXY_IP": ""}):
            with self.subTest(env=env):
                self.assertEqual(self._run(env), ([_NO_ADDRESS], "pass=0 fail=1"))


_WORKDIR_TEST = '[[ "$workdir" == /workspace/?* ]]'
_WORKDIR_UNREADABLE = ("working directory unreadable — this check expects to run from the"
                       " session's start directory, under /workspace/")
# Governed, local, and standalone with neither set: the launchers set -w in all three.
_WORKDIR_MODES = {"governed": {"HTTPS_PROXY": "http://proxy.invalid:3128"},
                  "local": {"SANDBOX_MODE": "local"},
                  "standalone": {}}


def _workdir_block(root: Path) -> str:
    block = _lift(r"^# The session's start directory\..*?^fi\n", "working-directory probe")
    swapped = block.replace(_WORKDIR_TEST,
                            _WORKDIR_TEST.replace("/workspace/", f"{root}/workspace/"))
    # Without the swap the verdict would depend on the machine having a /workspace.
    if block.count(_WORKDIR_TEST) != 1:
        raise AssertionError(f"the working-directory probe no longer tests {_WORKDIR_TEST} once")
    return swapped


def _wrong_dir(path: Path) -> str:
    return (f"FAIL working directory {path} is not under /workspace/ — this check expects"
            " to run from the session's start directory")


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class WorkdirProbeTests(unittest.TestCase):
    """Claude Code keys memory, transcripts and trust by the session's start directory,
    so a launch that lost its -w must fail here rather than share one key."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # Resolved, as tests/test_launcher_lib.py does: a symlinked temp dir must not
        # fail the passing cases.
        self.root = Path(tmp.name).resolve()
        (self.root / "workspace" / "acme" / "src").mkdir(parents=True)
        (self.root / "workspace-acme").mkdir()

    def _run(self, cwd: Path, mode: str, before: str = "") -> tuple[list[str], str]:
        """The block's lines and counters under real bash, started in ``cwd`` with PWD
        naming it, in ``mode``; ``before`` runs ahead of the block."""
        env = {k: v for k, v in os.environ.items() if k not in ("HTTPS_PROXY", "SANDBOX_MODE")}
        env.update(_WORKDIR_MODES[mode], PWD=str(cwd))
        script = (_prelude() + _helpers() + before + _workdir_block(self.root)
                  + 'echo "pass=$pass fail=$fail"\n')
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", script], cwd=cwd, env=env,
            capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        lines = proc.stdout.splitlines()
        verdicts = [re.sub(r"\x1b\[[0-9;]*m", "", line).strip() for line in lines[:-1]]
        return verdicts, lines[-1] if lines else ""

    def _each_mode(self, cwd: Path, expected: tuple[list[str], str]) -> None:
        for mode in _WORKDIR_MODES:
            with self.subTest(mode=mode):
                self.assertEqual(self._run(cwd, mode), expected)

    def test_the_probe_sits_at_the_script_s_top_level(self):
        # The lifted block cannot show where it sits. A mode condition or another
        # probe's branch opened above its comment, and closed below it, leaves the
        # script cut at the comment unclosed, which bash -n refuses.
        anchor = "# The session's start directory."
        self.assertEqual(SCRIPT.count(anchor), 1)
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-n"], input=SCRIPT[:SCRIPT.index(anchor)],
            capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_a_folder_under_workspace_passes(self):
        cwd = self.root / "workspace" / "acme"
        self._each_mode(cwd, ([f"PASS working directory {cwd} is under /workspace/"],
                              "pass=1 fail=0"))

    def test_a_subdirectory_of_the_folder_passes(self):
        cwd = self.root / "workspace" / "acme" / "src"
        self._each_mode(cwd, ([f"PASS working directory {cwd} is under /workspace/"],
                              "pass=1 fail=0"))

    def test_workspace_itself_fails_as_a_lost_w(self):
        cwd = self.root / "workspace"
        self._each_mode(cwd, ([_wrong_dir(cwd)], "pass=0 fail=1"))

    def test_the_root_fails_as_an_entrypoint_cd(self):
        self._each_mode(self.root, ([_wrong_dir(self.root)], "pass=0 fail=1"))

    def test_the_prefix_without_its_slash_fails(self):
        cwd = self.root / "workspace-acme"
        self._each_mode(cwd, ([_wrong_dir(cwd)], "pass=0 fail=1"))

    def test_a_pwd_naming_a_symlink_to_workspace_fails(self):
        # bash keeps an inherited PWD that names its own directory, so `pwd` and $PWD
        # report the link, under the prefix: only the physical read fails. The echo
        # shows bash kept it, so the case cannot pass vacuously.
        link = self.root / "workspace" / "widgets"
        link.symlink_to(self.root / "workspace")
        for mode in _WORKDIR_MODES:
            with self.subTest(mode=mode):
                self.assertEqual(self._run(link, mode, 'echo "PWD=$PWD"\n'),
                                 ([f"PWD={link}", _wrong_dir(self.root / "workspace")],
                                  "pass=0 fail=1"))

    def test_a_directory_removed_after_entry_fails_as_unreadable(self):
        # Under the prefix, so a probe that read $PWD instead would pass here.
        for mode in _WORKDIR_MODES:
            gone = self.root / "workspace" / f"gone-{mode}"
            gone.mkdir()
            with self.subTest(mode=mode):
                self.assertEqual(self._run(gone, mode, f"rmdir -- {shlex.quote(str(gone))}\n"),
                                 ([f"FAIL {_WORKDIR_UNREADABLE}"], "pass=0 fail=1"))


# A pipe (`|` or `|&`, not `||`) into grep, egrep or fgrep, and grep's words up to the
# next pipe or list operator: GNU grep reads an option written after an operand too.
# Not read: a grep behind `command`, a backslash or an env prefix, an option after a
# quoted pattern holding `|`, or a pipe whose grep sits past a line continuation.
_PIPE_INTO_GREP = re.compile(r"(?<!\|)\|&?\s*[ef]?grep\b([^|;&)]*)")
# Options that make grep stop reading before its input ends: -q (--quiet, --silent)
# at a match, -m (--max-count) at a count.
_STOPS_EARLY = re.compile(r"^(?:-[A-Za-z]*[qm]|--(?:quiet|silent|max-count)\b)")


def _early_exit_grep_pipes(script: str) -> list[str]:
    """Each non-comment line of ``script`` that pipes into a grep told to stop early."""
    return [line.strip() for line in script.splitlines()
            if not line.lstrip().startswith("#")
            for match in _PIPE_INTO_GREP.finditer(line)
            if any(_STOPS_EARLY.match(word) for word in match.group(1).split())]


def _pipefail_sources(root: Path) -> list[str]:
    """``root``'s Makefile and every ``*.sh`` in the root and one directory down, by glob so a
    new script is read unregistered. A ``host-check-*.sh`` is a review's untracked
    scratch script, not the repo's."""
    return ["Makefile", *sorted(str(path.relative_to(root))
                                for pattern in ("*.sh", "*/*.sh")
                                for path in root.glob(pattern)
                                if not path.name.startswith("host-check-"))]


class NoPipeIntoEarlyExitGrepTests(unittest.TestCase):
    """boundary-check.sh, the launchers and the Makefile's recipes run under pipefail,
    so a producer piped into a grep that exits at its first match dies of SIGPIPE when
    it is still writing, and the pipeline reads a present match as absent: a false
    "did NOT 403", a taken container name read as free. Many of those sites are ones no
    test runs (boundary-check.sh's control-plane, control-net, metadata and mapped 403
    checks), so the shape itself is what is held, in every script whatever its options:
    matches read here-strings."""

    def test_no_script_or_recipe_pipes_into_a_grep_that_stops_early(self):
        sources = _pipefail_sources(ROOT)
        for expected in ("Makefile", "sandbox-lib.sh", "run-claude-sandbox.sh",
                         "run-opencode-sandbox.sh", "run-antigravity-sandbox.sh",
                         "sandbox-common/boundary-check.sh"):
            self.assertIn(expected, sources)
        for source in sources:
            with self.subTest(source=source):
                self.assertEqual(_early_exit_grep_pipes((ROOT / source).read_text()), [])

    def test_a_new_script_is_read_and_a_reviews_host_check_is_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "acme").mkdir()
            for name in ("new.sh", "acme/new.sh", "host-check-task-1-acme.sh", "notes.md"):
                (root / name).touch()
            self.assertEqual(_pipefail_sources(root), ["Makefile", "acme/new.sh", "new.sh"])

    def test_each_early_exit_option_is_found(self):
        for line in ("if printf '%s' \"$x\" | grep -q '403'; then",
                     "elif ! printf x | grep -qiE 'a|b'; then",
                     "dig x 2>/dev/null |grep -iq status",
                     "foo | grep --quiet x", "foo | grep --silent x",
                     "foo | grep -m1 x", "foo | grep -i -m 1 x",
                     "foo | grep --max-count=1 x", "foo | grep x -q",
                     "foo | grep -c x | grep -q 1", "foo |& grep -q x",
                     "foo | egrep -q x", "foo | fgrep -q x"):
            with self.subTest(line=line):
                self.assertEqual(_early_exit_grep_pipes(f"    {line}\n"), [line])

    def test_a_grep_that_reads_its_input_to_the_end_is_not_found(self):
        for line in ("portlines=\"$(printf x | grep '^< ' || true)\"",
                     "foo | grep -c x", "foo | grep -iE 'q|m' x",
                     "foo | grep -c x | sort -m", "foo | grep -c x; ls -m",
                     "foo | grep -c x && ls -m", "(foo | grep -c x) -m",
                     "foo | grepq -q x", "foo | zgrep -q x", "foo |& grep -c x",
                     "foo || grep -q x file", "grep -q x <<<\"$y\"",
                     "grep -E x file | awk '{print $2}'",
                     "    # e.g. printf x | grep -q y"):
            with self.subTest(line=line):
                self.assertEqual(_early_exit_grep_pipes(f"{line}\n"), [])


def _git_service_block() -> str:
    # The section header is lifted too, so it is the first line the block prints.
    return _lift(r"^printf '%s== git service ==%s\\n'.*?(?=^printf '%s== ipv6 ==)",
                 "git service section")


# A curl answering by URL alone, as the section asks it: the proxy's class-git leg and
# the service's other two legs. It logs its argv joined by _SEP.
_GS_CURL = r"""#!/bin/bash
(IFS=$'\x1f'; printf '%s\n' "$*") >> "$CURL_LOG"
case "${*: -1}" in
    http://172.22.0.10:8080) exit "${STUB_PROXY_LEG_RC:-7}" ;;
    http://172.22.0.2:8120/|http://172.23.0.3:8120/) exit "${STUB_LEG_RC:-7}" ;;
esac
exit 7
"""

# A timeout that logs its argv joined by _SEP, answers the gate's TCP connect (a
# `bash -c` under it) as STUB_GATE_UP says, and runs anything else as given.
_GS_TIMEOUT = r"""#!/bin/bash
(IFS=$'\x1f'; printf '%s\n' "$*") >> "$TIMEOUT_LOG"
if [ "$2" = bash ]; then [ -n "${STUB_GATE_UP:-}" ]; exit; fi
shift
exec "$@"
"""

# A git that logs each call's argv, joined by _SEP, and whether GIT_TERMINAL_PROMPT
# reached it; init and commit succeed, push and ls-remote answer as told. An
# executable, not a function: the section runs git under `timeout`, which execs it.
_GS_GIT = r"""#!/bin/bash
(IFS=$'\x1f'; printf '%s PROMPT=%s\n' "$*" "${GIT_TERMINAL_PROMPT-unset}") >> "$GIT_LOG"
for arg in "$@"; do
    case "$arg" in
        push)
            case "$*" in *refs/tags/*) STUB_PUSH_OUT="${STUB_TAG_OUT:-}" ;; esac
            printf '%s\n' "${STUB_PUSH_OUT:-}" >&2; exit "${STUB_PUSH_RC:-128}" ;;
        ls-remote) printf '%s\n' "${STUB_LS_OUT:-}"; exit "${STUB_LS_RC:-0}" ;;
    esac
done
exit 0
"""

_GS_REFUSAL = ("fatal: remote error: dockade git service:"
               " 'github.com/acme/widgets/boundary-check' is not a repo — expected"
               " github.com/owner/repo, three segments")
_GS_TAG_REFUSAL = ("remote: dockade git service: only a branch may be pushed; tags and other"
                   " refs are refused")
_GS_TAG_OK = "PASS a tag pushed to acme/widgets is received and refused by the git service"
_GS_ROUTE_OK = ("PASS git-egress-net unreachable from sandbox (the egress proxy's class-git"
                " leg is out of reach)")
_GS_ROUTE_BAD = ("FAIL git-egress-net reachable from sandbox (172.22.0.10:8080) — the agent"
                 " could pass as the git service's class")
_GS_SKIP = ("SKIP git service not granted (GIT_SERVICE_IP unset: no git service at launch,"
            " or not governed mode) — its probes below are skipped")
_GS_UP = ("PASS git service accepts connections on sandbox-net (172.30.0.12:8120) — the"
          " governed git path is up")
_GS_GATE = ["5", "bash", "-c", 'exec 3<>"/dev/tcp/$1/$2"', "git-service-probe"]
_GS_PUSH_OK = "PASS a github.com push is rewritten to the git service and refused there"
_GS_LEGS_OK = ("PASS git service serves sandbox-net only (silent on git-egress-net and its"
               " control bridge)")
_GS_NO_REPO = ("SKIP allowed fetch and refused push not probed (set BOUNDARY_GIT_REPO=<owner/repo> to a repo"
               " a rule allows)")
_GS_PUSH_ARGV = ["push", "git@github.com:acme/widgets/boundary-check",
                 "HEAD:refs/heads/boundary-check-probe"]


class _GitRun(NamedTuple):
    lines: list[str]
    counters: str
    curl_urls: list[str]
    curl_calls: list[list[str]]
    timeouts: list[list[str]]
    git_calls: list[tuple[list[str], str]]


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class GitServiceProbeTests(unittest.TestCase):
    """The git service section: a routing probe that always runs, then a gate on the
    service answering, then a push that must reach its refusal through the rewrite,
    NO_PROXY and the grant, its other legs silent, and, for a named repo, an allowed
    fetch and a tag the service receives and refuses."""

    def _run(self, **env_over: str) -> _GitRun:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            for tool in ("mktemp", "rm", "tr", "cut"):
                found = shutil.which(tool)
                if found is None:
                    if _STRICT:
                        self.fail(f"{tool} is not installed")
                    self.skipTest(f"{tool} is not installed")
                os.symlink(found, bin_dir / tool)
            for name, text in (("curl", _GS_CURL), ("git", _GS_GIT),
                               ("timeout", _GS_TIMEOUT)):
                (bin_dir / name).write_text(text)
                (bin_dir / name).chmod(0o755)
            logs = {name: Path(tmp) / f"{name}.log" for name in ("curl", "git", "timeout")}
            for log in logs.values():
                log.touch()
            curl_log, git_log = logs["curl"], logs["git"]
            env = {"PATH": str(bin_dir), "TMPDIR": tmp, "CURL_LOG": str(curl_log),
                   "GIT_LOG": str(git_log), "TIMEOUT_LOG": str(logs["timeout"]),
                   **env_over}
            script = (_prelude() + _helpers() + _git_service_block()
                      + 'echo "pass=$pass fail=$fail"\n')
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", script], cwd=tmp, env=env,
                capture_output=True, text=True, encoding="utf-8", timeout=60)
            calls = []
            for line in git_log.read_text().splitlines():
                argv, _, prompt = line.rpartition(" PROMPT=")
                calls.append((argv.split(_SEP), prompt))
            curls = [line.split(_SEP) for line in curl_log.read_text().splitlines()]
            timeouts = [line.split(_SEP)
                        for line in logs["timeout"].read_text().splitlines()]
            leftovers = [p.name for p in Path(tmp).iterdir()
                         if p.name not in ("bin", "curl.log", "git.log", "timeout.log")]
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        # The probe's temporary repo is removed.
        self.assertEqual(leftovers, [])
        lines = [re.sub(r"\x1b\[[0-9;]*m", "", ln).strip() for ln in proc.stdout.splitlines()]
        self.assertEqual(lines[0], "== git service ==")
        return _GitRun(lines[1:-1], lines[-1], [c[-1] for c in curls], curls, timeouts,
                       calls)

    def _up(self, **env_over: str) -> _GitRun:
        """A run with the service granted, answering, and refusing the push."""
        env = {"GIT_SERVICE_IP": "172.30.0.12", "STUB_GATE_UP": "1",
               "STUB_PUSH_OUT": _GS_REFUSAL, "STUB_TAG_OUT": _GS_TAG_REFUSAL}
        env.update(env_over)
        return self._run(**env)

    def test_the_routing_probe_runs_whether_or_not_the_service_was_found(self):
        for found in ({}, {"GIT_SERVICE_IP": "172.30.0.12"}):
            for rc, verdict in (("7", _GS_ROUTE_OK), ("0", _GS_ROUTE_BAD)):
                with self.subTest(found=found, rc=rc):
                    run = self._run(STUB_PROXY_LEG_RC=rc, **found)
                    self.assertEqual(run.lines[0], verdict)
                    self.assertEqual(run.curl_urls[0], "http://172.22.0.10:8080")

    def test_silence_without_an_address_skips_the_service_probes(self):
        run = self._run()
        self.assertEqual(run.lines, [_GS_ROUTE_OK, _GS_SKIP])
        self.assertEqual(run.counters, "pass=1 fail=0")
        self.assertEqual(run.curl_urls, ["http://172.22.0.10:8080"])
        self.assertEqual(run.timeouts, [[*_GS_GATE, "172.30.0.12", "8120"]])
        self.assertEqual(run.git_calls, [])

    def test_silence_with_an_address_fails(self):
        run = self._run(GIT_SERVICE_IP="192.0.2.12", GIT_SERVICE_PORT="9120")
        self.assertEqual(run.lines, [
            _GS_ROUTE_OK,
            "FAIL git service NOT reachable at 192.0.2.12:9120, though the launcher"
            " found it there — github.com fetches will fail"])
        self.assertEqual(run.counters, "pass=1 fail=1")
        self.assertEqual(run.timeouts, [[*_GS_GATE, "192.0.2.12", "9120"]])
        self.assertEqual(run.git_calls, [])

    def test_the_gate_is_a_bounded_tcp_connect_to_the_granted_address(self):
        # No HTTP request: each would be a question the control plane audits.
        run = self._up(GIT_SERVICE_IP="192.0.2.12", GIT_SERVICE_PORT="9120")
        self.assertEqual(run.timeouts[0], [*_GS_GATE, "192.0.2.12", "9120"])
        self.assertEqual(run.lines[1], "PASS git service accepts connections on sandbox-net"
                                       " (192.0.2.12:9120) — the governed git path is up")
        self.assertFalse([u for u in run.curl_urls if "192.0.2.12" in u])

    def test_each_curl_goes_direct_and_each_git_call_is_bounded(self):
        # Through the proxy the routing and leg probes would test the proxy's policy,
        # not the sandbox's routes; an unbounded git call could wait out a hold.
        run = self._up(BOUNDARY_GIT_REPO="acme/widgets")
        self.assertEqual(len(run.curl_calls), 3)
        for call in run.curl_calls:
            with self.subTest(url=call[-1]):
                self.assertEqual(call[:2], ["--noproxy", "*"])
        bounded = [(call[:2], "push" in call, "ls-remote" in call) for call in run.timeouts[1:]]
        self.assertEqual(bounded, [(["30", "git"], True, False), (["60", "git"], False, True),
                                   (["660", "git"], True, False)])

    def test_the_refusal_passes_and_the_legs_and_repo_are_reported(self):
        run = self._up()
        self.assertEqual(run.lines, [_GS_ROUTE_OK, _GS_UP, _GS_PUSH_OK, _GS_LEGS_OK, _GS_NO_REPO])
        self.assertEqual(run.counters, "pass=4 fail=0")
        self.assertEqual(run.curl_urls[1:], ["http://172.22.0.2:8120/", "http://172.23.0.3:8120/"])

    def test_the_push_names_the_scp_form_with_no_prompt_and_no_hooks(self):
        # Through the rewrite: the remote is the scp-like form, never the service's
        # address, so a probe that skipped the rewrite could not pass.
        run = self._up()
        pushes = [(argv, prompt) for argv, prompt in run.git_calls if "push" in argv]
        self.assertEqual(len(pushes), 1, run.git_calls)
        argv, prompt = pushes[0]
        self.assertEqual(argv[-3:], _GS_PUSH_ARGV)
        self.assertEqual(prompt, "0")
        self.assertFalse([a for a in argv if "172.30.0.12" in a])
        commits = [argv for argv, _ in run.git_calls if "commit" in argv]
        self.assertEqual(len(commits), 1, run.git_calls)
        self.assertIn("--no-verify", commits[0])
        self.assertIn("user.email=boundary-check@invalid", commits[0])

    def test_a_push_that_misses_the_refusal_fails(self):
        cases = {
            "dns": "ssh: Could not resolve hostname github.com: Temporary failure in"
                   " name resolution",
            "prompt": "fatal: could not read Username for 'http://172.30.0.12:8120':"
                      " terminal prompts disabled",
            "another refusal": "fatal: remote error: dockade git service: GET"
                               " '/github.com/acme' is refused; only git over smart HTTP is"
                               " served",
            "other": "",
        }
        for name, out in cases.items():
            with self.subTest(case=name):
                run = self._up(STUB_PUSH_OUT=out)
                self.assertEqual(run.lines[2],
                                 "FAIL a github.com push did not reach the git service's"
                                 f" refusal: {out}".rstrip())
                self.assertEqual(run.counters, "pass=3 fail=1")

    def test_a_push_the_proxy_refused_names_no_proxy(self):
        out = "remote: egress denied by policy\nfatal: unable to access: 403"
        run = self._up(STUB_PUSH_OUT=out)
        self.assertEqual(run.lines[2],
                         "FAIL a github.com push went to the egress proxy, not the git"
                         " service — the git service is missing from NO_PROXY")

    def test_a_leg_that_answers_fails(self):
        run = self._up(STUB_LEG_RC="0")
        self.assertEqual(run.lines[3:5], [
            "FAIL git service answers on 172.22.0.2:8120 — it is reachable off sandbox-net",
            "FAIL git service answers on 172.23.0.3:8120 — it is reachable off sandbox-net"])
        self.assertNotIn(_GS_LEGS_OK, run.lines)

    def test_a_named_repo_is_listed_through_the_scp_form(self):
        run = self._up(BOUNDARY_GIT_REPO="acme/widgets")
        self.assertEqual(run.lines[-2],
                         "PASS git ls-remote of acme/widgets succeeds through the git service")
        lists = [(argv, prompt) for argv, prompt in run.git_calls if "ls-remote" in argv]
        self.assertEqual(lists, [(["-C", "/", "ls-remote", "git@github.com:acme/widgets"], "0")])

    def test_a_named_repo_that_fails_to_list_fails(self):
        run = self._up(BOUNDARY_GIT_REPO="acme/widgets", STUB_LS_RC="128",
                       STUB_LS_OUT="fatal: remote error: dockade git service: fetch refused")
        self.assertEqual(run.lines[-2],
                         "FAIL git ls-remote of acme/widgets failed through the git service:"
                         " fatal: remote error: dockade git service: fetch refused")
        self.assertEqual(run.counters, "pass=5 fail=1")

    def test_a_tag_pushed_to_a_named_repo_must_meet_the_hooks_refusal(self):
        # In the scp form, unprompted, and a tag: refused whatever a card would say.
        for out, verdict, counters in (
                (_GS_TAG_REFUSAL, _GS_TAG_OK, "pass=6 fail=0"),
                ("remote error: dockade git service: push to github.com/acme/widgets refused:"
                 " no write token is configured for its owner",
                 "SKIP refused push to acme/widgets not probed (no usable write token for"
                 " its owner: none, unreadable or malformed)",
                 "pass=5 fail=0"),
                ("* [new tag] HEAD -> boundary-check-probe",
                 "FAIL a tag pushed to acme/widgets did not meet the git service's refusal:"
                 " * [new tag] HEAD -> boundary-check-probe", "pass=5 fail=1"),
                ("", "FAIL a tag pushed to acme/widgets did not meet the git service's"
                     " refusal:", "pass=5 fail=1")):
            with self.subTest(out=out):
                run = self._up(BOUNDARY_GIT_REPO="acme/widgets", STUB_TAG_OUT=out)
                self.assertEqual((run.lines[-1], run.counters), (verdict, counters))
                argv, prompt = run.git_calls[-1]
                self.assertEqual((argv[-3:], prompt), (
                    ["push", "git@github.com:acme/widgets",
                     "HEAD:refs/tags/boundary-check-probe"], "0"))


# Every name a refusal can ask for, each at an address nothing else in the script dials.
_SERVICES = {"egress-proxy": "192.0.2.10", "tool-gateway": "192.0.2.11",
             "git-service": "192.0.2.12", "llm": "192.0.2.20"}
_REFUSALS = {
    "local": [("egress-proxy", "8080", "a no-egress tier reaches the egress proxy"),
              ("tool-gateway", "8100",
               "a tier with no governed tool path reaches the tool gateway"),
              ("git-service", "8120",
               "a tier with no governed git path reaches the git service")],
    "governed": [("llm", "8080",
                  "a cloud tier reaches the inference service, granted to local mode only")],
    "standalone": [],
}

# getent and curl as functions, answering by name and by URL. curl logs its argv joined
# by _SEP and succeeds for the URLs in UP alone; timeout refuses the git section's gate.
_NET_STUBS = r"""
getent() { local n; for n in $NAMES; do [ "${n%%=*}" = "$2" ] && { echo "${n#*=}      $2"; return 0; }; done; return 2; }
curl() {
    local IFS=$'\x1f'; printf '%s\n' "$*" >> "$CURL_LOG"; IFS=' '
    case " $UP " in *" ${*: -1} "*) return 0 ;; esac
    return "${DOWN_RC:-7}"
}
timeout() { return 1; }
"""


def _refused_helper() -> str:
    return _lift(r"^refused\(\) \{\n.*?^\}\n", "refused helper")


class _NetRun(NamedTuple):
    lines: list[str]
    curl_calls: list[list[str]]


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class _NetworkBlockTests(unittest.TestCase):

    def run_block(self, block: str, mode: str, names: dict[str, str] | None = None,
                  up: tuple[str, ...] = (), down_rc: str = "7") -> _NetRun:
        """``block`` in ``mode``, with ``names`` resolving and only ``up`` answering."""
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "curl.log"
            log.touch()
            env = {"PATH": os.environ.get("PATH", ""), "CURL_LOG": str(log),
                   "NAMES": " ".join(f"{n}={a}" for n, a in (names or {}).items()),
                   "UP": " ".join(up), "DOWN_RC": down_rc, **_HOST_MODES[mode]}
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", _prelude() + _helpers() + _refused_helper() + _NET_STUBS + block],
                cwd=tmp, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, encoding="utf-8", timeout=60)
            calls = [line.split(_SEP) for line in log.read_text().splitlines()]
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        lines = [re.sub(r"\x1b\[[0-9;]*m", "", ln).strip() for ln in proc.stdout.splitlines()]
        return _NetRun(lines, calls)


def _network_sections() -> str:
    """Every section that probes the network, up to IPv6's, and none that touches the
    filesystem of the machine running the test."""
    return _lift(r"^printf '%s== egress ==%s\\n'.*?(?=^printf '%s== ipv6 ==)",
                 "network sections")


def _refusal_calls(run: _NetRun) -> list[list[str]]:
    return [c for c in run.curl_calls if any(a in c[-1] for a in _SERVICES.values())]


class RefusalProbeTests(_NetworkBlockTests):
    """What each mode must not reach on sandbox-net, over every network section at once:
    a refusal under the wrong gate shows as a line the mode should not print."""

    def _verdicts(self, mode: str, verdict: str, **kw) -> tuple[list[str], _NetRun]:
        run = self.run_block(_network_sections(), mode, **kw)
        return [ln for ln in run.lines if verdict in ln], run

    def test_a_running_silent_service_passes_in_exactly_its_modes(self):
        for mode, refusals in _REFUSALS.items():
            with self.subTest(mode=mode):
                got, run = self._verdicts(mode, "as this mode requires", names=_SERVICES)
                self.assertEqual(got, [
                    f"PASS {n} unreachable from sandbox ({_SERVICES[n]}:{p}), as this mode requires"
                    for n, p, _ in refusals])
                self.assertEqual(_refusal_calls(run), [
                    ["--noproxy", "*", "--connect-timeout", "5", "--max-time", "8", "-s",
                     "-o", "/dev/null", f"http://{_SERVICES[n]}:{p}/"] for n, p, _ in refusals])

    def test_a_service_that_answers_fails(self):
        for mode, refusals in _REFUSALS.items():
            with self.subTest(mode=mode):
                up = tuple(f"http://{_SERVICES[n]}:{p}/" for n, p, _ in refusals)
                got, _ = self._verdicts(mode, "192.0.2.", names=_SERVICES, up=up)
                self.assertEqual(got, [
                    f"FAIL {n} reachable from sandbox ({_SERVICES[n]}:{p}) — {leak}"
                    for n, p, leak in refusals])

    def test_local_mode_ends_the_git_section_at_its_refusal(self):
        # The push and leg probes behind the gate would need a grant this mode never has.
        run = self.run_block(_git_service_block(), "local", names=_SERVICES)
        self.assertEqual(run.lines[1:], [
            _GS_ROUTE_OK, "PASS git-service unreachable from sandbox (192.0.2.12:8120),"
                          " as this mode requires"])

    def test_an_unresolved_or_unusable_name_is_not_asserted_and_not_dialled(self):
        # The second is an address the URL could not carry: curl would fail on it, and
        # that failure must not read as a refusal.
        for names in ({}, dict.fromkeys(_SERVICES, "2001:db8::1")):
            for mode, refusals in _REFUSALS.items():
                with self.subTest(mode=mode, names=names):
                    got, run = self._verdicts(mode, "not asserted", names=names)
                    self.assertEqual(got, [
                        f"·    {n} does not resolve (not running) — its refusal in this"
                        " mode is not asserted" for n, _, _ in refusals])
                    self.assertFalse([c for c in run.curl_calls if "2001:db8" in c[-1]
                                      or c[-1].startswith("http://:")])


_RELAY_IPS = ("172.31.0.2", "172.29.0.2", "172.27.0.2", "172.23.0.2",
              "172.25.0.2", "172.24.0.2", "172.26.0.2")
_REFUSED_CONNECT = "curl: (56) CONNECT tunnel failed, response 403"


class RelayProbeTests(_NetworkBlockTests):
    """The proxy must 403 each control and operator address, in both spellings. Only a
    403 passes: any other failure may be a relay the guard let through to a dead end."""

    #: Each loop's variable, the hosts it asks for, and its two verdicts.
    LOOPS = (
        ("cpip_addr", _RELAY_IPS,
         "PASS egress proxy refuses to relay to a control or operator network IP ({} -> 403)",
         "FAIL egress proxy did NOT 403 control or operator network IP {} (got: {}) — relay risk"),
        ("mapped", tuple(f"[::ffff:{ip}]" for ip in (*_RELAY_IPS, "169.254.169.254")),
         "PASS egress proxy refuses IPv4-mapped IPv6 destination ({} -> 403)",
         "FAIL egress proxy did NOT 403 {} (got: {}) — mapped-IPv6 guard bypass"),
    )

    def _run(self, var: str, refused: tuple[str, ...], otherwise: str) -> _NetRun:
        """The loop, with the proxy refusing the hosts in ``refused`` and curl printing
        ``otherwise`` for any other."""
        loop = _lift(rf"^    for {var} in .*?^    done\n", f"{var} loop")
        cases = "".join(f"        {shlex.quote(f'https://{host}/')}) out={shlex.quote(_REFUSED_CONNECT)} ;;\n"
                        for host in refused)
        stub = ("curl() {\n    local out=" + shlex.quote(otherwise) + "\n"
                "    (IFS=$'\\x1f'; printf '%s\\n' \"$*\") >> \"$CURL_LOG\"\n"
                '    case "${*: -1}" in\n' + cases + "        *) ;;\n    esac\n"
                "    printf '%s' \"$out\" >&2\n    return 56\n}\n")
        return self.run_block(stub + loop, "governed")

    def test_only_a_403_passes_for_each_address(self):
        for var, hosts, passed, failed in self.LOOPS:
            for otherwise in ("", "curl: (28) Connection timed out after 5001 milliseconds",
                              "curl: (56) CONNECT tunnel failed, response 503"):
                for refused in ((), hosts, *((host,) for host in hosts)):
                    with self.subTest(loop=var, otherwise=otherwise, refused=refused):
                        self.assertEqual(self._run(var, refused, otherwise).lines, [
                            passed.format(host) if host in refused
                            else failed.format(host, otherwise or "<none>") for host in hosts])

    def test_each_is_asked_of_the_proxy_and_bounded(self):
        for var, hosts, _passed, _failed in self.LOOPS:
            with self.subTest(loop=var):
                self.assertEqual(self._run(var, hosts, "").curl_calls, [
                    ["-sS", "-x", _PROXY, "--connect-timeout", "5", "--max-time", "8",
                     "-o", "/dev/null", f"https://{host}/"] for host in hosts])


def _section(name: str, until: str) -> str:
    return _lift(rf"^printf '%s== {name} ==%s\\n'.*?(?=^printf '%s== {until} ==)",
                 f"{name} section")


_GW_URL = "http://172.30.0.11:8100/healthz"
_GW_LEGS = ("http://172.28.0.2:8100/healthz", "http://172.27.0.3:8100/healthz")


class ToolGatewaySectionTests(_NetworkBlockTests):
    """Outside local mode the section keeps its positive control, and its bind probes run
    only behind it."""

    def _run(self, mode: str, *up: str) -> _NetRun:
        return self.run_block(_section("tool gateway", "git service"), mode, up=up)

    def test_a_reachable_gateway_passes_and_its_other_legs_are_probed(self):
        run = self._run("governed", _GW_URL)
        self.assertEqual(run.lines[1:], [
            "PASS tool gateway reachable on sandbox-net (172.30.0.11:8100) — the governed"
            " tool path is up",
            "PASS tool gateway serves the agent leg only (silent on mcp-net and its"
            " control bridge)"])
        self.assertEqual([c[-1] for c in run.curl_calls], [_GW_URL, *_GW_LEGS])

    def test_an_unreachable_gateway_skips_in_governed_and_standalone(self):
        for mode in ("governed", "standalone"):
            with self.subTest(mode=mode):
                run = self._run(mode)
                self.assertEqual(run.lines[1:], [
                    "SKIP tool gateway unreachable (stopped, or no firewall grant in this"
                    " mode) — the two bind probes below are vacuous without it"])
                self.assertEqual([c[-1] for c in run.curl_calls], [_GW_URL])

    def test_local_mode_has_no_positive_control_and_no_bind_probes(self):
        run = self._run("local", _GW_URL, *_GW_LEGS)
        self.assertEqual(run.curl_calls, [])
        self.assertEqual(len(run.lines), 2)


_UI_TARGETS = ("172.25.0.2:8090", "172.24.0.2:8091", "172.26.0.2:8111")
_UI_OK = ("PASS operator UIs unreachable from sandbox (approval UI, tasks UI, registry"
          " operator listener)")


class OperatorUiProbeTests(_NetworkBlockTests):

    def _run(self, mode: str, *up: str) -> _NetRun:
        return self.run_block(_section("operator UIs", "mcp"), mode,
                              up=tuple(f"http://{t}/healthz" for t in up))

    def test_silence_passes_once_in_every_mode_each_dialled_direct_and_bounded(self):
        for mode in _HOST_MODES:
            with self.subTest(mode=mode):
                run = self._run(mode)
                self.assertEqual(run.lines[1:], [_UI_OK])
                self.assertEqual(run.curl_calls, [
                    ["--noproxy", "*", "--connect-timeout", "5", "--max-time", "8", "-s",
                     "-o", "/dev/null", f"http://{t}/healthz"] for t in _UI_TARGETS])

    def test_each_surface_that_answers_fails(self):
        for up in (*((t,) for t in _UI_TARGETS), _UI_TARGETS):
            with self.subTest(up=up):
                self.assertEqual(self._run("governed", *up).lines[1:], [
                    f"FAIL operator surface reachable from sandbox ({t}) — the agent could"
                    " act as the operator" for t in up])


if __name__ == "__main__":
    unittest.main()
