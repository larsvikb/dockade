# SPDX-License-Identifier: Apache-2.0
"""The entrypoint's initial terminal title step, run with stubbed hostname and gosu.

Only the slice from ``set_initial_title()`` through ``exec gosu`` runs, so the
firewall setup above it never executes as root. Each case asserts the whole raw
byte stream on stdout (a PTY unless noted) and that ``gosu`` ran afterwards.
"""
from __future__ import annotations

import errno
import os
import pty
import re
import select
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINT = (ROOT / "sandbox-common" / "entrypoint.sh").read_text()

_BASH = shutil.which("bash")
# Missing tools SKIP on a dev machine and FAIL under DOCKADE_REQUIRE_TOOLS, which CI
# sets — as in tests/test_launcher_lib.py.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

_GOSU_STUB = """#!/bin/bash
if [ -n "${RAN_FILE:-}" ]; then
    printf '%s' "$*" > "$RAN_FILE"
else
    printf 'CMD:%s' "$*"
fi
exit "${GOSU_RC:-0}"
"""

_HOSTNAME_STUB = """#!/bin/bash
if [ "${1:-}" != "-I" ]; then
    printf 'unexpected hostname args: %s\\n' "$*" >&2
    exit 99
fi
printf '%s' "${HOST_OUT:-}"
if [ -n "${HOST_ERR:-}" ]; then
    printf '%s' "$HOST_ERR" >&2
fi
exit "${HOST_RC:-0}"
"""

_CMD_ARGS = ("--", "bash", "-l")
_CMD_BYTES = b"CMD:sandbox -- bash -l"


def _title_block() -> str:
    match = re.search(r"^set_initial_title\(\) \{.*", ENTRYPOINT, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError("entrypoint.sh no longer has set_initial_title")
    return match.group(0)


def _osc0(title: str) -> bytes:
    return f"\x1b]0;{title}\x07".encode()


def _read_pty(master_fd: int) -> bytes:
    chunks: list[bytes] = []
    while True:
        ready, _, _ = select.select([master_fd], [], [], 5.0)
        if not ready:
            break
        try:
            data = os.read(master_fd, 4096)
        except OSError as exc:
            if exc.errno == errno.EIO:
                break
            raise
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks)


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class InitialTerminalTitleTests(unittest.TestCase):

    def _make_bin(self, tmp: Path) -> Path:
        bindir = tmp / "bin"
        bindir.mkdir()
        for name, body in (("gosu", _GOSU_STUB), ("hostname", _HOSTNAME_STUB)):
            path = bindir / name
            path.write_text(body)
            path.chmod(0o755)
        return bindir

    def _env(self, bindir: Path, *, tier: str | None, host_out: str,
             host_rc: int = 0, host_err: str = "", gosu_rc: int = 0,
             ran_file: Path | None = None) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k != "SANDBOX_TIER"}
        env.update(
            PATH=f"{bindir}{os.pathsep}{env['PATH']}",
            USERNAME="sandbox",
            HOST_OUT=host_out,
            HOST_RC=str(host_rc),
            HOST_ERR=host_err,
            GOSU_RC=str(gosu_rc),
        )
        if tier is not None:
            env["SANDBOX_TIER"] = tier
        if ran_file is not None:
            env["RAN_FILE"] = str(ran_file)
        return env

    def _run_pty(self, *, tier: str | None, host_out: str = "172.30.0.128 \n",
                 host_rc: int = 0, host_err: str = "") -> tuple[int, bytes, bytes]:
        script = "set -euo pipefail\n" + _title_block()
        with tempfile.TemporaryDirectory() as tmp:
            bindir = self._make_bin(Path(tmp))
            env = self._env(bindir, tier=tier, host_out=host_out,
                            host_rc=host_rc, host_err=host_err)
            master_fd, slave_fd = pty.openpty()
            try:
                proc = subprocess.Popen(  # noqa: S603 (absolute path from shutil.which, fixed args)
                    [_BASH, "-c", script, "entrypoint", *_CMD_ARGS],
                    env=env, stdout=slave_fd, stderr=subprocess.PIPE)
                os.close(slave_fd)
                slave_fd = -1
                out = _read_pty(master_fd)
                err = proc.stderr.read()
                proc.stderr.close()
                rc = proc.wait(timeout=60)
                return rc, out, err
            finally:
                if slave_fd != -1:
                    os.close(slave_fd)
                os.close(master_fd)

    def test_title_step_follows_caps_assertion_and_precedes_exec_gosu(self):
        caps = re.search(r"^# Load-bearing invariant: .*?^done\n",
                         ENTRYPOINT, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(caps, "entrypoint.sh no longer has the capability assertion")
        call = ENTRYPOINT.find("\nset_initial_title 2>/dev/null || true\n")
        exec_line = ENTRYPOINT.find('\nexec gosu "$USERNAME" "$@"')
        self.assertGreater(call, caps.end())
        self.assertGreater(exec_line, call)
        between = [
            ln for ln in ENTRYPOINT[call + 1:exec_line].splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        ]
        self.assertEqual(between, ["set_initial_title 2>/dev/null || true"])

    def test_each_tier_emits_tier_and_last_octet(self):
        for tier in ("claude", "agy", "opencode"):
            for host_out in ("172.30.0.128 \n", "172.30.0.128 10.0.0.1 \n"):
                with self.subTest(tier=tier, host_out=host_out):
                    rc, out, err = self._run_pty(tier=tier, host_out=host_out)
                    self.assertEqual(rc, 0, err)
                    self.assertEqual(err, b"")
                    self.assertEqual(out, _osc0(f"{tier}@.128") + _CMD_BYTES)

    def test_missing_or_invalid_address_falls_back_to_bare_tier(self):
        cases = (
            ("empty", "", 0, ""),
            ("blank line", "\n", 0, ""),
            ("whitespace only", "   \n", 0, ""),
            ("failing hostname with valid ip", "172.30.0.128 \n", 1, "hostname: fail\n"),
            ("ipv6 first", "fe80::1 172.30.0.128 \n", 0, ""),
            ("fragment", "172.30.0 \n", 0, ""),
            ("escape suffix", "172.30.0.128\x1b \n", 0, ""),
            ("escape sequence", "172.30.0.\x1b]0;evil\x07 \n", 0, ""),
            ("prefix before ip", "x172.30.0.128 \n", 0, ""),
            ("four-digit octet", "172.30.0.1280 \n", 0, ""),
            ("empty octet", "172.30..128 \n", 0, ""),
            ("five parts", "172.30.0.128.1 \n", 0, ""),
            ("four-digit first octet", "1720.30.0.128 \n", 0, ""),
            ("empty last octet", "172.30.0. \n", 0, ""),
            ("leading backslash", "\\172.30.0.128 \n", 0, ""),
        )
        for label, host_out, host_rc, host_err in cases:
            with self.subTest(case=label):
                rc, out, err = self._run_pty(
                    tier="claude", host_out=host_out, host_rc=host_rc, host_err=host_err)
                self.assertEqual(rc, 0, err)
                self.assertEqual(err, b"")
                self.assertEqual(out, _osc0("claude") + _CMD_BYTES)

    def test_unset_or_invalid_tier_emits_no_title(self):
        for label, tier in (
            ("unset", None),
            ("empty", ""),
            ("escape", "claude\x1b"),
            ("leading escape", "\x1bclaude"),
            ("bel", "claude\x07"),
            ("newline", "claude\n"),
            ("digit", "claude1"),
            ("leading digit", "1claude"),
            ("space", "claude two"),
            ("uppercase", "Claude"),
            ("hyphen", "claude-x"),
            ("underscore", "claude_x"),
        ):
            with self.subTest(case=label):
                rc, out, err = self._run_pty(tier=tier)
                self.assertEqual(rc, 0, err)
                self.assertEqual(err, b"")
                self.assertEqual(out, _CMD_BYTES)

    def test_pipe_stdout_emits_no_title(self):
        script = "set -euo pipefail\n" + _title_block()
        with tempfile.TemporaryDirectory() as tmp:
            bindir = self._make_bin(Path(tmp))
            env = self._env(bindir, tier="claude", host_out="172.30.0.128 \n")
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_BASH, "-c", script, "entrypoint", *_CMD_ARGS],
                env=env, capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(proc.stdout, _CMD_BYTES)

    def test_read_only_tty_runs_command_and_keeps_exit_status(self):
        script = "set -euo pipefail\n" + _title_block()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bindir = self._make_bin(root)
            ran_file = root / "ran"
            env = self._env(bindir, tier="claude", host_out="172.30.0.128 \n",
                            gosu_rc=42, ran_file=ran_file)
            master_fd, slave_fd = pty.openpty()
            ro_fd = os.open(os.ttyname(slave_fd), os.O_RDONLY)
            os.close(slave_fd)
            try:
                proc = subprocess.Popen(  # noqa: S603 (absolute path from shutil.which, fixed args)
                    [_BASH, "-c", script, "entrypoint", *_CMD_ARGS],
                    env=env, stdout=ro_fd, stderr=subprocess.PIPE)
                os.close(ro_fd)
                ro_fd = -1
                err = proc.stderr.read()
                proc.stderr.close()
                rc = proc.wait(timeout=60)
            finally:
                if ro_fd != -1:
                    os.close(ro_fd)
                os.close(master_fd)
            self.assertEqual(rc, 42, err)
            self.assertEqual(err, b"")
            self.assertEqual(ran_file.read_text(), "sandbox -- bash -l")


if __name__ == "__main__":
    unittest.main()
