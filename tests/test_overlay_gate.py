# SPDX-License-Identifier: Apache-2.0
"""Unit tests for ``sc_overlay_gate`` and ``sc_overlay_snapshot`` in ``sandbox-lib.sh``.

Runs the functions under bash with ``set -euo pipefail``, driving interactive
confirmation through a real pty so terminal checks, signal cleanup, and
mid-prompt source edits are exercised directly without Docker.
"""
from __future__ import annotations

import contextlib
import hashlib
import os
import pty
import select
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "sandbox-lib.sh"

_BASH = shutil.which("bash")
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

# Tier left-out names that launchers pass to sc_overlay_gate / sc_overlay_snapshot.
_TIER_LEFT_OUT = {
    "claude": ("CLAUDE.md", "settings.json", "plugins", "marketplaces"),
    "opencode": ("AGENTS.md", "opencode.json"),
    "agy": ("AGENTS.md", "settings.json"),
}


def _require_bash(test: unittest.TestCase) -> str:
    if not _BASH:
        if _STRICT:
            test.fail("bash is not installed and DOCKADE_REQUIRE_TOOLS is set")
        test.skipTest("bash is not installed")
    return _BASH


def _make_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o700)
    return path


def _read_pty_until(master: int, marker: bytes, timeout: float = 10.0) -> bytes:
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while time.monotonic() < deadline:
        remaining = max(0.05, deadline - time.monotonic())
        ready, _, _ = select.select([master], [], [], remaining)
        if not ready:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
        if marker in buf:
            break
    return bytes(buf)


def _wait_until_reading(proc: subprocess.Popen[bytes], timeout: float = 10.0) -> None:
    """Wait until the gate, whose prompt has been read, sleeps in its ``read``.

    The prompt alone is not enough: a signal that lands between it and bash blocking
    in ``read`` can have its trap wait until ``read`` returns, and nothing is typed. The
    gate runs nothing between the two, so its first sleep after the prompt is the read.
    """
    deadline = time.monotonic() + timeout
    state = ""
    while time.monotonic() < deadline:
        state = subprocess.run(  # noqa: S603 (fixed argv)
            ["ps", "-o", "stat=", "-p", str(proc.pid)],  # noqa: S607 (from PATH: its place differs by OS)
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout.strip()
        if state.startswith("S"):
            return
        time.sleep(0.01)
    raise AssertionError(f"the gate did not block in read; last state from ps: {state!r}")


def _drain_pty(master: int, timeout: float = 5.0) -> bytes:
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while time.monotonic() < deadline:
        remaining = max(0.05, deadline - time.monotonic())
        ready, _, _ = select.select([master], [], [], remaining)
        if not ready:
            break
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _reap_group(proc: subprocess.Popen[bytes]) -> None:
    """Kill and reap a child started with ``start_new_session=True`` if it still runs."""
    if proc.poll() is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()


def _close_fd(held: set[int], fd: int) -> None:
    held.remove(fd)
    os.close(fd)


def _close_held(held: set[int]) -> None:
    for fd in held:
        with contextlib.suppress(OSError):
            os.close(fd)


def _default_signals() -> None:
    """Undo an INT, TERM or HUP the suite was started with ignored (``nohup`` ignores
    HUP): bash cannot trap a signal that was ignored when it started."""
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, signal.SIG_DFL)


@contextlib.contextmanager
def _pty_gate(
    argv: list[str], env: dict[str, str], stdout_pipe: bool,
) -> Iterator[tuple[subprocess.Popen[bytes], int, int | None]]:
    """Run ``argv`` on a pty, its stdout on a pipe if asked, as ``(proc, master, out_r)``."""
    held: set[int] = set()
    proc = None
    try:
        master, slave = pty.openpty()
        held.update((master, slave))
        out_r, out_w = None, slave
        if stdout_pipe:
            out_r, out_w = os.pipe()
            held.update((out_r, out_w))
        proc = subprocess.Popen(  # noqa: S603 (test harness with controlled argv)
            argv, stdin=slave, stdout=out_w, stderr=slave, env=env, start_new_session=True,
            preexec_fn=_default_signals,
        )
        for fd in {slave, out_w}:
            _close_fd(held, fd)
        yield proc, master, out_r
    finally:
        if proc is not None:
            _reap_group(proc)
        _close_held(held)


def _parse_kv(stdout: str) -> dict[str, str]:
    """Parse NUL-delimited ``KEY=VALUE`` records emitted by the test harness."""
    out: dict[str, str] = {}
    for rec in stdout.split("\0"):
        if not rec or "=" not in rec:
            continue
        key, val = rec.split("=", 1)
        out[key] = val
    return out


_GATE_HARNESS = r"""
set -euo pipefail
source "$1"
dir="$2"
df="$3"
rec_hash="$4"
rec_manifest="$5"
shift 5
sc_overlay_gate "$dir" "$df" "$rec_hash" "$rec_manifest" "$@"
printf 'SNAP=%s\0HASH=%s\0MANIFEST=%s\0' \
    "$SC_OVERLAY_SNAPSHOT" "$SC_OVERLAY_HASH" "$SC_OVERLAY_MANIFEST"
"""

_SNAPSHOT_HARNESS = r"""
set -euo pipefail
source "$1"
dir="$2"
df="$3"
rec_hash="$4"
shift 4
sc_overlay_snapshot "$dir" "$df" "$rec_hash" "$@"
printf 'SNAP=%s\0HASH=%s\0MANIFEST=%s\0' \
    "$SC_OVERLAY_SNAPSHOT" "$SC_OVERLAY_HASH" "$SC_OVERLAY_MANIFEST"
"""


class _OverlayFixture:
    def __init__(self) -> None:
        self._tmp_obj = tempfile.TemporaryDirectory(prefix="dockade-overlay-test-")
        self.root = Path(self._tmp_obj.name)
        self.ctx = self.root / "ctx"
        self.ctx.mkdir()
        self.tmpdir = self.root / "tmp"
        self.tmpdir.mkdir()
        self.df = self.ctx / "Dockerfile"
        self.df.write_text("FROM alpine:3.20\n", encoding="utf-8")
        self.df.chmod(0o644)

    @staticmethod
    def _make_removable(root: Path) -> None:
        for dirpath, dirnames, filenames in os.walk(root, topdown=True):
            os.chmod(dirpath, 0o700)
            for d in dirnames:
                dp = Path(dirpath) / d
                if not dp.is_symlink():
                    dp.chmod(0o700)
            for f in filenames:
                fp = Path(dirpath) / f
                if not fp.is_symlink():
                    with contextlib.suppress(OSError):
                        fp.chmod(0o600)

    def cleanup(self) -> None:
        for p in (self.root, self.tmpdir, self.ctx):
            if p.exists():
                self._make_removable(p)
        self._tmp_obj.cleanup()

    def clear_tmpdir(self) -> None:
        """Remove what an earlier, failed run left in ``tmpdir``."""
        self._make_removable(self.tmpdir)
        shutil.rmtree(self.tmpdir)
        self.tmpdir.mkdir()

    def base_env(self, extra: dict[str, str] | None = None, path_override: str | None = None) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k != "SANDBOX_OVERLAY_ALLOW"}
        env["TMPDIR"] = str(self.tmpdir)
        if path_override is not None:
            env["PATH"] = path_override
        if extra:
            env.update(extra)
        return env

    def run_gate_non_tty(
        self,
        bash: str,
        rec_hash: str = "",
        rec_manifest: str = "",
        left_out: tuple[str, ...] = (),
        stdin_data: str = "",
        env_extra: dict[str, str] | None = None,
        path_override: str | None = None,
        timeout: float = 10.0,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 (test harness with controlled argv)
            [bash, "-c", _GATE_HARNESS, "_", str(LIB), str(self.ctx),
             str(self.df), rec_hash, rec_manifest, *left_out],
            input=stdin_data,
            env=self.base_env(env_extra, path_override),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def run_gate_pty(
        self,
        bash: str,
        rec_hash: str = "",
        rec_manifest: str = "",
        left_out: tuple[str, ...] = (),
        answer: bytes | None = None,
        close_eof: bool = False,
        env_extra: dict[str, str] | None = None,
        stdin_pipe_data: bytes | None = None,
        stderr_file: Path | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, str, str]:
        """Run ``sc_overlay_gate`` with stdin/stderr on a pty (or selectively redirected)."""
        held: set[int] = set()
        proc = None
        try:
            master, slave = pty.openpty()
            held.update((master, slave))
            out_r, out_w = os.pipe()
            held.update((out_r, out_w))
            in_r = in_w = None
            if stdin_pipe_data is not None:
                in_r, in_w = os.pipe()
                held.update((in_r, in_w))
            err_fd = slave
            if stderr_file is not None:
                err_fd = os.open(stderr_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                held.add(err_fd)
            proc = subprocess.Popen(  # noqa: S603 (test harness with controlled argv)
                [bash, "-c", _GATE_HARNESS, "_", str(LIB), str(self.ctx),
                 str(self.df), rec_hash, rec_manifest, *left_out],
                stdin=in_r if in_r is not None else slave,
                stdout=out_w,
                stderr=err_fd,
                env=self.base_env(env_extra),
                start_new_session=True,
                close_fds=True,
            )
            for fd in {slave, out_w, err_fd}:
                _close_fd(held, fd)
            if in_r is not None and in_w is not None:
                _close_fd(held, in_r)
                os.write(in_w, stdin_pipe_data)
                _close_fd(held, in_w)

            err_bytes = bytearray()
            if answer is not None or close_eof:
                err_bytes.extend(_read_pty_until(master, b"[y/N] ", timeout=timeout))
                if close_eof:
                    os.write(master, b"\x04")
                elif answer is not None:
                    os.write(master, answer)

            rc = proc.wait(timeout=timeout)
            err_bytes.extend(_drain_pty(master, timeout=2.0))
            stdout_bytes = bytearray()
            while True:
                chunk = os.read(out_r, 4096)
                if not chunk:
                    break
                stdout_bytes.extend(chunk)
            stderr_text = stderr_file.read_text(encoding="utf-8", errors="replace") if stderr_file else err_bytes.decode("utf-8", errors="replace")
            return rc, stdout_bytes.decode("utf-8", errors="replace"), stderr_text
        finally:
            if proc is not None:
                _reap_group(proc)
            _close_held(held)

    def run_snapshot(
        self,
        bash: str,
        rec_hash: str,
        left_out: tuple[str, ...] = (),
        env_extra: dict[str, str] | None = None,
        path_override: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 (test harness with controlled argv)
            [bash, "-c", _SNAPSHOT_HARNESS, "_", str(LIB), str(self.ctx),
             str(self.df), rec_hash, *left_out],
            stdin=subprocess.DEVNULL,
            env=self.base_env(env_extra, path_override),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def leftover_snapshots(self) -> list[str]:
        if not self.tmpdir.exists():
            return []
        return sorted(os.listdir(self.tmpdir))


class OverlayGateTests(unittest.TestCase):

    def setUp(self) -> None:
        self.bash = _require_bash(self)
        self.fix = _OverlayFixture()
        self.addCleanup(self.fix.cleanup)

    def _allow_once(self, left_out: tuple[str, ...] = ()) -> tuple[str, str]:
        rc, stdout, stderr = self.fix.run_gate_pty(self.bash, left_out=left_out, answer=b"y\n")
        self.assertEqual(rc, 0, stderr)
        kv = _parse_kv(stdout)
        snap = Path(kv["SNAP"])
        self.assertTrue(snap.is_dir(), kv)
        shutil.rmtree(snap)
        return kv["HASH"], kv["MANIFEST"]

    def test_first_launch_and_corrupt_recorded_manifest_list_all_added(self):
        (self.fix.ctx / "app.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        sub = self.fix.ctx / "sub"
        sub.mkdir()
        (sub / "data.txt").write_text("abc", encoding="utf-8")

        rc, stdout, stderr = self.fix.run_gate_pty(self.bash, answer=b"y\n")
        self.assertEqual(rc, 0, stderr)
        kv = _parse_kv(stdout)
        snap = Path(kv["SNAP"])
        self.assertTrue(snap.is_dir())
        self.assertEqual(
            sorted(p.relative_to(snap).as_posix() for p in snap.rglob("*")),
            ["Dockerfile", "app.sh", "sub", "sub/data.txt"],
        )
        self.assertEqual(
            kv["HASH"],
            hashlib.sha256(kv["MANIFEST"].encode("utf-8")).hexdigest(),
        )
        for p in ("Dockerfile", "Dockerfile (link)", "app.sh", "sub", "sub/data.txt"):
            self.assertIn(f"added: {p}", stderr)
        self.assertIn("FROM alpine:3.20", stderr)
        self.assertIn(kv["HASH"], stderr)
        shutil.rmtree(snap)

        # Recorded manifest equal to current context under a mismatched hash:
        # must count as none and list every path as added.
        rc2, stdout2, stderr2 = self.fix.run_gate_pty(
            self.bash,
            rec_hash="0" * 64,
            rec_manifest=kv["MANIFEST"],
            answer=b"y\n",
        )
        self.assertEqual(rc2, 0, stderr2)
        kv2 = _parse_kv(stdout2)
        for p in ("Dockerfile", "Dockerfile (link)", "app.sh", "sub", "sub/data.txt"):
            self.assertIn(f"added: {p}", stderr2)
        shutil.rmtree(Path(kv2["SNAP"]))

    def test_unchanged_allows_with_unwritable_tmpdir_and_0600_dockerfile(self):
        # Direct 0600 Dockerfile.
        self.fix.df.chmod(0o600)
        (self.fix.ctx / "helper.txt").write_text("hello", encoding="utf-8")
        h, m = self._allow_once()

        self.fix.tmpdir.chmod(0o555)
        proc = self.fix.run_gate_non_tty(self.bash, rec_hash=h, rec_manifest=m)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        kv = _parse_kv(proc.stdout)
        self.assertEqual(kv["SNAP"], "")
        self.assertEqual(kv["HASH"], h)
        self.assertEqual(kv["MANIFEST"], m)
        self.fix.tmpdir.chmod(0o755)

        # Linked 0600 Dockerfile.
        ext = self.fix.root / "external.Dockerfile"
        ext.write_text("FROM debian:bookworm-slim\n", encoding="utf-8")
        ext.chmod(0o600)
        self.fix.df.unlink()
        self.fix.df.symlink_to(ext)
        h2, m2 = self._allow_once()

        self.fix.tmpdir.chmod(0o555)
        proc2 = self.fix.run_gate_non_tty(self.bash, rec_hash=h2, rec_manifest=m2)
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        self.assertEqual(proc2.stderr, "")
        kv2 = _parse_kv(proc2.stdout)
        self.assertEqual(kv2["SNAP"], "")
        self.assertEqual(kv2["HASH"], h2)
        self.assertEqual(kv2["MANIFEST"], m2)

    def test_snapshot_matching_record_when_cp_drops_bit_allows_unasked(self):
        tool = self.fix.ctx / "tool.sh"
        tool.write_text("#!/bin/sh\n", encoding="utf-8")
        tool.chmod(0o4755)

        shim_dir = self.fix.root / "bin"
        shim_dir.mkdir()
        real_cp = shutil.which("cp")
        self.assertIsNotNone(real_cp)
        _make_exec(
            shim_dir / "cp",
            f"#!/bin/bash\n{real_cp} \"$@\"\n"
            'dst="${@: -1}"\n'
            'if [[ -d "$dst" && -f "$dst/tool.sh" ]]; then chmod 0755 "$dst/tool.sh"; fi\n',
        )
        path_with_shim = f"{shim_dir}:{os.environ.get('PATH', '')}"

        # Record taken from the snapshot where cp dropped the setuid bit.
        with _pty_gate(
            [self.bash, "-c", _GATE_HARNESS, "_", str(LIB), str(self.fix.ctx),
             str(self.fix.df), "", ""],
            self.fix.base_env(path_override=path_with_shim), stdout_pipe=True,
        ) as (proc, master, out_r):
            _read_pty_until(master, b"[y/N] ")
            os.write(master, b"y\n")
            self.assertEqual(proc.wait(timeout=10), 0)
            _drain_pty(master)
            kv = _parse_kv(os.read(out_r, 65536).decode())
        shutil.rmtree(Path(kv["SNAP"]))
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # Relaunch with source still 4755, cp shim dropping bit -> snapshot matches
        # record, removed, allowed unasked with no output, and caller traps intact.
        step2_trap_script = r"""
set -euo pipefail
source "$1"
trap 'printf "caller_exit\n"' EXIT
trap 'printf "caller_int\n"' INT
before="$(trap -p EXIT INT TERM HUP)"
sc_overlay_gate "$2" "$3" "$4" "$5"
after="$(trap -p EXIT INT TERM HUP)"
[[ "$before" == "$after" ]] || { echo "TRAPS_CHANGED: [$before] vs [$after]" >&2; exit 2; }
printf 'SNAP=%s\0HASH=%s\0TRAPS_OK=1\0' "$SC_OVERLAY_SNAPSHOT" "$SC_OVERLAY_HASH"
"""
        proc2 = subprocess.run(  # noqa: S603
            [self.bash, "-c", step2_trap_script, "_", str(LIB), str(self.fix.ctx),
             str(self.fix.df), kv["HASH"], kv["MANIFEST"]],
            stdin=subprocess.DEVNULL,
            env=self.fix.base_env(path_override=path_with_shim),
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        self.assertEqual(proc2.stderr, "")
        kv2 = _parse_kv(proc2.stdout)
        self.assertEqual(kv2["SNAP"], "")
        self.assertEqual(kv2["HASH"], kv["HASH"])
        self.assertEqual(kv2["TRAPS_OK"], "1")
        self.assertEqual(self.fix.leftover_snapshots(), [])

    def test_terminal_answers_and_refusals_and_sandbox_overlay_allow(self):
        (self.fix.ctx / "extra.txt").write_text("v1", encoding="utf-8")

        for yes_word in (b"y\n", b"Y\n", b"yes\n"):
            with self.subTest(answer=yes_word):
                rc, stdout, stderr = self.fix.run_gate_pty(self.bash, answer=yes_word)
                self.assertEqual(rc, 0, stderr)
                kv = _parse_kv(stdout)
                snap = Path(kv["SNAP"])
                self.assertTrue(snap.is_dir())
                shutil.rmtree(snap)
                self.assertEqual(self.fix.leftover_snapshots(), [])

        for no_word, eof in ((b"n\n", False), (b"\n", False), (None, True)):
            with self.subTest(answer=no_word, eof=eof):
                rc, stdout, stderr = self.fix.run_gate_pty(
                    self.bash, answer=no_word, close_eof=eof,
                )
                self.assertEqual(rc, 1)
                self.assertEqual(stdout, "")
                self.assertIn("FROM alpine:3.20", stderr)
                self.assertIn("extra.txt", stderr)
                self.assertEqual(self.fix.leftover_snapshots(), [])

        # Discover exact snapshot hash from a refusal to test SANDBOX_OVERLAY_ALLOW.
        rc, _, stderr = self.fix.run_gate_pty(self.bash, answer=b"n\n")
        self.assertEqual(rc, 1)
        # Extract hash from stderr line "(snapshot hash: <64hex>)"
        snap_hash = ""
        for line in stderr.splitlines():
            if "snapshot hash:" in line:
                snap_hash = line.split("snapshot hash:", 1)[1].strip(" ).")
                break
        self.assertRegex(snap_hash, r"^[0-9a-f]{64}$")

        # Stdin not a terminal (offered y), stderr on pty -> refused.
        rc, stdout, stderr = self.fix.run_gate_pty(
            self.bash, stdin_pipe_data=b"y\n",
        )
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        self.assertIn("SANDBOX_OVERLAY_ALLOW", stderr)
        self.assertIn("FROM alpine:3.20", stderr)
        self.assertIn("extra.txt", stderr)
        self.assertIn(snap_hash, stderr)
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # Stderr alone redirected (stdin on pty offered y) -> refused.
        err_file = self.fix.root / "redirected.err"
        rc, stdout, stderr = self.fix.run_gate_pty(
            self.bash, answer=b"y\n", stderr_file=err_file,
        )
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        self.assertIn("SANDBOX_OVERLAY_ALLOW", stderr)
        self.assertIn("FROM alpine:3.20", stderr)
        self.assertIn("extra.txt", stderr)
        self.assertIn(snap_hash, stderr)
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # Wrong SANDBOX_OVERLAY_ALLOW on terminal (offered y) -> refused.
        rc, stdout, stderr = self.fix.run_gate_pty(
            self.bash, answer=b"y\n",
            env_extra={"SANDBOX_OVERLAY_ALLOW": "0" * 64},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        self.assertIn("SANDBOX_OVERLAY_ALLOW", stderr)
        self.assertIn("FROM alpine:3.20", stderr)
        self.assertIn("extra.txt", stderr)
        self.assertIn(snap_hash, stderr)
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # Wrong SANDBOX_OVERLAY_ALLOW off terminal (offered y) -> refused.
        proc = self.fix.run_gate_non_tty(
            self.bash, stdin_data="y\n",
            env_extra={"SANDBOX_OVERLAY_ALLOW": "0" * 64},
        )
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")
        self.assertIn("SANDBOX_OVERLAY_ALLOW", proc.stderr)
        self.assertIn("FROM alpine:3.20", proc.stderr)
        self.assertIn("extra.txt", proc.stderr)
        self.assertIn(snap_hash, proc.stderr)
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # Equal SANDBOX_OVERLAY_ALLOW allows unasked, terminal and off terminal.
        rc, stdout, stderr = self.fix.run_gate_pty(
            self.bash, env_extra={"SANDBOX_OVERLAY_ALLOW": snap_hash},
        )
        self.assertEqual(rc, 0, stderr)
        kv = _parse_kv(stdout)
        self.assertEqual(kv["HASH"], snap_hash)
        shutil.rmtree(Path(kv["SNAP"]))

        proc = self.fix.run_gate_non_tty(
            self.bash, env_extra={"SANDBOX_OVERLAY_ALLOW": snap_hash},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        kv = _parse_kv(proc.stdout)
        self.assertEqual(kv["HASH"], snap_hash)
        shutil.rmtree(Path(kv["SNAP"]))

    def test_every_manifest_input_change_is_named_and_moves_hash(self):
        f = self.fix.ctx / "script.sh"
        f.write_text("echo 1\n", encoding="utf-8")
        f.chmod(0o644)
        lnk = self.fix.ctx / "rel.lnk"
        lnk.symlink_to("target_a")
        empty_dir = self.fix.ctx / "empty_dir"
        empty_dir.mkdir()
        dockerignore = self.fix.ctx / ".dockerignore"
        dockerignore.write_text("ignored.txt\n", encoding="utf-8")
        ignored = self.fix.ctx / "ignored.txt"
        ignored.write_text("one", encoding="utf-8")

        ext1 = self.fix.root / "df1"
        ext1.write_text("FROM alpine:3.20\n", encoding="utf-8")
        ext1.chmod(0o644)
        ext2 = self.fix.root / "df2"
        ext2.write_text("FROM alpine:3.20\n", encoding="utf-8")
        ext2.chmod(0o644)
        self.fix.df.unlink()
        self.fix.df.symlink_to(ext1)

        # Test context symlink to existing files with identical content:
        # find -L would follow the link and miss the target change.
        real_a = self.fix.root / "sym_target_a"
        real_b = self.fix.root / "sym_target_b"
        real_a.write_text("same-content", encoding="utf-8")
        real_b.write_text("same-content", encoding="utf-8")
        ctx_lnk = self.fix.ctx / "ctx.lnk"
        ctx_lnk.symlink_to(real_a)

        base_hash, base_manifest = self._allow_once()

        def check_change(name: str, mutate_fn, expected_markers: tuple[str, ...]) -> None:
            nonlocal base_hash, base_manifest
            mutate_fn()
            rc, stdout, stderr = self.fix.run_gate_pty(
                self.bash, rec_hash=base_hash, rec_manifest=base_manifest, answer=b"y\n",
            )
            self.assertEqual(rc, 0, f"{name}: {stderr}")
            kv = _parse_kv(stdout)
            self.assertNotEqual(kv["HASH"], base_hash, f"{name} did not move hash")
            for marker in expected_markers:
                self.assertIn(marker, stderr, f"{name} missing {marker!r} in:\n{stderr}")
            shutil.rmtree(Path(kv["SNAP"]))
            base_hash, base_manifest = kv["HASH"], kv["MANIFEST"]

        check_change(
            "file content",
            lambda: f.write_text("echo 2\n", encoding="utf-8"),
            ("changed: script.sh",),
        )
        check_change(
            "file mode exec",
            lambda: f.chmod(0o755),
            ("changed: script.sh",),
        )
        check_change(
            "file mode setuid",
            lambda: f.chmod(0o4755),
            ("changed: script.sh",),
        )
        check_change(
            "link target",
            lambda: (lnk.unlink(), lnk.symlink_to("target_b")),
            ("changed: rel.lnk",),
        )
        check_change(
            "context symlink to existing file target same content",
            lambda: (ctx_lnk.unlink(), ctx_lnk.symlink_to(real_b)),
            ("changed: ctx.lnk",),
        )
        check_change(
            "linked dockerfile target same content",
            lambda: (self.fix.df.unlink(), self.fix.df.symlink_to(ext2)),
            ("changed: Dockerfile (link)",),
        )
        check_change(
            "dockerfile content",
            lambda: ext2.write_text("FROM alpine:3.21\n", encoding="utf-8"),
            ("changed: Dockerfile",),
        )
        check_change(
            "dockerfile mode",
            lambda: ext2.chmod(0o600),
            ("changed: Dockerfile",),
        )
        check_change(
            "entry added",
            lambda: (self.fix.ctx / "new_file.txt").write_text("new", encoding="utf-8"),
            ("added: new_file.txt",),
        )
        check_change(
            "entry removed",
            lambda: (self.fix.ctx / "new_file.txt").unlink(),
            ("removed: new_file.txt",),
        )
        check_change(
            "empty directory removed",
            lambda: empty_dir.rmdir(),
            ("removed: empty_dir",),
        )
        check_change(
            "empty directory added",
            lambda: empty_dir.mkdir(),
            ("added: empty_dir",),
        )
        check_change(
            "empty directory mode",
            lambda: empty_dir.chmod(0o1750),
            ("changed: empty_dir",),
        )
        check_change(
            "dockerignore ignored file changed",
            lambda: ignored.write_text("two", encoding="utf-8"),
            ("changed: ignored.txt",),
        )

    def test_left_out_names_ignored_at_top_level_and_counted_lower_down(self):
        for tier, names in _TIER_LEFT_OUT.items():
            with self.subTest(tier=tier):
                ctx_tier = self.fix.root / f"ctx-{tier}"
                ctx_tier.mkdir()
                df_tier = ctx_tier / "Dockerfile"
                df_tier.write_text("FROM alpine:3.20\n", encoding="utf-8")
                sub = ctx_tier / "sub"
                sub.mkdir()
                orig_ctx = self.fix.ctx
                orig_df = self.fix.df
                self.fix.ctx, self.fix.df = ctx_tier, df_tier
                try:
                    h0, m0 = self._allow_once(left_out=names)

                    # Add/modify/remove top-level left-out names -> unchanged!
                    # Make TMPDIR unwritable so Step 1 must allow without copying.
                    for name in names:
                        (ctx_tier / name).write_text("top-level-1", encoding="utf-8")
                    self.fix.tmpdir.chmod(0o555)
                    proc = self.fix.run_gate_non_tty(
                        self.bash, rec_hash=h0, rec_manifest=m0, left_out=names,
                    )
                    self.fix.tmpdir.chmod(0o755)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(proc.stderr, "")
                    self.assertEqual(_parse_kv(proc.stdout)["HASH"], h0)

                    for name in names:
                        (ctx_tier / name).write_text("top-level-2", encoding="utf-8")
                    self.fix.tmpdir.chmod(0o555)
                    proc = self.fix.run_gate_non_tty(
                        self.bash, rec_hash=h0, rec_manifest=m0, left_out=names,
                    )
                    self.fix.tmpdir.chmod(0o755)
                    self.assertEqual(proc.returncode, 0, proc.stderr)

                    # Trigger a snapshot via another file: left-out files must not be copied.
                    (ctx_tier / "trigger.txt").write_text("x", encoding="utf-8")
                    rc, stdout, stderr = self.fix.run_gate_pty(
                        self.bash, rec_hash=h0, rec_manifest=m0, left_out=names, answer=b"y\n",
                    )
                    self.assertEqual(rc, 0, stderr)
                    kv = _parse_kv(stdout)
                    snap = Path(kv["SNAP"])
                    for name in names:
                        self.assertFalse((snap / name).exists(), f"{name} copied to snapshot")
                    shutil.rmtree(snap)

                    # Same names lower down DO count and ARE copied.
                    h1, m1 = kv["HASH"], kv["MANIFEST"]
                    for name in names:
                        (sub / name).write_text("nested", encoding="utf-8")
                    rc2, stdout2, stderr2 = self.fix.run_gate_pty(
                        self.bash, rec_hash=h1, rec_manifest=m1, left_out=names, answer=b"y\n",
                    )
                    self.assertEqual(rc2, 0, stderr2)
                    kv2 = _parse_kv(stdout2)
                    self.assertNotEqual(kv2["HASH"], h1)
                    snap2 = Path(kv2["SNAP"])
                    for name in names:
                        self.assertIn(f"added: sub/{name}", stderr2)
                        self.assertTrue((snap2 / "sub" / name).is_file())
                    shutil.rmtree(snap2)
                finally:
                    self.fix.ctx, self.fix.df = orig_ctx, orig_df

    def test_edit_while_question_waits_uses_snapshot_not_source(self):
        payload = self.fix.ctx / "payload.txt"
        payload.write_text("shown-version\n", encoding="utf-8")

        with _pty_gate(
            [self.bash, "-c", _GATE_HARNESS, "_", str(LIB), str(self.fix.ctx),
             str(self.fix.df), "", ""],
            self.fix.base_env(), stdout_pipe=True,
        ) as (proc, master, out_r):
            prompt_text = _read_pty_until(master, b"[y/N] ").decode("utf-8", errors="replace")
            self.assertIn("FROM alpine:3.20", prompt_text)

            # Edit both Dockerfile and context file AFTER the prompt appeared.
            self.fix.df.write_text("FROM alpine:latest\nRUN evil\n", encoding="utf-8")
            payload.write_text("post-prompt-edit\n", encoding="utf-8")

            os.write(master, b"y\n")
            self.assertEqual(proc.wait(timeout=10), 0)
            _drain_pty(master)
            kv = _parse_kv(os.read(out_r, 65536).decode())

        snap = Path(kv["SNAP"])
        self.assertFalse((snap / "Dockerfile").is_symlink())
        self.assertEqual((snap / "Dockerfile").read_text(), "FROM alpine:3.20\n")
        self.assertEqual((snap / "payload.txt").read_text(), "shown-version\n")
        self.assertIn(kv["HASH"], prompt_text)
        self.assertEqual(
            kv["HASH"],
            hashlib.sha256(kv["MANIFEST"].encode("utf-8")).hexdigest(),
        )
        shutil.rmtree(snap)

        # Same check with a linked Dockerfile whose external target is edited mid-prompt:
        # cp -Lp must dereference at snapshot creation so the snapshot keeps the shown text.
        ext_df = self.fix.root / "ext.Dockerfile"
        ext_df.write_text("FROM alpine:3.19\n", encoding="utf-8")
        self.fix.df.unlink()
        self.fix.df.symlink_to(ext_df)

        with _pty_gate(
            [self.bash, "-c", _GATE_HARNESS, "_", str(LIB), str(self.fix.ctx),
             str(self.fix.df), "", ""],
            self.fix.base_env(), stdout_pipe=True,
        ) as (proc2, master2, out_r2):
            _read_pty_until(master2, b"[y/N] ")
            ext_df.write_text("FROM alpine:latest\nRUN evil\n", encoding="utf-8")
            os.write(master2, b"y\n")
            self.assertEqual(proc2.wait(timeout=10), 0)
            _drain_pty(master2)
            kv2 = _parse_kv(os.read(out_r2, 65536).decode())

        snap2 = Path(kv2["SNAP"])
        self.assertFalse((snap2 / "Dockerfile").is_symlink())
        self.assertTrue((snap2 / "Dockerfile").is_file())
        self.assertEqual((snap2 / "Dockerfile").read_text(), "FROM alpine:3.19\n")
        shutil.rmtree(snap2)

    def test_refused_unhung_uncopied_and_dockerfile_escapes_printed_escaped(self):
        # Shim cp and sha256sum to record if either is called before validation refuses.
        shim_dir = self.fix.root / "cp-spy"
        shim_dir.mkdir()
        cp_log = self.fix.root / "cp.log"
        sha_log = self.fix.root / "sha.log"
        real_cp = shutil.which("cp")
        real_sha = shutil.which("sha256sum")
        _make_exec(
            shim_dir / "cp",
            f"#!/bin/bash\nprintf '%s\\n' \"$*\" >> {cp_log!s}\nexec {real_cp} \"$@\"\n",
        )
        _make_exec(
            shim_dir / "sha256sum",
            f"#!/bin/bash\nprintf '%s\\n' \"$*\" >> {sha_log!s}\nexec {real_sha} \"$@\"\n",
        )
        spy_path = f"{shim_dir}:{os.environ.get('PATH', '')}"

        def assert_refused(setup_fn, cleanup_fn=None, msg_substr: str | None = None) -> None:
            cp_log.unlink(missing_ok=True)
            sha_log.unlink(missing_ok=True)
            setup_fn()
            try:
                proc = self.fix.run_gate_non_tty(
                    self.bash, path_override=spy_path, timeout=5.0,
                )
                self.assertEqual(proc.returncode, 1, proc.stderr)
                if msg_substr is not None:
                    self.assertIn(msg_substr, proc.stderr)
                self.assertFalse(cp_log.exists(), f"cp was invoked: {cp_log.read_text() if cp_log.exists() else ''}")
                self.assertFalse(sha_log.exists(), f"sha256sum was invoked: {sha_log.read_text() if sha_log.exists() else ''}")
                self.assertEqual(self.fix.leftover_snapshots(), [])
            finally:
                if cleanup_fn is not None:
                    cleanup_fn()

        fifo = self.fix.ctx / "pipe.fifo"
        assert_refused(lambda: os.mkfifo(fifo), lambda: fifo.unlink(missing_ok=True))

        sock_path = self.fix.ctx / "app.sock"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(sock_path))
        try:
            assert_refused(lambda: None)
        finally:
            sock.close()
            sock_path.unlink(missing_ok=True)

        secret = self.fix.ctx / "unreadable"
        assert_refused(
            lambda: (secret.write_text("x"), secret.chmod(0o000)),
            lambda: (secret.chmod(0o644), secret.unlink(missing_ok=True)),
            msg_substr="unreadable file",
        )

        bad_sub = self.fix.ctx / "unreadable_dir"
        assert_refused(
            lambda: (bad_sub.mkdir(), bad_sub.chmod(0o000)),
            lambda: (bad_sub.chmod(0o755), bad_sub.rmdir()),
            msg_substr="unreadable directory",
        )

        # FIFO as Dockerfile itself -> refused unhung.
        orig_df_bytes = self.fix.df.read_bytes()
        self.fix.df.unlink()
        assert_refused(
            lambda: os.mkfifo(self.fix.df),
            lambda: (self.fix.df.unlink(missing_ok=True), self.fix.df.write_bytes(orig_df_bytes)),
        )

        # Unreadable Dockerfile -> refused uncopied.
        assert_refused(
            lambda: self.fix.df.chmod(0o000),
            lambda: self.fix.df.chmod(0o644),
        )

        # Unreadable/unsearchable context directory (0444: readable, lacks +x) -> refused uncopied.
        assert_refused(
            lambda: self.fix.ctx.chmod(0o444),
            lambda: self.fix.ctx.chmod(0o755),
            msg_substr="missing or unreadable",
        )

        # Bad filenames (newline, escape, tab, non-ASCII UTF-8 bytes).
        for bad_bytes in (b"bad\nname", b"bad\x1bname", b"bad\tname", b"caf\xc3\xa9"):
            with self.subTest(bad_name=bad_bytes):
                bad_path = os.fsencode(self.fix.ctx) + b"/" + bad_bytes
                assert_refused(
                    lambda bp=bad_path: open(bp, "wb").close(),
                    lambda bp=bad_path: os.unlink(bp),
                )

        # Dockerfile with terminal escape, bidi control (U+202E), CR, NUL, DEL, and UTF-8.
        self.fix.df.write_bytes(
            b"FROM alpine\n# " + bytes([0x1B]) + b"[31mred "
            + bytes([0xE2, 0x80, 0xAE]) + b" "
            + bytes([0x0D, 0x00, 0x7F, 0xC3, 0xA9]) + b"\n",
        )
        rc, _, stderr = self.fix.run_gate_pty(self.bash, answer=b"n\n")
        self.assertEqual(rc, 1)
        # The pty line discipline translates LF to CRLF; strip that before asserting no raw CR.
        normalized = stderr.replace("\r\n", "\n")
        self.assertNotIn("\x1b", normalized)
        self.assertNotIn("\u202e", normalized)
        self.assertNotIn("\r", normalized)
        self.assertNotIn("\x00", normalized)
        self.assertNotIn("\x7f", normalized)
        self.assertIn(r"\x1b[31mred", normalized)
        self.assertIn(r"\xe2\x80\xae", normalized)
        self.assertIn(r"\x0d\x00\x7f\xc3\xa9", normalized)

    def test_sha256sum_then_find_missing_or_failing_refused_before_copy_or_question(self):
        # Empty recorded hash too, so step 1 never skips them.
        cp_log = self.fix.root / "cp-tool.log"
        real_cp = shutil.which("cp")
        real_find = shutil.which("find")
        real_sha = shutil.which("sha256sum")
        real_sort = shutil.which("sort")
        real_mktemp = shutil.which("mktemp")
        real_readlink = shutil.which("readlink")
        real_rm = shutil.which("rm")
        real_chmod = shutil.which("chmod")
        real_dirname = shutil.which("dirname")
        self.assertTrue(all([real_cp, real_find, real_sha, real_sort, real_mktemp, real_readlink, real_rm, real_chmod, real_dirname]))

        for missing_tool in ("sha256sum", "find"):
            with self.subTest(missing=missing_tool):
                tdir = self.fix.root / f"miss-{missing_tool}"
                tdir.mkdir()
                cp_log.unlink(missing_ok=True)
                _make_exec(tdir / "cp", f"#!/bin/bash\nprintf 'cp\\n' >> {cp_log!s}\nexec {real_cp} \"$@\"\n")
                for name, target in (
                    ("find", real_find), ("sha256sum", real_sha), ("sort", real_sort),
                    ("mktemp", real_mktemp), ("readlink", real_readlink),
                    ("rm", real_rm), ("chmod", real_chmod), ("dirname", real_dirname),
                ):
                    if name != missing_tool:
                        os.symlink(target, tdir / name)
                proc = self.fix.run_gate_non_tty(self.bash, path_override=str(tdir))
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertNotIn("command not found", proc.stderr)
                self.assertIn(f"{missing_tool} is required", proc.stderr)
                self.assertFalse(cp_log.exists())
                self.assertEqual(self.fix.leftover_snapshots(), [])

        for failing_tool in ("sha256sum", "find"):
            with self.subTest(failing=failing_tool):
                tdir = self.fix.root / f"fail-{failing_tool}"
                tdir.mkdir()
                cp_log.unlink(missing_ok=True)
                _make_exec(tdir / "cp", f"#!/bin/bash\nprintf 'cp\\n' >> {cp_log!s}\nexec {real_cp} \"$@\"\n")
                if failing_tool == "find":
                    # Fail only on the tree scan (-H), succeeding on -L mode check.
                    _make_exec(
                        tdir / "find",
                        f"#!/bin/bash\nif [ \"$1\" = \"-H\" ]; then exit 1; fi\nexec {real_find} \"$@\"\n",
                    )
                else:
                    _make_exec(tdir / failing_tool, "#!/bin/bash\nexit 1\n")
                proc = self.fix.run_gate_non_tty(
                    self.bash, path_override=f"{tdir}:{os.environ.get('PATH', '')}",
                )
                self.assertEqual(proc.returncode, 1, proc.stderr)
                if failing_tool == "find":
                    self.assertIn("failed to scan", proc.stderr)
                self.assertFalse(cp_log.exists())
                self.assertEqual(self.fix.leftover_snapshots(), [])

        # sha256sum exiting 0 with empty digest on file only (stdin passes) must refuse.
        bad_sha_file_dir = self.fix.root / "bad-sha-file"
        bad_sha_file_dir.mkdir()
        cp_log.unlink(missing_ok=True)
        _make_exec(bad_sha_file_dir / "cp", f"#!/bin/bash\nprintf 'cp\\n' >> {cp_log!s}\nexec {real_cp} \"$@\"\n")
        _make_exec(
            bad_sha_file_dir / "sha256sum",
            f"#!/bin/bash\nif [ \"$#\" -gt 0 ]; then exit 0; fi\nexec {real_sha} \"$@\"\n",
        )
        proc_bad_sha_file = self.fix.run_gate_non_tty(
            self.bash, path_override=f"{bad_sha_file_dir}:{os.environ.get('PATH', '')}",
        )
        self.assertEqual(proc_bad_sha_file.returncode, 1, proc_bad_sha_file.stderr)
        self.assertIn("unexpected digest", proc_bad_sha_file.stderr)
        self.assertFalse(cp_log.exists())
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # sha256sum exiting 0 with empty digest on stdin only (string hashing) must refuse.
        # It reads stdin to the end: otherwise printf can die of SIGPIPE, another refusal.
        bad_sha_str_dir = self.fix.root / "bad-sha-str"
        bad_sha_str_dir.mkdir()
        cp_log.unlink(missing_ok=True)
        _make_exec(bad_sha_str_dir / "cp", f"#!/bin/bash\nprintf 'cp\\n' >> {cp_log!s}\nexec {real_cp} \"$@\"\n")
        _make_exec(
            bad_sha_str_dir / "sha256sum",
            f"#!/bin/bash\nif [ \"$#\" -eq 0 ]; then cat >/dev/null; exit 0; fi\nexec {real_sha} \"$@\"\n",
        )
        proc_bad_sha_str = self.fix.run_gate_non_tty(
            self.bash, path_override=f"{bad_sha_str_dir}:{os.environ.get('PATH', '')}",
        )
        self.assertEqual(proc_bad_sha_str.returncode, 1, proc_bad_sha_str.stderr)
        self.assertIn("unexpected digest", proc_bad_sha_str.stderr)
        self.assertFalse(cp_log.exists())
        self.assertEqual(self.fix.leftover_snapshots(), [])

    def test_a_failing_readlink_is_refused_at_each_place_a_link_is_read(self):
        real_cp = shutil.which("cp")
        real_readlink = shutil.which("readlink")
        self.assertTrue(all([real_cp, real_readlink]))
        shim_dir = self.fix.root / "readlink-shim"
        shim_dir.mkdir()
        cp_log = self.fix.root / "cp-readlink.log"
        calls = self.fix.root / "readlink-calls.log"
        _make_exec(
            shim_dir / "cp",
            f"#!/bin/bash\nprintf 'cp\\n' >> {cp_log!s}\nexec {real_cp} \"$@\"\n",
        )
        # A plain file, so that cp runs as soon as a snapshot is taken.
        (self.fix.ctx / "plain").write_text("x", encoding="utf-8")
        ctx_link = self.fix.ctx / "app.lnk"
        real_df = self.fix.root / "Dockerfile.real"
        dockerfile_msg = f"failed to resolve link target of Dockerfile '{self.fix.df}'."

        def link_context() -> None:
            ctx_link.symlink_to("plain")

        def link_dockerfile() -> None:
            ctx_link.unlink(missing_ok=True)
            if not self.fix.df.is_symlink():
                self.fix.df.rename(real_df)
                self.fix.df.symlink_to(real_df)

        # The manifest and the snapshot refuse a Dockerfile link in the same words, so
        # whether cp ran is what tells which of the two refused.
        for site, setup, working_calls, message, copied in (
            ("manifest, context link", link_context, 0,
             f"failed to read symlink 'app.lnk' in '{self.fix.ctx}'.", False),
            ("manifest, Dockerfile", link_dockerfile, 0, dockerfile_msg, False),
            ("snapshot, Dockerfile", link_dockerfile, 1, dockerfile_msg, True),
        ):
            with self.subTest(site=site):
                self.fix.clear_tmpdir()
                cp_log.unlink(missing_ok=True)
                calls.unlink(missing_ok=True)
                setup()
                _make_exec(
                    shim_dir / "readlink",
                    f"#!/bin/bash\nprintf 'call\\n' >> {calls!s}\n"
                    f"mapfile -t seen < {calls!s}\n"
                    f"((${{#seen[@]}} <= {working_calls})) || exit 1\n"
                    f"exec {real_readlink} \"$@\"\n",
                )
                proc = self.fix.run_gate_non_tty(
                    self.bash, path_override=f"{shim_dir}:{os.environ.get('PATH', '')}",
                )
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertEqual(proc.stderr, f"REFUSING overlay build: {message}\n")
                self.assertEqual(cp_log.exists(), copied)
                self.assertEqual(self.fix.leftover_snapshots(), [])

    def test_a_link_retargeted_to_the_same_name_with_a_trailing_newline_asks_again(self):
        # Refused only if both the source's manifest and the snapshot's see the change:
        # either one matching the record is allowed without a question.
        ctx_link = self.fix.ctx / "app.lnk"
        ctx_link.symlink_to("end")
        plain_df = self.fix.root / "Dockerfile.real"
        newline_df = self.fix.root / "Dockerfile.real\n"
        self.fix.df.rename(plain_df)
        shutil.copy2(plain_df, newline_df)
        self.fix.df.symlink_to(plain_df)
        rec_hash, rec_manifest = self._allow_once()

        for link, before, after, changed in (
            (ctx_link, "end", "end\n", "app.lnk"),
            (self.fix.df, plain_df, newline_df, "Dockerfile (link)"),
        ):
            with self.subTest(changed=changed):
                link.unlink()
                link.symlink_to(after)
                try:
                    proc = self.fix.run_gate_non_tty(
                        self.bash, rec_hash=rec_hash, rec_manifest=rec_manifest,
                    )
                finally:
                    link.unlink()
                    link.symlink_to(before)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"Changed paths:\n  changed: {changed}\n---", proc.stderr)
                self.assertIn("must both be terminals", proc.stderr)

    def test_sc_overlay_snapshot_allows_matching_hash_and_removes_on_refusal(self):
        (self.fix.ctx / "data.txt").write_text("v1", encoding="utf-8")
        sub = self.fix.ctx / "sub"
        sub.mkdir()
        (sub / "nested.txt").write_text("nested", encoding="utf-8")
        h, m = self._allow_once()

        # Matching hash returns a snapshot directory unasked with no output.
        proc = self.fix.run_snapshot(self.bash, rec_hash=h)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        kv = _parse_kv(proc.stdout)
        snap = Path(kv["SNAP"])
        self.assertTrue(snap.is_dir())
        self.assertEqual(
            sorted(p.relative_to(snap).as_posix() for p in snap.rglob("*")),
            ["Dockerfile", "data.txt", "sub", "sub/nested.txt"],
        )
        self.assertEqual((snap / "data.txt").read_text(), "v1")
        self.assertEqual(kv["HASH"], h)
        self.assertEqual(kv["MANIFEST"], m)
        shutil.rmtree(snap)
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # Empty recorded hash refuses before copying.
        proc_empty = self.fix.run_snapshot(self.bash, rec_hash="")
        self.assertEqual(proc_empty.returncode, 1)
        self.assertIn("no recorded overlay hash", proc_empty.stderr)
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # Mismatched hash refuses and removes the snapshot it created.
        (self.fix.ctx / "data.txt").write_text("v2", encoding="utf-8")
        proc_bad = self.fix.run_snapshot(self.bash, rec_hash=h)
        self.assertEqual(proc_bad.returncode, 1)
        self.assertEqual(proc_bad.stdout, "")
        self.assertEqual(self.fix.leftover_snapshots(), [])

    def test_signals_failed_copy_and_caller_trap_preservation(self):
        # 1. Signals without caller trap -> exit 128+n and snapshot removed.
        for sig, expected_rc in (
            (signal.SIGINT, 130),
            (signal.SIGTERM, 143),
            (signal.SIGHUP, 129),
        ):
            with self.subTest(signal=sig.name):
                self.fix.clear_tmpdir()
                with _pty_gate(
                    [self.bash, "-c", _GATE_HARNESS, "_", str(LIB),
                     str(self.fix.ctx), str(self.fix.df), "", ""],
                    self.fix.base_env(), stdout_pipe=False,
                ) as (proc, master, _):
                    _read_pty_until(master, b"[y/N] ")
                    _wait_until_reading(proc)
                    os.killpg(proc.pid, sig)
                    rc = proc.wait(timeout=10)
                    _drain_pty(master)
                self.assertEqual(rc, expected_rc)
                self.assertEqual(self.fix.leftover_snapshots(), [])

        # 2. Failed cp -> exit 1, snapshot removed, caller EXIT trap runs.
        self.fix.clear_tmpdir()
        fail_dir = self.fix.root / "fail-cp"
        fail_dir.mkdir()
        _make_exec(fail_dir / "cp", "#!/bin/bash\nexit 1\n")
        marker_exit = self.fix.root / "exit.marker"
        trap_script = (
            'set -euo pipefail; source "$1"; '
            f'trap \'printf "EXIT\\n" > {marker_exit!s}\' EXIT; '
            'sc_overlay_gate "$2" "$3" "" ""'
        )
        proc = subprocess.run(  # noqa: S603
            [self.bash, "-c", trap_script, "_", str(LIB), str(self.fix.ctx), str(self.fix.df)],
            env=self.fix.base_env(path_override=f"{fail_dir}:{os.environ.get('PATH', '')}"),
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(self.fix.leftover_snapshots(), [])
        self.assertEqual(marker_exit.read_text(), "EXIT\n")

        # 3. Caller traps (set and unset) unchanged after return 0; EXIT trap runs on refusal.
        check_traps_script = r"""
set -euo pipefail
source "$1"
trap 'echo caller_exit' EXIT
trap 'echo caller_int' INT
before="$(trap -p EXIT INT TERM HUP)"
sc_overlay_gate "$2" "$3" "" ""
after="$(trap -p EXIT INT TERM HUP)"
rm -rf -- "$SC_OVERLAY_SNAPSHOT"
[[ "$before" == "$after" ]] || { echo "TRAPS_CHANGED"; exit 2; }
printf 'TRAPS_OK\n'
"""
        with _pty_gate(
            [self.bash, "-c", check_traps_script, "_", str(LIB),
             str(self.fix.ctx), str(self.fix.df)],
            self.fix.base_env(), stdout_pipe=True,
        ) as (proc2, master, out_r):
            _read_pty_until(master, b"[y/N] ")
            os.write(master, b"y\n")
            self.assertEqual(proc2.wait(timeout=10), 0)
            _drain_pty(master)
            out_text = os.read(out_r, 4096).decode()
        self.assertIn("TRAPS_OK", out_text)
        self.assertIn("caller_exit", out_text)
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # 4. Caller signal trap and EXIT trap run on SIGTERM and on refusal (no).
        sig_marker = self.fix.root / "sig.marker"
        sig_script = (
            'set -euo pipefail; source "$1"; '
            f'trap \'printf "TERM\\n" >> {sig_marker!s}\' TERM; '
            f'trap \'printf "EXIT\\n" >> {sig_marker!s}\' EXIT; '
            'sc_overlay_gate "$2" "$3" "" ""'
        )
        with _pty_gate(
            [self.bash, "-c", sig_script, "_", str(LIB),
             str(self.fix.ctx), str(self.fix.df)],
            self.fix.base_env(), stdout_pipe=False,
        ) as (proc3, master, _):
            _read_pty_until(master, b"[y/N] ")
            _wait_until_reading(proc3)
            os.killpg(proc3.pid, signal.SIGTERM)
            self.assertEqual(proc3.wait(timeout=10), 143)
            _drain_pty(master)
        self.assertEqual(sig_marker.read_text(), "TERM\nEXIT\n")
        self.assertEqual(self.fix.leftover_snapshots(), [])

        sig_marker.unlink()
        with _pty_gate(
            [self.bash, "-c", sig_script, "_", str(LIB),
             str(self.fix.ctx), str(self.fix.df)],
            self.fix.base_env(), stdout_pipe=False,
        ) as (proc4, master, _):
            _read_pty_until(master, b"[y/N] ")
            os.write(master, b"n\n")
            self.assertEqual(proc4.wait(timeout=10), 1)
            _drain_pty(master)
        self.assertEqual(sig_marker.read_text(), "EXIT\n")
        self.assertEqual(self.fix.leftover_snapshots(), [])

        # 5. Snapshot holding a 0555 dir with a 0444 file is still removed on refusal.
        ro_dir = self.fix.ctx / "ro_dir"
        ro_dir.mkdir()
        ro_file = ro_dir / "ro_file"
        ro_file.write_text("locked", encoding="utf-8")
        ro_file.chmod(0o444)
        ro_dir.chmod(0o555)
        try:
            rc_ro, _, stderr_ro = self.fix.run_gate_pty(self.bash, answer=b"n\n")
            self.assertEqual(rc_ro, 1, stderr_ro)
            self.assertEqual(self.fix.leftover_snapshots(), [])
        finally:
            ro_dir.chmod(0o755)
            ro_file.chmod(0o644)

    def test_special_printable_filenames_backslash_globs_dash_spaces_and_dangling_link(self):
        special_names = (
            r"a*b?c[d]\e",
            " leading and trailing ",
            "-dash",
        )
        for name in special_names:
            (self.fix.ctx / name).write_text(f"body:{name}", encoding="utf-8")
        dangling = self.fix.ctx / "dangling.lnk"
        dangling.symlink_to("/nonexistent/target")

        rc, stdout, stderr = self.fix.run_gate_pty(self.bash, answer=b"y\n")
        self.assertEqual(rc, 0, stderr)
        kv = _parse_kv(stdout)
        snap = Path(kv["SNAP"])
        self.assertEqual(
            sorted(p.relative_to(snap).as_posix() for p in snap.rglob("*")),
            sorted(["Dockerfile", *special_names, "dangling.lnk"]),
        )
        for name in special_names:
            self.assertEqual((snap / name).read_text(encoding="utf-8"), f"body:{name}")
            self.assertIn(f"added: {name}", stderr)
        self.assertTrue((snap / "dangling.lnk").is_symlink())
        self.assertEqual(os.readlink(snap / "dangling.lnk"), "/nonexistent/target")
        shutil.rmtree(snap)

        # Unchanged relaunch allows unasked, and sc_overlay_snapshot accepts it too.
        self.fix.tmpdir.chmod(0o555)
        proc = self.fix.run_gate_non_tty(
            self.bash, rec_hash=kv["HASH"], rec_manifest=kv["MANIFEST"],
        )
        self.fix.tmpdir.chmod(0o755)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(_parse_kv(proc.stdout)["SNAP"], "")

        proc_snap = self.fix.run_snapshot(self.bash, rec_hash=kv["HASH"])
        self.assertEqual(proc_snap.returncode, 0, proc_snap.stderr)
        kv_snap = _parse_kv(proc_snap.stdout)
        self.assertEqual(kv_snap["HASH"], kv["HASH"])
        shutil.rmtree(Path(kv_snap["SNAP"]))
        self.assertEqual(self.fix.leftover_snapshots(), [])


if __name__ == "__main__":
    unittest.main()
