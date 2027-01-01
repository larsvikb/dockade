# SPDX-License-Identifier: Apache-2.0
"""Unit tests for ``sc_operator_image_prepare`` and ``sc_operator_image`` in
``sandbox-lib.sh``, run under bash.

``sc_overlay_guard`` and ``sc_overlay_gate`` / ``sc_overlay_snapshot`` are tested in
their own modules (``test_overlay_guard.py``, ``test_overlay_gate.py``). These tests
wire them together with a strict ``docker`` stub (failing on any unexpected call) to
cover placement, credential warnings, staleness triggers, snapshot trap cleanup,
guard refusal handling, and stdin label builds.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "sandbox-lib.sh"

_BASH = shutil.which("bash")
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

# Strict python docker stub: fails with exit 99 on any unexpected subcommand.
_DOCKER_STUB = r"""#!/usr/bin/env python3
import base64
import json
import os
import re
import shlex
import sys
import time
from pathlib import Path

state_dir = Path(os.environ["STUB_STATE"])
log_path = Path(os.environ["STUB_LOG"])
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\n")


def fail(msg: str, code: int = 1) -> None:
    sys.stderr.write(msg + "\n")
    sys.exit(code)


def images_file() -> Path:
    return state_dir / "images.json"


def load_images() -> dict[str, dict]:
    p = images_file()
    if not p.is_file():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def save_images(data: dict[str, dict]) -> None:
    images_file().write_text(json.dumps(data, indent=2), encoding="utf-8")


if args[:2] == ["image", "inspect"]:
    fmt = None
    ref = None
    i = 2
    while i < len(args):
        if args[i] in ("-f", "--format") and i + 1 < len(args):
            fmt = args[i + 1]
            i += 2
        else:
            ref = args[i]
            i += 1
    if not fmt or not ref:
        fail("bad image inspect args", 2)
    images = load_images()
    if ref not in images:
        fail(f"No such image: {ref}", 1)
    img = images[ref]
    if "dockade.overlay.context" in fmt:
        # Renders the label template as the real CLI's raw-JSON path does, the
        # path `index .Config` forces: `with` over Config.Labels (false when absent,
        # null or empty), `index . "<key>"` giving the value or `<no value>`, then
        # the CLI's trailing newline. The image's "Labels" stands for Config.Labels.
        # The code discards this inspect's stderr and status, so a template of any
        # other shape is recorded as unmodelled for the tests to fail on.
        def render(body: str, labels: dict):
            out = b""
            for tok in re.split(r"(\{\{.*?\}\})", body):
                key = re.fullmatch(r'\{\{index \. "([^"]+)"\}\}', tok)
                if tok == r'{{"\x00"}}':
                    out += b"\x00"
                elif key and labels:
                    out += labels.get(key.group(1), "<no value>").encode("utf-8")
                elif tok:
                    return None
            return out
        shape = re.fullmatch(
            r'\{\{with \(index \.Config "Labels"\)\}\}(.*?)(?:\{\{else\}\}(.*?))?\{\{end\}\}',
            fmt,
        )
        labels = img.get("Labels") or {}
        payload = None
        if shape:
            if labels:
                payload = render(shape.group(1), labels)
            else:
                payload = render(shape.group(2) or "", {})
        if payload is None:
            (state_dir / "unmodelled_label_template.txt").write_text(fmt, encoding="utf-8")
            fail(f"stub models only the index .Config \"Labels\" template: {fmt}", 98)
        sys.stdout.buffer.write(payload + b"\n")
        sys.exit(0)
    if fmt == "{{.Id}}":
        if img.get("inspect_id_fail"):
            fail(f"inspect failed for {ref}", 1)
        sys.stdout.write(img["Id"] + "\n")
        sys.exit(0)
    fail(f"unexpected image inspect format: {fmt}", 99)

if args[:1] == ["build"]:
    if os.environ.get("STUB_BUILD_SLEEP"):
        marker = os.environ.get("STUB_BUILD_READY")
        if marker:
            Path(marker).write_text("ready", encoding="utf-8")
        time.sleep(float(os.environ["STUB_BUILD_SLEEP"]))
    iidfile = None
    tag = None
    i = 1
    while i < len(args):
        if args[i] == "--iidfile" and i + 1 < len(args):
            iidfile = args[i + 1]
            i += 2
        elif args[i] == "-t" and i + 1 < len(args):
            tag = args[i + 1]
            i += 2
        elif args[i] == "--build-arg" and i + 1 < len(args):
            i += 2
        elif args[i] == "-f" and i + 1 < len(args):
            i += 2
        elif args[i] == "--no-cache":
            i += 1
        else:
            i += 1
    target = args[-1]
    if target == "-":
        dockerfile_text = sys.stdin.read()
        (state_dir / "label_dockerfile.txt").write_text(dockerfile_text, encoding="utf-8")
        if not tag:
            fail("label build missing -t", 2)
        if os.environ.get("STUB_LABEL_BUILD_FAIL") == "1":
            fail("label build failed", 1)
        # Parse FROM and LABEL entries using shlex after joining continuations.
        joined = dockerfile_text.replace("\\\n", " ")
        from_ref = None
        labels: dict[str, str] = {}
        for line in joined.splitlines():
            line = line.strip()
            if line.startswith("FROM "):
                from_ref = line.split(None, 1)[1].strip()
            elif line.startswith("LABEL "):
                for tok in shlex.split(line[len("LABEL "):]):
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        labels[k] = v
        images = load_images()
        if not from_ref or from_ref not in images:
            fail(f"FROM ref not found: {from_ref}", 1)
        images[tag] = {
            "Id": "sha256:tagged-overlay",
            "From": from_ref,
            "Labels": labels,
        }
        save_images(images)
        sys.exit(0)

    # Snapshot build
    if os.environ.get("STUB_BUILD_FAIL") == "1":
        fail("overlay build failed", 1)
    ctx_dir = Path(target)
    if not ctx_dir.is_dir():
        fail(f"build context missing: {ctx_dir}", 1)
    snap_files = sorted(
        str(p.relative_to(ctx_dir))
        for p in ctx_dir.rglob("*")
    )
    (state_dir / "built_snapshot_path.txt").write_text(str(ctx_dir), encoding="utf-8")
    (state_dir / "built_snapshot_files.json").write_text(json.dumps(snap_files), encoding="utf-8")
    built_id = os.environ.get("STUB_BUILT_ID", "sha256:built-overlay")
    images = load_images()
    images[built_id] = {"Id": built_id, "Labels": {}}
    save_images(images)
    if iidfile:
        Path(iidfile).write_text(built_id + "\n", encoding="utf-8")
    sys.exit(0)

if args[:1] == ["tag"]:
    if len(args) != 3:
        fail(f"bad tag args: {args}", 2)
    src, dst = args[1], args[2]
    images = load_images()
    if src not in images:
        fail(f"tag source missing: {src}", 1)
    images[dst] = dict(images[src])
    save_images(images)
    sys.exit(0)

if args[:1] == ["rmi"]:
    if len(args) != 2:
        fail(f"bad rmi args: {args}", 2)
    ref = args[1]
    images = load_images()
    if ref not in images:
        fail(f"rmi missing: {ref}", 1)
    del images[ref]
    save_images(images)
    sys.exit(0)

fail(f"unexpected docker call: {args}", 99)
"""

# Harness sourcing sandbox-lib.sh and optionally stubbing gate/snapshot/guard.
_HARNESS = r"""
set -euo pipefail
source "$1"

if [[ -n "${TEST_FAIL_REAL_DIR:-}" ]]; then
    _sc_real_dir() { _SC_REAL_DIR=""; return 1; }
fi
if [[ -n "${TEST_NO_WALK_END:-}" ]]; then
    _sc_walk_path() { printf 'dir /x\0'; }
fi
if [[ -n "${TEST_PRIOR_TRAP:-}" ]]; then
    trap "$TEST_PRIOR_TRAP" EXIT
fi
if [[ -n "${TEST_PRIOR_INT_TRAP:-}" ]]; then
    trap "$TEST_PRIOR_INT_TRAP" INT
fi
traps_before="$(trap -p EXIT INT TERM HUP)"

if [[ "${TEST_STUB_GATE:-0}" == "1" ]]; then
    sc_overlay_gate() {
        local dir="$1" df="$2" rec_hash="$3" rec_manifest="$4"
        shift 4
        {
            printf 'GATE\x1f%s\x1f%s\x1f%s\x1f%s' "$dir" "$df" "$rec_hash" "$rec_manifest"
            for lo in "$@"; do printf '\x1f%s' "$lo"; done
            printf '\x1e'
        } >> "$TEST_CALLS_LOG"
        if [[ "${TEST_GATE_REFUSE:-0}" == "1" ]]; then
            echo "REFUSING overlay build: stubbed gate refusal." >&2
            exit 1
        fi
        SC_OVERLAY_HASH="${TEST_GATE_HASH:-hash-new}"
        SC_OVERLAY_MANIFEST="${TEST_GATE_MANIFEST:-dockerfile\t0644\tabc\tDockerfile}"
        if [[ "${TEST_GATE_RETURN_SNAP:-1}" == "1" ]]; then
            local snap
            snap="$(mktemp -d "${TMPDIR:-/tmp}/stub-gate-snap.XXXXXX")"
            cp -p -- "$df" "$snap/Dockerfile"
            printf '%s\n' "$snap" > "$TEST_SNAP_RECORD"
            SC_OVERLAY_SNAPSHOT="$snap"
        else
            SC_OVERLAY_SNAPSHOT=""
        fi
    }
    sc_overlay_snapshot() {
        local dir="$1" df="$2" rec_hash="$3"
        shift 3
        {
            printf 'SNAPSHOT\x1f%s\x1f%s\x1f%s' "$dir" "$df" "$rec_hash"
            for lo in "$@"; do printf '\x1f%s' "$lo"; done
            printf '\x1e'
        } >> "$TEST_CALLS_LOG"
        if [[ "${TEST_SNAPSHOT_REFUSE:-0}" == "1" ]]; then
            echo "REFUSING overlay build: stubbed snapshot refusal." >&2
            exit 1
        fi
        local snap
        snap="$(mktemp -d "${TMPDIR:-/tmp}/stub-snap.XXXXXX")"
        cp -p -- "$df" "$snap/Dockerfile"
        printf '%s\n' "$snap" > "$TEST_SNAP_RECORD"
        SC_OVERLAY_SNAPSHOT="$snap"
        SC_OVERLAY_HASH="${TEST_SNAPSHOT_HASH:-$rec_hash}"
        SC_OVERLAY_MANIFEST="${TEST_SNAPSHOT_MANIFEST:-dockerfile\t0644\tabc\tDockerfile}"
    }
fi

if [[ "${TEST_STUB_GUARD:-0}" == "1" ]]; then
    sc_overlay_guard() {
        printf 'GUARD\x1f%s\x1f%s\x1e' "$1" "$2" >> "$TEST_CALLS_LOG"
        local rc="${TEST_GUARD_RC:-0}"
        if [[ -n "${TEST_GUARD_OUT:-}" ]]; then
            printf '%s\n' "$TEST_GUARD_OUT"
        fi
        if [[ -n "${TEST_GUARD_ERR:-}" ]]; then
            printf '%s\n' "$TEST_GUARD_ERR" >&2
        fi
        return "$rc"
    }
fi

if [[ "${TEST_GUARD_VERSION_OVERRIDE:-}" != "" ]]; then
    SC_OVERLAY_GUARD_VERSION="$TEST_GUARD_VERSION_OVERRIDE"
fi

tier="$2"
workspace="$3"
base_tag="$4"
rebuild="$5"
no_cache="$6"
shift 6

sc_operator_image_prepare "$tier" "$workspace" "$base_tag" "$@"

if [[ -n "${TEST_AFTER_PREPARE_SLEEP:-}" ]]; then
    # A signal sent before the sleeping process has started can be lost to it, and bash
    # then waits the sleep out before its trap runs. So that process writes the marker.
    # A new sh, not a ( ) subshell: a subshell keeps bash's TERM handler until its exec.
    sh -c 'printf "ready\n" > "$1"; exec sleep "$2"' sh \
        "$TEST_READY_MARKER" "$TEST_AFTER_PREPARE_SLEEP"
fi

if [[ "${TEST_FAIL_BASE_BUILD:-0}" == "1" ]]; then
    false
fi

if [[ "${TEST_ONLY_PREPARE:-0}" == "1" ]]; then
    printf 'RUN_IMAGE=%s\n' "$SC_RUN_IMAGE"
    printf 'SNAP=%s\n' "$SC_OVERLAY_SNAPSHOT"
    exit 0
fi

sc_operator_image "$rebuild" "$no_cache"

if [[ "${TEST_PRINT_TRAPS:-0}" == "1" ]]; then
    traps_after="$(trap -p EXIT INT TERM HUP)"
    if [[ "$traps_after" == "$traps_before" ]]; then
        printf 'TRAPS_RESTORED=1\n'
    else
        printf 'TRAPS_RESTORED=0\n'
        printf 'TRAPS_BEFORE=%s\nTRAPS_AFTER=%s\n' "$traps_before" "$traps_after" >&2
    fi
fi

if [[ "${TEST_PRINT_REC:-0}" == "1" ]]; then
    printf 'REC_HASH=%s\n' "$_SC_OVERLAY_REC_HASH"
    printf 'REC_BASE=%s\n' "$_SC_OVERLAY_REC_BASE"
    printf 'REC_GUARD=%s\n' "$_SC_OVERLAY_REC_GUARD"
    printf 'REC_MANIFEST=%s\n' "$_SC_OVERLAY_REC_MANIFEST"
fi

if [[ "${TEST_SIGNAL_AFTER_IMAGE:-0}" == "1" ]]; then
    kill -INT $$
fi

printf 'RUN_IMAGE=%s\n' "$SC_RUN_IMAGE"
printf 'CUSTOM=%s\n' "${SC_CUSTOM_DESC:-}"
printf 'SNAP_AFTER=%s\n' "${SC_OVERLAY_SNAPSHOT:-}"
"""


def _default_signals() -> None:
    """Undo an INT or TERM the suite was started with ignored (a script's background job
    ignores INT): bash cannot trap a signal that was ignored when it started."""
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class OperatorImageTests(unittest.TestCase):
    """Placement, credential warning, gate wiring, staleness, trap cleanup, and guard
    wiring for ``sc_operator_image_prepare`` and ``sc_operator_image``."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="dockade-opimg-test-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home" / "alice"
        self.home.mkdir(parents=True)
        self.config = self.root / "config"
        self.config.mkdir()
        self.folder = self.config / "claude"
        self.workspace = self.root / "work" / "app"
        self.workspace.mkdir(parents=True)
        self.tmpdir = self.root / "tmp"
        self.tmpdir.mkdir()
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.stub = self.bin_dir / "docker"
        self.stub.write_text(_DOCKER_STUB, encoding="utf-8")
        self.stub.chmod(0o755)
        self.state = self.root / "state"
        self.state.mkdir()
        self.docker_log = self.state / "docker.log"
        self.docker_log.write_text("", encoding="utf-8")
        self.calls_log = self.state / "calls.log"
        self.calls_log.write_text("", encoding="utf-8")
        self.snap_record = self.state / "snap_path.txt"
        self.set_images({"claude-sandbox": {"Id": "sha256:base-1", "Labels": {}}})

    def set_images(self, images: dict[str, dict]) -> None:
        (self.state / "images.json").write_text(json.dumps(images, indent=2), encoding="utf-8")

    def images(self) -> dict[str, dict]:
        return json.loads((self.state / "images.json").read_text(encoding="utf-8"))

    def docker_calls(self) -> list[list[str]]:
        text = self.docker_log.read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines() if line]

    def helper_calls(self) -> list[list[str]]:
        text = self.calls_log.read_text(encoding="utf-8")
        return [rec.split("\x1f") for rec in text.split("\x1e") if rec]

    def write_df(self, text: str = "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\nRUN true\n",
                 folder: Path | None = None) -> Path:
        target_dir = folder or self.folder
        target_dir.mkdir(parents=True, exist_ok=True)
        df = target_dir / "Dockerfile"
        df.write_text(text, encoding="utf-8")
        return df

    def base_env(self, **extra: str) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("STUB_", "TEST_", "DOCKADE_", "XDG_",
                                    "SANDBOX_OVERLAY_", "ALLOW_UNSAFE_WORKSPACE"))
               and k != "CDPATH"}
        env.update(
            PATH=f"{self.bin_dir}{os.pathsep}{env['PATH']}",
            HOME=str(self.home),
            DOCKADE_CONFIG_HOME=str(self.config),
            TMPDIR=str(self.tmpdir),
            STUB_STATE=str(self.state),
            STUB_LOG=str(self.docker_log),
            TEST_CALLS_LOG=str(self.calls_log),
            TEST_SNAP_RECORD=str(self.snap_record),
            TEST_STUB_GATE="1",
            TEST_STUB_GUARD="1",
        )
        env.update(extra)
        return env

    def run_overlay(self, *, tier: str = "claude", workspace: Path | None = None,
                    base_tag: str = "claude-sandbox", rebuild: str = "false",
                    no_cache: str = "", left_out: tuple[str, ...] = ("CLAUDE.md", "settings.json"),
                    **env_over: str) -> subprocess.CompletedProcess:
        self.docker_log.write_text("", encoding="utf-8")
        self.calls_log.write_text("", encoding="utf-8")
        if self.snap_record.exists():
            self.snap_record.unlink()
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _HARNESS, "overlay_test", str(LIB), tier,
             str(workspace or self.workspace), base_tag, rebuild, no_cache, *left_out],
            capture_output=True, text=True, env=self.base_env(**env_over), timeout=60,
            preexec_fn=_default_signals)
        # The code discards the label inspect's failures, so a label template the
        # stub does not model would show only as wrong recorded values: pin it here.
        unmodelled = self.state / "unmodelled_label_template.txt"
        self.assertFalse(unmodelled.exists(),
                         "label inspect template is not the index .Config \"Labels\" form "
                         "the stub models: "
                         + (unmodelled.read_text(encoding="utf-8") if unmodelled.exists() else ""))
        return proc

    @staticmethod
    def kv(stdout: str) -> dict[str, str]:
        out: dict[str, str] = {}
        for line in stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k] = v
        return out

    # -- No Dockerfile ---------------------------------------------------------

    def test_no_dockerfile_keeps_base_tag_and_makes_zero_docker_calls(self):
        # Absent tier dir.
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.kv(proc.stdout)["RUN_IMAGE"], "claude-sandbox")
        self.assertEqual(self.kv(proc.stdout)["CUSTOM"], "")
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])

        # Existing tier dir without Dockerfile.
        self.folder.mkdir()
        (self.folder / "README.txt").write_text("hi\n", encoding="utf-8")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.kv(proc.stdout)["RUN_IMAGE"], "claude-sandbox")
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])

    # -- Placement checks ------------------------------------------------------

    def test_dangling_and_non_regular_dockerfile_refused_before_docker_or_gate(self):
        self.folder.mkdir()
        (self.folder / "Dockerfile").symlink_to(self.root / "missing")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("it is a link to nothing.", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])

        (self.folder / "Dockerfile").unlink()
        (self.folder / "Dockerfile").mkdir()
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("it is not a regular file.", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])

        (self.folder / "Dockerfile").rmdir()
        os.mkfifo(self.folder / "Dockerfile")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("it is not a regular file.", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])

        if os.geteuid() != 0:
            (self.folder / "Dockerfile").unlink()
            df = self.write_df()
            df.chmod(0o000)
            self.addCleanup(lambda p=df: p.exists() and p.chmod(0o644))
            proc = self.run_overlay()
            self.assertEqual(proc.returncode, 1)
            self.assertIn("it is not readable.", proc.stderr)
            self.assertEqual(self.docker_calls(), [])
            self.assertEqual(self.helper_calls(), [])

            df.chmod(0o644)
            locked = self.folder / "locked"
            locked.mkdir()
            locked.chmod(0o000)
            self.addCleanup(lambda p=locked: p.exists() and p.chmod(0o755))
            proc = self.run_overlay()
            self.assertEqual(proc.returncode, 1)
            self.assertIn("failed to scan build context", proc.stderr)
            self.assertEqual(self.docker_calls(), [])
            self.assertEqual(self.helper_calls(), [])
            locked.chmod(0o755)
            locked.rmdir()

    def test_workspace_and_ro_mount_refusals_hold_with_and_without_override(self):
        # Tier folder inside workspace.
        inside = self.workspace / "cfg"
        self.write_df(folder=inside / "claude")
        for env in ({}, {"ALLOW_UNSAFE_WORKSPACE": "1"}):
            with self.subTest(case="folder-in-workspace", env=env):
                proc = self.run_overlay(DOCKADE_CONFIG_HOME=str(inside), **env)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("is inside the workspace", proc.stderr)
                self.assertEqual(self.docker_calls(), [])
                self.assertEqual(self.helper_calls(), [])

        # Link on the way to the tier folder inside workspace.
        outside = self.root / "outside-tier"
        self.write_df(folder=outside)
        (self.workspace / "via").symlink_to(outside)
        self.folder.symlink_to(self.workspace / "via")
        for env in ({}, {"ALLOW_UNSAFE_WORKSPACE": "1"}):
            with self.subTest(case="folder-via-workspace", env=env):
                proc = self.run_overlay(**env)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("on the way to it is inside the workspace", proc.stderr)
                self.assertEqual(self.docker_calls(), [])
        self.folder.unlink()

        # Dockerfile symlinked into workspace.
        self.folder.mkdir()
        ws_df = self.workspace / "Dockerfile"
        ws_df.write_text("FROM alpine\n", encoding="utf-8")
        (self.folder / "Dockerfile").symlink_to(ws_df)
        for env in ({}, {"ALLOW_UNSAFE_WORKSPACE": "1"}):
            with self.subTest(case="df-in-workspace", env=env):
                proc = self.run_overlay(**env)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("is inside the workspace", proc.stderr)
                self.assertEqual(self.docker_calls(), [])
        (self.folder / "Dockerfile").unlink()

        # Dockerfile symlinked to a file inside secrets-store (ro mount refusal).
        vault = self.root / "vault"
        vault.mkdir()
        (vault / "identity.age").write_text("age\n", encoding="utf-8")
        (self.config / "secrets-store").symlink_to(vault)
        (self.folder / "Dockerfile").symlink_to(vault / "identity.age")
        for env in ({}, {"ALLOW_UNSAFE_WORKSPACE": "1"}):
            with self.subTest(case="df-in-secrets-store", env=env):
                proc = self.run_overlay(**env)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("MCP secrets store", proc.stderr)
                self.assertEqual(self.docker_calls(), [])
        (self.folder / "Dockerfile").unlink()

        # Tier folder holds a runtime dir (ro mount refusal via symlink), even when
        # Dockerfile itself links to a safe file outside it (exercises dir check).
        safe_df = self.root / "safe_df"
        safe_df.write_text("FROM alpine\n", encoding="utf-8")
        runtime = self.root / "runtime"
        runtime.mkdir()
        (runtime / "Dockerfile").symlink_to(safe_df)
        self.folder.rmdir()
        self.folder.symlink_to(runtime)
        proc = self.run_overlay(XDG_RUNTIME_DIR=str(runtime), ALLOW_UNSAFE_WORKSPACE="1")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("where host processes keep their sockets", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.folder.unlink()
        self.folder.mkdir()

        # Tier folder inside workspace with Dockerfile linked to a safe file outside.
        ws_dir = self.workspace / "cfg2"
        (ws_dir / "claude").mkdir(parents=True)
        (ws_dir / "claude" / "Dockerfile").symlink_to(safe_df)
        proc = self.run_overlay(DOCKADE_CONFIG_HOME=str(ws_dir), ALLOW_UNSAFE_WORKSPACE="1")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is inside the workspace", proc.stderr)
        self.assertEqual(self.docker_calls(), [])

    def assert_prep_refused(self, proc, what: Path, why: str):
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn(f"REFUSING operator image overlay: {what}\n", proc.stderr)
        self.assertIn(why, proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])

    def test_a_dockerfile_linked_through_a_newline_name_is_checked_where_it_lands(self):
        key = self.root / "odd\nname" / ".ssh" / "x"
        self.folder.mkdir()
        key.parent.mkdir(parents=True)
        key.write_text("FROM alpine\n", encoding="utf-8")
        (self.root / "odd").write_text("FROM alpine\n", encoding="utf-8")
        (self.folder / "Dockerfile").symlink_to(key)
        self.assert_prep_refused(self.run_overlay(), self.folder / "Dockerfile",
                                 f"{key} is credential material ('.ssh')")

    def test_a_tier_folder_whose_name_ends_in_a_newline_is_checked_as_itself(self):
        # Its sibling `v` is clean, and the Dockerfile links to a safe file, so only
        # the folder's own check can refuse.
        odd = self.root / "vault" / "v\n"
        odd.mkdir(parents=True)
        (odd.parent / "v").mkdir()
        safe_df = self.root / "safe_df"
        safe_df.write_text("FROM alpine\n", encoding="utf-8")
        (odd / "Dockerfile").symlink_to(safe_df)
        self.folder.symlink_to(odd)
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for name, why in (("secrets", "the MCP secrets directory"),
                          ("secrets-store", "the MCP secrets store"),
                          ("git-secrets", "the git service's token directory")):
            with self.subTest(name=name):
                (self.config / name).symlink_to(odd)
                self.assert_prep_refused(self.run_overlay(), self.folder,
                                         f"{odd}: {why} ({odd}) is inside it.")
                (self.config / name).unlink()
        self.assert_prep_refused(self.run_overlay(XDG_RUNTIME_DIR=str(odd)), self.folder,
                                 f"that is {odd}, where host processes keep their sockets")
        self.assert_prep_refused(self.run_overlay(HOME=str(odd)), self.folder,
                                 f"{odd}: that is your home directory.")
        (odd / ".ssh").mkdir()
        self.assert_prep_refused(self.run_overlay(), odd / ".ssh",
                                 f"{odd}/.ssh is credential material ('.ssh')")

    def test_a_dotdot_after_a_link_in_the_config_home_is_scanned_physically(self):
        # The build reads far/cfg; by name alone the scan would read the clean a/cfg.
        (self.root / "far" / "deep").mkdir(parents=True)
        folder = self.root / "far" / "cfg" / "claude"
        self.write_df(folder=folder)
        self.write_df(folder=self.root / "a" / "cfg" / "claude")
        (self.root / "a" / "link").symlink_to(self.root / "far" / "deep")
        env = {"DOCKADE_CONFIG_HOME": f"{self.root}/a/link/../cfg"}
        proc = self.run_overlay(**env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        (folder / ".ssh").mkdir()
        self.assert_prep_refused(self.run_overlay(**env), folder / ".ssh",
                                 f"{folder}/.ssh is credential material ('.ssh')")

    def test_a_path_that_cannot_be_resolved_is_refused(self):
        # Nothing on disk brings either about: the Dockerfile checks need the same access.
        self.write_df()
        self.assert_prep_refused(self.run_overlay(TEST_FAIL_REAL_DIR="1"), self.folder,
                                 "it cannot be entered.")
        self.assert_prep_refused(self.run_overlay(TEST_NO_WALK_END="1"),
                                 self.folder / "Dockerfile", "its path could not be resolved.")

    def test_credential_paths_anywhere_in_tier_folder_are_refused_before_docker_or_gate(self):
        # Top-level .ssh in tier folder.
        self.write_df()
        (self.folder / ".ssh").mkdir()
        (self.folder / ".ssh" / "id_ed25519").write_text("priv\n", encoding="utf-8")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is credential material ('.ssh')", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])
        shutil.rmtree(self.folder / ".ssh")

        # Top-level single-segment file (.netrc) and two-segment (.docker/config.json)
        # directly in the tier folder (exercises "$rel" == "$sensitive").
        (self.folder / ".netrc").write_text("machine acme password x\n", encoding="utf-8")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is credential material ('.netrc')", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])
        (self.folder / ".netrc").unlink()

        (self.folder / ".docker").mkdir()
        (self.folder / ".docker" / "config.json").write_text("{}\n", encoding="utf-8")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is credential material ('.docker/config.json')", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])
        shutil.rmtree(self.folder / ".docker")

        # Nested single-segment file tools/.netrc (exercises "$rel" == */"$sensitive").
        (self.folder / "tools").mkdir()
        (self.folder / "tools" / ".netrc").write_text("machine acme\n", encoding="utf-8")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is credential material ('.netrc')", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])
        shutil.rmtree(self.folder / "tools")

        # Nested tools/.aws inside tier folder.
        (self.folder / "tools" / ".aws").mkdir(parents=True)
        (self.folder / "tools" / ".aws" / "credentials").write_text("secret\n", encoding="utf-8")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is credential material ('.aws')", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])
        shutil.rmtree(self.folder / "tools")

        # Nested two-segment .docker/config.json.
        (self.folder / "sub" / ".docker").mkdir(parents=True)
        (self.folder / "sub" / ".docker" / "config.json").write_text("{}\n", encoding="utf-8")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is credential material ('.docker/config.json')", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])
        shutil.rmtree(self.folder / "sub")

        # Left-out names are pruned from the credential scan too (e.g. an excluded
        # directory holding .ssh is ignored, while CLAUDE.md passes normally).
        (self.folder / "CLAUDE.md").write_text("# left out\n", encoding="utf-8")
        (self.folder / "checkouts" / ".ssh").mkdir(parents=True)
        (self.folder / "checkouts" / ".ssh" / "id_ed25519").write_text("priv\n", encoding="utf-8")
        proc = self.run_overlay(left_out=("CLAUDE.md", "settings.json", "checkouts"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        shutil.rmtree(self.folder / "checkouts")
        (self.folder / "CLAUDE.md").unlink()

        # Dockerfile symlinked to a credential path outside the tier folder.
        (self.home / ".ssh").mkdir()
        (self.home / ".ssh" / "Dockerfile").write_text("FROM alpine\n", encoding="utf-8")
        (self.folder / "Dockerfile").unlink()
        (self.folder / "Dockerfile").symlink_to(self.home / ".ssh" / "Dockerfile")
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("is credential material ('.ssh')", proc.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual(self.helper_calls(), [])

    def test_plugins_and_marketplaces_excluded_from_credential_scan_and_gate(self):
        self.write_df()
        (self.folder / "plugins").write_text("a-plugin@mkt\n", encoding="utf-8")
        (self.folder / "marketplaces" / "mkt" / ".ssh").mkdir(parents=True)
        (self.folder / "marketplaces" / "mkt" / ".ssh" / "id_ed25519").write_text(
            "priv\n", encoding="utf-8")
        proc = self.run_overlay(
            left_out=("CLAUDE.md", "settings.json", "plugins", "marketplaces"),
            TEST_GATE_REFUSE="1",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("stubbed gate refusal", proc.stderr)
        self.assertEqual(self.helper_calls(), [[
            "GATE", str(self.folder), str(self.folder / "Dockerfile"), "", "",
            "CLAUDE.md", "settings.json", "plugins", "marketplaces",
        ]])

    def test_colon_in_overlay_path_is_allowed(self):
        odd = self.root / "odd:dir"
        self.write_df(folder=odd / "claude")
        proc = self.run_overlay(DOCKADE_CONFIG_HOME=str(odd))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.kv(proc.stdout)["RUN_IMAGE"], "claude-sandbox-operator")

    # -- Credential warning ----------------------------------------------------

    def test_credential_warning_all_env_arg_forms_and_non_matching_silent(self):
        df_text = "\n".join([
            "ARG BASE_IMAGE",
            "FROM ${BASE_IMAGE}",
            "# ENV COMMENTED_TOKEN=nope",
            "ENV MAX_THINKING_TOKENS=1000 GIT_AUTHOR_NAME=acme",
            "RUN echo ENV IGNORED_TOKEN=nope",
            "ENV GITHUB_TOKEN=ghp_123",
            "env AWS_SECRET my secret",
            "Env SAFE_ONE=1 DB_PASSWORD=\"two words\" OTHER=2",
            "ENV CONT_SAFE=1 \\",
            "    # comment inside continuation",
            "    API_KEY=k1",
            "ARG PLAIN_ARG NPM_TOKEN",
            "arg DEPLOY_KEY=ssh-ed25519 MULTI_SAFE=1 PASSWD",
            "",
        ])
        df = self.write_df(df_text)
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.kv(proc.stdout)["RUN_IMAGE"], "claude-sandbox-operator")

        warnings = [ln for ln in proc.stderr.splitlines() if ln.startswith("WARNING:")]
        expected = [
            (6, "GITHUB_TOKEN"),
            (7, "AWS_SECRET"),
            (8, "DB_PASSWORD"),
            (9, "API_KEY"),
            (12, "NPM_TOKEN"),
            (13, "DEPLOY_KEY"),
            (13, "PASSWD"),
        ]
        self.assertEqual(len(warnings), len(expected), proc.stderr)
        for line, (lineno, var) in zip(warnings, expected):
            with self.subTest(lineno=lineno, var=var):
                self.assertIn(f"{df}:{lineno} sets {var},", line)
                self.assertIn("write-capable credential must never be in the sandbox", line)
        for skipped in ("COMMENTED_TOKEN", "MAX_THINKING_TOKENS", "GIT_AUTHOR_NAME",
                        "IGNORED_TOKEN", "SAFE_ONE", "MULTI_SAFE", "PLAIN_ARG"):
            self.assertNotIn(skipped, proc.stderr)

    # -- Gate wiring and snapshot lifetime -------------------------------------

    def test_gate_wiring_passes_manifest_and_left_out_and_refusal_stops_before_build(self):
        df = self.write_df()
        self.set_images({
            "claude-sandbox": {"Id": "sha256:base-1", "Labels": {}},
            "claude-sandbox-operator": {
                "Id": "sha256:op-1",
                "Labels": {
                    "dockade.overlay.context": "old-hash",
                    "dockade.overlay.base": "sha256:base-1",
                    "dockade.overlay.guard": "1",
                    "dockade.overlay.manifest": "base64:" + base64.b64encode(
                        b"dockerfile\t0644\told\tDockerfile"
                    ).decode("ascii"),
                },
            },
        })
        proc = self.run_overlay(TEST_GATE_REFUSE="1")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("stubbed gate refusal", proc.stderr)
        self.assertEqual(self.helper_calls(), [[
            "GATE", str(self.folder), str(df), "old-hash",
            "dockerfile\t0644\told\tDockerfile", "CLAUDE.md", "settings.json",
        ]])
        # Only image inspect ran; no docker build or guard ran.
        self.assertEqual([c[0] for c in self.docker_calls()], ["image"])

        # "<no value>" returned by docker image inspect for missing labels is
        # normalized to empty strings across all four recorded label globals.
        self.set_images({
            "claude-sandbox": {"Id": "sha256:base-1", "Labels": {}},
            "claude-sandbox-operator": {
                "Id": "sha256:op-2",
                "Labels": {
                    "dockade.overlay.context": "<no value>",
                    "dockade.overlay.base": "<no value>",
                    "dockade.overlay.guard": "<no value>",
                    "dockade.overlay.manifest": "<no value>",
                },
            },
        })
        proc = self.run_overlay(TEST_PRINT_REC="1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.helper_calls()[0], [
            "GATE", str(self.folder), str(df), "", "", "CLAUDE.md", "settings.json",
        ])
        out = self.kv(proc.stdout)
        self.assertEqual((out["REC_HASH"], out["REC_BASE"], out["REC_GUARD"], out["REC_MANIFEST"]),
                         ("", "", "", ""))

        # An existing <base>-operator whose Config.Labels is absent, null or empty:
        # the template's `else` gives four empty fields, so the gate sees no
        # recorded hash rather than the CLI's trailing newline.
        for case, op in (("absent", {"Id": "sha256:op-nolabels"}),
                         ("null", {"Id": "sha256:op-nolabels", "Labels": None}),
                         ("empty", {"Id": "sha256:op-nolabels", "Labels": {}})):
            with self.subTest(labels=case):
                self.set_images({
                    "claude-sandbox": {"Id": "sha256:base-1", "Labels": {}},
                    "claude-sandbox-operator": op,
                })
                proc = self.run_overlay(TEST_PRINT_REC="1")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(self.helper_calls()[0], [
                    "GATE", str(self.folder), str(df), "", "", "CLAUDE.md", "settings.json",
                ])
                out = self.kv(proc.stdout)
                self.assertEqual(
                    (out["REC_HASH"], out["REC_BASE"], out["REC_GUARD"], out["REC_MANIFEST"]),
                    ("", "", "", ""))

        # Only unrelated labels: each overlay key renders `<no value>` on the CLI's
        # raw-JSON path, and all four come back empty.
        self.set_images({
            "claude-sandbox": {"Id": "sha256:base-1", "Labels": {}},
            "claude-sandbox-operator": {"Id": "sha256:op-other",
                                        "Labels": {"org.acme.widgets": "1"}},
        })
        proc = self.run_overlay(TEST_PRINT_REC="1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.helper_calls()[0], [
            "GATE", str(self.folder), str(df), "", "", "CLAUDE.md", "settings.json",
        ])
        out = self.kv(proc.stdout)
        self.assertEqual((out["REC_HASH"], out["REC_BASE"], out["REC_GUARD"], out["REC_MANIFEST"]),
                         ("", "", "", ""))

    def test_snapshot_is_built_and_removed_on_success_failure_refusal_and_signal(self):
        self.write_df()

        # 1. Success removes snapshot.
        proc = self.run_overlay()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        snap = Path(self.snap_record.read_text(encoding="utf-8").strip())
        self.assertFalse(snap.exists())
        built_path = (self.state / "built_snapshot_path.txt").read_text(encoding="utf-8").strip()
        self.assertEqual(built_path, str(snap))
        self.assertEqual(self.kv(proc.stdout)["SNAP_AFTER"], "")

        # 2. Failed overlay docker build removes snapshot.
        proc = self.run_overlay(STUB_BUILD_FAIL="1")
        self.assertEqual(proc.returncode, 1)
        snap = Path(self.snap_record.read_text(encoding="utf-8").strip())
        self.assertFalse(snap.exists())

        # 3. Guard refusal removes snapshot.
        proc = self.run_overlay(TEST_GUARD_RC="1", TEST_GUARD_OUT="Config.User: vs sandbox")
        self.assertEqual(proc.returncode, 1)
        snap = Path(self.snap_record.read_text(encoding="utf-8").strip())
        self.assertFalse(snap.exists())

        # 4. Base build failure between prepare and sc_operator_image removes snapshot.
        proc = self.run_overlay(TEST_FAIL_BASE_BUILD="1")
        self.assertEqual(proc.returncode, 1)
        snap = Path(self.snap_record.read_text(encoding="utf-8").strip())
        self.assertFalse(snap.exists())

        # 5. Prior EXIT and INT traps are restored after sc_operator_image returns
        # (disarm verified directly via trap -p and by sending SIGINT after return).
        prior_marker = self.state / "prior_trap.txt"
        int_marker = self.state / "prior_int.txt"
        proc = self.run_overlay(
            TEST_PRIOR_TRAP=f"touch '{prior_marker}'",
            TEST_PRIOR_INT_TRAP=f"touch '{int_marker}'; exit 77",
            TEST_PRINT_TRAPS="1",
            TEST_SIGNAL_AFTER_IMAGE="1",
        )
        self.assertEqual(proc.returncode, 77, proc.stderr)
        self.assertTrue(prior_marker.exists())
        self.assertTrue(int_marker.exists())
        self.assertEqual(self.kv(proc.stdout)["TRAPS_RESTORED"], "1")

        # 6. Interrupt signal during base-build window removes snapshot.
        for sig, expected_rc in ((signal.SIGINT, 130), (signal.SIGTERM, 143)):
            with self.subTest(signal=sig.name):
                self.docker_log.write_text("", encoding="utf-8")
                self.calls_log.write_text("", encoding="utf-8")
                if self.snap_record.exists():
                    self.snap_record.unlink()
                ready_marker = self.state / f"ready_{sig.name}.txt"
                child = subprocess.Popen(  # noqa: S603 (absolute path from shutil.which, fixed args)
                    [_BASH, "-c", _HARNESS, "overlay_sig", str(LIB), "claude",
                     str(self.workspace), "claude-sandbox", "false", "",
                     "CLAUDE.md", "settings.json"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    start_new_session=True, preexec_fn=_default_signals,
                    env=self.base_env(TEST_AFTER_PREPARE_SLEEP="10",
                                      TEST_READY_MARKER=str(ready_marker)),
                )
                try:
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline and not ready_marker.exists():
                        time.sleep(0.05)
                    self.assertTrue(ready_marker.exists(), "child did not reach post-prepare window")
                    os.killpg(child.pid, sig)
                    child.communicate(timeout=5)
                finally:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.communicate()
                self.assertEqual(child.returncode, expected_rc)
                snap = Path(self.snap_record.read_text(encoding="utf-8").strip())
                self.assertFalse(snap.exists(), f"snapshot leaked after {sig.name}: {snap}")

        # 7. Rebuild path via sc_overlay_snapshot (TEST_GATE_RETURN_SNAP=0, rebuild=true)
        # arms traps so failed build and SIGINT/SIGTERM remove its snapshot.
        proc = self.run_overlay(TEST_GATE_RETURN_SNAP="0", rebuild="true", STUB_BUILD_FAIL="1")
        self.assertEqual(proc.returncode, 1)
        snap = Path(self.snap_record.read_text(encoding="utf-8").strip())
        self.assertFalse(snap.exists(), f"sc_overlay_snapshot leaked on build failure: {snap}")

        for sig, expected_rc in ((signal.SIGINT, 130), (signal.SIGTERM, 143)):
            with self.subTest(rebuild_signal=sig.name):
                self.docker_log.write_text("", encoding="utf-8")
                self.calls_log.write_text("", encoding="utf-8")
                if self.snap_record.exists():
                    self.snap_record.unlink()
                ready_marker = self.state / f"ready_build_{sig.name}.txt"
                child = subprocess.Popen(  # noqa: S603 (absolute path from shutil.which, fixed args)
                    [_BASH, "-c", _HARNESS, "overlay_snap_sig", str(LIB), "claude",
                     str(self.workspace), "claude-sandbox", "true", "",
                     "CLAUDE.md", "settings.json"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    start_new_session=True, preexec_fn=_default_signals,
                    env=self.base_env(TEST_GATE_RETURN_SNAP="0",
                                      STUB_BUILD_SLEEP="10",
                                      STUB_BUILD_READY=str(ready_marker)),
                )
                try:
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline and not ready_marker.exists():
                        time.sleep(0.05)
                    self.assertTrue(ready_marker.exists(), "child did not reach docker build")
                    os.killpg(child.pid, sig)
                    child.communicate(timeout=5)
                finally:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.communicate()
                self.assertEqual(child.returncode, expected_rc)
                snap = Path(self.snap_record.read_text(encoding="utf-8").strip())
                self.assertFalse(snap.exists(), f"sc_overlay_snapshot leaked after {sig.name}: {snap}")

        # 8. Label build failure cleans up staging tag and leaves overlay untagged.
        self.set_images({"claude-sandbox": {"Id": "sha256:base-1", "Labels": {}}})
        proc = self.run_overlay(STUB_LABEL_BUILD_FAIL="1")
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("claude-sandbox-operator", self.images())
        self.assertEqual([k for k in self.images() if "staging" in k], [])

    # -- Staleness and build args ----------------------------------------------

    def test_staleness_triggers_reuse_and_per_base_tag(self):
        df = self.write_df()
        # First build.
        proc = self.run_overlay(TEST_GATE_HASH="ctx-1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = self.kv(proc.stdout)
        self.assertEqual(out["RUN_IMAGE"], "claude-sandbox-operator")
        self.assertEqual(out["CUSTOM"], f"{df} -> claude-sandbox-operator (built)")
        build_calls = [c for c in self.docker_calls() if c[0] == "build" and c[-1] != "-"]
        self.assertEqual(len(build_calls), 1)
        self.assertIn("--build-arg", build_calls[0])
        self.assertIn("BASE_IMAGE=claude-sandbox", build_calls[0])
        self.assertNotIn("--no-cache", build_calls[0])

        # Unchanged relaunch reuses without building or guarding.
        proc = self.run_overlay(TEST_GATE_RETURN_SNAP="0", TEST_GATE_HASH="ctx-1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = self.kv(proc.stdout)
        self.assertEqual(out["RUN_IMAGE"], "claude-sandbox-operator")
        self.assertEqual(out["CUSTOM"], f"{df} -> claude-sandbox-operator (reused)")
        self.assertEqual([c[0] for c in self.docker_calls()], ["image", "image"])
        self.assertEqual([c[0] for c in self.helper_calls()], ["GATE"])

        # Base image ID changed -> rebuilds without asking (uses sc_overlay_snapshot).
        imgs = self.images()
        imgs["claude-sandbox"]["Id"] = "sha256:base-2"
        self.set_images(imgs)
        proc = self.run_overlay(TEST_GATE_RETURN_SNAP="0", TEST_GATE_HASH="ctx-1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.kv(proc.stdout)["CUSTOM"], f"{df} -> claude-sandbox-operator (built)")
        self.assertEqual([c[0] for c in self.helper_calls()], ["GATE", "SNAPSHOT", "GUARD"])
        self.assertEqual(self.images()["claude-sandbox-operator"]["Labels"]["dockade.overlay.base"],
                         "sha256:base-2")

        # Guard version changed -> rebuilds without asking.
        proc = self.run_overlay(TEST_GATE_RETURN_SNAP="0", TEST_GATE_HASH="ctx-1",
                                TEST_GUARD_VERSION_OVERRIDE="2")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([c[0] for c in self.helper_calls()], ["GATE", "SNAPSHOT", "GUARD"])
        self.assertEqual(self.images()["claude-sandbox-operator"]["Labels"]["dockade.overlay.guard"], "2")

        # Reset guard version label to 1, then verify rebuild=true rebuilds even when
        # context, base_id, and guard version all match.
        imgs = self.images()
        imgs["claude-sandbox-operator"]["Labels"]["dockade.overlay.guard"] = "1"
        self.set_images(imgs)
        proc = self.run_overlay(TEST_GATE_RETURN_SNAP="0", TEST_GATE_HASH="ctx-1", rebuild="true")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([c[0] for c in self.helper_calls()], ["GATE", "SNAPSHOT", "GUARD"])
        self.assertEqual(self.kv(proc.stdout)["CUSTOM"], f"{df} -> claude-sandbox-operator (built)")

        # --no-cache rebuilds without asking and passes --no-cache to docker build.
        proc = self.run_overlay(TEST_GATE_RETURN_SNAP="0", TEST_GATE_HASH="ctx-1", no_cache="--no-cache")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        build_calls = [c for c in self.docker_calls() if c[0] == "build" and c[-1] != "-"]
        self.assertEqual(len(build_calls), 1)
        self.assertIn("--no-cache", build_calls[0])
        self.assertIn("BASE_IMAGE=claude-sandbox", build_calls[0])

        # Per-base tag (JDK variant / custom SANDBOX_IMAGE).
        imgs = self.images()
        imgs["claude-sandbox-jdk21"] = {"Id": "sha256:jdk-1", "Labels": {}}
        self.set_images(imgs)
        proc = self.run_overlay(base_tag="claude-sandbox-jdk21")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.kv(proc.stdout)["RUN_IMAGE"], "claude-sandbox-jdk21-operator")
        self.assertIn("claude-sandbox-jdk21-operator", self.images())
        self.assertIn("claude-sandbox-operator", self.images())

    # -- Guard wiring and labelling --------------------------------------------

    def test_guard_refusal_names_differences_leaves_untagged_and_relaunch_rebuilds(self):
        self.write_df()
        proc = self.run_overlay(
            TEST_GUARD_RC="1",
            TEST_GUARD_OUT="Config.Entrypoint: [\"/a\"] vs [\"/b\"]\nConfig.User: \"\" vs \"sandbox\"",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("boundary differences", proc.stderr)
        self.assertNotIn("could not compare", proc.stderr)
        self.assertIn('Config.Entrypoint: ["/a"] vs ["/b"]', proc.stderr)
        self.assertIn('Config.User: "" vs "sandbox"', proc.stderr)
        self.assertNotIn("claude-sandbox-operator", self.images())
        tag_calls = [c for c in self.docker_calls() if c[0] == "tag"]
        self.assertEqual(tag_calls, [])

        # Guard error (rc=2) also refuses and leaves untagged.
        proc = self.run_overlay(TEST_GUARD_RC="2", TEST_GUARD_ERR="ERROR: cp failed")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("could not compare", proc.stderr)
        self.assertNotIn("claude-sandbox-operator", self.images())

        # Relaunch after refusal builds and tags once guard passes.
        proc = self.run_overlay(TEST_GUARD_RC="0")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("claude-sandbox-operator", self.images())

    def test_guard_pass_labels_via_stdin_and_round_trips_real_gate_manifest(self):
        # Use real sc_overlay_gate and sc_overlay_snapshot (TEST_STUB_GATE=0) with a
        # multi-line manifest to verify base64 encoding and decoding round-trip cleanly.
        self.write_df()
        (self.folder / "helper.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        (self.folder / "CLAUDE.md").write_text("# left out\n", encoding="utf-8")

        # Compute hash off-terminal first (refused, prints SANDBOX_OVERLAY_ALLOW=<hash>).
        refused = self.run_overlay(TEST_STUB_GATE="0")
        self.assertEqual(refused.returncode, 1)
        m = re.search(r"SANDBOX_OVERLAY_ALLOW=([0-9a-f]{64})", refused.stderr)
        self.assertIsNotNone(m, refused.stderr)
        ctx_hash = m.group(1)

        built = self.run_overlay(TEST_STUB_GATE="0", SANDBOX_OVERLAY_ALLOW=ctx_hash)
        self.assertEqual(built.returncode, 0, built.stderr)
        snap_files = json.loads((self.state / "built_snapshot_files.json").read_text(encoding="utf-8"))
        self.assertIn("Dockerfile", snap_files)
        self.assertIn("helper.sh", snap_files)
        self.assertNotIn("CLAUDE.md", snap_files)

        labels = self.images()["claude-sandbox-operator"]["Labels"]
        self.assertEqual(labels["dockade.overlay.base"], "sha256:base-1")
        self.assertEqual(labels["dockade.overlay.guard"], "1")
        self.assertEqual(labels["dockade.overlay.context"], ctx_hash)
        self.assertTrue(labels["dockade.overlay.manifest"].startswith("base64:"), labels)
        # Staging tag was cleaned up.
        self.assertEqual([k for k in self.images() if "staging" in k], [])

        # Relaunch with matching context reuses silently without SANDBOX_OVERLAY_ALLOW.
        reused = self.run_overlay(TEST_STUB_GATE="0")
        self.assertEqual(reused.returncode, 0, reused.stderr)
        self.assertIn("(reused)", self.kv(reused.stdout)["CUSTOM"])

        # Edit helper.sh -> real gate compares against decoded recorded_manifest and
        # names "changed: helper.sh" (not "added: helper.sh").
        (self.folder / "helper.sh").write_text("#!/bin/sh\necho changed\n", encoding="utf-8")
        changed = self.run_overlay(TEST_STUB_GATE="0")
        self.assertEqual(changed.returncode, 1)
        self.assertIn("changed: helper.sh", changed.stderr)
        self.assertNotIn("added: helper.sh", changed.stderr)


if __name__ == "__main__":
    unittest.main()
