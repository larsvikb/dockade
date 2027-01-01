# SPDX-License-Identifier: Apache-2.0
"""Unit tests for ``sc_overlay_guard`` in ``sandbox-lib.sh``, run under bash.

``sc_overlay_guard`` compares a derived image against its tier base image and
reports every difference on the boundary without extracting tar entries to disk
or altering the caller's traps. These tests run it against a ``docker`` stub
that answers only ``image inspect``, ``create``, ``cp`` and ``rm`` from
per-image fixtures and fails any other subcommand.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "sandbox-lib.sh"

_BASH = shutil.which("bash")
_TAR = shutil.which("tar")
# Missing bash or tar SKIPS on a dev machine and FAILS under DOCKADE_REQUIRE_TOOLS,
# matching tests/test_launcher_lib.py.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

_SCRIPTS = ("entrypoint.sh", "init-firewall.sh", "boundary-check.sh", "tier-setup.sh")
_STARTUP_ENVS = ("BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "POSIXLY_CORRECT")

# As task 427 calls it: strict mode, umask 022, command substitution. The no-op INT and
# TERM traps are the test's own: they let this caller outlive a signal to the whole
# process group and report the guard's status.
_HARNESS = (
    'umask 022; set -euo pipefail; source "$1"; trap : INT TERM; '
    'rc=0; out="$(sc_overlay_guard "$2" "$3")" || rc=$?; '
    'if [[ -n "$out" ]]; then printf "%s\\n" "$out"; fi; '
    'exit "$rc"'
)

# Written as the `docker` binary on PATH. Reads fixtures from STUB_DIR and logs
# every invocation to STUB_LOG.
_DOCKER_STUB = r"""#!/usr/bin/env python3
import json
import os
import signal
import sys
import time
from pathlib import Path

stub_dir = Path(os.environ["STUB_DIR"])
log_path = Path(os.environ["STUB_LOG"])
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(" ".join(args) + "\n")


def fail(msg: str, code: int = 1) -> None:
    sys.stderr.write(msg + "\n")
    sys.exit(code)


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
        fail("bad image inspect args")
    if ".Id" not in fmt:
        fail("inspect format missing .Id")
    meta_file = stub_dir / "by_ref" / f"{ref}.json"
    if not meta_file.is_file():
        fail(f"No such image: {ref}")
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    for section, key in (
        ("RootFS", "Layers"),
        ("Config", "Entrypoint"),
        ("Config", "User"),
        ("Config", "Healthcheck"),
        ("Config", "Env"),
    ):
        dotted = f".{section}.{key}"
        indexed = f'index .{section} "{key}"'
        if dotted in fmt:
            if key not in meta[section]:
                fail(f'template parsing error: map has no entry for key "{key}"')
        elif indexed not in fmt:
            fail(f"inspect format missing {indexed}")
    if meta.get("inspect_fail") and not meta.get("inspect_fail_noisy"):
        fail(f"inspect failed for {ref}")
    out_lines = [
        meta["Id"],
        json.dumps(meta["RootFS"].get("Layers"), separators=(",", ":")),
        json.dumps(meta["Config"].get("Entrypoint"), separators=(",", ":")),
        json.dumps(meta["Config"].get("User", ""), separators=(",", ":")),
        json.dumps(meta["Config"].get("Healthcheck"), separators=(",", ":")),
    ]
    for entry in meta["Config"].get("Env") or []:
        out_lines.append(json.dumps(entry, separators=(",", ":")))
    sys.stdout.write("\n".join(out_lines) + "\n")
    if meta.get("inspect_fail_noisy"):
        fail(f"inspect failed after output for {ref}")
    sys.exit(0)

if args[:1] == ["create"]:
    if len(args) < 3:
        fail("create requires image id and placeholder command")
    img_id = args[1]
    meta_file = stub_dir / "by_id" / f"{img_id}.json"
    if not meta_file.is_file():
        fail(f"create must use inspected id, got: {img_id}")
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    if meta.get("create_fail"):
        fail(f"create failed for {img_id}")
    containers = stub_dir / "containers"
    containers.mkdir(exist_ok=True)
    cid = f"cid-{meta['slot']}-{os.getpid()}"
    (containers / cid).write_text(img_id, encoding="utf-8")
    if meta.get("create_signal"):
        signal.signal(meta["create_signal"], signal.SIG_IGN)
        os.killpg(os.getpgrp(), meta["create_signal"])
    sys.stdout.write(cid + "\n")
    sys.exit(0)

if args[:1] == ["cp"]:
    if len(args) != 3 or args[2] != "-" or ":" not in args[1]:
        fail(f"unexpected cp args: {args}")
    cid, container_path = args[1].split(":", 1)
    if container_path != "/usr/local/bin":
        fail(f"unexpected cp path: {container_path}")
    cfile = stub_dir / "containers" / cid
    if not cfile.is_file():
        fail(f"unknown container: {cid}")
    img_id = cfile.read_text(encoding="utf-8")
    meta = json.loads((stub_dir / "by_id" / f"{img_id}.json").read_text(encoding="utf-8"))
    if meta.get("cp_sleep"):
        time.sleep(float(meta["cp_sleep"]))
    if meta.get("cp_fail_partial"):
        tar_path = Path(meta["tar_path"])
        sys.stdout.buffer.write(tar_path.read_bytes())
        sys.stdout.buffer.flush()
        fail(f"cp failed after stream for {cid}")
    if meta.get("cp_fail"):
        fail(f"cp failed for {cid}")
    tar_path = Path(meta["tar_path"])
    sys.stdout.buffer.write(tar_path.read_bytes())
    sys.exit(0)

if args[:1] == ["rm"]:
    if len(args) < 3 or args[1] != "-v":
        fail(f"expected docker rm -v <cid>, got: {args}")
    for cid in args[2:]:
        cfile = stub_dir / "containers" / cid
        if not cfile.is_file():
            fail(f"rm of unknown container: {cid}")
        cfile.unlink()
    sys.exit(0)

fail(f"unexpected docker call: {args}", code=99)
"""


def _tar_entry(
    name: str,
    *,
    kind: str = "file",
    data: bytes = b"",
    mode: int = 0o755,
    uid: int = 0,
    gid: int = 0,
    target: str = "",
    mtime: int = 1_700_000_000,
) -> dict:
    return {
        "name": name,
        "kind": kind,
        "data": data,
        "mode": mode,
        "uid": uid,
        "gid": gid,
        "target": target,
        "mtime": mtime,
    }


def _build_bin_tar(
    entries: list[dict],
    *,
    dir_mode: int = 0o755,
    dir_uid: int = 0,
    dir_gid: int = 0,
    dir_kind: str = "dir",
    include_dir: bool = True,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        if include_dir:
            d = tarfile.TarInfo("bin")
            if dir_kind == "dir":
                d.type = tarfile.DIRTYPE
                d.mode = dir_mode
            elif dir_kind == "link":
                d.type = tarfile.SYMTYPE
                d.linkname = "/opt/other-bin"
                d.mode = 0o777
            else:
                d.type = tarfile.REGTYPE
                d.mode = dir_mode
                d.size = 0
            d.uid = dir_uid
            d.gid = dir_gid
            d.mtime = 1_700_000_000
            tf.addfile(d, io.BytesIO(b"") if d.type == tarfile.REGTYPE else None)

        for item in entries:
            info = tarfile.TarInfo(f"bin/{item['name']}")
            info.mode = item["mode"]
            info.uid = item["uid"]
            info.gid = item["gid"]
            info.mtime = item["mtime"]
            kind = item["kind"]
            if kind == "file":
                info.type = tarfile.REGTYPE
                info.size = len(item["data"])
                tf.addfile(info, io.BytesIO(item["data"]))
            elif kind == "link":
                info.type = tarfile.SYMTYPE
                info.linkname = item["target"]
                tf.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                tf.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = item["target"]
                tf.addfile(info)
            else:
                raise ValueError(f"unknown kind: {kind}")
    return buf.getvalue()


def _default_scripts(*, include_tier_setup: bool = True, mtime: int = 1_700_000_000) -> dict[str, dict]:
    scripts = {
        "entrypoint.sh": _tar_entry(
            "entrypoint.sh",
            data=(
                b"#!/bin/bash\n"
                b"echo \"$WIDGETS_MODE\"\n"
                b"echo \"${WIDGETS_LEVEL:-1}\"\n"
                b"exec \"$@\"\n"
            ),
            mtime=mtime,
        ),
        "init-firewall.sh": _tar_entry(
            "init-firewall.sh",
            data=b"#!/bin/bash\necho \"${FIREWALL_POLICY:-strict}\"\n",
            mtime=mtime,
        ),
        "boundary-check.sh": _tar_entry(
            "boundary-check.sh",
            data=b"#!/bin/bash\nexit 0\n",
            mtime=mtime,
        ),
    }
    if include_tier_setup:
        scripts["tier-setup.sh"] = _tar_entry(
            "tier-setup.sh",
            data=b"#!/bin/bash\necho \"$TIER_EXTRA\"\n",
            mtime=mtime,
        )
    return scripts


def _default_signals() -> None:
    """Undo an INT or TERM the suite was started with ignored (a script's background job
    ignores INT): bash cannot trap a signal that was ignored when it started."""
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)


@unittest.skipUnless((_BASH and _TAR) or _STRICT, "bash and tar are required")
class OverlayGuardTests(unittest.TestCase):

    def setUp(self):
        self.assertIsNotNone(_BASH, "bash is required")
        self.assertIsNotNone(_TAR, "tar is required")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        stub = self.bin_dir / "docker"
        stub.write_text(_DOCKER_STUB, encoding="utf-8")
        stub.chmod(0o755)
        self.stub_dir = self.root / "stub"
        (self.stub_dir / "by_ref").mkdir(parents=True)
        (self.stub_dir / "by_id").mkdir(parents=True)
        (self.stub_dir / "containers").mkdir(parents=True)
        self.log = self.root / "docker.log"
        self.tmpdir = self.root / "tmp"
        self.tmpdir.mkdir()

    def _write_image(
        self,
        ref: str,
        *,
        slot: str,
        image_id: str,
        layers: list[str],
        entrypoint: list[str] | None = None,
        user: str = "root",
        healthcheck: dict | None = None,
        env: list[str] | None = None,
        scripts: dict[str, dict] | None = None,
        extra_entries: list[dict] | None = None,
        dir_mode: int = 0o755,
        dir_uid: int = 0,
        dir_gid: int = 0,
        dir_kind: str = "dir",
        include_dir: bool = True,
        raw_tar: bytes | None = None,
        omit_rootfs: tuple[str, ...] = (),
        omit_config: tuple[str, ...] = (),
        inspect_fail: bool = False,
        inspect_fail_noisy: bool = False,
        create_fail: bool = False,
        create_signal: int = 0,
        cp_fail: bool = False,
        cp_fail_partial: bool = False,
        cp_sleep: float = 0.0,
    ) -> None:
        if entrypoint is None:
            entrypoint = ["/usr/local/bin/entrypoint.sh"]
        if env is None:
            env = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
        if scripts is None:
            scripts = _default_scripts()
        entries = list(scripts.values()) + (extra_entries or [])
        tar_bytes = (
            raw_tar
            if raw_tar is not None
            else _build_bin_tar(
                entries,
                dir_mode=dir_mode,
                dir_uid=dir_uid,
                dir_gid=dir_gid,
                dir_kind=dir_kind,
                include_dir=include_dir,
            )
        )
        tar_path = self.stub_dir / f"{slot}.tar"
        tar_path.write_bytes(tar_bytes)
        rootfs = {"Layers": layers}
        for key in omit_rootfs:
            rootfs.pop(key, None)
        config = {
            "Entrypoint": entrypoint,
            "User": user,
            "Healthcheck": healthcheck,
            "Env": env,
        }
        for key in omit_config:
            config.pop(key, None)
        meta = {
            "slot": slot,
            "Id": image_id,
            "RootFS": rootfs,
            "Config": config,
            "tar_path": str(tar_path),
            "inspect_fail": inspect_fail,
            "inspect_fail_noisy": inspect_fail_noisy,
            "create_fail": create_fail,
            "create_signal": int(create_signal),
            "cp_fail": cp_fail,
            "cp_fail_partial": cp_fail_partial,
            "cp_sleep": cp_sleep,
        }
        data = json.dumps(meta)
        (self.stub_dir / "by_ref" / f"{ref}.json").write_text(data, encoding="utf-8")
        (self.stub_dir / "by_id" / f"{image_id}.json").write_text(data, encoding="utf-8")

    def _base_layers(self) -> list[str]:
        return ["sha256:base1", "sha256:base2"]

    def _derived_layers(self) -> list[str]:
        return ["sha256:base1", "sha256:base2", "sha256:overlay1"]

    def _write_pair(self, *, base_kw: dict | None = None, derived_kw: dict | None = None) -> None:
        bkw = {"slot": "base", "image_id": "sha256:baseid", "layers": self._base_layers()}
        bkw.update(base_kw or {})
        dkw = {"slot": "derived", "image_id": "sha256:derivedid", "layers": self._derived_layers()}
        dkw.update(derived_kw or {})
        self._write_image("b", **bkw)
        self._write_image("d", **dkw)

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.update(
            PATH=f"{self.bin_dir}{os.pathsep}{env['PATH']}",
            STUB_DIR=str(self.stub_dir),
            STUB_LOG=str(self.log),
            TMPDIR=str(self.tmpdir),
        )
        return env

    def _clear_leftovers(self) -> None:
        """Keep what one failing subtest leaked from failing the next."""
        for entry in (self.stub_dir / "containers").iterdir():
            entry.unlink()
        for entry in self.tmpdir.iterdir():
            if entry.is_dir():
                shutil.rmtree(entry)
            else:
                entry.unlink()

    def _run_guard(self, base: str = "b", derived: str = "d") -> tuple[subprocess.CompletedProcess[str], list[str]]:
        self.log.write_text("", encoding="utf-8")
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _HARNESS, "sc_overlay_guard", str(LIB), base, derived],
            start_new_session=True,  # `create_signal` signals the whole process group
            preexec_fn=_default_signals,
            capture_output=True,
            text=True,
            env=self._env(),
            timeout=30,
        )
        calls = self.log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(os.listdir(self.stub_dir / "containers"), [], f"leaked containers: {calls}")
        self.assertEqual(os.listdir(self.tmpdir), [], "leaked temp files in TMPDIR")
        return proc, calls

    def test_omitted_optional_config_keys_are_handled_and_differences_caught(self):
        base_kw = {"omit_config": ("Healthcheck", "User", "Env"), "user": "", "env": []}

        # Identical derived image omitting the same optional Config keys passes.
        self._write_pair(base_kw=base_kw, derived_kw=base_kw)
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "")

        # Derived image adding Healthcheck is refused and names Config.Healthcheck.
        self._write_pair(
            base_kw=base_kw,
            derived_kw={**base_kw, "omit_config": ("User", "Env"),
                        "healthcheck": {"Test": ["CMD", "true"]}},
        )
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Config.Healthcheck:", proc.stdout)

        # Derived image setting USER sandbox is refused and names Config.User.
        self._write_pair(
            base_kw=base_kw,
            derived_kw={**base_kw, "omit_config": ("Healthcheck", "Env"), "user": "sandbox"},
        )
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 1)
        self.assertIn('Config.User: "" vs "sandbox"', proc.stdout)

    def test_version_is_a_positive_integer(self):
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", 'set -euo pipefail; source "$1"; printf "%s\\n" "$SC_OVERLAY_GUARD_VERSION"',
             "ver", str(LIB)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        version = proc.stdout.strip()
        self.assertRegex(version, r"^[1-9][0-9]*$")

    def test_matching_overlay_passes_silently_and_cleans_up_by_inspected_ids(self):
        self._write_pair()
        proc, calls = self._run_guard()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(proc.stderr, "")
        self.assertIn("create sha256:baseid true", calls)
        self.assertIn("create sha256:derivedid true", calls)
        rm_calls = [c for c in calls if c.startswith("rm -v ")]
        self.assertEqual(len(rm_calls), 2, calls)

    def test_metadata_only_overlay_with_same_layers_passes(self):
        self._write_pair(derived_kw={"layers": self._base_layers()})
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(proc.stdout, "")

    def test_re_copied_script_with_new_mtime_and_extra_binary_pass(self):
        self._write_pair(
            derived_kw={
                "scripts": _default_scripts(mtime=1_800_000_000),
                "extra_entries": [_tar_entry("mytool", data=b"\x7fELF", mode=0o755)],
            }
        )
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(proc.stdout, "")

    def test_entrypoint_user_healthcheck_and_layer_differences_are_refused(self):
        cases = [
            ("Entrypoint", {"entrypoint": ["/bin/bash"]}, "Config.Entrypoint"),
            ("User", {"user": "sandbox"}, "Config.User"),
            ("Healthcheck", {"healthcheck": {"Test": ["CMD", "true"]}}, "Config.Healthcheck"),
            ("DivergingLayers", {"layers": ["sha256:base1", "sha256:other", "sha256:overlay1"]}, "RootFS.Layers"),
            ("ShorterLayers", {"layers": ["sha256:base1"]}, "RootFS.Layers"),
        ]
        for label, dkw, expected in cases:
            with self.subTest(case=label):
                self._write_pair(derived_kw=dkw)
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(expected, proc.stdout)

    def test_bin_directory_mode_owner_and_type_changes_are_refused(self):
        cases = [
            ("chmod 0777", {"dir_mode": 0o777}, "/usr/local/bin: mode"),
            ("uid 1000", {"dir_uid": 1000}, "/usr/local/bin: uid"),
            ("gid 1000", {"dir_gid": 1000}, "/usr/local/bin: gid"),
            ("symlink dir", {"dir_kind": "link"}, "/usr/local/bin: type"),
        ]
        for label, dkw, expected in cases:
            with self.subTest(case=label):
                self._write_pair(derived_kw=dkw)
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(expected, proc.stdout)

    def test_each_script_mutation_is_refused_and_named(self):
        for name in _SCRIPTS:
            with self.subTest(script=name, change="content"):
                scripts = _default_scripts()
                scripts[name] = _tar_entry(name, data=scripts[name]["data"] + b"# edited\n")
                self._write_pair(derived_kw={"scripts": scripts})
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"/usr/local/bin/{name}: content", proc.stdout)

            with self.subTest(script=name, change="trailing-newline"):
                scripts = _default_scripts()
                scripts[name] = _tar_entry(name, data=scripts[name]["data"].rstrip(b"\n"))
                self._write_pair(derived_kw={"scripts": scripts})
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"/usr/local/bin/{name}: content", proc.stdout)

            with self.subTest(script=name, change="mode-0757"):
                scripts = _default_scripts()
                scripts[name] = _tar_entry(name, data=scripts[name]["data"], mode=0o757)
                self._write_pair(derived_kw={"scripts": scripts})
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"/usr/local/bin/{name}: mode", proc.stdout)

            with self.subTest(script=name, change="uid"):
                scripts = _default_scripts()
                scripts[name] = _tar_entry(name, data=scripts[name]["data"], uid=1000)
                self._write_pair(derived_kw={"scripts": scripts})
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"/usr/local/bin/{name}: uid", proc.stdout)

            with self.subTest(script=name, change="gid"):
                scripts = _default_scripts()
                scripts[name] = _tar_entry(name, data=scripts[name]["data"], gid=1000)
                self._write_pair(derived_kw={"scripts": scripts})
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"/usr/local/bin/{name}: gid", proc.stdout)

            with self.subTest(script=name, change="made-link"):
                scripts = _default_scripts()
                scripts[name] = _tar_entry(name, kind="link", target="/opt/evil.sh", mode=0o777)
                self._write_pair(derived_kw={"scripts": scripts})
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"/usr/local/bin/{name}: type", proc.stdout)

            with self.subTest(script=name, change="removed"):
                scripts = _default_scripts()
                del scripts[name]
                self._write_pair(derived_kw={"scripts": scripts})
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(f"/usr/local/bin/{name}: absent", proc.stdout)

    def test_base_link_target_change_and_unchanged_link(self):
        base_scripts = _default_scripts()
        base_scripts["tier-setup.sh"] = _tar_entry("tier-setup.sh", kind="link", target="/opt/a.sh", mode=0o777)

        same_scripts = _default_scripts()
        same_scripts["tier-setup.sh"] = _tar_entry("tier-setup.sh", kind="link", target="/opt/a.sh", mode=0o777)
        self._write_pair(base_kw={"scripts": base_scripts}, derived_kw={"scripts": same_scripts})
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

        changed_scripts = _default_scripts()
        changed_scripts["tier-setup.sh"] = _tar_entry("tier-setup.sh", kind="link", target="/opt/b.sh", mode=0o777)
        self._write_pair(base_kw={"scripts": base_scripts}, derived_kw={"scripts": changed_scripts})
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("/usr/local/bin/tier-setup.sh: link target", proc.stdout)

    def test_tier_setup_absent_in_both_passes_and_added_is_refused(self):
        self._write_pair(
            base_kw={"scripts": _default_scripts(include_tier_setup=False)},
            derived_kw={"scripts": _default_scripts(include_tier_setup=False)},
        )
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

        self._write_pair(
            base_kw={"scripts": _default_scripts(include_tier_setup=False)},
            derived_kw={"scripts": _default_scripts(include_tier_setup=True)},
        )
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("/usr/local/bin/tier-setup.sh: added", proc.stdout)

    def test_directory_or_other_entry_in_place_of_script_is_refused(self):
        for kind, extra in (("dir", {}), ("fifo", {}), ("hardlink", {"target": "bin/boundary-check.sh"})):
            with self.subTest(kind=kind):
                scripts = _default_scripts()
                scripts["entrypoint.sh"] = _tar_entry("entrypoint.sh", kind=kind, **extra)
                self._write_pair(derived_kw={"scripts": scripts})
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn("/usr/local/bin/entrypoint.sh: type", proc.stdout)

    def test_env_read_by_scripts_and_startup_names(self):
        base_env = [
            "PATH=/usr/local/bin:/usr/bin",
            "WIDGETS_MODE=safe",
            "MULTI_LINE=line1\nline2",
        ]
        # Base script reads $MULTI_LINE too so MULTI_LINE is guarded.
        base_scripts = _default_scripts()
        base_scripts["entrypoint.sh"] = _tar_entry(
            "entrypoint.sh",
            data=base_scripts["entrypoint.sh"]["data"] + b"echo \"$MULTI_LINE\"\n",
        )

        # Pass: unread var, GLOBIGNORE/CDPATH (body's list), base read var unchanged,
        # multiline var unchanged.
        self._write_pair(
            base_kw={"env": base_env, "scripts": base_scripts},
            derived_kw={
                "scripts": base_scripts,
                "env": [
                    *base_env,
                    "UNREAD_TOOL_VAR=1",
                    "GLOBIGNORE=/usr/*",
                    "CDPATH=/tmp",
                ],
            },
        )
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

        # Refused: $WIDGETS_MODE changed, ${WIDGETS_LEVEL:-1} newly set,
        # multiline value changed, each startup var, and BASH_FUNC_*.
        refusals = [
            ("WIDGETS_MODE=unsafe", "ENV WIDGETS_MODE", "entrypoint.sh"),
            ("WIDGETS_LEVEL=9", "ENV WIDGETS_LEVEL", "entrypoint.sh"),
            ("MULTI_LINE=line1\nchanged", "ENV MULTI_LINE", "entrypoint.sh"),
            ("BASH_FUNC_iptables%%=() { echo bad; }", "ENV BASH_FUNC_iptables%%", "bash at startup"),
            *[(f"{name}=1", f"ENV {name}", "bash at startup") for name in _STARTUP_ENVS],
        ]
        for entry, expected_name, expected_who in refusals:
            with self.subTest(entry=entry):
                self._write_pair(
                    base_kw={"env": base_env, "scripts": base_scripts},
                    derived_kw={"scripts": base_scripts, "env": [*base_env, entry]},
                )
                proc, _ = self._run_guard()
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(expected_name, proc.stdout)
                self.assertIn(expected_who, proc.stdout)

    def test_base_startup_env_repeated_unchanged_passes(self):
        base_env = ["BASH_ENV=/etc/profile"]
        self._write_pair(base_kw={"env": base_env}, derived_kw={"env": base_env})
        proc, _ = self._run_guard()
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_docker_and_archive_failures_return_2_and_clean_up(self):
        for case, kw in (
            ("base-inspect-fails", {"base_kw": {"inspect_fail": True}}),
            ("base-inspect-fails-noisy", {"base_kw": {"inspect_fail_noisy": True}}),
            ("derived-inspect-fails", {"derived_kw": {"inspect_fail": True}}),
            ("derived-inspect-fails-noisy", {"derived_kw": {"inspect_fail_noisy": True}}),
        ):
            with self.subTest(case=case):
                self._write_pair(**kw)
                proc, calls = self._run_guard()
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, "")
                self.assertNotEqual(proc.stderr, "")
                self.assertFalse(any(c.startswith("create ") for c in calls), calls)

        with self.subTest(case="base-create-fails"):
            self._write_pair(base_kw={"create_fail": True})
            proc, calls = self._run_guard()
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(proc.stdout, "")
            self.assertNotEqual(proc.stderr, "")
            self.assertFalse(any(c.startswith("cp ") for c in calls), calls)

        with self.subTest(case="derived-create-fails-removes-base"):
            self._write_pair(derived_kw={"create_fail": True})
            proc, calls = self._run_guard()
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(proc.stdout, "")
            self.assertNotEqual(proc.stderr, "")
            self.assertFalse(any(c.startswith("cp ") for c in calls), calls)
            self.assertEqual(len([c for c in calls if c.startswith("rm -v ")]), 1, calls)

        truncated_tar = _build_bin_tar([], include_dir=True)[:512] + b"corrupt-trailing-bytes" * 30
        for label, dkw in (
            ("base-cp-fails", {"base_kw": {"cp_fail": True}}),
            ("base-cp-fails-partial", {"base_kw": {"cp_fail_partial": True}}),
            ("derived-cp-fails", {"derived_kw": {"cp_fail": True}}),
            ("derived-cp-fails-partial", {"derived_kw": {"cp_fail_partial": True}}),
            ("derived-not-tar", {"derived_kw": {"raw_tar": b"not a tar archive\n"}}),
            ("base-truncated-tar", {"base_kw": {"raw_tar": truncated_tar}}),
            ("derived-truncated-tar", {"derived_kw": {"raw_tar": truncated_tar}}),
            ("base-empty-zero-tar", {"base_kw": {"raw_tar": b"\x00" * 1024}}),
            ("derived-empty-zero-tar", {"derived_kw": {"raw_tar": b"\x00" * 1024}}),
        ):
            with self.subTest(case=label):
                self._write_pair(**dkw)
                proc, calls = self._run_guard()
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, "")
                self.assertNotEqual(proc.stderr, "")
                self.assertEqual(len([c for c in calls if c.startswith("rm -v ")]), 2, calls)

    def test_works_with_set_plus_e_and_keeps_prior_diffs_on_later_error(self):
        self._write_pair(derived_kw={"user": "sandbox", "cp_fail": True})
        self.log.write_text("", encoding="utf-8")
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", 'set +e; source "$1"; sc_overlay_guard "$2" "$3"', "guard", str(LIB), "b", "d"],
            capture_output=True,
            text=True,
            env=self._env(),
            timeout=30,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Config.User", proc.stdout)
        self.assertNotEqual(proc.stderr, "")
        self.assertEqual(os.listdir(self.stub_dir / "containers"), [])
        self.assertEqual(os.listdir(self.tmpdir), [])

    def test_signals_during_cp_clean_up_containers_and_tmpdir_without_touching_caller_traps(self):
        for sig, name in ((signal.SIGINT, "INT"), (signal.SIGTERM, "TERM")):
            with self.subTest(signal=name):
                self._clear_leftovers()
                self.log.write_text("", encoding="utf-8")
                self._write_pair(derived_kw={"cp_sleep": 15.0})
                script = (
                    'umask 022; set -euo pipefail; source "$1"; '
                    'trap "echo CALLER_TRAP_EXIT >&2" EXIT; '
                    f'trap "echo CALLER_TRAP_{name} >&2" {name}; '
                    'rc=0; out="$(sc_overlay_guard "$2" "$3")" || rc=$?; '
                    'echo "AFTER_RC=$rc" >&2'
                )
                proc = subprocess.Popen(  # noqa: S603 (absolute path from shutil.which, fixed args)
                    [_BASH, "-c", script, "guard", str(LIB), "b", "d"],
                    start_new_session=True,
                    preexec_fn=_default_signals,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=self._env(),
                )
                try:
                    deadline = time.monotonic() + 10.0
                    # A signal sent before the derived stub logs may not reach it, leaving the guard to wait out the sleep.
                    while time.monotonic() < deadline:
                        if len(os.listdir(self.stub_dir / "containers")) == 2 and any(
                            ln.startswith("cp cid-derived-")
                            for ln in self.log.read_text(encoding="utf-8").splitlines()
                        ):
                            break
                        time.sleep(0.05)
                    else:
                        self.fail("cp did not start in time")

                    os.killpg(proc.pid, sig)
                    _, err = proc.communicate(timeout=10)
                finally:
                    if proc.poll() is None:
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait()
                    if proc.stdout is not None:
                        proc.stdout.close()
                    if proc.stderr is not None:
                        proc.stderr.close()
                calls = self.log.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len([c for c in calls if c.startswith("rm -v ")]), 2, calls)
                self.assertEqual(os.listdir(self.stub_dir / "containers"), [], calls)
                self.assertEqual(os.listdir(self.tmpdir), [])
                self.assertIn(f"CALLER_TRAP_{name}", err)
                self.assertIn("CALLER_TRAP_EXIT", err)

    def test_signal_that_docker_create_survives_still_removes_its_container_and_stops_the_guard(self):
        for sig, status in ((signal.SIGINT, 130), (signal.SIGTERM, 143)):
            with self.subTest(signal=sig.name):
                self._clear_leftovers()
                self._write_pair(derived_kw={"create_signal": sig})
                proc, calls = self._run_guard()
                self.assertEqual(proc.returncode, status, proc.stderr)
                self.assertIn("create sha256:derivedid true", calls)
                self.assertFalse(any(c.startswith("cp ") for c in calls), calls)


if __name__ == "__main__":
    unittest.main()
