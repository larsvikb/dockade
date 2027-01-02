# SPDX-License-Identifier: Apache-2.0
"""agy's boot hook, its wrapper and its status line, run.

``antigravity-sandbox/tier-setup.sh`` needs no root: as root it only re-execs as the
sandbox user, so its whole effect is the user phase, which runs here as the test's own
user with HOME and the config volume in a temp dir and the image's /etc/antigravity
pointed at a copy of the repo's templates. ``agy-wrapper.sh`` runs with its real binary
replaced by a stub that prints what it was given. ``sandbox-common/statusline.sh``,
which agy shares with Claude's tier, runs on the JSON a CLI hands it. The text all
three are wired by, in the Dockerfile, is held in tests/test_sandbox_wiring.py.
"""
from __future__ import annotations

import errno
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from _loader import load_protocol, load_task_registry

ROOT = Path(__file__).resolve().parents[1]
TIER = ROOT / "antigravity-sandbox"
HOOK = (TIER / "tier-setup.sh").read_text()
WRAPPER = (TIER / "agy-wrapper.sh").read_text()
IMAGE_DIR = "IMAGE_DIR=/etc/antigravity\n"
_HELPER_PATH = "/usr/local/lib/dockade/operator-instructions.sh"
_OPERATOR_PATH = "/operator/AGENTS.md"
_SETTINGS_HELPER_PATH = "/usr/local/lib/dockade/operator-settings.sh"
_OPERATOR_SETTINGS_PATH = "/operator/settings.json"

_BASH = shutil.which("bash")
_SH = shutil.which("sh")
_JQ = shutil.which("jq")
_TIMEOUT = shutil.which("timeout")
_GIT = shutil.which("git")
# Missing tools SKIP on a dev machine and FAIL under DOCKADE_REQUIRE_TOOLS, which CI
# sets — as in tests/test_launcher_lib.py.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))
_ROOT_USER = os.geteuid() == 0


class _Boot(unittest.TestCase):
    """A temp HOME, config volume and image dir, and a way to boot the hook in them."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home = self.tmp / "home"
        self.config = self.tmp / "config"
        self.etc = self.tmp / "etc"
        for d in (self.home, self.config, self.etc):
            d.mkdir()
        shutil.copy(TIER / "settings.json", self.etc / "settings.json")
        shutil.copy(TIER / "user-AGENTS.md", self.etc / "AGENTS.md.template")
        self.assertEqual(HOOK.count(IMAGE_DIR), 1, "the hook no longer names its image dir")
        # The operator helpers from the repo, where the image has them in
        # /usr/local/lib, and the operator's files at temp paths for /operator.
        self.operator = self.tmp / "operator" / "AGENTS.md"
        self.operator.parent.mkdir()
        self.operator_settings = self.tmp / "operator" / "settings.json"
        hook = HOOK.replace(IMAGE_DIR, f"IMAGE_DIR={self.etc}\n")
        common = ROOT / "sandbox-common"
        for baked, here in ((_HELPER_PATH, str(common / "operator-instructions.sh")),
                            (_OPERATOR_PATH, str(self.operator)),
                            (_SETTINGS_HELPER_PATH, str(common / "operator-settings.sh")),
                            (_OPERATOR_SETTINGS_PATH, str(self.operator_settings))):
            self.assertEqual(hook.count(baked), 1, f"the hook no longer names {baked} once")
            hook = hook.replace(baked, here)
        self.hook = self.tmp / "tier-setup.sh"
        self.hook.write_text(hook)

    def boot(self, **env_over: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if not k.startswith("TOOL_GATEWAY_")}
        env.update(HOME=str(self.home), SANDBOX_CONFIG_DIR=str(self.config), **env_over)
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, str(self.hook)], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc

    @staticmethod
    def template() -> dict:
        return json.loads((TIER / "settings.json").read_text())

    @property
    def settings(self) -> Path:
        return self.config / "antigravity-cli" / "settings.json"

    @property
    def mcp_config(self) -> Path:
        return self.home / ".gemini" / "config" / "mcp_config.json"

    def entry(self) -> dict:
        return json.loads(self.mcp_config.read_text())["mcpServers"]["gateway"]


@unittest.skipIf(_ROOT_USER, "as root the hook hands itself to the sandbox user")
@unittest.skipUnless((_BASH and _JQ and _TIMEOUT) or _STRICT, "bash, jq or timeout is not installed")
class HookTests(_Boot):

    def test_the_volume_halves_are_made_as_private_directories(self):
        self.boot()
        for name in ("antigravity-cli", "antigravity"):
            with self.subTest(dir=name):
                path = self.config / name
                self.assertTrue(path.is_dir() and not path.is_symlink())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)

    def test_a_link_or_a_file_in_their_place_is_replaced_and_a_login_is_kept(self):
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (self.config / "antigravity-cli").symlink_to(elsewhere)
        (self.config / "antigravity").write_text("stray")
        self.boot()
        for name in ("antigravity-cli", "antigravity"):
            with self.subTest(dir=name):
                self.assertTrue((self.config / name).is_dir())
                self.assertFalse((self.config / name).is_symlink())
        self.assertEqual(list(elsewhere.iterdir()), [])
        token = self.config / "antigravity-cli" / "antigravity-oauth-token"
        token.write_text("{}")
        self.boot()
        self.assertEqual(token.read_text(), "{}")

    def test_the_settings_and_the_instructions_are_the_images_every_boot(self):
        self.boot()
        settings = self.config / "antigravity-cli" / "settings.json"
        rules = self.home / ".gemini" / "AGENTS.md"
        settings.write_text("{}")
        rules.write_text("edited in a session")
        self.boot()
        # Parsed, not bytes: the hook writes the template through jq.
        self.assertEqual(json.loads(settings.read_text()), self.template())
        self.assertIn("statusLine", json.loads(settings.read_text()))
        self.assertEqual(stat.S_IMODE(settings.stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in settings.parent.iterdir()),
                         ["settings.json"])
        self.assertEqual(rules.read_bytes(), (TIER / "user-AGENTS.md").read_bytes())
        self.assertEqual(stat.S_IMODE(rules.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(rules.parent.stat().st_mode), 0o700)

    def test_the_operators_settings_merge_over_the_images_every_boot(self):
        # The boot's file: the merge itself is tests/test_operator_settings.py's.
        settings = self.config / "antigravity-cli" / "settings.json"
        self.operator_settings.write_text(json.dumps(
            {"permissions": {"allow": ["read_file(/data)"]}, "agentMode": "auto"}))
        for _ in range(2):
            proc = self.boot()
            self.assertIn("Operator settings -> merged: permissions, agentMode\n", proc.stdout)
            doc = json.loads(settings.read_text())
            self.assertEqual(doc["permissions"]["allow"],
                             ["read_file(/refs)", "mcp(gateway/*)", "read_file(/data)"])
            self.assertEqual(doc["agentMode"], "auto")
            self.assertIn("statusLine", doc)
            self.assertEqual(stat.S_IMODE(settings.stat().st_mode), 0o600)
            self.assertEqual(sorted(p.name for p in settings.parent.iterdir()),
                             ["settings.json"])
        self.operator_settings.unlink()
        proc = self.boot()
        self.assertNotIn("Operator settings", proc.stdout)
        self.assertEqual(json.loads(settings.read_text()), self.template())

    def test_the_operators_instructions_follow_the_images_every_boot(self):
        # Once per boot, onto the freshly installed template, never onto the last
        # boot's file: the helper's own output is tests/test_operator_instructions.py's.
        self.operator.write_text("- Answer in British English.\n")
        rules = self.home / ".gemini" / "AGENTS.md"
        baked = (TIER / "user-AGENTS.md").read_text()
        for _ in range(2):
            proc = self.boot()
            self.assertNotIn("WARNING", proc.stderr)
            text = rules.read_text()
            self.assertTrue(text.startswith(baked), text[:200])
            self.assertEqual(text.count("# The operator's own instructions"), 1)
            self.assertTrue(text.endswith("\n\n- Answer in British English.\n"), text[-200:])

    def test_the_gateway_entry_is_written_only_when_a_gateway_was_found(self):
        proc = self.boot()
        self.assertFalse(self.mcp_config.exists())
        self.assertEqual(proc.stdout, "")
        for bad in ("", "gateway", "gw-172.30.0.11", "172.30.0.11; x", "::1"):
            with self.subTest(ip=bad):
                self.boot(TOOL_GATEWAY_IP=bad)
                self.assertFalse(self.mcp_config.exists())

    def test_the_entry_names_the_gateway_by_address_and_port(self):
        self.boot(TOOL_GATEWAY_IP="172.30.0.11")
        self.assertEqual(self.entry()["url"], "http://172.30.0.11:8100/mcp")
        self.assertEqual(stat.S_IMODE(self.mcp_config.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.mcp_config.parent.stat().st_mode), 0o700)
        self.boot(TOOL_GATEWAY_IP="172.30.0.11", TOOL_GATEWAY_PORT="9100")
        self.assertEqual(json.loads(self.mcp_config.read_text()),
                         {"mcpServers": {"gateway": {
                             "url": "http://172.30.0.11:9100/mcp",
                             "headers": {"X-Dockade-Sandbox": self.entry()["headers"][
                                 "X-Dockade-Sandbox"]}}}})

    def test_a_later_boot_without_a_gateway_removes_the_entry(self):
        self.boot(TOOL_GATEWAY_IP="172.30.0.11")
        self.assertTrue(self.mcp_config.exists())
        self.boot()
        self.assertFalse(self.mcp_config.exists())

    def test_each_boot_mints_a_new_id_and_prints_only_its_prefix(self):
        ids = []
        for _ in range(2):
            proc = self.boot(TOOL_GATEWAY_IP="172.30.0.11")
            sandbox_id = self.entry()["headers"]["X-Dockade-Sandbox"]
            self.assertRegex(sandbox_id, r"\A[0-9a-f]{32}\Z")
            self.assertEqual(proc.stdout.splitlines(), [
                "  MCP gateway -> http://172.30.0.11:8100/mcp",
                f"  Sandbox id  -> {sandbox_id[:8]} (the prefix this sandbox's approval "
                "cards show)"])
            ids.append(sandbox_id)
        self.assertNotEqual(ids[0], ids[1])

    def reboot_with(self, old: str | dict) -> dict:
        """Boot once, leave ``old`` as the volume's settings, boot again: the result."""
        self.boot()
        self.settings.write_text(old if isinstance(old, str) else json.dumps(old))
        self.boot()
        return json.loads(self.settings.read_text())

    def test_a_reboot_keeps_the_trusted_workspaces_and_nothing_else_agy_wrote(self):
        # The file as agy 1.5.16 left it (NOTES.md, "Settings after a run"), plus a
        # key of agy's own the image does not set.
        old = {k: v for k, v in self.template().items() if k != "enableTerminalSandbox"}
        old.update(trustedWorkspaces=["/workspace/acme"], lastSeenVersion="1.5.16")
        doc = self.reboot_with(old)
        self.assertEqual(doc, {"trustedWorkspaces": ["/workspace/acme"],
                               **self.template()})
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in self.settings.parent.iterdir()),
                         ["settings.json"])
        # And on the boot after, from the file the last boot wrote.
        self.boot()
        self.assertEqual(json.loads(self.settings.read_text()), doc)

    def test_a_list_too_long_for_one_argument_is_carried(self):
        # Over the kernel's 128 KiB limit on one argument, which passing the list or
        # the baked settings as a jq argument would hit, failing this boot (or
        # silently dropping the operator's settings merge) on every later boot.
        trusted = [f"/workspace/{'a' * 180}-{i:04d}" for i in range(1000)]
        self.assertGreater(len(json.dumps(trusted)), 128 * 1024)
        doc = self.reboot_with({"trustedWorkspaces": trusted})
        self.assertEqual(doc, {"trustedWorkspaces": trusted, **self.template()})
        self.assertEqual(sorted(p.name for p in self.settings.parent.iterdir()),
                         ["settings.json"])
        # The operator merge follows the rename and reads that >128 KiB file too.
        self.operator_settings.write_text(json.dumps(
            {"agentMode": "auto", "trustedWorkspaces": ["/workspace/widgets"]}))
        proc = self.boot()
        self.assertEqual(proc.stderr, "")
        self.assertIn("Operator settings -> merged: agentMode, trustedWorkspaces\n", proc.stdout)
        self.assertEqual(json.loads(self.settings.read_text()), {
            **self.template(),
            "agentMode": "auto",
            "trustedWorkspaces": [*trusted, "/workspace/widgets"],
        })
        self.assertEqual(sorted(p.name for p in self.settings.parent.iterdir()),
                         ["settings.json"])

    def test_an_edited_image_key_is_reset_on_the_same_reboot(self):
        # Fails a carry-over where the old file's keys win over the template's; one
        # that carries the whole file under the template fails the test above, on
        # the key the image does not set.
        old = self.template()
        old.update(agentMode="auto", permissions={"allow": []},
                   trustedWorkspaces=["/workspace/acme"])
        self.assertEqual(self.reboot_with(old),
                         {"trustedWorkspaces": ["/workspace/acme"], **self.template()})

    def test_a_trusted_workspaces_the_image_sets_wins(self):
        image = {**self.template(), "trustedWorkspaces": ["/workspace/widgets"]}
        (self.etc / "settings.json").write_text(json.dumps(image))
        self.assertEqual(self.reboot_with({"trustedWorkspaces": ["/workspace/acme"]}),
                         image)

    def test_only_normal_paths_under_workspace_are_carried_once_each_in_order(self):
        # Build a 4095-byte path and a 4096-byte path with every segment <= 255 bytes
        # and a multi-byte UTF-8 segment so counting characters fails on 4096 bytes.
        long_prefix = ("/workspace/" + "é" * 127
                       + "".join("/" + "a" * 200 for _ in range(15))
                       + "/" + "b" * 255 + "/" + "c" * 255 + "/" + "d" * 200)
        path_4095 = long_prefix + "/" + "e" * 101
        path_4096 = long_prefix + "/" + "e" * 102
        self.assertEqual(len(path_4095.encode("utf-8")), 4095)
        self.assertEqual(len(path_4096.encode("utf-8")), 4096)
        self.assertLess(len(path_4096), 4095)
        seg_255 = "/workspace/" + "x" * 255
        seg_256 = "/workspace/" + "x" * 256
        seg_256_utf8 = "/workspace/" + "é" * 128
        dropped = [None, 7, ["/workspace/acme"], {"p": "/workspace/acme"}, "", "/",
                   "/workspace", "/workspace/", "/workspace//", "/workspace/acme/",
                   "/workspace/acme//x", "/workspace/./acme", "/workspace/acme/.",
                   "/workspace/../etc", "/workspace/acme/..", "workspace/acme",
                   "./workspace/acme", "/workspacex/acme", "/etc", "/etc/workspace/acme",
                   "relative\n/workspace/acme",
                   "/workspace/acme\n", "/workspace/a\nb", "/workspace/x\x1b[31m",
                   "/workspace/a\tb", "/workspace/a\x1fb", "/workspace/a\x7fb",
                   "/workspace/a\x00b", "/workspace/a\x80b", "/workspace/a\x9bb",
                   "/workspace/a\x9fb", seg_256, seg_256_utf8,
                   "/workspace/acme/" + "x" * 256 + "/sub", path_4096]
        with self.subTest("only dropped entries"):
            self.assertEqual(self.reboot_with({"trustedWorkspaces": dropped}),
                             self.template())
        # Unsorted, so a de-duplication that sorts fails; a deeper path is kept.
        kept = ["/workspace/widgets", "/workspace/acme", "/workspace/widgets",
                "/workspace/acme/sub", "/workspace/acme", "/workspace/café",
                "/workspace/my app", "/workspace/a~b", "/workspace/a\xa0b",
                seg_255, path_4095]
        with self.subTest("kept"):
            doc = self.reboot_with({"trustedWorkspaces": dropped[:3] + kept})
            self.assertEqual(doc["trustedWorkspaces"],
                             ["/workspace/widgets", "/workspace/acme", "/workspace/acme/sub",
                              "/workspace/café", "/workspace/my app", "/workspace/a~b",
                              "/workspace/a\xa0b", seg_255, path_4095])

    def test_at_most_1000_carried_workspaces_are_kept_from_the_end(self):
        # agy appends new trusts at the end
        # (NOTES.md, "trustedWorkspaces order (agy 1.5.31, 2026-12-18)"), so the cap
        # keeps the last 1000 entries after filtering and de-duplication.
        entries = [f"/workspace/w-{i:04d}" for i in range(1001)]
        with self.subTest("1001 distinct"):
            self.assertEqual(
                self.reboot_with({"trustedWorkspaces": entries})["trustedWorkspaces"],
                entries[1:])
        with self.subTest("duplicates and dropped entries"):
            mixed = [*entries, "/workspace/bad\n", "relative", "/workspace/x\x1b[31m",
                     "/workspace/" + "a" * 256, None, *entries[950:]]
            self.assertEqual(
                self.reboot_with({"trustedWorkspaces": mixed})["trustedWorkspaces"],
                entries[1:])

    def test_anything_but_one_object_with_a_list_carries_nothing(self):
        trusted = ["/workspace/acme"]
        for name, old in (
                ("empty", ""),
                ("an empty object", "{}"),
                ("not JSON", '{"trustedWorkspaces": ["/workspace/acme"]'),
                ("two objects", "{}\n" + json.dumps({"trustedWorkspaces": trusted})),
                ("two objects, the first with the list",
                 json.dumps({"trustedWorkspaces": trusted}) + "\n{}"),
                ("a top-level array", json.dumps([{"trustedWorkspaces": trusted}])),
                ("the key an object", json.dumps({"trustedWorkspaces": {"a": trusted[0]}})),
                ("the key a string", json.dumps({"trustedWorkspaces": trusted[0]}))):
            with self.subTest(old=name):
                self.assertEqual(self.reboot_with(old), self.template())
        with self.subTest(old="no file"):
            self.boot()
            self.settings.unlink()
            self.boot()
            self.assertEqual(json.loads(self.settings.read_text()), self.template())
        with self.subTest(old="unreadable"):
            self.boot()
            self.settings.write_text(json.dumps({"trustedWorkspaces": trusted}))
            self.settings.chmod(0o000)
            self.addCleanup(lambda: self.settings.exists() and self.settings.chmod(0o600))
            self.boot()
            self.assertEqual(json.loads(self.settings.read_text()), self.template())
            self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)

    def test_a_link_or_a_fifo_at_the_settings_carries_nothing(self):
        target = self.tmp / "elsewhere.json"
        target.write_text(json.dumps({"trustedWorkspaces": ["/workspace/acme"]}))
        before = target.read_text()
        self.boot()
        self.settings.unlink()
        self.settings.symlink_to(target)
        self.boot()
        self.assertFalse(self.settings.is_symlink())
        self.assertEqual(json.loads(self.settings.read_text()), self.template())
        self.assertEqual(target.read_text(), before)
        # Read, a FIFO without a writer would block jq until the timeout; with a
        # writer ready on the same inode, a hook that dropped its -f guard would read
        # and carry the writer's payload instead of skipping the FIFO.
        self.settings.unlink()
        os.mkfifo(self.settings)
        self.boot()
        self.assertTrue(self.settings.is_file())
        self.assertEqual(json.loads(self.settings.read_text()), self.template())
        self.settings.unlink()
        os.mkfifo(self.settings)
        fifo_keep = self.tmp / "fifo-keep"
        os.link(self.settings, fifo_keep)
        stop = threading.Event()
        payload = json.dumps({"trustedWorkspaces": ["/workspace/acme"]}) + "\n"

        def feed():
            while not stop.is_set():
                try:
                    fd = os.open(fifo_keep, os.O_WRONLY | os.O_NONBLOCK)
                except OSError as exc:
                    if exc.errno == errno.ENXIO:
                        stop.wait(0.01)
                        continue
                    raise
                with os.fdopen(fd, "w") as fh:
                    fh.write(payload)
                return

        writer = threading.Thread(target=feed)
        writer.start()
        try:
            self.boot()
        finally:
            stop.set()
            writer.join(timeout=5)
        self.assertFalse(writer.is_alive())
        self.assertTrue(self.settings.is_file())
        self.assertEqual(json.loads(self.settings.read_text()), self.template())

    def test_operator_trusted_workspaces_follow_carried_ones_and_stay_after_removal(self):
        self.boot()
        self.settings.write_text(json.dumps({"trustedWorkspaces": ["/workspace/acme"]}))
        self.operator_settings.write_text(json.dumps(
            {"trustedWorkspaces": ["/workspace/widgets", "/workspace/acme"]}))
        self.boot()
        self.assertEqual(json.loads(self.settings.read_text()), {
            "trustedWorkspaces": ["/workspace/acme", "/workspace/widgets"],
            **self.template(),
        })
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in self.settings.parent.iterdir()),
                         ["settings.json"])
        self.operator_settings.unlink()
        self.boot()
        self.assertEqual(json.loads(self.settings.read_text()), {
            "trustedWorkspaces": ["/workspace/acme", "/workspace/widgets"],
            **self.template(),
        })


class SettingsTests(unittest.TestCase):
    """What the image's agy settings hold, which tier-setup.sh's comment says why."""

    SETTINGS = json.loads((TIER / "settings.json").read_text())

    def test_agys_own_sandbox_is_off_and_the_mode_is_the_default(self):
        self.assertIs(self.SETTINGS["enableTerminalSandbox"], False)
        self.assertEqual(self.SETTINGS["agentMode"], "")

    def test_the_only_rules_are_refs_and_gateway(self):
        self.assertEqual(
            self.SETTINGS["permissions"],
            {"allow": ["read_file(/refs)", f"mcp({load_protocol().SERVER_NAME}/*)"]})

    def test_the_status_line_is_the_baked_script(self):
        # Where the Dockerfile bakes it is held in tests/test_sandbox_wiring.py.
        self.assertEqual(self.SETTINGS["statusLine"],
                         {"type": "command", "command": "/etc/antigravity/statusline.sh"})

    def test_no_other_key_is_set(self):
        self.assertEqual(set(self.SETTINGS),
                         {"enableTerminalSandbox", "agentMode", "permissions", "statusLine"})


@unittest.skipUnless(_SH or _STRICT, "sh is not installed")
class WrapperTests(unittest.TestCase):
    """The wrapper passes everything through and gives each start its own id."""

    REAL = 'REAL="/opt/antigravity-cli/agy"\n'
    _STUB = ('#!/bin/sh\nprintf "ID %s\\n" "$DOCKADE_SESSION_ID"\n'
             'for a in "$@"; do printf "ARG %s\\n" "$a"; done\n')

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.real = self.tmp / "agy-real"
        self.assertEqual(WRAPPER.count(self.REAL), 1, "the wrapper no longer names agy")
        self.wrapper = self.tmp / "agy"
        self.wrapper.write_text(WRAPPER.replace(self.REAL, f'REAL="{self.real}"\n'))

    def run_agy(self, *args: str, stub: bool = True) -> subprocess.CompletedProcess:
        if stub:
            self.real.write_text(self._STUB)
            self.real.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if k != "DOCKADE_SESSION_ID"}
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_SH, str(self.wrapper), *args], capture_output=True, text=True, env=env,
            timeout=60)

    @staticmethod
    def _lines(out: str, tag: str) -> list[str]:
        return [ln[len(tag) + 1:] for ln in out.splitlines() if ln.startswith(tag + " ")]

    def test_every_argument_reaches_agy_unchanged(self):
        args = ("--remote-agent", "--remote-control", "remote-control", "start",
                "--settings", '{"a": 1}', "-p", "two words", "--mode=auto", "")
        proc = self.run_agy(*args)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self._lines(proc.stdout, "ARG"), list(args))

    def test_each_start_gets_its_own_id_in_the_registrys_shape(self):
        agent_re = load_task_registry().taskdb._AGENT_RE
        ids = []
        for _ in range(2):
            proc = self.run_agy()
            self.assertEqual(proc.returncode, 0, proc.stderr)
            (session_id,) = self._lines(proc.stdout, "ID")
            self.assertRegex(session_id, r"\A[0-9a-f-]{36}\Z")
            self.assertTrue(agent_re.fullmatch(f"agy-{session_id}"))
            ids.append(session_id)
        self.assertNotEqual(ids[0], ids[1])

    def test_a_missing_or_unrunnable_binary_says_so(self):
        for case in ("missing", "not executable"):
            with self.subTest(case=case):
                if case == "not executable":
                    self.real.write_text(self._STUB)
                    self.real.chmod(0o644)
                proc = self.run_agy("-p", "hi", stub=False)
                self.assertEqual(proc.returncode, 127)
                self.assertIn(f"missing from {self.real}", proc.stderr)
                self.assertEqual(proc.stdout, "")

    def test_the_yolo_alias_resolves_through_the_wrapper(self):
        # An alias naming the real binary's path would skip the id.
        bashrc = (TIER / "dotfiles" / ".bashrc.tier").read_text()
        aliases = re.findall(r"^alias ([\w-]+)='([^']*)'$", bashrc, re.M)
        self.assertEqual(aliases, [("agy-yolo", "agy --dangerously-skip-permissions")])


@unittest.skipUnless((_BASH and _JQ and _GIT) or _STRICT, "bash, jq or git is not installed")
class StatusLineTests(unittest.TestCase):
    """The shared status line, on the payload agy was measured sending before its first
    turn and after one (NOTES.md, "agy 1.5.17's status line, before and after a turn"),
    and on Claude Code's."""

    SCRIPT = ROOT / "sandbox-common" / "statusline.sh"
    _SGR = re.compile(r"\x1b\[\d+m")
    LAUNCH_ID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.plain = Path(tmp.name) / "widgets"
        self.plain.mkdir()

    def raw(self, payload: object = None, launch_id: str | None = None,
            addr: str | None = "", path: str | None = None,
            stdin: str | None = None) -> str:
        """What the script prints, colours and all. ``addr`` defaults to empty so
        existing whole-line expectations never see the test host's address; pass
        ``None`` to exercise the ``hostname -I`` fallback. ``stdin`` is sent as it
        is, in place of ``payload``'s JSON."""
        env = {k: v for k, v in os.environ.items()
               if k not in ("DOCKADE_SESSION_ID", "DOCKADE_SANDBOX_ADDR")}
        if launch_id is not None:
            env["DOCKADE_SESSION_ID"] = launch_id
        if addr is not None:
            env["DOCKADE_SANDBOX_ADDR"] = addr
        if path is not None:
            env["PATH"] = path
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, str(self.SCRIPT)],
            input=json.dumps(payload) if stdin is None else stdin,
            capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual((proc.returncode, proc.stderr), (0, ""))
        return proc.stdout

    def line(self, payload: object = None, launch_id: str | None = None,
             addr: str | None = "", path: str | None = None,
             stdin: str | None = None) -> str:
        """What the script prints, with its own colours taken out."""
        return self._SGR.sub("", self.raw(payload, launch_id, addr, path, stdin))

    def agy(self, **over) -> dict:
        """agy 1.5.17's payload before the first turn, as measured, with the cwd."""
        return {"session_id": "", "cwd": str(self.plain),
                "workspace": {"current_dir": str(self.plain)},
                "context_window": {"total_input_tokens": 0, "context_window_size": 0,
                                   "current_usage": None}, **over}

    def claude(self, **over) -> dict:
        return {"session_id": "abcdef0123456789", "cwd": str(self.plain),
                "workspace": {"current_dir": str(self.plain)},
                "context_window": {"total_input_tokens": 142000,
                                   "context_window_size": 1000000,
                                   "current_usage": {"input_tokens": 142000}},
                "rate_limits": {"five_hour": {"used_percentage": 30.5},
                                "seven_day": {"used_percentage": 60}}, **over}

    def test_agys_payload_shows_the_launchs_id_and_nothing_it_lacks(self):
        self.assertEqual(self.line(self.agy(), self.LAUNCH_ID),
                         "🔒 sandbox · widgets · id 0f1e2d3c")

    @staticmethod
    def quota(**over) -> dict:
        """agy's quota: the bucket and field names as measured (NOTES.md,
        "agy 1.5.17's status line, before and after a turn" and
        "agy 1.6.7's quota buckets"), the values invented. The keys run in the
        reverse of the order the line shows them in."""
        return {"gemini-weekly": {"remaining_fraction": 0.51,
                                  "reset_time": "2026-12-08T00:00:00Z",
                                  "reset_in_seconds": 360000},
                "gemini-5h": {"remaining_fraction": 0.45,
                              "reset_time": "2026-12-04T01:27:32Z",
                              "reset_in_seconds": 5252},
                "3p-weekly": {"remaining_fraction": 0.205,
                              "reset_time": "2026-12-04T00:10:00Z",
                              "reset_in_seconds": 600},
                "3p-5h": {"remaining_fraction": 0.9,
                          "reset_time": "2026-12-04T02:01:00Z",
                          "reset_in_seconds": 7260}, **over}

    def bucket(self, **fields) -> str:
        """The line for a quota holding only 3p-5h with these fields, after the base."""
        text = self.line(self.agy(quota={"3p-5h": fields}))
        base = "🔒 sandbox · widgets"
        self.assertTrue(text.startswith(base), text)
        return text[len(base):]

    def test_agys_payload_after_a_turn_shows_the_launchs_id_context_and_quota(self):
        # The context figures as measured; the conversation id invented.
        payload = self.agy(
            session_id="cd8a5f9c-1111-2222-3333-444455556666",
            context_window={"total_input_tokens": 26741, "total_output_tokens": 2427,
                            "context_window_size": 1048576, "used_percentage": 2.55,
                            "current_usage": {"input_tokens": 4968, "output_tokens": 1524,
                                              "cache_creation_input_tokens": 0,
                                              "cache_read_input_tokens": 16853}},
            quota=self.quota())
        # 0.9 left is 10% used, where a plain floor of 100 * 0.1 gives 9; 0.205 left is
        # 79.5% used, which truncates to 79 as Claude's used_percentage does.
        self.assertEqual(self.line(payload, self.LAUNCH_ID),
                         "🔒 sandbox · widgets · id 0f1e2d3c · ctx 26k/1M 2%"
                         " · 3p 5h 10% ⟳2h1m · 3p wk 79% ⟳10m"
                         " · gem 5h 55% ⟳1h27m · gem wk 49% ⟳100h")

    def test_a_quota_bucket_takes_claudes_colour_thresholds(self):
        green, yellow, red = "\x1b[32m", "\x1b[33m", "\x1b[31m"
        # 0.99999999 left is 0.000001% used, which jq prints as 1e-06 unless floored.
        for left, used, colour in ((0.51, 49, green), (0.5, 50, yellow),
                                   (0.2, 80, red), (0, 100, red), (1, 0, green),
                                   (0.99999999, 0, green)):
            with self.subTest(remaining_fraction=left):
                raw = self.raw(self.agy(quota={"gemini-5h": {"remaining_fraction": left}}))
                self.assertIn(f"{colour}gem 5h {used}%", raw)

    def test_untouched_3p_buckets_are_hidden_and_gemini_buckets_remain(self):
        base = "🔒 sandbox · widgets"
        for name, fields in (("int 1", {"remaining_fraction": 1}),
                             ("float 1.0", {"remaining_fraction": 1.0}),
                             ("1 with reset", {"remaining_fraction": 1,
                                               "reset_in_seconds": 7260})):
            with self.subTest(untouched_3p=name):
                self.assertEqual(
                    self.line(self.agy(quota={"3p-5h": fields, "3p-weekly": fields})),
                    base)
        with self.subTest(tiny_used_3p=0.99999999):
            self.assertEqual(
                self.line(self.agy(quota={
                    "3p-5h": {"remaining_fraction": 0.99999999},
                    "3p-weekly": {"remaining_fraction": 0.99999999}})),
                base + " · 3p 5h 0% · 3p wk 0%")
        with self.subTest(exhausted_3p=0):
            self.assertEqual(
                self.line(self.agy(quota={
                    "3p-5h": {"remaining_fraction": 0},
                    "3p-weekly": {"remaining_fraction": 0}})),
                base + " · 3p 5h 100% · 3p wk 100%")
        for name, quota, expected in (
                ("untouched 3p-5h, used 3p-weekly",
                 {"3p-5h": {"remaining_fraction": 1},
                  "3p-weekly": {"remaining_fraction": 0.5}},
                 base + " · 3p wk 50%"),
                ("used 3p-5h, untouched 3p-weekly",
                 {"3p-5h": {"remaining_fraction": 0.5},
                  "3p-weekly": {"remaining_fraction": 1}},
                 base + " · 3p 5h 50%")):
            with self.subTest(mixed_3p=name):
                self.assertEqual(self.line(self.agy(quota=quota)), expected)
        with self.subTest(untouched_gemini=1):
            self.assertEqual(
                self.line(self.agy(quota={
                    "gemini-5h": {"remaining_fraction": 1},
                    "gemini-weekly": {"remaining_fraction": 1}})),
                base + " · gem 5h 0% · gem wk 0%")
        with self.subTest(mixed_1_6_7_payload="untouched 3p, used gemini"):
            self.assertEqual(
                self.line(self.agy(quota={
                    "gemini-weekly": {"remaining_fraction": 0.51,
                                      "reset_time": "2026-12-08T00:00:00Z",
                                      "reset_in_seconds": 360000},
                    "gemini-5h": {"remaining_fraction": 0.45,
                                  "reset_time": "2026-12-04T01:27:32Z",
                                  "reset_in_seconds": 5252},
                    "3p-weekly": {"remaining_fraction": 1},
                    "3p-5h": {"remaining_fraction": 1}})),
                base + " · gem 5h 55% ⟳1h27m · gem wk 49% ⟳100h")

    def test_a_quota_reset_shows_only_for_a_number_of_seconds_up_to_a_year(self):
        year = 365 * 24 * 3600
        for name, fields, shown in (
                ("absent", {}, ""),
                ("null", {"reset_in_seconds": None}, ""),
                ("a string", {"reset_in_seconds": "7260"}, ""),
                ("zero", {"reset_in_seconds": 0}, ""),
                ("1e19", {"reset_in_seconds": 1e19}, ""),
                ("-1e19", {"reset_in_seconds": -1e19}, ""),
                ("a year and a second", {"reset_in_seconds": year + 1}, ""),
                ("a year", {"reset_in_seconds": year}, " ⟳8760h"),
                ("a float", {"reset_in_seconds": 7260.7}, " ⟳2h1m"),
                ("under an hour", {"reset_in_seconds": 600}, " ⟳10m"),
                ("whole hours", {"reset_in_seconds": 7200}, " ⟳2h")):
            with self.subTest(reset=name):
                self.assertEqual(self.bucket(remaining_fraction=0.9, **fields),
                                 f" · 3p 5h 10%{shown}")

    def test_a_malformed_quota_or_bucket_is_skipped_and_the_rest_shown(self):
        base = "🔒 sandbox · widgets"
        for name, quota in (("null", None), ("a string", "3p-5h"),
                            ("an array", [{"remaining_fraction": 0.5}])):
            with self.subTest(quota=name):
                self.assertEqual(self.line(self.agy(quota=quota)), base)
        bad_buckets = (("a string", "0.9"), ("no fraction", {"reset_in_seconds": 60}),
                       ("a string fraction", {"remaining_fraction": "0.9"}),
                       ("a null fraction", {"remaining_fraction": None}),
                       ("below 0", {"remaining_fraction": -0.1}),
                       ("above 1", {"remaining_fraction": 1.5}))
        for key, rest in (
                ("3p-5h", " · 3p wk 79% ⟳10m · gem 5h 55% ⟳1h27m · gem wk 49% ⟳100h"),
                ("gemini-5h", " · 3p 5h 10% ⟳2h1m · 3p wk 79% ⟳10m · gem wk 49% ⟳100h")):
            for name, bucket in bad_buckets:
                with self.subTest(key=key, bucket=name):
                    self.assertEqual(self.line(self.agy(quota=self.quota(**{key: bucket}))),
                                     base + rest)
        with self.subTest(bucket="an unknown key"):
            self.assertEqual(
                self.line(self.agy(quota={"pro-daily": {"remaining_fraction": 0.5}})), base)

    def test_a_rate_limits_object_wins_over_a_quota_and_nothing_else_does(self):
        claude = "🔒 sandbox · widgets · id abcdef01 · ctx 142k/1M 14%"
        self.assertEqual(self.line(self.claude(quota=self.quota())),
                         claude + " · 5h 30% · 7d 60%")
        for name, limits in (("null", None), ("false", False), ("a string", "x"),
                             ("a number", 42), ("an array", [1])):
            with self.subTest(rate_limits=name):
                self.assertEqual(
                    self.line(self.claude(rate_limits=limits, quota=self.quota())),
                    claude + " · 3p 5h 10% ⟳2h1m · 3p wk 79% ⟳10m"
                    " · gem 5h 55% ⟳1h27m · gem wk 49% ⟳100h")

    def test_claudes_payload_shows_its_own_id_context_and_limits(self):
        self.assertEqual(
            self.line(self.claude()),
            "🔒 sandbox · widgets · id abcdef01 · ctx 142k/1M 14% · 5h 30% · 7d 60%")

    def test_the_launchs_id_wins_and_the_payloads_stands_in_without_one(self):
        # The launch's is the id agy's claims are made under; a payload id agy may
        # send after its first turn is its own conversation's, which is not.
        no_id = self.agy()
        del no_id["session_id"]
        for name, payload, launch_id, shown in (
                ("empty, no launch id", self.agy(), None, None),
                ("absent, a launch id", no_id, self.LAUNCH_ID, "0f1e2d3c"),
                ("null, a launch id", self.agy(session_id=None), self.LAUNCH_ID, "0f1e2d3c"),
                ("its own, a launch id", self.agy(session_id="abcdef0123"), self.LAUNCH_ID,
                 "0f1e2d3c"),
                ("its own, no launch id", self.agy(session_id="abcdef0123"), None,
                 "abcdef01"),
                ("its own, an empty launch id", self.agy(session_id="abcdef0123"), "",
                 "abcdef01")):
            with self.subTest(case=name):
                text = self.line(payload, launch_id)
                if shown is None:
                    self.assertEqual(text, "🔒 sandbox · widgets")
                else:
                    self.assertEqual(text, f"🔒 sandbox · widgets · id {shown}")

    def test_a_non_string_payload_id_shows_no_id(self):
        for name, bad in (("a number", 1234567890), ("true", True),
                          ("an object", {"a": "b"}), ("an array", ["abcdef01"])):
            with self.subTest(session_id=name):
                self.assertEqual(self.line(self.agy(session_id=bad)),
                                 "🔒 sandbox · widgets")

    def test_an_id_keeps_only_the_characters_an_agent_id_may_hold(self):
        bad = "a\x1b]0;b\x07c/d e-_f.g"
        for name, payload, launch_id in (("its own", self.agy(session_id=bad), None),
                                         ("the launch's", self.agy(), bad)):
            with self.subTest(id=name):
                self.assertEqual(self.line(payload, launch_id),
                                 "🔒 sandbox · widgets · id a0bcde-_")

    def test_the_sandbox_address_shows_its_last_octet_beside_the_id(self):
        self.assertEqual(
            self.line(self.claude(), addr="172.30.0.129"),
            "🔒 sandbox · widgets · id abcdef01@.129 · ctx 142k/1M 14% · 5h 30% · 7d 60%")
        self.assertIn("\x1b[2m· id abcdef01@.129\x1b[0m",
                      self.raw(self.claude(), addr="172.30.0.129"))
        self.assertEqual(
            self.line(self.agy(), self.LAUNCH_ID, addr="172.30.0.129"),
            "🔒 sandbox · widgets · id 0f1e2d3c@.129")

    def test_an_empty_or_non_ipv4_sandbox_address_shows_no_suffix(self):
        for name, addr in (
                ("empty", ""),
                ("IPv6", "fd00::1"),
                ("escape sequence", "172.30.0.129\x1b]0;title\x07"),
                ("newline", "172.30.0.129\n172.30.0.130"),
                ("three parts", "172.30.0"),
                ("five parts", "172.30.0.129.1"),
                ("over-long last part", "172.30.0.1234"),
                ("over-long middle part", "172.1234.0.129"),
                ("over-long first part", "1234.30.0.129"),
                ("trailing space", "172.30.0.129 "),
                ("trailing junk", "172.30.0.129x")):
            with self.subTest(addr=name):
                self.assertEqual(self.line(self.agy(), self.LAUNCH_ID, addr=addr),
                                 "🔒 sandbox · widgets · id 0f1e2d3c")

    def test_no_id_shows_no_address_suffix(self):
        self.assertEqual(self.line(self.agy(), addr="172.30.0.129"),
                         "🔒 sandbox · widgets")

    def test_hostname_fallback_takes_the_first_word_and_tolerates_failure(self):
        with tempfile.TemporaryDirectory() as stub_dir:
            stub = Path(stub_dir) / "hostname"
            path = f"{stub_dir}{os.pathsep}{os.environ['PATH']}"
            for name, body, shown in (
                    ("first IPv4 word",
                     '[ "${1:-}" = "-I" ] || exit 2\nprintf "172.30.0.129 fd00::1\\n"\n',
                     "🔒 sandbox · widgets · id 0f1e2d3c@.129"),
                    ("IPv6 first word",
                     'printf "fd00::1 172.30.0.129\\n"\n',
                     "🔒 sandbox · widgets · id 0f1e2d3c"),
                    ("failure with stderr",
                     'printf "hostname: failed\\n" >&2\nexit 1\n',
                     "🔒 sandbox · widgets · id 0f1e2d3c"),
                    ("failure with stdout",
                     'printf "172.30.0.129\\n"\nexit 1\n',
                     "🔒 sandbox · widgets · id 0f1e2d3c"),
                    ("backslash in output",
                     'printf "172.30.0.12\\\\9\\n"\n',
                     "🔒 sandbox · widgets · id 0f1e2d3c"),
                    ("empty output",
                     '',
                     "🔒 sandbox · widgets · id 0f1e2d3c")):
                with self.subTest(case=name):
                    stub.write_text(f"#!/bin/sh\n{body}")
                    stub.chmod(0o755)
                    self.assertEqual(
                        self.line(self.agy(), self.LAUNCH_ID, addr=None, path=path),
                        shown)

    def test_no_control_character_in_the_directory_reaches_the_terminal(self):
        evil = str(self.plain / "x\x1b]0;title\x07y\x7fz")
        text = self.line(self.agy(cwd=evil, workspace={"current_dir": evil}))
        self.assertEqual(text, "🔒 sandbox · x]0;titleyz")

    def test_the_directory_is_the_workspaces_then_the_cwds_then_a_placeholder(self):
        other = self.plain.parent / "gadgets"
        other.mkdir()
        for name, payload, shown in (
                ("current_dir",
                 {"workspace": {"current_dir": str(self.plain)}, "cwd": str(other)},
                 "widgets"),
                ("cwd only", {"cwd": str(other)}, "gadgets"),
                ("empty", {}, "workspace"),
                ("non-object workspace", {"workspace": "x", "cwd": str(other)},
                 "gadgets"),
                ("non-string current_dir",
                 {"workspace": {"current_dir": 123}, "cwd": str(other)}, "gadgets"),
                ("empty current_dir",
                 {"workspace": {"current_dir": ""}, "cwd": str(other)}, "gadgets"),
                ("non-string cwd", {"cwd": ["a", "b"]}, "workspace"),
                ("empty cwd", {"cwd": ""}, "workspace")):
            with self.subTest(case=name):
                self.assertEqual(self.line(payload), f"🔒 sandbox · {shown}")

    def test_a_directory_named_like_an_option_shows_as_its_name(self):
        for name in ("-f", "--"):
            with self.subTest(cwd=name):
                self.assertEqual(self.line({"cwd": name}), f"🔒 sandbox · {name}")
            with self.subTest(current_dir=name):
                self.assertEqual(self.line({"workspace": {"current_dir": name}}),
                                 f"🔒 sandbox · {name}")

    def test_empty_or_malformed_stdin_shows_the_sandbox_and_placeholder(self):
        for stdin in ("", "{", "[1,", "plain text", '{"cwd": "/tmp"} {'):
            with self.subTest(stdin=stdin):
                self.assertEqual(self.line(stdin=stdin), "🔒 sandbox · workspace")

    def test_a_non_object_top_level_payload_shows_the_sandbox_and_placeholder(self):
        for name, payload in (("array", []), ("string", "hello")):
            with self.subTest(payload=name):
                self.assertEqual(self.line(payload), "🔒 sandbox · workspace")

    def test_a_non_object_rate_limit_or_context_drops_only_its_segment(self):
        base = "🔒 sandbox · widgets · id abcdef01"
        ctx = " · ctx 142k/1M 14%"
        limits = " · 5h 30% · 7d 60%"
        for name, bad in (("string", "x"), ("number", 42), ("array", [1])):
            with self.subTest(field="rate_limits", value=name):
                self.assertEqual(self.line(self.claude(rate_limits=bad)), base + ctx)
            with self.subTest(field="five_hour", value=name):
                self.assertEqual(
                    self.line(self.claude(rate_limits={
                        "five_hour": bad, "seven_day": {"used_percentage": 60}})),
                    base + ctx + " · 7d 60%")
            with self.subTest(field="context_window", value=name):
                self.assertEqual(self.line(self.claude(context_window=bad)),
                                 base + limits)

    def test_rate_limit_fields_accept_only_bounded_numbers(self):
        base = "🔒 sandbox · widgets · id abcdef01 · ctx 142k/1M 14%"
        # Place the reset mid-minute so a second ticking between Python and bash
        # stays inside 2h1m; without floor(), reset_fmt strips the decimal point.
        future = int(time.time()) + 7290
        for key, label in (("five_hour", "5h"), ("seven_day", "7d")):
            for name, value, shown in (
                    ("tiny float", 1e-7, f" · {label} 0%"),
                    ("string", "abc", ""),
                    ("null", None, ""),
                    ("negative", -1, ""),
                    ("above cap", 10**6 + 1, "")):
                with self.subTest(window=key, used_percentage=name):
                    self.assertEqual(
                        self.line(self.claude(
                            rate_limits={key: {"used_percentage": value}})),
                        base + shown)
            for name, reset, shown in (
                    ("float mid-minute", future + 0.5, " ⟳2h1m"),
                    ("numeric string", str(future), ""),
                    ("above cap", 10**12, ""),
                    ("negative future epoch", -future, "")):
                with self.subTest(window=key, resets_at=name):
                    self.assertEqual(
                        self.line(self.claude(
                            rate_limits={key: {"used_percentage": 30,
                                               "resets_at": reset}})),
                        f"{base} · {label} 30%{shown}")

    def test_the_branch_shows_inside_a_repo_only(self):
        self.assertEqual(self.line(self.agy()), "🔒 sandbox · widgets")
        subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_GIT, "init", "-q", "-b", "gizmo", str(self.plain)], check=True,
            capture_output=True, timeout=60)
        self.assertEqual(self.line(self.agy()), "🔒 sandbox · widgets · ⎇ gizmo")

    def test_the_context_segment_hides_without_a_current_figure(self):
        def window(**over):
            return {"total_input_tokens": 142000, "context_window_size": 1000000,
                    "current_usage": {"input_tokens": 142000}, **over}
        for name, cw in (("no current usage", window(current_usage=None)),
                         ("a false current usage", window(current_usage=False)),
                         ("a true current usage", window(current_usage=True)),
                         ("a zero current usage", window(current_usage=0)),
                         ("a string current usage", window(current_usage="x")),
                         ("an array current usage", window(current_usage=[1])),
                         ("a zero total", window(total_input_tokens=0)),
                         ("a zero size", window(context_window_size=0)),
                         ("a string total", window(total_input_tokens="142000")),
                         ("a string size", window(context_window_size="1000000")),
                         ("a total below 1", window(total_input_tokens=0.5)),
                         ("a size below 1", window(context_window_size=0.5)),
                         ("a total above cap", window(total_input_tokens=10**15 + 1)),
                         ("a size above cap", window(context_window_size=10**15 + 1)),
                         ("no size", {"total_input_tokens": 142000,
                                      "current_usage": {"input_tokens": 1}})):
            with self.subTest(case=name):
                self.assertEqual(self.line(self.claude(context_window=cw)),
                                 "🔒 sandbox · widgets · id abcdef01 · 5h 30% · 7d 60%")
        with self.subTest(case="float total and size are floored"):
            self.assertEqual(
                self.line(self.claude(context_window=window(
                    total_input_tokens=142000.5, context_window_size=1000000.9))),
                "🔒 sandbox · widgets · id abcdef01 · ctx 142k/1M 14% · 5h 30% · 7d 60%")


if __name__ == "__main__":
    unittest.main()
