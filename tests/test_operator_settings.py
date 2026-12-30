# SPDX-License-Identifier: Apache-2.0
"""The operator's own settings, merged at boot over a tier's baked ones.

``sandbox-common/operator-settings.sh`` is sourced by each tier's setup hook in its
sandbox-user phase; ``merge_operator_settings`` is run here as a hook runs it, under
``set -euo pipefail``, on a copy of each tier's real template with the spec lifted
from that tier's ``tier-setup.sh``, so a spec edited there is the spec tested.
``sandbox-common/credential-names.sh`` is run on its own, as the host will source it.
Where each hook calls the merge is held in tests/test_sandbox_wiring.py.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "sandbox-common" / "operator-settings.sh"
NAMES = ROOT / "sandbox-common" / "credential-names.sh"

_BASH = shutil.which("bash")
_JQ = shutil.which("jq")
# Missing tools SKIP on a dev machine and FAIL under DOCKADE_REQUIRE_TOOLS, which CI
# sets, as in tests/test_launcher_lib.py.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))
_ROOT_SKIP = "root reads and writes a file whatever its mode"

# As a hook runs it: strict, with something after the call that must still run.
_HARNESS = ('set -euo pipefail; source "$1"; merge_operator_settings "$2" "$3" "$4"; '
            'echo "went on"')
_WENT_ON = "went on\n"
_KEYS = "  Operator settings -> merged: "


def _spec(image_dir: str) -> dict:
    hook = (ROOT / image_dir / "tier-setup.sh").read_text()
    found = re.findall(r"^OPERATOR_SETTINGS_SPEC='([^']*)'$", hook, re.M)
    if len(found) != 1:
        raise AssertionError(f"{image_dir}/tier-setup.sh no longer sets OPERATOR_SETTINGS_SPEC once")
    return json.loads(found[0])


# image dir -> its baked template, as the image installs it.
_TEMPLATES = {"claude-sandbox": "user-settings.json",
              "opencode-sandbox": "opencode.json",
              "antigravity-sandbox": "settings.json"}


class _Merge(unittest.TestCase):
    """A temp dir holding one tier's baked template as dest and the operator's file."""

    TIER = "claude-sandbox"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.spec = _spec(self.TIER)
        self.dest = self.root / "config" / "settings.json"
        self.dest.parent.mkdir()
        self.dest.write_bytes((ROOT / self.TIER / _TEMPLATES[self.TIER]).read_bytes())
        self.src = self.root / "operator" / "settings.json"
        self.src.parent.mkdir()

    def merge(self, src: Path | None = None, dest: Path | None = None):
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _HARNESS, "merge", str(HELPER), str(src or self.src),
             str(dest or self.dest), json.dumps(self.spec)],
            capture_output=True, text=True, encoding="utf-8", timeout=30)

    def operator(self, doc) -> None:
        self.src.write_text(json.dumps(doc))

    def baked(self) -> dict:
        return json.loads((ROOT / self.TIER / _TEMPLATES[self.TIER]).read_text())

    def merged(self, doc) -> tuple[dict, subprocess.CompletedProcess]:
        self.operator(doc)
        proc = self.merge()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.endswith(_WENT_ON), proc.stdout)
        self.assertIn(_KEYS, proc.stdout, proc.stderr)
        return json.loads(self.dest.read_text()), proc

    def warnings(self, proc) -> list[str]:
        return [line for line in proc.stderr.splitlines() if line.startswith("WARNING: ")]


@unittest.skipUnless((_BASH and _JQ) or _STRICT, "bash or jq is not installed")
class SpecTests(unittest.TestCase):
    """Each tier's spec, as its hook holds it. Dropping a list from one would let the
    operator's file replace the baked entries, the /refs grant among them."""

    def test_each_tier_names_its_lists(self):
        self.assertEqual(_spec("claude-sandbox"), {
            "lists": [["permissions", "allow"], ["permissions", "deny"],
                      ["permissions", "ask"], ["permissions", "additionalDirectories"]],
            "list_maps": [["hooks"]],
            "dropped": {"enabledPlugins": "~/.config/dockade/claude/plugins on the host",
                        "extraKnownMarketplaces": "~/.config/dockade/claude/marketplaces on the host"},
            "credential_keys": ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport",
                                "customHeadersHelper", "gcpAuthRefresh",
                                "otelHeadersHelper", "proxyAuthHelper"]})
        self.assertEqual(_spec("opencode-sandbox"),
                         {"lists": [], "list_maps": [], "dropped": {}})
        self.assertEqual(_spec("antigravity-sandbox"), {
            "lists": [["permissions", "allow"], ["permissions", "deny"],
                      ["permissions", "ask"], ["trustedWorkspaces"]],
            "list_maps": [], "dropped": {}})

    def test_every_list_in_a_template_is_on_its_tiers_spec(self):
        # A baked list off the spec would be replaced by an operator's, not grown.
        def lists(node, path=()):
            if isinstance(node, dict):
                for key, value in node.items():
                    yield from lists(value, (*path, key))
            elif isinstance(node, list):
                yield list(path)
        for image_dir, template in _TEMPLATES.items():
            with self.subTest(tier=image_dir):
                doc = json.loads((ROOT / image_dir / template).read_text())
                spec = _spec(image_dir)
                for path in lists(doc):
                    self.assertIn(path, spec["lists"])


@unittest.skipUnless((_BASH and _JQ) or _STRICT, "bash or jq is not installed")
class ClaudeMergeTests(_Merge):
    """Claude's template, with its deny list replaced by one entry and a hook added, so
    a list these tests grow has a known baked side to keep."""

    def setUp(self):
        super().setUp()
        doc = self.baked()
        doc["permissions"]["deny"] = ["Bash(rm -rf /)"]
        doc["hooks"] = {"Stop": [{"hooks": [{"type": "command", "command": "baked"}]}]}
        self.dest.write_text(json.dumps(doc, indent=2) + "\n")
        self.before = json.loads(self.dest.read_text())

    def test_absent_leaves_the_file_byte_for_byte_and_says_nothing(self):
        before = self.dest.read_bytes()
        proc = self.merge()
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, _WENT_ON, ""))
        self.assertEqual(self.dest.read_bytes(), before)

    def test_a_scalar_wins_and_objects_merge_key_by_key(self):
        doc, _ = self.merged({"model": "opus", "statusLine": {"command": "mine"},
                              "skipDangerousModePermissionPrompt": False})
        self.assertEqual(doc["model"], "opus")
        self.assertEqual(doc["statusLine"], {"type": "command", "command": "mine"})
        self.assertIs(doc["skipDangerousModePermissionPrompt"], False)
        self.assertEqual(doc["permissions"], self.before["permissions"])

    def test_the_refs_directory_stays_first_and_an_operator_entry_lands_once(self):
        doc, _ = self.merged({"permissions": {
            "additionalDirectories": ["/data", "/refs", "/data"]}})
        self.assertEqual(doc["permissions"]["additionalDirectories"], ["/refs", "/data"])

    def test_each_permission_list_grows_with_the_baked_entries_first(self):
        doc, _ = self.merged({"permissions": {
            "allow": ["Bash(ls)", "Bash(ls)"], "deny": ["Bash(rm -rf /)", "WebSearch"],
            "ask": ["Bash(git push)"]}})
        self.assertEqual(doc["permissions"], {
            "additionalDirectories": ["/refs"], "allow": ["Bash(ls)"],
            "deny": ["Bash(rm -rf /)", "WebSearch"], "ask": ["Bash(git push)"]})

    def test_the_templates_own_deny_rules_stay_ahead_of_the_operators(self):
        # Exact: a bare `Agent` would take local subagents away too.
        self.dest.write_bytes((ROOT / self.TIER / _TEMPLATES[self.TIER]).read_bytes())
        doc, _ = self.merged({"permissions": {"deny": ["WebSearch"]}})
        self.assertEqual(doc["permissions"]["deny"], [
            "RemoteTrigger", "Agent(isolation:remote)", "Skill(skill:schedule)",
            "WebSearch"])

    def test_a_hook_events_list_grows_and_a_new_event_is_added(self):
        baked = self.before["hooks"]["Stop"][0]
        mine = {"hooks": [{"type": "command", "command": "mine"}]}
        doc, _ = self.merged({"hooks": {"Stop": [mine, baked], "PreToolUse": [mine, mine]}})
        self.assertEqual(doc["hooks"], {"Stop": [baked, mine], "PreToolUse": [mine]})

    def test_a_list_the_template_lacks_is_still_taken_once_per_entry(self):
        # The real template has no hooks at all: the object the list sits in is new.
        self.dest.write_bytes((ROOT / self.TIER / _TEMPLATES[self.TIER]).read_bytes())
        mine = {"hooks": [{"type": "command", "command": "mine"}]}
        doc, _ = self.merged({"hooks": {"Stop": [mine, mine]}})
        self.assertEqual(doc["hooks"], {"Stop": [mine]})

    def test_an_array_on_no_list_is_replaced(self):
        doc = self.before | {"companyAnnouncements": ["baked"]}
        self.dest.write_text(json.dumps(doc))
        merged, _ = self.merged({"companyAnnouncements": ["mine"]})
        self.assertEqual(merged["companyAnnouncements"], ["mine"])

    def test_the_plugin_keys_are_dropped_with_their_route(self):
        doc, proc = self.merged({"enabledPlugins": {"a@b": True},
                                 "extraKnownMarketplaces": {"b": {}}, "model": "opus"})
        self.assertNotIn("enabledPlugins", doc)
        self.assertNotIn("extraKnownMarketplaces", doc)
        self.assertEqual(self.warnings(proc), [
            f"WARNING: {self.src} sets enabledPlugins, which is not merged: use "
            "~/.config/dockade/claude/plugins on the host.",
            f"WARNING: {self.src} sets extraKnownMarketplaces, which is not merged: use "
            "~/.config/dockade/claude/marketplaces on the host."])
        self.assertIn(f"{_KEYS}model\n", proc.stdout)

    def test_a_credential_shaped_env_name_warns_with_its_path_and_still_merges(self):
        doc, proc = self.merged({"env": {"GITHUB_TOKEN": "x", "GIT_AUTHOR_NAME": "y",
                                         "MAX_THINKING_TOKENS": "1"}})
        self.assertEqual(doc["env"], {"GITHUB_TOKEN": "x", "GIT_AUTHOR_NAME": "y",
                                      "MAX_THINKING_TOKENS": "1"})
        warnings = self.warnings(proc)
        self.assertEqual(len(warnings), 1, warnings)
        self.assertTrue(warnings[0].startswith(f"WARNING: {self.src} sets env.GITHUB_TOKEN, "),
                        warnings[0])
        self.assertIn("write-capable credential must never be in the sandbox", warnings[0])

    def test_each_credential_command_key_warns_once_and_is_kept(self):
        for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport",
                    "customHeadersHelper", "gcpAuthRefresh", "otelHeadersHelper",
                    "proxyAuthHelper"):
            with self.subTest(key=key):
                doc, proc = self.merged({key: "echo sk"})
                self.assertEqual(doc[key], "echo sk")
                self.assertEqual(proc.stderr, (
                    f"WARNING: {self.src} sets {key}, a command that supplies a credential. "
                    "This tier's vendor credential comes from the CLI's session login, never "
                    "an injected API key, and a write-capable credential must never be in the "
                    "sandbox.\n"))

    def test_a_credential_command_name_below_the_top_level_never_warns(self):
        _, proc = self.merged({"statusLine": {"apiKeyHelper": "echo sk"}})
        self.assertEqual(proc.stderr, "")

    def test_a_baked_credential_name_never_warns(self):
        self.dest.write_text(json.dumps(self.before | {"env": {"SOME_TOKEN": "baked"}}))
        doc, proc = self.merged({"model": "opus"})
        self.assertEqual(doc["env"], {"SOME_TOKEN": "baked"})
        self.assertEqual(proc.stderr, "")

    def test_the_keys_line_names_exactly_the_kept_keys(self):
        _, proc = self.merged({"model": "opus", "env": {}, "enabledPlugins": {}})
        self.assertEqual(proc.stdout, f"{_KEYS}model, env\n{_WENT_ON}")
        _, proc = self.merged({})
        self.assertEqual(proc.stdout, f"{_KEYS}(no keys)\n{_WENT_ON}")
        self.assertEqual(proc.stderr, "")

    def test_a_key_is_shown_without_its_control_characters(self):
        _, proc = self.merged({"a\u001b[2Jb": 1, "env": {"X\nTOKEN": "1"}})
        self.assertIn(f"{_KEYS}a?[2Jb, env\n", proc.stdout)
        self.assertNotIn("\u001b", proc.stdout + proc.stderr)
        self.assertIn("sets env.X?TOKEN, ", proc.stderr)

    def test_each_end_of_the_c0_and_c1_ranges_is_shown_as_a_question_mark(self):
        # The first and last character of each range, and the one just past each.
        _, proc = self.merged({"a\u0000\u001fb": 1, "c\u007f\u009fd": 2,
                               "e\u0020\u00a0f": 3})
        self.assertIn(f"{_KEYS}a??b, c??d, e\u0020\u00a0f\n", proc.stdout)

    def test_a_key_only_named_like_env_is_not_checked(self):
        _, proc = self.merged({"envs": {"GITHUB_TOKEN": "x"},
                               "environmentVariables": {"NPM_TOKEN": "y"},
                               "my_env": {"A_SECRET": "z"}})
        self.assertEqual(proc.stderr, "")

    def test_the_file_is_replaced_with_its_mode_and_twice_is_once(self):
        self.dest.chmod(0o640)
        inode = self.dest.stat().st_ino
        doc = {"model": "opus", "permissions": {"allow": ["Bash(ls)"]},
               "hooks": {"Stop": [{"hooks": []}]}}
        once, _ = self.merged(doc)
        self.assertNotEqual(self.dest.stat().st_ino, inode)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o640)
        self.assertEqual(sorted(p.name for p in self.dest.parent.iterdir()), ["settings.json"])
        twice, _ = self.merged(doc)
        self.assertEqual(twice, once)


@unittest.skipUnless((_BASH and _JQ) or _STRICT, "bash or jq is not installed")
class RefusalTests(_Merge):
    """Each one: a single warning, no keys line, status 0 with the hook going on, and
    the baked file byte for byte as it was."""

    def setUp(self):
        super().setUp()
        self.before = self.dest.read_bytes()

    def assertRefused(self, proc, reason: str, dest: Path | None = None):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, _WENT_ON)
        warnings = self.warnings(proc)
        self.assertEqual(len(warnings), 1, proc.stderr)
        self.assertIn(reason, warnings[0])
        self.assertTrue(warnings[0].endswith("the operator's settings were not merged."),
                        warnings[0])
        self.assertEqual((dest or self.dest).read_bytes(), self.before)
        self.assertEqual(sorted(p.name for p in self.dest.parent.iterdir()), ["settings.json"])

    def test_a_file_that_is_not_plain_json_is_refused(self):
        for text, reason in (('{"model": "opus", // mine\n}', "is not plain JSON"),
                             ('{"model": "opus",}', "is not plain JSON"),
                             ("{", "is not plain JSON"),
                             ('{"model": "opus"} {"theme": "dark"}',
                              "it is not exactly one JSON object"),
                             ("", "it is not exactly one JSON object")):
            with self.subTest(text=text):
                self.src.write_text(text)
                self.assertRefused(self.merge(), reason)

    def test_a_document_that_is_not_one_object_is_refused(self):
        for doc in ([], ["model"], "opus", None, 1):
            with self.subTest(doc=doc):
                self.operator(doc)
                self.assertRefused(self.merge(), "it is not exactly one JSON object")

    def test_a_fifo_or_directory_is_refused_without_being_opened(self):
        fifo = self.root / "operator" / "fifo"
        os.mkfifo(fifo)
        directory = self.root / "operator" / "dir"
        directory.mkdir()
        dangling = self.root / "operator" / "dangling"
        dangling.symlink_to(self.root / "nowhere")
        for src in (fifo, directory, dangling):
            with self.subTest(src=src.name):
                self.assertRefused(self.merge(src), f"{src} is not a regular file")

    @unittest.skipIf(os.geteuid() == 0, _ROOT_SKIP)
    def test_an_unreadable_file_is_refused(self):
        self.operator({"model": "opus"})
        self.src.chmod(0)
        self.addCleanup(self.src.chmod, 0o644)
        self.assertRefused(self.merge(), f"{self.src} could not be read")

    def test_a_shape_that_would_drop_a_baked_list_is_refused(self):
        for doc, reason in (
                ({"permissions": None}, "permissions is not an object"),
                ({"permissions": ["Bash(ls)"]}, "permissions is not an object"),
                ({"permissions": {"allow": "Bash(ls)"}}, "permissions.allow is not an array"),
                ({"permissions": {"deny": None}}, "permissions.deny is not an array"),
                ({"permissions": {"ask": {}}}, "permissions.ask is not an array"),
                ({"permissions": {"additionalDirectories": "/data"}},
                 "permissions.additionalDirectories is not an array"),
                ({"hooks": "mine"}, "hooks is not an object"),
                ({"hooks": {"Stop": {"hooks": []}}}, "hooks.Stop is not an array")):
            with self.subTest(doc=doc):
                self.operator(doc)
                self.assertRefused(self.merge(), f"{self.src}: {reason}")

    def test_a_baked_file_caught_half_written_or_not_an_object_is_refused(self):
        self.operator({"model": "opus"})
        for text in ('{"statusLine": {"ty', "", "[]", '{"a": 1} {"b": 2}'):
            with self.subTest(text=text):
                self.dest.write_text(text)
                self.before = self.dest.read_bytes()
                self.assertRefused(self.merge(), f"{self.dest} is not one JSON object")

    def test_a_missing_baked_file_is_refused(self):
        self.operator({"model": "opus"})
        missing = self.dest.parent / "missing.json"
        proc = self.merge(dest=missing)
        self.assertRefused(proc, f"{missing} is not one JSON object")
        self.assertFalse(missing.exists())

    @unittest.skipIf(os.geteuid() == 0, _ROOT_SKIP)
    def test_an_unwritable_directory_is_refused(self):
        self.operator({"model": "opus"})
        self.dest.parent.chmod(0o555)
        self.addCleanup(self.dest.parent.chmod, 0o755)
        self.assertRefused(self.merge(), f"{self.dest} could not be written")

    def test_a_failed_rename_leaves_no_temp_file_beside_the_baked_one(self):
        # mktemp and the write succeed; the rename is made to fail by a function of
        # the same name, which the helper's call resolves to before the binary.
        self.operator({"model": "opus"})
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", "mv() { return 1; }; " + _HARNESS, "merge", str(HELPER),
             str(self.src), str(self.dest), json.dumps(self.spec)],
            capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertRefused(proc, f"{self.dest} could not be written")

    def test_a_baked_list_that_is_not_one_cannot_be_merged_into(self):
        self.dest.write_text('{"permissions": {"allow": "Bash(ls)"}}\n')
        self.before = self.dest.read_bytes()
        self.operator({"permissions": {"allow": ["Bash(pwd)"]}})
        self.assertRefused(self.merge(), f"{self.src} could not be merged into {self.dest}")

    def test_rules_that_cannot_be_read_refuse_the_merge(self):
        self.operator({"model": "opus"})
        self.spec = "not json"
        proc = self.merge()
        self.assertRefused(proc, f"{self.src}: the merge rules could not be read")
        # The one warning is all of it: no error of jq's own beside it.
        self.assertEqual(proc.stderr.splitlines(), self.warnings(proc))

    def test_a_refused_file_still_warns_on_its_credential_names(self):
        self.operator({"permissions": None, "apiKeyHelper": "echo sk",
                       "env": {"GITHUB_TOKEN": "x"},
                       "enabledPlugins": {"env": {"NPM_TOKEN": "y"}}})
        proc = self.merge()
        self.assertEqual(proc.stdout, _WENT_ON)
        self.assertEqual(self.dest.read_bytes(), self.before)
        warnings = self.warnings(proc)
        self.assertEqual(len(warnings), 4, warnings)
        self.assertIn(" sets env.GITHUB_TOKEN, ", warnings[0])
        self.assertIn(" sets enabledPlugins.env.NPM_TOKEN, ", warnings[1])
        self.assertIn(" sets apiKeyHelper, ", warnings[2])
        self.assertIn("permissions is not an object", warnings[3])
        # One that parses as two documents is checked whole.
        self.src.write_text('{"env": {"A_SECRET": 1}} {"env": {"B_KEY": 2}, "awsAuthRefresh": "x"}')
        warnings = self.warnings(self.merge())
        self.assertEqual(len(warnings), 4, warnings)
        self.assertIn(" sets env.A_SECRET, ", warnings[0])
        self.assertIn(" sets env.B_KEY, ", warnings[1])
        self.assertIn(" sets awsAuthRefresh, ", warnings[2])
        self.assertIn("it is not exactly one JSON object", warnings[3])
        self.assertEqual(self.dest.read_bytes(), self.before)

    def test_a_document_with_no_keys_does_not_hide_a_credential_command_after_it(self):
        # A scalar: jq lists an array's indices as keys without an error.
        self.src.write_text('1 {"apiKeyHelper": "echo sk"}')
        warnings = self.warnings(self.merge())
        self.assertEqual(len(warnings), 2, warnings)
        self.assertIn(" sets apiKeyHelper, ", warnings[0])
        self.assertIn("it is not exactly one JSON object", warnings[1])
        self.assertEqual(self.dest.read_bytes(), self.before)


@unittest.skipUnless((_BASH and _JQ) or _STRICT, "bash or jq is not installed")
class OpencodeMergeTests(_Merge):
    TIER = "opencode-sandbox"

    def test_mcp_merges_and_an_environment_name_warns_with_its_path(self):
        doc, proc = self.merged({
            "mcp": {"files": {"type": "local", "command": ["mcp-files"],
                              "environment": {"FILES_ROOT": "/workspace"}}},
            "formatter": {"x": {"command": ["fmt"], "environment": {"API_KEY": "k"}}}})
        self.assertEqual(doc["mcp"]["files"]["command"], ["mcp-files"])
        self.assertEqual(doc["provider"], self.baked()["provider"])
        warnings = self.warnings(proc)
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn(f"{self.src} sets formatter.x.environment.API_KEY, ", warnings[0])

    def test_the_refs_grant_merges_key_by_key(self):
        doc, _ = self.merged({"permission": {"external_directory": {"/data/**": "allow"}}})
        self.assertEqual(doc["permission"]["external_directory"],
                         {"/refs/**": "allow", "/data/**": "allow"})

    def test_an_array_on_no_list_is_replaced(self):
        doc, _ = self.merged({"provider": {"local": {"models": {"local": {"name": "x"}}}},
                              "instructions": ["mine.md"]})
        self.assertEqual(doc["instructions"], ["mine.md"])
        self.assertEqual(doc["provider"]["local"]["models"]["local"]["limit"],
                         self.baked()["provider"]["local"]["models"]["local"]["limit"])


@unittest.skipUnless((_BASH and _JQ) or _STRICT, "bash or jq is not installed")
class AntigravityMergeTests(_Merge):
    TIER = "antigravity-sandbox"

    def test_the_read_allow_stays_first_and_the_lists_grow(self):
        self.dest.write_text(json.dumps(self.baked() | {"trustedWorkspaces": ["/workspace/a"]}))
        doc, _ = self.merged({"permissions": {"allow": ["read_file(/data)"],
                                              "deny": ["run_command(rm)"]},
                              "trustedWorkspaces": ["/workspace/b", "/workspace/a"],
                              "agentMode": "auto"})
        self.assertEqual(
            doc["permissions"],
            {"allow": ["read_file(/refs)", "mcp(gateway/*)", "read_file(/data)"],
             "deny": ["run_command(rm)"]})
        self.assertEqual(doc["trustedWorkspaces"], ["/workspace/a", "/workspace/b"])
        self.assertEqual(doc["agentMode"], "auto")
        self.assertIs(doc["enableTerminalSandbox"], False)

    def test_a_trusted_workspaces_list_that_is_not_an_array_is_refused(self):
        before = self.dest.read_bytes()
        self.operator({"trustedWorkspaces": "/workspace/b"})
        proc = self.merge()
        self.assertEqual(proc.stdout, _WENT_ON)
        self.assertIn("trustedWorkspaces is not an array", proc.stderr)
        self.assertEqual(self.dest.read_bytes(), before)


_NAMES_HARNESS = ('set -u; source "$1"; shift; for n in "$@"; do '
                  'if credential_shaped_name "$n"; then echo "yes $n"; else echo "no $n"; fi; done')


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class CredentialNameTests(unittest.TestCase):
    """``credential_shaped_name``, alone under set -u, as sandbox-lib.sh will source it
    on the host, where there is no jq."""

    def verdicts(self, *names: str) -> dict[str, bool]:
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", _NAMES_HARNESS, "names", str(NAMES), *names],
            capture_output=True, text=True, encoding="utf-8", timeout=30,
            env={"PATH": "/nonexistent"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        verdicts = {}
        for line in proc.stdout.splitlines():
            verdict, _, name = line.partition(" ")
            verdicts[name] = verdict == "yes"
        return verdicts

    def test_sourcing_it_says_nothing(self):
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_BASH, "-c", 'set -u; source "$1"', "names", str(NAMES)],
            capture_output=True, text=True, timeout=30)
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, "", ""))

    def test_a_word_that_is_or_ends_in_a_stem_matches_in_any_case(self):
        names = ("GITHUB_TOKEN", "token", "MY_SECRET", "secret-thing", "AWS_ACCESS_KEY",
                 "OPENAI_APIKEY", "db-password", "DB_PASSWD", "GOOGLE_CREDENTIALS",
                 "Gcp_Credential_File", "HOTKEY", "a_b_c_Token",
                 # A known false positive, kept: a name about a key, not holding one.
                 "CLAUDE_CODE_API_KEY_HELPER_TTL_MS")
        self.assertEqual(self.verdicts(*names), dict.fromkeys(names, True))

    def test_a_name_with_no_such_word_misses(self):
        names = ("MAX_THINKING_TOKENS", "GIT_AUTHOR_NAME", "AWS_KEYS", "SSL_KEYFILE",
                 "DOCKER_SECRETS", "TOKENIZER", "KEYBOARD", "PATH", "", "_", "-")
        self.assertEqual(self.verdicts(*names), dict.fromkeys(names, False))

    def test_the_list_holds_each_stem_the_docs_name(self):
        self.assertIn("CREDENTIAL_NAME_STEMS=(TOKEN SECRET KEY PASSWORD PASSWD CREDENTIAL "
                      "CREDENTIALS)\n", NAMES.read_text())


if __name__ == "__main__":
    unittest.main()
