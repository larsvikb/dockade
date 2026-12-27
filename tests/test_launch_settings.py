# SPDX-License-Identifier: Apache-2.0
"""Claude's per-container plugin settings: rendered, installed, noted, and passed on.

Each launch has its own marketplaces and plugins, so they live in the container's own
``/etc/claude-code/launch-settings.json`` rather than in the config volume every
sibling shares, and the root-owned wrapper hands the file to every ``claude`` call.

What runs here is lifted out of the scripts and pointed at temp directories: the
render, the note and the advisory as functions, the root phase's install block with
``gosu`` and ``install`` stubbed, and the wrapper with a stub for the real binary.
The rest of the hook writes /etc as root, which needs the container.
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
TIER_SETUP = (ROOT / "claude-sandbox" / "tier-setup.sh").read_text()
WRAPPER = (ROOT / "claude-sandbox" / "claude-wrapper.sh").read_text()
REEXEC = 'exec gosu "$USERNAME" "$0" "$@"'

_BASH = shutil.which("bash")
_SH = shutil.which("sh")
_JQ = shutil.which("jq")
# Missing bash or jq SKIPS on a dev machine and FAILS under DOCKADE_REQUIRE_TOOLS,
# which CI sets — as in tests/test_refs_note.py.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))
_TOOLS = bool(_BASH and _JQ)


def _function(name: str) -> str:
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", TIER_SETUP, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"tier-setup.sh no longer defines {name}()")
    return match.group(0)


def _shape() -> str:
    match = re.search(r"^LAUNCH_SHAPE='.*?'\n", TIER_SETUP, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError("tier-setup.sh no longer defines LAUNCH_SHAPE")
    return match.group(0)


def _status_entry() -> str:
    match = re.search(r"^MARKETPLACE_STATUS_ENTRY='.*?'\n", TIER_SETUP, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError("tier-setup.sh no longer defines MARKETPLACE_STATUS_ENTRY")
    return match.group(0)


def _assignment(src: str, name: str) -> str:
    match = re.search(rf'^\s*{name}="?([^"\n]+)"?$', src, re.MULTILINE)
    if match is None:
        raise AssertionError(f"no {name}= assignment")
    return match.group(1)


def _bash(script: str, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
        [_BASH, "-c", "set -euo pipefail; " + script, "harness", *args],
        capture_output=True, text=True, timeout=60,
        env={**os.environ, **(env or {})})


def _marketplace(where: Path, name: object, plugins: tuple[str, ...] = ("hello",)) -> Path:
    (where / ".claude-plugin").mkdir(parents=True)
    manifest = {"owner": {"name": "x"}, "plugins": [{"name": p} for p in plugins]}
    if name is not None:
        manifest["name"] = name
    (where / ".claude-plugin" / "marketplace.json").write_text(json.dumps(manifest))
    return where


@unittest.skipUnless(_TOOLS or _STRICT, "bash or jq is not installed")
class RenderTests(unittest.TestCase):
    """``render_launch_settings``: what is mounted and allowlisted, as JSON."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.mounted = Path(tmp.name) / "marketplaces"
        self.mounted.mkdir()

    def render(self, plugins: str = "", mounted: Path | None = None):
        proc = _bash(_function("render_launch_settings") + 'render_launch_settings "$1"',
                     str(mounted or self.mounted), env={"SANDBOX_PLUGINS": plugins})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.count("\n"), 1, "one line of JSON")
        return json.loads(proc.stdout), proc.stderr

    def test_a_directory_holding_marketplaces_registers_each_by_manifest_name(self):
        _marketplace(self.mounted / "dir-a", "alpha")
        _marketplace(self.mounted / "dir-b", "beta")
        (self.mounted / "not-a-marketplace").mkdir()
        settings, _ = self.render()
        self.assertEqual(settings, {"extraKnownMarketplaces": {
            "alpha": {"source": {"source": "directory", "path": f"{self.mounted}/dir-a"}},
            "beta": {"source": {"source": "directory", "path": f"{self.mounted}/dir-b"}},
        }})

    def test_a_directory_that_is_one_marketplace_registers_it(self):
        _marketplace(self.mounted, "solo")
        _marketplace(self.mounted / "nested", "ignored")
        settings, _ = self.render()
        self.assertEqual(list(settings["extraKnownMarketplaces"]), ["solo"])
        self.assertEqual(settings["extraKnownMarketplaces"]["solo"]["source"]["path"],
                         str(self.mounted))

    def test_a_nameless_manifest_is_skipped_with_a_warning(self):
        _marketplace(self.mounted / "nameless", None)
        _marketplace(self.mounted / "empty", "")
        (self.mounted / "broken" / ".claude-plugin").mkdir(parents=True)
        (self.mounted / "broken" / ".claude-plugin" / "marketplace.json").write_text("{")
        settings, err = self.render()
        self.assertEqual(settings, {})
        self.assertEqual(err.count("has no usable 'name' — skipping"), 3)

    def test_a_name_outside_the_alphabet_is_skipped_with_a_warning(self):
        for i, name in enumerate(("a b", "a`b", "a\nb", "a/b", "ü", "x*")):
            _marketplace(self.mounted / f"bad{i}", name)
        _marketplace(self.mounted / "good", "Good.name_1-2")
        settings, err = self.render()
        self.assertEqual(list(settings["extraKnownMarketplaces"]), ["Good.name_1-2"])
        self.assertEqual(err.count("outside [A-Za-z0-9._-] — skipping"), 6)

    def test_a_directory_outside_the_alphabet_is_skipped_with_a_warning(self):
        for i, dirname in enumerate(("a b", "a`b", "a\nb", "ü", "x*")):
            _marketplace(self.mounted / dirname, f"valid{i}")
        (self.mounted / "not a marketplace").mkdir()
        _marketplace(self.mounted / "Good.dir_1-2", "good")
        settings, err = self.render()
        self.assertEqual(list(settings["extraKnownMarketplaces"]), ["good"])
        self.assertEqual(err.count("directory name is outside [A-Za-z0-9._-] — skipping"), 5)
        self.assertNotIn("not a marketplace", err)
        self.assertNotIn("names itself", err)

    def test_a_duplicate_name_warns_and_the_last_wins(self):
        _marketplace(self.mounted / "a", "same")
        _marketplace(self.mounted / "b", "same")
        settings, err = self.render()
        self.assertIn("two mounted marketplaces both call themselves 'same'", err)
        self.assertEqual(settings["extraKnownMarketplaces"]["same"]["source"]["path"],
                         f"{self.mounted}/b")

    def test_an_id_a_mounted_manifest_lacks_is_skipped(self):
        _marketplace(self.mounted / "m", "mkt", plugins=("hello",))
        settings, err = self.render("hello@mkt typo@mkt")
        self.assertEqual(settings["enabledPlugins"], {"hello@mkt": True})
        self.assertIn("marketplace 'mkt' declares no plugin 'typo' — skipping 'typo@mkt'", err)

    def test_an_id_naming_an_unmounted_marketplace_passes_through_silently(self):
        # The advisory, run by the user phase, is what says so; the render does not.
        settings, err = self.render("p@official")
        self.assertEqual(settings, {"enabledPlugins": {"p@official": True}})
        self.assertEqual(err, "")

    def test_an_id_without_a_marketplace_is_skipped(self):
        settings, err = self.render("bare")
        self.assertEqual(settings, {})
        self.assertIn("'bare' is not in plugin@marketplace form", err)

    def test_commas_separate_ids_like_whitespace(self):
        settings, _ = self.render("a@m,b@m c@m")
        self.assertEqual(sorted(settings["enabledPlugins"]), ["a@m", "b@m", "c@m"])

    def test_nothing_mounted_or_allowed_renders_an_empty_object(self):
        for mounted in (self.mounted, self.mounted / "absent"):
            with self.subTest(mounted=mounted):
                settings, err = self.render(mounted=mounted)
                self.assertEqual(settings, {})
                self.assertEqual(err, "")

    def test_the_render_passes_the_shape_root_checks(self):
        for layout in ("several", "single"):
            with self.subTest(layout=layout), tempfile.TemporaryDirectory() as tmp:
                mounted = Path(tmp) / "marketplaces"
                mounted.mkdir()
                if layout == "several":
                    _marketplace(mounted / "m", "mkt")
                    plugins = "hello@mkt x@elsewhere"
                else:
                    _marketplace(mounted, "mkt")
                    plugins = "hello@mkt"
                proc = _bash(
                    _function("render_launch_settings") + _shape()
                    + 'jq -e --arg root "$1" "$LAUNCH_SHAPE" <<<"$(render_launch_settings "$1")"',
                    str(mounted), env={"SANDBOX_PLUGINS": plugins})
                self.assertEqual(proc.returncode, 0, proc.stderr)


@unittest.skipUnless(_TOOLS or _STRICT, "bash or jq is not installed")
class ShapeTests(unittest.TestCase):
    """``LAUNCH_SHAPE``, root's check on what the sandbox user rendered."""

    def accepts(self, doc: str, root: str | None = None) -> bool:
        if root is None:
            root = _assignment(TIER_SETUP, "MARKETPLACES_ROOT")
        proc = _bash(
            _shape() + 'jq -e --arg root "$2" "$LAUNCH_SHAPE" >/dev/null 2>&1 <<<"$1"',
            doc, root)
        return proc.returncode == 0

    def test_the_two_keys_pass(self):
        root = _assignment(TIER_SETUP, "MARKETPLACES_ROOT")
        self.assertTrue(self.accepts(json.dumps({
            "extraKnownMarketplaces": {"m": {"source": {"source": "directory", "path": f"{root}/dir"}}},
            "enabledPlugins": {"p@m": True}})))
        self.assertTrue(self.accepts(json.dumps({
            "extraKnownMarketplaces": {"m": {"source": {"source": "directory", "path": root}}},
            "enabledPlugins": {"p@m": True}})))
        self.assertTrue(self.accepts('{"enabledPlugins":{"p@m":true}}'))
        self.assertTrue(self.accepts(
            '{"extraKnownMarketplaces":{"m":{"source":{"path":"/other/root/dir"}}}}',
            root="/other/root"))
        self.assertTrue(self.accepts(
            '{"extraKnownMarketplaces":{"m":{"source":{"path":"/other/root"}}}}',
            root="/other/root"))
        self.assertFalse(self.accepts(
            json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}/dir"}}}}),
            root="/other/root"))

    def test_anything_else_fails(self):
        root = _assignment(TIER_SETUP, "MARKETPLACES_ROOT")
        valid_path = {"source": {"path": f"{root}/m"}}
        for doc in ("{}", "[]", "not json", '"x"',
                    '{"enabledPlugins":{}}',
                    '{"enabledPlugins":{"p@m":false}}',
                    '{"enabledPlugins":{"p@m":true},"hooks":{"x":true}}',
                    json.dumps({"extraKnownMarketplaces": {"": valid_path}}),
                    json.dumps({"extraKnownMarketplaces": {"a b": valid_path}}),
                    '{"extraKnownMarketplaces":[]}',
                    '{"enabledPlugins":[true]}',
                    json.dumps({"extraKnownMarketplaces": {"abc\n": valid_path}}),
                    '{"extraKnownMarketplaces":{"m":{}}}',
                    '{"extraKnownMarketplaces":{"m":"x"}}',
                    '{"extraKnownMarketplaces":{"m":{"source":"x"}}}',
                    '{"extraKnownMarketplaces":{"m":{"source":{}}}}',
                    '{"extraKnownMarketplaces":{"m":{"source":{"path":null}}}}',
                    '{"extraKnownMarketplaces":{"m":{"source":{"path":123}}}}',
                    '{"extraKnownMarketplaces":{"m":{"source":{"path":"/other/m"}}}}',
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}X"}}}}),
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}Xy"}}}}),
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}/"}}}}),
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}/a/b"}}}}),
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}/."}}}}),
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}/.."}}}}),
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}/a b"}}}}),
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}/a`b"}}}}),
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}/ü"}}}}),
                    json.dumps({"extraKnownMarketplaces": {"m": {"source": {"path": f"{root}/abc\n"}}}})):
            with self.subTest(doc=doc):
                self.assertFalse(self.accepts(doc))


@unittest.skipUnless(_TOOLS or _STRICT, "bash or jq is not installed")
class NoteTests(unittest.TestCase):
    """``launch_note``: the managed-note bullet, read from the settings and optional host status."""

    def note(self, doc: str, status: str = "") -> str:
        proc = _bash(
            'MARKETPLACES_ROOT="/marketplaces"\n'
            + _function("launch_note") + 'launch_note "$1" "$2"',
            doc, status)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_it_pairs_each_registered_marketplace_with_its_mounted_path(self):
        # Keys out of sorted order catch an implementation that zips keys[] with .[].
        several = {"extraKnownMarketplaces": {"beta": {"source": {"path": "/marketplaces/dir-b"}},
                                              "alpha": {"source": {"path": "/marketplaces/dir-a"}}},
                   "enabledPlugins": {"p@gamma": True}}
        self.assertEqual(
            self.note(json.dumps(several)).splitlines()[0],
            "- **Plugin marketplaces are mounted read-only**: "
            "`beta` (`/marketplaces/dir-b`), `alpha` (`/marketplaces/dir-a`).")
        single = {"extraKnownMarketplaces": {"solo": {"source": {"path": "/marketplaces"}}}}
        self.assertEqual(
            self.note(json.dumps(single)).splitlines()[0],
            "- **Plugin marketplaces are mounted read-only**: `solo` (`/marketplaces`).")

    def test_it_states_what_no_longer_turns_a_plugin_off(self):
        for doc in ('{"extraKnownMarketplaces":{"m":{"source":{"path":"/marketplaces/m"}}}}',
                    '{"enabledPlugins":{"p@m":true}}'):
            with self.subTest(doc=doc):
                note = " ".join(self.note(doc).split())
                self.assertIn("`/plugin disable` of a host-enabled plugin", note)
                self.assertIn("`enabledPlugins: false` in a project's or your own settings", note)
                self.assertIn("a `--settings` of its own", note)

    def test_plugins_alone_name_no_marketplace(self):
        note = self.note('{"enabledPlugins":{"p@m":true}}')
        self.assertNotIn("/marketplaces", note)
        self.assertTrue(note.startswith("- **Plugins are enabled host-side"))

    def test_nothing_is_said_for_empty_settings(self):
        for doc in ("{}", '{"extraKnownMarketplaces":{}}'):
            with self.subTest(doc=doc):
                self.assertEqual(self.note(doc), "")

    def test_status_adds_four_values_and_warns_only_where_note_fired(self):
        doc = json.dumps({"extraKnownMarketplaces": {
            "alpha": {"source": {"path": "/marketplaces/dir-a"}},
            "beta": {"source": {"path": "/marketplaces/dir-b"}},
            "gamma": {"source": {"path": "/marketplaces/dir-c"}},
            "plain": {"source": {"path": "/marketplaces/dir-d"}},
        }})
        status = ";".join([
            "dir-a/abcdef0/2026-12-01/2026-12-10/0/0",
            "dir-b/1234567/2026-08-01/failed/3/1",
            "dir-c/7654321/2026-11-01/never/-/0",
            "unmatched/deadbee/2026-01-01/failed/9/1",
        ])
        out = self.note(doc, status)
        lines = out.splitlines()
        self.assertIn(
            "`alpha` (`/marketplaces/dir-a`, commit `abcdef0`, 2026-12-01, last fetch 2026-12-10, 0 behind)",
            lines[0])
        self.assertIn(
            "`beta` (`/marketplaces/dir-b`, commit `1234567`, 2026-08-01, last fetch failed, 3 behind)",
            lines[0])
        self.assertIn(
            "`gamma` (`/marketplaces/dir-c`, commit `7654321`, 2026-11-01, never fetched, no upstream)",
            lines[0])
        self.assertIn("`plain` (`/marketplaces/dir-d`)", lines[0])
        self.assertNotIn("unmatched", out)
        self.assertNotIn("deadbee", out)
        self.assertIn("Checkouts needing attention: `beta`.", out)
        self.assertNotIn("Checkouts needing attention: `alpha`", out)
        self.assertIn("Tell the human it looks stale, its", out)
        self.assertIn("last fetch failed, or it is behind upstream", out)

    def test_status_matches_dot_for_single_layout(self):
        doc = json.dumps({"extraKnownMarketplaces": {
            "solo": {"source": {"path": "/marketplaces"}},
        }})
        out = self.note(doc, "./abcdef0/2026-12-01/2026-12-10/0/0")
        self.assertIn(
            "`solo` (`/marketplaces`, commit `abcdef0`, 2026-12-01, last fetch 2026-12-10, 0 behind)",
            out.splitlines()[0])
        self.assertNotIn("Checkouts needing attention", out)

    def test_unmatched_status_lists_marketplaces_as_today(self):
        doc = json.dumps({"extraKnownMarketplaces": {
            "solo": {"source": {"path": "/marketplaces/dir-a"}},
        }})
        out = self.note(doc, "other/abcdef0/2026-12-01/failed/3/1")
        self.assertEqual(
            out.splitlines()[0],
            "- **Plugin marketplaces are mounted read-only**: `solo` (`/marketplaces/dir-a`).")
        self.assertNotIn("Checkouts needing attention", out)


@unittest.skipUnless(_TOOLS or _STRICT, "bash or jq is not installed")
class AdvisoryTests(unittest.TestCase):
    """``plugin_advisory``: an enabled id whose marketplace nothing knows."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.settings = self.dir / "launch-settings.json"
        self.known = self.dir / "known_marketplaces.json"

    def advise(self) -> str:
        proc = _bash(_function("plugin_advisory") + 'plugin_advisory "$1" "$2"',
                     str(self.settings), str(self.known))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "")
        return proc.stderr

    def test_an_id_neither_mounted_nor_known_is_noted(self):
        self.settings.write_text('{"enabledPlugins":{"p@nowhere":true}}')
        self.assertIn("'p@nowhere' names marketplace 'nowhere', which is neither mounted",
                      self.advise())

    def test_an_id_naming_a_mounted_marketplace_is_silent(self):
        self.settings.write_text('{"extraKnownMarketplaces":{"m":{}},'
                                 '"enabledPlugins":{"p@m":true}}')
        self.assertEqual(self.advise(), "")

    def test_an_id_the_volume_knows_is_silent(self):
        self.settings.write_text('{"enabledPlugins":{"p@cached":true,"q@nowhere":true}}')
        self.known.write_text('{"cached":{}}')
        err = self.advise()
        self.assertNotIn("p@cached", err)
        self.assertIn("q@nowhere", err)

    def test_each_official_id_the_volume_lacks_is_said_to_be_cloned(self):
        self.settings.write_text(
            '{"enabledPlugins":{"p@claude-plugins-official":true,"r@claude-plugins-official":true}}')
        self.assertEqual(self.advise(), "".join(
            f"NOTE: '{p}@claude-plugins-official' names Claude Code's official"
            " marketplace, which this config\n"
            "      volume does not have. An interactive session tries to clone it from\n"
            "      github.com, and after a refusal the next one tries again: held for\n"
            "      approval in governed mode, refused by the firewall in standalone. The\n"
            "      plugin will not load without it.\n"
            for p in "pr"))

    def test_a_marketplace_named_like_the_official_one_keeps_the_ordinary_note(self):
        for market in ("my-claude-plugins-official", "claude-plugins-official-2"):
            with self.subTest(market=market):
                self.settings.write_text(json.dumps({"enabledPlugins": {f"q@{market}": True}}))
                self.assertEqual(self.advise(), (
                    f"NOTE: 'q@{market}' names marketplace '{market}', which is neither"
                    " mounted nor\n"
                    "      known to this config volume — it will not load until it is.\n"))

    def test_an_official_id_the_volume_knows_is_silent(self):
        self.settings.write_text('{"enabledPlugins":{"p@claude-plugins-official":true}}')
        self.known.write_text('{"claude-plugins-official":{}}')
        self.assertEqual(self.advise(), "")

    def test_no_launch_settings_is_silent(self):
        self.assertEqual(self.advise(), "")


@unittest.skipUnless(_TOOLS or _STRICT, "bash or jq is not installed")
class RootInstallTests(unittest.TestCase):
    """The root phase's block from the render to the managed note, run as written
    with ``gosu`` answering for the render and ``install`` copying stdin."""

    GOSU = '#!/bin/sh\n[ -z "$STUB_FAIL" ] || exit 1\nprintf "%s\\n" "$STUB_RENDER"\n'
    INSTALL = '#!/bin/sh\nfor last; do :; done\ncat > "$last"\n'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.etc = self.dir / "etc"
        self.etc.mkdir()
        self.refs = self.dir / "refs"
        self.refs.mkdir()
        bin_dir = self.dir / "bin"
        bin_dir.mkdir()
        for name, body in (("gosu", self.GOSU), ("install", self.INSTALL)):
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        self.path = f"{bin_dir}:{os.environ['PATH']}"
        self.root = _assignment(TIER_SETUP, "MARKETPLACES_ROOT")
        root_phase = TIER_SETUP.split(REEXEC, 1)[0]
        start = root_phase.index("    LAUNCH_SETTINGS=/etc/claude-code/")
        end = root_phase.index("    # Root is done.")
        self.block = (root_phase[start:end]
                      .replace("/etc/claude-code/", f"{self.etc}/")
                      .replace("refs_note /refs", f"refs_note {self.refs}"))

    def run_block(self, render: str = "{}", fail: bool = False, status: str = ""):
        script = (_function("refs_note") + _shape() + _status_entry()
                  + _function("launch_note") + _function("jdk_note")
                  + f'USERNAME=sandbox\nMARKETPLACES_ROOT="{self.root}"\n' + self.block)
        proc = _bash(script, env={"PATH": self.path, "STUB_RENDER": render,
                                  "STUB_FAIL": "1" if fail else "",
                                  "SANDBOX_MARKETPLACE_STATUS": status})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stderr

    @property
    def installed(self) -> Path:
        return self.etc / "launch-settings.json"

    @property
    def note(self) -> Path:
        return self.etc / "CLAUDE.md"

    def test_an_empty_render_installs_nothing(self):
        self.installed.write_text("stale")
        self.note.write_text("stale")
        self.assertEqual(self.run_block("{}"), "")
        self.assertFalse(self.installed.exists())
        self.assertFalse(self.note.exists())

    def test_a_failing_render_warns_and_boots_without_plugins(self):
        err = self.run_block(fail=True)
        self.assertIn("rendering the plugin settings failed — launching without plugins", err)
        self.assertFalse(self.installed.exists())

    def test_a_malformed_render_warns_and_boots_without_plugins(self):
        valid_path = {"source": {"path": f"{self.root}/m"}}
        for render in ("not json", '{"hooks":{}}',
                       json.dumps({"extraKnownMarketplaces": {"a`b": valid_path}}),
                       # jq -e alone judges only the last document of a stream.
                       '{"hooks":{"x":1}} {"enabledPlugins":{"p@m":true}}',
                       # Oniguruma's $ also matches before a trailing newline.
                       json.dumps({"extraKnownMarketplaces": {"abc\n": valid_path}}),
                       '{"extraKnownMarketplaces":{"mkt":{}}}',
                       '{"extraKnownMarketplaces":{"mkt":{"source":{"path":"/other/m"}}}}',
                       json.dumps({"extraKnownMarketplaces": {"mkt": {"source": {"path": f"{self.root}/.."}}}}),
                       json.dumps({"extraKnownMarketplaces": {"mkt": {"source": {"path": f"{self.root}/a/b"}}}})):
            with self.subTest(render=render):
                err = self.run_block(render)
                self.assertIn("malformed — launching without plugins", err)
                self.assertFalse(self.installed.exists())
                self.assertFalse(self.note.exists())

    def test_a_render_is_installed_and_noted(self):
        render = json.dumps({
            "extraKnownMarketplaces": {"mkt": {"source": {"source": "directory", "path": f"{self.root}/mkt-checkout"}}},
            "enabledPlugins": {"p@mkt": True},
        })
        self.assertEqual(self.run_block(render), "")
        self.assertEqual(json.loads(self.installed.read_text()), json.loads(render))
        self.assertIn(f"mounted read-only**: `mkt` (`{self.root}/mkt-checkout`).",
                      self.note.read_text())

    def test_the_refs_and_the_plugins_share_the_one_note(self):
        (self.refs / "docs").mkdir()
        self.run_block(json.dumps({"extraKnownMarketplaces": {"mkt": {"source": {"path": f"{self.root}/m"}}}}))
        note = self.note.read_text()
        self.assertIn("Reference material is mounted read-only", note)
        self.assertIn("Plugin marketplaces are mounted read-only", note)
        self.assertLess(note.index("Reference material"), note.index("Plugin marketplaces"))
        self.run_block("{}")
        self.assertNotIn("Plugin marketplaces", self.note.read_text())

    def test_a_jdk_image_adds_its_bullet_after_the_refs_and_the_plugins(self):
        (self.refs / "docs").mkdir()
        (self.etc / "jdk-version").write_text("javac 21.0.8\n")
        self.run_block(json.dumps({"extraKnownMarketplaces": {"mkt": {"source": {"path": f"{self.root}/m"}}}}))
        note = self.note.read_text()
        self.assertLess(note.index("Reference material"), note.index("Plugin marketplaces"))
        self.assertLess(note.index("Plugin marketplaces"), note.index("A JDK"))
        self.assertIn("`javac 21.0.8`", note)

    def test_a_jdk_image_alone_still_gets_a_note(self):
        (self.etc / "jdk-version").write_text("javac 21.0.8\n")
        self.run_block("{}")
        self.assertTrue(self.note.read_text().startswith("- **A JDK"))

    def test_without_a_version_file_the_note_is_as_before(self):
        (self.refs / "docs").mkdir()
        self.run_block(json.dumps({"extraKnownMarketplaces": {"mkt": {"source": {"path": f"{self.root}/m"}}}}))
        with_plugins = self.note.read_text()
        self.assertNotIn("JDK", with_plugins)
        self.assertTrue(with_plugins.rstrip().endswith("these plugins load in that session."))

    def test_root_drops_malformed_status_entries_and_keeps_valid_ones(self):
        render = json.dumps({"extraKnownMarketplaces": {
            "good": {"source": {"path": f"{self.root}/good"}},
            "ambig": {"source": {"path": f"{self.root}/ambig"}},
            "bad": {"source": {"path": f"{self.root}/bad"}},
        }})
        status = ";".join([
            "../abcdef0/2026-12-01/failed/1/1",
            "bad`k/abcdef0/2026-12-01/failed/1/1",
            "bad/abc123/2026-12-01/failed/1/1",
            "bad/ABCDEF0/2026-12-01/failed/1/1",
            "bad/abcdef0/2026-1-1/failed/1/1",
            "bad/abcdef0/2026-12-01/bogus/1/1",
            "bad/abcdef0/2026-12-01/failed/09/1",
            "bad/abcdef0/2026-12-01/failed/1/2",
            "bad/abcdef0/2026-12-01/failed/1/1/extra",
            "bad/abcdef0/2026-12-01/failed/1",
            "bad/abcdef0/2026-12-01/failed/1/1\n",
            "good/abcdef0/2026-12-01/2026-12-10/0/0",
            "ambig/abcdef0123/2026-12-02/failed/2/1",
        ])
        self.assertEqual(self.run_block(render, status=status), "")
        note = self.note.read_text()
        self.assertIn(
            f"`good` (`{self.root}/good`, commit `abcdef0`, 2026-12-01, last fetch 2026-12-10, 0 behind)",
            note)
        self.assertIn(
            f"`ambig` (`{self.root}/ambig`, commit `abcdef0123`, 2026-12-02, last fetch failed, 2 behind)",
            note)
        self.assertIn(f"`bad` (`{self.root}/bad`)", note)
        self.assertIn("Checkouts needing attention: `ambig`.", note)
        self.assertNotIn("bad`k", note)
        self.assertNotIn("ABCDEF0", note)

        # Also spy on the exact filtered status string handed to launch_note so
        # dropping ^ or $ anchors (or != "..") cannot slip past unmatched keys.
        script = (_function("refs_note") + _shape() + _status_entry()
                  + 'launch_note() { printf "FILTERED=%s\\n" "$2" >&2; }\n'
                  + _function("jdk_note")
                  + f'USERNAME=sandbox\nMARKETPLACES_ROOT="{self.root}"\n' + self.block)
        proc = _bash(script, env={"PATH": self.path, "STUB_RENDER": render,
                                  "STUB_FAIL": "",
                                  "SANDBOX_MARKETPLACE_STATUS": status})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(
            "FILTERED=good/abcdef0/2026-12-01/2026-12-10/0/0;"
            "ambig/abcdef0123/2026-12-02/failed/2/1\n",
            proc.stderr)

    def test_root_keeps_valid_entry_after_newline_in_earlier_entry(self):
        render = json.dumps({"extraKnownMarketplaces": {
            "bad": {"source": {"path": f"{self.root}/bad"}},
            "good": {"source": {"path": f"{self.root}/good"}},
        }})
        status = "bad/abcdef0/2026-12-01/failed/1/1\nx;good/1234567/2026-12-01/2026-12-10/0/0"
        self.assertEqual(self.run_block(render, status=status), "")
        note = self.note.read_text()
        self.assertIn(f"`bad` (`{self.root}/bad`)", note)
        self.assertIn("`good` (`" + f"{self.root}/good" + "`, commit `1234567`", note)

    def test_root_passes_single_layout_status_entry(self):
        render = json.dumps({"extraKnownMarketplaces": {
            "solo": {"source": {"path": self.root}},
        }})
        self.assertEqual(
            self.run_block(render, status="./abcdef0/2026-12-01/never/-/1"), "")
        note = self.note.read_text()
        self.assertIn(
            f"`solo` (`{self.root}`, commit `abcdef0`, 2026-12-01, never fetched, no upstream)",
            note)
        self.assertIn("Checkouts needing attention: `solo`.", note)

    def test_root_filter_drops_dotdot_key_before_launch_note(self):
        render = json.dumps({"extraKnownMarketplaces": {
            "good": {"source": {"path": f"{self.root}/good"}},
        }})
        status = "../abcdef0/2026-12-01/failed/1/1;good/abcdef0/2026-12-01/2026-12-10/0/0"
        script = (_function("refs_note") + _shape() + _status_entry()
                  + 'launch_note() { printf "FILTERED=%s\\n" "$2" >&2; }\n'
                  + _function("jdk_note")
                  + f'USERNAME=sandbox\nMARKETPLACES_ROOT="{self.root}"\n' + self.block)
        proc = _bash(script, env={"PATH": self.path, "STUB_RENDER": render,
                                  "STUB_FAIL": "",
                                  "SANDBOX_MARKETPLACE_STATUS": status})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("FILTERED=good/abcdef0/2026-12-01/2026-12-10/0/0\n", proc.stderr)
        self.assertNotIn("../", proc.stderr)


class MarketplacesRootTests(unittest.TestCase):
    """``MARKETPLACES_ROOT`` wires the mount in ``sandbox-lib.sh`` to the render and root shape."""

    def test_the_root_constant_is_top_level_and_matches_the_mount(self):
        pre_root = TIER_SETUP.split('if [ "$(id -u)" -eq 0 ]; then', 1)[0]
        match = re.search(r'^MARKETPLACES_ROOT="?([^"\n]+)"?$', pre_root, re.MULTILINE)
        self.assertIsNotNone(match, "MARKETPLACES_ROOT must be unindented above the root phase")
        root = match.group(1)

        lib = (ROOT / "sandbox-lib.sh").read_text()
        mount = re.search(r'SC_MARKETPLACE_ARGS=\(-v "\$real":([^:\s]+):ro\)', lib)
        self.assertIsNotNone(mount, "sc_marketplaces mount not found in sandbox-lib.sh")
        self.assertEqual(root, mount.group(1))

        root_phase = TIER_SETUP.split(REEXEC, 1)[0]
        self.assertIn('--arg root "$MARKETPLACES_ROOT"', root_phase)
        user_phase = TIER_SETUP.split(REEXEC, 1)[1]
        self.assertIn('render_launch_settings "$MARKETPLACES_ROOT"', user_phase)


@unittest.skipUnless(_BASH or _STRICT, "bash is not installed")
class JdkNoteTests(unittest.TestCase):
    """``jdk_note``: the JDK variant's bullet, from the versions its build recorded."""

    def note(self, version_file: Path) -> str:
        proc = _bash(_function("jdk_note") + 'jdk_note "$1"', str(version_file))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_no_version_file_says_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.note(Path(tmp) / "jdk-version"), "")

    def test_a_version_file_gives_its_versions_the_jar_and_the_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            versions = Path(tmp) / "jdk-version"
            versions.write_text("javac 21.0.8\nJUnit Platform Console Launcher 1.13.4\n")
            note = self.note(versions)
        first, rest = note.split("\n", 1)
        self.assertTrue(first.startswith("- **"), first)
        self.assertTrue(first.endswith(
            ": `javac 21.0.8`, `JUnit Platform Console Launcher 1.13.4`."), first)
        self.assertTrue(all(line.startswith("  ") for line in rest.splitlines()), rest)
        flat = " ".join(note.split())
        self.assertIn("`java -jar /opt/junit/junit-platform-console-standalone.jar execute", flat)
        self.assertIn("no Maven or Gradle", flat)
        self.assertIn("`-Xmx`", flat)


@unittest.skipUnless(_SH or _STRICT, "sh is not installed")
class WrapperTests(unittest.TestCase):
    """The wrapper, run with its paths pointed at temp files and the real binary a
    stub that prints the argv it was given, one argument per line."""

    STUB = '#!/bin/sh\nfor a; do printf "%s\\n" "$a"; done\n'
    CALLERS = ((), ("--settings", "mine.json"), ("--settings=mine.json",),
               ("--settings", "a.json", "--settings=b.json"),
               ("-p", "hi there"), ("mcp", "list"))

    def test_the_paths_are_the_ones_tier_setup_writes(self):
        for name in ("MCP_CONFIG", "LAUNCH_SETTINGS"):
            with self.subTest(name=name):
                setup_name = "MCP_GATEWAY_CONFIG" if name == "MCP_CONFIG" else name
                self.assertEqual(_assignment(WRAPPER, name),
                                 _assignment(TIER_SETUP, setup_name))

    def wrapper(self, tmp: Path, *, gateway: bool, launch: bool) -> Path:
        real = tmp / "real-claude"
        real.write_text(self.STUB)
        real.chmod(real.stat().st_mode | stat.S_IXUSR)
        mcp, settings = tmp / "mcp.json", tmp / "launch.json"
        for path, present in ((mcp, gateway), (settings, launch)):
            if present:
                path.write_text("{}")
        src = (WRAPPER
               .replace(f'REAL="{_assignment(WRAPPER, "REAL")}"', f'REAL="{real}"')
               .replace(f'MCP_CONFIG="{_assignment(WRAPPER, "MCP_CONFIG")}"',
                        f'MCP_CONFIG="{mcp}"')
               .replace(f'LAUNCH_SETTINGS="{_assignment(WRAPPER, "LAUNCH_SETTINGS")}"',
                        f'LAUNCH_SETTINGS="{settings}"'))
        self.assertNotIn("/etc/claude-code/", src)
        wrapper = tmp / "claude"
        wrapper.write_text(src)
        return wrapper

    def test_every_combination(self):
        for gateway in (False, True):
            for launch in (False, True):
                for caller in self.CALLERS:
                    with self.subTest(gateway=gateway, launch=launch, caller=caller), \
                            tempfile.TemporaryDirectory() as tmp:
                        self.check(Path(tmp), gateway, launch, list(caller))

    def check(self, tmp: Path, gateway: bool, launch: bool, caller: list[str]):
        wrapper = self.wrapper(tmp, gateway=gateway, launch=launch)
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [_SH, str(wrapper), *caller], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        argv = proc.stdout.splitlines()
        # Strict mode sits right before the caller's argv, which arrives intact.
        n = len(caller)
        self.assertEqual(argv[len(argv) - n:], caller)
        self.assertEqual(argv[len(argv) - n - 1], "--strict-mcp-config")
        prepended = argv[:len(argv) - n - 1]
        expected = ((["--settings", str(tmp / "launch.json")] if launch else [])
                    + (["--mcp-config", str(tmp / "mcp.json")] if gateway else []))
        # The launch --settings comes first, so a caller's replaces it.
        self.assertEqual(prepended, expected)
        # Each variadic flag is followed by an option.
        if gateway:
            self.assertTrue(argv[argv.index("--mcp-config") + 2].startswith("-"))
        caller_settings = any(a == "--settings" or a.startswith("--settings=") for a in caller)
        if launch and caller_settings:
            self.assertEqual(proc.stderr.count("\n"), 1, proc.stderr)
            self.assertIn("host's plugins and marketplaces are not loaded", proc.stderr)
        else:
            self.assertEqual(proc.stderr, "")

    def test_a_missing_binary_exits_127(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrapper = self.wrapper(Path(tmp), gateway=True, launch=True)
            (Path(tmp) / "real-claude").unlink()
            proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_SH, str(wrapper)], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 127)


if __name__ == "__main__":
    unittest.main()
