# SPDX-License-Identifier: Apache-2.0
"""Each tier's agent instructions are rendered from one source, and committed.

``sandbox-common/instructions/render.py`` (``make instructions``) renders every
``*-sandbox/instructions.md`` into the file its image COPYs. Those outputs are tracked,
so two copies of the text exist and one can be edited alone: the drift tests fail
then. Claude's output carries no "generated from" header, because a byte-identical
render was the proof that moving its text into a source changed nothing; the failure
message is what points an editor at the source instead.
"""
from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from _loader import ROOT, load_instructions_renderer

render = load_instructions_renderer()

FRAGMENTS = ROOT / render.FRAGMENTS
EVERY_TIER, CLOUD_TIER, BASHRC_SHELL, OPEN_STDIN_SHELL, PIPX_YAMLLINT = (
    "every-tier", "cloud-tier", "bashrc-shell", "open-stdin-shell", "pipx-yamllint")
#: The mode the firewall and the boundary check key on: a launcher passing it starts a
#: tier with no egress, no gateway and no registry.
LOCAL = "SANDBOX_MODE=local"


def _fragments(group: str) -> set[str]:
    return {f"{group}/{p.stem}" for p in (FRAGMENTS / group).glob("*.md")}


def _all_fragments() -> set[str]:
    """Every fragment in every group directory, so a new group needs no edit here."""
    return {f"{p.parent.name}/{p.stem}" for p in FRAGMENTS.glob("*/*.md")}


class DriftTests(unittest.TestCase):

    def test_each_output_is_a_fresh_render_of_its_source(self):
        self.assertEqual(set(render.render_all()),
                         {"claude-sandbox/user-CLAUDE.md", "opencode-sandbox/user-AGENTS.md",
                          "antigravity-sandbox/user-AGENTS.md"})
        for path in render.sources():
            source = render.parse(path)
            with self.subTest(source=source.path):
                self.assertEqual(
                    (ROOT / source.output).read_bytes(), render.render(source).encode(),
                    f"{source.output} is rendered: edit {source.path}, or the "
                    f"{render.FRAGMENTS}/ fragment it includes, then run make instructions")

    def test_each_output_is_what_its_image_installs(self):
        for path in render.sources():
            source = render.parse(path)
            with self.subTest(source=source.path):
                dockerfile = (path.parent / "Dockerfile").read_text()
                self.assertRegex(dockerfile, rf"(?m)^COPY {re.escape(source.output)} ")


class CoverageTests(unittest.TestCase):
    """Every tier takes the shared facts from the fragments rather than restating them,
    and every fragment is somebody's. A new tier's launcher is held here from the
    moment it exists."""

    def setUp(self):
        self.launchers = sorted(ROOT.glob("run-*-sandbox.sh"))
        self.assertTrue(self.launchers)
        self.assertTrue(_fragments(EVERY_TIER))
        self.assertTrue(_fragments(CLOUD_TIER))

    def _includes(self, tier: str) -> set[str]:
        return set(render.parse(ROOT / tier / "instructions.md").includes)

    def test_every_tier_has_a_source(self):
        for launcher in self.launchers:
            tier = launcher.name.removeprefix("run-").removesuffix(".sh")
            with self.subTest(tier=tier):
                self.assertTrue((ROOT / tier / "instructions.md").is_file(),
                                f"{launcher.name} starts a tier with no {tier}/instructions.md")

    def test_each_tier_includes_the_fragments_its_mode_shares(self):
        for launcher in self.launchers:
            tier = launcher.name.removeprefix("run-").removesuffix(".sh")
            local = LOCAL in launcher.read_text()
            includes = self._includes(tier)
            with self.subTest(tier=tier, local=local):
                self.assertEqual(_fragments(EVERY_TIER) - includes, set())
                if local:
                    self.assertEqual(_fragments(CLOUD_TIER) & includes, set())
                else:
                    self.assertEqual(_fragments(CLOUD_TIER) - includes, set())
        # Both kinds exist today, so neither branch above is vacuous.
        self.assertEqual({LOCAL in lnch.read_text() for lnch in self.launchers},
                         {True, False})

    def test_every_fragment_is_included_by_some_tier(self):
        included = set().union(*(set(render.parse(p).includes) for p in render.sources()))
        self.assertTrue(_fragments(BASHRC_SHELL))
        self.assertTrue(_fragments(OPEN_STDIN_SHELL))
        self.assertEqual(_all_fragments(), included)


class BashrcShellTests(unittest.TestCase):
    """The ``bashrc-shell/rm`` fragment describes the shared ``.bashrc``'s ``rm`` alias,
    so it fails here when the alias changes and the text still names the old flag.
    Which tiers include it is not tested: render.py's docstring gives the rule, and
    the evidence for it cannot be derived from the repo."""

    BASHRC = ROOT / "sandbox-common" / "dotfiles" / ".bashrc"
    #: The flag the fragment's lead names, as in "`rm` is aliased to `-I`".
    FLAG = re.compile(r"`rm` is aliased to `(-[A-Za-z]+)`")

    def test_the_shared_bashrc_aliases_rm_to_the_flag_it_names(self):
        text = (FRAGMENTS / BASHRC_SHELL / "rm.md").read_text()
        match = self.FLAG.search(text)
        self.assertIsNotNone(match, "bashrc-shell/rm.md no longer names a flag")
        self.assertRegex(self.BASHRC.read_text(),
                         rf"(?m)^alias rm='rm {re.escape(match.group(1))}'$",
                         f"bashrc-shell/rm.md says rm is aliased to {match.group(1)}, "
                         f"and {self.BASHRC.relative_to(ROOT)} no longer says so")


class PipxYamllintTests(unittest.TestCase):
    """The ``pipx-yamllint/`` group describes the PyYAML that a tier's pipx-installed
    ``yamllint`` carries. A tier includes every fragment in the group if and only if
    its Dockerfile runs ``pipx install`` for ``yamllint`` (pinned as
    ``"yamllint==..."`` or unpinned, and possibly mid-line in a ``RUN`` continuation,
    so the match is not anchored at ``RUN``)."""

    INSTALL = re.compile(r'\bpipx install (?:"yamllint==[^"\s]+"|yamllint\b)')

    def test_each_tier_includes_the_fragments_iff_its_dockerfile_installs_yamllint(self):
        sources = render.sources()
        self.assertTrue(sources)
        fragments = _fragments(PIPX_YAMLLINT)
        self.assertTrue(fragments)
        seen: set[bool] = set()
        for path in sources:
            includes = set(render.parse(path).includes)
            dockerfile = (path.parent / "Dockerfile").read_text()
            has_yamllint = self.INSTALL.search(dockerfile) is not None
            seen.add(has_yamllint)
            with self.subTest(tier=path.parent.name, has_yamllint=has_yamllint):
                if has_yamllint:
                    self.assertEqual(fragments - includes, set())
                else:
                    self.assertEqual(fragments & includes, set())
        # Both kinds exist today, so neither branch above is vacuous.
        self.assertEqual(seen, {True, False})


class PavedRoadMarkTests(unittest.TestCase):
    """A skippable default carries the paved-road mark at the head of its bullet, and
    any tier that can include one defines it in its preamble. The pair are constants
    here so rewording either side prompts updating the other."""

    #: The literal opening a marked bullet's first line.
    MARK = "- *paved road* — "
    #: The phrase in a tier's preamble defining what the mark means.
    DEFINITION = "marked *paved road*"

    def _has_marked_item(self, text: str) -> bool:
        return any(line.startswith(self.MARK) for line in text.splitlines())

    def _preamble(self, body: str) -> str:
        lines = []
        for line in body.splitlines():
            if line.startswith(("{{include ", "- ")):
                break
            lines.append(line)
        return "\n".join(lines)

    def test_every_tier_1_source_defines_the_mark(self):
        launchers = sorted(ROOT.glob("run-*-sandbox.sh"))
        tier_1 = [lnch.name.removeprefix("run-").removesuffix(".sh")
                  for lnch in launchers
                  if LOCAL not in lnch.read_text(encoding="utf-8")]
        self.assertTrue(tier_1)
        for tier in tier_1:
            with self.subTest(tier=tier):
                preamble = self._preamble(render.parse(ROOT / tier / "instructions.md").body)
                self.assertIn(self.DEFINITION, preamble,
                              f"{tier}/instructions.md omits the definition "
                              f"{self.DEFINITION!r} for the {self.MARK!r} mark "
                              "from its preamble")

    def test_every_source_rendering_a_marked_item_defines_the_mark(self):
        sources = render.sources()
        self.assertTrue(sources)
        marked_tiers = []
        for path in sources:
            source = render.parse(path)
            rendered = render.render(source)
            if self._has_marked_item(rendered):
                marked_tiers.append(source.path)
                with self.subTest(source=source.path):
                    self.assertIn(self.DEFINITION, self._preamble(source.body),
                                  f"{source.path} renders an item opening with "
                                  f"{self.MARK!r} but omits {self.DEFINITION!r} "
                                  "from its preamble")
        self.assertTrue(marked_tiers,
                        f"no tier renders an item opening with {self.MARK!r}")

    def test_at_least_one_marked_fragment_exists_and_is_included(self):
        marked = {f"{p.parent.name}/{p.stem}"
                  for p in FRAGMENTS.glob("*/*.md")
                  if self._has_marked_item(p.read_text(encoding="utf-8"))}
        self.assertTrue(marked,
                        f"no fragment in {render.FRAGMENTS} opens with {self.MARK!r}")
        included = set().union(*(set(render.parse(p).includes) for p in render.sources()))
        self.assertTrue(marked & included,
                        f"marked fragments {sorted(marked)} are not included by any tier")


class VocabularyTests(unittest.TestCase):
    """No fragment hard-codes a name Claude's source fills from its front matter. A
    deny-list of the names Claude's source fills today, not of every Claude Code name:
    a new one is added here when Claude's source gains a key for it."""

    DENIED = ("mcp__", "WebFetch", "Bash", "CLAUDE_CODE_", "CLAUDE.md", "subagent",
              "claude")

    def test_each_denied_name_is_one_claudes_source_fills(self):
        values = render.parse(ROOT / "claude-sandbox" / "instructions.md").vocabulary.values()
        for name in self.DENIED:
            with self.subTest(name=name):
                self.assertTrue(any(name in value for value in values))

    def test_no_fragment_names_one(self):
        fragments = sorted(FRAGMENTS.glob("*/*.md"))
        self.assertTrue(fragments)
        for path in fragments:
            text = path.read_text()
            for name in self.DENIED:
                with self.subTest(fragment=path.name, name=name):
                    self.assertNotIn(name, text,
                                     f"{path.relative_to(ROOT)} names {name}: make it a "
                                     "placeholder each tier's source fills")


class HeldCallTests(unittest.TestCase):
    """The held-calls text is one for every cloud tier, and which way a held call comes
    back depends on the client and the mode it runs in, so it covers both."""

    def test_both_ways_a_held_call_comes_back_are_told(self):
        text = " ".join((FRAGMENTS / "cloud-tier" / "held-calls.md").read_text().split())
        task, token = text.split("**As a background task:**")[1].split(
            "**As a *result* saying so, carrying an id:**")
        for said in ("a human is being asked", "do not call the tool again",
                     "delivered to you after they have answered",
                     "stop the task: that takes the question back. It does not undo a "
                     "call: one already approved may have started, and one set to run "
                     "first was made before the question. You are not told which, so "
                     "check before repeating it.",
                     "its server task id is the id to pass to `resume_tool_call`"):
            with self.subTest(said=said):
                self.assertIn(said, task)
        for said in ("finish it with `resume_tool_call`", "`wait_seconds`",
                     "`withdraw_tool_call`"):
            with self.subTest(said=said):
                self.assertIn(said, token)


class RepoNeutralTests(unittest.TestCase):
    """A sandbox works on any repo, so its baked instructions name no repo's commands: a
    `make` target there reads as the command of whichever repo the agent is in, and one
    that has no such target, or no Makefile, gets told to run it. A make command is read
    in backticks with any arguments, or at a line's start as in a fenced or indented
    block; a bare "make" mid-sentence is an English verb, and passes."""

    MAKE = (re.compile(r"`make [^`]+`"), re.compile(r"(?m)^\s*make\s"))

    def test_no_output_names_a_make_target(self):
        outputs = {render.parse(path).output for path in render.sources()}
        # Both cloud tiers' outputs are read, so an empty or narrowed glob cannot pass.
        self.assertLessEqual({"claude-sandbox/user-CLAUDE.md",
                              "antigravity-sandbox/user-AGENTS.md"}, outputs)
        for output in sorted(outputs):
            with self.subTest(output=output):
                text = (ROOT / output).read_text()
                self.assertEqual([m for p in self.MAKE for m in p.findall(text)], [],
                                 f"{output} names a make target: say what the sandbox "
                                 "can do, and leave a repo's commands to its own "
                                 "instructions")


class StrictnessTests(unittest.TestCase):
    """The renderer refuses what would otherwise reach an agent half-rendered."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fragment("every-tier/fact", "- **A fact**{{clause}}.\n")

    def fragment(self, name: str, text: str) -> None:
        path = self.root / render.FRAGMENTS / f"{name}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def source(self, tier: str, text: str) -> None:
        (self.root / tier).mkdir(exist_ok=True)
        (self.root / tier / "instructions.md").write_text(text)

    def refused(self, pattern: str) -> None:
        with self.assertRaisesRegex(render.RenderError, pattern):
            render.render_all(self.root)

    def test_it_renders_an_empty_value(self):
        self.source("a-sandbox", "---\noutput: a/out.md\nclause:\n---\n# A\n\n"
                                 "{{include every-tier/fact}}\n")
        self.assertEqual(render.render_all(self.root), {"a/out.md": "# A\n\n- **A fact**.\n"})

    def test_an_unknown_include(self):
        self.source("a-sandbox", "---\noutput: out.md\n---\n{{include every-tier/nope}}\n")
        self.refused(r"^a-sandbox/instructions\.md: includes 'every-tier/nope'")

    def test_a_placeholder_with_no_key(self):
        self.source("a-sandbox", "---\noutput: out.md\n---\n{{include every-tier/fact}}\n")
        self.refused(r"^sandbox-common/instructions/every-tier/fact\.md: placeholder "
                     r"\{\{clause\}\} has no key")

    def test_a_key_nothing_uses(self):
        self.source("a-sandbox", "---\noutput: out.md\nclause: x\nspare: y\n---\n"
                                 "{{include every-tier/fact}}\n")
        self.refused(r"^a-sandbox/instructions\.md: keys nothing it renders uses: \['spare'\]")

    def test_a_leftover_marker(self):
        for body in ("{{ clause }}\n", "text {{include every-tier/fact}}\n", "a }} b\n"):
            with self.subTest(body=body):
                self.source("a-sandbox", f"---\noutput: out.md\nclause: x\n---\n{body}")
                self.refused(r"^a-sandbox/instructions\.md: a '\{\{' or '\}\}'")

    def test_two_tiers_naming_one_output(self):
        for tier, output in (("a-sandbox", "out.md"), ("b-sandbox", "./out.md")):
            self.source(tier, f"---\noutput: {output}\nclause:\n---\n"
                              "{{include every-tier/fact}}\n")
        self.refused(r"^b-sandbox/instructions\.md: renders to out\.md, which "
                     r"a-sandbox/instructions\.md renders to already")

    def test_a_fragment_with_no_final_newline_still_ends_its_line(self):
        self.fragment("every-tier/bare", "- **Bare**")
        self.source("a-sandbox", "---\noutput: out.md\n---\n{{include every-tier/bare}}\n"
                                 "- **Next**\n")
        self.assertEqual(render.render_all(self.root), {"out.md": "- **Bare**\n- **Next**\n"})

    def test_front_matter_that_is_not_key_value_lines(self):
        cases = {"no front matter": ("# A\n", r"no front matter"),
                 "a fence not at the top": ("x: y\n---\n# A\n", r"no front matter"),
                 "no closing fence": ("---\noutput: out.md\n# A\n", r"no front matter"),
                 "a key given twice": ("---\noutput: out.md\noutput: b.md\n---\n# A\n",
                                       r"key 'output' is given twice"),
                 "a line with no colon": ("---\noutput: out.md\nstray\n---\n# A\n",
                                          r"front matter line 'stray' is not 'key: value'")}
        for case, (text, message) in cases.items():
            with self.subTest(case=case):
                self.source("a-sandbox", text)
                self.refused(rf"^a-sandbox/instructions\.md: {message}")

    def test_an_output_outside_the_repo(self):
        for output in ("", "/etc/out.md", "../out.md"):
            with self.subTest(output=output):
                self.source("a-sandbox", f"---\noutput: {output}\n---\n# A\n")
                self.refused(r"^a-sandbox/instructions\.md: 'output' must be a path")


if __name__ == "__main__":
    unittest.main()
