# SPDX-License-Identifier: Apache-2.0
"""Every sandbox tier's image runs the shared boundary scripts.

Each ``*-sandbox/Dockerfile`` copies the firewall, the entrypoint and the boundary
check from ``sandbox-common/``, and a new tier starts as a copy of one. This holds each
to the three COPY lines and the ENTRYPOINT line as written, over a glob, so a new tier
is held without being registered. It also holds each to installing ``dnsutils``, the
package the scripts get ``dig`` from.

The rule is literal, to catch a mistake rather than a Dockerfile written to pass it: a
COPY that replaces a script without naming it, or a RUN that edits one, is left to
review. A tier that needs another form of a line widens the rule here.
"""
from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from test_launcher_run_flags import launchers
from test_topology import _apt_installed_packages, _dockerfile_instructions

ROOT = Path(__file__).resolve().parents[1]

SHARED_SCRIPTS = ("init-firewall.sh", "entrypoint.sh", "boundary-check.sh")
SHARED_ENTRYPOINT = 'ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]'

_IMAGE_DIR = re.compile(r'^IMAGE_DIR="([^"]*)"', re.MULTILINE)


def shared_copy(name: str) -> str:
    return f"COPY sandbox-common/{name} /usr/local/bin/{name}"


def tier_dockerfiles(root: Path) -> list[Path]:
    """The ``*-sandbox/Dockerfile`` files in ``root``, sorted; none fails closed, since
    a guard over an empty glob would pass having checked nothing."""
    found = sorted(root.glob("*-sandbox/Dockerfile"))
    if not found:
        raise AssertionError(f"no *-sandbox/Dockerfile in {root}")
    return found


def unglobbed_tiers(root: Path) -> list[str]:
    """Each launcher whose image directory ``tier_dockerfiles`` does not read."""
    globbed = {path.parent.name for path in tier_dockerfiles(root)}
    problems = []
    for launcher in launchers(root):
        match = _IMAGE_DIR.search(launcher.read_text())
        if match is None:
            problems.append(f'{launcher.name}: no IMAGE_DIR="..." line')
        elif match[1] not in globbed:
            problems.append(f"{launcher.name}: {match[1]}/Dockerfile is not a"
                            " *-sandbox/Dockerfile")
    return problems


def dockerfile_problems(text: str) -> list[str]:
    """What one tier's Dockerfile lacks or adds against the shared lines."""
    instructions = [instr for _, instr in _dockerfile_instructions(text)]
    keywords = [instr.split(None, 1)[0].upper() for instr in instructions]
    last_from = max((i for i, word in enumerate(keywords) if word == "FROM"), default=0)
    final_stage = instructions[last_from:]

    problems = []
    for name in SHARED_SCRIPTS:
        expected = shared_copy(name)
        if expected not in final_stage:
            problems.append(f"the final stage has no line: {expected}")
        problems += [f"another instruction names {name}: {instr}"
                     for word, instr in zip(keywords, instructions)
                     if word in ("COPY", "ADD") and name in instr and instr != expected]
    if SHARED_ENTRYPOINT not in final_stage:
        problems.append(f"the final stage has no line: {SHARED_ENTRYPOINT}")
    problems += [f"another ENTRYPOINT in the final stage: {instr}"
                 for word, instr in zip(keywords[last_from:], final_stage)
                 if word == "ENTRYPOINT" and instr != SHARED_ENTRYPOINT]
    return problems


def every_tier(root: Path) -> dict[str, list[str]]:
    """Each tier Dockerfile's problems, by its path from ``root``."""
    return {path.relative_to(root).as_posix(): dockerfile_problems(path.read_text())
            for path in tier_dockerfiles(root)}


class TierImageTests(unittest.TestCase):

    def test_every_tier_copies_the_shared_scripts_and_runs_the_shared_entrypoint(self):
        for name, problems in every_tier(ROOT).items():
            with self.subTest(dockerfile=name):
                self.assertEqual(problems, [])

    def test_every_tier_installs_dnsutils(self):
        """Without ``dig``, ``boundary-check.sh`` reports its two DNS checks as not
        asserted and still passes, and ``init-firewall.sh`` skips every domain of the
        standalone allowlist with a warning. The match is literal: ``bind9-dnsutils``,
        a pinned version or an option before ``install`` fails here."""
        for path in tier_dockerfiles(ROOT):
            with self.subTest(dockerfile=path.relative_to(ROOT).as_posix()):
                self.assertIn("dnsutils", _apt_installed_packages(path.read_text()))

    def test_every_launcher_builds_a_dockerfile_the_glob_reads(self):
        self.assertEqual(unglobbed_tiers(ROOT), [])


_CLAUDE = (ROOT / "claude-sandbox" / "Dockerfile").read_text()
_LOCAL = "claude-sandbox/entrypoint.sh /usr/local/bin/entrypoint.sh"


def _mutant(old: str, new: str) -> str:
    if _CLAUDE.count(old) != 1:
        raise AssertionError(f"claude-sandbox/Dockerfile no longer has one {old!r}")
    return _CLAUDE.replace(old, new)


def _after(line: str, added: str) -> str:
    """claude-sandbox/Dockerfile with ``added`` on the line after ``line``."""
    return _mutant(f"{line}\n", f"{line}\n{added}\n")


def _missing(line: str) -> str:
    return f"the final stage has no line: {line}"


class DockerfileCheckerTests(unittest.TestCase):
    """Each one-change mutant of claude-sandbox/Dockerfile gives exactly its problems."""

    def test_a_script_not_copied_is_reported(self):
        for name in SHARED_SCRIPTS:
            line = shared_copy(name)
            for new in ("", f"# {line}\n"):
                with self.subTest(name=name, new=new):
                    self.assertEqual(dockerfile_problems(_mutant(f"{line}\n", new)),
                                     [_missing(line)])

    def test_a_script_copied_from_or_to_another_path_is_reported(self):
        for name in SHARED_SCRIPTS:
            line = shared_copy(name)
            for new in (f"COPY claude-sandbox/{name} /usr/local/bin/{name}",
                        f"COPY sandbox-common/{name} /usr/local/sbin/{name}"):
                with self.subTest(new=new):
                    self.assertEqual(
                        dockerfile_problems(_mutant(line, new)),
                        [_missing(line), f"another instruction names {name}: {new}"])

    def test_a_second_copy_beside_the_shared_line_is_reported(self):
        for added, instruction in (
                (f"COPY {_LOCAL}", f"COPY {_LOCAL}"),
                (f"copy {_LOCAL}", f"copy {_LOCAL}"),
                (f"ADD {_LOCAL}", f"ADD {_LOCAL}"),
                ("COPY claude-sandbox/widgets.sh \\\n  claude-sandbox/entrypoint.sh /opt/",
                 "COPY claude-sandbox/widgets.sh   claude-sandbox/entrypoint.sh /opt/")):
            with self.subTest(added=added):
                self.assertEqual(
                    dockerfile_problems(_after(shared_copy("entrypoint.sh"), added)),
                    [f"another instruction names entrypoint.sh: {instruction}"])

    def test_a_second_copy_in_an_earlier_stage_is_reported(self):
        self.assertEqual(
            dockerfile_problems(f"FROM debian:13-slim AS widgets\nCOPY {_LOCAL}\n{_CLAUDE}"),
            [f"another instruction names entrypoint.sh: COPY {_LOCAL}"])

    def test_a_final_stage_without_the_shared_lines_is_reported(self):
        # Spelled out, so that a script dropped from SHARED_SCRIPTS fails here.
        for text in (f"{_CLAUDE}\nfrom debian:13-slim\n", ""):
            with self.subTest(text=text[-20:]):
                self.assertEqual(dockerfile_problems(text), [
                    "the final stage has no line: "
                    "COPY sandbox-common/init-firewall.sh /usr/local/bin/init-firewall.sh",
                    "the final stage has no line: "
                    "COPY sandbox-common/entrypoint.sh /usr/local/bin/entrypoint.sh",
                    "the final stage has no line: "
                    "COPY sandbox-common/boundary-check.sh /usr/local/bin/boundary-check.sh",
                    "the final stage has no line: "
                    'ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]'])

    def test_the_shared_entrypoint_dropped_is_reported(self):
        self.assertEqual(dockerfile_problems(_mutant(f"{SHARED_ENTRYPOINT}\n", "")),
                         [_missing(SHARED_ENTRYPOINT)])

    def test_the_shell_form_entrypoint_is_reported(self):
        shell = "ENTRYPOINT /usr/local/bin/entrypoint.sh"
        self.assertEqual(dockerfile_problems(_mutant(SHARED_ENTRYPOINT, shell)),
                         [_missing(SHARED_ENTRYPOINT),
                          f"another ENTRYPOINT in the final stage: {shell}"])

    def test_a_second_entrypoint_is_reported_in_either_case(self):
        for added in ('ENTRYPOINT ["/bin/bash"]', 'entrypoint ["/bin/bash"]'):
            with self.subTest(added=added):
                self.assertEqual(dockerfile_problems(_after(SHARED_ENTRYPOINT, added)),
                                 [f"another ENTRYPOINT in the final stage: {added}"])

    def test_an_entrypoint_in_an_earlier_stage_is_accepted(self):
        self.assertEqual(
            dockerfile_problems(
                f'FROM debian:13-slim AS widgets\nENTRYPOINT ["/bin/bash"]\n{_CLAUDE}'),
            [])


class TierGlobTests(unittest.TestCase):
    """The glob is what holds a new tier, so it is run on a scratch directory."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _tier(self, directory: str, text: str) -> None:
        (self.root / directory).mkdir()
        (self.root / directory / "Dockerfile").write_text(text)

    def test_a_scratch_tier_missing_a_copy_is_reported(self):
        line = shared_copy("init-firewall.sh")
        self._tier("widgets-sandbox", _mutant(f"{line}\n", ""))
        self._tier("widgets", "FROM scratch\n")
        self.assertEqual(every_tier(self.root),
                         {"widgets-sandbox/Dockerfile": [_missing(line)]})

    def test_an_empty_directory_fails_closed(self):
        with self.assertRaises(AssertionError):
            every_tier(self.root)

    def test_a_launcher_whose_image_the_glob_misses_is_named(self):
        self._tier("widgets-sandbox", _CLAUDE)
        for name, text in (("acme", '# IMAGE_DIR="widgets-sandbox"\n'),
                           ("gadgets", 'IMAGE_DIR="gadgets"\n'),
                           ("widgets", 'IMAGE_DIR="widgets-sandbox"\n')):
            (self.root / f"run-{name}-sandbox.sh").write_text(text)
        self.assertEqual(
            unglobbed_tiers(self.root),
            ['run-acme-sandbox.sh: no IMAGE_DIR="..." line',
             "run-gadgets-sandbox.sh: gadgets/Dockerfile is not a *-sandbox/Dockerfile"])


if __name__ == "__main__":
    unittest.main()
