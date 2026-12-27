# SPDX-License-Identifier: Apache-2.0
"""Guards over claims the documentation makes about the repo.

Same shape as ``test_topology.py`` — two ends with no compiler between them — but
the drifting end here is prose. Every check below exists because the same failure
already happened: `mcp-net` shipped, and the `## Networks` section of ``DESIGN.md``
kept describing five networks and a triple-homed proxy for as long as nobody
re-read it. Nothing broke, which is the point. A stale document is not a failing
test, it is a document that teaches the wrong topology to whoever reads it next,
including the agent that reads ``AGENTS.md`` (or ``CLAUDE.md`` via ``@AGENTS.md``)
on every boot.

Scoped deliberately to claims with a machine-checkable counterpart. Prose that
only a human can judge is not in here and should not be — a guard that needs
constant appeasement gets deleted, and takes the useful ones with it.
"""
from __future__ import annotations

import ast
import bisect
import contextlib
import io
import os
import re
import shutil
import subprocess
import tempfile
import tokenize
import unittest
from collections.abc import Iterator
from pathlib import Path
from typing import ClassVar
from unittest import mock

from test_suite_layout import _make_variable

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILES = ("docker-compose.yml", "mcp-servers.yml")

#: Absolute path, so the command below is not resolved through PATH.
_GIT = shutil.which("git")
#: Same arrangement as ``test_control_plane_ui_js.py``: without git these guards
#: cannot tell a tracked doc from an untracked scratch file, so they skip — which
#: is right on a machine without git and a silent hole in CI, where
#: DOCKADE_REQUIRE_TOOLS turns the skip into the failure it should be.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

#: Number words as they appear in this repo's prose. Only the ones actually used —
#: a longer table would imply the checks below cover claims they do not.
COUNT_WORDS = {"single": 1, "dual": 2, "double": 2, "triple": 3, "quadruple": 4,
               "quintuple": 5, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6}


def _tracked(root: Path = ROOT) -> list[str]:
    """Files git knows about. Read from the INDEX rather than the filesystem for two
    reasons: an untracked scratch file in a checkout, ignored or not, must not
    fail the gate, and a new doc must be covered the moment it is staged.
    NUL-separated, so a name with a space or a non-ASCII byte arrives whole instead
    of split or C-quoted, and decoded as ``parse_ls_files`` in
    ``test_claude_config.py`` does, whatever the locale.
    """
    if not _GIT:
        return []
    out = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
        [_GIT, "-C", str(root), "ls-files", "-z"],
        capture_output=True, encoding="utf-8", errors="surrogateescape", check=False)
    return [f for f in out.stdout.split("\0") if f] if out.returncode == 0 else []


def _docs(root: Path = ROOT) -> list[str]:
    return [f for f in _tracked(root) if f.endswith(".md")]


def _texts(root: Path = ROOT) -> Iterator[tuple[str, str]]:
    """(name, text) for each tracked file that is a regular file and reads as UTF-8."""
    for name in _tracked(root):
        path = root / name
        if not path.is_file():
            continue
        try:
            yield name, path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue


def _py_comments(text: str) -> list[tuple[int, str]]:
    """(line, text) of each comment ``tokenize`` finds in Python source, a trailing one
    included, so a ``#`` inside a string is not one."""
    return [(tok.start[0], tok.string)
            for tok in tokenize.generate_tokens(io.StringIO(text).readline)
            if tok.type == tokenize.COMMENT]


@contextlib.contextmanager
def _planted_repo(tracked: dict[str, str],
                  untracked: dict[str, str] | None = None) -> Iterator[Path]:
    """A temp git repository whose index holds ``tracked`` (name: text), with
    ``untracked`` written beside it, where a name ending in ``/`` is an empty
    directory. A git hook exports GIT_DIR and GIT_INDEX_FILE: inherited, they would
    point these commands at the real repository, so GIT_* is stripped for as long as
    the repository lives. ``add -f``, past a global ignore."""
    clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, clean, clear=True):
        root = Path(tmp)
        subprocess.run([_GIT, "-C", tmp, "init", "-q"], check=True)  # noqa: S603 (absolute path from shutil.which, fixed args)
        for name, text in {**tracked, **(untracked or {})}.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            if name.endswith("/"):
                (root / name).mkdir(exist_ok=True)
            else:
                (root / name).write_text(text, encoding="utf-8")
        if tracked:
            subprocess.run([_GIT, "-C", tmp, "add", "-f", "--", *tracked], check=True)  # noqa: S603 (absolute path from shutil.which, fixed args)
        yield root


def _lead_ins(text: str) -> set[str]:
    """What a doc's sections go by: its headings, and the bold or italic phrase a
    paragraph or bullet opens with. Each opening is read across the next two lines as
    well, since a bold lead-in in a hard-wrapped doc wraps as often as not."""
    lines = text.splitlines()
    found = set()
    for i, line in enumerate(lines):
        if m := re.match(r"#+\s+(.*)$", line):
            found.add(m.group(1))
            continue
        opening = " ".join(lines[i:i + 3])
        m = (re.match(r"\s*(?:[-*]\s+)?\*\*(.+?)\*\*", opening)
             or re.match(r"\s*\*([^*]{4,200})\*", opening))
        if m:
            found.add(m.group(1))
    return found


def _compose_text() -> str:
    return "\n".join((ROOT / f).read_text() for f in COMPOSE_FILES)


def _declared_networks() -> set[str]:
    """Top-level ``networks:`` keys — 2-space indent, which distinguishes a network
    DECLARATION from a service's attachment to one (6 spaces)."""
    text = (ROOT / "docker-compose.yml").read_text()
    block = re.search(r"^networks:$(.*?)^[a-z]", text, re.M | re.S)
    if not block:
        raise AssertionError("docker-compose.yml has no top-level networks: block")
    return set(re.findall(r"^  ([a-z0-9-]+):", block.group(1), re.M))


def _service_legs() -> dict[str, set[str]]:
    """service -> the networks it attaches to, across both compose files."""
    legs: dict[str, set[str]] = {}
    svc = None
    for line in _compose_text().splitlines():
        if m := re.match(r"^  ([a-z0-9-]+):\s*$", line):
            svc, in_nets = m.group(1), False
            legs[svc] = set()
        elif svc and re.match(r"^    networks:\s*$", line):
            in_nets = True
        elif svc and re.match(r"^    \S", line):
            in_nets = False
        elif svc and in_nets and (m := re.match(r"^      ([a-z0-9-]+):", line)):
            legs[svc].add(m.group(1))
    # Networks are declared with the same 2-space indent as services, so the walk
    # above also picks up the networks: block. Keep only keys with legs or a build.
    return {s: n for s, n in legs.items() if n}


class _NeedsGit(unittest.TestCase):
    """Base for the guards that read the git index, so the skip is declared once.

    ``NetworkRosterTests`` deliberately does not inherit it: that one reads
    ``DESIGN.md`` and ``docker-compose.yml`` by name and needs no index at all."""

    @classmethod
    def setUpClass(cls) -> None:
        if _GIT:
            return
        if _STRICT:
            raise AssertionError(
                "git is not installed and DOCKADE_REQUIRE_TOOLS is set — refusing to "
                "report success for the doc guards, which read the index to tell a "
                "tracked doc from a gitignored scratch file. Install git, or drop "
                "strict mode to skip them knowingly.")
        raise unittest.SkipTest("git is not installed — cannot read the index")


class TrackedListingTests(_NeedsGit):
    """``_tracked`` itself: every guard below sees the repo through it."""

    def test_a_name_with_a_space_or_a_non_ascii_byte_arrives_whole(self):
        names = ["plain.md", "with space.md", "ångström.md"]
        with _planted_repo(dict.fromkeys(names, "")) as root:
            self.assertEqual(sorted(_tracked(root)), sorted(names))


#: A backtick and a double quote, from which every planted text below is built at run
#: time: written out in this file, a planted citation or path would be read by the
#: guards over the real tree.
_B, _Q = "`", '"'


class DocGuardReaderTests(_NeedsGit):
    """The readers behind the path, citation and cited-artifact guards, each run on one
    planted repository. A case the guard accepts is asserted read as well as passing,
    since one absent from the failures could have been skipped instead."""

    #: Paths a doc names in backticks, each on its own line: (token, reported).
    PATHS = (
        # Resolved by the index and the tracked .gitignore, not by the disk.
        ("tests/a.py", False), ("lib/sub", False),
        ("tests/untracked.sh", True),       # on disk, untracked
        ("tests/excluded.sh", True),        # on disk, ignored by .git/info/exclude only
        ("lib/nested.sh", True),            # on disk, ignored by an untracked .gitignore only
        ("tests/genx", True),               # a directory on disk, re-included by a negation
        ("lib/su", True),                   # a prefix of a tracked directory, no segment of one
        ("tests/x.log", False),             # a broad pattern, nothing on disk
        ("tests/cache", False),             # a directory pattern, no directory on disk
        ("tests/keep.log", False),          # a broad pattern, then a directory-only negation
        # A placeholder or a wildcard is anything within one segment.
        ("tests/cache/<name>", False), ("tests/<name>.py", False), ("tests/*.py", False),
        ("tests/<name>.sh", True), ("tests/*.sh", True), ("lib/<name>.py", True),
        ("tests/<name>.p", True),           # matches the start of a tracked name, not all of it
        # A token with a space: whole, or its first word.
        ("tests/missing.sh --flag", True), ("tests/a.py --flag", False),
        ("lib/with space.md", False),
    )

    @classmethod
    def _readme(cls) -> str:
        paths = [f"- {_B}{token}{_B}" for token, _ in cls.PATHS]
        return "\n".join([
            "# planted", *paths,
            "Not read, bare in prose: tests/bare.sh.",
            f"- {_B}test_real{_B}, {_B}RealTests{_B}, {_B}test_async{_B}, {_B}test_ghost{_B},",
            f"  {_B}test_elsewhere{_B}",
            f"- {_B}make real FILE=x{_B}", f"- {_B}make nope FILE=x{_B}",
            f"- {_B}make", f"  nope{_B}", f"- {_B}make tier=x up{_B}", ""])

    @classmethod
    @contextlib.contextmanager
    def _planted(cls) -> Iterator[Path]:
        doc, missing, present = "docs/A.md", "Missing Heading", "Real Heading"
        cites = [f"{_B * 2}{doc}{_B * 2}, {_Q}{missing}{_Q} .",
                 f"{_Q}{missing}{_Q} in {_B * 2}{doc}{_B * 2} .",
                 f"{_B * 2}{doc}{_B * 2}, {_Q}{present}{_Q} .",
                 f"docs/Gone.md, {_Q}{present}{_Q} .",
                 f"docs/New.md, {_Q}{present}{_Q} .",
                 f"/x/CLAUDE.md {_Q}Some Heading{_Q} .",
                 f"{doc} {_Q}$CONFIG_DIR{_Q} .",
                 f"append_operator_instructions /operator/CLAUDE.md {_Q}$CONFIG_DIR/CLAUDE.md{_Q}",
                 f"case {_Q}$name{_Q} in CLAUDE.md|AGENTS.md) ;;",
                 f"{_Q}Some Heading{_Q} in /config/CLAUDE.md ."]
        tracked = {
            "README.md": cls._readme(),
            "docs/A.md": f"# A\n\n## {present}\n",
            "cite.txt": "\n".join(cites) + "\n",
            "tests/a.py": ("class RealTests:\n    def test_real(self):\n        pass\n"
                           "async def test_async():\n    pass\n# test_ghost\n"),
            "lib/sub/b.py": "", "lib/with space.md": "",
            "src/x.py": "def test_elsewhere():\n    pass\n",
            # Comments by tokenize: a docstring's and a string's # lines are not read.
            "tests/fixture.py": (f"{_Q * 3}A docstring.\n# see tests/indoc.sh\n{_Q * 3}\n"
                                 f"MAKEFILE = {_Q * 3}\n# see tests/instring.sh\n{_Q * 3}\n"
                                 "x = 1  # see tests/trailing.sh\n# see tests/whole.sh\n"),
            ".gitignore": "tests/cache/\n*.log\n!keep.log/\ntests/gen*/\n!tests/genx/\n",
            "Makefile": "\n".join([
                "real:", "\t@cat tests/unread.sh", "# see tests/gone.sh",
                f"# see {_B}tests/gone2.sh{_B}", "  # see tests/a.py.",
                "\t@true  # a trailing comment outside Python: tests/trail.sh", ""]),
            "app.js": "// see tests/gone3.js\nconst x = 1;\n",
        }
        untracked = {"docs/New.md": f"## {present}\n", "tests/untracked.sh": "", "tests/excluded.sh": "", "lib/nested.sh": "",
                     ".git/info/exclude": "tests/excluded.sh\n", "lib/.gitignore": "nested.sh\n",
                     "tests/genx/": ""}
        with _planted_repo(tracked, untracked) as root:
            yield root

    def _paths(self) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
        """(file, token) of what the path guard read, and of what it reported."""
        with self._planted() as root:
            return ([(f, t) for f, _, t in DocPathReferenceTests.references(root)],
                    [(f, t) for f, _, t in DocPathReferenceTests.unresolved(root)])

    def test_each_doc_path_is_read_and_resolved_by_the_index_and_tracked_gitignore(self):
        read, reported = self._paths()
        self.assertEqual([t for f, t in read if f == "README.md"],
                         [token for token, _ in self.PATHS])
        self.assertEqual([t for f, t in reported if f == "README.md"],
                         [token for token, bad in self.PATHS if bad])

    def test_a_tracked_excludes_file_that_is_no_gitignore_ignores_nothing(self):
        # Configured relative, git names it by its tracked path, so only the name
        # check tells it from a .gitignore.
        with self._planted() as root:
            (root / "lib" / "excludes").write_text("untracked.sh\n")
            subprocess.run([_GIT, "-C", str(root), "add", "-f", "lib/excludes"], check=True)  # noqa: S603 (absolute path from shutil.which, fixed args)
            subprocess.run([_GIT, "-C", str(root), "config", "core.excludesFile", "lib/excludes"],  # noqa: S603 (absolute path from shutil.which, fixed args)
                           check=True)
            reported = [t for _, _, t in DocPathReferenceTests.unresolved(root)]
        self.assertIn("tests/untracked.sh", reported)

    def test_comments_are_read_for_paths_backticked_or_bare(self):
        read, reported = self._paths()
        comments = [("Makefile", "tests/gone.sh"), ("Makefile", "tests/gone2.sh"),
                    ("app.js", "tests/gone3.js"), ("tests/fixture.py", "tests/trailing.sh"),
                    ("tests/fixture.py", "tests/whole.sh")]
        self.assertEqual(sorted(r for r in read if r[0] != "README.md"),
                         sorted([*comments, ("Makefile", "tests/a.py")]))
        self.assertEqual(sorted(r for r in reported if r[0] != "README.md"), sorted(comments))

    def test_a_citation_is_read_in_one_or_two_backticks_and_a_shell_line_is_not(self):
        with self._planted() as root:
            read = SectionCitationTests.citations(root)
            misses = SectionCitationTests.misses(root)
        doc, gone, new = "docs/A.md", "docs/Gone.md", "docs/New.md"
        self.assertEqual(sorted(read), sorted([("cite.txt", doc, "Missing Heading"),
                                               ("cite.txt", doc, "Missing Heading"),
                                               ("cite.txt", doc, "Real Heading"),
                                               ("cite.txt", gone, "Real Heading"),
                                               ("cite.txt", new, "Real Heading")]))
        untracked = ("which is no tracked file: renamed or removed, or new and not yet "
                     f"staged ({_B}git add -N{_B} is enough)")
        self.assertEqual(sorted(misses), sorted([
            ("cite.txt", doc, "Missing Heading",
             f"cite.txt cites {doc} {_Q}Missing Heading{_Q}, which is not in it")] * 2 + [
            ("cite.txt", d, "Real Heading", f"cite.txt cites {d}, {untracked}")
            for d in (gone, new)]))

    def test_a_test_name_must_be_defined_not_merely_mentioned(self):
        with self._planted() as root:
            cited = CitedArtifactTests.cited_test_names(root)
            defined = CitedArtifactTests.defined_tests(root)
        self.assertEqual(cited, [("README.md", "test_real"), ("README.md", "RealTests"),
                                 ("README.md", "test_async"), ("README.md", "test_ghost"),
                                 ("README.md", "test_elsewhere")])
        self.assertEqual([n for _, n in cited if n not in defined],
                         ["test_ghost", "test_elsewhere"])

    def test_a_make_citation_is_read_past_arguments_and_a_line_break(self):
        with self._planted() as root:
            cited = CitedArtifactTests.cited_make_targets(root)
            defined = CitedArtifactTests.make_targets(root)
        self.assertEqual(cited, [("README.md", "real"), ("README.md", "nope"),
                                 ("README.md", "nope")])
        self.assertEqual(defined, {"real"})


class NetworkRosterTests(unittest.TestCase):
    """`DESIGN.md` → `## Networks` is the canonical description of the topology,
    and the one place a reader looks to learn what exists. A network that ships
    without a bullet there is invisible to everyone who has not read compose."""

    SECTION: ClassVar[str] = ""

    @classmethod
    def setUpClass(cls) -> None:
        text = (ROOT / "DESIGN.md").read_text()
        m = re.search(r"^## Networks$(.*?)^## ", text, re.M | re.S)
        if not m:
            raise AssertionError("DESIGN.md has no '## Networks' section")
        cls.SECTION = m.group(1)

    def test_every_compose_network_is_documented(self):
        # The bug this file was written for. `mcp-net` had existed since the MCP
        # catalogue landed and appeared nowhere in the roster.
        #
        # Matched against the BULLET SUBJECTS, not the section text: a network named
        # in passing in some other bullet is not documentation of it, and accepting
        # that is how this check would come to pass while the roster stayed short.
        # Verified by removing the mcp-net bullet — a section-wide search still
        # found the name, because the paragraph below the list mentions it.
        rostered = set(re.findall(r"^- `([a-z0-9-]+)`", self.SECTION, re.M))
        for net in sorted(_declared_networks()):
            with self.subTest(network=net):
                self.assertIn(net, rostered,
                              f"{net} is declared in docker-compose.yml but has no "
                              f"bullet in DESIGN.md's '## Networks' roster (rostered: "
                              f"{sorted(rostered)})")

    def test_the_roster_documents_no_network_that_does_not_exist(self):
        # The other direction, which is worse for a reader: a network described in
        # detail that they will not find, and cannot tell was removed.
        declared = _declared_networks()
        for net in set(re.findall(r"`([a-z0-9-]+-net)`", self.SECTION)):
            with self.subTest(network=net):
                self.assertIn(net, declared,
                              f"DESIGN.md's network roster describes {net}, which no "
                              f"compose file declares")

    @classmethod
    def _count_claims(cls, section: str) -> list[re.Match[str]]:
        """The counts of networks in ``section`` that claim to be all of them.

        The citation patterns run over the raw text, not ``SectionCitationTests._flat``'s,
        which would shift their spans off the count matches."""
        cited = [m.span(1) for p in CrossReferenceTests.REFERENCE_PATTERNS
                 for m in re.finditer(p, section, re.S | re.I)]
        cited += [m.span(2) for m in SectionCitationTests.NAMED_FIRST.finditer(section)]
        cited += [m.span(1) for m in SectionCitationTests.QUOTE_FIRST.finditer(section)]
        pattern = rf"\b({'|'.join(COUNT_WORDS)})\s+((?:\w+\s+){{0,2}}?)(?:nets?|networks?)\b"
        return [m for m in re.finditer(pattern, section, re.I)
                if not m.group(2)       # qualified — names a subset, not the roster
                and not any(start <= m.start() < end for start, end in cited)]

    def test_any_unqualified_count_of_networks_is_the_number_declared(self):
        # "all five networks are implemented" was true when written and wrong two
        # commits later, silently — and a reader has no way to tell which.
        #
        # An UNQUALIFIED count means "all of them", so it is derivable and checked.
        # A qualified one names a subset ("the two internal control nets"), which is
        # not derivable from a total and is legitimate prose; any word between the
        # number and the noun exempts the claim. The fix for a failure here is
        # usually to drop the number, not to update it: AGENTS.md's rule is that
        # numbers in prose rot, and this section can say "every network above".
        #
        # A count inside a cited section's name is exempt too: the name of a section is
        # not a claim about the roster's size. What is a citation is what the citation
        # guards' own patterns read as one, so any other quoted count is still checked.
        total = len(_declared_networks())
        for m in self._count_claims(self.SECTION):
            with self.subTest(claim=m.group(0)):
                self.assertEqual(
                    COUNT_WORDS[m.group(1).lower()], total,
                    f"DESIGN.md's network roster says {m.group(0)!r} but "
                    f"{total} networks are declared")

    def _assert_claims(self, text: str, expected: list[str]) -> None:
        with self.subTest(text=text):
            self.assertEqual([m.group(0) for m in self._count_claims(text)], expected)

    def test_a_count_inside_a_cited_section_name_is_no_claim(self):
        name = "Two surfaces, two networks, one process"
        for text in (f"see {_Q}{name}{_Q}", f"under {_Q}{name}{_Q}", f"in {_Q}{name}{_Q}",
                     f"see *{name}*", f"under *{name}*",
                     f"DESIGN.md, {_Q}{name}{_Q}", f"{_B}DESIGN.md{_B} → {_Q}{name}{_Q}",
                     f"{_Q}{name}{_Q} in NOTES.md",
                     # The count opens the name.
                     f"see {_Q}Two networks, one process{_Q}",
                     # Sentence-initial, and wrapped inside the count.
                     f"See {_Q}Two surfaces, two\n  networks, one process{_Q}."):
            self._assert_claims(text, [])

    def test_a_count_outside_a_cited_section_name_is_a_claim(self):
        cite = f"see {_Q}Two surfaces, two networks, one process{_Q}"
        for text in (f"It joins two networks ({cite}).", f"As {cite}, it joins two networks.",
                     # Quoted, but no citation.
                     f"The {_Q}two networks{_Q} it joins.",
                     "It joins two networks."):
            self._assert_claims(text, ["two networks"])
        self._assert_claims("Two networks join it.", ["Two networks"])
        self._assert_claims("It joins two internal networks.", [])


class McpNetReservedNameTests(unittest.TestCase):
    """``mcp-local.example.yml`` step 3 lists the reserved names on ``mcp-net`` so
    an out-of-catalogue server does not collide with a catalogue server, ``tasks``,
    or dockade's own services. Checking its named compose examples against
    ``docker-compose.yml`` and ``mcp-servers.yml`` catches a service renamed or
    removed while step 3 keeps citing the old name."""

    STEP3: ClassVar[str] = ""

    @classmethod
    def setUpClass(cls) -> None:
        text = (ROOT / "mcp-local.example.yml").read_text(encoding="utf-8")
        start = re.search(r"^# 3\.", text, re.M)
        if not start:
            raise AssertionError("mcp-local.example.yml has no '# 3.' step lead")
        end = re.search(r"^# 4\.", text[start.end():], re.M)
        if not end:
            raise AssertionError("mcp-local.example.yml has no '# 4.' step lead after '# 3.'")
        cls.STEP3 = text[start.end():start.end() + end.start()]

    @staticmethod
    def _compose_service_names() -> set[str]:
        """All service keys and ``container_name`` values across compose files."""
        names: set[str] = set()
        for fname in COMPOSE_FILES:
            in_services = False
            for line in (ROOT / fname).read_text(encoding="utf-8").splitlines():
                if re.match(r"^[A-Za-z0-9_.-]+:", line):
                    in_services = line.startswith("services:")
                    continue
                if not in_services:
                    continue
                if (m := re.match(r"^  ([a-z0-9-]+):\s*(?:#.*)?$", line)) or (
                    m := re.match(
                        r"""^    container_name:\s*["']?([a-z0-9-]+)["']?\s*(?:#.*)?$""",
                        line,
                    )
                ):
                    names.add(m.group(1))
        return names

    def test_step_3_names_exist_in_compose_and_include_required_services(self):
        compose_names = self._compose_service_names()
        self.assertTrue(compose_names, "no service names found in compose files")
        tokens = set(re.findall(r"`([a-z][a-z0-9-]*)`", self.STEP3)) - _declared_networks()
        for token in sorted(tokens):
            with self.subTest(token=token):
                self.assertIn(token, compose_names,
                              f"mcp-local.example.yml step 3 cites `{token}`, which is "
                              f"not a service key or container_name in {COMPOSE_FILES}")
        required = {"egress-proxy", "control-plane", "tasks"}
        self.assertLessEqual(
            required, tokens,
            f"mcp-local.example.yml step 3 must explicitly name {sorted(required)} "
            f"(missing: {sorted(required - tokens)})")


class HomingClaimTests(_NeedsGit):
    """A ``**quadruple-homed** (a-net + b-net + ...)`` claim is prose with a
    machine-checkable payload: the parenthesised list is a service's attachment
    set, so both the list and the word counting it can be verified.

    Worth a guard because the number is the part that rots and the part nobody
    re-derives while reading. `triple-homed` survived the proxy gaining a fourth
    leg, in the same paragraph as the network roster that was also stale."""

    def test_every_homing_claim_matches_a_real_service(self):
        found = 0
        legs = _service_legs()
        for doc in _docs():
            text = (ROOT / doc).read_text()
            for m in re.finditer(r"\*\*(\w+)-homed\*\*\s*\(([^)]*)\)", text):
                word, listed = m.group(1).lower(), m.group(2)
                # ``strip()`` and not ``strip(" `")``: these docs are hard-wrapped, so
                # a list of four networks WRAPS, and a member that carried a leading
                # newline used to match no service's attachment set — the guard
                # failing on correct prose, which is how a guard becomes something to
                # appease rather than read.
                nets = {n.strip().strip("`") for n in listed.split("+")}
                line = text[:m.start()].count("\n") + 1
                with self.subTest(doc=doc, line=line, claim=m.group(0)[:60]):
                    self.assertIn(word, COUNT_WORDS,
                                  f"unknown count word {word!r} — add it to "
                                  f"COUNT_WORDS or reword the claim")
                    self.assertEqual(
                        COUNT_WORDS[word], len(nets),
                        f"{doc}:{line} says {word}-homed but lists {len(nets)} "
                        f"networks: {sorted(nets)}")
                    owners = [s for s, legs_of in legs.items() if legs_of == nets]
                    self.assertTrue(
                        owners,
                        f"{doc}:{line} lists {sorted(nets)}, which is no service's "
                        f"actual attachment set. Closest: " + "; ".join(
                            f"{s}={sorted(legs_of)}"
                            for s, legs_of in sorted(legs.items())
                            if legs_of & nets))
                found += 1
        # Fail closed on a vacuous pass, like the globbed guards in `make
        # consistency`: this asserts a documented convention, so if the phrasing
        # changes shape the guard must say so rather than silently pass on nothing.
        self.assertGreater(found, 0,
                           "no '**N-homed** (...)' claim found in any doc — the "
                           "phrasing changed and this guard now checks nothing")


class DocPathReferenceTests(_NeedsGit):
    """A repo path a doc names, or a comment in any other tracked file, exists.

    Read: each backticked token in a tracked ``.md``, and the comments of every other
    tracked text file, their paths backticked or bare. In Python a comment is what
    ``tokenize`` calls one, a trailing one included, so a ``#`` line inside a string,
    such as a test's planted Makefile, is not read. Elsewhere it is a line opening
    with ``#`` or ``//``: a trailing ``#`` in shell or YAML may be a string's, a URL's
    or ``$#``, and nothing short of each language's grammar tells them apart. Only a
    token whose first segment is a tracked top-level directory counts, which is what
    keeps this quiet enough to survive: the docs are full of backticked tokens that
    look like paths and are not — CIDRs (`172.16/12`), MIME types
    (`text/event-stream`), MCP methods (`tools/call`), and files inside OTHER
    projects (`mitmproxy/tls.py`, `pkg/http/middleware/token.go`). Bare basenames
    like `addon.py` are also excluded: referring to a file by name is normal in
    prose here, and resolving them by search would guess.

    Resolved against the index, not the disk: a path is a tracked file, a directory
    holding tracked files, or a path a pattern in a tracked ``.gitignore`` ignores, not
    one re-including it with ``!``. A file only in a checkout passed there and failed
    in CI; a new file counts once staged, ``git add -N`` being enough. The ignore check
    asks each path both ways, and either answer resolves it. With a trailing slash,
    because a directory pattern (``cache/``) matches a slashless path only when the
    directory is on disk. As written, because a directory-only negation after a
    broader pattern (``*.log``, then ``!keep.log/``) leaves the slashed form matching
    nothing at all. That one ask does see the disk, in the strict direction only: with
    a directory of that name on disk, it meets the negation and the path is reported,
    where a clean checkout would resolve it. Its cost: a path a
    broad pattern covers (``*.log``) resolves whether or not it exists, which suits a
    log the docs name before a run makes it. A ``*`` or a ``<name>`` placeholder is
    anything within one segment, and resolves when a tracked path matches or the
    ignore check passes the path as written. A token with a space resolves whole, or
    by its first word: a command with its arguments.

    Not read: bare paths in ``.md`` prose, which marks paths with backticks and where a
    bare reader takes "proxies or tools" written with a slash for a path; Python
    docstrings, which name user-scope files the repo does not track; block comments
    continued by ``*``, which carry no line marker. An example path in a comment that
    is not meant to exist starts with no tracked top-level directory.
    """

    #: A path written bare in a comment: segments of word characters, dots, hyphens,
    #: placeholders and wildcards, starting where no path character precedes it.
    BARE = re.compile(r"(?<![\w./<>*-])[\w.-]+/[\w./<>*-]*")
    COMMENT = re.compile(r"\s*(?:#|//)")
    WILD = re.compile(r"\*|<[^<>/]*>")

    @staticmethod
    def _clean(token: str) -> str:
        return token.rstrip(".,:;)").rstrip("/")

    @classmethod
    def _read_lines(cls, name: str, text: str) -> list[tuple[int, str]]:
        """(line, text read) of a file: a doc whole, Python's comment tokens, and
        elsewhere the lines opening as a comment."""
        if name.endswith(".md"):
            return list(enumerate(text.splitlines(), 1))
        if name.endswith(".py"):
            return _py_comments(text)
        return [(i, line) for i, line in enumerate(text.splitlines(), 1)
                if cls.COMMENT.match(line)]

    @classmethod
    def references(cls, root: Path = ROOT) -> list[tuple[str, int, str]]:
        """(file, line, token) for each token read as a repo path."""
        topdirs = {t.split("/")[0] for t in _tracked(root) if "/" in t}
        found = []
        for name, text in _texts(root):
            is_doc = name.endswith(".md")
            for i, line in cls._read_lines(name, text):
                tokens = [t.strip() for t in re.findall(r"`([^`]+)`", line)]
                if not is_doc:
                    tokens += cls.BARE.findall(re.sub(r"`[^`]*`", " ", line))
                found += [(name, i, cls._clean(t)) for t in tokens
                          if t and cls._clean(t.split()[0]).split("/")[0] in topdirs]
        return found

    @classmethod
    def unresolved(cls, root: Path = ROOT) -> list[tuple[str, int, str]]:
        """The references to nothing in the index or a tracked .gitignore."""
        refs = cls.references(root)
        tracked = set(_tracked(root))
        known = tracked | {"/".join(f.split("/")[:k])
                           for f in tracked for k in range(1, f.count("/") + 1)}

        def forms(token: str) -> list[str]:
            return [token, cls._clean(token.split()[0])] if " " in token else [token]

        def in_index(path: str) -> bool:
            if not cls.WILD.search(path):
                return path in known
            pattern = "[^/]*".join(map(re.escape, cls.WILD.split(path)))
            return any(re.fullmatch(pattern, k) for k in known)

        asked = sorted({q for _, _, token in refs for path in forms(token)
                        if not in_index(path)
                        for q in ([path] if cls.WILD.search(path) else [path, f"{path}/"])})
        ignored = _tracked_gitignore_matches(asked, tracked, root) if asked else set()
        return [(name, i, token) for name, i, token in refs
                if not any(in_index(p) or p in ignored or f"{p}/" in ignored
                           for p in forms(token))]

    def test_every_referenced_repo_path_exists(self):
        self.assertGreater(len(self.references()), 0, "no repo paths found in any doc — "
                                                      "the glob or the docs changed shape")
        for name, i, path in self.unresolved():
            with self.subTest(file=name, line=i, path=path):
                self.fail(f"{name}:{i} references `{path}`, which is no tracked file, no "
                          f"directory of tracked files and nothing a tracked .gitignore "
                          f"ignores: renamed or removed without updating it, or new and "
                          f"not yet staged (`git add -N` is enough)")


class InstructionFileTests(_NeedsGit):
    """Every tracked ``CLAUDE.md`` or ``AGENTS.md`` is one somebody meant as instructions
    for working in the repo. ``AGENTS.md`` at the root holds the repo's invariants and
    conventions (loaded directly by ``agy`` and imported via ``@AGENTS.md`` by
    ``CLAUDE.md``); Claude Code loads the root ``CLAUDE.md`` at launch and a
    subdirectory's when a session reads a file beside it, and ``AGENTS.md`` is the same
    file for other coding agents, scoped to the directory that holds it. So the NAME
    alone makes a file instructions. Both sandboxes' baked user-scope files carried it,
    and told an agent working beside them, on the host too, that it had no `git push`,
    no Docker, or no network.

    Adding one is fine; this makes it a decision rather than an accident."""

    NAMES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md")
    INTENDED: ClassVar[set] = {"AGENTS.md", "CLAUDE.md", "control-plane/CLAUDE.md",
                               "control-plane-ui/CLAUDE.md", "task-registry/CLAUDE.md",
                               "tasks-ui/CLAUDE.md", "tool-gateway/CLAUDE.md"}

    def test_every_instruction_file_is_meant_as_instructions(self):
        found = {f for f in _tracked() if f.rsplit("/", 1)[-1] in self.NAMES}
        self.assertEqual(found, self.INTENDED,
                         "a file with one of these names is loaded as instructions by "
                         "path; rename one that is not, or list one that is here")


class RootInstructionImportTests(unittest.TestCase):
    """Root ``CLAUDE.md`` imports ``@AGENTS.md`` without duplicating it.

    ``AGENTS.md`` holds the shared invariants and conventions; ``CLAUDE.md`` opens
    with a bare ``@AGENTS.md`` import so Claude Code loads them alongside Claude-only
    harness rules. If the import line is removed, fenced or indented, Claude Code
    sessions lose the shared rules; if shared prose is copied back into ``CLAUDE.md``,
    the two copies drift apart.
    """

    #: Minimum whitespace-normalized line length checked for duplication, skipping
    #: short headings (<= 29 chars) and table headers/dividers (<= 33 chars).
    MIN_LINE_LEN = 36

    @staticmethod
    def has_import(text: str) -> bool:
        """Whether ``text`` has an unindented, non-fenced ``@AGENTS.md`` line."""
        in_fence = False
        for line in text.splitlines():
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if not in_fence and line == "@AGENTS.md":
                return True
        return False

    @classmethod
    def duplicated_lines(cls, agents_text: str, claude_text: str) -> list[str]:
        """Non-trivial lines of ``agents_text`` that also appear in ``claude_text``."""
        agents_lines = {
            norm for line in agents_text.splitlines()
            if len(norm := " ".join(line.split())) >= cls.MIN_LINE_LEN
        }
        return [
            norm for line in claude_text.splitlines()
            if (norm := " ".join(line.split())) in agents_lines
        ]

    def test_root_claude_md_imports_agents_md_without_duplicating_it(self):
        agents_text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        claude_text = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertTrue(
            self.has_import(claude_text),
            "CLAUDE.md must contain a bare unindented @AGENTS.md import line "
            "outside fenced code blocks")
        self.assertEqual(
            self.duplicated_lines(agents_text, claude_text), [],
            "CLAUDE.md duplicates lines from AGENTS.md; keep shared conventions "
            "in AGENTS.md only")

    def test_import_reader_requires_bare_unindented_line_outside_fences(self):
        fence = "`" * 3
        for label, text in (
            ("missing", "# Claude\n"),
            ("backticked", f"{_B}@AGENTS.md{_B}\n"),
            ("indented", "  @AGENTS.md\n"),
            ("quoted", "> @AGENTS.md\n"),
            ("fenced", f"{fence}\n@AGENTS.md\n{fence}\n"),
            ("indented fence", f"  {fence}\n@AGENTS.md\n  {fence}\n"),
            ("trailing space", "@AGENTS.md \n"),
            ("trailing text", "@AGENTS.md # comment\n"),
        ):
            with self.subTest(case=label):
                self.assertFalse(self.has_import(text))
        for label, text in (
            ("first line", "@AGENTS.md\n\n## Claude Code harness\n"),
            ("after closed fence", f"{fence}\nnote\n{fence}\n@AGENTS.md\n"),
        ):
            with self.subTest(case=label):
                self.assertTrue(self.has_import(text))

    def test_duplication_reader_catches_copied_prose_and_skips_short_lines(self):
        table_header = "| Write it in | When | Rot risk |"  # 33 chars < MIN_LINE_LEN
        just_under = "x" * 35
        at_threshold = "- Don't commit or push unless asked."  # 36 chars == MIN_LINE_LEN
        self.assertEqual(
            self.duplicated_lines(
                f"{table_header}\n{just_under}\n{at_threshold}\n",
                f"{table_header}\n{just_under}\n"),
            [])
        self.assertEqual(
            self.duplicated_lines(f"{at_threshold}\n", f"  {at_threshold}\n"),
            [at_threshold])
        self.assertEqual(
            self.duplicated_lines(
                "One   two three four five six seven eight nine.",
                "  One two  three four five six seven eight nine.\n"),
            ["One two three four five six seven eight nine."])


class AgentNameTests(_NeedsGit):
    """An agent the instructions tell a session to launch exists by that name.

    A launch by a name no agent has fails only when a session tries it, and the
    instructions are where a session learns the name: the `AGENTS.md` and `CLAUDE.md`
    files, the skills and the agents themselves, which launch each other. Claude Code
    finds an agent by its `name:`, not its file, so the two are held equal as well.
    Read as a backticked name then "agent" or "subagent", either plural; a name in
    plain prose is out of reach."""

    BUILT_IN: ClassVar[set] = {"Plan", "general-purpose", "Explore", "fork"}
    NAMED = re.compile(r"`([^`\s]+)`\s+(?:sub)?agents?\b", re.I)

    def test_every_agent_named_exists(self):
        tracked = _tracked()
        agents = [f for f in tracked
                  if re.fullmatch(r"\.claude/agents/[^/]+\.md", f)]
        names = set()
        for f in agents:
            name = re.search(r"^name:\s*(\S+)\s*$", (ROOT / f).read_text(), re.M)
            with self.subTest(agent=f):
                self.assertIsNotNone(name, f"{f} has no `name:`")
                self.assertEqual(name.group(1), Path(f).stem,
                                 f"{f} is launched by its `name:`, which must be its "
                                 f"file's name")
                names.add(name.group(1))
        sources = agents + [
            f for f in tracked if f.rsplit("/", 1)[-1] in ("AGENTS.md", "CLAUDE.md")
            or re.fullmatch(r"\.claude/skills/[^/]+/SKILL\.md", f)]
        checked_files: set[str] = set()
        for f in sources:
            for m in self.NAMED.finditer((ROOT / f).read_text()):
                checked_files.add(f)
                with self.subTest(file=f, agent=m.group(1)):
                    self.assertIn(m.group(1), names | self.BUILT_IN,
                                  f"{f} names the `{m.group(1)}` agent, which no "
                                  f".claude/agents/ file is and Claude Code does "
                                  f"not build in")
        self.assertIn("AGENTS.md", checked_files,
                      "AGENTS.md was not scanned for agent names")


class MarkdownAnchorTests(_NeedsGit):
    """Every in-document link resolves to a heading in that document.

    `DESIGN.md` carries a hand-maintained `## Contents` over ~30 sections, so
    renaming a heading breaks a link nothing else would notice — the document
    still renders, the link just goes nowhere."""

    @staticmethod
    def _slug(heading: str) -> str:
        """GitHub's heading slug, to the extent this repo's headings exercise it:
        drop formatting and punctuation, then EACH remaining space becomes one
        hyphen — which is why an em-dashed heading slugs to a DOUBLE hyphen. The
        naive `\\s+ -> -` collapse reports every such link as broken."""
        s = re.sub(r"[^\w\s-]", "", heading.strip().lower().replace("`", ""))
        return s.replace(" ", "-")

    def test_every_internal_link_resolves(self):
        checked = 0
        for doc in _docs():
            text = (ROOT / doc).read_text()
            headings = {self._slug(m.group(1))
                        for m in re.finditer(r"^#+\s+(.*)$", text, re.M)}
            for i, line in enumerate(text.splitlines(), 1):
                for anchor in re.findall(r"\]\(#([^)]+)\)", line):
                    checked += 1
                    with self.subTest(doc=doc, line=i, anchor=anchor):
                        self.assertIn(anchor, headings,
                                      f"{doc}:{i} links to #{anchor}, which matches "
                                      f"no heading in {doc}")
        self.assertGreater(checked, 0, "no internal links found — DESIGN.md's "
                                       "Contents section changed shape")


class CrossReferenceTests(_NeedsGit):
    """A `see "Some Heading"` reference resolves to something in the docs.

    `DESIGN.md` navigates by prose reference rather than by link — 30-odd sections,
    cross-referenced by name — and a renamed section leaves every reference to it
    pointing at nothing, with no broken link for a reader to notice.

    The one this caught had dropped the quotes: *(not built yet — see Build
    status)*, naming a heading that AGENTS.md records as deliberately renamed to
    `## Status`, two paragraphs above a sentence explaining the rename. Unquoted
    references cannot be checked without flagging ordinary prose ("see the CSP note
    above"), so the convention is to quote them, and this holds the quoted ones.

    Italic ones too, and either way regardless of case: `See "X"` at the start of a
    sentence went unmatched by a lowercase pattern, and `see *X*` unmatched by a
    quoted one, which is how SECURITY.md carried references through four section
    moves without a failure. Italic counts only after `see` or `under`, because
    `in *that*` is emphasis.
    """

    #: Bold and italic lead-ins count as targets, not just headings: the docs
    #: legitimately reference `*Design note — why the control path is more than one
    #: net*` and `**Anthropic traffic goes through the proxy too**`, neither of which
    #: is a heading.
    TARGET_PATTERNS = (r"^#+\s+(.*)$", r"^\s*[-*]?\s*\*\*(.+?)\*\*",
                       r"^\s*\*([^*]{4,90})\*")
    REFERENCE_PATTERNS = (r'\b(?:see|under|in)\s+"([^"]{4,90})"',
                          r"\b(?:see|under)\s+\*([^*]{4,90})\*")

    @staticmethod
    def _norm(s: str) -> str:
        """Collapse whitespace, because a reference that WRAPS ACROSS LINES is the
        common case in a hard-wrapped document — comparing raw text reports every
        one of them as dangling."""
        return re.sub(r"\s+", " ", s.strip().lower().replace("`", "").replace("*", ""))

    def test_every_quoted_cross_reference_resolves(self):
        targets: set[str] = set()
        for doc in _docs():
            text = (ROOT / doc).read_text()
            for pattern in self.TARGET_PATTERNS:
                targets |= {self._norm(m.group(1))
                            for m in re.finditer(pattern, text, re.M)}
        checked = 0
        for doc in _docs():
            text = (ROOT / doc).read_text()
            for pattern in self.REFERENCE_PATTERNS:
                for m in re.finditer(pattern, text, re.S | re.I):
                    ref = self._norm(m.group(1))
                    checked += 1
                    line = text[:m.start()].count("\n") + 1
                    with self.subTest(doc=doc, line=line, ref=ref):
                        self.assertTrue(
                            any(ref == t or ref in t for t in targets),
                            f'{doc}:{line} references "{ref}", which is no heading '
                            f"or bold/italic lead-in in any doc — renamed or removed")
        self.assertGreater(checked, 0, "no quoted cross-references found — the "
                                       "convention changed and this checks nothing")


class SectionCitationTests(_NeedsGit):
    """A section cited by FILE, as ``DESIGN.md, "X"`` or ``"X" in NOTES.md``, is in the
    file it names, whether a code comment cites it or another doc does.

    ``CrossReferenceTests`` resolves a bare ``see "X"`` against every doc at once, which
    suits a reference that names no file and is too lax for one that does. The first
    run found `docker-compose.yml` sending readers to DESIGN.md for "Operational
    constraints", a heading that was in NOTES.md. Resolved in the NAMED file, because a
    reference is only as good as the file a reader opens, and as text rather than as a
    heading: a comment may quote a phrase from inside a section. The path is from the
    repo root, so `DESIGN.md` inside `opencode-sandbox/` still means the root one.

    Text, unless the phrase is the name of a section somewhere, and then it must name
    one in the file cited. A section that moves to another file leaves its name behind
    in the pointer that replaces it, so the text still matches. Twice, when a section
    moved to a component's `DESIGN.md`, that hid a citation still naming the root.

    Every tracked text file is read, so a citation of a doc that no longer exists
    fails rather than being skipped as no citation: a renamed doc is the false pass
    this guard exists for. What the patterns below refuse instead is what cannot be a
    citation at all, and the comment on them says which."""

    #: `DESIGN.md, "X"`, `NOTES.md "X"`, `DESIGN.md → "X"` (the name may be in one or
    #: two backticks, a docstring's usual form), and `"X" in DESIGN.md`. The separator
    #: is required, so a file name inside a string literal is not a citation. The path
    #: starts after any character a path can hold, not at `\b`: there is no word
    #: boundary before `.`, so `.claude/` read as `claude/`. Nor at a `/`, in either
    #: order: a repo path never starts with one, and a shell line passing an absolute
    #: path and then a quoted argument read as a citation. A quoted part starting with
    #: `$` is a shell variable, never a section's name, as in a shell `case` over
    #: file names.
    NAMED_FIRST = re.compile(r'(?<![\w./-])(?!/)([\w./-]*[A-Z][\w./-]*\.md)`{0,2}'
                             r'(?:,\s*|:\s*|\s+|\s*→\s*)"(?!\$)([^"]{4,120})"')
    QUOTE_FIRST = re.compile(r'"(?!\$)([^"]{4,120})"\s+in\s+`{0,2}'
                             r'(?!/)([\w./-]*[A-Z][\w./-]*\.md)\b')

    @staticmethod
    def _flat(text: str) -> str:
        """One line, comment markers dropped, so a quote wrapped across lines rejoins."""
        return re.sub(r"[ \t]*\n[ \t]*(?:#:?|//|\*|--)?[ \t]*", " ", text)

    @staticmethod
    def _norm(s: str) -> str:
        return re.sub(r"\s+", " ", s.lower().replace("*", "").replace("`", "")).strip()

    @classmethod
    def citations(cls, root: Path = ROOT) -> list[tuple[str, str, str]]:
        """(citing file, doc it names, phrase it quotes), for every tracked file."""
        found = []
        for name, text in _texts(root):
            flat = cls._flat(text)
            found += [(name, *m.groups()) for m in cls.NAMED_FIRST.finditer(flat)]
            found += [(name, *m.groups()[::-1]) for m in cls.QUOTE_FIRST.finditer(flat)]
        return found

    @classmethod
    def misses(cls, root: Path = ROOT) -> list[tuple[str, str, str, str]]:
        """(citing file, doc, phrase, why) for each citation its doc does not hold.

        The doc must be tracked, not merely on disk, as in DocPathReferenceTests: a doc
        only in a checkout passed there and failed in CI."""
        failures = []
        tracked = set(_tracked(root))
        for name, doc, ref in cls.citations(root):
            target = root / doc
            if doc not in tracked:
                failures.append((name, doc, ref, f"{name} cites {doc}, which is no tracked "
                                                 f"file: renamed or removed, or new and not "
                                                 f"yet staged (`git add -N` is enough)"))
            elif cls._norm(ref) not in cls._norm(target.read_text()):
                failures.append((name, doc, ref, f'{name} cites {doc} "{ref}", which is '
                                                 f"not in it"))
        return failures

    def test_every_cited_section_is_in_the_file_it_names(self):
        self.assertGreater(len(self.citations()), 0, "no citations found — the syntax "
                                                     "changed and this checks nothing")
        for name, doc, ref, why in self.misses():
            with self.subTest(file=name, doc=doc, ref=ref):
                self.fail(why)

    def test_a_cited_section_name_is_one_in_the_file_it_names(self):
        names = {doc: {self._norm(n) for n in _lead_ins((ROOT / doc).read_text())}
                 for doc in _docs()}
        checked = 0
        for name, doc, ref in self.citations():
            phrase = self._norm(ref)
            homes = sorted(d for d, ns in names.items() if any(phrase in n for n in ns))
            if not homes:
                continue  # a phrase from inside a section, which the text check covers
            checked += 1
            with self.subTest(file=name, doc=doc, ref=ref):
                self.assertIn(doc, homes,
                              f'{name} cites {doc} "{ref}", which names a section in '
                              f"{', '.join(homes)} but none in {doc} — moved without "
                              f"the citation?")
        self.assertGreater(checked, 0, "no citation names a section — the lead-in "
                                       "patterns changed and this checks nothing")


class NoPersonalNameTests(_NeedsGit):
    """Committed text names roles, not people (AGENTS.md's convention), and this holds
    the part of that rule a machine can derive: the copyright holder from ``NOTICE``
    and the owner's handle from the README badge, without this file naming either.
    Those two lines are the exceptions, the license attribution and the repo's own
    address; anywhere else in a tracked file, the handle or any word of the holder's
    name is a failure, as a whole word in any case.

    Over every tracked text file, code and fixtures too, not only the docs: the
    names that reached a draft did so in a skill, an agent's prompt and a test
    fixture's owner. It finds no other person or project, which no file names for it
    to derive, and no commit or PR text, which is not tracked; the grep AGENTS.md asks
    for covers those. A ``NOTICE`` naming an organisation would make "any word" too
    broad (its "Inc" in every file), so a change to that line means revisiting this."""

    @staticmethod
    def _source(name: str, pattern: str) -> tuple[str, str]:
        """(the line, the name it holds), from the first line of ``name`` matching."""
        for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
            if m := re.search(pattern, line):
                return line, m.group(1)
        raise AssertionError(f"{name} has no line matching /{pattern}/, so this "
                             f"guard has no name to look for and checks nothing")

    def test_no_tracked_file_names_the_holder_or_the_owner(self):
        holder_line, holder = self._source("NOTICE", r"^Copyright [\d, -]+ (\S.*?)\s*$")
        badge_line, owner = self._source("README.md", r"github\.com/([\w.-]+)/dockade/")
        exempt = {("NOTICE", holder_line), ("README.md", badge_line)}
        words = sorted({*holder.split(), owner})
        pattern = re.compile(r"\b(?:" + "|".join(map(re.escape, words)) + r")\b", re.I)
        for name in _tracked():
            path = ROOT / name
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if (name, line) in exempt:
                    continue
                with self.subTest(file=name, line=i):
                    self.assertIsNone(
                        pattern.search(line),
                        f"{name}:{i} names the copyright holder or the repo owner; "
                        f"committed text names a role (AGENTS.md, Conventions)")


class CitedArtifactTests(_NeedsGit):
    """Test names and make targets cited in prose exist.

    Both are load-bearing citations rather than decoration: the docs answer "how do
    you know?" by naming the test, and "how do I run it?" by naming the target. A
    rename breaks the answer silently, and both kinds are resolvable by name alone,
    with no false positives — a `test_*` name can only live in ``tests/``, and a target
    can only be defined in the Makefile.

    Read: a backticked `test_*` or `*Tests` name in a tracked ``.md``, which must be a
    function or class defined in a tracked ``tests/**/*.py``; a name left only in a
    comment or a string defines nothing, so a subtest's label cannot be cited. And a
    backticked `make` citation there, arguments and a line break inside it included,
    whose first word is the target; one that sets a variable before the target is not
    read, since telling an option from a target needs make's own grammar. Citations in
    code are not read here: fixture names and usage strings would fail it.

    Deliberately NOT extended to every backticked identifier. That reader finds
    ~18 symbols in no tracked source, and all of them are correct: upstream Claude
    Code env vars, mitmproxy and github-mcp-server internals, wire field names
    from the gateway's third-party peers, and identifiers named precisely to say they are
    NOT used (`ANTHROPIC_API_KEY`, `env_file`, a rejected `elapsed_seconds` field).
    Separating those from a real rename needs an allowlist of exceptions, and a
    guard with a growing exception list is one that gets appeased rather than read.
    """

    TEST_NAME = re.compile(r"`(test_[a-z0-9_]+|[A-Z][A-Za-z0-9]*Tests)`")
    #: Backticked only: bare "make" is an ordinary English verb, and scanning for it
    #: reports "make it", "make the" and "make good" as targets. The target ends at
    #: whitespace or the closing backtick, so `make foo_bar` is not read as `foo`.
    MAKE = re.compile(r"`make\s+([a-z][a-z0-9-]*)(?=[\s`])[^`]*`")

    @staticmethod
    def defined_tests(root: Path = ROOT) -> set[str]:
        """Each function and class name defined in a tracked ``tests/**/*.py``."""
        return {node.name for name, text in _texts(root)
                if name.startswith("tests/") and name.endswith(".py")
                for node in ast.walk(ast.parse(text, name))
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}

    @classmethod
    def cited_test_names(cls, root: Path = ROOT) -> list[tuple[str, str]]:
        """(doc, name) for each test name a tracked doc cites."""
        return [(doc, m.group(1)) for doc in _docs(root)
                for m in cls.TEST_NAME.finditer((root / doc).read_text())]

    @staticmethod
    def make_targets(root: Path = ROOT) -> set[str]:
        return set(re.findall(r"^([a-z][a-z0-9-]*):", (root / "Makefile").read_text(), re.M))

    @classmethod
    def cited_make_targets(cls, root: Path = ROOT) -> list[tuple[str, str]]:
        """(doc, target) for each make citation a tracked doc holds."""
        return [(doc, m.group(1)) for doc in _docs(root)
                for m in cls.MAKE.finditer((root / doc).read_text())]

    def test_every_cited_test_name_exists(self):
        defined = self.defined_tests()
        cited = self.cited_test_names()
        self.assertGreater(len(cited), 0, "no test names cited in any doc")
        for doc, name in cited:
            with self.subTest(doc=doc, name=name):
                self.assertIn(name, defined, f"{doc} cites {name}, which no function or "
                                             f"class under tests/ is")

    def test_every_cited_make_target_exists(self):
        defined = self.make_targets()
        self.assertIn("check", defined, "the Makefile target reader found nothing "
                                        "recognisable — did the file change shape?")
        cited = self.cited_make_targets()
        self.assertGreater(len(cited), 0, "no `make <target>` citations found in docs")
        for doc, target in cited:
            with self.subTest(doc=doc, target=target):
                self.assertIn(target, defined,
                              f"{doc} tells the reader to run `make {target}`, "
                              f"which the Makefile does not define")


class ShippedComponentTests(_NeedsGit):
    """A component the Status table says is built is not described as unbuilt.

    The failure this guards against already happened: the MCP gateway shipped over a
    dozen PRs, and eleven passages across four documents kept saying "planned", "not
    built yet" and "no agent is pointed at it yet" — SECURITY.md among them, which
    declared the live tool-execution path unreportable. The Status table in DESIGN.md
    is the one place that tracks sequence, so it is the source of truth here; a
    phrase is only stale relative to it.

    Deliberately narrow: the phrases are the ones actually written, not a theory of
    how staleness is spelled. A new component gets its own row here when it ships and
    its docs are swept, not before."""

    #: (Status-row fragment, stale phrases) — the row is matched on the `What`
    #: column, and its state must read `**done**` for the phrases to be forbidden.
    SHIPPED: ClassVar = {
        "MCP gateway — per-tool allow/deny/ask": (
            r"gateway\b[^.\n]{0,40}\((planned|not built)",
            r"until the gateway exists",
            r"before the gateway exists",
            r"no agent (is )?point(s|ed) at it yet",
            r"[Nn]ot yet built[^.]{0,80}\bMCP gateway",
        ),
    }

    def _status_rows(self) -> dict[str, str]:
        design = (ROOT / "DESIGN.md").read_text()
        status = design.split("\n## Status\n", 1)[1].split("\n## ", 1)[0]
        rows = {}
        for line in status.splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) == 3:
                rows[cells[1]] = cells[2]
        self.assertTrue(rows, "no Status rows parsed — did the table change shape?")
        return rows

    def test_a_done_row_is_not_contradicted_by_the_prose(self):
        rows = self._status_rows()
        # Anything a reader or the agent is handed: the docs, the compose files, and
        # the comments in the code that describe the topology.
        files = _docs() + [f for f in _tracked()
                           if f.endswith((".yml", ".py")) and not f.startswith("tests/")]
        for fragment, phrases in self.SHIPPED.items():
            state = next((s for what, s in rows.items() if fragment in what), None)
            self.assertIsNotNone(state, f"no Status row contains {fragment!r}")
            if "**done**" not in state:
                continue
            for f in files:
                text = (ROOT / f).read_text()
                for phrase in phrases:
                    with self.subTest(file=f, phrase=phrase):
                        self.assertIsNone(
                            re.search(phrase, text),
                            f"{f} still describes a shipped component as unbuilt "
                            f"(Status says {state!r}): /{phrase}/")


class LauncherRowTests(_NeedsGit):
    """Every tracked ``run-*-sandbox.sh`` has a row in DESIGN.md's tier table.

    That table, under "Tier 2, and what it shares with tier 1", is what a new tier's
    launcher is built to: its credential, its egress and what governs it. A launcher
    landed under another name than its row, or a later one added with no row, leaves
    the design describing tiers the repo does not have. One direction only, launcher
    to row: a row may be planned before its launcher exists.

    The table is found by its ``Launcher`` header (the section's Mode table has none)
    and only that column is read, so prose naming a launcher does not count as a row.
    No section, no such table or no launcher fails rather than passing on nothing."""

    SECTION = "### Tier 2, and what it shares with tier 1"

    def _launcher_cells(self) -> set[str]:
        design = (ROOT / "DESIGN.md").read_text()
        self.assertIn(f"\n{self.SECTION}\n", design, "the tier section is gone")
        section = design.split(f"\n{self.SECTION}\n", 1)[1].split("\n#", 1)[0]
        lines = section.splitlines()
        cells = [[c.strip() for c in line.strip().strip("|").split("|")] for line in lines]
        at = next((i for i, line in enumerate(lines)
                   if line.lstrip().startswith("|") and "Launcher" in cells[i]), None)
        self.assertIsNotNone(at, "no table with a Launcher column in the section")
        col = cells[at].index("Launcher")
        named = set()
        # Past the header and its --- row, to the first line that is not the table's.
        for line, row in zip(lines[at + 2:], cells[at + 2:]):
            if not line.lstrip().startswith("|"):
                break
            named |= set(re.findall(r"`(run-[\w-]+-sandbox\.sh)`", row[col]))
        self.assertTrue(named, "the Launcher column names no launcher")
        return named

    def test_every_launcher_has_a_row(self):
        launchers = {f for f in _tracked() if re.fullmatch(r"run-[\w-]+-sandbox\.sh", f)}
        self.assertTrue(launchers, "no run-*-sandbox.sh is tracked")
        named = self._launcher_cells()
        for launcher in sorted(launchers):
            with self.subTest(launcher=launcher):
                self.assertIn(launcher, named,
                              f"{launcher} has no row in DESIGN.md's tier table, under "
                              f'"Tier 2, and what it shares with tier 1"')


class BodylessRelayedRouteTests(unittest.TestCase):
    """control-plane-ui/DESIGN.md, "The browser boundary", names the relayed POSTs that
    take no body. They are why the Origin guard cannot lean on FastAPI refusing an
    untyped body: a cross-site form POST reaches them with nothing to type. A no-body
    route relayed later and left unnamed would make the list quietly short.

    Both ends are read with ast, not imported, so the fastapi stub is not involved.
    The relayed POSTs come from `_RELAY_ROUTES` in control-plane-ui/app.py. Each one
    is matched to the `@router.post` handler in control-plane/api_*.py whose path,
    with each `{param}` filled by a sample of its annotated type, its pattern accepts.
    A handler takes a body when a parameter is annotated with a pydantic model, that
    is a class in control-plane/ that derives from `BaseModel`. The names are read
    from the sentence that lists them, between "take no body at all" and "none has":
    each backticked name, a module prefix dropped, a lone `api_*` module skipped."""

    SAMPLES: ClassVar[dict[str, str]] = {"int": "1", "str": "acme"}

    @staticmethod
    def _annotation(arg: ast.arg) -> str:
        return arg.annotation.id if isinstance(arg.annotation, ast.Name) else ""

    def _relayed_posts(self) -> list[str]:
        tree = ast.parse((ROOT / "control-plane-ui" / "app.py").read_text())
        table = next((n.value for n in tree.body if isinstance(n, ast.Assign)
                      and [getattr(t, "id", None) for t in n.targets] == ["_RELAY_ROUTES"]),
                     None)
        self.assertIsInstance(table, ast.Tuple, "control-plane-ui/app.py has no "
                              "_RELAY_ROUTES tuple")
        posts = [entry.elts[1].args[0].value for entry in table.elts
                 if entry.elts[0].value == "POST"]
        self.assertTrue(posts, "_RELAY_ROUTES relays no POST")
        return posts

    def _handlers(self) -> list[tuple[str, str, bool]]:
        """(path, function name, takes a body) for every control-plane POST handler."""
        trees = [ast.parse(p.read_text()) for p in sorted((ROOT / "control-plane").glob("*.py"))]
        bases = {c.name: {b.id for b in c.bases if isinstance(b, ast.Name)}
                 for t in trees for c in ast.walk(t) if isinstance(c, ast.ClassDef)}
        models, grew = {"BaseModel"}, True
        while grew:
            grew = False
            for name, parents in bases.items():
                if name not in models and parents & models:
                    models.add(name)
                    grew = True
        handlers = []
        for path in sorted((ROOT / "control-plane").glob("api_*.py")):
            for fn in ast.walk(ast.parse(path.read_text())):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for dec in fn.decorator_list:
                    if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                            and dec.func.attr == "post"):
                        url = dec.args[0].value
                        types = {a.arg: self._annotation(a) for a in fn.args.args}
                        sample = re.sub(r"\{(\w+)\}",
                                        lambda m: self.SAMPLES[types[m.group(1)]], url)
                        body = any(t in models for t in types.values())
                        handlers.append((sample, fn.name, body))
        self.assertTrue(handlers, "no @router.post handler found in control-plane/api_*.py")
        return handlers

    def _named(self) -> set[str]:
        design = (ROOT / "control-plane-ui" / "DESIGN.md").read_text()
        m = re.search(r"take no body at all(.*?)none has", design, re.S)
        self.assertIsNotNone(m, "control-plane-ui/DESIGN.md no longer lists the "
                             "relayed routes that take no body")
        names = {t.rsplit(".", 1)[-1] for t in re.findall(r"`([\w.]+)`", m.group(1))
                 if not re.fullmatch(r"api_\w+", t)}
        self.assertTrue(names, "the list of routes that take no body names none")
        return names

    def _bodyless(self, posts: list[str], handlers: list[tuple[str, str, bool]]) -> set[str]:
        bodyless = set()
        for pattern in posts:
            matched = [(name, body) for sample, name, body in handlers
                       if re.fullmatch(pattern, sample)]
            self.assertEqual(len(matched), 1, f"relayed POST {pattern} matches "
                             f"{len(matched)} control-plane handlers, not one")
            bodyless |= {name for name, body in matched if not body}
        return bodyless

    def test_a_relayed_post_must_match_exactly_one_handler(self):
        # A pattern no handler answers, or one two handlers answer, would leave the
        # set below short or ambiguous; the real tree has neither, so this holds it.
        handlers = [("/a/1/revoke", "revoke_a", False), ("/b/1/revoke", "revoke_b", False)]
        self.assertEqual(self._bodyless([r"^/a/[0-9]+/revoke$"], handlers), {"revoke_a"})
        for pattern in (r"^/c$", r"^/[ab]/[0-9]+/revoke$"):
            with self.subTest(pattern=pattern), self.assertRaises(AssertionError):
                self._bodyless([pattern], handlers)

    def test_the_paragraph_names_exactly_the_relayed_routes_that_take_no_body(self):
        bodyless = self._bodyless(self._relayed_posts(), self._handlers())
        self.assertEqual(self._named(), bodyless,
                         'control-plane-ui/DESIGN.md, "The browser boundary", must name '
                         "every relayed POST that takes no body, and only those")


class JdkVariantDocTests(unittest.TestCase):
    """The JDK variant's variable and its jar, as the README tells the operator and
    the boot note tells the agent. Read by name, so no index is needed: a wrong path
    in either is a test command that fails inside the sandbox, which is where nobody
    looks for a stale document."""

    README: ClassVar[str] = (ROOT / "README.md").read_text()

    def jar(self) -> str:
        found = re.findall(r'^\s*&& jar=(/opt/junit/\S+\.jar) \\$',
                           (ROOT / "claude-sandbox" / "Dockerfile").read_text(), re.M)
        self.assertEqual(len(found), 1, "the Dockerfile no longer installs one jar")
        return found[0]

    def test_the_variable_the_library_reads_is_documented(self):
        self.assertIn('"${SANDBOX_JDK:-}"', (ROOT / "sandbox-lib.sh").read_text())
        self.assertIn("SANDBOX_JDK=21 ./run-claude-sandbox.sh", self.README)

    def test_the_readme_and_the_note_run_the_jar_the_image_installs(self):
        invocation = f"java -jar {self.jar()} execute"
        note = (ROOT / "claude-sandbox" / "tier-setup.sh").read_text()
        for name, text in (("README.md", self.README), ("tier-setup.sh", note)):
            with self.subTest(file=name):
                self.assertIn(invocation, text)
                self.assertEqual(set(re.findall(r"/opt/junit/\S+?\.jar", text)), {self.jar()})


class CheckedAgainstPhraseTests(unittest.TestCase):
    """AGENTS.md tells a proposer to name its commit as "Checked against" a sha, and
    relevance-checker.md step 2 looks for that phrase to start its ``git log``: a
    rewording on either side leaves the checker reading every task from its filing
    time, with nothing failing."""

    def test_the_proposer_writes_the_phrase_the_checker_looks_for(self):
        for name in ("AGENTS.md", ".claude/agents/relevance-checker.md"):
            with self.subTest(file=name):
                self.assertIn('"Checked against', (ROOT / name).read_text())


class TierFolderListTests(unittest.TestCase):
    """The operator's per-tier folders in the config home, as the docs list them, are
    exactly ``_SC_TIERS`` in ``sandbox-lib.sh``.

    The list is written out where the operator and the maintainer look for it: the
    README's config-home table, DESIGN.md's "Operator customization" and "Durable host
    config", and the Makefile's comment on the config home. A tier added to the list
    (the next one changes what the workspace guard walks) and to none of them leaves
    an operator not knowing the folder exists, with nothing failing. Read by phrase,
    ``folder per tier (...)`` and the README row for the operator's additions, so a
    reworded spot fails as unfound rather than passing on nothing."""

    #: A list after the phrase, comment markers and line breaks folded away.
    PHRASE = re.compile(r"folder per tier[^(]*\(([^)]*)\)")

    @staticmethod
    def _flat(text: str) -> str:
        return re.sub(r"[ \t]*\n[ \t]*(?:#[ \t]*)?", " ", text)

    @staticmethod
    def _names(spot: str) -> set[str]:
        return set(re.findall(r"`(?:~/\.config/dockade/)?([a-z0-9-]+)/`", spot))

    def tiers(self) -> set[str]:
        found = re.findall(r"^_SC_TIERS=\((.*)\)$", (ROOT / "sandbox-lib.sh").read_text(), re.M)
        self.assertEqual(len(found), 1, found)
        return set(found[0].split())

    def spots(self) -> list[tuple[str, str]]:
        """(where, the text of its list), for every place the list is written."""
        spots = []
        for name, count in (("DESIGN.md", 2), ("Makefile", 1)):
            found = self.PHRASE.findall(self._flat((ROOT / name).read_text()))
            self.assertEqual(len(found), count, f"{name}: {found}")
            spots += [(f"{name} #{i}", text) for i, text in enumerate(found)]
        rows = [line.split("|")[1] for line in (ROOT / "README.md").read_text().splitlines()
                if line.startswith("| `~/.config/dockade/") and "your own additions" in line]
        self.assertEqual(len(rows), 1, rows)
        return [*spots, ("README.md", rows[0])]

    def test_every_list_names_exactly_the_tiers_the_launcher_knows(self):
        tiers = self.tiers()
        self.assertTrue(tiers)
        for where, spot in self.spots():
            with self.subTest(where=where):
                self.assertEqual(self._names(spot), tiers, spot)


class Make381GoalsDocTests(unittest.TestCase):
    """CONTRIBUTING.md, "Setting up"'s refusal sentence names exactly ``MAKE_381_GOALS``
    from the Makefile.

    Scoped to the refusal sentence itself rather than the whole section: the code block
    below it and its qualifier name only ``make claude``."""

    PHRASE = re.compile(r"refuses up front every target except ([^.]+)\.")

    @staticmethod
    def _setting_up_section() -> str:
        text = (ROOT / "CONTRIBUTING.md").read_text()
        _, sep, after = text.partition("\n## Setting up\n")
        if not sep:
            return ""
        return after.split("\n## ", 1)[0]

    def _refusal_goals(self) -> list[str]:
        section = self._setting_up_section()
        self.assertTrue(section, 'CONTRIBUTING.md has no "## Setting up" section')
        flat = re.sub(r"\s+", " ", section)
        found = self.PHRASE.findall(flat)
        self.assertEqual(len(found), 1, f"expected one refusal sentence, got: {found}")
        return re.findall(r"`([^`]+)`", found[0])

    def test_contributing_refusal_sentence_matches_make_381_goals(self):
        goals = _make_variable(self, "MAKE_381_GOALS", ROOT)
        self.assertTrue(goals, "MAKE_381_GOALS is empty or undefined")
        documented = self._refusal_goals()
        self.assertEqual(len(documented), len(set(documented)),
                         f"duplicate goal in CONTRIBUTING.md refusal sentence: {documented}")
        self.assertEqual(set(documented), set(goals),
                         f"CONTRIBUTING.md names {documented}, MAKE_381_GOALS is {goals}")


#: README.md's tree: two spaces a nesting level, as every line of it is written.
_TREE_INDENT = 2
#: An entry the tree may hold in place of names it leaves out.
_TREE_PLACEHOLDERS = ("…", "...")


def _layout_block(text: str, doc: str = "README.md") -> list[tuple[int, str]]:
    """(line number, line) for each line inside the first fence under ``## Layout``.

    No section, no fence before the next heading, or a fence left open is an error
    naming the doc, so a reshaped README fails instead of handing back nothing."""
    lines = text.splitlines()
    head = next((i for i, line in enumerate(lines) if re.fullmatch(r"## Layout\s*", line)), None)
    if head is None:
        raise ValueError(f"{doc} has no '## Layout' section")
    fence = "`" * 3
    start = next((i for i in range(head + 1, len(lines))
                  if lines[i].startswith(fence) or re.match(r"#{1,2} ", lines[i])), None)
    if start is None or not lines[start].startswith(fence):
        raise ValueError(f"{doc}:{head + 1}: the Layout section has no fenced block")
    end = next((j for j in range(start + 1, len(lines)) if lines[j].startswith(fence)), None)
    if end is None:
        raise ValueError(f"{doc}:{start + 1}: the Layout block's fence is never closed")
    return [(n + 1, lines[n]) for n in range(start + 1, end)]


def _layout_entries(text: str, doc: str = "README.md") -> list[tuple[int, str, bool]]:
    """(doc line, path from the repo root, is a directory) for each entry of the tree.

    An entry is a line's text before the first ``#`` that follows whitespace; a line
    with none is a comment wrapped onto its own line. Names a comma separates share
    the line's level and open no directory for the next one. A name ending in ``/``
    is a directory, and may have several segments. The first entry is the root,
    named for the operator's checkout, so it yields nothing; a placeholder yields
    nothing either. A line that cannot be read as a tree is an error naming it."""
    entries: list[tuple[int, str, bool]] = []
    # open_dirs[d] is the path an entry at depth d + 1 sits under, or None where the
    # entry at depth d is a file or a comma line, which nothing may nest under.
    open_dirs: list[str | None] = []
    for n, line in _layout_block(text, doc):
        body = line.lstrip(" ")
        if body.startswith("#"):
            continue
        entry = re.split(r"\s#", body, maxsplit=1)[0].rstrip()
        if not entry or entry in _TREE_PLACEHOLDERS:
            continue
        where = f"{doc}:{n}"
        if body[0].isspace():
            raise ValueError(f"{where}: indented with something other than spaces")
        indent = len(line) - len(body)
        if indent % _TREE_INDENT:
            raise ValueError(f"{where}: an indent of {indent}, not a multiple of {_TREE_INDENT}")
        depth = indent // _TREE_INDENT
        names = [name.strip() for name in entry.split(",")]
        if not all(names):
            raise ValueError(f"{where}: an empty name in {entry!r}")
        if not open_dirs:
            if depth or len(names) > 1 or not entry.endswith("/"):
                raise ValueError(f"{where}: the tree's first entry is not one directory "
                                 f"at the left margin: {entry!r}")
            open_dirs.append("")
            continue
        if depth == 0:
            raise ValueError(f"{where}: a second entry at the root's level: {entry!r}")
        if depth > len(open_dirs):
            raise ValueError(f"{where}: {entry!r} skips a level")
        del open_dirs[depth:]
        parent = open_dirs[depth - 1]
        if parent is None:
            raise ValueError(f"{where}: {entry!r} is nested under a file or a comma line")
        entries += [(n, parent + name.rstrip("/"), name.endswith("/")) for name in names]
        opens = len(names) == 1 and entry.endswith("/")
        open_dirs.append(parent + entry if opens else None)
    return entries


def _tracked_gitignore_matches(paths: list[str], tracked: set[str],
                               root: Path = ROOT) -> set[str]:
    """The paths of ``paths``, as written, a pattern in a tracked ``.gitignore`` ignores.

    A match from .git/info/exclude, a global excludes file or an untracked .gitignore
    does not count, so a checkout and CI agree; nor does a ``!`` pattern, which
    re-includes rather than ignores. Each path must lie inside ``root``: git exits
    128 on one outside it, and any exit but 0 or 1 raises."""
    out = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
        [_GIT, "-C", str(root), "check-ignore", "--no-index", "-v", "-n", "-z", "--stdin"],
        input="".join(f"{p}\0" for p in paths), capture_output=True,
        encoding="utf-8", errors="surrogateescape", check=False)
    if out.returncode not in (0, 1):
        raise AssertionError(f"git check-ignore exited {out.returncode}: {out.stderr}")
    fields = out.stdout.split("\0")
    ignored = set()
    for i in range(0, len(fields) - 1, 4):
        source, _, pattern, path = fields[i:i + 4]
        if (source in tracked and Path(source).name == ".gitignore"
                and not pattern.startswith("!")):
            ignored.add(path)
    return ignored


def _ignored_by_tracked_gitignore(dirs: list[str], tracked: set[str],
                                  root: Path = ROOT) -> set[str]:
    """The directories of ``dirs`` a pattern in a tracked ``.gitignore`` ignores.

    Each is asked with its trailing slash, so the answer does not depend on the
    directory being on disk."""
    return {p.rstrip("/") for p in
            _tracked_gitignore_matches([f"{d}/" for d in dirs], tracked, root)}


def _layout_failures(entries: list[tuple[int, str, bool]],
                     root: Path = ROOT) -> list[tuple[int, str, str]]:
    """(doc line, path, why) for each entry with nothing at the path its nesting gives.

    A file entry must be a tracked file. A directory entry must have a tracked file
    under it or, with none, be ignored by a tracked .gitignore (``models/``)."""
    tracked = set(_tracked(root))
    under = {"/".join(f.split("/")[:k]) for f in tracked for k in range(1, f.count("/") + 1)}
    failures = [(n, path, "is not a tracked file") for n, path, is_dir in entries
                if not is_dir and path not in tracked]
    empty = [(n, path) for n, path, is_dir in entries if is_dir and path not in under]
    if empty:
        ignored = _ignored_by_tracked_gitignore(sorted({p for _, p in empty}), tracked, root)
        failures += [(n, path, "has no tracked file under it and no tracked .gitignore "
                               "ignores it") for n, path in empty if path not in ignored]
    return sorted(failures)


class LayoutTreeTests(_NeedsGit):
    """Every entry of README.md's file tree, under ``## Layout``, exists at the path its
    nesting gives: a file is tracked, and a directory has a tracked file under it or is
    ignored by a tracked .gitignore. A file moved without the tree following it leaves
    the tree teaching a layout the repo does not have, with nothing failing.

    One direction only, tree to repo: the tree is a curated selection (``tests/`` is
    listed without its children, ``.claude/`` not at all), so a tracked file it leaves
    out is not a failure. Only the entries are read; what each comment says is prose.
    Only README.md's tree: DESIGN.md's Layout block lists planned additions, which by
    design do not exist yet. A line the parser cannot read as a tree fails rather than
    skips, so a reshaped tree cannot pass on nothing."""

    @staticmethod
    def _readme(*tree: str) -> str:
        """A README holding ``tree`` as its Layout block, built at run time so that no
        guard reading this file takes the planted tree for a real one. Its first tree
        line is line 6."""
        fence = "`" * 3
        return "\n".join(["# x", "", "## Layout", "", fence, *tree, fence, "", "## Next", ""])

    def _entries(self, *tree: str) -> list[tuple[int, str, bool]]:
        return _layout_entries(self._readme(*tree))

    def _format_error(self, line: int, reason: str, *tree: str) -> None:
        """``tree`` raises on README line ``line``, for the reason ``reason`` matches,
        so a test fails if another check catches its line first."""
        with self.assertRaisesRegex(ValueError, rf"^README\.md:{line}: {reason}"):
            self._entries(*tree)

    def test_every_entry_in_the_readme_tree_exists(self):
        entries = _layout_entries((ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertGreater(len(entries), 0, "the Layout tree yielded no entries")
        for n, path, why in _layout_failures(entries):
            with self.subTest(line=n, path=path):
                self.fail(f"README.md:{n} lists {path}, which {why}: renamed, moved, "
                          f"or nested under the wrong directory in the Layout tree")

    # The parser.

    def test_a_wrapped_comment_yields_nothing(self):
        self.assertEqual(self._entries("r/", "  a.py   # one", "         # two"),
                         [(7, "a.py", False)])

    def test_a_comma_line_yields_each_name_and_its_directories(self):
        self.assertEqual(self._entries("r/", "  a.md, b/, c.md   # x"),
                         [(7, "a.md", False), (7, "b", True), (7, "c.md", False)])

    def test_a_multi_segment_directory_nests_its_children_under_the_whole_path(self):
        self.assertEqual(self._entries("r/", "  a/b/   # x", "    c.yml"),
                         [(7, "a/b", True), (8, "a/b/c.yml", False)])

    def test_three_levels_resolve_the_deepest_path(self):
        self.assertEqual(self._entries("r/", "  a/", "    b/", "      c.py"),
                         [(7, "a", True), (8, "a/b", True), (9, "a/b/c.py", False)])

    def test_a_shallower_entry_returns_to_its_own_directory(self):
        self.assertEqual(self._entries("r/", "  a/", "    sub/", "      c.py", "    b.sh",
                                       "  d.md"),
                         [(7, "a", True), (8, "a/sub", True), (9, "a/sub/c.py", False),
                          (10, "a/b.sh", False), (11, "d.md", False)])

    def test_a_blank_line_yields_nothing(self):
        self.assertEqual(self._entries("r/", "  a/", "", "    ", "    b.sh"),
                         [(7, "a", True), (10, "a/b.sh", False)])

    def test_a_placeholder_yields_nothing(self):
        for placeholder in ("…", "..."):
            with self.subTest(placeholder=placeholder):
                self.assertEqual(self._entries("r/", "  a/", f"    {placeholder}  # more"),
                                 [(7, "a", True)])

    def test_an_odd_indent_is_a_format_error(self):
        self._format_error(7, "an indent of 3,", "r/", "   a.py")

    def test_a_tab_in_the_indent_is_a_format_error(self):
        # Even widths, so the odd-indent check cannot catch the line in its place.
        for line in ("\t\ta.py", "  \t\ta.py"):
            with self.subTest(line=line):
                self._format_error(7, "indented with something other than spaces", "r/", line)

    def test_an_entry_under_a_file_is_a_format_error(self):
        self._format_error(8, "'b.py' is nested under a file", "r/", "  a.py", "    b.py")

    def test_an_entry_under_a_comma_line_of_directories_is_a_format_error(self):
        self._format_error(8, "'c.py' is nested under a file or a comma line", "r/", "  a/, b/",
                           "    c.py")

    def test_a_skipped_level_is_a_format_error(self):
        self._format_error(8, "'c.py' skips a level", "r/", "  a/", "      c.py")

    def test_a_second_entry_at_the_root_level_is_a_format_error(self):
        self._format_error(8, "a second entry at the root's level", "r/", "  a.py", "other/",
                           "  b.py")

    def test_an_empty_name_in_a_comma_line_is_a_format_error(self):
        self._format_error(7, "an empty name", "r/", "  a.md, , b.md")

    def test_a_first_entry_that_is_not_one_root_directory_is_a_format_error(self):
        for first in ("r.md", "  r/", "r/, s/"):
            with self.subTest(first=first):
                self._format_error(6, "the tree's first entry is not one directory", first, "  a.py")

    def test_no_section_no_fence_or_an_open_fence_is_a_format_error(self):
        fence = "`" * 3
        for text, pattern in (
                ("# x\n\n## Other\n", r"^README\.md has no '## Layout' section"),
                (f"## Layout\n\nprose\n\n## Next\n{fence}\nr/\n{fence}\n",
                 r"^README\.md:1: the Layout section has no fenced block"),
                ("## Layout\n\nprose\n", r"^README\.md:1: the Layout section has no fenced block"),
                (f"## Layout\n{fence}\nr/\n", r"^README\.md:2: .* never closed")):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, pattern):
                _layout_entries(text)

    # Resolution, against a planted repository.

    def _failures(self, *tree: str, ignore: str = "", exclude: str = "", nested: str = "",
                  on_disk: tuple[str, ...] = ()) -> list[tuple[int, str]]:
        """The (line, path) failures of ``tree`` over a temp repo tracking ``a/b.sh``,
        ``a/sub/c.py``, ``top.md`` and a .gitignore holding ``ignore``. ``exclude`` goes
        to .git/info/exclude and ``nested`` to an untracked .gitignore in ``a/``;
        ``on_disk`` are directories made there, untracked."""
        files = {"a/b.sh": "", "a/sub/c.py": "", "top.md": "", ".gitignore": ignore}
        untracked = {".git/info/exclude": exclude, **({"a/.gitignore": nested} if nested else {}),
                     **{f"{d}/": "" for d in on_disk}}
        with _planted_repo(files, untracked) as root:
            entries = self._entries("r/", *tree)
            return [(n, path) for n, path, _ in _layout_failures(entries, root)]

    def test_a_correct_tree_passes(self):
        self.assertEqual(self._failures("  top.md", "  a/", "    b.sh", "    sub/",
                                        "      c.py", "  .gitignore"), [])

    def test_a_directory_listed_without_children_passes_without_asking_git(self):
        with mock.patch(f"{__name__}._ignored_by_tracked_gitignore") as ask:
            self.assertEqual(self._failures("  a/", "    sub/"), [])
        ask.assert_not_called()

    def test_a_renamed_entry_fails(self):
        self.assertEqual(self._failures("  a/", "    x.sh"), [(8, "a/x.sh")])

    def test_a_misplaced_entry_fails(self):
        self.assertEqual(self._failures("  a/", "    b.sh", "    sub/", "      b.sh"),
                         [(10, "a/sub/b.sh")])

    def test_each_name_of_a_comma_line_is_checked(self):
        self.assertEqual(self._failures("  top.md, .gitignore"), [])
        self.assertEqual(self._failures("  top.md, gone.md"), [(7, "gone.md")])

    def test_a_file_entry_naming_a_directory_fails(self):
        self.assertEqual(self._failures("  a/", "    sub"), [(8, "a/sub")])
        self.assertEqual(self._failures("  a/", "    sub/"), [])

    def test_a_directory_entry_naming_a_file_fails(self):
        self.assertEqual(self._failures("  top.md/"), [(7, "top.md")])

    def test_a_directory_ignored_by_a_tracked_gitignore_passes_absent_from_disk(self):
        self.assertEqual(self._failures("  cache/", ignore="cache/\n"), [])

    def test_a_directory_neither_tracked_nor_ignored_fails(self):
        self.assertEqual(self._failures("  cache/"), [(7, "cache")])

    def test_a_directory_ignored_only_by_info_exclude_fails(self):
        self.assertEqual(self._failures("  cache/", exclude="cache/\n"), [(7, "cache")])

    def test_a_directory_ignored_only_by_an_untracked_gitignore_fails(self):
        self.assertEqual(self._failures("  a/", "    gen/", nested="gen/\n"), [(8, "a/gen")])
        self.assertEqual(self._failures("  a/", "    gen/", ignore="a/gen/\n"), [])

    def test_a_directory_re_included_by_a_negation_fails(self):
        self.assertEqual(self._failures("  re/", ignore="re/\n!re/\n", on_disk=("re",)),
                         [(7, "re")])

    def test_a_negation_git_reports_as_the_match_does_not_count(self):
        # Asked with the trailing slash, git 2.47 reports a re-included directory as
        # unmatched, so the case above passes on that alone; this holds the explicit
        # rule for a git that reports the `!` pattern instead.
        reply = subprocess.CompletedProcess([], 0, ".gitignore\0" "2\0" "!re/\0" "re/\0", "")
        with mock.patch(f"{__name__}.subprocess.run", return_value=reply):
            self.assertEqual(_ignored_by_tracked_gitignore(["re"], {".gitignore"}), set())
        reply.stdout = ".gitignore\0" "1\0" "re/\0" "re/\0"
        with mock.patch(f"{__name__}.subprocess.run", return_value=reply):
            self.assertEqual(_ignored_by_tracked_gitignore(["re"], {".gitignore"}), {"re"})

    def test_a_check_ignore_that_errors_raises(self):
        # Outside any repository, so git exits 128: the ceiling stops its search
        # from finding one above the temp directory.
        clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        with tempfile.TemporaryDirectory() as tmp:
            clean["GIT_CEILING_DIRECTORIES"] = str(Path(tmp).parent)
            with mock.patch.dict(os.environ, clean, clear=True), \
                    self.assertRaisesRegex(AssertionError, r"^git check-ignore exited 128"):
                _ignored_by_tracked_gitignore(["cache"], set(), Path(tmp))


#: An identifier, and a .py or .js path: not `.json`, `x.js.map`, `x.js-old` or a
#: directory named `x.js/`.
_CN_IDENT = r"[A-Za-z_]\w*"
_CN_FILE = r"(?:[\w.-]+/)*[\w-][\w.-]*\.(?:py|js)(?![\w/-]|\.\w)"
#: A name: backticked, once in Markdown and twice in a reST docstring, or bare. Bare,
#: it is a whole word, and no part of a dotted name, a path or a kebab-case word.
_CN_NAME = (rf"(?:(?P<bt>`{{1,2}})(?P<quoted>{_CN_IDENT})(?:\(\))?(?P=bt)"
            rf"|(?<![\w./-])(?P<bare>{_CN_IDENT})(?:\(\))?(?!\.?\w))")
#: Form 1, "`name` in file.js"; form 2, "file.js name" or "`file.js`'s `name`".
_CN_NAME_IN_FILE = re.compile(rf"{_CN_NAME}\s+in\s+`{{0,2}}(?P<file>{_CN_FILE})")
_CN_FILE_NAME = re.compile(
    rf"(?P<file>{_CN_FILE})`{{0,2}}(?:'s)?\s+{_CN_NAME}")
#: Form 3, a backticked `mod.attr`: in ``mod.attr`` the inner pair matches.
_CN_MOD_ATTR = re.compile(rf"`(?P<mod>{_CN_IDENT})\.(?P<attr>{_CN_IDENT})(?:\(\))?`")
#: A line break and the comment marker after it, which a wrapped citation rejoins
#: across: ``SectionCitationTests._flat``'s rule.
_CN_BREAK = re.compile(r"[ \t]*\n[ \t]*(?:#:?|//|\*|--)?[ \t]*")
#: A line that opens as a comment: `#`, `//`, a block comment's `/*` or `*`, SQL's `--`.
_CN_COMMENT_LINE = re.compile(r"[ \t]*(?:#|//|/?\*|--)")
#: What JS declares, each kind capturing the name: a function, a class, a const, let or
#: var, a destructuring one (every identifier in the brackets, a key as well as its
#: binding), a method or shorthand method opening a line, and an object-literal
#: property whose value is a function. An import is none of them.
_CN_JS_DECLARATIONS = (
    re.compile(rf"\bfunction\b\s*\*?\s*({_CN_IDENT})"),
    re.compile(rf"\bclass\s+({_CN_IDENT})"),
    re.compile(rf"\b(?:const|let|var)\s+({_CN_IDENT})"),
    re.compile(r"\b(?:const|let|var)\s*(\{[^}]*\}|\[[^\]]*\])"),
    re.compile(rf"^[ \t]*(?:(?:async|static|get|set)\s+)*\*?\s*({_CN_IDENT})\s*\([^()\n]*\)\s*\{{",
               re.M),
    re.compile(rf"({_CN_IDENT})\s*:\s*(?:async\s+)?"
               rf"(?:function\b|\([^()]*\)\s*=>|{_CN_IDENT}\s*=>)"),
)


def _cn_flat(text: str) -> tuple[str, list[int]]:
    """``text`` on one line, by ``_CN_BREAK``, and the offset in it where each source
    line starts, so a match is reported at its own line."""
    out, starts, pos = [], [0], 0
    for m in _CN_BREAK.finditer(text):
        out.append(text[pos:m.start()] + " ")
        starts.append(starts[-1] + m.start() - pos + 1)
        pos = m.end()
    out.append(text[pos:])
    return "".join(out), starts


def _cn_docstrings(tree: ast.Module) -> list[ast.Constant]:
    """The docstrings of a module, its classes and its functions."""
    return [node.body[0].value for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)]


def _cn_prose(name: str, text: str) -> list[tuple[int, str, bool]]:
    """(first line, text, whether it is prose) of each part of a file a pointer can sit
    in. In a .py file, its docstrings and its comments, a run of them on consecutive
    lines as one part: its other strings are program text, such as a test's message
    describing usage. Any other file, or a .py file that does not parse, is read whole,
    and is prose only as a .md or .html file is."""
    whole = [(1, text, name.endswith((".md", ".html")))]
    if not name.endswith(".py"):
        return whole
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return whole
    parts = [(doc.lineno, doc.value, True) for doc in _cn_docstrings(tree)]
    run: list[str] = []
    start = last = 0
    for line, comment in _py_comments(text):
        if run and line != last + 1:
            parts.append((start, "\n".join(run), True))
            run = []
        if not run:
            start = line
        run.append(comment)
        last = line
    if run:
        parts.append((start, "\n".join(run), True))
    return parts


def _cn_py_code(text: str) -> str:
    """A .py file's tokens without its comments and docstrings: ``_cn_prose``'s
    complement, where a name is used rather than pointed at."""
    try:
        docs = {(doc.lineno, doc.col_offset) for doc in _cn_docstrings(ast.parse(text))}
    except SyntaxError:
        return text
    return " ".join(tok.string for tok in tokenize.generate_tokens(io.StringIO(text).readline)
                    if tok.type != tokenize.COMMENT
                    and not (tok.type == tokenize.STRING and tok.start in docs))


def _cn_py_names(text: str) -> tuple[set[str], set[str]]:
    """(what a Python file binds, what it imports). A binding is a def or a class,
    anywhere, or a name bound outside any function: at module level or in a class, a
    loop or `with` target there included. A function's locals are not the file's."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return set(), set()
    defs: set[str] = set()
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defs.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.update((a.asname or a.name).split(".")[0] for a in node.names)
    outside: list[ast.AST] = [tree]
    while outside:
        node = outside.pop()
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            defs.add(node.id)
        outside += [child for child in ast.iter_child_nodes(node)
                    if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))]
    return defs, imports


def _cn_js_names(text: str) -> set[str]:
    """What a JS file declares (``_CN_JS_DECLARATIONS``)."""
    return {name for pattern in _CN_JS_DECLARATIONS for m in pattern.finditer(text)
            for name in re.findall(_CN_IDENT, m.group(1))}


def _cn_columns(files: dict[str, str]) -> dict[str, set[str]]:
    """table -> its columns, from the CREATE TABLE, ADD COLUMN and RENAME COLUMN
    statements in .py files outside tests/: a test's scratch table is not the schema.
    A column is the first word of each comma-separated entry, so a constraint adds a
    word no citation names."""
    columns: dict[str, set[str]] = {}
    for name, text in files.items():
        if not name.endswith(".py") or name.startswith("tests/"):
            continue
        for m in re.finditer(r"CREATE TABLE (?:IF NOT EXISTS )?(\w+)\s*\(", text):
            depth, i = 1, m.end()
            while depth and i < len(text):
                depth += {"(": 1, ")": -1}.get(text[i], 0)
                i += 1
            body = re.sub(r"--[^\n]*", "", text[m.end():i - 1])
            columns.setdefault(m.group(1), set()).update(
                entry.split()[0] for entry in body.split(",") if entry.split())
        for m in re.finditer(r"ALTER TABLE (\w+) ADD COLUMN (\w+)", text):
            columns.setdefault(m.group(1), set()).add(m.group(2))
        for m in re.finditer(r"ALTER TABLE (\w+) RENAME COLUMN (\w+) TO (\w+)", text):
            columns.setdefault(m.group(1), set()).update(m.group(2, 3))
    return columns


def _cn_code_shaped(name: str) -> bool:
    """A bare word is read as a code name only with an underscore or an internal
    capital, which English words rarely have: `AUDIT_WINDOWS`, `createPreview`."""
    return "_" in name or re.search(r"[a-z][A-Z]", name) is not None


def _code_name_failures(root: Path = ROOT) -> tuple[list[str], dict[str, int]]:
    """``CodeNameCitationTests``' reader over the tracked files under ``root``: each
    failure, and how many citations of each form it checked."""
    files = dict(_texts(root))
    topdirs = {name.split("/")[0] for name in _tracked(root) if "/" in name}
    by_base: dict[str, list[str]] = {}
    for name in files:
        by_base.setdefault(name.rsplit("/", 1)[-1], []).append(name)
    defs: dict[str, set[str]] = {}
    imports: dict[str, set[str]] = {}
    for name, text in files.items():
        if name.endswith(".py"):
            defs[name], imports[name] = _cn_py_names(text)
        elif name.endswith(".js"):
            defs[name] = _cn_js_names(text)
    defined_anywhere = set().union(*defs.values())
    code = {name: _cn_py_code(text) if name.endswith(".py") else text
            for name, text in files.items()}
    columns = _cn_columns(files)
    extensions = {name.rsplit(".", 1)[1] for name in files if "." in name.rsplit("/", 1)[-1]}

    def resolve(cited: str, citer: str) -> list[str] | None:
        """The files a cited path can mean: None to skip it, none to fail it."""
        if "/" in cited:
            if cited in files:
                return [cited]
            return [] if cited.split("/")[0] in topdirs else None
        beside = f"{citer.rsplit('/', 1)[0]}/{cited}" if "/" in citer else cited
        return [beside] if beside in files else by_base.get(cited)

    def holds(name: str, targets: list[str], *, imported: bool = False) -> bool:
        if name not in defined_anywhere:
            # Nothing tracked defines it (an upstream class, a wire field), so there
            # is no definition to point at: it need only be used there, in a .py file
            # by its code, so a pointer in the file cannot vouch for itself.
            return any(re.search(rf"\b{re.escape(name)}\b", code[t])
                       for t in targets)
        return any(name in defs.get(t, ()) or (imported and name in imports.get(t, ()))
                   for t in targets)

    failures: list[str] = []
    checked = {"name in file": 0, "file name": 0, "mod.attr": 0}
    for citer, text in files.items():
        directory = citer.rsplit("/", 1)[0] + "/" if "/" in citer else ""
        for first, part, prose in _cn_prose(citer, text):
            flat, starts = _cn_flat(part)
            source_lines = part.split("\n")

            def index(offset: int, starts: list[int] = starts) -> int:
                return bisect.bisect_right(starts, offset) - 1

            def line(offset: int, first: int = first) -> int:
                return first + index(offset)

            for form, pattern in (("name in file", _CN_NAME_IN_FILE),
                                  ("file name", _CN_FILE_NAME)):
                for m in pattern.finditer(flat):
                    name, cited = m.group("quoted") or m.group("bare"), m.group("file")
                    if m.group("bare") and not _cn_code_shaped(name):
                        continue
                    if (form == "file name" and m.group("bare") and not prose
                            and index(m.start("bare")) != index(m.end("file"))
                            and not all(_CN_COMMENT_LINE.match(source_lines[index(at)])
                                        for at in (m.end("file"), m.start("bare")))):
                        # Program text, where the next line is the next statement (a
                        # Makefile's `SCC_VERSION :=`, a shell command, a JS call) or
                        # a comment on it: read across only from comment to comment.
                        continue
                    targets = resolve(cited, citer)
                    if targets is None:
                        continue
                    checked[form] += 1
                    if not targets:
                        failures.append(f"{citer}:{line(m.start())} places `{name}` in "
                                        f"{cited}, which is not tracked")
                    elif not holds(name, targets):
                        failures.append(f"{citer}:{line(m.start())} places `{name}` in "
                                        f"{cited}, which does not define it")
            for m in _CN_MOD_ATTR.finditer(flat):
                mod, attr = m.group("mod", "attr")
                if attr in extensions or not any(
                        f"{directory}{mod}.{ext}" in files for ext in ("py", "js")):
                    continue
                checked["mod.attr"] += 1
                if attr in columns.get(mod, ()):
                    continue
                if not holds(attr, by_base.get(f"{mod}.py", []) + by_base.get(f"{mod}.js", []),
                             imported=True):
                    failures.append(f"{citer}:{line(m.start())} cites `{mod}.{attr}`, which "
                                    f"no {mod}.py or {mod}.js defines")
    return failures, checked


class CodeNameCitationTests(_NeedsGit):
    """A code name the docs or a comment place in a file is defined there.

    Three forms, read in every tracked text file, flattened as ``SectionCitationTests``
    does so a citation wrapped across lines rejoins:

    1. "name in file": `_egress_row` in control-plane/ingest.py. The name is
       backticked, or bare and code-shaped (an underscore or an internal capital).
    2. "file name", the reverse: `ingest.py`'s `_drain`, or addon.py `_authorize`.
       A bare name on the line after the file is read only where the break is prose:
       a .md or .html file, a .py comment or docstring, or a comment whose file
       line and name line both open with its marker. In other program text the next
       line is the next statement, or a comment on it: a Makefile's next variable, a
       shell command, a JS call.
    3. A backticked ``mod.attr``, checked only where mod.py or mod.js sits beside the
       citing file, and never when attr is a tracked file's extension (``app.py``).

    Each went stale unnoticed while code moved between modules: a constant renamed in
    audit.py, an ingest function split in two, a dozen names moved out of the approval
    page's app.js. Defined means declared: in Python a def or a class, or a name bound
    outside any function (a function's locals are not the file's), and in JS a
    function, class, const, let or var, a destructured binding, a method or an
    object-literal function. An import is not one, since a name
    moved out and imported back is the drift this exists for. The one place an import
    counts is form 3 in Python, because ``mod.attr`` resolves an imported name too.

    In a .py file only its comments and docstrings are read: its other strings are
    program text, as a test's assertion message saying what a module uses a name for.
    A JS file is read whole, since separating its strings needs a tokenizer.

    The file: a path with a slash is from the root, and fails untracked under a tracked
    top-level directory (``DocPathReferenceTests``' rule) and is skipped elsewhere, as
    an upstream ``mitmproxy/tls.py``. A bare basename means the file beside the citer,
    else every tracked file of that name, else nothing tracked, and is skipped. For form
    3, every tracked mod.py and mod.js. A wider set can only let a citation pass.

    Two exemptions, each from a false alarm a first run met:

    - A name no tracked .py or .js defines, such as `RotatingFileHandler` in addon.py or
      a wire field, has no definition to point at, so it need only occur in the file as
      a word: in a .py file, in its code, so a pointer in the cited file does not vouch
      for itself. A name absent from the file still fails.
    - In form 3, a table's column: ``audit.repo`` names a column, not an attribute of
      audit.py. Columns are read from CREATE TABLE, ADD COLUMN and both sides of RENAME
      COLUMN in .py files outside tests/. An attr that is no column is still checked
      against the module. store.py's ADD COLUMNs built in an f-string are invisible to
      this, which is harmless while its CREATE TABLE lists every column.

    Accepted false passes: a renamed or dropped column's old name, kept by its RENAME,
    passes as a column; a bare basename passes when any tracked file of that name
    defines the name, and one whose file was renamed away reads as an upstream file and
    is skipped; a list before "in file" checks only its last name; a plain lowercase
    bare name (diff in app.js) is not read, since catching it would read English; a
    destructured key counts as declared beside its binding. A JS file's declarations
    are read by pattern over the whole file, its comments and strings included, so a
    commented-out declaration counts, and a name defined nowhere passes by a mention
    in a comment of the file cited: separating them needs a tokenizer, as for strings.
    A pointer wrapped inside a `/* ... */` block whose lines carry no leading `*` is not
    read, since outside prose a name is read across a break only from comment line to
    comment line. The defined-nowhere exemption searches a .py target's code with its
    strings in it, so a log message or an f-string naming a gone name lets it pass:
    the strings stay because wire fields live in them.

    Not ``CitedArtifactTests``' rejected "every backticked identifier": a name placed in
    a file has one place to look, so there is no allowlist to grow. A failure that is a
    pointer is retargeted at what the code calls the name now. One that describes usage
    ("X in file.js" for a name defined elsewhere) is a defect of this guard, to fix
    here, never a rewording to appease it.
    """

    def test_every_code_name_cited_with_a_file_is_defined_there(self):
        failures, checked = _code_name_failures()
        self.assertEqual(failures, [])
        for form, count in checked.items():
            self.assertGreater(count, 0, f"no {form!r} citation found: the reader or "
                                         f"the docs changed shape, and this checks nothing")

    @staticmethod
    def _run(files: dict[str, str], missing: str = "") -> tuple[list[str], dict[str, int]]:
        """``_code_name_failures`` over a temp git repo holding ``files``, with
        ``missing`` tracked but gone from disk."""
        with _planted_repo(files) as root:
            if missing:
                (root / missing).unlink()
            return _code_name_failures(root)

    def _fails(self, files: dict[str, str], *expected: str) -> None:
        self.assertEqual(self._run(files)[0], list(expected))

    def _passes(self, files: dict[str, str], form: str) -> None:
        failures, checked = self._run(files)
        self.assertEqual(failures, [])
        self.assertEqual(checked[form], 1, checked)

    def _skips(self, files: dict[str, str], missing: str = "") -> None:
        self.assertEqual(self._run(files, missing), ([], dict.fromkeys(
            ("name in file", "file name", "mod.attr"), 0)))

    # The JS file most cases cite, and another module that defines what it lacks.
    APP: ClassVar[dict[str, str]] = {
        "ui/app.js": "export function start() {}\n",
        "ui/other.js": "export function moved() {}\nexport const SOME_LIMIT = 3;\n"}

    # -- form 1 -----------------------------------------------------------------------

    def test_a_name_not_declared_in_the_file_named_fails(self):
        self._fails({**self.APP, "ui/DESIGN.md": "See `moved` in app.js.\n"},
                    "ui/DESIGN.md:1 places `moved` in app.js, which does not define it")
        self._passes({**self.APP, "ui/DESIGN.md": "See `start()` in app.js.\n"},
                     "name in file")
        self._fails({**self.APP, "ui/DESIGN.md": "See `moved` in `app.js`.\n"},
                    "ui/DESIGN.md:1 places `moved` in app.js, which does not define it")
        self._fails({**self.APP, "ui/DESIGN.md": "See someName() in app.js.\n"},
                    "ui/DESIGN.md:1 places `someName` in app.js, which does not define it")

    def test_a_js_name_moved_out_and_imported_back_fails(self):
        self._fails({**self.APP, "ui/app.js": 'import { moved } from "./other.js";\nmoved();\n',
                     "ui/DESIGN.md": "`moved` in app.js\n"},
                    "ui/DESIGN.md:1 places `moved` in app.js, which does not define it")

    def test_a_python_name_moved_out_and_imported_back_fails(self):
        self._fails({"cp/other.py": "def moved():\n    pass\n",
                     "cp/app.py": "from other import moved\nmoved()\n",
                     "cp/DESIGN.md": "`moved` in app.py\n"},
                    "cp/DESIGN.md:1 places `moved` in app.py, which does not define it")

    def test_bare_code_shaped_names_in_an_html_comment_are_read(self):
        page = "<!-- the window is SOME_LIMIT in app.js,\n     and moved in app.js too -->\n"
        self._fails({**self.APP, "ui/index.html": page},
                    "ui/index.html:1 places `SOME_LIMIT` in app.js, which does not define it")
        self._fails({**self.APP, "ui/index.html": "<!-- pendingThing in app.js -->\n",
                     "ui/x.js": "let pendingThing;\n"},
                    "ui/index.html:1 places `pendingThing` in app.js, which does not define it")

    def test_a_python_comment_wrapped_across_lines_rejoins(self):
        self._fails({**self.APP, "ui/tool.py": "x = 1\n# the limit, `SOME_LIMIT`\n# in app.js\n"},
                    "ui/tool.py:2 places `SOME_LIMIT` in app.js, which does not define it")

    def test_a_citation_wraps_past_each_comment_marker(self):
        for name, source in (("ui/tool.py", "x = 1\n#: `SOME_LIMIT`\n#: in app.js\n"),
                             ("ui/tool.js", "// `SOME_LIMIT`\n// in app.js\n"),
                             ("ui/tool.js", "/* `SOME_LIMIT`\n * in app.js */\n"),
                             ("ui/tool.sql", "-- `SOME_LIMIT`\n-- in app.js\n")):
            with self.subTest(source=source):
                line = 2 if source.startswith("x") else 1
                self._fails({**self.APP, name: source},
                            f"{name}:{line} places `SOME_LIMIT` in app.js, which does not "
                            f"define it")

    def test_comments_apart_do_not_rejoin(self):
        self._skips({**self.APP, "ui/tool.py": "# the limit, `SOME_LIMIT`\nx = 1\n# in app.js\n"})

    def test_double_backticks_in_a_docstring_are_read(self):
        self._fails({**self.APP, "ui/audit.py": "KINDS = ()\n",
                     "ui/tool.py": '"""``SOME_LIMIT`` in ``app.js``, and ``audit.GONE``."""\n'},
                    "ui/tool.py:1 places `SOME_LIMIT` in app.js, which does not define it",
                    "ui/tool.py:1 cites `audit.GONE`, which no audit.py or audit.js defines")

    def test_each_kind_of_docstring_is_read(self):
        source = ('"""`SOME_LIMIT` in app.js"""\n'
                  'class A:\n    """`SOME_LIMIT` in app.js"""\n'
                  'def f():\n    """`SOME_LIMIT` in app.js"""\n'
                  'async def g():\n    """`SOME_LIMIT` in app.js"""\n')
        self._fails({**self.APP, "ui/tool.py": source}, *(
            f"ui/tool.py:{n} places `SOME_LIMIT` in app.js, which does not define it"
            for n in (1, 3, 5, 7)))

    def test_a_python_string_that_is_no_docstring_is_not_read(self):
        self._skips({**self.APP, "ui/tool.py": 'x = 1\nMSG = "`moved` in app.js paces it"\n'})

    def test_a_python_file_that_does_not_parse_is_read_whole(self):
        self._fails({**self.APP, "ui/tool.py": 'x = (\nMSG = "`moved` in app.js"\n'},
                    "ui/tool.py:2 places `moved` in app.js, which does not define it")

    def test_a_stale_root_path_fails(self):
        self._fails({**self.APP, "DESIGN.md": "`moved` in ui/app.js\n"},
                    "DESIGN.md:1 places `moved` in ui/app.js, which does not define it")

    def test_an_untracked_path_under_a_tracked_directory_fails(self):
        self._fails({**self.APP, "DESIGN.md": "`moved` in ui/gone.js\n"},
                    "DESIGN.md:1 places `moved` in ui/gone.js, which is not tracked")

    def test_an_untracked_path_under_no_tracked_directory_is_skipped(self):
        self._skips({**self.APP, "DESIGN.md": "`moved` in mitmproxy/tls.py\n"})

    def test_a_basename_no_tracked_file_has_is_skipped(self):
        self._skips({**self.APP, "DESIGN.md": "`moved` in tls.py\n"})

    def test_a_basename_resolving_to_two_files_defining_it_in_neither_fails(self):
        self._fails({"a/util.js": "let one;\n", "b/util.js": "let two;\n",
                     "c/x.js": "let moved;\n", "DESIGN.md": "`moved` in util.js\n"},
                    "DESIGN.md:1 places `moved` in util.js, which does not define it")
        self._passes({"a/util.js": "let one;\n", "b/util.js": "let moved;\n",
                      "DESIGN.md": "`moved` in util.js\n"}, "name in file")

    def test_a_basename_beside_a_citer_at_the_root_is_the_one_meant(self):
        self._fails({**self.APP, "app.js": "let other;\n", "DESIGN.md": "`start` in app.js\n"},
                    "DESIGN.md:1 places `start` in app.js, which does not define it")

    def test_a_tracked_file_gone_from_disk_is_passed_over(self):
        self._skips({**self.APP, "ui/DESIGN.md": "`moved` in app.js\n"}, missing="ui/DESIGN.md")

    def test_a_basename_beside_the_citer_is_the_one_meant(self):
        self._fails({**self.APP, "lib/app.js": "function moved() {}\n",
                     "ui/DESIGN.md": "`moved` in app.js\n"},
                    "ui/DESIGN.md:1 places `moved` in app.js, which does not define it")

    def test_a_name_defined_nowhere_need_only_be_used_in_the_file(self):
        self._passes({**self.APP, "ui/app.js": "new RotatingThing();\n",
                      "ui/DESIGN.md": "`RotatingThing` in app.js\n"}, "name in file")
        # A JS file is read as it is, even one that parses as Python too, where its
        # opening string would be a docstring.
        self._passes({**self.APP, "ui/app.js": '"RotatingThing";\n',
                      "ui/DESIGN.md": "`RotatingThing` in app.js\n"}, "name in file")
        for source in ("start();\n", "new RotatingThingy();\n"):
            with self.subTest(source=source):
                self._fails({**self.APP, "ui/app.js": source,
                             "ui/DESIGN.md": "`RotatingThing` in app.js\n"},
                            "ui/DESIGN.md:1 places `RotatingThing` in app.js, which does not "
                            "define it")

    def test_what_is_no_citation_is_not_read(self):
        for prose in ("see the plain word in app.js", "obj.someName in app.js",
                      "ui/someName in app.js", "x-someName in app.js",
                      "`x.someName` in app.js", "`moved` in app.json",
                      "`moved` in app.js.map", "`moved` in app.js/x", "`moved` in app.js-old",
                      "app.js and more", "app.js plainword", "app.js someObj.someName"):
            with self.subTest(prose=prose):
                self._skips({**self.APP, "ui/DESIGN.md": prose + "\n"})

    # -- each declaration kind ---------------------------------------------------------

    def test_each_js_declaration_kind_counts(self):
        for name, source in (
                ("moved", "function moved() {}"),
                ("moved", "async function* moved() {}"),
                ("Moved", "class Moved {}"),
                ("moved", "const moved = 1;"),
                ("moved", "let moved;"),
                ("moved", "var moved;"),
                ("moved", "const { a, moved } = x;"),
                ("moved", "let [a, moved] = x;"),
                ("moved", "class A {\n  moved(a, b) {\n  }\n}"),
                ("moved", "class A {\n  static async moved() {}\n}"),
                ("moved", "const o = { moved: function () {} };"),
                ("moved", "const o = { moved: async (a) => a };"),
                ("moved", "const o = { moved: a => a };")):
            with self.subTest(source=source):
                # Defined elsewhere in Python, so a JS kind dropped is not then excused
                # as a name nothing defines.
                self._passes({"ui/app.js": source + "\n", "ui/other.py": f"def {name}(): pass\n",
                              "ui/DESIGN.md": f"`{name}` in app.js\n"}, "name in file")

    def test_each_python_binding_kind_counts(self):
        for source in ("def moved(): pass", "async def moved(): pass", "class moved: pass",
                       "def f():\n    def moved(): pass", "moved = 1", "class A:\n    moved = 1",
                       "if x:\n    moved = 1", "for moved in (): pass",
                       "with x as moved: pass"):
            with self.subTest(source=source):
                self._passes({"cp/app.py": source + "\n", "cp/other.js": "let moved;\n",
                              "cp/DESIGN.md": "`moved` in app.py\n"}, "name in file")

    def test_a_function_local_is_not_the_files(self):
        for source in ("def f():\n    moved = 1\n    return moved",
                       "async def f():\n    for moved in x: pass"):
            with self.subTest(source=source):
                self._fails({"cp/app.py": source + "\n", "cp/other.js": "let moved;\n",
                             "cp/DESIGN.md": "`moved` in app.py\n"},
                            "cp/DESIGN.md:1 places `moved` in app.py, which does not define it")

    def test_a_pointer_in_the_cited_file_does_not_vouch_for_itself(self):
        for source in ('"""Rotation: `_drain_gone` in ingest.py."""\nx = 1\n',
                       "x = 1\n# Rotation: `_drain_gone` in ingest.py.\n"):
            with self.subTest(source=source):
                line = 1 if source.startswith('"') else 2
                self._fails({"cp/ingest.py": source},
                            f"cp/ingest.py:{line} places `_drain_gone` in ingest.py, which does "
                            f"not define it")
        # A string that is no docstring is code, such as a wire field's name.
        self._passes({"cp/ingest.py": '"""`_drain_gone` in ingest.py."""\nK = "_drain_gone"\n'},
                     "name in file")
        self._passes({"cp/broken.py": "x = (\n_drain_gone\n",
                      "cp/DESIGN.md": "`_drain_gone` in broken.py\n"}, "name in file")

    # -- form 2 -----------------------------------------------------------------------

    def test_a_file_then_a_name_is_read(self):
        self._fails({**self.APP, "ui/DESIGN.md": "app.js SOME_LIMIT, then\n"},
                    "ui/DESIGN.md:1 places `SOME_LIMIT` in app.js, which does not define it")
        self._passes({**self.APP, "ui/DESIGN.md": "`app.js` `start` runs\n"}, "file name")

    def test_a_possessive_is_read_even_wrapped(self):
        self._fails({**self.APP, "ui/DESIGN.md": "as `app.js`'s\n`moved` does\n"},
                    "ui/DESIGN.md:1 places `moved` in app.js, which does not define it")
        self._fails({**self.APP, "ui/DESIGN.md": "as app.js's\nmoved_thing does\n"},
                    "ui/DESIGN.md:1 places `moved_thing` in app.js, which does not define it")

    def test_a_name_wrapped_after_a_file_in_prose_is_read(self):
        for name, source in (("ui/DESIGN.md", "see app.js\nSOME_LIMIT for it\n"),
                             ("ui/index.html", "<!-- (see app.js\n     SOME_LIMIT), so -->\n"),
                             ("ui/tool.py", '"""see app.js\nSOME_LIMIT for it"""\n'),
                             ("ui/tool.js", "// see app.js\n// SOME_LIMIT for it\n"),
                             ("ui/run.sh", "# see app.js\n# SOME_LIMIT for it\n"),
                             ("ui/tool.js", "/* see app.js\n * SOME_LIMIT for it */\n"),
                             ("ui/tool.sql", "-- see app.js\n-- SOME_LIMIT for it\n"),
                             ("ui/tool.js", "run app.js\n`SOME_LIMIT` next\n"),
                             ("ui/run.sh", "check SOME_LIMIT\nin app.js\n"),
                             ("ui/run.sh", "see app.js SOME_LIMIT\n")):
            with self.subTest(source=source):
                self._fails({**self.APP, name: source},
                            f"{name}:1 places `SOME_LIMIT` in app.js, which does not define it")

    def test_a_bare_name_after_a_line_break_in_program_text_is_no_citation(self):
        scripts = {"svc/server.py": "x = 1\n", "scripts/check.py": "x = 1\n",
                   "audit_prune.py": "x = 1\n", "control-plane/audit_prune.py": "x = 1\n"}
        for name, source in (
                ("docker-compose.yml", "    command: python3 svc/server.py\n    env_file: .env\n"),
                ("run.sh", "python3 scripts/check.py\nlog_result done\n"),
                ("ui/boot.js", "// loaded after ui/app.js\nrenderAll();\n"),
                ("Makefile", "REPORT ?= python3 ui/app.js\nSOME_LIMIT := 1\n"),
                # Code, then a comment on it: not one comment wrapped.
                ("Makefile", "\tpython3 audit_prune.py\n\n# AUDIT_RETENTION_DAYS defaults to 90.\n"),
                ("docker-compose.yml", "    command: python3 control-plane/audit_prune.py\n"
                                       "    # AUDIT_DB_PATH comes from env_file\n"),
                ("ui/broken.py", "x = (\nP = ui/app.js\nSOME_LIMIT = 1\n")):
            with self.subTest(source=source):
                self._skips({**self.APP, **scripts, name: source})

    # -- form 3 -----------------------------------------------------------------------

    def test_a_stale_mod_attr_beside_the_module_fails(self):
        self._fails({"cp/audit.py": "KINDS = ()\n", "cp/x.py": "GONE = 1\n",
                     "cp/DESIGN.md": "intro\n\n`audit.GONE` gains\n"},
                    "cp/DESIGN.md:3 cites `audit.GONE`, which no audit.py or audit.js defines")
        self._passes({"cp/audit.py": "KINDS = ()\n", "cp/DESIGN.md": "`audit.KINDS`\n"},
                     "mod.attr")
        self._passes({"cp/audit.py": "def kinds(): pass\n", "cp/DESIGN.md": "`audit.kinds()`\n"},
                     "mod.attr")
        self._passes({"ui/audit.js": "export const KINDS = [];\n",
                      "ui/DESIGN.md": "`audit.KINDS`\n"}, "mod.attr")

    def test_a_python_mod_attr_may_name_an_import(self):
        self._passes({"cp/audit.py": "from other import KINDS\n", "cp/other.py": "KINDS = ()\n",
                      "cp/DESIGN.md": "`audit.KINDS`\n"}, "mod.attr")

    def test_a_mod_attr_with_no_module_beside_the_citer_is_skipped(self):
        self._skips({"cp/audit.py": "KINDS = ()\n", "ui/DESIGN.md": "`audit.GONE`\n"})

    def test_a_mod_attr_inside_a_longer_code_span_is_not_read(self):
        self._skips({"cp/audit.py": "KINDS = ()\n", "cp/DESIGN.md": "`x = audit.GONE`\n"})

    def test_a_file_name_is_no_mod_attr(self):
        self._skips({"cp/audit.py": "KINDS = ()\n", "cp/DESIGN.md": "`audit.py`\n"})

    SCHEMA: ClassVar[str] = (
        'SQL = """CREATE TABLE IF NOT EXISTS audit (\n'
        '    -- the row, one per decision\n'
        '    id INTEGER PRIMARY KEY,\n    kind TEXT\n);"""\n'
        'A = "ALTER TABLE audit ADD COLUMN repo TEXT"\n'
        'R = "ALTER TABLE audit RENAME COLUMN decision TO verdict"\n'
        'N = "CREATE TABLE notes (body TEXT)"\n')

    def test_a_table_column_passes_as_mod_attr(self):
        for column in ("id", "kind", "repo", "decision", "verdict"):
            with self.subTest(column=column):
                self._passes({"cp/store.py": self.SCHEMA, "cp/audit.py": "KINDS = ()\n",
                              "cp/DESIGN.md": f"`audit.{column}`\n"}, "mod.attr")
        self._passes({"cp/store.py": self.SCHEMA, "cp/notes.py": "X = 1\n",
                      "cp/DESIGN.md": "`notes.body`\n"}, "mod.attr")

    def test_an_attr_that_is_no_column_is_checked_against_the_module(self):
        self._fails({"cp/store.py": self.SCHEMA, "cp/audit.py": "KINDS = ()\n",
                     "cp/DESIGN.md": "`audit.notacolumn`\n"},
                    "cp/DESIGN.md:1 cites `audit.notacolumn`, which no audit.py or audit.js "
                    "defines")

    def test_a_table_under_tests_is_not_the_schema(self):
        self._fails({"tests/fixture.py": self.SCHEMA.replace("kind TEXT", "scratch TEXT"),
                     "cp/store.py": self.SCHEMA, "cp/audit.py": "KINDS = ()\n",
                     "cp/DESIGN.md": "`audit.scratch`\n"},
                    "cp/DESIGN.md:1 cites `audit.scratch`, which no audit.py or audit.js defines")

    def test_a_table_outside_a_py_file_is_not_the_schema(self):
        self._fails({"cp/store.py": self.SCHEMA, "cp/audit.py": "KINDS = ()\n",
                     "cp/DESIGN.md": "`audit.scratch`: CREATE TABLE audit (scratch TEXT)\n"},
                    "cp/DESIGN.md:1 cites `audit.scratch`, which no audit.py or audit.js defines")


if __name__ == "__main__":
    unittest.main()
