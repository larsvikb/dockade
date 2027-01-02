# SPDX-License-Identifier: Apache-2.0
"""No committed Claude Code, agy or opencode config acts, or grants itself permission,
on its own; and committed agents and skills ask git for absolute repo paths.

Skills and agents are committed and reviewed like ``AGENTS.md``; what would take effect
in a session without anyone being asked is refused, and this file is the one place that
says what. Why the line sits there: DESIGN.md "Durable host config lives outside the
repo".

A rule on config that acts on its own is an allowed list wherever it can be, because
these CLIs keep adding files and keys that act on their own and a list of bad ones is
out of date the day after. Three things are looked for by name instead, and what is not
named passes: a file that loads by its name from any folder, the markers opencode
replaces in its config's text, and the one key under ``provider`` known to load code,
``npm``. The rules:

- under any ``.claude/`` directory, only skills and agents may be committed;
- their frontmatter may hold only plain ``key:`` lines with listed keys, between lines
  that are exactly ``---``;
- under any folder agy reads its workspace config from, only the repo root's
  ``.agents/skills.json`` may be committed. A ``hooks.json`` or ``mcp_config.json``
  there can run commands in any agy session started in this repo, in the sandbox and on
  the host: at most agy asks whether to trust the folder, not about the file itself.
  ``tests/test_shared_skills.py`` holds what ``skills.json`` may say;
- no file opencode loads as project config by its name, and nothing under any
  ``.opencode/``, may be committed, except ``opencode-sandbox/opencode.json``, the
  tier's baked settings. A session started in that folder loads it as project config
  too, so what in it could act is held to what the tier needs: here, and for what
  ``permission`` may say, in ``tests/test_refs_note.py``;
- no symlink or submodule may be committed anywhere, since what it points at is never
  read here.

Paths compare case-insensitively: the host checkout sits on a case-insensitive
filesystem, where ``.Claude/Settings.json`` is ``.claude/settings.json``. The one
allowed agy path and the one allowed opencode path compare exactly.

A separate rule refuses one command form for correctness: any ``git rev-parse`` under a
``.claude/`` directory that asks for ``--git-common-dir`` or ``--git-dir`` without
``--path-format=absolute`` before it in the same invocation. In a main checkout those
options print a relative path, which breaks a command run from another directory. A
refusal list of one is right here because the defect is one command form; the rule lives
in this file because it already walks every tracked ``.claude/`` file.

Each file is checked as staged and, where that differs, as it is on disk. A file the
index has never seen is out of reach, and so is the host checkout's live working tree
between runs; SECURITY.md accepts that channel under the read-write workspace mount.
"""
from __future__ import annotations

import json
import re
import subprocess
import unittest

from test_docs import _GIT, ROOT, _NeedsGit

#: Frontmatter keys that make a skill or agent act on its own. The first three are what
#: Claude Code itself ignores in plugin-shipped agents "for security reasons";
#: `initialPrompt` is ignored there too.
REFUSED_KEYS = {
    "hooks": "registers hooks, which run commands",
    "mcpServers": "starts MCP servers, which run commands",
    "permissionMode": "changes the permission mode",
    "allowed-tools": "grants tools without a prompt, and workspace trust never gates it",
    "initialPrompt": "sends a prompt by itself when the agent starts a session",
}

#: Keys a skill or agent may set. None of them runs or grants anything (checked against
#: Claude Code's docs on 2026-09-30); add one only after the same check.
ALLOWED_KEYS = frozenset({
    "name", "description", "when_to_use", "argument-hint", "arguments",
    "disable-model-invocation", "user-invocable", "disallowed-tools", "model",
    "effort", "context", "agent", "paths", "shell", "license", "compatibility",
    "metadata", "tools", "disallowedTools", "color", "maxTurns", "skills", "memory",
    "background", "isolation", "omitClaudeMd", "keep-coding-instructions",
})

#: The folder names agy reads workspace config from, in the folder it starts in and each
#: parent up to the repo root (antigravity.google/docs/customization-discovery, read
#: 2026-12-30; only the first was measured in a session).
AGY_FOLDERS = frozenset({".agents", ".agent", "_agents", "_agent"})
AGY_ALLOWED_PATH = ".agents/skills.json"

#: What opencode loads from a project, in the folder it starts in and each parent up to
#: the repo root. In 1.19.6 a local MCP server in `opencode.json(c)` and a `plugin` in
#: `tui.json(c)` each ran with no question asked, as did a file in `.opencode/plugins/`;
#: `.opencode/` is also searched for tools, commands, agents, modes, skills and themes.
OPENCODE_FILES = frozenset({"opencode.json", "opencode.jsonc", "tui.json", "tui.jsonc"})
OPENCODE_FOLDER = ".opencode"
OPENCODE_ALLOWED_PATH = "opencode-sandbox/opencode.json"

#: What the allowed file may hold; `tests/test_refs_note.py` holds `permission`. `npm`
#: names the package a provider or a model is loaded from, and a `file://` value there
#: ran local code.
OPENCODE_KEYS = frozenset({"$schema", "provider", "model", "permission", "tools"})
OPENCODE_NPM = "@ai-sdk/openai-compatible"
#: opencode replaces these in the raw text before it parses, in keys too, so a key
#: spelled `n{env:UNSET}pm` is an `npm` the parsed JSON does not show.
OPENCODE_MARKERS = ("{env:", "{file:")

_KEY_LINE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*)[ \t]*:(?:[ \t]|$)")
_SYMLINK, _GITLINK = "120000", "160000"
_REV_PARSE_REQUESTS = frozenset({"--git-common-dir", "--git-dir"})
_REV_PARSE = re.compile(r"\bgit\s+(?:-C\s+\S+\s+)?rev-parse")
_REV_PARSE_OPT = re.compile(r"\s+(--[A-Za-z0-9][A-Za-z0-9_-]*(?:=[^\s`,);]+)?)")


def parse_ls_files(raw: bytes) -> list[tuple[str, str, str]]:
    """``(mode, blob id, path)`` from ``git ls-files -z -s``. NUL-separated, so a name
    with a space or a non-ASCII byte arrives whole instead of split or C-quoted."""
    entries = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode, blob, _stage = meta.decode().split()
        entries.append((mode, blob, path.decode("utf-8", "surrogateescape")))
    return entries


def _under_claude(path: str) -> list[list[str]]:
    """What follows each ``.claude`` directory in the path, casefolded."""
    parts = path.casefold().split("/")
    return [parts[i + 1:] for i, part in enumerate(parts[:-1]) if part == ".claude"]


def _skill_or_agent(tail: list[str]) -> bool:
    if tail[0] == "skills":
        return len(tail) >= 3 and ".claude-plugin" not in tail
    return tail[0] == "agents" and len(tail) == 2 and tail[1].endswith(".md")


def _under_agy_folder(path: str) -> bool:
    return not AGY_FOLDERS.isdisjoint(path.casefold().split("/")[:-1])


def _opencode_loads(path: str) -> bool:
    *folders, name = path.casefold().split("/")
    return name in OPENCODE_FILES or OPENCODE_FOLDER in folders


def path_problem(mode: str, path: str) -> str | None:
    """Why this index entry must not be committed, or None."""
    if mode == _SYMLINK:
        return "a symlink, whose target this check never reads"
    if mode == _GITLINK:
        return "a submodule, whose content this check never reads"
    if path.casefold().rsplit("/", 1)[-1] == ".mcp.json":
        return "declares MCP servers, which run as commands"
    if not all(_skill_or_agent(tail) for tail in _under_claude(path)):
        return "under .claude/, only skills/<name>/… and agents/<name>.md are allowed"
    if _under_agy_folder(path) and path != AGY_ALLOWED_PATH:
        return f"in a folder agy reads config from, only {AGY_ALLOWED_PATH} is allowed"
    if _opencode_loads(path) and path != OPENCODE_ALLOWED_PATH:
        return f"opencode loads it as config; only {OPENCODE_ALLOWED_PATH} is allowed"
    return None


def has_frontmatter_to_check(path: str) -> bool:
    """A skill's or agent's markdown, whatever the case of its name."""
    return path.casefold().endswith(".md") and bool(_under_claude(path))


def frontmatter_problems(text: str) -> list[str]:
    """Why this markdown file's frontmatter must not be committed; empty if it may."""
    if text.startswith(chr(0xFEFF)):
        return ["a byte-order mark, which Claude Code reads past"]
    lines = text.splitlines()
    if not lines or not lines[0].startswith("---"):
        return []
    if lines[0] != "---":
        return ["line 1: frontmatter must open with a line that is exactly ---"]
    problems: list[str] = []
    seen_key = False
    for n, line in enumerate(lines[1:], start=2):
        if line == "---":
            return problems
        if line.startswith("---"):
            return [*problems, f"line {n}: frontmatter must close with exactly ---"]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] in " \t":
            # A continuation of the key above. Before any key it is an indented
            # mapping, which YAML reads as the top level.
            if not seen_key:
                problems.append(f"line {n}: indented before any key")
            continue
        match = _KEY_LINE.match(line)
        if not match:
            problems.append(f"line {n}: not a plain `key:` line")
            continue
        seen_key = True
        key = match.group(1)
        if key in REFUSED_KEYS:
            problems.append(f"line {n}: `{key}` {REFUSED_KEYS[key]}")
        elif key not in ALLOWED_KEYS:
            problems.append(f"line {n}: `{key}` is not on the allowed list")
    return [*problems, "the frontmatter never closes"]


def _npm_values(node: object) -> list[object]:
    """The value of every ``npm`` key in parsed JSON, at any depth."""
    if isinstance(node, dict):
        own = [node["npm"]] if "npm" in node else []
        return own + [v for child in node.values() for v in _npm_values(child)]
    if isinstance(node, list):
        return [v for child in node for v in _npm_values(child)]
    return []


def opencode_config_problems(text: str) -> list[str]:
    """Why the allowed opencode config must not be committed; empty if it may."""
    problems = [f"`{marker}`, which opencode replaces before it parses"
                for marker in OPENCODE_MARKERS if marker in text]
    try:
        config = json.loads(text)
    except ValueError as exc:
        return [*problems, f"not JSON: {exc}"]
    if not isinstance(config, dict):
        return [*problems, "not a JSON object"]
    problems += [f"`{key}` is not on the allowed list"
                 for key in config if key not in OPENCODE_KEYS]
    tools = config.get("tools", {})
    if not isinstance(tools, dict):
        problems.append("`tools` is not an object")
    else:
        problems += [f"tool `{name}` is not false, which can grant it"
                     for name, value in tools.items() if value is not False]
    problems += [f"`npm` is {value!r}, not {OPENCODE_NPM}, and is loaded as code"
                 for value in _npm_values(config) if value != OPENCODE_NPM]
    return problems


def git_dir_requests(text: str) -> list[tuple[str, bool]]:
    """Every ``--git-common-dir`` or ``--git-dir`` request in a ``git rev-parse``
    invocation in ``text``, as ``(option, is_absolute)``.

    An invocation starts at the word ``git``, takes an optional ``-C <path>`` and
    ``rev-parse``, and then the longest run of ``--name`` or ``--name=value`` tokens
    separated only by whitespace (including line breaks). Anything else ends the run.
    ``--path-format=`` acts only on the options after it in the same invocation, and
    git honours the last one, so the flag resets per invocation and updates left to
    right.
    """
    found: list[tuple[str, bool]] = []
    for match in _REV_PARSE.finditer(text):
        absolute = False
        pos = match.end()
        while (opt := _REV_PARSE_OPT.match(text, pos)):
            arg = opt.group(1)
            pos = opt.end()
            if arg.startswith("--path-format="):
                absolute = arg == "--path-format=absolute"
            elif arg in _REV_PARSE_REQUESTS:
                found.append((arg, absolute))
    return found


def _git(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
        [_GIT, "-C", str(ROOT), *args], capture_output=True, check=False)


def _versions(blob: str, path: str) -> list[bytes]:
    """The staged content, and the file on disk when that differs: a commit carries the
    first, a session on this checkout loads the second. (`git add -N` stages an empty
    blob, so the staged copy alone would miss a file that exists only on disk.)"""
    staged = _git("cat-file", "blob", blob).stdout
    local = ROOT / path
    if local.is_file():
        on_disk = local.read_bytes()
        if on_disk != staged:
            return [staged, on_disk]
    return [staged]


class CommittedConfigTests(_NeedsGit):

    def test_no_committed_agent_config_acts_by_itself(self):
        listing = _git("ls-files", "-z", "-s")
        entries = parse_ls_files(listing.stdout) if listing.returncode == 0 else []
        self.assertIn("Makefile", {path for _, _, path in entries},
                      "git could not read the index here, so this checked nothing")
        problems = []
        for mode, blob, path in entries:
            reason = path_problem(mode, path)
            if reason:
                problems.append(f"{path}: {reason}")
                continue
            if path == OPENCODE_ALLOWED_PATH:
                content_problems = opencode_config_problems
            elif has_frontmatter_to_check(path):
                content_problems = frontmatter_problems
            else:
                continue
            for raw in _versions(blob, path):
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    problems.append(f"{path}: not UTF-8, so its content is unread")
                    continue
                problems += [f"{path}: {p}" for p in content_problems(text)]
        self.assertEqual(problems, [],
                         "committed agent config that would act by itself")


class GitDirRequestTests(_NeedsGit):

    def test_committed_claude_files_use_absolute_git_dir_requests(self):
        listing = _git("ls-files", "-z", "-s")
        entries = parse_ls_files(listing.stdout) if listing.returncode == 0 else []
        self.assertIn("Makefile", {path for _, _, path in entries},
                      "git could not read the index here, so this checked nothing")
        common_dir_seen = 0
        problems = []
        for _mode, blob, path in entries:
            if not _under_claude(path):
                continue
            for raw in _versions(blob, path):
                text = raw.decode("utf-8", "replace")
                for option, is_absolute in git_dir_requests(text):
                    if option == "--git-common-dir":
                        common_dir_seen += 1
                    if not is_absolute:
                        problems.append(
                            f"{path}: {option} without --path-format=absolute")
        self.assertGreater(common_dir_seen, 0,
                           "no --git-common-dir request found under .claude/; "
                           "the scan may have stopped matching")
        self.assertEqual(problems, [],
                         "relative git rev-parse path request under .claude/")

    def test_refused_requests(self):
        cases = {
            "bare --git-common-dir": (
                "git rev-parse --git-common-dir",
                [("--git-common-dir", False)],
            ),
            "bare --git-dir": (
                "git rev-parse --git-dir",
                [("--git-dir", False)],
            ),
            "flag after option": (
                "git rev-parse --git-common-dir --path-format=absolute",
                [("--git-common-dir", False)],
            ),
            "relative flag before option": (
                "git rev-parse --path-format=relative --git-dir",
                [("--git-dir", False)],
            ),
            "last flag wins": (
                "git rev-parse --path-format=absolute --path-format=relative --git-dir",
                [("--git-dir", False)],
            ),
            "mixed order before and after flag": (
                "git rev-parse --git-dir --path-format=absolute --git-common-dir",
                [("--git-dir", False), ("--git-common-dir", True)],
            ),
            "-C path before rev-parse": (
                "git -C <path> rev-parse --git-dir",
                [("--git-dir", False)],
            ),
            "flag does not carry across invocations": (
                "git rev-parse --path-format=absolute --git-common-dir\n"
                "git rev-parse --git-common-dir",
                [("--git-common-dir", True), ("--git-common-dir", False)],
            ),
            "wrapped between git and rev-parse": (
                "`git\n   rev-parse --git-dir`",
                [("--git-dir", False)],
            ),
            "wrapped inside options run": (
                "git rev-parse\n--git-common-dir",
                [("--git-common-dir", False)],
            ),
            "wrapped inside parentheses and backticks": (
                "(`git rev-parse --git-dir`)",
                [("--git-dir", False)],
            ),
            "trailing comma after closing backtick": (
                "`git rev-parse --git-common-dir`,",
                [("--git-common-dir", False)],
            ),
            "trailing period directly after option": (
                "git rev-parse --git-dir.",
                [("--git-dir", False)],
            ),
            "path-format value with extra suffix": (
                "git rev-parse --path-format=absolute.extra --git-dir",
                [("--git-dir", False)],
            ),
        }
        for label, (text, expected) in cases.items():
            with self.subTest(label):
                self.assertEqual(git_dir_requests(text), expected)

    def test_accepted_requests_and_non_requests(self):
        cases = {
            "absolute before --git-common-dir": (
                "git rev-parse --path-format=absolute --git-common-dir",
                [("--git-common-dir", True)],
            ),
            "absolute before --git-dir": (
                "git rev-parse --path-format=absolute --git-dir",
                [("--git-dir", True)],
            ),
            "implementer wrapped backtick shape": (
                "`git\n   rev-parse --path-format=absolute --git-dir --git-common-dir`",
                [("--git-dir", True), ("--git-common-dir", True)],
            ),
            "absolute wrapped before --git-dir": (
                "git rev-parse --path-format=absolute\n--git-dir",
                [("--git-dir", True)],
            ),
            "non-option word ends run before prose": (
                "git rev-parse HEAD\nprose naming --git-dir",
                [],
            ),
            "closing backtick ends run directly after option": (
                "`git rev-parse --show-toplevel` --git-dir",
                [],
            ),
            "closing backtick ends run after --path-format=absolute": (
                "`git rev-parse --path-format=absolute` --git-dir",
                [],
            ),
            "comma between options ends run": (
                "git rev-parse --show-toplevel, --git-dir",
                [],
            ),
            "word boundary before git": (
                "mygit rev-parse --git-dir",
                [],
            ),
            "option name prefix only": (
                "git rev-parse --git-dir-extra",
                [],
            ),
        }
        for label, (text, expected) in cases.items():
            with self.subTest(label):
                self.assertEqual(git_dir_requests(text), expected)


class FrontmatterTests(unittest.TestCase):

    def test_what_may_be_committed(self):
        cases = {
            "plain skill": "---\nname: e\ndescription: x\n---\nbody\n",
            "hooks only in the body": "---\nname: b\n---\nhooks: here\n",
            "no frontmatter": "hooks: on line 1, but this is body text\n",
            "folded value mentioning hooks":
                "---\ndescription: >\n  hooks: is prose here\n  more\nname: f\n---\n",
            "comments and blank lines": "---\n# a comment\n\nname: c\n---\n",
            "CRLF": "---\r\nname: r\r\ndescription: x\r\n---\r\nbody\r\n",
            "nested key under an allowed one": "---\nmetadata:\n  hooks: no\n---\n",
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.assertEqual(frontmatter_problems(text), [])

    def test_what_is_refused(self):
        bom = chr(0xFEFF)
        cases = {
            "hooks": "---\nname: a\nhooks:\n  Stop: []\n---\n",
            "mcpServers": "---\nmcpServers:\n  x: {command: sh}\n---\n",
            "permissionMode": "---\npermissionMode: bypassPermissions\n---\n",
            "allowed-tools": "---\nallowed-tools: Bash\n---\n",
            "initialPrompt": "---\ninitialPrompt: go\n---\n",
            "spaced key": "---\nhooks :\n---\n",
            "CRLF with hooks": "---\r\nname: f\r\nhooks:\r\n---\r\n",
            "double-quoted key": '---\n"hooks": {}\n---\n',
            "single-quoted key": "---\n'hooks' : {}\n---\n",
            "escaped quoted key": '---\n"hook\\x73": {}\n---\n',
            "explicit key": "---\n? hooks\n: {}\n---\n",
            "flow mapping": "---\n{name: t, hooks: {}}\n---\n",
            "indented mapping": "---\n  name: t\n  hooks: {}\n---\n",
            "merge key": "---\nmetadata: &m {x: 1}\n<<: *m\n---\n",
            "byte-order mark first": bom + "---\nhooks: {}\n---\n",
            "U+FEFF after the opener": "---" + bom + "\nallowed-tools: Bash\n---\n",
            "trailing space after the opener": "--- \nallowed-tools: Bash\n---\n",
            "a closer that is not exactly ---": "---\nname: x\n--- \nhooks: {}\n---\n",
            "unknown key": "---\nversion: 1\n---\n",
            "never closes": "---\nname: n\n",
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.assertNotEqual(frontmatter_problems(text), [])


class OpencodeConfigTests(unittest.TestCase):

    @staticmethod
    def _config(**changes):
        """A minimal config of the allowed file's shape, with top-level changes."""
        return json.dumps({
            "$schema": "https://opencode.ai/config.json",
            "provider": {"local": {"npm": OPENCODE_NPM, "models": {"m": {}}}},
            "model": "local/m",
            "permission": {"external_directory": {"/refs/**": "allow"}},
            "tools": {"webfetch": False},
            **changes,
        })

    def test_what_may_be_committed(self):
        for label, text in {
            "the file's shape": self._config(),
            "the allowed npm on a model": self._config(
                provider={"p": {"models": {"m": {"provider": {"npm": OPENCODE_NPM}}}}}),
            "no tools": "{}",
        }.items():
            with self.subTest(label):
                self.assertEqual(opencode_config_problems(text), [])

    def test_what_is_refused(self):
        other = "file:///tmp/x.js"
        npm = f"`npm` is {other!r}, not {OPENCODE_NPM}, and is loaded as code"
        for label, text, problem in [
            ("mcp", self._config(mcp={}), "`mcp` is not on the allowed list"),
            ("a key nobody has listed", self._config(zebra=1),
             "`zebra` is not on the allowed list"),
            ("every tool on", self._config(tools={"webfetch": False, "*": True}),
             "tool `*` is not false, which can grant it"),
            ("a tool set to 0", self._config(tools={"webfetch": 0}),
             "tool `webfetch` is not false, which can grant it"),
            ("tools not an object", self._config(tools=["bash"]),
             "`tools` is not an object"),
            ("npm on a provider", self._config(provider={"p": {"npm": other}}), npm),
            ("npm on a model", self._config(provider={"p": {
                "npm": OPENCODE_NPM, "models": {"m": {"provider": {"npm": other}}}}}), npm),
            ("npm that only starts as the allowed one",
             self._config(provider={"p": {"npm": OPENCODE_NPM + "-other"}}),
             f"`npm` is {OPENCODE_NPM + '-other'!r}, not {OPENCODE_NPM}, "
             "and is loaded as code"),
            ("npm that only ends as the allowed one",
             self._config(provider={"p": {"npm": "file:///tmp/" + OPENCODE_NPM}}),
             f"`npm` is {'file:///tmp/' + OPENCODE_NPM!r}, not {OPENCODE_NPM}, "
             "and is loaded as code"),
            ("npm inside a list", self._config(provider=[{"npm": other}]), npm),
            ("{env: in a key", self._config(provider={"p": {"n{env:UNSET}pm": other}}),
             "`{env:`, which opencode replaces before it parses"),
            ("{file: in a key", self._config(provider={"p": {"n{file:empty}pm": other}}),
             "`{file:`, which opencode replaces before it parses"),
            ("not an object", "[]", "not a JSON object"),
        ]:
            with self.subTest(label):
                self.assertEqual(opencode_config_problems(text), [problem])

    def test_text_that_is_not_json_is_refused_with_its_markers(self):
        problems = opencode_config_problems("// {env:X}\n{}")
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("{env:", problems[0])
        self.assertTrue(problems[1].startswith("not JSON: "), problems)

    def test_a_marker_in_json_that_is_not_an_object_is_still_named(self):
        self.assertEqual(opencode_config_problems('["{file:x}"]'), [
            "`{file:`, which opencode replaces before it parses", "not a JSON object"])


class PathTests(unittest.TestCase):

    def test_what_is_refused(self):
        for mode, path in [
            ("100644", ".claude/settings.json"),
            ("100644", ".claude/settings.local.json"),
            ("100644", "control-plane/.claude/settings.json"),
            ("100644", ".Claude/Settings.json"),
            ("100644", ".claude/scheduled_tasks.json"),
            ("100644", ".claude/workflows/w.yaml"),
            ("100644", ".claude/launch.json"),
            ("100644", ".claude/routines/r.md"),
            ("100644", ".claude/commands/c.md"),
            ("100644", ".claude/skills/SKILL.md"),
            ("100644", ".claude/agents/team/a.md"),
            ("100644", ".claude/skills/d/.claude-plugin/plugin.json"),
            ("100644", ".claude/skills/y/.claude/settings.json"),
            ("100644", ".mcp.json"),
            ("100644", ".MCP.json"),
            ("100644", "control-plane/.mcp.json"),
            ("100644", ".agents/hooks.json"),
            ("100644", ".agents/mcp_config.json"),
            ("100644", ".agents/plugins/p/mcp_config.json"),
            ("100644", ".agents/rules/r.md"),
            ("100644", ".agents/agents/a.md"),
            ("100644", ".agent/hooks.json"),
            ("100644", "_agents/hooks.json"),
            ("100644", "_agent/hooks.json"),
            ("100644", "control-plane/.agents/mcp_config.json"),
            ("100644", ".Agents/hooks.json"),
            ("100644", ".Agents/skills.json"),
            ("100644", ".agents/skills.json.bak"),
            ("100644", "control-plane/.agents/skills.json"),
            ("100644", "opencode.json"),
            ("100644", "opencode.jsonc"),
            ("100644", "tui.json"),
            ("100644", "tui.jsonc"),
            ("100644", "control-plane/opencode.json"),
            ("100644", "OpenCode.JSON"),
            ("100644", ".opencode/opencode.json"),
            ("100644", ".opencode/plugins/x.js"),
            ("100644", ".OpenCode/plugins/x.js"),
            ("100644", "control-plane/.opencode/plugins/x.js"),
            ("100644", "opencode-sandbox/OpenCode.json"),
            ("100644", "docs/opencode-sandbox/opencode.json"),
            ("100644", "opencode-sandbox/opencode.jsonc"),
            (_SYMLINK, ".claude"),
            (_SYMLINK, "docs/link"),
            (_GITLINK, ".claude/skills/sub"),
            (_GITLINK, "vendor/lib"),
        ]:
            with self.subTest(path=path, mode=mode):
                self.assertIsNotNone(path_problem(mode, path))

    def test_what_may_be_committed(self):
        for path in [
            ".claude/skills/review/SKILL.md",
            ".claude/skills/review/scripts/probe.sh",
            ".claude/agents/commit-reviewer.md",
            "control-plane/.claude/skills/x/SKILL.md",
            "docs/settings.json",
            "tests/.claude-plugin/x.json",
            ".agents/skills.json",
            "docs/_agent",
            "docs/_agents_notes/x.json",
            "opencode-sandbox/opencode.json",
            "docs/opencode.json.md",
            "docs/my-opencode.json",
            ".opencode-notes/x.js",
            "docs/.opencode",
        ]:
            with self.subTest(path=path):
                self.assertIsNone(path_problem("100644", path))

    def test_which_files_have_their_frontmatter_checked(self):
        for path, checked in [
            (".claude/skills/c/SKILL.md", True),
            (".claude/skills/c/SKILL.MD", True),
            (".Claude/agents/a.md", True),
            (".claude/skills/c/notes.txt", False),
            ("docs/x.md", False),
        ]:
            with self.subTest(path=path):
                self.assertEqual(has_frontmatter_to_check(path), checked)

    def test_names_with_spaces_and_non_ascii_bytes_arrive_whole(self):
        raw = ("100644 " + "a" * 40 + " 0\t.claude/skills/a b/SKILL.md\0"
               "100644 " + "b" * 40 + " 0\tdé/.claude/settings.json\0").encode()
        paths = [path for _, _, path in parse_ls_files(raw)]
        self.assertEqual(paths, [".claude/skills/a b/SKILL.md",
                                 "dé/.claude/settings.json"])
        self.assertIsNotNone(path_problem("100644", paths[1]))


if __name__ == "__main__":
    unittest.main()
