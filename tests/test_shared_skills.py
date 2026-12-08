# SPDX-License-Identifier: Apache-2.0
"""Repo skills stay solely under ``.claude/skills/`` and are shared via ``.agents/skills.json``.

Claude Code does not auto-discover ``.agents/skills/`` (``NOTES.md``), while ``agy``
reads ``.agents/skills.json`` and scans each listed directory one level deep for
``<name>/SKILL.md``. Keeping ``.claude/skills/`` as the single source of truth avoids
duplicate copies or symlinks (forbidden by ``tests/test_claude_config.py``), while this
guard locks ``.agents/skills.json`` to that one workspace-relative entry and rejects
skills committed under ``.agents/`` or nested past one level under ``.claude/skills/``.
"""
from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

from test_docs import _GIT, ROOT, _NeedsGit, _planted_repo, _tracked

MANIFEST_PATH = ".agents/skills.json"
EXPECTED_ENTRY_PATH = ".claude/skills"


def manifest_problems(raw: bytes) -> list[str]:
    """Why ``raw`` is not the exact single-source ``.agents/skills.json`` manifest."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"not valid UTF-8: {exc}"]
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [f"not valid JSON: {exc}"]
    if not isinstance(data, dict):
        return [f"top-level JSON must be an object, got {type(data).__name__}"]
    problems: list[str] = []
    extra_top = sorted(set(data) - {"entries"})
    if extra_top:
        problems.append(f"unexpected top-level key(s): {', '.join(extra_top)}")
    entries = data.get("entries")
    if not isinstance(entries, list):
        problems.append("`entries` must be a JSON array")
        return problems
    if len(entries) != 1:
        problems.append(f"`entries` must have 1 entry, got {len(entries)}")
        return problems
    entry = entries[0]
    if not isinstance(entry, dict):
        problems.append(f"`entries[0]` must be an object, got {type(entry).__name__}")
        return problems
    extra_entry = sorted(set(entry) - {"path"})
    if extra_entry:
        problems.append(f"unexpected key(s) in `entries[0]`: {', '.join(extra_entry)}")
    if entry.get("path") != EXPECTED_ENTRY_PATH:
        problems.append(
            f"`entries[0].path` must be {EXPECTED_ENTRY_PATH!r}, got {entry.get('path')!r}"
        )
    return problems


def layout_problems(tracked: list[str]) -> list[str]:
    """Why the tracked skill layout breaks single-source ``agy`` and Claude discovery."""
    problems: list[str] = []
    if MANIFEST_PATH not in tracked:
        problems.append(f"{MANIFEST_PATH} is not tracked in git")
    valid_skills = 0
    for path in tracked:
        orig_parts = path.split("/")
        parts = path.casefold().split("/")
        if any(parts[i:i + 2] == [".agents", "skills"] for i in range(len(parts) - 1)):
            problems.append(
                f"{path}: tracked path under .agents/skills/ duplicates or shadows .claude/skills/"
            )
            continue
        if parts[-1] != "skill.md":
            continue
        if (
            len(orig_parts) == 4
            and orig_parts[0] == ".claude"
            and orig_parts[1] == "skills"
            and bool(orig_parts[2])
            and orig_parts[-1] == "SKILL.md"
        ):
            valid_skills += 1
        else:
            problems.append(
                f"{path}: tracked SKILL.md must sit one level deep at .claude/skills/<name>/SKILL.md"
            )
    if valid_skills == 0:
        problems.append("no tracked .claude/skills/<name>/SKILL.md found")
    return problems


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
        [_GIT, "-C", str(root), *args], capture_output=True, check=False)


def committed_manifest_problems(root: Path = ROOT) -> list[str]:
    """Why ``.agents/skills.json`` in ``root`` (staged or on-disk) is invalid."""
    listing = _git(root, "ls-files", "-z", "-s", "--", MANIFEST_PATH)
    if listing.returncode != 0:
        return [f"git ls-files failed: {listing.stderr.decode('utf-8', 'replace')}"]
    entries = [record for record in listing.stdout.split(b"\0") if record]
    if len(entries) != 1:
        return [f"{MANIFEST_PATH} must be tracked at stage 0 (found {len(entries)} entries)"]
    meta, _, _path = entries[0].partition(b"\t")
    mode, blob, stage = meta.decode().split()
    if stage != "0":
        return [f"{MANIFEST_PATH} must be tracked at stage 0 (found stage {stage})"]
    if mode != "100644":
        return [f"{MANIFEST_PATH} must be a regular file in the index, not mode {mode}"]
    staged = _git(root, "cat-file", "blob", blob)
    if staged.returncode != 0:
        return [f"could not read staged blob for {MANIFEST_PATH}"]
    problems = [f"staged {MANIFEST_PATH}: {p}" for p in manifest_problems(staged.stdout)]

    local = root / MANIFEST_PATH
    if local.is_symlink():
        problems.append(f"{MANIFEST_PATH} on disk must not be a symlink")
        return problems
    if not local.is_file():
        problems.append(f"{MANIFEST_PATH} must exist as a regular file on disk")
        return problems
    if local.read_bytes() != staged.stdout:
        problems.extend(
            f"on-disk {MANIFEST_PATH}: {p}" for p in manifest_problems(local.read_bytes())
        )
    return problems


class ManifestValidatorTests(unittest.TestCase):

    def test_accepts_single_claude_skills_entry(self):
        raw = b'{"entries": [{"path": ".claude/skills"}]}\n'
        self.assertEqual(manifest_problems(raw), [])

    def test_rejects_invalid_utf8(self):
        problems = manifest_problems(b"\xff\xfe")
        self.assertEqual(len(problems), 1)
        self.assertIn("UTF-8", problems[0])

    def test_rejects_invalid_json(self):
        for payload in (b"{", b'\xef\xbb\xbf{"entries": [{"path": ".claude/skills"}]}'):
            with self.subTest(payload=payload):
                problems = manifest_problems(payload)
                self.assertEqual(len(problems), 1)
                self.assertIn("JSON", problems[0])

    def test_rejects_non_object_json(self):
        for payload in (b"[]", b'"x"', b"123", b"null", b"true"):
            with self.subTest(payload=payload):
                problems = manifest_problems(payload)
                self.assertEqual(len(problems), 1)
                self.assertIn("object", problems[0])

    def test_rejects_inherits_and_extra_top_level_keys(self):
        for obj in (
            {"inherits": True, "entries": [{"path": ".claude/skills"}]},
            {"extra": 1, "entries": [{"path": ".claude/skills"}]},
        ):
            with self.subTest(obj=obj):
                problems = manifest_problems(json.dumps(obj).encode())
                self.assertTrue(any("top-level key" in p for p in problems), problems)

    def test_rejects_missing_or_non_array_entries(self):
        for obj in ({}, {"entries": None}, {"entries": ".claude/skills"}, {"entries": {}}):
            with self.subTest(obj=obj):
                problems = manifest_problems(json.dumps(obj).encode())
                self.assertTrue(any("JSON array" in p for p in problems), problems)

    def test_rejects_empty_or_extra_entries(self):
        for obj in (
            {"entries": []},
            {"entries": [{"path": ".claude/skills"}, {"path": "/refs/skills"}]},
        ):
            with self.subTest(obj=obj):
                problems = manifest_problems(json.dumps(obj).encode())
                self.assertTrue(any("must have 1 entry" in p for p in problems), problems)

    def test_rejects_non_object_entry(self):
        problems = manifest_problems(b'{"entries": [".claude/skills"]}')
        self.assertTrue(any("`entries[0]` must be an object" in p for p in problems), problems)

    def test_rejects_entry_filters_and_extra_keys(self):
        for entry in (
            {"path": ".claude/skills", "exclude": ["x"]},
            {"path": ".claude/skills", "include_only": ["review-before-push"]},
            {"path": ".claude/skills", "name": "extra"},
        ):
            with self.subTest(entry=entry):
                raw = json.dumps({"entries": [entry]}).encode()
                problems = manifest_problems(raw)
                self.assertTrue(any("`entries[0]`" in p for p in problems), problems)

    def test_rejects_missing_or_other_paths(self):
        for entry in (
            {},
            {"path": None},
            {"path": "/refs/skills"},
            {"path": "~/skills"},
            {"path": ".agents/skills"},
            {"path": "../skills"},
            {"path": "./.claude/skills"},
            {"path": ".claude/skills/"},
        ):
            with self.subTest(entry=entry):
                raw = json.dumps({"entries": [entry]}).encode()
                problems = manifest_problems(raw)
                self.assertTrue(any("`entries[0].path`" in p for p in problems), problems)


class LayoutValidatorTests(unittest.TestCase):

    def test_accepts_manifest_and_one_level_claude_skill(self):
        self.assertEqual(
            layout_problems([".agents/skills.json", ".claude/skills/review-before-push/SKILL.md"]),
            [],
        )

    def test_rejects_missing_manifest(self):
        problems = layout_problems([".claude/skills/review-before-push/SKILL.md"])
        self.assertIn(f"{MANIFEST_PATH} is not tracked in git", problems)

    def test_rejects_no_tracked_skills(self):
        problems = layout_problems([".agents/skills.json"])
        self.assertIn("no tracked .claude/skills/<name>/SKILL.md found", problems)

    def test_rejects_any_tracked_path_under_agents_skills(self):
        for path in (
            ".agents/skills/review-before-push/SKILL.md",
            ".Agents/Skills/x/SKILL.md",
            ".agents/skills/x/notes.txt",
            "sub/.agents/skills/x/SKILL.md",
            "sub/.agents/skills/x/notes.txt",
        ):
            with self.subTest(path=path):
                problems = layout_problems([
                    ".agents/skills.json",
                    ".claude/skills/review-before-push/SKILL.md",
                    path,
                ])
                self.assertTrue(any("duplicates or shadows" in p for p in problems), problems)

    def test_rejects_misplaced_or_wrong_case_skill_md(self):
        for path in (
            ".agents/other/SKILL.md",
            ".agents/SKILL.md",
            ".claude/skills/SKILL.md",
            ".claude/skills/a/sub/SKILL.md",
            "control-plane/.claude/skills/x/SKILL.md",
            ".Claude/skills/x/SKILL.md",
            ".claude/Skills/x/SKILL.md",
            ".claude/skills//SKILL.md",
            ".claude/skills/x/skill.md",
            ".claude/skills/x/SKILL.MD",
        ):
            with self.subTest(path=path):
                problems = layout_problems([
                    ".agents/skills.json",
                    ".claude/skills/review-before-push/SKILL.md",
                    path,
                ])
                self.assertTrue(
                    any(".claude/skills/<name>/SKILL.md" in p for p in problems),
                    problems,
                )


class CommittedManifestGuardTests(_NeedsGit):

    VALID = '{"entries": [{"path": ".claude/skills"}]}\n'

    def test_accepts_valid_staged_and_on_disk_manifest(self):
        with _planted_repo({MANIFEST_PATH: self.VALID}) as root:
            self.assertEqual(committed_manifest_problems(root), [])

    def test_rejects_untracked_manifest(self):
        with _planted_repo({}, untracked={MANIFEST_PATH: self.VALID}) as root:
            problems = committed_manifest_problems(root)
            self.assertTrue(any("tracked at stage 0" in p for p in problems), problems)

    def test_rejects_unstaged_deletion(self):
        with _planted_repo({MANIFEST_PATH: self.VALID}) as root:
            (root / MANIFEST_PATH).unlink()
            problems = committed_manifest_problems(root)
            self.assertTrue(any("regular file on disk" in p for p in problems), problems)

    def test_rejects_symlink_on_disk(self):
        with _planted_repo({MANIFEST_PATH: self.VALID, "target.json": self.VALID}) as root:
            manifest = root / MANIFEST_PATH
            manifest.unlink()
            manifest.symlink_to(root / "target.json")
            problems = committed_manifest_problems(root)
            self.assertTrue(any("not be a symlink" in p for p in problems), problems)

    def test_rejects_symlink_in_index(self):
        with _planted_repo({"target.json": self.VALID}) as root:
            (root / ".agents").mkdir()
            (root / MANIFEST_PATH).symlink_to("../target.json")
            subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_GIT, "-C", str(root), "add", "-f", "--", MANIFEST_PATH],
                check=True,
                capture_output=True,
            )
            problems = committed_manifest_problems(root)
            self.assertTrue(any("mode 120000" in p for p in problems), problems)

    def test_rejects_executable_mode_in_index(self):
        with _planted_repo({MANIFEST_PATH: self.VALID}) as root:
            subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_GIT, "-C", str(root), "update-index", "--chmod=+x", "--", MANIFEST_PATH],
                check=True,
                capture_output=True,
            )
            problems = committed_manifest_problems(root)
            self.assertTrue(any("mode 100755" in p for p in problems), problems)

    def test_rejects_non_zero_stage_in_index(self):
        with _planted_repo({MANIFEST_PATH: self.VALID}) as root:
            blob = subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_GIT, "-C", str(root), "rev-parse", f":{MANIFEST_PATH}"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            index_info = (
                f"0 {'0' * 40}\t{MANIFEST_PATH}\n"
                f"100644 {blob} 2\t{MANIFEST_PATH}\n"
            )
            subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
                [_GIT, "-C", str(root), "update-index", "--index-info"],
                input=index_info,
                check=True,
                capture_output=True,
                text=True,
            )
            problems = committed_manifest_problems(root)
            self.assertTrue(any("stage 0" in p for p in problems), problems)

    def test_rejects_unstaged_edit_even_when_staged_is_valid(self):
        with _planted_repo({MANIFEST_PATH: self.VALID}) as root:
            (root / MANIFEST_PATH).write_text('{"entries": [{"path": "/refs/skills"}]}\n')
            problems = committed_manifest_problems(root)
            self.assertTrue(any(p.startswith(f"on-disk {MANIFEST_PATH}:") for p in problems),
                            problems)

    def test_rejects_staged_edit_even_when_on_disk_is_valid(self):
        with _planted_repo({MANIFEST_PATH: '{"entries": []}\n'}) as root:
            (root / MANIFEST_PATH).write_text(self.VALID)
            problems = committed_manifest_problems(root)
            self.assertTrue(any(p.startswith(f"staged {MANIFEST_PATH}:") for p in problems),
                            problems)


class CommittedSharedSkillsTests(_NeedsGit):

    def test_committed_manifest_points_only_to_claude_skills(self):
        self.assertIn("Makefile", _tracked(),
                      "git could not read the index here, so this checked nothing")
        self.assertEqual(committed_manifest_problems(), [])

    def test_repo_skills_have_single_source_under_claude_skills(self):
        tracked = _tracked()
        self.assertIn("Makefile", tracked,
                      "git could not read the index here, so this checked nothing")
        self.assertEqual(layout_problems(tracked), [])


if __name__ == "__main__":
    unittest.main()
