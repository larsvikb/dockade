# SPDX-License-Identifier: Apache-2.0
"""The tier-1 git hook (``sandbox-common/git-hook.sh``), run by real git and gitleaks.

It has two jobs: scan each commit for secrets, and run the repo's own hooks, which the
image's ``core.hooksPath`` would otherwise replace. Each test commits through git, with
the image's system config and hook copies rebuilt in a temporary directory, so what is
held is what git and the pinned gitleaks do together. Stubs stand in for gitleaks only
where the real one cannot be made to fail in the way the test needs.

Tokens are built at run time, so no scanner reads one out of this file.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "sandbox-common" / "git-hook.sh"
SYSTEM_CONFIG = ROOT / "sandbox-common" / "gitconfig"
DOCKERFILE = ROOT / "claude-sandbox" / "Dockerfile"

_GIT = shutil.which("git")
_GITLEAKS = shutil.which("gitleaks")
_TOOLS = all(shutil.which(tool) for tool in ("bash", "git", "gitleaks", "jq"))
# Missing tools SKIP on a dev machine and FAIL under DOCKADE_REQUIRE_TOOLS, which CI
# sets — as in tests/test_launcher_lib.py.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

NOT_RUN = "dockade: the secret scan did not run"
REFUSED = "dockade: commit refused"
ALLOW_ALL_TOML = "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''.*''']\n"


def hook_names(dockerfile: str) -> list[str]:
    """The hook names a tier-1 Dockerfile installs the script under, in its order."""
    match = re.search(r"for hook in \\\n(.*?); do", dockerfile, re.S)
    if match is None:
        raise AssertionError("no `for hook in` list in the Dockerfile")
    return match.group(1).replace("\\\n", " ").split()


def token(seed: str = "a") -> str:
    """A made-up GitHub token, matched by gitleaks' ``github-pat`` rule."""
    return "ghp_" + hashlib.sha256(seed.encode()).hexdigest()[:36]


@unittest.skipUnless(_TOOLS or _STRICT, "bash, git, gitleaks or jq is not installed")
class _HookCase(unittest.TestCase):

    def setUp(self):
        self.assertTrue(_TOOLS, "bash, git, gitleaks or jq is not installed and "
                                "DOCKADE_REQUIRE_TOOLS is set")
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        hooks = self.tmp / "git-hooks"
        hooks.mkdir()
        for name in hook_names(DOCKERFILE.read_text()):
            shutil.copy(HOOK, hooks / name)
            (hooks / name).chmod(0o755)
        system = self.tmp / "gitconfig"
        text = SYSTEM_CONFIG.read_text()
        self.assertEqual(text.count("/usr/local/lib/dockade/git-hooks"), 1)
        system.write_text(text.replace("/usr/local/lib/dockade/git-hooks", str(hooks)))
        self.config = self.tmp / "global"
        self.config.write_text("[user]\n\tname = Ada Example\n\temail = ada@example.invalid\n"
                               "[init]\n\tdefaultBranch = main\n")
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("GIT_", "GITLEAKS_"))}
        self.env.update(GIT_CONFIG_SYSTEM=str(system), GIT_CONFIG_GLOBAL=str(self.config),
                        HOME=str(self.tmp), LC_ALL="C")
        self.repo = self.tmp / "repo"
        self.git("init", "-q", str(self.repo), cwd=self.tmp)

    def git(self, *args: str, cwd: Path | None = None, ok: bool = True,
            **env: str) -> subprocess.CompletedProcess:
        proc = subprocess.run(  # noqa: S603 (absolute path from shutil.which, test arguments)
            [_GIT, *args], cwd=cwd or self.repo, env={**self.env, **env},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if ok:
            self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc

    def write(self, name: str, text: str, repo: Path | None = None) -> None:
        path = (repo or self.repo) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def stage(self, name: str, text: str) -> None:
        self.write(name, text)
        self.git("add", name)

    def commits(self, cwd: Path | None = None) -> int:
        proc = self.git("rev-list", "--count", "HEAD", cwd=cwd, ok=False)
        return int(proc.stdout) if proc.returncode == 0 else 0

    def commit_setup(self) -> None:
        """Commit what is staged, unscanned: for a commit no claim rests on."""
        self.git("commit", "-q", "--no-verify", "-m", "setup")

    def base_commit(self) -> None:
        self.stage("clean", "nothing here\n")
        self.commit_setup()

    def commit_clean(self) -> None:
        """A clean commit through the real scan, which must be silent."""
        self.stage("clean", "nothing here\n")
        proc = self.git("commit", "-q", "-m", "clean")
        self.assertEqual(proc.stdout + proc.stderr, "")

    def assert_refused(self, *args: str, where: str = "app.conf:github-pat:2",
                       cwd: Path | None = None, **env: str) -> None:
        """`git <args>` is refused by the scan, naming ``where`` and no secret."""
        before = self.commits(cwd)
        proc = self.git(*args, cwd=cwd, ok=False, **env)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 1, out)
        self.assertIn(REFUSED, out)
        self.assertIn(f"\n  {where}\n", out)
        self.assertNotIn(token()[4:], out)
        self.assertNotIn("password_line", out)
        self.assertEqual(self.commits(cwd), before)

    def stage_secret(self) -> None:
        self.stage("app.conf", f'first = 1\npassword_line = "{token()}"\n')

    def own_hook(self, name: str, script: str) -> None:
        hooks = self.repo / ".git" / "hooks"
        hooks.mkdir(exist_ok=True)
        (hooks / name).write_text("#!/bin/bash\n" + script)
        (hooks / name).chmod(0o755)

    def stub(self, script: str, tool: str = "gitleaks") -> None:
        """Put ``script`` first on PATH as ``tool``."""
        bindir = self.tmp / "bin"
        bindir.mkdir(exist_ok=True)
        (bindir / tool).write_text("#!/bin/bash\n" + script + "\n")
        (bindir / tool).chmod(0o755)
        self.env["PATH"] = f"{bindir}:{os.environ['PATH']}"

    def only_on_path(self, *tools: str) -> None:
        """A PATH holding nothing but ``tools``; git finds its own programs itself."""
        bindir = self.tmp / "only"
        bindir.mkdir()
        for tool in tools:
            (bindir / tool).symlink_to(shutil.which(tool))
        self.env["PATH"] = str(bindir)


class ScanTests(_HookCase):
    """Which commits are refused, and what may allow a finding."""

    def test_a_staged_secret_is_refused(self):
        self.base_commit()
        self.stage_secret()
        self.assert_refused("commit", "-m", "x")

    def test_the_hook_run_without_a_commit_scans_what_is_staged(self):
        # `git hook run` sets no GIT_INDEX_FILE, which `git commit` always does.
        self.base_commit()
        self.stage_secret()
        self.assert_refused("hook", "run", "pre-commit")

    def test_the_printed_advice_allows_the_finding(self):
        self.base_commit()
        self.stage_secret()
        refusal = self.git("commit", "-m", "x", ok=False).stderr.splitlines()
        self.write(".gitleaksignore", refusal[1].strip() + "\n")
        command = next(line for line in refusal if line.startswith("  git add "))
        subprocess.run(  # noqa: S603 (absolute path from shutil.which, the hook's own text)
            [shutil.which("bash"), "-c", command], cwd=self.repo, env=self.env,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True)
        self.assertEqual(self.git("show", "--name-only", "--format=").stdout,
                         ".gitleaksignore\n")
        self.git("commit", "-q", "-m", "x")

    def test_a_root_commit_is_scanned(self):
        self.stage_secret()
        self.assert_refused("commit", "-m", "x")

    def test_configs_that_reshape_a_diff_do_not_hide_it(self):
        # In a directory, which diff.noprefix makes gitleaks take for the prefix.
        self.stage("etc/app.conf", f'first = 1\npassword_line = "{token()}"\n')
        # Each hides the finding, or reports it under another path, unless overridden.
        for key, value in (("color.ui", "always"), ("color.diff", "always"),
                           ("diff.noprefix", "true")):
            with self.subTest(key=key):
                self.git("config", "--global", key, value)
                self.assert_refused("commit", "-m", "x", where="etc/app.conf:github-pat:2")
                self.git("config", "--global", "--unset", key)

    def test_the_callers_own_config_pairs_survive(self):
        # Reset to one pair, the caller's safe.directory or identity would be lost.
        seen = self.tmp / "seen"
        self.stub(f'git config --get acme.widget > "{seen}"; exit 1')
        self.stage("clean", "x\n")
        self.git("commit", "-q", "-m", "x", GIT_CONFIG_COUNT="1",
                 GIT_CONFIG_KEY_0="acme.widget", GIT_CONFIG_VALUE_0="kept")
        self.assertEqual(seen.read_text(), "kept\n")

    def test_commit_all_and_commit_path_are_scanned(self):
        self.stage("app.conf", "first = 1\n")
        self.commit_setup()
        self.write("app.conf", f'first = 1\npassword_line = "{token()}"\n')
        self.assert_refused("commit", "-a", "-m", "x")
        self.assert_refused("commit", "-m", "x", "app.conf")

    def test_a_commit_from_a_subdirectory_is_scanned(self):
        self.stage("sub/clean", "x\n")
        self.commit_setup()
        self.stage_secret()
        self.assert_refused("commit", "-m", "x", cwd=self.repo / "sub")

    def test_a_temp_dir_inside_the_work_tree_does_not_narrow_the_scan(self):
        inside = self.repo / "tmp"
        inside.mkdir()
        self.stage_secret()
        self.assert_refused("commit", "-m", "x", TMPDIR=str(inside))

    def test_a_linked_worktree_is_scanned_and_runs_the_repos_hook(self):
        self.base_commit()
        ran = self.tmp / "ran"
        self.own_hook("pre-commit", f'echo ran >> "{ran}"\n')
        tree = self.tmp / "tree"
        self.git("worktree", "add", "-q", str(tree))
        self.write("app.conf", f'first = 1\npassword_line = "{token()}"\n', repo=tree)
        self.git("add", "app.conf", cwd=tree)
        self.assert_refused("commit", "-m", "x", cwd=tree)
        self.assertEqual(ran.read_text(), "ran\n")

    def test_a_clean_commit_is_silent_and_leaves_no_temporary_directory(self):
        before = set(Path("/tmp").glob("dockade-secret-scan.*"))  # noqa: S108 (the hook's own path)
        log = self.tmp / "scan-dir"
        real = _GITLEAKS
        self.stub(f'echo "${{@: -1}}" > "{log}"; exec "{real}" "$@"')
        self.commit_clean()
        self.assertEqual(self.commits(), 1)
        used = Path(log.read_text().strip()).parent
        self.assertNotIn(used, before)
        self.assertFalse(used.exists())

    def test_init_is_silent(self):
        for args in (("init", "plain"), ("init", "--bare", "bare")):
            with self.subTest(args=args):
                self.assertEqual(self.git(*args, "-q", cwd=self.tmp).stderr, "")

    def test_an_allowlist_that_is_not_in_head_allows_nothing(self):
        self.base_commit()
        self.stage_secret()
        for name, text in ((".gitleaksignore", "app.conf:github-pat:2\n"),
                           (".gitleaks.toml", ALLOW_ALL_TOML)):
            with self.subTest(name=name, state="untracked"):
                self.write(name, text)
                self.assert_refused("commit", "-m", "x")
            with self.subTest(name=name, state="staged"):
                self.git("add", name)
                self.assert_refused("commit", "-m", "x")
            self.git("rm", "-q", "-f", "--cached", name)
            (self.repo / name).unlink()

    def test_a_staged_change_to_heads_allowlist_allows_nothing(self):
        for name, before, after in (
                (".gitleaksignore", "other:github-pat:1\n", "app.conf:github-pat:2\n"),
                (".gitleaks.toml", "[extend]\nuseDefault = true\n", ALLOW_ALL_TOML)):
            with self.subTest(name=name):
                self.stage(name, before)
                self.commit_setup()
                self.stage(name, after)
                self.stage_secret()
                self.assert_refused("commit", "-m", "x")
                self.git("reset", "-q", "--hard")

    def test_an_inline_allow_comment_or_a_config_variable_allows_nothing(self):
        self.base_commit()
        self.stage("app.conf", f'first = 1\npassword_line = "{token()}" # gitleaks:allow\n')
        self.assert_refused("commit", "-m", "x")
        config = self.tmp / "allow.toml"
        config.write_text(ALLOW_ALL_TOML)
        self.stage_secret()
        self.assert_refused("commit", "-m", "x", GITLEAKS_CONFIG=str(config))
        self.assert_refused("commit", "-m", "x", GITLEAKS_CONFIG_TOML=ALLOW_ALL_TOML)

    def test_an_allowlist_in_head_allows_the_finding(self):
        # The .gitleaksignore line is the one the refusal prints.
        for name, text in ((".gitleaksignore", "app.conf:github-pat:2\n"),
                           (".gitleaks.toml", ALLOW_ALL_TOML)):
            with self.subTest(name=name):
                self.stage(name, text)
                self.commit_setup()
                self.stage_secret()
                proc = self.git("commit", "-q", "-m", "x")
                self.assertEqual(proc.stderr, "")
                self.git("rm", "-q", name, "app.conf")
                self.commit_setup()


class OutcomeTests(_HookCase):
    """What the hook makes of a gitleaks that is missing or fails: the commit goes
    through and says it was not scanned, unless there is a finding."""

    #: Sets $report to the path gitleaks was given for its report.
    REPORT = 'args=("$@"); while [ "$1" != -r ]; do shift; done; report="$2"\n'
    FINDING = json.dumps([{"File": "a.conf", "RuleID": "github-pat", "StartLine": 7,
                           "Match": "MATCHTEXT", "Line": "LINETEXT"}])

    def commit_stubbed(self, script: str) -> subprocess.CompletedProcess:
        self.stub(self.REPORT + script)
        self.stage("file", f"{self.commits()}\n")
        return self.git("commit", "-q", "-m", "x", ok=False)

    def test_a_scan_that_did_not_run_lets_the_commit_through(self):
        for script, reason in (
                ("echo '[]' > \"$report\"; exit 1", "gitleaks exited 1"),
                ("echo '[]' > \"$report\"; echo MARKER >&2", "gitleaks reported an error"),
                ("exit 0", "gitleaks wrote no report"),
                (": > \"$report\"", "gitleaks wrote no report"),
                ("echo '{' > \"$report\"", "gitleaks wrote no report")):
            with self.subTest(script=script):
                before = self.commits()
                proc = self.commit_stubbed(script)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stderr,
                                 f"{NOT_RUN} ({reason}); this commit is not scanned.\n")
                self.assertEqual(self.commits(), before + 1)

    def test_a_missing_gitleaks_lets_the_commit_through(self):
        self.only_on_path("git", "jq", "mktemp", "mkdir", "rm", "tr", "cat")
        self.stage_secret()
        proc = self.git("commit", "-q", "-m", "x")
        self.assertEqual(proc.stderr, f"{NOT_RUN} (gitleaks is not installed); "
                                      "this commit is not scanned.\n")

    def test_no_temporary_directory_lets_the_commit_through(self):
        self.stub("exit 1", tool="mktemp")
        self.stage("file", "x\n")
        proc = self.git("commit", "-q", "-m", "x")
        self.assertEqual(proc.stderr, f"{NOT_RUN} (no temporary directory); "
                                      "this commit is not scanned.\n")

    def test_an_ignore_file_in_head_is_not_blamed(self):
        self.stage(".gitleaksignore", "other:github-pat:1\n")
        self.commit_setup()
        proc = self.commit_stubbed("exit 1")
        self.assertIn("(gitleaks exited 1);", proc.stderr)

    def test_a_malformed_config_in_head_is_named(self):
        self.stage(".gitleaks.toml", "not toml [\n")
        self.commit_setup()
        self.stage("file", "x\n")
        proc = self.git("commit", "-q", "-m", "x")
        self.assertIn(NOT_RUN, proc.stderr)
        self.assertIn("; is HEAD's .gitleaks.toml valid?)", proc.stderr)

    def test_a_finding_is_refused_whatever_the_exit_code(self):
        for code in (0, 1, 42):
            with self.subTest(code=code):
                proc = self.commit_stubbed(
                    f"echo '{self.FINDING}' > \"$report\"; echo MARKER >&2; exit {code}")
                self.assertEqual(proc.returncode, 1)
                self.assertIn(REFUSED, proc.stderr)
                self.assertIn("\n  a.conf:github-pat:7\n", proc.stderr)
                for text in ("MATCHTEXT", "LINETEXT", "MARKER"):
                    self.assertNotIn(text, proc.stderr)

    def test_a_control_character_in_a_file_name_is_not_printed(self):
        finding = json.dumps([{"File": "a\x1b[2Jb", "RuleID": "r", "StartLine": 1}])
        proc = self.commit_stubbed(f"echo '{finding}' > \"$report\"; exit 42")
        self.assertIn("\n  a?[2Jb:r:1\n", proc.stderr)

    def test_a_finding_without_a_readable_report_is_refused(self):
        proc = self.commit_stubbed("exit 42")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(REFUSED, proc.stderr)
        self.assertIn("(the report could not be read)", proc.stderr)

    def test_gitleaks_is_run_with_these_arguments_and_this_repo(self):
        # The hook's own output would not show a lost --redact, as it prints no matched
        # text anyway, nor a lost log level, as a clean scan logs nothing below error.
        seen = self.tmp / "seen"
        self.commit_stubbed('printf "%s\\n" "$GIT_DIR" "$GIT_WORK_TREE" "$report" "${args[@]}" '
                            f'> "{seen}"; exit 1')
        git_dir, work_tree, report, *args = seen.read_text().splitlines()
        self.assertEqual((git_dir, work_tree), (str(self.repo / ".git"), str(self.repo)))
        source = str(Path(report).parent / "head")
        self.assertEqual(args, [
            "git", "--staged", "--redact", "--ignore-gitleaks-allow", "--no-banner",
            "-l", "error", "--exit-code", "42", "-f", "json", "-r", report,
            "-i", source, source])

    def test_what_gitleaks_prints_is_not_shown(self):
        proc = self.commit_stubbed("echo '[]' > \"$report\"; echo MARKER")
        self.assertEqual((proc.returncode, proc.stdout + proc.stderr), (0, ""))


class OwnHookTests(_HookCase):
    """The repo's own hooks still run, with their arguments, stdin and status."""

    def test_own_hooks_run_with_their_arguments_and_can_refuse(self):
        self.base_commit()
        for name, args in (("pre-commit", ""), ("commit-msg", ".git/COMMIT_EDITMSG")):
            with self.subTest(hook=name):
                self.own_hook(name, 'echo "own:$*" >&2; exit 3\n')
                self.stage("file", name)
                before = self.commits()
                proc = self.git("commit", "-q", "-m", "x", ok=False)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stderr, f"own:{args}\n")
                self.assertEqual(self.commits(), before)
                (self.repo / ".git" / "hooks" / name).unlink()

    def test_a_hook_that_is_not_executable_does_not_run(self):
        for name in ("pre-commit", "commit-msg"):
            self.own_hook(name, "exit 1\n")
            (self.repo / ".git" / "hooks" / name).chmod(0o644)
        self.commit_clean()

    def test_a_directory_named_as_a_hook_does_not_run(self):
        hooks = self.repo / ".git" / "hooks"
        for name in ("pre-commit", "commit-msg"):
            (hooks / name).mkdir(parents=True)
        self.commit_clean()

    def test_what_the_own_pre_commit_stages_is_scanned(self):
        self.base_commit()
        self.own_hook("pre-commit",
                      f"printf 'first = 1\\npassword_line = \"{token()}\"\\n' > app.conf\n"
                      "git add app.conf\n")
        self.stage("file", "x\n")
        self.assert_refused("commit", "-m", "x")

    def test_hooks_that_read_stdin_get_it(self):
        self.base_commit()
        seen = self.tmp / "stdin"
        old = self.git("rev-parse", "HEAD").stdout.strip()
        self.own_hook("post-rewrite", f'echo "$1" > "{seen}"; cat >> "{seen}"\n')
        self.git("commit", "-q", "--no-verify", "--amend", "-m", "again")
        new = self.git("rev-parse", "HEAD").stdout.strip()
        self.assertEqual(seen.read_text(), f"amend\n{old} {new}\n")
        bare = self.tmp / "bare"
        self.git("init", "-q", "--bare", str(bare))
        self.own_hook("pre-push", f'cat > "{seen}"\n')
        self.git("push", "-q", str(bare), "main")
        self.assertEqual(seen.read_text(),
                         f"refs/heads/main {new} refs/heads/main {'0' * 40}\n")


if __name__ == "__main__":
    unittest.main()
