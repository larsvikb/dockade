# SPDX-License-Identifier: Apache-2.0
"""The git service's push half (``proxies/git/push.py`` and ``app.py``'s receive-pack
routes), with real git at every end.

The agent's git pushes to the service on loopback; the service's git reaches a stand-in
github.com, ``git http-backend`` over a bare repo, through a stand-in egress proxy (one
stub is both: test_git_service.py's ``_Upstream``); a stub control plane answers
``/git/authorize`` and ``/git/push`` as each test sets. Only the TLS inside the CONNECT
is not run here, and the CONNECT itself has a test of its own.
"""
from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

import test_git_service as base
from _loader import load_control_plane, use_control_store

gs, push = base.gs, base.gs.push
cp = load_control_plane()

ZERO = "0" * 40
TOKEN = "a1b2c3d4"  # noqa: S105 (names a card, in a stub)
READ, WRITE = "ghp_readtoken", "ghp_writetoken"
ADVERTISE = "/github.com/acme/widgets/info/refs?service=git-receive-pack"
RECEIVE = "/github.com/acme/widgets/git-receive-pack"

_STORE = tempfile.TemporaryDirectory(prefix="dockade-git-push-")


def setUpModule():
    use_control_store(cp, os.path.join(_STORE.name, "control.db"),
                      os.path.join(_STORE.name, "seed.txt"))
    cp.store._init_db()


def tearDownModule():
    _STORE.cleanup()


def _basic(token: str) -> str:
    return "Basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode()


def _cfg(tmp: Path, **over) -> push.Config:
    given = {"control_url": "http://127.0.0.1:9", "control_timeout": 1.0,
             "proxy_url": "http://127.0.0.1:9", "origin": "http://127.0.0.1:9",
             "upstream_timeout": 5.0, "refresh_timeout": 5.0, "push_timeout": 5.0,
             "secrets_dir": str(tmp), "mirror_dir": str(tmp / "mirror"),
             "stream_path": str(tmp / "audit.jsonl")}
    return push.Config(**{**given, **over})


@unittest.skipUnless(base._GIT or base._STRICT, "git is not installed")
class _PushCase(base._Stack):
    """The service with a write token, a mirror volume and a result stream, and an
    upstream ``acme/widgets`` whose default branch is ``trunk``."""

    def setUp(self):
        super().setUp()
        if not base._GIT:
            raise AssertionError("git is not installed and DOCKADE_REQUIRE_TOOLS is set")
        (self.secrets / "acme.read").write_text(READ)
        (self.secrets / "acme.write").write_text(WRITE + "\n")
        self.stream = self.tmp / "audit" / "audit.jsonl"
        self.stream.parent.mkdir()
        self.mirrors = self.tmp / "mirror"
        for name, value in (("MIRROR_DIR", str(self.mirrors)),
                            ("PUSH_STREAM", str(self.stream)),
                            ("UPSTREAM_ORIGIN", f"http://127.0.0.1:{self.upstream.port}"),
                            ("LINGER", 5.0)):
            patch = mock.patch.object(gs, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        # git's own proxy is the upstream stub; the fetch pass-through keeps the other.
        real, proxy = gs._push_config, f"http://127.0.0.1:{self.upstream.port}"
        config = mock.patch.object(
            gs, "_push_config", lambda: real()._replace(proxy_url=proxy))
        config.start()
        self.addCleanup(config.stop)
        push.prepare(gs._push_config())

        self.answer = lambda ask: (200, {
            "decision": "allow", "reason": "human approval (this push only)",
            "refusal": None, "id": "c4rd", "result_token": TOKEN})
        self.bridge.answer = lambda ask: (
            self.answer(ask) if "updates" in ask else (200, base.ALLOW))

        home = self.tmp / "home"
        home.mkdir()
        self.env = {k: v for k, v in os.environ.items()
                    if not k.lower().endswith("_proxy") and not k.startswith("GIT_")
                    and k != "SSH_ASKPASS"}
        self.env.update(HOME=str(home), GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
                        no_proxy="*", NO_PROXY="*", GIT_AUTHOR_NAME="Acme",
                        GIT_AUTHOR_EMAIL="acme@example.invalid", GIT_COMMITTER_NAME="Acme",
                        GIT_COMMITTER_EMAIL="acme@example.invalid")
        self.github = self.root / "acme" / "widgets.git"
        self.work = self.tmp / "work"
        self.ok("init", "-q", "-b", "trunk", str(self.work))
        self.commit("first", README="widgets\n")
        self.ok("clone", "-q", "--bare", str(self.work), str(self.github))
        self.ok("-C", str(self.github), "config", "http.receivepack", "true")
        self.url = f"{self.base}/github.com/acme/widgets"

    # ── git, as the agent ──

    def run_git(self, *args: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
        return subprocess.run([base._GIT, "-c", "credential.helper=", *args],  # noqa: S603
                              env=self.env, capture_output=True, text=True,
                              errors="replace", timeout=timeout, stdin=subprocess.DEVNULL,
                              check=False)

    def ok(self, *args: str) -> str:
        run = self.run_git(*args)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout.strip()

    def commit(self, message: str, *flags: str, **files: str) -> str:
        for name, text in files.items():
            (self.work / name).write_text(text)
        self.ok("-C", str(self.work), "add", "-A")
        self.ok("-C", str(self.work), "commit", "-q", "--allow-empty", "-m", message, *flags)
        return self.ok("-C", str(self.work), "rev-parse", "HEAD")

    def push(self, spec: str = "HEAD:refs/heads/topic", *flags: str, config: tuple = ()):
        return self.run_git("-C", str(self.work), *config, "push", *flags, self.url,
                            *spec.split())

    def upstream_ref(self, ref: str = "refs/heads/topic") -> str | None:
        run = self.run_git("-C", str(self.github), "rev-parse", "-q", "--verify", ref)
        return run.stdout.strip() or None

    def refs(self) -> str:
        return self.ok("-C", str(self.github), "for-each-ref")

    # ── what was asked, written and left ──

    def questions(self) -> list[dict]:
        return [ask for path, _, ask in self.bridge.asks if path == "/git/push"]

    def asked(self) -> list[tuple[str, str]]:
        return [(ask["service"], ask["stage"]) for path, _, ask in self.bridge.asks
                if path == "/git/authorize"]

    def results(self) -> list[dict]:
        return [json.loads(line) for line in self.stream.read_text().splitlines()]

    def assertResult(self, status: str, reason: str) -> None:
        [line] = self.results()
        self.assertIsInstance(line.pop("ts"), float)
        self.assertEqual(line, {"stage": "git-push-result", "result_token": TOKEN,
                                "status": status, "reason": reason})
        self.assertIsNotNone(cp.ingest._git_push_row(self.stream.read_bytes().strip()))

    def settled(self) -> None:
        """Wait for the service to be done with the push: git may exit first."""
        deadline = time.monotonic() + 10
        incoming = self.mirrors / "incoming"
        while list(incoming.iterdir()) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(list(incoming.iterdir()), [], "a throwaway clone was left")

    def assertPushRefused(self, run, why: str) -> None:
        self.assertNotEqual(run.returncode, 0, run.stderr)
        self.assertIn(why, re.sub(r"\s*\nremote: ", " ", run.stderr))
        self.settled()


class AllowedPushTests(_PushCase):
    """Each kind of push lands with its own SHA, and the question said what it was."""

    def assertLanded(self, run, sha: str) -> dict:
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.upstream_ref(), sha)
        self.settled()
        return self.questions()[-1]

    def test_a_new_branch(self):
        self.commit("one", a="1\n2\n")
        sha = self.commit("two\n\nits body", b="1\n", README="gadgets\n")
        run = self.push()
        question = self.assertLanded(run, sha)
        self.assertEqual(question, {
            "client": "127.0.0.1", "repo": "github.com/acme/widgets",
            "default_branch": "trunk", "force": False, "commits": 2,
            "updates": [{"ref": "refs/heads/topic", "old": ZERO, "new": sha}],
            "subjects": ["two", "one"],
            "diffstat": {"files": 3, "insertions": 4, "deletions": 1, "paths": [
                {"path": "README", "insertions": 1, "deletions": 1},
                {"path": "a", "insertions": 2, "deletions": 0},
                {"path": "b", "insertions": 1, "deletions": 0}]}})
        self.assertResult("pushed", "the branch is updated on GitHub")
        self.assertIn(f"asking whether refs/heads/topic {ZERO[:12]}..{sha[:12]} may be "
                      f"pushed; if it needs approval, this command returns once",
                      re.sub(r"\s*\nremote: ", " ", run.stderr))
        self.assertIn(f"allowed, and refs/heads/topic is now {sha[:12]}", run.stderr)
        # Its two requests, asked as a fetch's, and nothing asked as a refused push.
        self.assertEqual(self.asked(), [("git-upload-pack", "advertise"),
                                        ("git-upload-pack", "upload")])
        fields = self.log.call_args.kwargs
        self.assertEqual((fields["event"], fields["status"], fields["approval_id"],
                          fields["recorded"]), ("push-result", "pushed", "c4rd", True))

    def test_the_question_names_the_repo_as_the_path_did(self):
        self.url = f"{self.base}/github.com/AcMe/Widgets.git"
        sha = self.commit("one")
        self.assertEqual(self.assertLanded(self.push(), sha)["repo"],
                         "github.com/AcMe/Widgets.git")

    def test_a_fast_forward_counts_from_the_old_tip(self):
        old = self.commit("one", a="1\n")
        self.push()
        new = self.commit("two", a="1\n2\n")
        question = self.assertLanded(self.push(), new)
        self.assertEqual(question["updates"],
                         [{"ref": "refs/heads/topic", "old": old, "new": new}])
        self.assertEqual((question["force"], question["commits"], question["subjects"]),
                         (False, 1, ["two"]))
        self.assertEqual(question["diffstat"]["paths"],
                         [{"path": "a", "insertions": 1, "deletions": 0}])

    def test_an_amend_is_a_force_and_says_so(self):
        self.commit("one", a="1\n")
        self.push()
        sha = self.commit("better", "--amend", a="1\n2\n")
        run = self.push("+HEAD:refs/heads/topic")
        question = self.assertLanded(run, sha)
        self.assertEqual((question["force"], question["commits"], question["subjects"]),
                         (True, 1, ["better"]))
        # Old tip to new, not the whole branch.
        self.assertEqual(question["diffstat"]["insertions"], 1)
        self.assertIn("(forced) may be pushed", run.stderr)

    def test_a_rebase_onto_newer_upstream_commits_counts_only_its_own(self):
        self.commit("mine", a="1\n")
        self.push()
        other = self.tmp / "other"
        self.ok("clone", "-q", str(self.github), str(other))
        (other / "theirs").write_text("x\n")
        self.ok("-C", str(other), "add", "-A")
        self.ok("-C", str(other), "commit", "-q", "-m", "theirs")
        self.ok("-C", str(other), "push", "-q", "origin", "HEAD:trunk")
        self.ok("-C", str(self.work), "fetch", "-q", str(self.github), "trunk")
        self.ok("-C", str(self.work), "rebase", "-q", "FETCH_HEAD")
        sha = self.ok("-C", str(self.work), "rev-parse", "HEAD")
        question = self.assertLanded(self.push("+HEAD:refs/heads/topic"), sha)
        self.assertEqual((question["force"], question["commits"], question["subjects"]),
                         (True, 1, ["mine"]))

    def test_a_small_push_stays_a_pack(self):
        sha, held, real = self.commit("one", a="1\n"), [], push.verdict

        def look(work):
            objects = Path(work, "repo.git", "objects")
            held.extend(sorted(p.relative_to(objects).parts[0] for p in objects.rglob("*")
                               if p.is_file() and p.suffix != ".idx"))
            return real(work)
        with mock.patch.object(push, "verdict", look):
            self.assertLanded(self.push(), sha)
        self.assertEqual({d for d in held if d != "info"}, {"pack"})

    def test_a_push_past_the_post_buffer_comes_chunked_and_lands(self):
        # Random, so the pack is not smaller than the buffer.
        sha = self.commit("big", blob=base64.b64encode(os.urandom(200_000)).decode())
        real, calls = gs.Handler._read_chunked, []

        def counted(handler, *args):
            calls.append(1)
            return real(handler, *args)
        with mock.patch.object(gs.Handler, "_read_chunked", counted):
            run = self.push(config=("-c", "http.postBuffer=65536"))
        self.assertLanded(run, sha)
        self.assertTrue(calls, "git sent no chunked body; the test proves nothing")

    def test_a_branch_with_no_common_history_shows_everything_in_it(self):
        self.ok("-C", str(self.work), "checkout", "-q", "--orphan", "fresh")
        sha = self.commit("unrelated", b="1\n")
        question = self.assertLanded(self.push(), sha)
        self.assertEqual((question["commits"], question["diffstat"]["files"]), (1, 2))

    def test_attributes_on_the_default_branch_cannot_hide_a_files_lines(self):
        self.commit("attributes", **{".gitattributes": "* -diff\n"})
        # Some git versions read them from a bare repo's HEAD, `master` in a clone here;
        # 2.47.3 does not. A file marked so would show no line counts on the card.
        self.ok("-C", str(self.github), "symbolic-ref", "HEAD", "refs/heads/master")
        self.ok("-C", str(self.work), "push", "-q", str(self.github), "HEAD:master")
        sha = self.commit("code", a="1\n2\n")
        question = self.assertLanded(self.push(), sha)
        self.assertEqual(question["diffstat"]["paths"],
                         [{"path": "a", "insertions": 2, "deletions": 0}])

    def test_a_large_text_file_is_described_whole(self):
        # Reading it takes git past the limit its listing of the paths runs under.
        lines = (12 << 20) // 30
        sha = self.commit("big", big=("x" * 29 + "\n") * lines)
        question = self.assertLanded(self.push(), sha)
        self.assertEqual(question["diffstat"], {
            "files": 1, "insertions": lines, "deletions": 0,
            "paths": [{"path": "big", "insertions": lines, "deletions": 0}]})

    def test_a_pack_larger_than_the_listings_limit_is_not_counted_in_it(self):
        # git maps the mirror's pack to read the trees in it. Of fewer than 100 objects, a
        # fetch keeps no pack.
        (self.work / "big").write_bytes(os.urandom(push._LISTING_MEMORY + (1 << 20)))
        self.commit("big", **{f"f{n}": f"{n}\n" for n in range(100)})
        self.ok("-C", str(self.work), "push", "-q", str(self.github), "HEAD:trunk")
        sha = self.commit("one", a="1\n")
        question = self.assertLanded(self.push(), sha)
        self.assertGreater(max(p.stat().st_size for p in self.mirrors.rglob("*.pack")),
                           push._LISTING_MEMORY)
        self.assertEqual(question["diffstat"]["paths"],
                         [{"path": "a", "insertions": 1, "deletions": 0}])


class QuestionTests(_PushCase):
    """What the hook sends is what ``holds._authorize_push`` takes."""

    def accepted(self, question: dict) -> None:
        """The real intake raises a card for it, which here nobody answers."""
        with mock.patch.object(cp.holds, "HOLD_TIMEOUT", 0.05), \
                contextlib.redirect_stdout(None):
            answer = cp.holds._authorize_push(*(question[k] for k in (
                "client", "repo", "updates", "default_branch", "force", "commits",
                "subjects", "diffstat")))
        self.assertEqual(answer.refusal, "unanswered", answer.reason)
        self.assertLess(len(json.dumps(question)), cp.GIT_BODY_MAX)

    def test_the_caps_are_the_control_planes(self):
        for name in ("REF_MAX", "SUBJECTS_MAX", "SUBJECT_MAX", "PATHS_MAX", "PATH_MAX"):
            self.assertEqual(getattr(push, name), getattr(cp.holds, f"PUSH_{name}"), name)

    def test_a_push_over_every_cap_is_cut_and_its_counts_are_whole(self):
        astral = "\U0001f600"
        for n in range(21):
            self.commit(f"{n:02d}" + astral * 120, **{f"{n:02d}" + astral * 50: "1\n"})
        self.commit("exact" + "s" * 95, **{"!" + "p" * 120: "1\n"})
        self.push()
        [question] = self.questions()
        self.accepted(question)
        self.assertEqual(question["commits"], 22)
        self.assertEqual(question["subjects"][0], "exact" + "s" * 95)
        self.assertEqual(question["subjects"][1], "20" + astral * 97 + "\u2026")
        self.assertEqual(len(question["subjects"]), 20)
        stat = question["diffstat"]
        self.assertEqual(stat["paths"][0]["path"], "!" + "p" * 118 + "\u2026")
        self.assertEqual((stat["files"], stat["insertions"], len(stat["paths"])), (22, 22, 20))

    def test_a_long_path_is_cut_with_a_mark(self):
        self.assertEqual(push.cut(b"p" * 121, 120), "p" * 119 + "\u2026")
        self.assertEqual(push.cut(b"p" * 120, 120), "p" * 120)

    def test_bytes_that_are_not_utf8_and_binary_files_are_carried(self):
        (self.work / "blob").write_bytes(b"\0\1\2")
        with open(os.fsencode(self.work) + b"/caf\xe9", "w") as fh:
            fh.write("1\n")
        self.ok("-C", str(self.work), "add", "-A")
        self.ok("-C", str(self.work), "commit", "-q", "-m", "SUBJECT")
        # `git commit` would make the message UTF-8, so the commit is written by hand.
        given = {"env": self.env, "check": True, "capture_output": True}
        body = subprocess.run([base._GIT, "-C", str(self.work), "cat-file",  # noqa: S603
                               "commit", "HEAD"], **given).stdout
        sha = subprocess.run([base._GIT, "-C", str(self.work), "hash-object",  # noqa: S603
                              "-w", "-t", "commit", "--stdin"], **given,
                             input=body.replace(b"SUBJECT", b"caf\xe9")).stdout.decode()
        run = self.push(f"{sha.strip()}:refs/heads/topic")
        self.assertEqual(run.returncode, 0, run.stderr)
        [question] = self.questions()
        self.accepted(question)
        self.assertEqual(question["subjects"], ["caf\ufffd"])
        self.assertEqual(question["diffstat"], {
            "files": 2, "insertions": 1, "deletions": 0, "paths": [
                {"path": "blob", "insertions": None, "deletions": None},
                {"path": "caf\ufffd", "insertions": 1, "deletions": 0}]})


class DeniedPushTests(_PushCase):
    """Anything but a well-formed allow lands nothing, writes no result and prints why."""

    def assertNothingLanded(self, run, why: str) -> None:
        self.assertPushRefused(run, why)
        self.assertIsNone(self.upstream_ref())
        self.assertEqual(self.results(), [])
        self.assertEqual(len(self.questions()), 1)
        self.assertNotIn(("git-receive-pack", "upload"), self.asked())

    def test_each_answer_but_an_allow(self):
        self.commit("one")
        allow = {"decision": "allow", "reason": "x", "id": "c", "result_token": TOKEN}
        for name, status, payload, why in (
                ("deny", 200, {"decision": "deny", "reason": "human rejection",
                               "refusal": "policy"}, "push refused: human rejection"),
                ("unanswered", 200, {"decision": "deny", "refusal": "unanswered",
                                     "reason": "no decision within hold timeout"},
                 "no decision within hold timeout"),
                ("http-error", 500, b"oops", "HTTP 500"),
                ("not-json", 200, b"<html>", "malformed"),
                ("odd-decision", 200, {**allow, "decision": "hold"}, "malformed"),
                ("no-token", 200, {**allow, "result_token": None}, "malformed"),
                ("empty-token", 200, {**allow, "result_token": ""}, "malformed"),
                ("token-not-text", 200, {**allow, "result_token": 7}, "malformed")):
            with self.subTest(answer=name):
                self.bridge.asks.clear()
                self.answer = lambda ask, s=status, p=payload: (s, p)
                self.assertNothingLanded(self.push(), why)

    def test_a_control_plane_slower_than_the_timeout(self):
        self.commit("one")
        self.answer = lambda ask: time.sleep(1.5) or (200, {})
        with mock.patch.object(gs, "CONTROL_TIMEOUT", 0.5):
            self.assertNothingLanded(self.push(), "did not answer within 0.5 s")

    def test_a_control_plane_that_goes_down_before_the_question(self):
        self.commit("one")
        real = push.receive

        def down_first(*args):
            base._stop(self.bridge.server)
            return real(*args)
        with mock.patch.object(push, "receive", down_first):
            run = self.push()
        self.assertPushRefused(run, "the control plane is unreachable")
        self.assertIsNone(self.upstream_ref())
        self.assertEqual(self.results(), [])


class ShallowCloneTests(_PushCase):
    """A shallow clone's push gets the card a full clone's would, and git's exit status
    says what landed. The mirror has the history the clone lacks."""

    def shallow(self, *, deleted: bool, known: bool = True) -> str:
        """A new commit in a depth-1 clone of branch ``feat``, which is two commits
        ahead of ``trunk``; ``deleted`` on GitHub since, ``known`` to the mirror."""
        self.commit("f1", a="1\n")
        self.commit("f2", b="1\n")
        self.ok("-C", str(self.work), "push", "-q", str(self.github), "HEAD:feat")
        if known:
            self.assertIsNone(push.refresh(gs._push_config(), "github.com/acme/widgets"))
        shallow = self.tmp / "shallow"
        self.ok("clone", "-q", "--depth=1", "-b", "feat", f"file://{self.github}",
                str(shallow))
        if deleted:
            self.ok("-C", str(self.github), "branch", "-D", "feat")
        self.work = shallow
        return self.commit("mine", c="1\n")

    def assertCard(self, run, sha: str, subjects: list[str], paths: list[str]) -> None:
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.upstream_ref(), sha)
        self.settled()
        [question] = self.questions()
        stat = question["diffstat"]
        self.assertEqual((question["force"], question["commits"], question["subjects"],
                          [p["path"] for p in stat["paths"]], stat["insertions"]),
                         (False, len(subjects), subjects, paths, len(paths)))
        self.assertResult("pushed", "the branch is updated on GitHub")

    def test_an_ordinary_one_lands(self):
        sha = self.shallow(deleted=False)
        # Its one commit is new to GitHub; the diffstat of a new branch is from trunk.
        self.assertCard(self.push(), sha, ["mine"], ["a", "b", "c"])

    def test_one_whose_base_is_on_no_branch_any_more_shows_the_whole_history(self):
        sha = self.shallow(deleted=True)
        self.assertCard(self.push(), sha, ["mine", "f2", "f1"], ["a", "b", "c"])

    def test_one_whose_history_nobody_has_is_refused_before_the_question(self):
        self.shallow(deleted=True, known=False)
        self.ok("-C", str(self.github), "branch", "old", "trunk")
        before = self.refs()
        # A new branch, and one there is an old tip to compare with.
        for spec, why in (("HEAD:refs/heads/topic", "could not be read; if"),
                          ("+HEAD:refs/heads/old", "could not be compared with the branch; if")):
            with self.subTest(spec=spec):
                run = self.push(spec)
                self.assertPushRefused(run, why)
                self.assertPushRefused(run, "run git fetch --unshallow, then push again")
                self.assertEqual((self.refs(), self.questions(), self.stream.read_text()),
                                 (before, [], ""))
                self.assertEqual(self.asked()[-1], ("git-receive-pack", "upload"))


class HardRefusalTests(_PushCase):
    """``main``, the default branch, a tag, a deletion and two refs are refused though
    the control plane allows them, and it hears of each on ``/git/push``."""

    def test_each_is_refused_under_an_allow(self):
        self.commit("one")
        self.ok("-C", str(self.work), "push", "-q", str(self.github), "HEAD~1:refs/heads/old")
        before = self.refs()
        for spec, why in (
                ("HEAD:refs/heads/main", "main and the default branch are never pushed to"),
                ("HEAD:refs/heads/MAIN", "main and the default branch are never pushed to"),
                ("HEAD:refs/heads/trunk", "main and the default branch are never pushed to"),
                ("HEAD:refs/heads/Trunk", "main and the default branch are never pushed to"),
                ("HEAD:refs/tags/v1", "only a branch may be pushed"),
                ("HEAD:refs/notes/x", "only a branch may be pushed"),
                (":refs/heads/old", "a push may not delete a branch"),
                ("HEAD:refs/heads/a HEAD:refs/heads/b", "one ref update, not 2")):
            with self.subTest(spec=spec):
                self.bridge.asks.clear()
                self.stream.write_text("")
                self.assertPushRefused(self.push(spec), why)
                self.assertEqual(self.refs(), before)
                [question] = self.questions()
                self.assertEqual([u["ref"] for u in question["updates"]],
                                 [s.partition(":")[2] for s in spec.split()])
                self.assertEqual(question["default_branch"], "trunk")
                self.assertNotIn(("git-receive-pack", "upload"), self.asked())
                # The allow owes a line, so one is written, for a push that never ran.
                self.assertResult("failed", "refused by the git service after the allow")
                # The control plane itself refuses it, whatever it is asked.
                self.assertIsNotNone(cp.holds._push_error(question["updates"], "trunk"))

    def test_the_default_branch_is_compared_case_folded(self):
        updates = [push.Update("refs/heads/trunk", ZERO, "1" * 40)]
        self.assertIn("never pushed to", push.refusal(updates, "Trunk"))
        self.assertIsNone(push.refusal(updates, "other"))

    def test_only_githubs_own_head_names_the_default_branch(self):
        # ls-remote's patterns match a tail, so a ref ending in HEAD is listed too.
        self.ok("-C", str(self.github), "branch", "other", "trunk")
        self.ok("-C", str(self.github), "symbolic-ref", "refs/remotes/origin/HEAD",
                "refs/heads/other")
        self.commit("one")
        self.push()
        self.assertEqual(self.questions()[0]["default_branch"], "trunk")

    def test_a_repo_with_no_default_branch_is_refused(self):
        self.ok("-C", str(self.github), "symbolic-ref", "HEAD", "refs/heads/gone")
        self.commit("one")
        self.assertPushRefused(self.push(), "no default branch")
        self.assertIsNone(self.questions()[0]["default_branch"])
        self.assertIsNone(self.upstream_ref())

    def test_a_question_of_many_long_refs_fits_the_listeners_body_cap(self):
        self.commit("one")
        astral = "\U0001f600" * 20
        specs = " ".join(f"HEAD:refs/heads/{n:02d}/" + "/".join([astral] * 12)
                         for n in range(25))
        self.assertPushRefused(self.push(specs), "one ref update, not 25")
        [question] = self.questions()
        self.assertLess(len(json.dumps(question)), cp.GIT_BODY_MAX)
        self.assertEqual({len(u["ref"]) for u in question["updates"]},
                         {cp.holds.PUSH_REF_MAX + 1})
        self.assertIn("one ref update", cp.holds._push_error(question["updates"], "trunk"))


class UnaskedRefusalTests(_PushCase):
    """A push refused before the push question is asked as ``git-receive-pack``, which
    the control plane denies and audits, and leaves no clone."""

    def assertAskedAsAPush(self, run, why: str, stage: str = "upload") -> None:
        self.assertPushRefused(run, why)
        self.assertIsNone(self.upstream_ref())
        self.assertEqual(self.questions(), [])
        deadline = time.monotonic() + 5       # asked once git has its answer
        while self.asked()[-1:] != [("git-receive-pack", stage)] \
                and time.monotonic() < deadline:
            time.sleep(0.01)
        # A set: git sends what is left of a chunked push refused early as a second
        # request, refused in turn.
        self.assertEqual({a for a in self.asked() if a[0] == "git-receive-pack"},
                         {("git-receive-pack", stage)})

    def test_a_branch_that_moved_after_the_advertisement(self):
        self.commit("one")
        real = push.receive

        def moved(*args):
            self.ok("-C", str(self.github), "update-ref", "refs/heads/topic", "trunk")
            return real(*args)
        with mock.patch.object(push, "receive", moved):
            run = self.push()
        self.assertPushRefused(run, "refs/heads/topic has moved on GitHub since this push "
                                    "began; fetch, then push again")
        # GitHub's branch is as it was, and nothing was asked that could have allowed it.
        self.assertEqual(self.upstream_ref(), self.upstream_ref("refs/heads/trunk"))
        self.assertEqual(self.questions(), [])
        self.assertEqual(self.asked()[-1], ("git-receive-pack", "upload"))

    def test_a_pack_over_the_cap(self):
        self.commit("big", blob=base64.b64encode(os.urandom(3_000_000)).decode())
        for config, why in (((), "chunked request body is over the 65536-byte cap"),
                            (("-c", "http.postBuffer=16777216"), "is over the 65536-byte cap")):
            with self.subTest(config=config), mock.patch.object(gs, "PUSH_BODY_MAX", 65536):
                self.bridge.asks.clear()
                self.assertAskedAsAPush(self.push(config=config), why)

    def test_a_corrupt_object(self):
        # A tree entry with a full path in its name, which fsck refuses.
        bad = subprocess.run(  # noqa: S603
            [base._GIT, "-C", str(self.work), "hash-object", "-w", "-t", "tree",
             "--literally", "--stdin"], env=self.env, check=True, capture_output=True,
            input=b"100644 a/b\0" + bytes.fromhex(self.ok(
                "-C", str(self.work), "rev-parse", "HEAD:README"))).stdout.decode().strip()
        sha = self.ok("-C", str(self.work), "commit-tree", "-m", "bad", bad)
        self.assertAskedAsAPush(self.push(f"{sha}:refs/heads/topic"), "fullPathname")

    def test_a_small_pack_that_names_very_many_paths(self):
        def tree(entries: str) -> str:
            made = subprocess.run(  # noqa: S603
                [base._GIT, "-C", str(self.work), "mktree"], env=self.env, check=True,
                capture_output=True, text=True, input=entries)
            return made.stdout.strip()
        blob = self.ok("-C", str(self.work), "rev-parse", "HEAD:README")
        files = tree("".join(f"100644 blob {blob}\t{n:03d}\n" for n in range(1000)))
        top = tree("".join(f"040000 tree {files}\t{n:03d}\n" for n in range(300)))
        sha = self.ok("-C", str(self.work), "commit-tree", "-m", "many", "-p", "HEAD", top)
        self.assertAskedAsAPush(
            self.push(f"{sha}:refs/heads/topic"),
            "the push touches more files than the service can list for a card, by the "
            "number changed or the size of a directory; if many files changed, splitting "
            "it into pushes of smaller commits can help")

    def test_a_ref_that_is_not_utf8(self):
        self.commit("one")
        run = subprocess.run(  # noqa: S603
            [base._GIT.encode(), b"-C", os.fsencode(self.work), b"push",
             self.url.encode(), b"HEAD:refs/heads/caf\xe9"], env=self.env,
            capture_output=True, text=True, errors="replace", check=False, timeout=60)
        self.assertAskedAsAPush(run, "a ref name that is not UTF-8, or has a newline")

    def test_a_ref_with_a_newline_in_it(self):
        # git's own client sends none; receive-pack hands one to the hook as it came.
        lines = f"{ZERO} {'a' * 40} refs/heads/topic".encode()
        for ref in (b"\n", b"\nx", b"\nx y"):
            with self.subTest(ref=ref), self.assertRaisesRegex(push.Refused, "a newline"):
                push._updates(lines + ref + b"\n")

    def test_no_write_token_at_either_request(self):
        self.commit("one")
        (self.secrets / "acme.write").unlink()
        self.assertAskedAsAPush(self.push(), "the file looked for is acme.write", "advertise")
        self.assertEqual(self.asked(), [("git-receive-pack", "advertise")])
        self.assertNothingUpstream()
        self.bridge.asks.clear()
        status, headers, data = self.request("POST", RECEIVE, b"0000")
        self.assertRefused(status, headers, data, "the file looked for is acme.write")
        self.assertEqual(self.asked(), [("git-receive-pack", "upload")])

    def test_a_write_token_that_is_not_one_line_is_none(self):
        for text in ("", "\n", "two\nlines", "with space"):
            with self.subTest(text=text):
                self.bridge.asks.clear()
                (self.secrets / "acme.write").write_text(text)
                status, headers, data = self.request("GET", ADVERTISE)
                self.assertRefused(status, headers, data, "no write token is configured")
                self.assertNothingUpstream()

    def test_a_mirror_deleted_between_the_two_requests(self):
        self.commit("one")
        real = push.clone

        def gone(cfg, repo, work):
            shutil.rmtree(self.mirrors / "repos")
            return real(cfg, repo, work)
        with mock.patch.object(push, "clone", gone):
            self.assertAskedAsAPush(self.push(), "mirror could not be read; push again")

    def test_a_body_that_is_no_push_or_is_encoded(self):
        self.request("GET", ADVERTISE)
        for body, headers, why in ((b"zzzz", {}, "the push could not be read"),
                                   (b"0000PACK", {}, "the push could not be read"),
                                   (b"0000", {"Content-Encoding": "gzip"},
                                    "Content-Encoding is not served"),
                                   (b"0000", {"Transfer-Encoding": "gzip"}, "is not served")):
            with self.subTest(body=body, headers=headers):
                self.bridge.asks.clear()
                status, replied, data = self.request("POST", RECEIVE, body, headers)
                self.assertRefused(status, replied, data, why)
                self.assertEqual(self.asked()[-1], ("git-receive-pack", "upload"))
                self.settled()

    def test_a_body_cut_short_or_misframed(self):
        self.request("GET", ADVERTISE)
        for head, why in ((b"Content-Length: 10\r\n\r\n0000", "ended early"),
                          (b"Transfer-Encoding: chunked\r\n\r\n4\r\n0000XX\r\n0\r\n\r\n",
                           "chunked request body is malformed"),
                          (b"Transfer-Encoding: chunked\r\n\r\n9\r\n0000",
                           "chunked request body is malformed")):
            with self.subTest(head=head):
                self.bridge.asks.clear()
                self.assertIn(why.encode(), self.raw_post(RECEIVE, head))
                self.assertEqual(self.asked()[-1], ("git-receive-pack", "upload"))

    def test_a_size_that_is_not_plain_digits_is_refused_unread(self):
        for size, reply, read in self.bad_sizes(RECEIVE):
            with self.subTest(size=size):
                self.assertRegex(reply, base.BAD_SIZE)
                self.assertEqual((read, self.asked()[-1]),
                                 ([], ("git-receive-pack", "upload")))

    def test_a_refused_client_that_never_stops_sending_is_cut_off(self):
        (self.secrets / "acme.write").unlink()
        with mock.patch.object(gs, "LINGER", 0.5), \
                socket.create_connection(self.service.server_address[:2], 10) as client:
            client.sendall(f"POST {RECEIVE} HTTP/1.1\r\nHost: x\r\n"
                           f"Content-Length: 9999999\r\n\r\n".encode())
            until = time.monotonic() + 5
            with self.assertRaises(OSError):
                while time.monotonic() < until:
                    client.sendall(b"0" * 100)
                    time.sleep(0.05)

    def test_the_probe_ahead_of_a_chunked_push_is_answered_empty(self):
        status, headers, data = self.request("POST", RECEIVE, b"0000")
        self.assertEqual((status, headers["content-type"], data),
                         (200, "application/x-git-receive-pack-result", b""))
        self.assertEqual(self.asked(), [("git-upload-pack", "upload")])


class BoundaryProbeTests(_PushCase):
    """What ``sandbox-common/boundary-check.sh`` pushes meets the words it looks for."""

    def test_each_probe_meets_its_words(self):
        script = (base.ROOT / "sandbox-common" / "boundary-check.sh").read_text()
        self.commit("one")
        tag = "HEAD:refs/tags/boundary-check-probe"
        self.assertIn(tag, script)
        for path, spec, words, setup in (
                ("acme/widgets/boundary-check", "HEAD:refs/heads/boundary-check-probe",
                 " is not a repo", lambda: None),
                ("acme/widgets", tag, "dockade git service: only a branch may be pushed",
                 lambda: None),
                ("acme/widgets", tag, "no write token is configured",
                 (self.secrets / "acme.write").unlink)):
            with self.subTest(words=words):
                setup()
                self.assertIn(words, script)
                self.url = f"{self.base}/github.com/{path}"
                run = self.push(spec)
                self.assertPushRefused(run, words)
                self.assertIn("dockade git service: ", run.stderr)


class NoFetchGrantTests(_PushCase):
    """A push needs its repo's fetch grant at both requests, and without one nothing
    reaches GitHub."""

    def test_neither_request_reaches_github(self):
        self.commit("one")
        self.bridge.answer = lambda ask: (200, {"decision": "deny", "refusal": "policy",
                                                "reason": "repo blocked"})
        self.assertPushRefused(self.push(), "refused, as its fetch is: repo blocked")
        self.assertEqual(self.asked(), [("git-upload-pack", "advertise")])
        self.bridge.answer = lambda ask: (200, base.ALLOW if ask.get("stage") == "advertise"
                                          else {"decision": "deny", "refusal": "policy",
                                                "reason": "the lease ran out"})
        self.upstream.requests.clear()
        self.assertPushRefused(self.push(), "refused, as its fetch is: the lease ran out")
        self.assertEqual({path.rpartition("/")[2] for _, path, _, _ in self.upstream.requests},
                         {"refs?service=git-upload-pack", "git-upload-pack"})
        self.assertEqual(self.questions(), [])
        self.assertIsNone(self.upstream_ref())


class UpstreamTests(_PushCase):
    """The service's three commands to GitHub: refresh, lookup, push."""

    STAGES = ("refresh", "lookup", "push")

    def on(self, stage: str, act) -> None:
        """Have ``act(handler)`` answer the requests of one of the three commands."""
        received, receive = [], push.receive

        def script(handler):
            now = ("push" if "git-receive-pack" in handler.path else
                   "lookup" if received else "refresh")
            return act(handler) if now == stage else self.upstream.BACKEND
        self.upstream.script = script
        patch = mock.patch.object(
            push, "receive", lambda *args: received.append(1) or receive(*args))
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_redirect_is_followed_by_none_of_them(self):
        self.commit("one")
        for stage in self.STAGES:
            with self.subTest(stage=stage):
                self.stream.write_text("")
                self.upstream.hosts.clear()
                self.on(stage, lambda h: h.reply(302, b"", {
                    "Location": f"http://elsewhere.invalid/acme/widgets.git/"
                                f"{h.path.split('/', 3)[3]}"}))
                run = self.push()
                self.assertPushRefused(run, "dockade git service:")
                self.assertEqual(set(self.upstream.hosts),
                                 {f"127.0.0.1:{self.upstream.port}"})
                self.assertIsNone(self.upstream_ref())
                self.assertEqual([r["status"] for r in self.results()],
                                 ["failed"] if stage == "push" else [])

    def test_a_lookup_that_fails_is_an_outcome_and_not_asked(self):
        self.commit("one")
        self.on("lookup", lambda h: h.reply(500, b""))
        self.assertPushRefused(self.push(), "could not be read")
        self.assertEqual(self.asked(), [("git-upload-pack", "advertise"),
                                        ("git-upload-pack", "upload")])
        self.assertEqual(self.questions(), [])
        self.assertEqual(self.log.call_args.kwargs["upstream"], "lookup")

    def test_a_lookup_past_its_limit_is_refused_unasked(self):
        self.commit("one")
        self.on("lookup", lambda h: time.sleep(30))
        config = gs._push_config
        with mock.patch.object(gs, "_push_config",
                               lambda: config()._replace(upstream_timeout=1.0)):
            started = time.monotonic()
            run = self.push()
        self.assertLess(time.monotonic() - started, 20)
        self.assertPushRefused(run, "did not finish within 1 s")
        self.assertEqual(self.questions(), [])

    def test_a_private_repo_with_no_read_token_says_so_and_never_prompts(self):
        self.commit("one")
        self.on("refresh", lambda h: h.reply(401, b"", {
            "WWW-Authenticate": 'Basic realm="GitHub"'}))
        self.assertPushRefused(self.push(), "it is private and acme.read")

    def test_a_push_to_a_sha256_repo_says_it_is_not_supported(self):
        self.github = self.root / "acme" / "gadgets.git"
        self.work = self.tmp / "gadgets"
        self.url = f"{self.base}/github.com/acme/gadgets"
        self.ok("init", "-q", "-b", "trunk", "--object-format=sha256", str(self.work))
        self.commit("first", README="gadgets\n")
        self.ok("clone", "-q", "--bare", str(self.work), str(self.github))
        self.ok("-C", str(self.github), "config", "http.receivepack", "true")
        run = self.push()
        self.assertPushRefused(run, "dockade git service: a push to a SHA-256 repo is not "
                                    "supported, as the service's push mirror holds SHA-1 "
                                    "objects only; fetches from it work\n")
        self.assertNotIn("could not be read", run.stderr)
        self.assertEqual(self.questions(), [])
        self.assertEqual(self.log.call_args.kwargs["upstream"], "refresh")
        self.assertIsNone(self.upstream_ref())

    def test_an_empty_read_token_is_none_so_a_public_repo_is_read_without_one(self):
        self.commit("one")
        (self.secrets / "acme.read").write_text("\n")
        self.push()
        self.settled()
        self.assertEqual({headers.get("Authorization") for _, path, headers, _
                          in self.upstream.requests if "git-receive-pack" not in path},
                         {None})

    def test_the_read_token_reads_and_the_write_token_pushes(self):
        self.commit("one")
        argv, real = [], subprocess.Popen

        def seen(args, **kwargs):
            argv.append((args, kwargs.get("env") or {}))
            return real(args, **kwargs)
        with mock.patch.object(push.subprocess, "Popen", seen):
            run = self.push()
        self.settled()
        self.assertEqual(self.upstream_ref(),
                         self.ok("-C", str(self.work), "rev-parse", "HEAD"), run.stderr)
        sent = {"read": set(), "write": set()}
        for _, path, headers, _ in self.upstream.requests:
            sent["write" if "git-receive-pack" in path else "read"].add(
                headers.get("Authorization"))
        self.assertEqual(sent, {"read": {_basic(READ)}, "write": {_basic(WRITE)}})
        # In no argument, in no environment but the command's own, printed nowhere.
        secrets = [t for token in (READ, WRITE)
                   for t in (token, _basic(token).removeprefix("Basic "))]
        # The service's git processes; the hook's are its own, covered by the log below.
        said = json.dumps([a for a, _ in argv]) + run.stderr + run.stdout \
            + repr(self.log.call_args_list) + self.stream.read_text()
        for secret in secrets:
            self.assertNotIn(secret, said)
        env = push._env(gs._push_config(), token=WRITE)
        self.assertIn(f"http.http://127.0.0.1:{self.upstream.port}/.extraHeader",
                      env.values())
        holding = [a for a, env in argv if any(s in v for s in secrets for v in env.values())]
        self.assertEqual([a[1] for a in holding], ["fetch"])

    def echoed(self, handler) -> str:
        """What the request carried, as an upstream would repeat it: whole, then bare."""
        header = handler.headers["Authorization"]
        token = base64.b64decode(header.removeprefix("Basic ")).decode().partition(":")[2]
        self.assertIn(token, (READ, WRITE))
        return f"Authorization: {header} for {token}"

    HIDDEN = "Authorization: Basic [redacted] for [redacted]"

    def says(self, stage: str, text) -> None:
        """Have GitHub answer a command's first request with the error ``text(handler)``."""
        def act(handler):
            service = handler.path.partition("service=")[2]
            handler.reply(200, gs._pkt(f"# service={service}\n".encode()) + b"0000"
                          + gs._pkt(f"ERR {text(handler)}\n".encode()),
                          {"Content-Type": f"application/x-{service}-advertisement"})
        self.on(stage, act)

    def logged(self, stage: str) -> str:
        """GitHub's words in the line that ends the push's log, without the service's
        own."""
        if stage == "push":
            return self.log_line("push-result")["github"]
        line = self.log_line("refused" if stage == "refresh" else "push-refused")
        opening, _, words = line["why"].partition(" could not be read: ")
        self.assertEqual(opening, f"127.0.0.1:{self.upstream.port}")
        return words

    def assertNoToken(self, run) -> None:
        """In nothing said or logged; after ``logged``, which waits for the last line."""
        said = run.stdout + run.stderr + repr(self.log.call_args_list) \
            + self.stream.read_text()
        for token in (READ, WRITE):
            self.assertNotIn(token, said)
            self.assertNotIn(_basic(token).removeprefix("Basic "), said)

    def test_a_token_github_repeats_in_an_error_is_hidden(self):
        self.commit("one")
        for stage in self.STAGES:
            with self.subTest(stage=stage):
                self.says(stage, self.echoed)
                self.log.reset_mock()
                run = self.push()
                self.assertPushRefused(run, f"fatal: remote error: {self.HIDDEN}")
                self.assertEqual(self.logged(stage), f"fatal: remote error: {self.HIDDEN}")
                self.assertNoToken(run)

    def test_a_token_github_repeats_in_refusing_the_ref_is_hidden(self):
        self.commit("one")

        def refuse(handler):
            if handler.command == "GET":
                return self.upstream.BACKEND
            report = (gs._pkt(b"unpack ok\n")
                      + gs._pkt(f"ng refs/heads/topic {self.echoed(handler)}\n".encode())
                      + b"0000")
            return handler.reply(200, gs._pkt(b"\x01" + report) + b"0000", {
                "Content-Type": "application/x-git-receive-pack-result"})
        self.on("push", refuse)
        self.log.reset_mock()
        run = self.push()
        self.assertPushRefused(run, f"[remote rejected] ({self.HIDDEN})")
        self.assertResult("rejected", "GitHub refused the update")
        self.assertIn(f"[remote rejected] ({self.HIDDEN})", self.logged("push"))
        self.assertNoToken(run)

    def test_a_token_across_the_messages_cut_leaves_no_part_of_itself(self):
        # Read from the log: the agent's line is cut again, short of this cut.
        self.commit("one")
        opening = "fatal: remote error: "
        pad = "." * (gs.shared._MESSAGE_MAX - len(opening) - 5)
        for stage in self.STAGES:
            token = WRITE if stage == "push" else READ
            for form in (token, _basic(token).removeprefix("Basic ")):
                with self.subTest(stage=stage, form=form):
                    self.says(stage, lambda h, form=form: pad + form)
                    self.log.reset_mock()
                    self.push()
                    self.settled()
                    self.assertEqual(self.logged(stage), f"{opening}{pad}[reda")

    def test_output_searched_for_a_token_is_otherwise_byte_for_byte(self):
        tip = self.ok("-C", str(self.github), "rev-parse", "trunk")
        self.ok("-C", str(self.github), "update-ref", f"refs/heads/caf\udce9-{READ}", tip)
        cfg = gs._push_config()
        ran = push._git(["ls-remote", push._url(cfg, "github.com/acme/widgets"),
                         "refs/heads/caf*"], push._env(cfg, token=READ), 30, token=READ)
        self.assertEqual(ran.out, tip.encode() + b"\trefs/heads/caf\xe9-[redacted]\n")

    def test_output_with_no_token_to_hide_is_not_held_as_text(self):
        # One character past U+FFFF makes Python hold every other at four bytes too.
        size = 4 << 20
        (self.work / "big").write_text("\U0001f600" + "a" * size)
        blob = self.ok("-C", str(self.work), "hash-object", "-w", "big")
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        ran = push._git(["cat-file", "blob", blob], push._env(gs._push_config()), 30,
                        cwd=str(self.work))
        self.assertEqual(len(ran.out), size + 4)
        self.assertLess(tracemalloc.get_traced_memory()[1], 3 * size)

    def test_it_reaches_github_by_connect_through_the_proxy_alone(self):
        # The one leg the http:// stand-in cannot show: an https:// origin is tunnelled.
        self.proxy.refuse = True
        cfg = _cfg(self.tmp, proxy_url=self.proxy.url, origin="https://github.com",
                   mirror_dir=str(self.mirrors), secrets_dir=str(self.secrets))
        # Nothing here is on the test's own no_proxy list, whatever the shell exports.
        with mock.patch.dict(os.environ, {"no_proxy": "*", "NO_PROXY": "*"}):
            why = push.refresh(cfg, "github.com/acme/widgets")
        self.assertIn("client class `git`", why)
        self.assertEqual(self.proxy.connects, ["github.com:443"])

    def test_the_default_origin_and_proxy_are_githubs_and_the_git_leg(self):
        with mock.patch.object(gs, "_push_config", base.load_git_service()._push_config):
            cfg = gs._push_config()
        self.assertEqual((cfg.origin, cfg.proxy_url, cfg.push_timeout, cfg.secrets_dir),
                         ("https://github.com", "http://172.22.0.10:8080", 600.0,
                          "/run/dockade/git-secrets"))


class HeldPushTests(_PushCase):
    """What happens between the question and the end of the push upstream."""

    def held(self):
        """An answer that waits: (asked, release) events around the allow."""
        asked, release = threading.Event(), threading.Event()
        allow = self.answer

        def answer(ask):
            asked.set()
            release.wait(30)
            return allow(ask)
        self.answer = answer
        self.addCleanup(release.set)
        return asked, release

    def test_github_moving_during_the_hold_is_rejected_by_the_lease(self):
        self.commit("one", a="1\n")
        self.push()
        self.stream.write_text("")
        theirs = self.upstream_ref("refs/heads/trunk")
        self.commit("two", a="2\n")
        allow = self.answer

        def moved(ask):
            self.ok("-C", str(self.github), "update-ref", "refs/heads/topic", theirs)
            return allow(ask)
        self.answer = moved
        self.assertPushRefused(self.push(), "allowed, but the branch moved on GitHub while "
                                            "the push waited: fetch, then push again")
        self.assertEqual(self.upstream_ref(), theirs)
        self.assertResult("rejected", "the branch moved on GitHub while the push waited")

    def test_a_new_branch_that_appears_during_the_hold_is_not_overwritten(self):
        self.commit("one", a="1\n")
        theirs, allow = self.upstream_ref("refs/heads/trunk"), self.answer

        def created(ask):
            self.ok("-C", str(self.github), "update-ref", "refs/heads/topic", theirs)
            return allow(ask)
        self.answer = created
        self.assertPushRefused(self.push(), "the branch moved on GitHub")
        self.assertEqual(self.upstream_ref(), theirs)

    def test_a_ref_github_refuses_is_rejected_with_its_words(self):
        hook = self.github / "hooks" / "update"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\necho 'no workflows permission' >&2\nexit 1\n")
        hook.chmod(0o755)
        self.commit("one")
        self.assertPushRefused(self.push(), "no workflows permission")
        # GitHub's words go to the agent and the log, never into the record.
        self.assertResult("rejected", "GitHub refused the update")
        self.assertIn("no workflows permission", self.log.call_args.kwargs["github"])

    def test_a_client_killed_during_the_hold_still_lands_once_allowed(self):
        sha = self.commit("one")
        asked, release = self.held()
        # A keepalive a second, so the service writes to the dead socket during the hold.
        real = push._env
        for target, name, value in (
                (gs, "CONTROL_TIMEOUT", 20.0),
                (push, "_env", lambda cfg, *, settings=(), **kw: real(
                    cfg, settings=(*settings, ("receive.keepAlive", "1")), **kw))):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        with subprocess.Popen([base._GIT, "-C", str(self.work), "push", self.url,  # noqa: S603
                               "HEAD:refs/heads/topic"], env=self.env, start_new_session=True,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as client:
            self.assertTrue(asked.wait(20))
            os.killpg(client.pid, 9)
        time.sleep(4)
        release.set()
        self.settled()
        self.assertEqual(self.upstream_ref(), sha)
        self.assertResult("pushed", "the branch is updated on GitHub")

    def test_a_client_that_fails_a_write_is_written_to_no_more(self):
        # One that has stalled, not closed, would cost a socket timeout each time.
        handler = mock.Mock(wfile=mock.Mock(**{"write.side_effect": TimeoutError}))
        proc = mock.Mock(**{"stdout.read1.side_effect": [b"1", b"2", b"3", b""]})
        self.assertTrue(gs.Handler._relay(handler, proc))
        self.assertEqual(handler.wfile.write.call_count, 1)
        self.assertEqual(proc.stdout.read1.call_count, 4)

    def test_a_push_past_its_bound_is_killed_whole_and_failed(self):
        hook = self.github / "hooks" / "pre-receive"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\nsleep 8\n")
        hook.chmod(0o755)
        self.commit("one")
        with mock.patch.object(gs, "PUSH_TIMEOUT", 1.5):
            started = time.monotonic()
            run = self.push()
        self.assertLess(time.monotonic() - started, 7)
        self.assertPushRefused(run, "the push was stopped at its limit of 1.5 s: it may have "
                                    "landed; fetch to see")
        self.assertResult("failed", "the push was stopped at its limit of 1.5 s")
        self.assertEqual(self._processes_naming(f":{self.upstream.port}"), [])

    @staticmethod
    def _processes_naming(text: str) -> list[str]:
        """git's own http helper outlives a killed parent unless its group is killed."""
        found = []
        for proc in Path("/proc").glob("[0-9]*/cmdline"):
            with contextlib.suppress(OSError):
                line = proc.read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
                if text in line and "remote-http" in line:
                    found.append(line)
        return found

    def test_a_write_token_gone_by_the_allow_is_a_failed_result(self):
        self.commit("one")
        allow = self.answer

        def gone(ask):
            (self.secrets / "acme.write").unlink()
            return allow(ask)
        self.answer = gone
        self.assertPushRefused(self.push(), "no write token could be read")
        self.assertResult("failed", "no write token could be read")

    def test_a_hook_that_breaks_after_the_allow_still_writes_its_line(self):
        hook = push._Hook({"cfg": _cfg(self.tmp, stream_path=str(self.stream))._asdict(),
                           "repo": "github.com/acme/widgets", "asked_repo": "x",
                           "client": "c", "verdict": str(self.tmp / "verdict")})
        with mock.patch.object(hook, "push", side_effect=ValueError), \
                self.assertRaises(ValueError):
            hook.land(push.Update("refs/heads/topic", ZERO, "1" * 40),
                      {"result_token": TOKEN})
        self.assertResult("failed", "the git service failed during the push")

    def test_commits_that_cannot_be_read_refuse_the_push(self):
        hook = push._Hook({"cfg": _cfg(self.tmp)._asdict(), "asked_repo": "x", "client": "c",
                           "repo": "github.com/acme/widgets", "verdict": "x"})
        update = push.Update("refs/heads/topic", "2" * 40, "1" * 40)
        for ran, why in ((push.Ran(128, b"", ""), "could not be compared"),
                         (push.Ran(1, b"", ""), "could not be read")):
            with self.subTest(why=why), \
                    mock.patch.object(hook, "git", return_value=ran), \
                    self.assertRaisesRegex(push.Refused, why):
                hook.facts(update, "trunk")

    def test_a_listing_that_fails_refuses_the_push_before_the_diffstat(self):
        new = self.commit("one", a="1\n")
        old = self.ok("-C", str(self.work), "rev-parse", "HEAD^")
        hook = push._Hook({"cfg": _cfg(self.tmp)._asdict(), "asked_repo": "x", "client": "c",
                           "repo": "github.com/acme/widgets", "verdict": "x"})
        real, calls = hook.git, []

        def cut_short(*args, **kwargs):
            calls.append(args)
            if "--name-only" in args:
                return push.Ran(None, b"", "")     # killed at its time limit
            return real(*args, **kwargs)
        with mock.patch.dict(os.environ, {"GIT_DIR": str(self.work / ".git")}), \
                mock.patch.object(hook, "git", cut_short), \
                self.assertRaisesRegex(push.Refused, "could not be read"):
            hook.facts(push.Update("refs/heads/topic", old, new), "trunk")
        self.assertIn(("diff-tree", "-r", "-z", "--name-only", old, new), calls)
        self.assertEqual([args for args in calls if "--numstat" in args], [])

    def test_a_result_that_cannot_be_written_is_told_and_logged(self):
        sha = self.commit("one")
        allow = self.answer

        def unwritable(ask):
            self.stream.unlink()
            self.stream.mkdir()
            return allow(ask)
        self.answer = unwritable
        run = self.push()
        self.settled()
        self.assertIn("the result (pushed) could not be recorded", run.stderr)
        self.assertEqual(self.upstream_ref(), sha)
        self.assertIs(self.log.call_args.kwargs["recorded"], False)


class ConcurrencyTests(_PushCase):
    """Pushes have a cap of their own, and one refresh of a repo runs at a time."""

    def test_pushes_at_their_cap_are_refused_unasked_and_fetch_is_served(self):
        self.commit("one")
        with mock.patch.object(gs, "_PUSH_SLOTS", threading.BoundedSemaphore(1)):
            gs._PUSH_SLOTS.acquire()
            self.assertPushRefused(self.push(), "too many pushes in flight "
                                                "(GIT_PUSH_CONCURRENCY_MAX=4)")
            self.assertEqual(self.bridge.asks, [])
            run = self.run_git("ls-remote", self.url)
            self.assertEqual(run.returncode, 0, run.stderr)
            gs._PUSH_SLOTS.release()
            self.assertEqual(self.push().returncode, 0)
        self.settled()

    def test_a_held_push_does_not_hold_a_fetch_slot(self):
        self.commit("one")
        served = []

        def answer(ask):
            # One request: a second could arrive before the first releases its slot.
            served.append(self.request("GET", base.ADVERTISE))
            return 200, {"decision": "deny", "reason": "no"}
        self.answer = answer
        with mock.patch.object(gs, "_SLOTS", threading.BoundedSemaphore(1)):
            self.push()
        [(status, _, body)] = served
        self.assertEqual(status, 200)
        # A refusal is a 200 too, with an ERR line for a body.
        self.assertNotIn(b"ERR ", body)
        self.assertIn(b"refs/heads/trunk", body)

    def test_two_advertisements_at_once_refresh_one_at_a_time(self):
        real, running, most = push._git, [0], [0]
        lock = threading.Lock()

        def tracked(args, *rest, **kwargs):
            if args[0] != "fetch":
                return real(args, *rest, **kwargs)
            with lock:
                running[0] += 1
                most[0] = max(most[0], running[0])
            time.sleep(0.3)
            try:
                return real(args, *rest, **kwargs)
            finally:
                with lock:
                    running[0] -= 1
        with mock.patch.object(push, "_git", tracked):
            threads = [threading.Thread(target=self.request, args=("GET", ADVERTISE))
                       for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(20)
        self.assertEqual(most[0], 1)

    def test_a_wait_for_the_refresh_lock_is_bounded(self):
        cfg = gs._push_config()._replace(refresh_timeout=0.2)
        lock = threading.Lock()
        with mock.patch.dict(push._locks, {"github.com/acme/widgets": lock}), lock:
            self.assertIn("still running",
                          push.refresh(cfg, "github.com/acme/widgets"))


class MirrorTests(_PushCase):
    """The refresh: it outlives its client, not its time limit, and heals the mirror."""

    REPO = "github.com/acme/widgets"

    def mirror_refs(self) -> str:
        return self.ok("-C", str(self.mirrors / "repos/acme/widgets.git"), "for-each-ref")

    def test_a_refresh_finishes_after_its_client_has_gone(self):
        started, release = threading.Event(), threading.Event()
        real = push._git

        def slow(args, *rest, **kwargs):
            if args[0] == "fetch":
                started.set()
                release.wait(20)
            return real(args, *rest, **kwargs)
        with mock.patch.object(push, "_git", slow):
            with socket.create_connection(self.service.server_address[:2], 10) as client:
                client.sendall(f"GET {ADVERTISE} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                self.assertTrue(started.wait(10))
            release.set()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if (self.mirrors / "repos/acme/widgets.git").exists() and self.mirror_refs():
                    break
                time.sleep(0.05)
        self.assertEqual(self.mirror_refs(), self.refs())

    def test_a_refresh_past_its_limit_is_killed_and_the_next_one_works(self):
        self.upstream.script = lambda h: time.sleep(3)
        cfg = gs._push_config()._replace(refresh_timeout=0.7)
        started = time.monotonic()
        self.assertIn("did not finish within 0.7 s", push.refresh(cfg, self.REPO))
        self.assertLess(time.monotonic() - started, 2.5)
        self.upstream.script = None
        self.assertIsNone(push.refresh(gs._push_config(), self.REPO))

    def test_a_mirror_that_cannot_be_made_or_read_says_so(self):
        cfg = gs._push_config()
        self.assertIsNone(push.advertise(cfg, "github.com/acme/absent"))
        with mock.patch.object(push, "advertise", return_value=None):
            status, headers, data = self.request("GET", ADVERTISE)
        self.assertRefused(status, headers, data, "the repo's mirror could not be read")
        (self.mirrors / "repos" / "gadgets").write_text("")
        self.assertIn("the mirror could not be made",
                      push.refresh(cfg, "github.com/gadgets/x"))

    def test_what_a_killed_git_left_does_not_stop_the_next_refresh(self):
        self.assertIsNone(push.refresh(gs._push_config(), self.REPO))
        mirror = self.mirrors / "repos/acme/widgets.git"
        self.ok("-C", str(self.github), "branch", "new", "trunk")
        left = [mirror / "packed-refs.lock", mirror / "refs/heads/new.lock",
                mirror / "objects/pack/tmp_pack_x"]
        for path in left:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("")
        self.assertIsNone(push.refresh(gs._push_config(), self.REPO))
        self.assertEqual([p for p in left if p.exists()], [])
        self.assertEqual(self.mirror_refs(), self.refs())

    def test_a_refresh_follows_force_deletion_and_no_tags(self):
        self.commit("one")
        self.ok("-C", str(self.work), "push", "-q", str(self.github), "HEAD:a", "HEAD:b",
                "HEAD:refs/tags/v1")
        self.assertIsNone(push.refresh(gs._push_config(), self.REPO))
        self.ok("-C", str(self.github), "update-ref", "refs/heads/a", "trunk")
        self.ok("-C", str(self.github), "branch", "-D", "b")
        self.ok("-C", str(self.github), "tag", "-d", "v1")
        self.assertIsNone(push.refresh(gs._push_config(), self.REPO))
        self.assertEqual(self.mirror_refs(), self.refs())

    def test_a_refresh_starts_no_maintenance(self):
        log = self.tmp / "trace"
        real = push._env
        with mock.patch.object(push, "_env", lambda *a, **k: {
                **real(*a, **k), "GIT_TRACE": str(log)}):
            self.assertIsNone(push.refresh(gs._push_config(), self.REPO))
        self.assertIn("fetch", log.read_text())
        env = push._env(gs._push_config())
        given = {env[f"GIT_CONFIG_KEY_{n}"]: env[f"GIT_CONFIG_VALUE_{n}"]
                 for n in range(int(env["GIT_CONFIG_COUNT"]))}
        self.assertEqual((given["gc.auto"], given["maintenance.auto"],
                          given["receive.autogc"]), ("0", "false", "false"))
        self.assertNotRegex(log.read_text(), r"run_command:.*(gc|maintenance)")
        # The bounds docker-compose.yml's memory cap for the service counts on.
        self.assertEqual({k: v for k, v in given.items() if k.startswith(("pack.", "core."))}, {
            "pack.threads": "1", "pack.windowMemory": "32m",
            "core.deltaBaseCacheLimit": "16m", "core.bigFileThreshold": "16m"})

    def test_the_formats_do_not_follow_gits_defaults(self):
        real = push._env
        self.commit("one")
        with mock.patch.object(push, "_env", lambda *a, **k: {
                **real(*a, **k), "GIT_DEFAULT_HASH": "sha256",
                "GIT_DEFAULT_REF_FORMAT": "reftable"}):
            self.assertIsNone(push.refresh(gs._push_config(), self.REPO))
            with push.workspace(gs._push_config()) as work:
                self.assertIsNone(push.clone(gs._push_config(), self.REPO, work))
                for repo in (self.mirrors / "repos/acme/widgets.git", f"{work}/repo.git"):
                    self.assertEqual(self.ok("-C", str(repo), "rev-parse", "--show-ref-format",
                                             "--show-object-format"), "files\nsha1")


class StartTests(unittest.TestCase):
    """No writable result stream or mirror volume, no start; leftovers are cleared."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_it_makes_the_stream_and_clears_a_stopped_services_clones(self):
        (self.tmp / "mirror/incoming/left").mkdir(parents=True)
        (self.tmp / "mirror/repos/acme").mkdir(parents=True)
        cfg = _cfg(self.tmp)
        (self.tmp / "audit.jsonl").write_text("kept\n")
        push.prepare(cfg)
        self.assertEqual((self.tmp / "audit.jsonl").read_text(), "kept\n")
        self.assertEqual(list((self.tmp / "mirror/incoming").iterdir()), [])
        self.assertTrue((self.tmp / "mirror/repos/acme").is_dir())

    def test_it_makes_the_stream_the_ingest_would_report_missing(self):
        push.prepare(_cfg(self.tmp))
        self.assertEqual((self.tmp / "audit.jsonl").read_bytes(), b"")

    def test_it_will_not_start_without_either(self):
        (self.tmp / "file").write_text("")
        for over in ({"stream_path": str(self.tmp / "absent" / "audit.jsonl")},
                     {"mirror_dir": str(self.tmp / "file")}):
            with self.subTest(over=over), self.assertRaisesRegex(SystemExit, "fail closed"):
                push.prepare(_cfg(self.tmp, **over))

    def test_main_prepares_before_it_serves(self):
        with mock.patch.object(gs, "BIND", "172.30.0.12"), \
                mock.patch.object(gs.push, "prepare", side_effect=SystemExit("no")), \
                mock.patch.object(gs.http.server, "ThreadingHTTPServer") as server, \
                self.assertRaises(SystemExit):
            gs.main()
        server.assert_not_called()


# A result stream writer, run beside proxies/git/push.py so that it imports that alone.
# The sleep holds open the moment between push.append's size check and its rename, where
# a second writer without the lock renames a fresh file over a full one. That moment is
# far shorter than the fsync beside it, so without the sleep two writers rarely meet in
# it, and the test rarely fails when the lock is gone.
_WRITER = """
import os, sys, time
import push
path, name, count, limit, backups = sys.argv[1], sys.argv[2], *map(int, sys.argv[3:])
push.STREAM_MAX_BYTES, push.STREAM_BACKUPS = limit, backups
rename = os.replace
def slow_rename(src, dst):
    time.sleep(0.001)
    rename(src, dst)
os.replace = slow_rename
print("ready", flush=True)
sys.stdin.readline()
for n in range(count):
    push.append(path, {"ts": 1.0, "stage": "git-push-result", "status": "pushed",
                       "result_token": f"{name}-{n}", "reason": "r"})
"""


class ResultStreamTests(unittest.TestCase):
    """The writer: whole lines from several processes, rotated by size, oldest dropped."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "audit.jsonl")

    def lines(self, *names: str) -> list[bytes]:
        return [line for name in names
                for line in Path(self.path + name).read_bytes().splitlines()]

    def test_two_writers_across_a_rotation_lose_none(self):
        # 200 lines of about 100 bytes, in files that hold about 20: nine rotations or
        # so, and 12 backups, so nothing is old enough to be dropped.
        writers = []
        for name in "ab":
            writer = self.enterContext(subprocess.Popen(  # noqa: S603 (sys.executable, fixed args)
                [sys.executable, "-B", "-c", _WRITER, self.path, name, "100", "2000", "12"],
                cwd=Path(push.__file__).parent, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, text=True))
            self.addCleanup(writer.kill)
            writers.append(writer)
        # Released only once both have started, so that they write at the same time.
        for writer in writers:
            self.assertEqual(writer.stdout.readline(), "ready\n")
        for writer in writers:
            writer.stdin.write("\n")
            writer.stdin.flush()
        for writer in writers:
            self.assertEqual(writer.wait(60), 0)
        rotated = [n for n in (f".{i}" for i in range(1, 13)) if os.path.exists(self.path + n)]
        self.assertIn(".1", rotated, "nothing rotated; the test proves nothing")
        rows = [cp.ingest._git_push_row(line) for line in self.lines("", *rotated)]
        self.assertNotIn(None, rows)
        self.assertEqual({r["result_token"] for r in rows},
                         {f"{name}-{n}" for name in "ab" for n in range(100)})
        self.assertEqual(len(rows), 200)

    def test_a_writer_waits_for_the_lock(self):
        with open(self.path + ".lock", "ab") as lock:
            push.fcntl.flock(lock, push.fcntl.LOCK_EX)
            writer = threading.Thread(target=push.append, args=(self.path, {"n": 1}))
            writer.start()
            writer.join(0.3)
            self.assertFalse(os.path.exists(self.path))
        writer.join(10)
        self.assertEqual(self.lines(""), [b'{"n": 1}'])

    def test_rotation_keeps_the_order_and_drops_past_the_backups(self):
        with mock.patch.object(push, "STREAM_MAX_BYTES", 10):
            for n in range(6):
                push.append(self.path, {"n": n})
        self.assertEqual([self.lines(s) for s in ("", ".1", ".2", ".3")],
                         [[b'{"n": 5}'], [b'{"n": 4}'], [b'{"n": 3}'], [b'{"n": 2}']])
        self.assertFalse(os.path.exists(self.path + ".4"))
        # The ingest follows them, and takes the lock file for no part of the stream.
        self.assertEqual([p for p, _ in cp.ingest._audit_log_files(self.path)],
                         [f"{self.path}{s}" for s in (".3", ".2", ".1", "")])

    def test_a_line_that_exactly_fills_the_file_does_not_rotate(self):
        with mock.patch.object(push, "STREAM_MAX_BYTES", 18):
            for n in range(3):
                push.append(self.path, {"n": n})
        self.assertEqual(self.lines(".1", ""), [b'{"n": 0}', b'{"n": 1}', b'{"n": 2}'])

    def test_a_line_cut_short_by_a_crash_does_not_take_the_next_with_it(self):
        Path(self.path).write_bytes(b'{"ts": 1')
        push.append(self.path, {"n": 1})
        self.assertEqual(self.lines(""), [b'{"ts": 1', b'{"n": 1}'])


if __name__ == "__main__":
    unittest.main()
