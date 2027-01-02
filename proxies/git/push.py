# SPDX-License-Identifier: Apache-2.0
"""The push half of the git service: receive, decide, then push upstream.

``app.py`` imports this for its two receive-pack routes, and git runs it, as the
``pre-receive`` hook of a throwaway clone, in a process of its own. In order:

  refresh     a bare mirror of the repo's branches, fetched from GitHub
  advertise   the mirror's branches, to the agent's git
  clone       a throwaway clone that borrows the mirror's objects
  receive     ``git receive-pack`` in that clone, which checks the pack and runs
  hook        the refusals, the question on ``POST /git/push``, and on an allow the
              push upstream and its one result line

Stock git does the packs, the checks and the refs. Every git process here is started
with an environment of its own (``_env``): no redirect is followed, github.com is
reached through the egress proxy alone, and a token is in the environment of the one
command that needs it, never in an argument. Why it is shaped this way:
proxies/git/DESIGN.md, "The push half".
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import resource
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import NamedTuple

import shared

#: What ``POST /git/push`` takes, in characters: control-plane/holds.py's caps, held
#: equal by tests/test_git_push.py. Over one is a refusal there, so the lists and
#: strings are cut here.
REF_MAX = 255
SUBJECTS_MAX = 20
SUBJECT_MAX = 100
PATHS_MAX = 20
PATH_MAX = 120
#: How many updates of a push of several the question carries. The push is refused
#: either way; this keeps its question inside the listener's body cap, past which the
#: refusal would leave no audit row.
_UPDATES_ASKED = 10

HEADS = "refs/heads/"
_ZERO = "0" * 40
#: git's empty tree, which every repo has without storing it.
_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
#: How long one of the hook's local git reads may take.
_READ_TIMEOUT = 120.0
#: How much memory git may take to list the paths a push changes, in bytes. It holds
#: every one before it prints any, and both versions of each directory it compares: 482
#: bytes of objects can name 1,000,000 paths, 385 MiB in git. Measured with git 2.47.3,
#: this admits about 100,000 changed files with 8-character paths, or 47,000 at 208,
#: and a change in a directory whose tree object is up to about 10 MiB, less in some
#: pack layouts. Four pushes at the limit are estimated at 450 MiB at most, hooks
#: included, of the container's 512: a sum of separate peaks, without the server.
_LISTING_MEMORY = 32 << 20

#: The result stream: rotated past this many bytes, keeping this many old files, which
#: control-plane/ingest.py drains oldest first.
STREAM_MAX_BYTES = 1 << 20
STREAM_BACKUPS = 3


class Config(NamedTuple):
    """The settings the push half needs, from ``app.py``'s, and handed to the hook as
    JSON in its environment. It names the secrets directory and holds no token."""
    control_url: str
    control_timeout: float
    proxy_url: str
    origin: str               # https://github.com
    upstream_timeout: float   # one lookup
    refresh_timeout: float    # one whole mirror refresh
    push_timeout: float       # one whole push upstream
    secrets_dir: str
    mirror_dir: str
    stream_path: str


class Ran(NamedTuple):
    code: int | None          # None when it was killed at its time limit
    out: bytes
    err: str


# ── running git ────────────────────────────────────────────────────────────

def _env(cfg: Config, *, token: str | None = None,
         settings: tuple[tuple[str, str], ...] = ()) -> dict[str, str]:
    """A git process's whole environment. Nothing is inherited but PATH, so no proxy
    variable, no user config and no credential helper reaches git."""
    config = [
        ("http.proxy", cfg.proxy_url),
        ("http.followRedirects", "false"),
        ("credential.helper", ""),
        # Maintenance detaches: it would outlive the refresh's time bound and run beside
        # clones that borrow the mirror's objects.
        ("gc.auto", "0"), ("maintenance.auto", "false"), ("receive.autogc", "false"),
        # The container's memory cap is shared with fetches.
        ("pack.threads", "1"), ("pack.windowMemory", "32m"),
        ("core.deltaBaseCacheLimit", "16m"), ("core.bigFileThreshold", "16m"),
        *settings]
    if token is not None:
        config.append((f"http.{cfg.origin}/.extraHeader",
                       f"Authorization: Basic {shared.basic(token)}"))
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": "/nonexistent",
           "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_CONFIG_COUNT": str(len(config))}
    for n, (key, value) in enumerate(config):
        env[f"GIT_CONFIG_KEY_{n}"], env[f"GIT_CONFIG_VALUE_{n}"] = key, value
    return env


def _git(args: list[str], env: dict[str, str], timeout: float,
         cwd: str | None = None, token: str | None = None,
         data_limit: int | None = None) -> Ran:
    """One git command, killed with every process it started at ``timeout``. A session
    of its own also leaves it no terminal to prompt on. ``token`` is the one ``env``
    gives it: GitHub's words are in both streams, so it is hidden in both.
    ``data_limit`` caps git's own memory, in bytes, and not the packs it maps to read, as
    RLIMIT_AS would. Only the hook may pass it: ``preexec_fn`` can deadlock in a process
    with other threads, as the server is."""
    limited = None if data_limit is None else (
        lambda: resource.setrlimit(resource.RLIMIT_DATA, (data_limit, data_limit)))
    proc = subprocess.Popen(["git", *args], env=env, cwd=cwd,  # noqa: S603, S607
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True,
                            preexec_fn=limited)
    try:
        out, err = proc.communicate(timeout=timeout)
        code: int | None = proc.returncode
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, err = proc.communicate()
        code = None
    if token is not None:
        # Only then: as text, a large diffstat can take several times its size.
        out = shared.hide(out.decode("utf-8", "surrogateescape"), token).encode(
            "utf-8", "surrogateescape")
    return Ran(code, out, shared.hide(err.decode("utf-8", "replace"), token))


def _upstream_why(cfg: Config, owner: str, ran: Ran, timeout: float) -> str:
    """Why a command that dialled GitHub failed, for the agent."""
    host = cfg.origin.partition("://")[2]
    if ran.code is None:
        return f"{host} did not finish within {timeout:g} s"
    said = shared.one_line(ran.err.strip())
    if "CONNECT" in said:
        said += (f" ({host} needs an allow for client class `git`: an egress card's "
                 f"lease or rule, or the rules view)")
    elif "could not read Username" in said:
        said = (f"the repo does not exist, or it is private and {owner}.read, in the git "
                f"secrets directory, is missing or does not reach it")
    elif "mismatched algorithms: client sha1; server sha256" in said:
        return ("a push to a SHA-256 repo is not supported, as the service's push mirror "
                "holds SHA-1 objects only; fetches from it work")
    return f"{host} could not be read: {said}"


# ── the mirror ─────────────────────────────────────────────────────────────

_locks_guard = threading.Lock()
_locks: dict[str, threading.Lock] = {}


def _split(repo: str) -> tuple[str, str]:
    _, owner, name = repo.split("/")
    return owner, name


def _url(cfg: Config, repo: str) -> str:
    return "{}/{}/{}.git".format(cfg.origin, *_split(repo))


def _mirror(cfg: Config, repo: str) -> Path:
    owner, name = _split(repo)
    return Path(cfg.mirror_dir, "repos", owner, f"{name}.git")


def _incoming(cfg: Config) -> Path:
    return Path(cfg.mirror_dir, "incoming")


def prepare(cfg: Config) -> None:
    """Before serving: the result stream can be written and the mirror volume used, or
    the service does not start. A push whose result could not be recorded must not be
    possible. Clones left by a stopped service are cleared."""
    try:
        with open(cfg.stream_path, "ab"), open(f"{cfg.stream_path}.lock", "ab"):
            pass
        shutil.rmtree(_incoming(cfg), ignore_errors=True)
        _incoming(cfg).mkdir(parents=True, exist_ok=True)
        Path(cfg.mirror_dir, "repos").mkdir(exist_ok=True)
    except OSError as exc:
        raise SystemExit(f"git-service: cannot write the push result stream or the mirror "
                         f"volume ({exc}). Refusing to start (fail closed).") from None


def _sweep(mirror: Path) -> None:
    """Remove what a git killed mid-write left: a lock file, which would fail every
    refresh after it, and partial packs. The caller holds the mirror's lock, and
    nothing else writes a mirror."""
    for stale in (*mirror.glob("*.lock"), *(mirror / "refs").rglob("*.lock"),
                  *(mirror / "objects" / "pack").glob("tmp_*")):
        stale.unlink(missing_ok=True)


def refresh(cfg: Config, repo: str) -> str | None:
    """Bring the repo's mirror up to date with GitHub's branches, or say why not. One
    refresh of a repo at a time. It runs to its end, or its time limit, whether or not
    the client is still there, so a retry finds the work done."""
    owner, _ = _split(repo)
    mirror = _mirror(cfg, repo)
    with _locks_guard:
        lock = _locks.setdefault(repo, threading.Lock())
    if not lock.acquire(timeout=cfg.refresh_timeout):
        return "another push's refresh of this repo is still running; try again"
    try:
        # Also after a first init that was cut short: init on a repo changes nothing.
        # The formats are what this file reads (`_ZERO`, `_sweep`), whatever git's defaults.
        made = _git(["init", "-q", "--bare", "--template=", "--object-format=sha1",
                     "--ref-format=files", str(mirror)], _env(cfg), _READ_TIMEOUT)
        if made.code != 0:
            return f"the mirror could not be made: {shared.one_line(made.err)}"
        _sweep(mirror)
        token = shared.token(cfg.secrets_dir, owner, "read")
        ran = _git(["fetch", "-q", "--prune", "--no-tags",
                    _url(cfg, repo), f"+{HEADS}*:{HEADS}*"],
                   _env(cfg, token=token), cfg.refresh_timeout, cwd=str(mirror),
                   token=token)
    finally:
        lock.release()
    return None if ran.code == 0 else _upstream_why(cfg, owner, ran, cfg.refresh_timeout)


def advertise(cfg: Config, repo: str) -> bytes | None:
    """The receive-pack advertisement of the mirror's branches, or None."""
    ran = _git(["receive-pack", "--stateless-rpc", "--http-backend-info-refs",
                str(_mirror(cfg, repo))], _env(cfg), _READ_TIMEOUT)
    return ran.out if ran.code == 0 else None


# ── receiving ──────────────────────────────────────────────────────────────

def workspace(cfg: Config) -> tempfile.TemporaryDirectory:
    """A directory for one push, on the mirror volume: /tmp is memory."""
    return tempfile.TemporaryDirectory(dir=_incoming(cfg), ignore_cleanup_errors=True)


def clone(cfg: Config, repo: str, work: str) -> str | None:
    """The throwaway clone in ``work``, with the hook beside it, or why not."""
    ran = _git(["clone", "-q", "--bare", "--shared", "--template=", "--ref-format=files",
                str(_mirror(cfg, repo)), os.path.join(work, "repo.git")],
               _env(cfg), _READ_TIMEOUT)
    if ran.code != 0:
        return "the repo's mirror could not be read; push again"
    hook_path = Path(work, "hooks", "pre-receive")
    hook_path.parent.mkdir()
    hook_path.write_text(f"#!/bin/sh\nexec {shlex.join([sys.executable, __file__])}\n")
    hook_path.chmod(0o755)
    return None


def receive(cfg: Config, asked_repo: str, repo: str, client: str, work: str,
            body, stderr) -> subprocess.Popen:
    """``git receive-pack`` over the request ``body``; its stdout is the answer. The
    caller must read that to its end: a full pipe would stop the hook, which may be
    pushing."""
    env = _env(cfg, settings=(("transfer.fsckObjects", "true"),
                              # Small packs too stay packed: unpacked, each object is a
                              # file of its own, many times the pack's size.
                              ("receive.unpackLimit", "1"),
                              # Otherwise git runs the hook for a shallow client's push
                              # and rejects it after, though the hook has landed it.
                              ("receive.shallowUpdate", "true"),
                              ("core.hooksPath", os.path.join(work, "hooks"))))
    env["DOCKADE_PUSH"] = json.dumps({
        "cfg": cfg._asdict(), "asked_repo": asked_repo, "repo": repo, "client": client,
        "verdict": os.path.join(work, "verdict")})
    return subprocess.Popen(["git", "receive-pack", "--stateless-rpc",  # noqa: S603, S607
                             os.path.join(work, "repo.git")], env=env, stdin=body,
                            stdout=subprocess.PIPE, stderr=stderr)


def verdict(work: str) -> dict | None:
    """What the hook settled, for the log, or None when nobody has audited this push's
    refusal: the hook never ran, or refused before its question."""
    try:
        return json.loads(Path(work, "verdict").read_text())
    except (OSError, ValueError):
        return None


# ── the hook ───────────────────────────────────────────────────────────────

#: What to try when git cannot read the history of what was pushed.
_SHALLOW = ("; if yours is a shallow clone, it may lack commits that are on no branch on "
            "GitHub now: run git fetch --unshallow, then push again")
_UNREADABLE = f"the pushed commits could not be read{_SHALLOW}"


class Refused(Exception):
    """A push the hook refuses, with why."""


class Update(NamedTuple):
    ref: str
    old: str
    new: str


class _Hook:
    """One ``pre-receive`` run. Its working directory is the clone, and its git
    commands see the pushed objects, which git has quarantined."""

    def __init__(self, given: dict):
        self.cfg = Config(**given["cfg"])
        self.repo, self.asked_repo = given["repo"], given["asked_repo"]
        self.client, self.verdict_path = given["client"], given["verdict"]
        self.owner, _ = _split(self.repo)

    def git(self, *args: str, token: str | None = None,
            timeout: float = _READ_TIMEOUT, data_limit: int | None = None) -> Ran:
        # The hook's environment names the clone and the quarantine. It also names a
        # shallow client's boundary, at which git would cut the history: the card would
        # count too few commits and diff against nothing, and GitHub refuse the push.
        inherited = {k: v for k, v in os.environ.items() if k != "GIT_SHALLOW_FILE"}
        return _git(list(args), {**inherited, **_env(self.cfg, token=token)}, timeout,
                    token=token, data_limit=data_limit)

    def read(self, *args: str) -> bytes:
        ran = self.git(*args)
        if ran.code != 0:
            raise Refused(_UNREADABLE)
        return ran.out

    def check_listable(self, base: str, new: str) -> None:
        """Refuse a push whose changed paths do not fit in ``_LISTING_MEMORY``. The
        numstat cannot run under that limit itself: it reads the files too, and one large
        text file would pass it."""
        ran = self.git("diff-tree", "-r", "-z", "--name-only", base, new,
                       data_limit=_LISTING_MEMORY)
        if ran.code == 0:
            return
        if "out of memory" in ran.err.lower():
            raise Refused("the push touches more files than the service can list for a card, "
                          "by the number changed or the size of a directory; if many files "
                          "changed, splitting it into pushes of smaller commits can help")
        raise Refused(_UNREADABLE)

    def settle(self, event: str, **fields) -> None:
        """Say that no further question is owed for this push, and what to log."""
        Path(self.verdict_path).write_text(json.dumps({"event": event, **fields}))

    def run(self, lines: bytes) -> int:
        try:
            self.decide(lines)
        except Refused as why:
            say(str(why))
            return 1
        return 0

    def decide(self, lines: bytes) -> None:
        updates = _updates(lines)
        default, current = self.lookup(updates[0].ref)
        never = refusal(updates, default)
        if never is not None:
            answer = self.ask(updates, default, NOTHING_READ)
            if isinstance(answer, dict) and answer["decision"] == "allow":
                self.record(answer, "failed", "refused by the git service after the allow")
            self.settle("push-refused", why=never)
            raise Refused(never)
        [update] = updates
        if current != update.old:
            raise Refused(f"{update.ref} has moved on GitHub since this push began; fetch, "
                          f"then push again")
        facts = self.facts(update, default)
        say(f"asking whether {update.ref} {update.old[:12]}..{update.new[:12]}"
            f"{' (forced)' if facts['force'] else ''} may be pushed; if it needs approval, "
            f"this command returns once it is answered or the wait runs out")
        answer = self.ask(updates, default, facts)
        if isinstance(answer, str) or answer["decision"] != "allow":
            why = answer if isinstance(answer, str) else answer["reason"]
            self.settle("push-refused", why=why)
            raise Refused(f"push refused: {why}")
        self.land(update, answer)

    def lookup(self, ref: str) -> tuple[str | None, str]:
        """GitHub's default branch, by its short name, and the SHA ``ref`` has there
        now, all zeros when it has none."""
        ran = self.git("ls-remote", "--symref", _url(self.cfg, self.repo), "HEAD", ref,
                       token=shared.token(self.cfg.secrets_dir, self.owner, "read"),
                       timeout=self.cfg.upstream_timeout)
        if ran.code != 0:
            why = _upstream_why(self.cfg, self.owner, ran, self.cfg.upstream_timeout)
            self.settle("push-refused", why=why, upstream="lookup")
            raise Refused(why)
        default, current = None, _ZERO
        for line in ran.out.decode("utf-8", "replace").splitlines():
            value, _, name = line.partition("\t")
            if name == "HEAD" and value.startswith(f"ref: {HEADS}"):
                default = value[len(f"ref: {HEADS}"):]
            elif name == ref:
                current = value
        return default, current

    def facts(self, update: Update, default: str) -> dict:
        """What the card shows, read from the objects received."""
        _, old, new = update
        force = False
        if old != _ZERO:
            ancestor = self.git("merge-base", "--is-ancestor", old, new)
            if ancestor.code not in (0, 1):
                raise Refused(f"the pushed commits could not be compared with the "
                              f"branch{_SHALLOW}")
            force, base = ancestor.code == 1, old
        else:
            # With no common commit, everything in the new branch is new.
            found = self.git("merge-base", f"{HEADS}{default}", new)
            base = found.out.decode().strip() if found.code == 0 else _EMPTY_TREE
        self.check_listable(base, new)
        fresh = (new, "--not", "--branches")    # the clone's branches are GitHub's
        subjects = self.read("log", "-z", "--format=%s", f"--max-count={SUBJECTS_MAX}", *fresh)
        return {"force": force,
                "commits": int(self.read("rev-list", "--count", *fresh)),
                "subjects": [cut(s, SUBJECT_MAX) for s in subjects.split(b"\0")[:-1]],
                "diffstat": diffstat(self.read("diff-tree", "-r", "-z", "--numstat",
                                               base, new))}

    def ask(self, updates: list[Update], default: str | None, facts: dict) -> dict | str:
        answer = shared.question(self.cfg.control_url, self.cfg.control_timeout, "/git/push", {
            "client": self.client, "repo": self.asked_repo, "default_branch": default,
            # A ref over the cap is refused, and stays over it cut to one character more.
            "updates": [{**u._asdict(), "ref": u.ref[:REF_MAX + 1]}
                        for u in updates[:_UPDATES_ASKED]], **facts})
        if (isinstance(answer, dict) and answer["decision"] == "allow"
                and not (isinstance(answer.get("result_token"), str)
                         and answer["result_token"])):
            return "the control plane's answer was malformed"
        return answer

    def land(self, update: Update, answer: dict) -> None:
        """The allowed push, upstream, and its one result line whatever happens."""
        status, reason, told, github = ("failed", "the git service failed during the push",
                                        "it may have landed; fetch to see", "")
        try:
            status, reason, told, github = self.push(update)
        finally:
            recorded = self.record(answer, status, reason)
            self.settle("push-result", status=status, why=reason, github=github,
                        approval_id=answer.get("id"), recorded=recorded)
        if status != "pushed":
            raise Refused(f"allowed, but {reason}: {told}")
        say(f"allowed, and {update.ref} is now {update.new[:12]} on GitHub")

    def push(self, update: Update) -> tuple[str, str, str, str]:
        """(status, the line's fixed reason, what the agent is told, GitHub's words)."""
        token = shared.token(self.cfg.secrets_dir, self.owner, "write")
        if token is None:
            return "failed", "no write token could be read", f"{self.owner}.write is gone", ""
        # An all-zero old, a new branch, holds only while GitHub has no such ref.
        ran = self.git("push", "--porcelain",
                       f"--force-with-lease={update.ref}:{update.old}",
                       _url(self.cfg, self.repo), f"{update.new}:{update.ref}",
                       token=token, timeout=self.cfg.push_timeout)
        github = shared.one_line(f"{ran.err} {ran.out.decode('utf-8', 'replace')}".strip())
        if ran.code == 0:
            return "pushed", "the branch is updated on GitHub", "", github
        if ran.code is None:
            return ("failed", f"the push was stopped at its limit of "
                    f"{self.cfg.push_timeout:g} s", "it may have landed; fetch to see", github)
        if b"(stale info)" in ran.out:
            return ("rejected", "the branch moved on GitHub while the push waited",
                    "fetch, then push again", github)
        if b"\n!" in ran.out:
            return "rejected", "GitHub refused the update", github, github
        return ("failed", "the push to GitHub did not complete",
                f"{github} (fetch to see whether it landed)", github)

    def record(self, answer: dict, status: str, reason: str) -> bool:
        try:
            append(self.cfg.stream_path, {
                "ts": time.time(), "stage": "git-push-result",
                "result_token": answer["result_token"], "status": status, "reason": reason})
        except OSError as exc:
            say(f"the result ({status}) could not be recorded: {exc}")
            return False
        return True


#: The facts of a push refused whatever they are.
NOTHING_READ = {"force": False, "commits": 0, "subjects": [],
                "diffstat": {"files": 0, "insertions": 0, "deletions": 0, "paths": []}}


def say(text: str) -> None:
    """A line to the agent: git relays the hook's stderr as `remote:`."""
    print(shared.one_line(f"dockade git service: {text}"), file=sys.stderr, flush=True)


def _updates(lines: bytes) -> list[Update]:
    updates = []
    for line in lines.split(b"\n")[:-1]:
        try:
            old, new, ref = line.split(b" ", 2)
            updates.append(Update(ref.decode(), old.decode(), new.decode()))
        except ValueError:
            raise Refused("a ref name that is not UTF-8, or has a newline in it, is "
                          "refused") from None
    return updates


def refusal(updates: list[Update], default: str | None) -> str | None:
    """Why this push is refused whatever the control plane answers, or None. The
    control plane refuses the same (``holds._push_error``), case-folded as here."""
    if len(updates) != 1:
        return f"a push carries one ref update, not {len(updates)}; push each ref alone"
    [update] = updates
    if not update.ref.startswith(HEADS):
        return "only a branch may be pushed; tags and other refs are refused"
    if update.new == _ZERO:
        return "a push may not delete a branch"
    if default is None:
        return "the repo has no default branch on GitHub, so a push to it could not be told"
    if update.ref[len(HEADS):].casefold() in ("main", default.casefold()):
        return "main and the default branch are never pushed to; push a branch"
    return None


def cut(raw: bytes, limit: int) -> str:
    """git's bytes as text of at most ``limit`` characters, a cut one ending in an
    ellipsis. Replaced, not escaped: a lone surrogate would refuse the whole push."""
    text = raw.decode("utf-8", "replace")
    return text if len(text) <= limit else text[:limit - 1] + "\u2026"


def diffstat(numstat: bytes) -> dict:
    """``git diff-tree --numstat -z`` as the question carries it: whole counts, and the
    first paths. A binary file's counts are `-` there and null here."""
    files = []
    for entry in numstat.split(b"\0")[:-1]:
        added, removed, path = entry.split(b"\t", 2)
        files.append((None if added == b"-" else int(added),
                      None if removed == b"-" else int(removed), path))
    return {"files": len(files),
            "insertions": sum(a or 0 for a, _, _ in files),
            "deletions": sum(r or 0 for _, r, _ in files),
            "paths": [{"path": cut(p, PATH_MAX), "insertions": a, "deletions": r}
                      for a, r, p in files[:PATHS_MAX]]}


# ── the result stream ──────────────────────────────────────────────────────

def append(path: str, record: dict) -> None:
    """One line on the result stream, synced. Several hooks may write at once, so the
    rotation and the append are under one file lock."""
    line = json.dumps(record).encode() + b"\n"
    with open(f"{path}.lock", "ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with contextlib.suppress(FileNotFoundError):
            if os.path.getsize(path) + len(line) > STREAM_MAX_BYTES:
                for n in range(STREAM_BACKUPS - 1, 0, -1):
                    with contextlib.suppress(FileNotFoundError):
                        os.replace(f"{path}.{n}", f"{path}.{n + 1}")
                os.replace(path, f"{path}.1")
        with open(path, "a+b") as stream:
            if stream.seek(0, os.SEEK_END):
                stream.seek(-1, os.SEEK_END)
                if stream.read(1) != b"\n":
                    line = b"\n" + line      # a writer killed mid-line lost only its own
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())


if __name__ == "__main__":
    # git relays a hook's stdout to the agent too, and this one's lines go by stderr.
    sys.stdout = open(os.devnull, "w")  # noqa: SIM115
    sys.exit(_Hook(json.loads(os.environ["DOCKADE_PUSH"])).run(sys.stdin.buffer.read()))
