# SPDX-License-Identifier: Apache-2.0
"""Claims: one agent's hold on a task, to refine it while ``proposed`` or to do it while
``open``, the token that proves it, its expiry, the footprint it declares, and for the
work the branch it lands on. The checks and plain writes here, and the claims that
lapsed or were broken with nothing after them, worked out from the history; the moves
that take and end a claim are in ``agent_moves`` and ``operator_moves``."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import posixpath
import re
import secrets
import sqlite3
import time

import taskdb
import tasks
from taskdb import Refused

_CLAIM_SECONDS_MAX = 30 * 24 * 3600


def _claim_seconds(raw: str) -> int:
    try:
        seconds = int(raw)
    except ValueError:
        seconds = 0
    if not 0 < seconds <= _CLAIM_SECONDS_MAX:
        raise RuntimeError(f"TASKS_CLAIM_SECONDS={raw!r} is not a whole number of "
                           f"seconds from 1 to {_CLAIM_SECONDS_MAX}")
    return seconds


#: How long a claim lives without a write from its holder.
CLAIM_SECONDS = _claim_seconds(os.environ.get("TASKS_CLAIM_SECONDS", "14400"))

BRANCH_MAX = 200
PROGRESS_MAX = 500
FOOTPRINT_MAX = 50
PATH_MAX = 300

#: How long a claim that lapsed, or was broken, stays listed with nothing after it,
#: counted from when it ended: the inbox's quiet spell, so an untouched task turns quiet
#: before its listing ends (``task-registry/DESIGN.md``, "Claims").
LAPSED_SECONDS = 14 * 24 * 3600

#: Which kind of claim a task's state says a claim is (``CLAIMED_INTO``).
PHASES = {"proposed": "refine", "open": "work"}

#: The state each claim move takes a task into, by the state it was in: `claim_plan`
#: refines a ``proposed`` task and `claim_work` does an ``open`` one, and each takes a
#: task past its state back for rework. A state change ends a claim, so the task's
#: state says which kind a claim is.
CLAIMED_INTO = {"claim_plan": {"proposed": "proposed", "refined": "proposed"},
                "claim_work": {"open": "open", "landing": "open"}}

_BRANCH_RE = re.compile(r"[A-Za-z0-9._/-]+")


def now() -> float:
    return time.time()


def claimed_with(state: str) -> str | None:
    """The move that claims a task in ``state``; ``None`` for a state none does."""
    return next((move for move, into in CLAIMED_INTO.items() if state in into), None)


# --- what a claim carries --------------------------------------------------------

def check_branch(branch: object) -> str:
    """A branch name git would take, near enough: no spaces, no ``..``, no leading
    ``-`` that would read as an option."""
    if (not isinstance(branch, str) or not 0 < len(branch) <= BRANCH_MAX
            or not _BRANCH_RE.fullmatch(branch) or branch.startswith(("-", "/", "."))
            or branch.endswith(("/", ".", ".lock")) or ".." in branch or "//" in branch):
        raise Refused(f"{taskdb.quoted(branch)} is not a branch name")
    return branch


def footprint(paths: object) -> list[str]:
    """``paths`` as repo-relative paths, normalized: ``.`` is the whole repo. At least
    one, since a claim with none would overlap nothing: ``.`` says "not known yet"."""
    if not isinstance(paths, (list, tuple)) or not 0 < len(paths) <= FOOTPRINT_MAX:
        raise Refused(f"a footprint is a list of 1 to {FOOTPRINT_MAX} paths in the "
                      f"repo; ['.'] while they are not known")
    out = []
    for path in paths:
        if (not isinstance(path, str) or not 0 < len(path) <= PATH_MAX
                or any(ord(c) < 32 for c in path) or not taskdb.storable(path)):
            raise Refused(f"{taskdb.quoted(path)} is not a path in the repo")
        norm = posixpath.normpath(path)
        if norm == ".." or norm.startswith(("/", "../")):
            raise Refused(f"{taskdb.quoted(path)} is not a path in the repo")
        out.append(norm)
    return list(dict.fromkeys(out))


def _contains(outer: str, inner: str) -> bool:
    return outer in (".", inner) or inner.startswith(outer + "/")


def shared(theirs: list[str], mine: list[str]) -> list[str]:
    """The paths of ``theirs`` that overlap ``mine``: one path containing the other."""
    return [p for p in theirs if any(_contains(p, m) or _contains(m, p) for m in mine)]


# --- the live claim --------------------------------------------------------------

def live(conn: sqlite3.Connection, task: int) -> sqlite3.Row | None:
    """The claim on ``task`` if it has not expired. An expired row stays until the
    next claim sweeps it, but nothing treats it as held."""
    return conn.execute("SELECT * FROM claims WHERE task_id = ? AND expires_at > ?",
                        (task, now())).fetchone()


def check_holder(conn: sqlite3.Connection, row: sqlite3.Row, agent: str,
                 token: object) -> sqlite3.Row:
    """The live claim on the task, if ``agent`` holds it and ``token`` is its token.
    A refusal says who holds the task now, or that it is free."""
    claim = conn.execute("SELECT * FROM claims WHERE task_id = ?", (row["id"],)).fetchone()
    if claim is None or claim["expires_at"] <= now():
        mine = claim is not None and claim["holder"] == agent
        move = claimed_with(row["state"])
        now_ = (f"it is free to claim with {move}" if move is not None
                else f"it is {row['state']}")
        raise Refused(
            f"your claim on task {row['id']} lapsed; {now_}" if mine
            else f"you hold no claim on task {row['id']}; {now_}",
            {"holder": None, "state": row["state"]})
    if claim["holder"] != agent:
        raise Refused(f"task {row['id']} is held by {claim['holder']}",
                      {"holder": claim["holder"], "expires_at": claim["expires_at"]})
    if (not isinstance(token, str) or not taskdb.storable(token)
            or not hmac.compare_digest(_hash(token), claim["token_hash"])):
        raise Refused(f"that is not the token of the claim on task {row['id']}")
    return claim


def overlaps(conn: sqlite3.Connection, repo_id: int, task: int,
             paths: list[str]) -> list[dict]:
    """The other live claims in the repo whose footprint overlaps ``paths``: one
    path containing the other. Advisory: nothing is refused for an overlap."""
    found = []
    for other in conn.execute(
            "SELECT c.*, t.title FROM claims c JOIN tasks t ON t.id = c.task_id "
            "WHERE t.repo_id = ? AND c.task_id != ? AND c.expires_at > ? "
            "ORDER BY c.task_id", (repo_id, task, now())):
        common = shared(json.loads(other["footprint"]), paths)
        if common:
            found.append({"task": other["task_id"], "title": other["title"],
                          "holder": other["holder"], "branch": other["branch"],
                          "paths": common})
    return found


def open_blockers(conn: sqlite3.Connection, task: int) -> list[dict]:
    return [{"id": r["id"], "title": r["title"], "state": r["state"]}
            for r in conn.execute(
                "SELECT t.id, t.title, t.state FROM blockers b JOIN tasks t "
                "ON t.id = b.blocker_id WHERE b.task_id = ? AND t.state != 'closed' "
                "ORDER BY t.id", (task,))]


# --- plain writes: checked by the caller -----------------------------------------

def take(conn: sqlite3.Connection, task: int, agent: str, branch: str | None,
         paths: list[str]) -> tuple[str, float]:
    """Insert the claim and return its token, which is kept nowhere, and expiry."""
    sweep(conn)
    token = secrets.token_urlsafe(32)
    claimed_at = now()
    conn.execute(
        "INSERT INTO claims(task_id, holder, branch, token_hash, footprint, progress, "
        "claimed_at, expires_at) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)",
        (task, agent, branch, _hash(token), json.dumps(paths), claimed_at,
         claimed_at + CLAIM_SECONDS))
    return token, claimed_at + CLAIM_SECONDS


def renew(conn: sqlite3.Connection, task: int, progress: str | None,
          branch: str | None, paths: list[str] | None) -> float:
    """Write what is given and push the expiry out; the task's revision stays
    (``task-registry/DESIGN.md``, "States")."""
    expires_at = now() + CLAIM_SECONDS
    conn.execute(
        "UPDATE claims SET progress = COALESCE(?, progress), "
        "branch = COALESCE(?, branch), footprint = COALESCE(?, footprint), "
        "expires_at = ? WHERE task_id = ?",
        (progress, branch, None if paths is None else json.dumps(paths), expires_at,
         task))
    return expires_at


def end(conn: sqlite3.Connection, task: int) -> None:
    conn.execute("DELETE FROM claims WHERE task_id = ?", (task,))


def ended(claim: sqlite3.Row) -> dict:
    """What a history row keeps of a claim that ends, so the branch to land survives
    the claim. A claim to refine a task has no branch, and the row no key for one."""
    kept = {"holder": claim["holder"], "footprint": json.loads(claim["footprint"])}
    if claim["branch"] is not None:
        kept["branch"] = claim["branch"]
    return kept


def sweep(conn: sqlite3.Connection) -> None:
    """End every expired claim, under the registry's name, bumping the task's revision
    as any ending does."""
    for row in conn.execute("SELECT * FROM claims WHERE expires_at <= ?",
                            (now(),)).fetchall():
        end(conn, row["task_id"])
        revision = tasks.update(conn, row["task_id"], {})
        taskdb.record(conn, taskdb.REGISTRY, "lapse", row["task_id"], revision=revision,
                      expired_at=row["expires_at"], **ended(row))


# --- claims nothing has followed -------------------------------------------------

# Where a walk back through a task's history stops: a write that ends a claim, or one
# that sets the state. Taking a claim also sets it, and needs no stop: no claim is live
# at the take, so that claim's own ending comes after it and the walk reaches it first.
# A store from before plans (schema 1) recorded `submit_work` as `submit`, and history
# is never rewritten. A new action that ends a claim or sets the state belongs here.
_ENDING = frozenset({"lapse", "release", "send_back", "submit_plan", "submit_work",
                     "submit", "break_claim"})
_SETTING = frozenset({"create", "propose", "approve"})


def last_stop(conn: sqlite3.Connection, task: int,
              before: int | None = None) -> tuple[sqlite3.Row, dict] | None:
    """The latest history row of ``task``, older than entry ``before`` if given, that
    ends a claim or changes the state, with what it recorded; ``None`` for none."""
    for row in conn.execute("SELECT id, ts, action, task_id, detail FROM history "
                            "WHERE task_id = ? AND (? IS NULL OR id < ?) "
                            "ORDER BY id DESC", (task, before, before)):
        detail = json.loads(row["detail"])
        if (row["action"] in _ENDING or row["action"] in _SETTING
                or (row["action"] == "move" and detail["before"] != detail["state"])):
            return row, detail
    return None


def lapsed(conn: sqlite3.Connection, repo_id: int | None = None) -> list[dict]:
    """The claims that lapsed or were broken, in one repo or all, that nothing has
    followed: no claim since, no hand-in, release or send back, no change of state.
    That is a task whose claim expired and was not swept, or one with no claim whose
    latest stop (``last_stop``) is a ``lapse`` or a ``break_claim``. Each ended within
    ``LAPSED_SECONDS``, a lapse when it expired however late it was swept; newest first,
    each with its task as it is now, the claim's holder, phase, branch and last
    progress line, when it ended, and ``ended``: ``lapsed`` or ``broken``. From the
    history, only a claim's own fields: never a body, a plan or a note."""
    current = now()
    cutoff = current - LAPSED_SECONDS
    in_repo = "(:repo IS NULL OR t.repo_id = :repo)"
    found = [_lapsed(row, row["holder"], row["branch"], row["progress"], row["expires_at"],
                     "lapsed")
             for row in conn.execute(
                 "SELECT c.*, t.title, t.state, r.name AS repo FROM claims c "  # noqa: S608
                 "JOIN tasks t ON t.id = c.task_id JOIN repos r ON r.id = t.repo_id "
                 f"WHERE c.expires_at <= :now AND c.expires_at > :cutoff AND {in_repo}",
                 {"now": current, "cutoff": cutoff, "repo": repo_id})]
    # A lapse is swept after it expired, so its row is no older than the expiry; each
    # task this finds has such a row, so it has a stop.
    for row in conn.execute(
            "SELECT t.id AS task_id, t.title, t.state, r.name AS repo "  # noqa: S608
            "FROM tasks t JOIN repos r ON r.id = t.repo_id "
            f"WHERE {in_repo} AND NOT EXISTS (SELECT 1 FROM claims c "
            "WHERE c.task_id = t.id) AND EXISTS (SELECT 1 FROM history h "
            "WHERE h.task_id = t.id AND h.action IN ('lapse', 'break_claim') "
            "AND h.ts > :cutoff)", {"cutoff": cutoff, "repo": repo_id}):
        entry, detail = last_stop(conn, row["task_id"])
        if entry["action"] not in ("lapse", "break_claim"):
            continue
        broken = entry["action"] == "break_claim"
        at = entry["ts"] if broken else detail["expired_at"]
        # A refine claim's ending recorded no branch.
        if at > cutoff:
            found.append(_lapsed(row, detail["holder"], detail.get("branch"),
                                 _progress(conn, entry), at,
                                 "broken" if broken else "lapsed"))
    return sorted(found, key=lambda e: (e["lapsed_at"], e["task"]), reverse=True)


def _lapsed(task: sqlite3.Row, holder: str, branch: str | None, progress: str | None,
            at: float, ended: str) -> dict:
    return {"task": task["task_id"], "repo": task["repo"], "title": task["title"],
            "state": task["state"], "holder": holder, "phase": PHASES[task["state"]],
            "branch": branch, "progress": progress, "lapsed_at": at, "ended": ended}


def _progress(conn: sqlite3.Connection, ending: sqlite3.Row) -> str | None:
    """The last progress line the claim ``ending`` ended was given, from the updates
    since the stop before it: that claim's own, and no earlier claim's."""
    stop = last_stop(conn, ending["task_id"], before=ending["id"])
    for row in conn.execute(
            "SELECT detail FROM history WHERE task_id = ? AND action = 'update' "
            "AND id > ? AND id < ? ORDER BY id DESC",
            (ending["task_id"], 0 if stop is None else stop[0]["id"], ending["id"])):
        progress = json.loads(row["detail"]).get("progress")
        if progress is not None:
            return progress
    return None


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
