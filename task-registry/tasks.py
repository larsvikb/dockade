# SPDX-License-Identifier: Apache-2.0
"""Tasks: their fields and states, how they relate, and the plain writes.

The checks here hold for every writer. The writes (``insert``, ``update``,
``set_blockers``, ``add_blockers``) check nothing but one invariant of state, that no task opens with
its plan's decisions unanswered: ``agent_moves`` and ``operator_moves`` call them after
their checks, and a surface for agents calls ``agent_moves`` and ``reads``, never
these."""
from __future__ import annotations

import re
import sqlite3
import time

import taskdb
from taskdb import Missing, Refused, Stale

STATES = ("proposed", "refined", "open", "landing", "deferred", "closed")
SEVERITIES = ("high", "medium", "low")
KINDS = ("finding", "question", "improvement")

TITLE_MAX = 200
BODY_MAX = 32_000

REPO_NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
# host/owner/repo, or host/group/subgroup/repo on a forge with groups: never an owner
# alone, which would scope anything keyed on it to every repo the owner has.
REMOTE_RE = re.compile(r"[A-Za-z0-9.-]+(/[A-Za-z0-9._-]+){2,4}")


# --- fields ----------------------------------------------------------------------

def check_fields(title: object = None, body: object = None, severity: object = None,
                 kind: object = None) -> None:
    """Refuse a field outside its bounds. ``None`` is "not given" and passes."""
    if title is not None and not (isinstance(title, str) and title.strip()
                                  and len(title) <= TITLE_MAX and taskdb.storable(title)):
        raise Refused(f"a title is 1 to {TITLE_MAX} characters of text")
    if body is not None and not (isinstance(body, str) and len(body) <= BODY_MAX
                                 and taskdb.storable(body)):
        raise Refused(f"a body is at most {BODY_MAX} characters of text")
    if severity is not None and severity not in SEVERITIES:
        raise Refused(f"severity is one of {', '.join(SEVERITIES)}")
    if kind is not None and kind not in KINDS:
        raise Refused(f"kind is one of {', '.join(KINDS)}")


def check_new(title: object, body: object, severity: object, kind: object) -> None:
    """``check_fields`` for a task being created: there a title or body of ``None`` is
    missing, not "not given"."""
    if title is None or body is None:
        raise Refused("a new task has a title and a body")
    check_fields(title, body, severity, kind)


def check_text(text: object, limit: int, what: str, *, required: bool = False) -> None:
    """Text that is not blank, at most ``limit`` long counting every character (padding
    too), and storable."""
    if text is None and not required:
        return
    if (not isinstance(text, str) or not text.strip() or len(text) > limit
            or not taskdb.storable(text)):
        raise Refused(f"{what} is 1 to {limit} characters of text")


def check_state(state: str) -> str:
    if state not in STATES:
        raise Refused(f"state is one of {', '.join(STATES)}")
    return state


def check_flag(value: object, name: str) -> bool:
    if type(value) is not bool:
        raise Refused(f"{name} is true or false")
    return value


#: SQLite's largest integer: a bigger one raises OverflowError when bound.
ID_MAX = 2**63 - 1


def check_id(value: object, what: str = "task") -> int:
    """An id, which must be an int: SQLite finds task 3 under ``"3"`` too, where the
    loop checks' ``==`` would not match it, and a loop would pass."""
    if type(value) is not int or not 0 < value <= ID_MAX:
        raise Refused(f"{taskdb.quoted(value)} is not a {what} id")
    return value


# --- repos -----------------------------------------------------------------------

def repo_id(conn: sqlite3.Connection, name: object, *, for_new_task: bool = False) -> int:
    """The id of repo ``name``. A retired repo takes no new task."""
    row = None if not (isinstance(name, str) and taskdb.storable(name)) else conn.execute(
        "SELECT id, retired_at FROM repos WHERE name = ?", (name,)).fetchone()
    if row is None:
        raise Missing(f"no repo {taskdb.quoted(name)} in the registry",
                      {"repos": active_repos(conn)})
    if for_new_task and row["retired_at"] is not None:
        raise Refused(f"repo {taskdb.quoted(name)} is retired",
                      {"repos": active_repos(conn)})
    return row["id"]


def active_repos(conn: sqlite3.Connection) -> list[str]:
    return [r["name"] for r in conn.execute(
        "SELECT name FROM repos WHERE retired_at IS NULL ORDER BY name")]


# --- one task --------------------------------------------------------------------

def task_row(conn: sqlite3.Connection, task: int) -> sqlite3.Row:
    check_id(task)
    row = conn.execute(
        "SELECT t.*, r.name AS repo FROM tasks t JOIN repos r ON r.id = t.repo_id "
        "WHERE t.id = ?", (task,)).fetchone()
    if row is None:
        raise Missing(f"no task {task}")
    return row


def check_in_repo(row: sqlite3.Row, repo: str) -> None:
    """Refuse an agent's write on a task of a repo other than the one it works in."""
    if row["repo"] != repo:
        raise Refused(f"task {row['id']} belongs to repo {taskdb.quoted(row['repo'])}, "
                      f"not {taskdb.quoted(repo)}",
                      {"repo": row["repo"]})


def check_revision(conn: sqlite3.Connection, row: sqlite3.Row, revision: int) -> None:
    """Refuse a write based on a task as it no longer is, with the task as it is."""
    if type(revision) is not int:
        raise Refused(f"{taskdb.quoted(revision)} is not a revision")
    if row["revision"] != revision:
        import reads  # here, not at the top: reads imports this module
        raise Stale(
            f"task {row['id']} is at revision {row['revision']}, not "
            f"{taskdb.quoted(revision)}: it changed since it was read",
            reads.detail(conn, row))


_UPDATABLE = frozenset({"title", "body", "state", "severity", "kind", "parent_id"})


def given(**fields: object) -> dict:
    """The fields an edit names: ``None`` means "leave as it is"."""
    return {k: v for k, v in fields.items() if v is not None}


def update(conn: sqlite3.Connection, task: int, changes: dict) -> int:
    """Write ``changes`` to ``task`` and return its new revision.

    The revision counts every change to a task's content or state, so one number
    tells a writer whether the task is still the one it read. A task that enters
    ``proposed`` loses its current plan, whoever moves it there: the plan is kept,
    superseded, and the next refiner writes another. And none enters ``open`` while its
    current plan has a decision the operator has not answered, whoever moves it there:
    the one refusal here."""
    if not changes.keys() <= _UPDATABLE:
        raise ValueError(f"not task columns: {sorted(changes.keys() - _UPDATABLE)}")
    if changes.get("state") == "open":
        _check_answered(conn, task)
    now = time.time()
    sets = "".join(f"{column} = ?, " for column in changes)
    conn.execute(
        f"UPDATE tasks SET {sets}revision = revision + 1, updated_at = ? WHERE id = ?",  # noqa: S608 (column names come from _UPDATABLE, values are bound)
        (*changes.values(), now, task))
    if changes.get("state") == "proposed":
        conn.execute("UPDATE plans SET superseded_at = ? WHERE task_id = ? "
                     "AND superseded_at IS NULL", (now, task))
    return conn.execute("SELECT revision FROM tasks WHERE id = ?", (task,)).fetchone()[0]


def _check_answered(conn: sqlite3.Connection, task: int) -> None:
    import plans  # here, not at the top: plans imports this module
    plan = plans.current(conn, task)
    if plan is None or not plans.unanswered(conn, plan["id"]):
        return
    state = conn.execute("SELECT state FROM tasks WHERE id = ?", (task,)).fetchone()[0]
    back = ("" if state == "refined"
            else f"; it is {state}, so the operator moves it back to refined first")
    raise Refused(f"task {task}'s plan {plan['id']} has decisions the operator has not "
                  f"answered: only the operator's approve opens it, from refined{back}",
                  {"state": state})


def insert(conn: sqlite3.Connection, repo_id: int, title: str, body: str, state: str,
           severity: str | None, kind: str | None, parent: int | None) -> int:
    now = time.time()
    cur = conn.execute(
        "INSERT INTO tasks(repo_id, title, body, state, severity, kind, parent_id, "
        "revision, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
        (repo_id, title, body, state, severity, kind, parent, now, now))
    return cur.lastrowid


# --- how tasks relate ------------------------------------------------------------

def check_parent(conn: sqlite3.Connection, repo_id: int, parent: int | None,
                 task: int | None = None) -> None:
    """Refuse a parent outside the repo, or one that would make ``task`` its own
    ancestor."""
    if parent is None:
        return
    check_id(parent)
    row = conn.execute("SELECT repo_id FROM tasks WHERE id = ?", (parent,)).fetchone()
    if row is None or row["repo_id"] != repo_id:
        raise Refused(f"no task {parent} in this repo to be a parent")
    ancestor, seen = parent, set()
    while ancestor is not None:
        if ancestor == task:
            raise Refused(f"task {parent} descends from task {task}, so cannot be its parent")
        if ancestor in seen:
            raise Refused(f"the parents above task {parent} loop; the operator must "
                          f"re-parent one of them first")
        seen.add(ancestor)
        ancestor = conn.execute(
            "SELECT parent_id FROM tasks WHERE id = ?", (ancestor,)).fetchone()[0]


def check_blockers(conn: sqlite3.Connection, repo_id: int, blockers: list[int],
                   task: int | None = None) -> None:
    """Refuse a blocker outside the repo, or one that waits on ``task`` itself."""
    if not isinstance(blockers, (list, tuple)):
        raise Refused("blocked_by is a list of task ids")
    for blocker in blockers:
        check_id(blocker)
        if blocker == task:
            raise Refused(f"task {task} cannot block on itself")
        row = conn.execute("SELECT repo_id FROM tasks WHERE id = ?", (blocker,)).fetchone()
        if row is None or row["repo_id"] != repo_id:
            raise Refused(f"no task {blocker} in this repo to block on")
        if task is not None and _waits_on(conn, blocker, task):
            raise Refused(f"task {blocker} already waits on task {task}; blocking on it "
                          f"would make neither ever ready")


def _waits_on(conn: sqlite3.Connection, task: int, target: int) -> bool:
    """Whether ``task`` is ``target`` or waits on it through any chain of blockers."""
    seen, frontier = set(), [task]
    while frontier:
        current = frontier.pop()
        if current == target:
            return True
        if current not in seen:
            seen.add(current)
            frontier.extend(r[0] for r in conn.execute(
                "SELECT blocker_id FROM blockers WHERE task_id = ?", (current,)))
    return False


def set_blockers(conn: sqlite3.Connection, task: int,
                 blockers: list[int] | tuple[int, ...]) -> list[int]:
    """Replace ``task``'s blockers and return the ids stored, in first-given order."""
    ids = list(dict.fromkeys(blockers))
    conn.execute("DELETE FROM blockers WHERE task_id = ?", (task,))
    conn.executemany("INSERT INTO blockers(task_id, blocker_id) VALUES (?, ?)",
                     [(task, b) for b in ids])
    return ids


def add_blockers(conn: sqlite3.Connection, task: int,
                 blockers: list[int] | tuple[int, ...]) -> None:
    """Add ``blockers`` to ``task``, keeping any already set."""
    if not blockers:
        return
    existing = {r[0] for r in conn.execute(
        "SELECT blocker_id FROM blockers WHERE task_id = ?", (task,))}
    conn.executemany("INSERT INTO blockers(task_id, blocker_id) VALUES (?, ?)",
                     [(task, b) for b in dict.fromkeys(blockers) if b not in existing])
