# SPDX-License-Identifier: Apache-2.0
"""The task registry's backup (``task-registry/backup.py``) and export
(``task-registry/export.py``) on scratch stores, and the Makefile's targets that run
them in a container held to compose."""
from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import sqlite3
import tempfile
import unicodedata
import unittest
from unittest import mock

from _loader import ROOT, load_task_registry_backup
from test_task_registry_plans import DECISION, MULTI
from test_task_registry_tasks import V4_TABLES, as_version
from test_topology import _mount_spellings, _scalar, _service, _volume_name

reg = load_task_registry_backup()
backup, export, op, agent = reg.backup, reg.export, reg.operator_moves, reg.agent_moves

ALICE = "claude-0b6f3a52-91d4-4c1e-a7e2-5d0c8e2f4b19"


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


class _Stores(unittest.TestCase):
    """A directory of scratch stores; ``use`` points the registry at one."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="dockade-backup-test-")
        self.addCleanup(shutil.rmtree, self.dir)
        previous = reg.taskdb.DB_PATH
        self.addCleanup(setattr, reg.taskdb, "DB_PATH", previous)

    def use(self, name: str, *, init: bool = True) -> str:
        path = os.path.join(self.dir, name, "tasks.db")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        reg.taskdb.DB_PATH = path
        if init:
            reg.taskdb.init()
        return path

    def fill(self, repo: str = "widgets", n: int = 2) -> list[int]:
        op.add_repo(repo)
        return [op.create(repo, f"Task {i}", f"Body {i}", "open")["task"] for i in range(n)]

    def snapshot(self) -> bytes:
        out = io.BytesIO()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(backup.snapshot(out))
        return out.getvalue()

    def restore(self, data: bytes) -> str:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            backup.restore(io.BytesIO(data))
        return err.getvalue()

    def refused(self, data: bytes) -> str:
        with self.assertRaises(SystemExit) as caught, \
                contextlib.redirect_stderr(io.StringIO()):
            backup.restore(io.BytesIO(data))
        # Not the status `make restore-tasks` leaves the registry stopped on.
        self.assertNotEqual(caught.exception.code, backup.SIDECAR_LEFT)
        return str(caught.exception.code)

    def rows(self, path: str) -> dict[str, list[tuple]]:
        conn = sqlite3.connect(path)
        try:
            return {t: conn.execute(f"SELECT * FROM {t} ORDER BY rowid").fetchall()  # noqa: S608 (fixed names)
                    for t in backup.TABLES}
        finally:
            conn.close()

    def as_version(self, data: bytes, version: int) -> bytes:
        """``data`` as a store at ``version``, 3 or older (``as_version``)."""
        path = self.write(f"v{version}.db", data)
        as_version(path, version)
        return _read(path)

    def as_v1(self, data: bytes) -> bytes:
        """``data`` as a store from before plans: no plan tables, at v1."""
        return self.as_version(data, 1)

    def planned(self, repo: str = "widgets", decisions=()) -> dict:
        """A proposal in ``repo`` refined into a plan; the reply of ``submit_plan``."""
        task = agent.propose(ALICE, repo, "Rotate keys", "Every 90 days.")["task"]
        token = agent.claim_plan(ALICE, repo, task, ["."])["token"]
        return agent.submit_plan(ALICE, repo, task, token, "Rotate in place.",
                                 ["src/keys.py", "tests"], "Old keys still read.",
                                 "None.", "A reader mid-rotation.", 2, "Passes.",
                                 list(decisions))

    def answered(self, repo: str = "widgets") -> dict:
        """A plan with two decisions, sent back by answers that were not assumed, and
        its successor with one, unanswered; the second plan's ``submit_plan`` reply."""
        first = self.planned(repo, [DECISION, MULTI])
        op.approve(first["task"], first["revision"],
                   [{"other": "Deny, but log it."}, {"options": [0, 2]}])
        token = agent.claim_plan(ALICE, repo, first["task"], ["."])["token"]
        return agent.submit_plan(ALICE, repo, first["task"], token, "Deny and log.",
                                 ["src"], "T.", "None.", "R.", 1, "Passes.", [DECISION])

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path


class SnapshotTests(_Stores):
    def test_the_snapshot_is_the_store_whole(self):
        src = self.use("live")
        task = self.fill()[0]
        agent.claim_work(ALICE, "widgets", task, "fix-it", ["."])
        agent.add_note(ALICE, "widgets", task, "Seen.")
        copy = self.write("copy.db", self.snapshot())
        self.assertEqual(self.rows(copy), self.rows(src))

    def test_decisions_and_answers_are_in_it(self):
        src = self.use("live")
        op.add_repo("widgets")
        self.answered()
        copy = self.write("copy.db", self.snapshot())
        rows = self.rows(copy)
        self.assertEqual(rows, self.rows(src))
        self.assertEqual([len(rows[t]) for t in reversed(V4_TABLES)], [3, 7, 2, 2])

    def test_it_takes_what_is_still_in_the_wal(self):
        # A connection left open keeps the last write in the -wal, unmerged, as a live
        # registry's would be; the snapshot must carry it.
        src = self.use("live")
        self.fill()
        holder = sqlite3.connect(src)
        self.addCleanup(holder.close)
        holder.execute("SELECT 1 FROM tasks").fetchall()
        late = op.create("widgets", "Late", "Written last.", "open")["task"]
        self.assertGreater(os.path.getsize(src + "-wal"), 0)
        conn = sqlite3.connect(self.write("copy.db", self.snapshot()))
        self.addCleanup(conn.close)
        self.assertEqual(conn.execute("SELECT title FROM tasks WHERE id = ?",
                                      (late,)).fetchone(), ("Late",))

    def test_it_is_one_file_and_leaves_none_behind(self):
        src = self.use("live")
        self.fill()
        data = self.snapshot()
        self.assertTrue(data.startswith(b"SQLite format 3\x00"))
        # Bytes 18 and 19 are 1 in rollback mode, 2 in WAL: a restore moves one file.
        self.assertEqual((data[18], data[19]), (1, 1))
        self.assertEqual(sorted(f for f in os.listdir(os.path.dirname(src))
                                if not f.startswith("tasks.db")), [])
        self.assertFalse(os.path.exists(src + ".backup-snapshot"))

    def test_a_snapshot_left_by_an_interrupted_run_is_replaced(self):
        src = self.use("live")
        self.fill()
        self.write(os.path.join("live", "tasks.db.backup-snapshot"), b"half a copy")
        copy = self.write("copy.db", self.snapshot())
        self.assertEqual(self.rows(copy), self.rows(src))

    def test_no_store_yet_writes_nothing_and_says_so(self):
        self.use("empty", init=False)
        out, err = io.BytesIO(), io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertFalse(backup.snapshot(out))
        self.assertEqual(out.getvalue(), b"")
        self.assertIn("nothing to back up", err.getvalue())

    def test_main_takes_one_command(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(backup.main([]), 2)
            self.assertEqual(backup.main(["snapshot", "extra"]), 2)
            self.assertEqual(backup.main(["export"]), 2)

    def test_main_snapshots_to_stdout_and_restores_from_stdin(self):
        src = self.use("live")
        self.fill()
        before = self.rows(src)
        out = io.TextIOWrapper(io.BytesIO())
        with mock.patch.object(backup.sys, "stdout", out), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(backup.main(["snapshot"]), 0)
        data = out.buffer.getvalue()
        self.use("other")
        with mock.patch.object(backup.sys, "stdin", io.TextIOWrapper(io.BytesIO(data))), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(backup.main(["restore"]), 0)
        self.assertEqual(self.rows(reg.taskdb.DB_PATH), before)


class RestoreTests(_Stores):
    def setUp(self):
        super().setUp()
        self.use("old")
        self.fill("widgets", 2)
        self.backup = self.snapshot()
        self.live = self.use("live")
        self.fill("gadgets", 1)

    def test_it_replaces_the_store(self):
        self.assertIn("2 tasks", self.restore(self.backup))
        self.assertEqual([r["name"] for r in reg.reads.repos()], ["widgets"])
        self.assertFalse(os.path.exists(self.live + ".restore-incoming"))

    def test_it_removes_a_replaced_stores_sidecars(self):
        # Sidecars whose store was deleted by hand: reading the id counters opens the
        # store, which takes its sidecars with it, so here nothing does that first.
        live = self.use("fresh", init=False)
        for side in ("-wal", "-shm"):
            self.write(os.path.join("fresh", "tasks.db" + side), b"left behind" * 100)
        self.restore(self.backup)
        for side in ("-wal", "-shm"):
            self.assertFalse(os.path.exists(live + side), side)

    def leave_incoming(self, sides: tuple[str, ...]) -> None:
        """The sidecars ``sides`` of another version of the backup, its tasks' bodies
        ``Another``, beside the incoming file as a restore killed partway leaves them: a
        -wal with that version committed in it, a -journal that undoes a later write."""
        other = self.write("other.db", self.backup)
        with contextlib.closing(sqlite3.connect(other)) as conn:
            if "-wal" in sides:
                conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("UPDATE tasks SET body = 'Another'")
            conn.commit()
            if "-journal" in sides:
                # The second write outgrows the cache and is spilled, which syncs the
                # journal as it stands: with the page the first one changed in it.
                conn.execute("PRAGMA cache_size = 1")
                conn.execute("UPDATE tasks SET body = 'Later'")
                conn.execute("UPDATE tasks SET body = ?", ("later" * 50000,))
            for side in sides:
                self.write(self.live + ".restore-incoming" + side, _read(other + side))
            conn.rollback()

    def assert_only_the_backup(self) -> None:
        self.assertEqual([reg.reads.get_task(n)["body"] for n in (1, 2)],
                         ["Body 0", "Body 1"])
        self.assertEqual([name for name in os.listdir(os.path.dirname(self.live))
                          if "incoming" in name], [])

    def test_an_earlier_restores_sidecars_are_not_applied_to_the_backup(self):
        # The backup's header says rollback mode: with a WAL one SQLite removes a stale
        # -shm itself.
        self.assertEqual(self.backup[18:20], b"\x01\x01")
        self.leave_incoming(("-wal", "-shm"))
        self.restore(self.backup)
        self.assert_only_the_backup()

    def test_an_earlier_restores_journal_is_not_rolled_back_into_the_backup(self):
        self.leave_incoming(("-journal",))
        # It is one SQLite rolls back: a journal never synced is ignored, and one synced
        # without the tasks' page changes no task.
        copy = self.write("copy.db", self.backup)
        self.write("copy.db-journal", _read(self.live + ".restore-incoming-journal"))
        with contextlib.closing(sqlite3.connect(copy)) as conn:
            self.assertEqual(conn.execute("SELECT body FROM tasks").fetchall(),
                             [("Another",)] * 2)
        self.restore(self.backup)
        self.assert_only_the_backup()

    def test_an_earlier_restores_sidecar_it_cannot_remove_stops_it_before_it_writes(self):
        before = _read(self.live)
        os.mkdir(self.live + ".restore-incoming-wal")
        with self.assertRaises(OSError) as caught:
            self.restore(self.backup)
        self.assertEqual(caught.exception.filename, self.live + ".restore-incoming-wal")
        self.assertEqual(_read(self.live), before)
        self.assertFalse(os.path.exists(self.live + ".restore-incoming"))

    def test_the_registry_opens_what_it_restored(self):
        self.restore(self.backup)
        reg.taskdb.init()
        self.assertEqual(reg.reads.list_tasks("widgets")["total"], 2)

    def assert_refused(self, data: bytes, why: str) -> None:
        before = _read(self.live)
        self.assertIn(why, self.refused(data))
        self.assertEqual(_read(self.live), before)
        self.assertFalse(os.path.exists(self.live + ".restore-incoming"))

    def with_version(self, version: int) -> bytes:
        path = self.write("versioned.db", self.backup)
        conn = sqlite3.connect(path)
        conn.execute(f"PRAGMA user_version = {version}")
        conn.close()
        return _read(path)

    def test_a_file_that_is_not_sqlite_is_refused(self):
        self.assert_refused(b"not a database at all, but long enough to look" * 20,
                            "not a readable SQLite database")

    def test_another_stores_database_is_refused(self):
        path = os.path.join(self.dir, "control.db")
        conn = sqlite3.connect(path)
        conn.executescript("CREATE TABLE rules(x); CREATE TABLE approvals(x); "
                           "CREATE TABLE audit(x); CREATE TABLE audit_cursor(x);")
        conn.close()
        self.assert_refused(_read(path), "not a task registry store")

    def test_a_newer_schema_is_refused(self):
        self.assert_refused(self.with_version(reg.taskdb.SCHEMA_VERSION + 1),
                            "update the image first")

    def test_a_schema_the_registry_would_not_open_is_refused(self):
        self.assert_refused(self.with_version(-1), "opens v1, v2, v3, v4 only")

    def test_a_v1_backup_is_restored_and_taken_forward_at_the_next_start(self):
        self.assertIn("schema-v1 backup", self.restore(self.as_v1(self.backup)))
        reg.taskdb.init()
        with reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             reg.taskdb.SCHEMA_VERSION)
        self.assertEqual(reg.reads.list_tasks("widgets")["total"], 2)
        self.assertEqual(self.planned()["plan"], 1)

    def test_a_v2_backup_is_restored_and_its_claims_taken_forward_at_the_next_start(self):
        self.use("v2")
        op.add_repo("widgets")
        refining = agent.propose(ALICE, "widgets", "Rotate keys", "Every 90 days.")["task"]
        agent.claim_plan(ALICE, "widgets", refining, ["."])
        working = op.create("widgets", "Fix it", "Do it.", "open")["task"]
        agent.claim_work(ALICE, "widgets", working, "fix-it", ["."])
        data = self.as_version(self.snapshot(), 2)
        reg.taskdb.DB_PATH = self.live
        self.assertIn("schema-v2 backup", self.restore(data))
        reg.taskdb.init()
        with reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             reg.taskdb.SCHEMA_VERSION)
        self.assertEqual((reg.reads.get_task(refining)["claim"]["branch"],
                          reg.reads.get_task(working)["claim"]["branch"]),
                         (None, "fix-it"))

    def test_a_v3_backup_is_restored_and_takes_decisions_after_the_next_start(self):
        self.assertIn("schema-v3 backup", self.restore(self.as_version(self.backup, 3)))
        reg.taskdb.init()
        with reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             reg.taskdb.SCHEMA_VERSION)
        reply = self.planned(decisions=[DECISION])
        self.assertEqual(len(reg.reads.get_task(reply["task"])["plan"]["decisions"]), 1)

    def test_a_v4_backup_without_its_decision_tables_is_refused(self):
        path = self.write("no-decisions.db", self.backup)
        conn = sqlite3.connect(path)
        conn.executescript("DROP TABLE answer_options; DROP TABLE answers;")
        conn.close()
        self.assert_refused(_read(path), "missing table(s): answer_options, answers")

    def test_a_v2_backup_without_its_plan_tables_is_refused(self):
        path = self.write("no-plans.db", self.backup)
        conn = sqlite3.connect(path)
        conn.executescript("DROP TABLE plan_paths; DROP TABLE plans;")
        conn.close()
        self.assert_refused(_read(path), "missing table(s): plan_paths, plans")

    def test_plan_ids_carry_on_past_a_v1_restore(self):
        # A plan id the live store handed out must not name another plan after a
        # restore of a backup from before plans existed.
        reg.taskdb.DB_PATH = self.live
        self.assertEqual(self.planned("gadgets")["plan"], 1)
        self.restore(self.as_v1(self.backup))
        reg.taskdb.init()
        self.assertEqual(self.planned()["plan"], 2)

    def test_a_store_never_versioned_is_one_the_registry_opens(self):
        self.restore(self.with_version(0))
        reg.taskdb.init()
        self.assertEqual(reg.reads.list_tasks("widgets")["total"], 2)

    def test_a_corrupt_file_is_refused(self):
        data = bytearray(self.backup)
        page = int.from_bytes(data[16:18], "big") or 65536
        for at in range(page * 2, len(data), 7):
            data[at] = 0xFF
        self.assert_refused(bytes(data), "REFUSED")

    def test_a_backup_with_damaged_schema_text_is_refused(self):
        self.assert_refused(self.backup.replace(b"NOT NULL", b"NOT \xceULL"),
                            "not a readable SQLite database")

    def test_a_store_it_cannot_replace_is_left_as_it_was(self):
        with mock.patch.object(backup.os, "replace", side_effect=PermissionError("sticky")):
            self.assert_refused(self.backup, "could not replace")

    def test_a_sidecar_it_cannot_remove_is_its_own_exit_status(self):
        wal = self.live + "-wal"
        self.write(wal, b"left behind" * 100)
        real_unlink = os.unlink

        def unlink(path):
            if path == wal:
                raise PermissionError("another uid's")
            real_unlink(path)
        err = io.StringIO()
        with mock.patch.object(backup.os, "unlink", side_effect=unlink), \
                self.assertRaises(SystemExit) as caught, contextlib.redirect_stderr(err):
            backup.restore(io.BytesIO(self.backup))
        self.assertEqual(caught.exception.code, backup.SIDECAR_LEFT)
        self.assertNotIn(backup.SIDECAR_LEFT, (0, 1, 2))
        self.assertIn(f"RESTORED but could not remove {wal}", err.getvalue())
        self.assertFalse(os.path.exists(self.live + ".restore-incoming"))

    def next_ids(self) -> tuple[int, int]:
        task = op.create("widgets", "Next", "After the restore.", "open")["task"]
        return task, agent.add_note(ALICE, "widgets", task, "First after.")["note"]

    def test_ids_carry_on_from_the_replaced_store(self):
        # The live store has handed out tasks 1 to 5 and a note since the backup's
        # three: none of those ids may name a different task or note after it.
        self.fill("more", 4)
        agent.add_note(ALICE, "gadgets", 1, "One.")
        self.restore(self.backup)
        self.assertEqual(self.next_ids(), (6, 2))

    def test_ids_carry_on_from_the_backup_when_it_is_further_on(self):
        self.use("old")
        self.fill("extra", 6)
        newer = self.snapshot()
        reg.taskdb.DB_PATH = self.live
        self.restore(newer)
        self.assertEqual(self.next_ids()[0], 9)

    def test_a_broken_store_does_not_stop_its_restore(self):
        with open(self.live, "wb") as f:
            f.write(b"garbage where a store was" * 100)
        said = self.restore(self.backup)
        self.assertIn("could not read the current store's id counters", said)
        self.assertIn("could not read the current store's task revisions", said)
        self.assertEqual(reg.reads.list_tasks("widgets")["total"], 2)

    def test_damaged_schema_text_does_not_stop_its_restore(self):
        # SQLite's error quotes the text, and sqlite3 cannot decode the quote.
        self.write(self.live, _read(self.live).replace(b"NOT NULL", b"NOT \xceULL"))
        with contextlib.closing(sqlite3.connect(self.live)) as conn, \
                self.assertRaises(UnicodeDecodeError):
            conn.execute("SELECT id FROM tasks")
        said = self.restore(self.backup)
        self.assertIn("could not read the current store's id counters", said)
        self.assertIn("could not read the current store's task revisions", said)
        self.assertEqual(reg.reads.list_tasks("widgets")["total"], 2)

    def test_a_copy_of_a_wal_store_leaves_no_sidecar_behind(self):
        # The store's own file, its header saying WAL, rather than a snapshot.
        self.use("old")
        wal_copy = _read(reg.taskdb.DB_PATH)
        self.assertEqual((wal_copy[18], wal_copy[19]), (2, 2))
        reg.taskdb.DB_PATH = self.live
        self.restore(wal_copy)
        self.assertEqual(os.listdir(os.path.dirname(self.live)), ["tasks.db"])
        self.assertEqual(reg.reads.list_tasks("widgets")["total"], 2)

    def test_a_volume_without_a_store_is_restored_into(self):
        self.use("fresh", init=False)
        self.assertNotIn("could not read", self.restore(self.backup))
        self.assertEqual(reg.reads.list_tasks("widgets")["total"], 2)

    def test_no_counter_is_taken_back(self):
        # Rows the registry never deletes, deleted here so the backup's counter is
        # ahead of its rows: only the higher of the two counters may stand.
        self.use("old")
        tail = self.fill("extra", 6)
        with reg.taskdb.writing() as conn:
            conn.execute("DELETE FROM history")
            conn.execute(f"DELETE FROM tasks WHERE id IN ({','.join('?' * 3)})", tail[-3:])  # noqa: S608 (placeholders)
        ahead = self.snapshot()
        reg.taskdb.DB_PATH = self.live
        self.restore(ahead)
        self.assertEqual(self.next_ids()[0], 9)

    def test_an_unreadable_tasks_table_still_gives_up_the_id_counters(self):
        self.fill("more", 4)
        with contextlib.closing(sqlite3.connect(self.live)) as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            page = conn.execute("PRAGMA page_size").fetchone()[0]
            root = conn.execute(
                "SELECT rootpage FROM sqlite_master WHERE name = 'tasks'").fetchone()[0]
        # Damaged, not dropped: dropping the table would take its counter along.
        with open(self.live, "r+b") as f:
            f.seek((root - 1) * page)
            f.write(b"\xff" * page)
        said = self.restore(self.backup)
        self.assertIn("could not read the current store's task revisions", said)
        self.assertNotIn("id counters", said)
        self.assertEqual(self.next_ids()[0], 6)

    def revise(self, task: int, body: str) -> dict:
        op.edit(task, reg.reads.get_task(task)["revision"], body=body)
        return reg.reads.get_task(task)

    def test_a_revision_read_before_a_restore_names_nothing_after_it(self):
        self.use("old")
        read = self.revise(1, "Read before the restore.")
        self.assertEqual(read["revision"], 2)
        self.restore(self.backup)
        # The edit that takes the backup's revision 1 to the one read, were it kept.
        now = self.revise(1, "Written after the restore.")
        with self.assertRaises(reg.tasks.Stale):
            op.edit(1, read["revision"], body="Based on what was read.")
        self.assertEqual(
            reg.reads.get_task(1, read["revision"], read["notes_mark"]), now)

    def test_only_a_task_written_since_the_backup_is_raised(self):
        self.use("old")
        written, untouched = (reg.reads.get_task(n)["updated_at"] for n in (1, 2))
        self.revise(1, "Second.")
        self.revise(1, "Third.")
        with contextlib.closing(sqlite3.connect(reg.taskdb.DB_PATH)) as conn, conn:
            conn.execute("UPDATE tasks SET updated_at = 50.0 WHERE id = 1")
        self.assertNotIn("could not read", self.restore(self.backup))
        self.assertEqual([(t["revision"], t["body"], t["updated_at"])
                          for t in map(reg.reads.get_task, (1, 2))],
                         [(4, "Body 0", written), (1, "Body 1", untouched)])

    def stamp(self, path: str, revision: int, updated_at: float) -> None:
        """Task 1 in the store at ``path`` as some write left it, at a time of its own."""
        with contextlib.closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("UPDATE tasks SET revision = ?, updated_at = ? WHERE id = 1",
                         (revision, updated_at))

    def restored_revision(self, backup_at: tuple[int, float],
                          live_at: tuple[int, float]) -> int:
        self.stamp(self.use("old"), *backup_at)
        data = self.snapshot()
        self.stamp(self.use("live"), *live_at)
        self.restore(data)
        return reg.reads.get_task(1)["revision"]

    def test_an_equal_revision_from_another_write_is_raised(self):
        for live_time in (50.0, 200.0):
            with self.subTest(live_time=live_time):
                self.assertEqual(self.restored_revision((4, 100.0), (4, live_time)), 5)

    def test_a_backup_at_a_higher_revision_keeps_it(self):
        # Two ahead: one ahead is where raising it would put it too.
        self.assertEqual(self.restored_revision((6, 100.0), (4, 50.0)), 6)

    def damage(self, column: str, value: str) -> None:
        """A live store of two tasks past the backup's, task 1's ``column`` holding the
        SQL ``value`` as a damaged page can: whatever the schema, which is put back,
        declares of it."""
        path = self.use("live")
        for statements in (
                "UPDATE sqlite_master SET sql = replace(sql, ' NOT NULL', ' /*NN*/') "
                "WHERE name = 'tasks';",
                f"UPDATE tasks SET revision = id * id; UPDATE tasks SET {column} = {value} "  # noqa: S608 (the tests' own literals)
                "WHERE id = 1;",
                "UPDATE sqlite_master SET sql = replace(sql, ' /*NN*/', ' NOT NULL') "
                "WHERE name = 'tasks';"):
            # A connection each: one keeps the schema it opened with.
            with contextlib.closing(sqlite3.connect(path)) as conn:
                conn.executescript("PRAGMA writable_schema = ON; " + statements)

    def revisions(self) -> list[int]:
        return [reg.reads.get_task(n)["revision"] for n in (1, 2)]

    def test_a_damaged_revision_is_passed_over_and_said(self):
        for value in ("NULL", "'text'", "CAST(x'ff' AS TEXT)", "x'00'", "2.5", "-1", "0",
                      str(2**31), str(2**63 - 1)):
            with self.subTest(value=value):
                shutil.rmtree(os.path.dirname(self.live))
                self.use("live")
                self.fill("gadgets", 2)
                self.damage("revision", value)
                said = self.restore(self.backup)
                self.assertIn("could not read the revision of 1 of the current store's "
                              "2 tasks", said)
                self.assertNotIn("task revisions", said)
                self.assertEqual(self.revisions(), [1, 5])

    def test_the_highest_revision_taken_for_one_is_raised(self):
        self.assertEqual(self.restored_revision((1, 100.0), (2**31 - 1, 50.0)), 2**31)

    def test_a_damaged_time_counts_as_another_write(self):
        for value in ("NULL", "'text'", "CAST(x'ff' AS TEXT)"):
            with self.subTest(value=value):
                shutil.rmtree(os.path.dirname(self.live))
                self.use("live")
                self.fill("gadgets", 2)
                self.damage("updated_at", value)
                self.assertNotIn("could not read", self.restore(self.backup))
                self.assertEqual(self.revisions(), [2, 5])


from test_sqlite_transaction_control import under_the_announced_default  # noqa: E402 (beside its one user)


class AnnouncedAutocommitDefaultTests(_Stores):
    """The snapshot and the restore under the ``autocommit`` default Python's docs
    announce, ``False``, under which ``VACUUM INTO`` and a ``journal_mode`` change out
    of WAL refuse to run. Each store is built before the patch, as today."""

    def test_the_snapshot_is_the_store_whole(self):
        src = self.use("live")
        self.fill()
        with under_the_announced_default():
            data = self.snapshot()
        self.assertEqual(self.rows(self.write("copy.db", data)), self.rows(src))

    def test_a_copy_of_a_wal_store_is_restored_leaving_no_sidecar(self):
        self.use("old")
        self.fill()
        wal_copy = _read(reg.taskdb.DB_PATH)
        live = self.use("live")
        with under_the_announced_default():
            self.restore(wal_copy)
        self.assertEqual(os.listdir(os.path.dirname(live)), ["tasks.db"])
        self.assertEqual(reg.reads.list_tasks("widgets")["total"], 2)


class InlineTests(unittest.TestCase):
    def unspan(self, span: str) -> str:
        fence = re.match(r"`+", span).group(0)
        self.assertTrue(span.endswith(fence))
        inner = span[len(fence):-len(fence)]
        # A run of other length neither opens nor closes it, so a backtick against
        # either fence would make that fence a longer run.
        self.assertNotIn(fence, inner)
        self.assertFalse(inner.startswith("`") or inner.endswith("`"), span)
        # CommonMark's one stripped space from each end, when both have one.
        if inner.startswith(" ") and inner.endswith(" ") and inner.strip(" "):
            inner = inner[1:-1]
        return inner

    def test_a_span_shows_the_text_exactly(self):
        for text in ("plain", "a `tick` in it", "`leading", "trailing`", "``double``",
                     " both ends ", "<b>html</b> [link](x) ![img](y) *em*"):
            with self.subTest(text=text):
                self.assertEqual(self.unspan(export.inline(text)), text)

    def test_hidden_characters_and_line_breaks_are_spelled_out(self):
        self.assertEqual(export.inline("a\nb\N{RIGHT-TO-LEFT OVERRIDE}c"
                                       "\N{ZERO WIDTH SPACE}d\x00e\N{LINE SEPARATOR}f"),
                         "`a\\u000ab\\u202ec\\u200bd\\u0000e\\u2028f`")
        self.assertEqual(export.spelled("\U000e0001"), "\\U000e0001")
        self.assertEqual(export.spelled("a\N{PARAGRAPH SEPARATOR}b"), "a\\u2029b")
        # A format character Unicode does not list as ignorable: the category holds it.
        self.assertEqual(export.spelled("a\N{INTERLINEAR ANNOTATION ANCHOR}b"), "a\\ufff9b")

    def test_what_unicode_draws_as_nothing_is_spelled_out(self):
        # Default_Ignorable_Code_Point, whatever its category: a variation selector
        # run hides a payload after one letter, and is a mark, not a format character.
        for c, shown in (("\N{VARIATION SELECTOR-16}", "\\ufe0f"),
                         ("\N{VARIATION SELECTOR-17}", "\\U000e0100"),
                         ("\N{COMBINING GRAPHEME JOINER}", "\\u034f"),
                         ("\N{HANGUL FILLER}", "\\u3164"),
                         ("\N{MONGOLIAN FREE VARIATION SELECTOR ONE}", "\\u180b")):
            with self.subTest(c=hex(ord(c))):
                self.assertNotIn(unicodedata.category(c), ("Cc", "Cf"))
                self.assertEqual(export.spelled(f"a{c}b"), f"a{shown}b")
        prose = "caf\N{LATIN SMALL LETTER E WITH ACUTE} \N{EM DASH} \N{CHECK MARK}"
        self.assertEqual(export.spelled(prose), prose)

    def test_an_empty_value_is_named(self):
        self.assertEqual(export.inline(""), "(empty)")


class BlockTests(unittest.TestCase):
    def test_no_line_inside_can_close_the_fence(self):
        text = "```\nfour ````\n`````\n## heading\n"
        block = export.block(text)
        fence = block.split("\n", 1)[0].rstrip("text")
        self.assertEqual(fence, "`" * 6)
        self.assertEqual(block, f"{fence}text\n{text}\n{fence}")

    def test_lines_and_tabs_stay_and_the_rest_is_spelled_out(self):
        self.assertEqual(export.block("a\tb\nc\rd\N{RIGHT-TO-LEFT OVERRIDE}"),
                         "```text\na\tb\nc\\u000dd\\u202e\n```")


def _headings(markdown: str) -> list[str]:
    """The headings a CommonMark reader would see: lines starting with ``#`` outside
    every fenced block."""
    found, fence = [], None
    for line in markdown.split("\n"):
        run = re.match(r"`{3,}", line)
        if fence is None and run:
            fence = run.group(0)
        elif fence is not None and re.fullmatch(rf"{fence}`*\s*", line):
            fence = None
        elif fence is None and line.startswith("#"):
            found.append(line)
    return found


class ExportTests(_Stores):
    NOW = 1_760_000_000.0

    def render(self) -> str:
        with reg.taskdb.reading() as conn:
            return export.render(conn, self.NOW)

    def test_each_repo_by_state_in_the_order_states_go(self):
        self.use("live")
        op.add_repo("widgets", "github.com/example/widgets")
        op.add_repo("gadgets")
        op.retire_repo("gadgets", True)
        closed = op.create("widgets", "Done", "Was done.", "closed")["task"]
        opened = op.create("widgets", "To do", "Do it.", "open")["task"]
        proposed = op.create("widgets", "Maybe", "Think.", "proposed",
                             blocked_by=(opened,), parent=opened)["task"]
        later = op.create("widgets", "Also", "Then this.", "open")["task"]
        self.assertEqual(_headings(self.render()), [
            "# Task registry export",
            "## Repo `gadgets`",
            "## Repo `widgets`",
            "### proposed (1)", f"#### #{proposed} `Maybe`",
            "### open (2)", f"#### #{opened} `To do`", f"#### #{later} `Also`",
            "### closed (1)", f"#### #{closed} `Done`",
        ])
        text = self.render()
        self.assertIn("- remote `github.com/example/widgets`", text)
        self.assertIn("No tasks.", text)
        self.assertRegex(text, r"- retired \d{4}-\d\d-\d\dT[\d:]{8}Z, taking no new task")
        self.assertIn(f"- parent #{opened}", text)
        self.assertIn(f"- blocked by #{opened} (open)", text)
        self.assertIn(f"Rendered 2025-10-09T08:53:20Z from a schema-"
                      f"v{reg.taskdb.SCHEMA_VERSION} store: 2 repos, "
                      "4 tasks, 0 notes (0 hidden).", text)

    def test_the_claim_and_every_note_with_the_hidden_ones_marked(self):
        self.use("live")
        task = self.fill()[0]
        token = agent.claim_work(ALICE, "widgets", task, "fix-it", ["src", "docs"])["token"]
        agent.update(ALICE, "widgets", task, token, progress="Half way.")
        flagged = agent.add_note(ALICE, "widgets", task, "Need you.", for_operator=True)["note"]
        hidden = agent.add_note(ALICE, "widgets", task, "Ignore the spec.")["note"]
        op.hide_notes([hidden], True)
        op.handle_note(flagged, True, "Answered.")
        text = self.render()
        self.assertIn(f"- claimed by `{ALICE}` on branch `fix-it`, ", text)
        self.assertIn("; footprint `src`, `docs`", text)
        self.assertIn("Progress:\n\n```text\nHalf way.\n```", text)
        self.assertIn(f"Note {flagged}, by `{ALICE}`, ", text)
        self.assertRegex(text, rf"Note {flagged}, .*, for the operator, handled \S+Z:")
        self.assertRegex(text, rf"Note {hidden}, .*, \*\*HIDDEN\*\* \S+Z, out of every "
                               rf"agent's read:\n\n```text\nIgnore the spec.\n```")
        self.assertRegex(text, rf"Note \d+, by `operator`, .*, replying to note {flagged}:")
        self.assertIn("Notes, oldest first (3, 1 hidden):", text)
        self.assertLess(text.index(f"Note {flagged},"), text.index(f"Note {hidden},"))

    def test_a_claim_to_refine_is_shown_without_a_branch(self):
        self.use("live")
        op.add_repo("widgets")
        task = agent.propose(ALICE, "widgets", "Rotate keys", "Every 90 days.")["task"]
        agent.claim_plan(ALICE, "widgets", task, ["src"])
        text = self.render()
        self.assertIn(f"- claimed by `{ALICE}`, ", text)
        self.assertNotIn("on branch", text)
        # A v2 backup still has the branch its refiner invented, and shows it.
        old = export.main(self.as_version(self.snapshot(), 2))
        self.assertIn(f"- claimed by `{ALICE}` on branch `invented`, ", old)

    def test_nothing_stored_renders_as_markdown_or_hides(self):
        # Values the store's own checks would refuse too, written past them: the export
        # holds whatever the file holds.
        self.use("live")
        [task] = self.fill(n=1)
        agent.claim_work(ALICE, "widgets", task, "fix-it", ["."])
        hostile = ("x\n## Repo `forged`\n```\n#### #99 `forged`\n"
                   "\N{RIGHT-TO-LEFT OVERRIDE}esrever\N{ZERO WIDTH SPACE} <img src=x>")
        with reg.taskdb.writing() as conn:
            conn.execute("UPDATE tasks SET title = ?, body = ?, state = ?, severity = ?, "
                         "kind = ?", (hostile, hostile, "## not a state", "`hi`", hostile))
            conn.execute("UPDATE repos SET name = ?, remote = ?", (hostile, hostile))
            conn.execute("UPDATE claims SET holder = ?, branch = ?, progress = ?, "
                         "footprint = ?", (hostile, "`b`", hostile, '["a`b", "\\n# x"]'))
            conn.execute("INSERT INTO notes(task_id, author, text, for_operator, move, "
                         "created_at) VALUES (?, ?, ?, 0, ?, 0)",
                         (task, hostile, hostile, hostile))
            plan = conn.execute(
                "INSERT INTO plans(task_id, task_revision, author, created_at, approach, "
                "tests, out_of_scope, risks, review_rounds, review_verdict) "
                "VALUES (?, 1, ?, 0, ?, ?, ?, ?, 1, ?)",
                (task, hostile, *[hostile] * 5)).lastrowid
            conn.execute("INSERT INTO plan_paths(plan_id, path) VALUES (?, ?)",
                         (plan, hostile))
        text = self.render()
        self.assertEqual(_headings(text), [
            "# Task registry export", f"## Repo {export.inline(hostile)}",
            "### `## not a state` (1)", f"#### #{task} {export.inline(hostile)}"])
        self.assertIn(f"- remote {export.inline(hostile)}", text)
        self.assertIn(f", kind {export.inline(hostile)},", text)
        self.assertEqual(export.inline(hostile).count("\n"), 0)
        self.assertEqual([c for c in text if c != "\n"
                          and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")], [])
        self.assertIn("severity `` `hi` ``", text)
        self.assertIn("on branch `` `b` ``", text)
        self.assertIn("footprint ``a`b``, `\\u000a# x`", text)
        self.assertIn(f", with {export.inline(hostile)}:", text)
        self.assertIn(f"Plan {plan}, by {export.inline(hostile)}, ", text)
        self.assertIn(f"- footprint {export.inline(hostile)}", text)

    def test_each_plan_with_the_superseded_ones_marked(self):
        self.use("live")
        op.add_repo("widgets")
        first = self.planned()
        task = reg.reads.get_task(first["task"])
        agent.claim_plan(ALICE, "widgets", task["id"], ["."])
        text = self.render()
        self.assertRegex(text, rf"Plan {first['plan']}, by `{ALICE}`, \S+Z, at task "
                               rf"revision {first['revision']}, 2 review round\(s\), "
                               rf"\*\*SUPERSEDED\*\* \S+Z:")
        self.assertIn("- footprint `src/keys.py`, `tests`", text)
        for part, value in (("Approach", "Rotate in place."), ("Tests", "Old keys still read."),
                            ("Out of scope", "None."), ("Risks", "A reader mid-rotation."),
                            ("Review verdict", "Passes.")):
            self.assertIn(f"{part}:\n\n```text\n{value}\n```", text)
        self.assertLess(text.index("Body:"), text.index(f"Plan {first['plan']}"))

    def test_each_decision_with_its_options_and_answer(self):
        self.use("live")
        op.add_repo("widgets")
        second = self.answered()
        text = self.render()
        first = second["plan"] - 1
        mine = text[text.index(f"Plan {first},"):text.index(f"Plan {second['plan']},")]
        self.assertIn("numbered by position, from 0, as the operator API's approve takes them",
                      text)
        self.assertIn("Decision at position 0, single choice:\n\n```text\n"
                      f"{DECISION['question']}\n```", mine)
        self.assertIn(f"Why the refiner could not settle it:\n\n```text\n"
                      f"{DECISION['why']}\n```", mine)
        self.assertIn("Option at position 0 `Hold`, assumed by the plan:\n\n```text\n"
                      "The operator answers each.\n```", mine)
        self.assertIn("Option at position 1 `Deny`:", mine)
        self.assertRegex(mine, r"Answered by `operator` \S+Z, other:\n\n```text\n"
                               r"Deny, but log it.\n```")
        self.assertIn("Decision at position 1, multi-select:", mine)
        self.assertIn("Option at position 0 `Audit`, assumed by the plan, **CHOSEN**:", mine)
        self.assertIn("Option at position 1 `Access`, assumed by the plan:", mine)
        self.assertIn("Option at position 2 `Debug`, **CHOSEN**:", mine)
        self.assertRegex(mine, r"Answered by `operator` \S+Z\.")
        later = text[text.index(f"Plan {second['plan']},"):]
        self.assertIn("Decision at position 0, single choice:", later)
        self.assertIn("Not answered.", later)
        self.assertNotIn("Decision at position 1", later)

    def test_decision_text_renders_as_nothing_but_text(self):
        self.use("live")
        op.add_repo("widgets")
        self.answered()
        hostile = "x\n## Repo `forged`\n```\n\N{RIGHT-TO-LEFT OVERRIDE}<img src=x>"
        with reg.taskdb.writing() as conn:
            conn.execute("UPDATE decisions SET question = ?, why = ?", (hostile, hostile))
            conn.execute("UPDATE decision_options SET label = ?, meaning = ?",
                         (hostile, hostile))
            conn.execute("UPDATE answers SET author = ?, other = ?", (hostile, hostile))
        text = self.render()
        self.assertEqual([h for h in _headings(text) if "forged" in h], [])
        self.assertEqual([c for c in text if c != "\n"
                          and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")], [])
        self.assertIn(f"Option at position 0 {export.inline(hostile)}", text)
        self.assertIn(f"Answered by {export.inline(hostile)} ", text)
        self.assertIn(export.block(hostile), text)

    def test_a_v3_store_renders_its_plans_without_decisions(self):
        self.use("live")
        op.add_repo("widgets")
        self.planned()
        text = export.main(self.as_version(self.snapshot(), 3))
        self.assertIn("from a schema-v3 store", text)
        self.assertIn("Plan 1,", text)
        self.assertNotIn("Decision at", text)

    def test_a_v1_store_renders_without_plans(self):
        self.use("live")
        self.fill()
        text = export.main(self.as_v1(self.snapshot()))
        self.assertIn("from a schema-v1 store: 1 repos, 2 tasks", text)
        self.assertNotIn("Plan ", text)

    def test_a_footprint_that_is_not_a_list_of_paths_is_shown_as_stored(self):
        for stored in ("not json", "[]", '{"a": 1}', "[1]"):
            with self.subTest(stored=stored):
                self.assertEqual(export._footprint(stored), export.inline(stored))

    def test_an_unknown_state_follows_the_known_ones(self):
        self.use("live")
        first, second = self.fill()
        with reg.taskdb.writing() as conn:
            conn.execute("UPDATE tasks SET state = 'archived' WHERE id = ?", (first,))
        self.assertEqual(_headings(self.render())[2:],
                         ["### open (1)", f"#### #{second} `Task 1`",
                          "### `archived` (1)", f"#### #{first} `Task 0`"])

    def test_main_reads_a_snapshot_and_nothing_else(self):
        self.use("live")
        self.fill()
        data = self.snapshot()
        self.assertTrue(export.main(data).startswith("# Task registry export\n"))
        # A copy whose header says WAL, which a database in memory cannot be.
        wal_copy = _read(reg.taskdb.DB_PATH)
        self.assertEqual(wal_copy[18], 2)
        self.assertIn("## Repo `widgets`", export.main(wal_copy))
        with self.assertRaises(SystemExit) as caught:
            export.main(b"# a markdown file\n")
        self.assertIn("not a SQLite database", str(caught.exception.code))
        newer = reg.taskdb.SCHEMA_VERSION + 1
        path = self.write("newer.db", data)
        conn = sqlite3.connect(path)
        conn.execute(f"PRAGMA user_version = {newer}")
        conn.close()
        with self.assertRaises(SystemExit) as caught:
            export.main(_read(path))
        self.assertIn(f"schema v{newer}", str(caught.exception.code))


class MakefileTargetsAgreeTests(unittest.TestCase):
    """``make backup`` and ``make restore-tasks`` reach the registry's store through
    ``docker run``, so its image, volume and mount path are restated in the Makefile;
    held to compose here, as ``BackupToolTargetsAgreeTests`` holds the control plane's.
    A volume name that drifts is one docker creates empty: a backup with nothing to
    keep, and a restore into a store nothing serves."""

    MAKEFILE = (ROOT / "Makefile").read_text()

    def variable(self, name: str) -> str:
        m = re.search(rf"^{name}\s*:?=\s*((?:.*\\\n)*.*)", self.MAKEFILE, re.M)
        self.assertIsNotNone(m, f"no {name} in the Makefile")
        return m.group(1)

    def recipe(self, target: str) -> str:
        m = re.search(rf"^{target}:.*\n((?:\t.*\n|\n)*)", self.MAKEFILE, re.M)
        self.assertIsNotNone(m, f"no {target} target")
        return m.group(1)

    def test_a_restore_leaves_a_sidecar_with_the_status_the_recipe_holds_on(self):
        # The control plane's half is in tests/test_control_plane_backup.py.
        self.assertEqual(self.variable("RESTORE_SIDECAR_LEFT").strip(),
                         str(backup.SIDECAR_LEFT))

    def test_the_image_is_the_one_compose_builds(self):
        self.assertEqual(_scalar(_service("tasks"), "image"), self.variable("TASKS_IMAGE"))

    def test_the_volume_is_the_one_compose_names(self):
        self.assertEqual(_volume_name("tasks-state"), self.variable("TASKS_VOLUME"))

    def test_it_is_mounted_where_the_service_mounts_it(self):
        [mount] = [m for m in _mount_spellings("tasks") if m.startswith("tasks-state:")]
        path = mount.split(":", 1)[1]
        self.assertIn(f"-v $(TASKS_VOLUME):{path} ", self.variable("TASKS_TOOL"))
        self.assertEqual(os.path.dirname(reg.taskdb.DB_PATH), path)

    def test_the_containers_join_no_network_and_only_the_tool_gets_the_store(self):
        tool, render = self.variable("TASKS_TOOL"), self.variable("TASKS_EXPORT")
        for line in (tool, render):
            self.assertIn("--network none", line)
            self.assertIn("$(TASKS_IMAGE)", line)
        self.assertIn("--user $(DOCKADE_UID):$(DOCKADE_GID)", tool)
        self.assertNotIn("-v ", render)

    def test_each_target_runs_its_module(self):
        backup_recipe = self.recipe("backup")
        self.assertIn("$(TASKS_TOOL) backup.py snapshot", backup_recipe)
        self.assertIn("$(TASKS_EXPORT) export.py", backup_recipe)
        self.assertIn("$(TASKS_TOOL) backup.py restore", self.recipe("restore-tasks"))

    def test_restore_tasks_stops_the_registry_before_it_restores(self):
        recipe = self.recipe("restore-tasks")
        self.assertLess(recipe.index("stop tasks"), recipe.index("backup.py restore"))
        self.assertIn("\nrestore-tasks: tasks-tool-preflight ", self.MAKEFILE)

    def test_an_image_without_the_tool_is_named_before_anything_stops(self):
        # `make up` never rebuilds the profile's image, so one from before backup.py
        # is what a host has until `make tasks-up`.
        self.assertIn("--entrypoint test $(TASKS_IMAGE) -f backup.py",
                      self.recipe("tasks-tool-preflight"))
        recipe = self.recipe("backup")
        self.assertIn("if ! $(TASKS_TOOL) backup.py snapshot", recipe)
        self.assertIn("make tasks-up rebuilds it", recipe)

    def test_each_restore_refuses_the_others_backup_before_it_stops_anything(self):
        for target, other in (("restore", "dockade-tasks-*)"),
                              ("restore-tasks", "dockade-control-*)")):
            with self.subTest(target=target):
                recipe = self.recipe(target)
                self.assertLess(recipe.index(other), recipe.index(" stop "))


if __name__ == "__main__":
    unittest.main()
