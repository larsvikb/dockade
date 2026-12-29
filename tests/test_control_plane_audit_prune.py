# SPDX-License-Identifier: Apache-2.0
"""``control-plane/audit_prune.py``, ``make audit-prune``'s program, run as the recipe
runs it on scratch stores built by the app's own ``_init_db``: it drops audit rows and
unspent call tokens past the window, keeps the rest and everything that is policy, and
returns the freed pages. Each run is from ``control-plane/``, the image's WORKDIR, so
its imports resolve as they do there; not under ``-I``, which would drop that
directory from the import path."""
from __future__ import annotations

import itertools
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import types
import unittest
from typing import NamedTuple
from unittest import mock

from _loader import ROOT, load_control_plane
from test_sqlite_transaction_control import under_the_announced_default

cp = load_control_plane()

CONTROL_PLANE = ROOT / "control-plane"
DAY = 86400
#: Every table a prune must leave as it found it.
POLICY = ("rules", "approvals", "audit_cursor")


def _run(db: str, days: str | None) -> subprocess.CompletedProcess:
    env = {"CONTROL_DB": db, "PATH": os.environ.get("PATH", "")}
    if days is not None:
        env["AUDIT_RETENTION_DAYS"] = days
    return subprocess.run(
        [sys.executable, "-B", "audit_prune.py"], capture_output=True, text=True,
        check=False, cwd=CONTROL_PLANE, env=env)


def _prune(db: str, days: str | None = "30") -> str:
    done = _run(db, days)
    done.check_returncode()
    return done.stdout


class _Pages(NamedTuple):
    total: int
    free: int
    size: int


def _pages(db: str) -> _Pages:
    conn = sqlite3.connect(db)
    try:
        return _Pages(*(conn.execute(f"PRAGMA {name}").fetchone()[0]
                        for name in ("page_count", "freelist_count", "page_size")))
    finally:
        conn.close()


class _ScratchStore(unittest.TestCase):
    """A fresh store per test, made by the app's ``_init_db`` with no seed."""

    def setUp(self):
        self.db = os.path.join(self.enterContext(tempfile.TemporaryDirectory()),
                               "control.db")
        self.addCleanup(setattr, cp.store, "DB_PATH", cp.store.DB_PATH)
        self.addCleanup(setattr, cp.store, "SEED_PATH", cp.store.SEED_PATH)
        cp.store.DB_PATH = self.db
        cp.store.SEED_PATH = self.db + ".no-seed"
        cp.store._init_db()


class AuditPruneTests(_ScratchStore):
    def _audit(self, *ages_in_days: float) -> None:
        now = time.time()
        with cp.store._connect() as conn:
            conn.executemany("INSERT INTO audit(ts, kind) VALUES (?, 'allow')",
                             [(now - age * DAY,) for age in ages_in_days])
            conn.commit()

    def _audit_ages(self) -> list[int]:
        now = time.time()
        with cp.store._connect() as conn:
            return sorted(round((now - r[0]) / DAY)
                          for r in conn.execute("SELECT ts FROM audit"))

    def test_it_drops_old_call_tokens_and_keeps_recent_ones(self):
        old, now = time.time() - 31 * DAY, time.time()
        with cp.store._connect() as conn:
            for token, at in (("a" * 32, old), ("b" * 32, now)):
                conn.execute("INSERT INTO tool_call_tokens(token, approval_id, server, "
                             "tool, client, created_at) VALUES (?, 'card', 'mcp-github', "
                             "'get_me', NULL, ?)", (token, at))
                conn.execute("INSERT INTO audit(ts, kind) VALUES (?, 'allow')", (at,))
            conn.commit()
        printed = _prune(self.db)
        with cp.store._connect() as conn:
            tokens = [r[0] for r in conn.execute("SELECT token FROM tool_call_tokens")]
            audit = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        self.assertEqual((tokens, audit), (["b" * 32], 1))
        self.assertEqual(printed, "audit-prune: deleted 1 audit row(s) and 1 unspent "
                                  "call token(s) older than 30d, and returned 0.0 MB "
                                  "to the disk\n")

    def test_a_store_without_the_table_is_still_pruned(self):
        # A control plane older than the table, met by a newer image's program.
        with cp.store._connect() as conn:
            conn.execute("DROP TABLE tool_call_tokens")
            conn.execute("INSERT INTO audit(ts, kind) VALUES (1.0, 'allow')")
            conn.commit()
        self.assertIn("1 audit row(s) and 0 unspent", _prune(self.db))
        self.assertEqual(self._audit_ages(), [])

    def test_the_window_is_the_variable(self):
        self._audit(10)
        self.assertIn("deleted 0 audit row(s)", _prune(self.db, "30"))
        self.assertEqual(self._audit_ages(), [10])
        self.assertIn("deleted 1 audit row(s)", _prune(self.db, "7"))
        self.assertEqual(self._audit_ages(), [])

    def test_unset_the_window_is_thirty_days(self):
        self._audit(29, 31)
        self.assertIn("deleted 1 audit row(s) and 0 unspent call token(s) older than "
                      "30d", _prune(self.db, None))
        self.assertEqual(self._audit_ages(), [29])

    def test_a_window_it_cannot_use_is_refused_by_name_and_deletes_nothing(self):
        # A negative one would put the cutoff in the future and take every row.
        self._audit(0, 10, 40)
        for days in ("-1", ""):
            with self.subTest(days=days):
                done = _run(self.db, days)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(f"AUDIT_RETENTION_DAYS {days!r} is not a whole number from "
                              f"0 up", done.stderr)
                self.assertEqual(sorted(self._audit_ages()), [0, 10, 40])

    def test_a_window_of_zero_keeps_nothing(self):
        self._audit(0, 10)
        self.assertIn("deleted 2 audit row(s)", _prune(self.db, "0"))
        self.assertEqual(self._audit_ages(), [])

    def test_policy_is_left_as_it_was(self):
        old = time.time() - 365 * DAY
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO rules(pattern, action, source, created_at) "
                         "VALUES ('example.com', 'allow', 'operator', ?)", (old,))
            conn.execute("INSERT INTO approvals(id, ts, host, status) VALUES ('h', ?, "
                         "'widgets.example', 'denied')", (old,))
            conn.execute("INSERT INTO audit_cursor(path, inode, offset) "
                         "VALUES ('/audit/x.jsonl', 7, 42)")
            conn.execute("INSERT INTO audit(ts, kind) VALUES (?, 'allow')", (old,))
            conn.commit()

        def tables():
            with cp.store._connect() as conn:
                return {t: [tuple(r) for r in conn.execute(f"SELECT * FROM {t}")]  # noqa: S608 (fixed names)
                        for t in POLICY}

        before = tables()
        self.assertTrue(all(before.values()), before)
        self.assertIn("deleted 1 audit row(s)", _prune(self.db))
        self.assertEqual(tables(), before)

    def test_the_freed_pages_go_back_to_the_os(self):
        # A bare DELETE leaves them on the freelist, inside the file.
        with cp.store._connect() as conn:
            conn.executemany("INSERT INTO audit(ts, kind, host) VALUES (1.0, 'allow', ?)",
                             [("x" * 200,)] * 2000)
            conn.commit()
        before = _pages(self.db)
        printed = _prune(self.db)
        after = _pages(self.db)
        self.assertEqual(after.free, 0)
        returned = (before.total - after.total) * after.size / 1e6
        self.assertGreater(returned, 0.1)
        self.assertEqual(printed, f"audit-prune: deleted 2000 audit row(s) and 0 unspent "
                                  f"call token(s) older than 30d, and returned "
                                  f"{returned:.1f} MB to the disk\n")

    def test_a_store_in_another_mode_is_pruned_and_says_its_space_stays(self):
        # A store whose conversion at boot failed, or that no newer boot has met.
        with cp.store._connect() as conn:
            conn.execute("PRAGMA auto_vacuum = 0")
            conn.execute("VACUUM")
            conn.executemany("INSERT INTO audit(ts, kind, host) VALUES (1.0, 'allow', ?)",
                             [("x" * 200,)] * 2000)
            conn.commit()
        before = _pages(self.db)
        self.assertEqual(
            _prune(self.db),
            "audit-prune: deleted 2000 audit row(s) and 0 unspent call token(s) older "
            "than 30d, and returned no space: later rows will reuse it, because the "
            "store is not in incremental auto-vacuum, which the control plane sets when "
            "it starts and says why if it cannot\n")
        self.assertEqual(self._audit_ages(), [])
        after = _pages(self.db)
        self.assertEqual(after.total, before.total)
        self.assertGreater(after.free, 10)


class ShortBatchTests(_ScratchStore):
    """A decision writes its audit row before it answers, so between two batches any
    writer must get in. In process, with small batches and the pause replaced by a hook,
    so nothing here depends on timing."""

    ROWS, PAGES = 40, 3

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.multiple(
            cp.audit_prune, BATCH_ROWS=self.ROWS, BATCH_PAGES=self.PAGES,
            STEP_SECONDS=60.0))
        # Ages run against ids, so "oldest first" is not "lowest id first".
        with cp.store._connect() as conn:
            conn.executemany("INSERT INTO audit(ts, kind, host) VALUES (?, 'allow', ?)",
                             [(float(ts), "x" * 400) for ts in range(200, 0, -1)])
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def _old(self) -> list[float]:
        with cp.store._connect() as conn:
            return [r[0] for r in
                    conn.execute("SELECT ts FROM audit WHERE ts <= 200 ORDER BY ts")]

    def _prune_with_a_writer_in_every_pause(self):
        """Prune everything up to now: at each pause, the old rows left and the free
        pages, before and after a write that will not wait for a lock."""
        seen = []

        def write():
            left, free = self._old(), _pages(self.db).free
            conn = sqlite3.connect(self.db, timeout=0)
            try:
                conn.execute("INSERT INTO audit(ts, kind) VALUES (?, 'deny')",
                             (time.time(),))
                conn.commit()
            finally:
                conn.close()
            seen.append((left, free, _pages(self.db).free))

        with mock.patch.object(cp.audit_prune, "_pause", write):
            result = cp.audit_prune.prune(0)
        return seen, result

    def test_a_writer_gets_in_at_every_pause_and_no_batch_is_larger(self):
        seen, (deleted, _, _) = self._prune_with_a_writer_in_every_pause()
        self.assertEqual(deleted, 200)
        # The writes are newer than the cutoff, which is fixed at the start.
        with cp.store._connect() as conn:
            self.assertEqual([tuple(r) for r in conn.execute(
                "SELECT kind, COUNT(*) FROM audit GROUP BY kind")], [("deny", len(seen))])

        left = [200] + [len(rows) for rows, _, _ in seen]
        went = [a - b for a, b in itertools.pairwise(left) if a != b]
        self.assertEqual(went, [self.ROWS] * 5)

        reclaim = [(before, after) for rows, before, after in seen if not rows]
        steps = [last[1] - this[0] for last, this in itertools.pairwise(reclaim)
                 if last[1] != this[0]]
        self.assertGreaterEqual(len(steps), 2, seen)
        self.assertLessEqual(max(steps), self.PAGES)
        # A whole step, not the one page an unfetched pragma frees.
        self.assertEqual(steps[0], self.PAGES)
        self.assertEqual(seen[-1][1], 0)

    def test_a_reclaim_step_stops_at_its_time_limit_and_the_reclaim_finishes(self):
        # A clock on which every reading is half a limit after the last, and a page
        # bound no step reaches. The writer in each pause needs the cut step committed.
        ticks = itertools.count()
        clock = types.SimpleNamespace(time=time.time, monotonic=lambda: next(ticks) * 30.0)
        with mock.patch.multiple(cp.audit_prune, time=clock, BATCH_PAGES=1000):
            seen, _ = self._prune_with_a_writer_in_every_pause()
        reclaim = [(before, after) for rows, before, after in seen if not rows]
        steps = [last[1] - this[0] for last, this in itertools.pairwise(reclaim)
                 if last[1] != this[0]]
        self.assertGreater(len(steps), 5, seen)
        # Two rows read, and one more page for the row sqlite3 steps ahead.
        self.assertLessEqual(max(steps), 3)
        self.assertEqual(seen[-1][1], 0)

    def test_it_waits_out_the_apps_writes_and_its_checkpoint_blocks_none(self):
        # Every checkpoint mode but PASSIVE takes the write lock, and waits for readers
        # with it held.
        opened, ran = [], []

        def connect(*args, _real=sqlite3.connect, **kwargs):
            conn = _real(*args, **kwargs)
            opened.append(conn.execute("PRAGMA busy_timeout").fetchone()[0])
            conn.set_trace_callback(ran.append)
            return conn

        with mock.patch.object(cp.audit_prune, "_pause"), \
                mock.patch.object(cp.audit_prune.sqlite3, "connect", connect):
            cp.audit_prune.prune(0)
        self.assertEqual(opened, [10000])
        self.assertEqual([sql for sql in ran if "checkpoint" in sql],
                         ["PRAGMA wal_checkpoint(PASSIVE)"])

    def test_the_oldest_rows_go_first(self):
        seen, _ = self._prune_with_a_writer_in_every_pause()
        for rows, _, _ in seen:
            self.assertEqual(rows, [float(ts) for ts in range(201 - len(rows), 201)])

    def test_the_file_shrinks_while_the_app_holds_the_store_open(self):
        # The app's connections keep the WAL alive, so closing the prune's own does not
        # checkpoint it, and SQLite does so by itself only past 1000 pages.
        size = os.path.getsize(self.db)
        holder = cp.store._connect()
        self.addCleanup(holder.close)
        holder.execute("SELECT COUNT(*) FROM audit").fetchone()
        before = _pages(self.db)
        with mock.patch.object(cp.audit_prune, "_pause"):
            _, _, returned = cp.audit_prune.prune(0)
        after = _pages(self.db)
        self.assertEqual(os.path.getsize(self.db), after.total * after.size)
        self.assertLess(os.path.getsize(self.db), size)
        self.assertEqual(returned, (before.total - after.total) * after.size)

    def test_the_pause_outlasts_a_waiting_writers_sleep(self):
        # SQLite's busy handler sleeps up to 100 ms between tries; a shorter pause could
        # fall wholly inside one.
        with mock.patch.object(cp.audit_prune.time, "sleep") as sleep:
            cp.audit_prune._pause()
        [call] = sleep.call_args_list
        self.assertGreater(call.args[0], 0.1)


class AnnouncedAutocommitDefaultTests(_ScratchStore):
    """The prune under the ``autocommit`` default Python's docs announce, ``False``,
    under which the closing checkpoint raises "database table is locked". In process, as
    ``_prune``'s subprocess would escape the patch; the store is built before it, as
    today."""

    def test_old_rows_are_pruned_and_the_wal_checkpointed(self):
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO audit(ts, kind) VALUES (1.0, 'allow')")
            conn.commit()
        with under_the_announced_default():
            self.assertEqual(cp.audit_prune.prune(30), (1, 0, 0))


if __name__ == "__main__":
    unittest.main()
