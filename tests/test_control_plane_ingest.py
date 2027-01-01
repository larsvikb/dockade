# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the audit ingest (``control-plane/ingest.py``: the row mappers
and ``_drain``).

THREE STREAMS share one drain. Most of this file exercises the egress one, because the
rotation/cursor/partial-line machinery is shared and that is where it was written;
``ToolOutcomeRowTests`` covers what is specific to the gateway's outcome stream, which
is entirely in its mapper, and ``GitPushResultTests`` the git service's push results.

Not every egress decision is made by ``/authorize`` — the refused clients, the
relay guard, the port gate, the tunnel's TLS and SNI checks and the
permanent-lifeline allow are decided locally in the proxy — so the control plane tails
the proxy's audit file and ingests the lines marked ``central: false``. Two properties
carry the design and are what most of this file exercises:

  1. **Exactly-once.** Rows and the cursor advance in ONE transaction, which is
     the entire reason for pulling rather than being pushed to. Nothing here has
     an idempotency key, so if that transaction can ever half-commit the audit
     table silently grows duplicates.
  2. **No double-counting.** The ``central`` flag is the only thing separating a
     decision this store already recorded from one it has never seen. Every
     governed request produces a proxy line too; ingesting those would duplicate
     the entire log.

The reader is also a trust boundary — it parses a file written by the component
that faces the sandbox, carrying agent-influenced hostnames and URLs — so the
malformed/oversized/truncated cases are correctness tests, not politeness.

Dependency-free: ``fastapi``/``pydantic`` are stubbed (see ``tests/_loader.py``),
and the store is a throwaway SQLite file in this module's own temp dir, bound in
``setUpModule`` (``use_control_store`` in ``tests/_loader.py``)."""
from __future__ import annotations

import asyncio
import atexit
import contextlib
import gc
import glob
import io
import json
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

_TMP = tempfile.mkdtemp(prefix="dockade-cp-ingest-test-")
atexit.register(shutil.rmtree, _TMP, ignore_errors=True)
_DB = os.path.join(_TMP, "control.db")
_SEED = os.path.join(_TMP, "nonexistent-seed.txt")
# The import-time default for the control plane's store; ``setUpModule`` binds the
# store to these paths while this module's tests run, since another module may
# have loaded it first.
os.environ["CONTROL_DB"] = _DB
os.environ["CONTROL_SEED"] = _SEED

from _loader import (  # noqa: E402 (the env above is the import-time default)
    load_control_plane,
    load_execute,
    load_outcomes,
    use_control_store,
)

cp = load_control_plane()


def setUpModule():
    use_control_store(cp, _DB, _SEED)


def _line(**over) -> str:
    """A well-formed locally-decided audit line, as the proxy's _audit writes it."""
    rec = {"ts": 1000.0, "decision": "deny", "stage": "sni", "host": "evil.com",
           "client": "172.30.0.130", "reason": "possible domain-fronting",
           "central": False}
    rec.update(over)
    return json.dumps(rec) + "\n"


class _FailsOn:
    """A real connection that raises on the first statement containing `marker`.

    The crash point has to be BETWEEN the row insert and the cursor advance, which
    is the only window where a split transaction differs from a joined one. Failing
    at commit() instead looks identical either way — the first commit raises and
    nothing lands — which is how an earlier version of this test passed while a
    mutation that committed the rows separately survived it."""

    def __init__(self, conn, marker):
        self._conn, self._marker = conn, marker

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def __enter__(self):
        self._conn.__enter__()
        return self

    def __exit__(self, *exc):
        return self._conn.__exit__(*exc)

    def execute(self, sql, *a, **kw):
        if self._marker in sql:
            raise OSError("disk I/O error")
        return self._conn.execute(sql, *a, **kw)


def _loads_recursing_on(marker: bytes, real=json.loads):
    """``json.loads`` that raises RecursionError on a line holding ``marker`` and
    parses every other. The depth at which the real parser gives up is the
    interpreter's, so a test proving the catch raises the error rather than nesting."""
    def loads(s, *a, **kw):
        if isinstance(s, bytes) and marker in s:
            raise RecursionError("maximum recursion depth exceeded")
        return real(s, *a, **kw)
    return loads


class _DeepStr:
    """A value whose ``str()`` recurses, as a parsed value too deep to convert would."""

    def __str__(self):
        raise RecursionError("maximum recursion depth exceeded")


# Never closed, so it cannot parse: json.loads raises RecursionError on it on 3.13,
# and a ValueError on an interpreter that does not recurse. Well under DRAIN_BLOCK.
_DEEP_LINE = "[" * 200000 + "\n"


def _stream(name):
    """One ingest stream by name. The suite points a stream at a temp file, so it has
    to reach the object rather than the module constant it was built from."""
    return next(s for s in cp.ingest.STREAMS if s.name == name)


class IngestTestCase(unittest.TestCase):
    def setUp(self):
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM audit")
            conn.execute("DELETE FROM audit_cursor")
            conn.execute("DELETE FROM tool_call_tokens")
            conn.execute("DELETE FROM push_approvals")
            conn.commit()
        self.path = os.path.join(_TMP, f"audit-{self.id()}.jsonl")
        # The STREAM's path, not the module constant: `STREAMS` is built at import and
        # bakes the path into each entry, so rebinding the constant would leave the
        # drain reading the container path and every test silently exercising nothing.
        self.stream = _stream("egress")
        self.addCleanup(setattr, self.stream, "path", self.stream.path)
        self.stream.path = self.path
        # The drain mirrors ingested rows to stdout (make logs-cp). Capture it so a
        # test run stays readable, and so the mirror itself can be asserted on.
        self.out = io.StringIO()
        ctx = contextlib.redirect_stdout(self.out)
        ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)

    def _forget(self):
        """Start a subtest over: no rows and no cursor, so its file is read afresh."""
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM audit")
            conn.execute("DELETE FROM audit_cursor")
            conn.commit()

    def write(self, text, mode="a"):
        with open(self.path, mode) as f:
            f.write(text)

    def replace_file(self, text):
        """Swap in a genuinely different file. `os.remove` + recreate is not enough:
        the filesystem happily hands back the just-freed inode, which made the
        rotation test pass or fail on allocator luck."""
        tmp = self.path + ".new"
        with open(tmp, "w") as f:
            f.write(text)
        os.replace(tmp, self.path)

    def rotate(self):
        """Mimic RotatingFileHandler.doRollover: shift the numbered backups up (oldest
        first), move the active file to `.1`, and leave the active path free — the next
        write recreates it with a NEW inode, exactly as the handler does. Renames (not
        copies) so each file keeps its inode across the shuffle, which is what the drain
        follows it by."""
        n = 1
        while os.path.exists(f"{self.path}.{n}"):
            n += 1
        for i in range(n - 1, 0, -1):
            os.replace(f"{self.path}.{i}", f"{self.path}.{i + 1}")
        os.replace(self.path, f"{self.path}.1")

    def rows(self):
        with cp.store._connect() as conn:
            return conn.execute(
                "SELECT ts, kind, stage, host, port, proto, client, "
                "client_class, method, url, reason FROM audit ORDER BY id").fetchall()

    def cursor(self):
        with cp.store._connect() as conn:
            return conn.execute("SELECT inode, offset FROM audit_cursor "
                                "WHERE path=?", (self.path,)).fetchone()

    def ingest_rows(self):
        with cp.store._connect() as conn:
            return [(r["stage"], r["reason"]) for r in conn.execute(
                "SELECT stage, reason FROM audit WHERE kind='ingest' ORDER BY id")]

    def lose_file(self, stream):
        """Point the stream's cursor at an inode no current file has, and return it.
        Deleting and recreating the file cannot do this reliably — the filesystem may
        hand the just-freed inode straight back (the allocator luck replace_file()
        exists to sidestep), and then the cursor would 'find' it."""
        with cp.store._connect() as conn:
            conn.execute("UPDATE audit_cursor SET inode = inode + ? WHERE path = ?",
                         (10 ** 9, stream.path))
            conn.commit()
            return conn.execute("SELECT inode FROM audit_cursor WHERE path = ?",
                                (stream.path,)).fetchone()["inode"]


class RowMappingTests(IngestTestCase):
    """``_egress_row``: what becomes a row, and what is dropped."""

    def test_local_decision_becomes_a_row(self):
        self.assertEqual(
            cp.ingest._egress_row(_line().encode()),
            {"ts": 1000.0, "kind": "deny", "stage": "sni", "host": "evil.com",
             "port": None, "proto": None, "client": "172.30.0.130",
             "client_class": "sandbox", "method": None, "url": None,
             "reason": "possible domain-fronting"})

    def test_the_row_fills_exactly_the_columns_it_is_inserted_under(self):
        """A mapper used to return a positional tuple, and it agreed with its column
        list only by hand-counted index — adding one in the middle moved `reason`
        under the stdout mirror's `r[9]`, which would have printed the agent-supplied
        URL as the decision's reason. Names removed that class of bug; what remains is
        that a name the INSERT does not list is silently dropped by `r.get(c)`, so a
        field added to the mapper alone would vanish without failing anything."""
        row = cp.ingest._egress_row(_line().encode())
        self.assertEqual(set(row), set(cp.ingest._EGRESS_COLUMNS))

    def test_the_class_is_derived_from_the_client_the_proxy_reported(self):
        """The proxy sends no class and should not start: it knows only the
        lifeline's range and the addresses it refuses. These are its LOCAL
        decisions — the fronting refusal above among them — so deriving the class here
        is what keeps the column populated across the whole audit view, rather than
        empty on exactly the most alarming rows."""
        mcp = cp.ingest._egress_row(_line(client="172.28.0.5").encode())
        self.assertEqual(mcp["client_class"],
                         "mcp")
        # A client in no configured range is recorded as unclassified, not as NULL:
        # the row is still evidence, and "we could not place this caller" is a fact
        # worth keeping.
        odd = cp.ingest._egress_row(_line(client="203.0.113.9").encode())
        self.assertEqual(odd["client_class"],
                         cp.policy.UNCLASSIFIED)

    def test_central_true_is_never_ingested(self):
        """Every governed request writes a proxy line too. Ingesting those would
        duplicate the whole log against the rows /authorize already wrote."""
        self.assertIsNone(cp.ingest._egress_row(_line(central=True).encode()))

    def test_missing_flag_is_not_ingested(self):
        """Absence must read as 'unknown', not as 'local'. A line written by a proxy
        older than this field then under-reports rather than double-counting, which
        is the direction that degrades a view instead of corrupting a record."""
        rec = json.loads(_line())
        del rec["central"]
        self.assertIsNone(cp.ingest._egress_row((json.dumps(rec) + "\n").encode()))

    def test_truthy_non_false_flag_is_not_ingested(self):
        # `is not False`, not `not falsy`: 0 and "" must not read as local either.
        for garbled in (0, "", "false", None, [], "no"):
            with self.subTest(central=garbled):
                self.assertIsNone(cp.ingest._egress_row(_line(central=garbled).encode()))

    def test_unknown_decision_verbs_are_dropped(self):
        """The audit table's vocabulary is allow|deny|hold. The proxy's `startup`
        line lives in the same file and is not a decision."""
        for verb in ("startup", "deny-sni", "", "DENY", "allowish"):
            with self.subTest(kind=verb):
                self.assertIsNone(cp.ingest._egress_row(_line(decision=verb).encode()))
        for verb in ("allow", "deny", "hold"):
            with self.subTest(kind=verb):
                self.assertIsNotNone(cp.ingest._egress_row(_line(decision=verb).encode()))

    def test_unusable_timestamps_are_dropped(self):
        # A row with no usable instant cannot be placed in a time-ordered view.
        # `True` is here because bool is an int subclass, so a naive isinstance
        # check would silently file a decision at 1970-01-01T00:00:01.
        # 10 ** 400 parses as an int no float can hold: converting it raised, and
        # wedged the stream at that line.
        for ts in (None, "1000", float("nan"), float("inf"), True, [1000], 10 ** 400):
            with self.subTest(ts=ts):
                self.assertIsNone(cp.ingest._egress_row(_line(ts=ts).encode()))

    def test_an_int_timestamp_a_float_can_hold_is_kept(self):
        # 1 << 63 is past SQLite's INTEGER but well inside a float's range, so it
        # must come out a float: equal is not enough, since 1 << 63 == float(1 << 63)
        # and the raw int would fail the bind.
        for ts in (1000, 1 << 63):
            with self.subTest(ts=ts):
                mapped = cp.ingest._egress_row(_line(ts=ts).encode())["ts"]
                self.assertIs(type(mapped), float)
                self.assertEqual(mapped, float(ts))

    @staticmethod
    def _fields(line):
        """The mapped row, which is now a dict at the source. It used to be a tuple
        zipped against a column list here, and positional indexing is what broke when
        `client_class` landed in the middle of it — an assertion about `url` silently
        became one about `reason`. A mapper that returns names removes the class."""
        return cp.ingest._egress_row(line)

    def test_non_integer_port_becomes_null(self):
        for port in ("443", None, 4.5, True):
            with self.subTest(port=port):
                self.assertIsNone(self._fields(_line(port=port).encode())["port"])
        self.assertEqual(self._fields(_line(port=443).encode())["port"], 443)

    def test_a_port_outside_the_tcp_range_becomes_null(self):
        # Past SQLite's INTEGER (either sign) the INSERT raised, and wedged the stream.
        for port in (65536, -1, 1 << 63, -(1 << 63) - 1):
            with self.subTest(port=port):
                row = self._fields(_line(port=port).encode())
                self.assertIsNone(row["port"])
                self.assertEqual(row["host"], "evil.com")
        for port in (0, 65535):
            with self.subTest(port=port):
                self.assertEqual(self._fields(_line(port=port).encode())["port"], port)

    def test_agent_influenced_fields_are_truncated(self):
        """host/url come from what the sandbox asked for. The proxy records them
        faithfully; this reader is where an unbounded one stops being our problem."""
        f = self._fields(_line(host="h" * 9000, url="u" * 9000).encode())
        self.assertEqual(len(f["host"]), cp.store.DRAIN_MAX_FIELD)
        self.assertEqual(len(f["url"]), cp.store.DRAIN_MAX_FIELD)

    def test_an_escaped_field_is_truncated_after_the_escape(self):
        # Truncated first, a field of surrogates would be stored at six times the cap.
        n = cp.store.DRAIN_MAX_FIELD
        f = self._fields(_line(url=chr(0xDCFF) * n).encode())
        self.assertEqual(f["url"], ((chr(92) + "udcff") * n)[:n])

    def test_malformed_lines_are_dropped_not_guessed_at(self):
        for raw in (b"{not json", b"[]", b'"a string"', b"null", b"42",
                    b"\xff\xfe\x00binary"):
            with self.subTest(raw=raw):
                self.assertIsNone(cp.ingest._egress_row(raw))

    def test_a_line_too_deep_to_parse_is_dropped(self):
        # RecursionError is a RuntimeError, not a ValueError: uncaught, it wedged the
        # stream at that line for good.
        with mock.patch.object(cp.ingest.json, "loads", _loads_recursing_on(b"deep")):
            self.assertIsNone(cp.ingest._egress_row(_line(host="deep").encode()))
            self.assertIsNotNone(cp.ingest._egress_row(_line().encode()))

    def test_a_field_too_deep_to_convert_is_null_and_the_row_kept(self):
        self.assertIsNone(cp.ingest._ingest_field(_DeepStr()))
        rec = json.loads(_line(url="https://evil.com/"))
        rec["url"] = _DeepStr()
        with mock.patch.object(cp.ingest.json, "loads", return_value=rec):
            row = cp.ingest._egress_row(b"{}")
        self.assertEqual((row["host"], row["url"]), ("evil.com", None))


class DrainTests(IngestTestCase):
    """``_drain``: the cursor, and what it guarantees."""

    def test_drains_and_records_a_cursor(self):
        self.write(_line(host="a.example") + _line(host="b.example"))
        consumed = cp.ingest._drain(self.stream)
        self.assertEqual(consumed, os.path.getsize(self.path))
        self.assertEqual([r["host"] for r in self.rows()],
                         ["a.example", "b.example"])
        self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))

    def test_second_pass_over_unchanged_file_ingests_nothing(self):
        self.write(_line())
        cp.ingest._drain(self.stream)
        self.assertEqual(cp.ingest._drain(self.stream), 0)
        self.assertEqual(len(self.rows()), 1)

    def test_only_appended_bytes_are_ingested(self):
        self.write(_line(host="first.example"))
        cp.ingest._drain(self.stream)
        self.write(_line(host="second.example"))
        cp.ingest._drain(self.stream)
        self.assertEqual([r["host"] for r in self.rows()],
                         ["first.example", "second.example"])

    def test_crash_between_rows_and_cursor_rolls_both_back(self):
        """The exactly-once property, which is the whole reason for pulling with a
        cursor in this same store. Rows are inserted, then the cursor advance dies.
        If those are separate transactions the rows survive with no cursor to match,
        and the next pass ingests them AGAIN — silently, since nothing here carries
        an idempotency key."""
        self.write(_line())
        real_connect = cp.store._connect
        cp.store._connect = lambda: _FailsOn(real_connect(), "INSERT INTO audit_cursor")
        try:
            with self.assertRaises(OSError):
                cp.ingest._drain(self.stream)
        finally:
            cp.store._connect = real_connect
        self.assertEqual(self.rows(), [])
        self.assertIsNone(self.cursor())
        # ...and the retry after recovery ingests it exactly once, not twice.
        cp.ingest._drain(self.stream)
        self.assertEqual(len(self.rows()), 1)

    def test_partial_trailing_line_waits_for_its_newline(self):
        """The proxy appends while we read. A record without its newline is being
        written right now — parsing it would file half a decision, and skipping it
        as 'oversized' would lose one.

        The partial line must be the ENTIRE unread region, which is the only case
        that distinguishes waiting from skipping: with any complete line still
        unread ahead of it, the newline-search stops there and the partial tail is
        left alone for free. A first version of this test drained both at once and
        so proved nothing."""
        self.write(_line(host="complete.example"))
        cp.ingest._drain(self.stream)
        self.assertEqual([r["host"] for r in self.rows()], ["complete.example"])

        self.write('{"ts": 1001.0, "dec')                   # mid-append
        self.assertEqual(cp.ingest._drain(self.stream), 0)       # consumed nothing
        self.assertEqual(len(self.rows()), 1)

        self.write('ision": "deny", "host": "late.example", "central": false}\n')
        cp.ingest._drain(self.stream)
        self.assertEqual([r["host"] for r in self.rows()],
                         ["complete.example", "late.example"])
        self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))

    def test_empty_file_is_not_an_error(self):
        self.write("", mode="w")
        self.assertEqual(cp.ingest._drain(self.stream), 0)

    def test_missing_file_raises_so_the_loop_can_report_it(self):
        """Swallowed here it would be a permanently silent ingest — the exact
        failure shape this change exists to remove. _drain_stream, the loop's guarded
        step, owns the once-per-transition reporting."""
        with self.assertRaises(OSError):
            cp.ingest._drain(self.stream)

    def test_truncation_in_place_restarts_from_zero(self):
        self.write(_line(host="old.example") * 5)
        cp.ingest._drain(self.stream)
        self.write(_line(host="new.example"), mode="w")     # same inode, smaller
        cp.ingest._drain(self.stream)
        self.assertEqual([r["host"] for r in self.rows()][-1], "new.example")
        self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))

    def test_replaced_file_restarts_from_zero(self):
        """A file swapped out for a genuinely different inode with the old one gone
        (no sibling to follow) is the aged-out case: resume on the new file from zero.
        Without the inode check a fresh file would inherit the old offset and its first
        N bytes — the oldest decisions on it — would never be read."""
        self.write(_line(host="old.example") * 5)
        cp.ingest._drain(self.stream)
        old_inode = self.cursor()["inode"]
        self.replace_file(_line(host="rotated.example") * 5)  # new inode, same size
        cp.ingest._drain(self.stream)
        self.assertNotEqual(self.cursor()["inode"], old_inode)
        self.assertIn("rotated.example", [r["host"] for r in self.rows()])

    def test_rotation_drains_the_rolled_files_tail_losslessly(self):
        """The property the rotation-aware drain exists for. A file rolled aside while
        it still holds un-ingested lines must have that tail read from the sibling —
        NOT skipped the instant the fresh active file's new inode is noticed. Losing
        those lines would drop decisions from the record silently, which is the one
        thing an audit trail must never do."""
        cp.ingest.DRAIN_BLOCK = 512
        try:
            self.write(_line(host="early.example") * 40)
            self.assertGreater(cp.ingest._drain(self.stream), 0)
            self.assertLess(len(self.rows()), 40)          # one pass: a real tail left
            self.rotate()                                  # roll the partly-read file
            self.write(_line(host="fresh.example") * 3)    # fresh active, new inode
            for _ in range(60):
                if cp.ingest._drain(self.stream) == 0:
                    break
            hosts = [r["host"] for r in self.rows()]
            self.assertEqual(hosts.count("early.example"), 40)   # tail not lost
            self.assertEqual(hosts.count("fresh.example"), 3)
            self.assertEqual(hosts[-3:], ["fresh.example"] * 3)  # oldest-first order
        finally:
            cp.ingest.DRAIN_BLOCK = 1 << 20

    def test_multiple_backlogged_siblings_drain_oldest_first(self):
        """Two rollovers before the reader catches up: both siblings and the active
        file must ingest, in content order, exactly once each."""
        self.write(_line(host="gen1.example"))
        self.rotate()
        self.write(_line(host="gen2.example"))
        self.rotate()
        self.write(_line(host="gen3.example"))
        for _ in range(10):
            if cp.ingest._drain(self.stream) == 0:
                break
        self.assertEqual([r["host"] for r in self.rows()],
                         ["gen1.example", "gen2.example", "gen3.example"])

    def hosts(self):
        """The hosts ingested, without the `ingest` rows, which have none."""
        return [r["host"] for r in self.rows() if r["kind"] != "ingest"]

    def _lost(self, inode):
        """The one row a lost file leaves, whole."""
        return ("ingest-egress",
                f"egress audit ingest cursor lost its file ({self.path}, inode {inode} "
                "gone — a backup rotated out before it drained); resuming at the oldest "
                "file present, some egress records may be un-ingested and missing from "
                "/api/audit")

    def _ingest_then_lose(self):
        """A drained stream whose cursor's file is then gone; returns its inode."""
        self.write(_line(host="ingested.example"), mode="w")
        cp.ingest._drain(self.stream)
        return self.lose_file(self.stream)

    def test_cursor_whose_file_aged_out_warns_and_resumes(self):
        """If a backup is deleted (rotated past the backup count) before the reader
        finishes it, that is a genuine unread gap. It must leave one row in the trail —
        not be passed over in silence — and the reader must resume on the next file,
        not wedge."""
        gone = self._ingest_then_lose()
        self.replace_file(_line(host="afterward.example"))  # the file that took over
        self.assertEqual(cp.ingest._drain(self.stream), os.path.getsize(self.path))
        self.assertEqual(cp.ingest._drain(self.stream), 0)
        self.assertEqual(self.ingest_rows(), [self._lost(gone)])
        self.assertEqual(self.hosts(), ["ingested.example", "afterward.example"])
        # The row's mirror is the stdout line, not a second print beside it.
        self.assertEqual(self.out.getvalue().count("cursor lost its file"), 1)
        self.assertIn("AUDIT ingest stage=ingest-egress :: ", self.out.getvalue())
        self.assertNotIn("control-plane:", self.out.getvalue())

    def test_a_lost_file_is_one_row_while_its_replacement_is_empty(self):
        """Nothing is there to read, so only the cursor moving stops a row per pass."""
        for backup in (False, True):
            with self.subTest(backup=backup):
                self._forget()
                gone = self._ingest_then_lose()
                self.replace_file("")
                if backup:
                    self.rotate()
                    self.write("")
                self.assertEqual([cp.ingest._drain(self.stream) for _ in range(3)],
                                 [0, 0, 0])
                self.assertEqual(self.ingest_rows(), [self._lost(gone)])
                self.assertEqual(tuple(self.cursor()), (os.stat(self.path).st_ino, 0))
                self.write(_line(host="later.example"))
                cp.ingest._drain(self.stream)
                self.assertEqual(self.hosts(), ["ingested.example", "later.example"])
                self.assertEqual(len(self.ingest_rows()), 1)

    def test_a_lost_file_is_one_row_while_its_replacement_is_mid_append(self):
        gone = self._ingest_then_lose()
        line = _line(host="later.example")
        self.replace_file(line[:20])
        self.assertEqual([cp.ingest._drain(self.stream) for _ in range(2)], [0, 0])
        self.assertEqual(self.ingest_rows(), [self._lost(gone)])
        self.assertEqual(tuple(self.cursor()), (os.stat(self.path).st_ino, 0))
        self.write(line[20:])
        cp.ingest._drain(self.stream)
        self.assertEqual(self.hosts(), ["ingested.example", "later.example"])
        self.assertEqual(len(self.ingest_rows()), 1)

    def test_a_lost_file_resumes_at_the_oldest_file_present(self):
        gone = self._ingest_then_lose()
        self.replace_file(_line(host="older.example"))
        self.rotate()
        self.write(_line(host="newer.example"))
        for _ in range(3):
            cp.ingest._drain(self.stream)
        self.assertEqual(self.hosts(),
                         ["ingested.example", "older.example", "newer.example"])
        self.assertEqual(self.ingest_rows(), [self._lost(gone)])

    def test_a_file_renamed_during_the_scan_is_not_a_lost_one(self):
        """The first rotation of a stream, between the scan's listing of the backups,
        which finds none, and its stat of the active file, by then a new one. The
        file the cursor is in is on neither side, with a line still to read."""
        real_stat = os.stat
        line = _line(host="new.example")
        for name, new in (("empty", ""), ("half-written", line[:20]), ("whole", line)):
            with self.subTest(name):
                self._forget()
                self.write(_line(host="ingested.example"), mode="w")
                cp.ingest._drain(self.stream)
                self.write(_line(host="tail.example"))
                rotated = False

                def stat(path, *args, **kw):
                    nonlocal rotated
                    if path == self.path and not rotated:
                        rotated = True
                        self.rotate()
                        self.write(new)
                    return real_stat(path, *args, **kw)

                with mock.patch.object(cp.ingest.os, "stat", stat):
                    cp.ingest._drain(self.stream)
                self.assertTrue(rotated)
                for _ in range(3):
                    cp.ingest._drain(self.stream)
                self.write(line[len(new):])
                cp.ingest._drain(self.stream)
                self.assertEqual(self.hosts(),
                                 ["ingested.example", "tail.example", "new.example"])
                self.assertEqual(self.ingest_rows(), [])
                os.remove(f"{self.path}.1")

    @contextlib.contextmanager
    def _at_stat(self, target, nth, act):
        """Run ``act`` just before the ``nth`` stat of ``target``. Each scan stats a file
        once, the active one last: 1 is inside a pass's first scan, 2 its second."""
        real_stat, seen = os.stat, 0

        def stat(path, *args, **kw):
            nonlocal seen
            if path == target:
                seen += 1
                if seen == nth:
                    act()
            return real_stat(path, *args, **kw)

        with mock.patch.object(cp.ingest.os, "stat", stat):
            yield
        self.assertGreaterEqual(seen, nth, "the pass never reached that stat")

    def test_a_rotation_during_either_scan_skips_no_file(self):
        """The file missed is not the cursor's, so nothing would report it: the unread
        active file, renamed to `.1` once the scan is past that name."""
        def rotated():
            self.rotate()
            self.write(_line(host="new.example"))

        for drained in (["drained.example"], []):
            for nth in (1, 2):
                with self.subTest(drained=drained, scan=nth):
                    self._forget()
                    for old in glob.glob(glob.escape(self.path) + "*"):
                        os.remove(old)
                    for host in drained:
                        self.write(_line(host=host))
                        cp.ingest._drain(self.stream)
                        self.rotate()
                    self.write(_line(host="unread.example"))
                    with self._at_stat(self.path, nth, rotated):
                        cp.ingest._drain(self.stream)
                    for _ in range(4):
                        cp.ingest._drain(self.stream)
                    self.assertEqual(self.hosts(),
                                     [*drained, "unread.example", "new.example"])
                    self.assertEqual(self.ingest_rows(), [])

    def test_a_half_finished_rotation_during_a_scan_skips_no_file(self):
        """The backups renamed and the active file not yet: the second scan misses the
        unread backup, and still ends on the same active file as the first."""
        def backups_shifted():
            os.replace(f"{self.path}.2", f"{self.path}.3")
            os.replace(f"{self.path}.1", f"{self.path}.2")

        self.write(_line(host="drained.example"))
        cp.ingest._drain(self.stream)
        self.rotate()
        self.write(_line(host="unread.example"))
        self.rotate()
        self.write(_line(host="active.example"))
        with self._at_stat(f"{self.path}.1", 2, backups_shifted):
            cp.ingest._drain(self.stream)
        for _ in range(4):
            cp.ingest._drain(self.stream)
        self.assertEqual(self.hosts(),
                         ["drained.example", "unread.example", "active.example"])
        self.assertEqual(self.ingest_rows(), [])

    def test_a_stream_rotated_out_of_a_scan_is_not_a_missing_one(self):
        """The only file renamed after the second scan's listing, its successor not yet
        created: that scan is empty, and the stream must not be reported as absent."""
        self.write(_line(host="unread.example"))
        with self._at_stat(self.path, 2, self.rotate):
            self.assertEqual(cp.ingest._drain(self.stream), 0)
        cp.ingest._drain(self.stream)
        self.assertEqual(self.hosts(), ["unread.example"])

    def test_a_line_appended_between_the_scans_is_taken_by_that_pass(self):
        """Growth is not a rotation, and the size acted on is the later scan's."""
        self.write(_line(host="drained.example"))
        cp.ingest._drain(self.stream)
        line = _line(host="appended.example")
        with self._at_stat(self.path, 2, lambda: self.write(line)):
            self.assertEqual(cp.ingest._drain(self.stream), len(line))
        self.assertEqual(self.hosts(), ["drained.example", "appended.example"])

    def test_a_first_run_reports_no_lost_file(self):
        """No cursor yet is not a lost one, and nothing consumed leaves none."""
        for text, moved in (("", False), (_line()[:20], False), (_line(), True)):
            with self.subTest(text=text):
                self._forget()
                self.write(text, mode="w")
                cp.ingest._drain(self.stream)
                self.assertEqual(self.ingest_rows(), [])
                self.assertEqual(self.cursor() is not None, moved)

    def test_a_lost_file_is_reported_only_once_the_cursor_has_moved(self):
        """A pass that leaves the cursor where it was finds the loss again, so a row
        from that pass would be the first of two."""
        real_connect, real_fstat = cp.store._connect, os.fstat

        def moved_aside(fd):
            st = real_fstat(fd)
            return mock.Mock(st_ino=st.st_ino + 1)

        def refused():
            return mock.patch.object(
                cp.store, "_connect",
                lambda: _FailsOn(real_connect(), "INSERT INTO audit_cursor"))

        for name, broken, raises in (
                ("rotated under the open",
                 lambda: mock.patch.object(cp.ingest.os, "fstat", moved_aside), False),
                ("cursor write refused", refused, True)):
            with self.subTest(name):
                self._forget()
                gone = self._ingest_then_lose()
                before = tuple(self.cursor())
                self.replace_file(_line(host="afterward.example"))
                with broken():
                    if raises:
                        with self.assertRaises(OSError):
                            cp.ingest._drain(self.stream)
                    else:
                        self.assertEqual(cp.ingest._drain(self.stream), 0)
                self.assertEqual(self.ingest_rows(), [])
                self.assertEqual(tuple(self.cursor()), before)
                cp.ingest._drain(self.stream)
                self.assertEqual(self.ingest_rows(), [self._lost(gone)])
                self.assertEqual(self.cursor()["inode"], os.stat(self.path).st_ino)

    def test_a_lost_file_the_store_will_not_record_is_printed_and_not_repeated(self):
        self._ingest_then_lose()
        self.replace_file(_line(host="afterward.example"))
        with mock.patch.object(cp.store, "_audit",
                               side_effect=sqlite3.OperationalError("locked")):
            self.assertGreater(cp.ingest._drain(self.stream), 0)
        self.assertIn("control-plane: egress audit ingest cursor lost its file",
                      self.out.getvalue())
        self.assertEqual(self.cursor()["inode"], os.stat(self.path).st_ino)
        cp.ingest._drain(self.stream)
        self.assertEqual(self.ingest_rows(), [])

    def test_a_rotated_files_unterminated_tail_is_a_torn_record(self):
        """A rotated file never grows, so the tail is skipped rather than waited for,
        and it is short, so calling it oversized would misname what was lost."""
        torn = _line(host="torn.example")[:30]
        for before in ("", _line(host="whole.example")):
            with self.subTest(before=before):
                self._forget()
                self.write(before + torn, mode="w")
                self.rotate()
                self.write(_line(host="after.example"))
                self.out.seek(0)
                self.out.truncate()
                for _ in range(10):
                    if cp.ingest._drain(self.stream) == 0:
                        break
                self.assertEqual(self.hosts(),
                                 ["whole.example"] * bool(before) + ["after.example"])
                self.assertEqual(tuple(self.cursor()), (os.stat(self.path).st_ino,
                                                        os.path.getsize(self.path)))
                self.assertEqual(
                    [ln for ln in self.out.getvalue().splitlines() if "skipping" in ln],
                    [f"control-plane: audit ingest skipping a torn record at offset "
                     f"{len(before)} in {self.path}.1 (30 bytes, no newline)"])
                os.remove(f"{self.path}.1")

    def test_a_full_block_with_no_newline_is_an_oversized_line_in_any_file(self):
        with mock.patch.object(cp.ingest, "DRAIN_BLOCK", 512):
            for rotated in (False, True):
                with self.subTest(rotated=rotated):
                    self._forget()
                    self.write("x" * 512, mode="w")
                    path = self.path
                    if rotated:
                        self.rotate()
                        self.write("")
                        path += ".1"
                    self.out.seek(0)
                    self.out.truncate()
                    self.assertEqual(cp.ingest._drain(self.stream), 512)
                    self.assertEqual(
                        self.out.getvalue(),
                        "control-plane: audit ingest skipping an oversized line at "
                        f"offset 0 in {path} (>512 bytes)\n")

    def test_malformed_line_does_not_wedge_the_cursor(self):
        self.write("{not json\n" + _line(host="after.example"))
        cp.ingest._drain(self.stream)
        self.assertEqual([r["host"] for r in self.rows()], ["after.example"])
        self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))

    def test_a_line_too_deep_to_parse_does_not_wedge_the_cursor(self):
        # An interpreter that does not recurse on the genuine depth drops it as
        # unparsable, since it never closes; the stand-in parser holds the case on any.
        for deep, parser in ((_DEEP_LINE, json.loads),
                             (_line(host="deep.example"),
                              _loads_recursing_on(b"deep.example"))):
            with self.subTest(deep=deep[:20]):
                self._forget()
                with mock.patch.object(cp.ingest.json, "loads", parser):
                    self.write(deep + _line(host="after.example"), mode="w")
                    cp.ingest._drain(self.stream)
                self.assertEqual([r["host"] for r in self.rows()], ["after.example"])
                self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))

    def test_a_line_too_deep_to_parse_is_not_reported_as_a_failing_stream(self):
        _reset_ingest_state(self)
        self.write(_DEEP_LINE + _line(host="after.example"))
        with mock.patch.object(cp.ingest.json, "loads", _loads_recursing_on(b"[[[")):
            asyncio.run(cp.ingest._drain_stream(self.stream))
        self.assertEqual([r["host"] for r in self.rows()], ["after.example"])
        self.assertNotIn("ingest FAILING", self.out.getvalue())
        with cp.store._connect() as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM audit WHERE kind='ingest'").fetchone()[0], 0)

    def test_a_port_past_sqlites_integer_does_not_wedge_the_cursor(self):
        self.write(_line(host="a.example", port=1 << 63)
                   + _line(host="b.example", port=443))
        self.assertEqual(cp.ingest._drain(self.stream), os.path.getsize(self.path))
        self.assertEqual([(r["host"], r["port"]) for r in self.rows()],
                         [("a.example", None), ("b.example", 443)])
        self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))

    def test_a_timestamp_past_sqlites_integer_is_stored_as_real(self):
        self.write(_line(host="a.example", ts=1 << 63) + _line(host="b.example"))
        self.assertEqual(cp.ingest._drain(self.stream), os.path.getsize(self.path))
        self.assertEqual([(r["host"], r["ts"]) for r in self.rows()],
                         [("a.example", float(1 << 63)), ("b.example", 1000.0)])
        self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))

    def test_a_timestamp_no_float_holds_does_not_wedge_the_cursor(self):
        self.write(_line(host="a.example", ts=10 ** 400) + _line(host="b.example"))
        self.assertEqual(cp.ingest._drain(self.stream), os.path.getsize(self.path))
        self.assertEqual([r["host"] for r in self.rows()], ["b.example"])
        self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))

    def test_oversized_line_is_skipped_rather_than_stalling_the_tail(self):
        """One unbounded record must not stop every later decision from arriving."""
        cp.ingest.DRAIN_BLOCK = 512
        try:
            self.write(json.dumps({"ts": 1.0, "kind": "deny",
                                   "host": "x" * 4000, "central": False}) + "\n")
            self.write(_line(host="after.example"))
            for _ in range(20):
                if cp.ingest._drain(self.stream) == 0:
                    break
            self.assertEqual([r["host"] for r in self.rows()], ["after.example"])
        finally:
            cp.ingest.DRAIN_BLOCK = 1 << 20

    def test_ingested_rows_are_mirrored_to_the_live_log(self):
        """`make logs-cp` is described as a live feed of decisions. An ingested row
        IS a decision, so it belongs there — marked, because it arrives late and out
        of order relative to the lines around it."""
        self.write(_line(host="fronted.example"))
        cp.ingest._drain(self.stream)
        mirrored = self.out.getvalue()
        self.assertIn("fronted.example", mirrored)
        self.assertIn("(ingested)", mirrored)

    def test_backlog_larger_than_one_block_drains_over_passes(self):
        cp.ingest.DRAIN_BLOCK = 512
        try:
            self.write(_line(host="a.example") * 40)
            passes = 0
            while cp.ingest._drain(self.stream) > 0:
                passes += 1
            self.assertGreater(passes, 1)          # genuinely multi-block
            self.assertEqual(len(self.rows()), 40)
            self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))
        finally:
            cp.ingest.DRAIN_BLOCK = 1 << 20

    def test_a_lone_surrogate_is_stored_escaped_and_the_stream_moves_on(self):
        # The proxy's url for a raw path byte carries one (NOTES.md, "mitmproxy
        # decodes a raw path byte to a lone surrogate"). json.loads restores it from
        # the escape, and a row SQLite cannot bind used to stop the stream there.
        self.write(_line(host="a.example", url="https://a.example/" + chr(0xDCFF))
                   + _line(host="b.example"))
        self.assertEqual(cp.ingest._drain(self.stream), os.path.getsize(self.path))
        self.assertEqual([(r["host"], r["url"]) for r in self.rows()],
                         [("a.example", "https://a.example/" + chr(92) + "udcff"),
                          ("b.example", None)])
        self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))


class ToolOutcomeRowTests(unittest.TestCase):
    """``_tool_row``: what the gateway's stream may put in the crown-jewel store.

    A trust boundary in the sharpest sense in this repo. This file is written by the
    component that faces the agent, carries a THIRD PARTY's error text, and is the only
    path by which "how a tool call ended" reaches the audit trail. So the mapper is a
    whitelist: recognised stage, recognised status, usable timestamp, and every other
    line dropped rather than interpreted.

    The mapper is pure, and the drain around it is the same one the egress tests
    already exercise. The one exception is the column test, which drives the settle
    pass on a real connection and so needs the store's schema: ``setUpClass`` creates
    it, so the class passes when run on its own and not only after another class has."""

    @classmethod
    def setUpClass(cls):
        cp.store._init_db()

    @staticmethod
    def line(**over):
        rec = {"ts": 1000.0, "stage": "tool-result", "status": "ok",
               "server": "mcp-github", "tool": "get_me", "resume_token": None,
               "client": "172.30.0.130", "reason": None}
        rec.update(over)
        return (json.dumps(rec) + "\n").encode()

    def test_an_outcome_becomes_a_row(self):
        self.assertEqual(
            cp.ingest._tool_row(self.line()),
            {"ts": 1000.0, "kind": "outcome", "stage": "tool-result",
             "client": "172.30.0.130", "client_class": "sandbox", "reason": None,
             "server": "mcp-github", "tool": "get_me", "approval_id": None,
             "settled_by": None,
             "resume_token": None, "call_token": None, "disposition": None,
             "status": "ok", "result_bytes": None,
             "result_sha256": None, "duration": None})

    SHA = "0123456789abcdef" * 4

    def test_the_result_facts_land_in_their_columns(self):
        row = cp.ingest._tool_row(self.line(bytes=1234, sha256=self.SHA,
                                            duration=0.25))
        self.assertEqual((row["result_bytes"], row["result_sha256"], row["duration"]),
                         (1234, self.SHA, 0.25))
        self.assertEqual(cp.ingest._tool_row(self.line(bytes=0, duration=0))
                         ["duration"], 0.0)

    def test_a_malformed_fact_is_null_and_the_row_is_kept(self):
        # The outcome is the half an incident asks for first; one bad fact, from a
        # gateway gone wrong or a hand-edited line, must not cost it.
        bad = {
            "bytes": (-1, True, 1.5, "12", 1 << 63, None, [1]),
            "sha256": ("A" * 64, "g" * 64, "a" * 63, "a" * 65, 12, None,
                       self.SHA + "\n", " " + self.SHA),
            "duration": (-0.1, True, float("nan"), float("inf"), "1", None, 10 ** 400),
        }
        column = {"bytes": "result_bytes", "sha256": "result_sha256",
                  "duration": "duration"}
        for key, values in bad.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    row = cp.ingest._tool_row(self.line(
                        **{"bytes": 10, "sha256": self.SHA, "duration": 1.0,
                           key: value}))
                    self.assertIsNotNone(row)
                    self.assertIsNone(row[column[key]])
                    self.assertEqual(row["status"], "ok")
                    # Only its own fact goes: the others are still read.
                    others = {"bytes": 10, "sha256": self.SHA, "duration": 1.0}
                    del others[key]
                    for other, want in others.items():
                        self.assertEqual(row[column[other]], want)

    def test_a_line_without_facts_ingests_as_before(self):
        row = cp.ingest._tool_row(self.line())
        self.assertEqual(row["status"], "ok")
        self.assertEqual((row["result_bytes"], row["result_sha256"], row["duration"]),
                         (None, None, None))

    def test_the_row_fills_exactly_the_columns_it_is_inserted_under(self):
        # A name the INSERT does not list is silently dropped by `r.get(c)`, so a field
        # added to the mapper alone would vanish without failing anything. The extra
        # keys are the tokens and the disposition, which the settle pass takes out
        # before the insert.
        row = cp.ingest._tool_row(self.line(resume_token="c" * 32))
        self.assertEqual(set(row) - {"resume_token", "call_token", "disposition"},
                         set(cp.ingest._TOOL_COLUMNS))
        with cp.store._connect() as conn:
            cp.ingest._settle_tool_row(conn, row)
        self.assertEqual(set(row), set(cp.ingest._TOOL_COLUMNS))

    def test_an_approval_id_on_the_line_is_never_taken(self):
        # An id the gateway wrote would be the gateway crediting a card on its own
        # word: with a token, with none, and with no token key at all, as a gateway
        # older than resume tokens wrote it.
        lines = {"resume token": self.line(resume_token="c" * 32, approval_id="a" * 32),
                 "call token": self.line(call_token="c" * 32, approval_id="a" * 32),
                 "null token": self.line(approval_id="a" * 32)}
        rec = json.loads(lines["null token"])
        del rec["resume_token"]
        lines["no token key"] = (json.dumps(rec) + "\n").encode()
        for name, line in lines.items():
            with self.subTest(name):
                self.assertIsNone(cp.ingest._tool_row(line)["approval_id"])

    def test_the_decision_word_is_a_constant_the_stream_cannot_choose(self):
        # THE ONE THAT MATTERS. A stream that could name its own decision word could
        # write `allow` into the audit trail — letting a compromised gateway forge
        # governance history rather than merely report a result. The word is ours; the
        # stream's own vocabulary lives in `status`.
        for forged in ("allow", "deny", "hold", "revoke", None, 12):
            with self.subTest(kind=forged):
                row = cp.ingest._tool_row(self.line(kind=forged))
                self.assertEqual(row["kind"], "outcome")

    def test_a_line_from_another_stage_is_dropped(self):
        # `stage` is the discriminator, written on every record by the gateway so this
        # can be a whitelist rather than a guess. Anything else is not ours to read.
        for stage in ("tool-call", "sni", "", None, "TOOL-RESULT"):
            with self.subTest(stage=stage):
                self.assertIsNone(cp.ingest._tool_row(self.line(stage=stage)))

    def test_an_unknown_status_is_dropped_rather_than_stored(self):
        # The vocabulary is agreed across a file and two images with no compiler. An
        # unrecognised word must not reach a column an operator filters on — it would
        # be a value no facet can select and no reader can interpret.
        for status in ("succeeded", "OK", "", None, True, "ok "):
            with self.subTest(status=status):
                self.assertIsNone(cp.ingest._tool_row(self.line(status=status)))

    def test_every_status_the_gateway_can_write_is_accepted(self):
        # The other direction, and the failure it prevents is silent: a status the
        # gateway emits and this drops is an outcome that never appears, on exactly the
        # calls that went wrong.
        for status in cp.ingest.TOOL_STATUSES:
            with self.subTest(status=status):
                self.assertEqual(cp.ingest._tool_row(self.line(status=status))["status"],
                                 status)

    def test_the_vocabulary_matches_the_gateways(self):
        # Two modules in two images on two networks; this process cannot import that
        # one. A word added there and not here is dropped at the door — fail-safe, but
        # invisible, so it is held by a test rather than by a habit.
        outcomes = load_outcomes()
        self.assertEqual(set(cp.ingest.TOOL_STATUSES), set(outcomes.STATUSES))

    def test_the_dispositions_match_the_gateways(self):
        outcomes = load_outcomes()
        self.assertEqual(cp.ingest.DISPOSITIONS, outcomes.DISPOSITIONS)
        self.assertEqual(set(cp.ingest._SETTLED_BY), set(cp.ingest.DISPOSITIONS))

    def test_the_unsettled_server_matches_the_gateways(self):
        # holds._list_granted keeps a card `running` past a row on this server, since
        # the claim it stands for may still end in a row of its own. If the gateway's
        # `_unsettled` wrote another name, that row would read as the card's final
        # `ended` while a concurrent resume's call might still succeed.
        execute = load_execute()
        with mock.patch.object(execute.outcomes, "record") as record:
            execute._unsettled("tok", None, "why")
        self.assertEqual(record.call_args.args[1], cp.holds.UNSETTLED_SERVER)

    def test_the_stdout_guard_matches_the_gateways(self):
        # The same text reaches both live feeds, and store.py's comment says they
        # escape it alike; two copies of one pattern, held equal here for that reason.
        outcomes = load_outcomes()
        self.assertEqual((cp.store._UNPRINTABLE.pattern, cp.store._UNPRINTABLE.flags),
                         (outcomes._UNPRINTABLE.pattern, outcomes._UNPRINTABLE.flags))

    def test_a_malformed_line_is_dropped_not_guessed_at(self):
        for raw in (b"{not json", b"", b"null", b"[]", b'"tool-result"', b"3"):
            with self.subTest(raw=raw):
                self.assertIsNone(cp.ingest._tool_row(raw))

    def test_a_line_too_deep_to_parse_is_dropped(self):
        with mock.patch.object(cp.ingest.json, "loads", _loads_recursing_on(b"deep")):
            self.assertIsNone(cp.ingest._tool_row(self.line(tool="deep")))
            self.assertIsNotNone(cp.ingest._tool_row(self.line()))

    def _mapped(self, **over):
        """The row for a line whose named fields hold a value ``str()`` cannot take."""
        rec = json.loads(self.line())
        rec.update(over)
        with mock.patch.object(cp.ingest.json, "loads", return_value=rec):
            return cp.ingest._tool_row(b"{}")

    def test_a_field_too_deep_to_convert_is_null_and_the_row_kept(self):
        row = self._mapped(reason=_DeepStr())
        self.assertEqual((row["tool"], row["reason"]), ("get_me", None))

    def test_a_settled_field_too_deep_to_convert_drops_the_line(self):
        # NULLed instead, a line carrying both tokens would read as carrying one, and
        # ``_settle_tool_row`` would credit a card that a line with both never does;
        # on a call token's line, a NULLed client, server or tool would be compared as
        # if the line said none.
        for field in ("resume_token", "call_token"):
            with self.subTest(field=field):
                tokens = {"resume_token": "a" * 32, "call_token": "b" * 32}
                tokens[field] = _DeepStr()
                self.assertIsNone(self._mapped(**tokens))
        for field in ("client", "server", "tool"):
            with self.subTest(field=field):
                self.assertIsNone(self._mapped(call_token="b" * 32,
                                               **{field: _DeepStr()}))

    def test_without_a_call_token_a_compared_field_too_deep_is_null_and_kept(self):
        # Only the call token's path compares client, server and tool, so a line that
        # will not take it has no reason to lose its row.
        for tokens in ({}, {"resume_token": "a" * 32}):
            for field in ("client", "server", "tool"):
                with self.subTest(tokens=tokens, field=field):
                    row = self._mapped(**tokens, **{field: _DeepStr()})
                    self.assertIsNotNone(row)
                    self.assertIsNone(row[field])
                    self.assertEqual(row["status"], "ok")

    def test_an_unusable_timestamp_is_dropped(self):
        # The gateway's own clock, not our receipt time — so a backlog sorts where it
        # happened. NaN and infinity parse as floats and would sort absurdly.
        for ts in ("1000", None, float("nan"), float("inf"), True, [1], 10 ** 400):
            with self.subTest(ts=ts):
                self.assertIsNone(cp.ingest._tool_row(self.line(ts=ts)))

    def test_third_party_text_is_truncated_on_the_way_in(self):
        # `reason` is an error message a SERVER wrote. The gateway caps it too, and
        # this cap does not depend on that: the store is what must not be bloated by
        # one call, and this module cannot see the check that happens upstream.
        row = cp.ingest._tool_row(self.line(reason="x" * 9000, tool="t" * 9000))
        self.assertEqual(len(row["reason"]), cp.store.DRAIN_MAX_FIELD)
        self.assertEqual(len(row["tool"]), cp.store.DRAIN_MAX_FIELD)

    def test_the_class_is_derived_from_the_client_the_gateway_reported(self):
        # Same arrangement as the egress rows: the writer sends no class and should not
        # start. Deriving here keeps the column populated across the whole view, so an
        # operator filtering by class does not lose the outcome rows.
        self.assertEqual(cp.ingest._tool_row(self.line())["client_class"], "sandbox")
        # A client the map does not place is `unclassified`, not NULL — the same word
        # the egress side records. NULL means "written before classes existed"; this
        # means "observed, and outside every known range", and an operator filtering
        # the audit view has to be able to tell those apart.
        self.assertEqual(
            cp.ingest._tool_row(self.line(client=None))["client_class"],
            cp.policy._client_class(None))


class ToolOutcomeDrainTests(IngestTestCase):
    """The outcome stream through the REAL drain and into the store.

    The mapper tests above stop at the mapper; this is the one that proves the
    generalisation actually wired a second stream up — that it has its own cursor row,
    its own columns, and does not collide with the egress one."""

    def setUp(self):
        super().setUp()
        self.tool_path = os.path.join(_TMP, f"tool-{self.id()}.jsonl")
        self.tool = _stream("tool outcomes")
        self.addCleanup(setattr, self.tool, "path", self.tool.path)
        self.tool.path = self.tool_path

    def write(self, *records):
        with open(self.tool_path, "a") as f:
            for rec in records:
                f.write(json.dumps({"ts": 1000.0, "stage": "tool-result",
                                    "status": "ok", "server": "mcp-github",
                                    "tool": "get_me", "client": "172.30.0.130",
                                    **rec}) + "\n")

    def rows(self):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, server, tool, approval_id, status, reason "
                "FROM audit ORDER BY id")]

    def test_an_outcome_reaches_the_store(self):
        self.write({"status": "tool-error", "resume_token": None,
                    "reason": "Resource not accessible by personal access token"})
        cp.ingest._drain(self.tool)
        self.assertEqual(self.rows(), [
            {"kind": "outcome", "stage": "tool-result", "server": "mcp-github",
             "tool": "get_me", "approval_id": None, "status": "tool-error",
             "reason": "Resource not accessible by personal access token"}])

    def test_a_lost_file_is_reported_as_this_streams(self):
        self.write({})
        cp.ingest._drain(self.tool)
        gone = self.lose_file(self.tool)
        cp.ingest._drain(self.tool)
        self.assertEqual(self.ingest_rows(), [
            ("ingest-tool",
             f"tool outcomes audit ingest cursor lost its file ({self.tool_path}, inode "
             f"{gone} gone — a backup rotated out before it drained); resuming at the "
             "oldest file present, some tool outcomes records may be un-ingested and "
             "missing from /api/audit")])

    def test_an_over_cap_line_the_gateway_writes_reaches_the_store_and_its_card(self):
        # The gateway's own writer, so the over-cap line is the one the gateway writes,
        # and it reaches the store through the resume path (the equality test holds the
        # rest of the vocabulary).
        self._ask("op-id-big", "b" * 32)
        reason = ("the reply from mcp-github passed 16777216 bytes and was not read "
                  "further; the request was sent and may have run")
        outcomes = load_outcomes({"GATEWAY_AUDIT_LOG": self.tool_path})
        with contextlib.redirect_stdout(io.StringIO()):
            outcomes.setup()
            try:
                outcomes.record("too-large", "mcp-github", "get_me", reason,
                                resume_token="b" * 32, client="172.30.0.130")
            finally:
                for handler in list(outcomes.logger.handlers):
                    outcomes.logger.removeHandler(handler)
                    handler.close()
        cp.ingest._drain(self.tool)
        with cp.store._connect() as conn:
            stored = [tuple(r) for r in conn.execute(
                "SELECT status, reason, approval_id, settled_by FROM audit "
                "ORDER BY id")]
        self.assertEqual(stored, [("too-large", reason, "op-id-big", "resume")])

    def test_the_result_facts_reach_the_store(self):
        sha = "ab" * 32
        self.write({"bytes": 42, "sha256": sha, "duration": 1.5},
                   {"bytes": "x", "sha256": "nope", "duration": float("nan")})
        cp.ingest._drain(self.tool)
        with cp.store._connect() as conn:
            stored = [tuple(r) for r in conn.execute(
                "SELECT status, result_bytes, result_sha256, duration FROM audit "
                "ORDER BY id")]
        self.assertEqual(stored, [("ok", 42, sha, 1.5), ("ok", None, None, None)])

    def _ask(self, approval_id, token, deadline=None):
        """A tool ask row, as the control plane holds it, for a token to map to."""
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                "args_digest, status, deadline, resume_token) VALUES "
                "(?, 0, 'mcp-github', 'get_me', '{}', 'd', 'pending', ?, ?)",
                (approval_id, time.time() + 3600 if deadline is None else deadline,
                 token))
            conn.commit()

        def drop():
            with cp.store._connect() as conn:
                conn.execute("DELETE FROM tool_approvals WHERE id=?", (approval_id,))
                conn.commit()
        self.addCleanup(drop)

    def test_a_known_token_is_stored_as_its_asks_id_and_never_itself(self):
        # The join the trail is queried by: the outcome's row names the ask the hold,
        # the click and the claim already name.
        self._ask("op-id-known", "c" * 32)
        self.write({"status": "ok", "resume_token": "c" * 32})
        cp.ingest._drain(self.tool)
        self.assertEqual(self.rows()[0]["approval_id"], "op-id-known")
        with cp.store._connect() as conn:
            stored = json.dumps([dict(r) for r in conn.execute("SELECT * FROM audit")])
        self.assertNotIn("c" * 32, stored)
        self.assertNotIn("c" * 32, self.out.getvalue())
        self.assertIn("approval_id=op-id-known", self.out.getvalue())

    def test_an_unknown_token_is_stored_as_no_id(self):
        self.write({"status": "ok", "resume_token": "d" * 32})
        cp.ingest._drain(self.tool)
        self.assertIsNone(self.rows()[0]["approval_id"])

    def test_a_line_from_before_resume_tokens_keeps_its_row_and_no_id(self):
        # An old gateway was handed the operator's id and wrote it with no token key.
        # Taken verbatim, any id a gateway wrote would credit a card, so it is not:
        # the row and its status are kept, and the id is NULL.
        self.write({"status": "tool-error", "approval_id": "e" * 32})
        cp.ingest._drain(self.tool)
        [row] = self.rows()
        self.assertEqual((row["status"], row["approval_id"]), ("tool-error", None))

    def _mint(self, card="op-id-pin", server="mcp-github", tool="get_me",
              client="172.30.0.130"):
        """A call token as ``/tool/authorize`` mints one for a call a pin answered."""
        return cp.store._mint_call_token(card, server, tool, client)

    @staticmethod
    def _tokens():
        with cp.store._connect() as conn:
            return [r["token"] for r in conn.execute("SELECT token FROM tool_call_tokens")]

    def test_a_call_token_credits_its_card_once_and_is_spent(self):
        token = self._mint()
        self.write({"call_token": token}, {"call_token": token, "status": "timeout"})
        cp.ingest._drain(self.tool)
        self.assertEqual([(r["status"], r["approval_id"]) for r in self.rows()],
                         [("ok", "op-id-pin"), ("timeout", None)])
        self.assertEqual(self._tokens(), [])
        # Kept out of the store and the live feed, as a resume token is.
        with cp.store._connect() as conn:
            stored = json.dumps([dict(r) for r in conn.execute("SELECT * FROM audit")])
        self.assertNotIn(token, stored)
        self.assertNotIn(token, self.out.getvalue())

    def test_a_call_token_on_another_call_credits_nothing_and_is_spent(self):
        # A mismatched line is a buggy gateway's, and it spends the token anyway: the
        # token was minted for one call and that call's line is not coming.
        for field, value in (("server", "mcp-other"), ("tool", "merge"),
                             ("client", "172.30.0.131"), ("client", None)):
            with self.subTest(field=field, value=value):
                token = self._mint()
                self.write({"call_token": token, field: value})
                cp.ingest._drain(self.tool)
                self.assertIsNone(self.rows()[-1]["approval_id"])
                self.assertEqual(self._tokens(), [])

    def test_a_client_too_deep_to_convert_does_not_settle_a_no_client_token(self):
        # NULLed, the client would match a token minted with none, spend it and
        # credit the pin's card on a line that named some other client.
        token = self._mint(client=None)
        self.write({"call_token": token, "client": "deep.example"})
        real = json.loads

        def loads(s, *a, **kw):
            rec = real(s, *a, **kw)
            if isinstance(s, bytes) and b"deep.example" in s:
                rec["client"] = _DeepStr()
            return rec

        with mock.patch.object(cp.ingest.json, "loads", loads):
            cp.ingest._drain(self.tool)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self._tokens(), [token])

    def test_a_call_token_minted_with_no_client_matches_a_line_with_none(self):
        token = self._mint(client=None)
        self.write({"call_token": token, "client": None})
        cp.ingest._drain(self.tool)
        self.assertEqual(self.rows()[0]["approval_id"], "op-id-pin")

    def test_an_unknown_call_token_or_both_handles_or_neither_give_no_id(self):
        self._ask("op-id-ask", "a" * 32)
        token = self._mint()
        self.write({"call_token": "e" * 32},
                   {"call_token": token, "resume_token": "a" * 32},
                   {"call_token": None, "resume_token": None})
        cp.ingest._drain(self.tool)
        self.assertEqual([r["approval_id"] for r in self.rows()], [None, None, None])

    def test_only_an_id_from_a_resume_token_is_marked_as_settled_by_it(self):
        # The mark is what tells a card's own call from the calls its pin answered,
        # which name the same card (holds._list_granted): every other path leaves it
        # NULL, a call token that credits the card included.
        self._ask("op-id-own", "a" * 32)
        token = self._mint(card="op-id-own")
        self.write({"resume_token": "a" * 32}, {"call_token": token},
                   {"resume_token": "f" * 32}, {"resume_token": None},
                   {"resume_token": "a" * 32, "call_token": self._mint()})
        cp.ingest._drain(self.tool)
        with cp.store._connect() as conn:
            marked = [tuple(r) for r in conn.execute(
                "SELECT approval_id, settled_by FROM audit ORDER BY id")]
        self.assertEqual(marked, [("op-id-own", "resume"), ("op-id-own", None),
                                  (None, None), (None, None), (None, None)])

    def test_a_call_run_first_is_settled_by_its_disposition(self):
        # The held run, a release and a discard name the same card. Only the release
        # is the card's ending (`resume`), so the held run never ends it.
        self._ask("op-id-first", "a" * 32)
        self.write({"resume_token": "a" * 32, "disposition": "held"},
                   {"resume_token": "a" * 32, "disposition": "released"},
                   {"resume_token": "a" * 32, "disposition": "discarded"},
                   {"resume_token": "a" * 32},
                   {"resume_token": "f" * 32, "disposition": "held"},
                   {"call_token": self._mint(card="op-id-first"),
                    "disposition": "held"})
        cp.ingest._drain(self.tool)
        with cp.store._connect() as conn:
            marked = [tuple(r) for r in conn.execute(
                "SELECT approval_id, settled_by FROM audit ORDER BY id")]
        self.assertEqual(marked, [("op-id-first", "held"), ("op-id-first", "resume"),
                                  ("op-id-first", "discarded"),
                                  ("op-id-first", "resume"), (None, None),
                                  ("op-id-first", None)])

    def test_a_held_line_keeps_no_reason_and_a_release_does(self):
        self._ask("op-id-why", "a" * 32)
        self.write({"resume_token": "a" * 32, "disposition": "held",
                    "status": "tool-error", "reason": "the server's own words"},
                   {"resume_token": "a" * 32, "disposition": "released",
                    "status": "tool-error", "reason": "the server's own words"})
        cp.ingest._drain(self.tool)
        self.assertEqual([r["reason"] for r in self.rows()],
                         [None, "the server's own words"])

    def test_a_line_with_an_unknown_disposition_is_dropped(self):
        self._ask("op-id-odd", "a" * 32)
        self.write(*({"resume_token": "a" * 32, "disposition": value}
                     for value in ("released ", "Held", "", 1, True, ["held"])))
        cp.ingest._drain(self.tool)
        self.assertEqual(self.rows(), [])

    def test_the_held_run_leaves_a_granted_card_open_and_the_release_ends_it(self):
        self._ask("op-id-card", "a" * 32)
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET status='allowed', resolved_at=?, "
                         "resolved_by='operator', claimed_at=? WHERE id='op-id-card'",
                         (time.time(), time.time()))
            conn.commit()
        self.write({"resume_token": "a" * 32, "disposition": "held"})
        cp.ingest._drain(self.tool)
        [entry] = cp.holds._list_granted()
        self.assertEqual(entry["state"], "running")
        self.write({"resume_token": "a" * 32, "disposition": "discarded",
                    "status": "ok"})
        cp.ingest._drain(self.tool)
        self.assertEqual(cp.holds._list_granted()[0]["state"], "running")
        self.write({"resume_token": "a" * 32, "disposition": "released",
                    "status": "tool-error", "reason": "released"})
        cp.ingest._drain(self.tool)
        [entry] = cp.holds._list_granted()
        self.assertEqual((entry["state"], entry["status"], entry["reason"]),
                         ("ended", "tool-error", "released"))

    def test_a_drain_that_rolls_back_leaves_the_token_unspent(self):
        # Exactly-once with the drain: the spend is on its connection and inside its
        # transaction, so an insert that fails takes the delete back with the rows.
        token = self._mint()
        self.write({"call_token": token})
        insert = self.tool.insert
        self.addCleanup(setattr, self.tool, "insert", insert)
        self.tool.insert = "INSERT INTO no_such_table VALUES (?)"
        with self.assertRaises(sqlite3.OperationalError):
            cp.ingest._drain(self.tool)
        self.assertEqual(self._tokens(), [token])
        self.tool.insert = insert
        cp.ingest._drain(self.tool)
        self.assertEqual(self.rows()[0]["approval_id"], "op-id-pin")
        self.assertEqual(self._tokens(), [])

    def test_mapping_a_token_writes_nothing_to_the_ask(self):
        # A plain read, not ``holds._get_tool_ask``, whose expiry pass would turn every
        # outcome line into a write: an ask already past its window stays as it was.
        self._ask("op-id-due", "f" * 32, deadline=time.time() - 60)
        self.write({"status": "ok", "resume_token": "f" * 32})
        cp.ingest._drain(self.tool)
        with cp.store._connect() as conn:
            status = conn.execute("SELECT status FROM tool_approvals WHERE id=?",
                                  ("op-id-due",)).fetchone()["status"]
            changes = conn.execute("SELECT COUNT(*) FROM audit WHERE stage='tool-ask'"
                                   ).fetchone()[0]
        self.assertEqual((status, changes), ("pending", 0))
        self.assertEqual(self.rows()[0]["approval_id"], "op-id-due")

    def test_a_reason_cannot_add_a_line_to_the_live_feed(self):
        # Q10, one hop later: the drain mirrors every ingested row to `make logs-cp`,
        # so the gateway's escaping alone would only move the forgery.
        forged = "denied\nAUDIT outcome (ingested) ok mcp-github__merge_pull_request"
        self.write({"status": "tool-error", "reason": forged})
        cp.ingest._drain(self.tool)
        mirrored = [line for line in self.out.getvalue().splitlines()
                    if line.startswith("AUDIT")]
        self.assertEqual(len(mirrored), 1)
        self.assertIn("denied\\nAUDIT", mirrored[0])
        # ...and the store keeps it as it arrived.
        self.assertEqual(self.rows()[0]["reason"], forged)

    def test_the_two_streams_keep_separate_cursors(self):
        # `audit_cursor` is keyed by path, which is what lets a second stream be a
        # second row rather than a second table. Sharing one would make each drain
        # rewind or skip the other's file.
        self.write({})
        with open(self.path, "a") as f:
            f.write(_line() + "\n")
        cp.ingest._drain(self.tool)
        cp.ingest._drain(self.stream)
        with cp.store._connect() as conn:
            paths = {r["path"] for r in conn.execute("SELECT path FROM audit_cursor")}
        self.assertEqual(paths, {self.tool_path, self.path})
        self.assertEqual(len(self.rows()), 2)

    def test_a_second_pass_ingests_nothing(self):
        # Exactly-once, for the new stream specifically: the shared drain advances its
        # cursor in the same transaction as the rows, and nothing here has an
        # idempotency key to fall back on.
        self.write({}, {})
        cp.ingest._drain(self.tool)
        self.assertEqual(cp.ingest._drain(self.tool), 0)
        self.assertEqual(len(self.rows()), 2)

    def test_unrecognised_lines_advance_the_cursor_without_storing(self):
        # A dropped line must not wedge the tail behind it. The gateway writes only
        # outcome records today, but the file is on a shared volume and the drain must
        # be incurious rather than fragile.
        self.write({})
        with open(self.tool_path, "a") as f:
            f.write('{"stage":"something-else","ts":1.0}\n')
            f.write("not json at all\n")
        self.write({"status": "timeout"})
        cp.ingest._drain(self.tool)
        self.assertEqual([r["status"] for r in self.rows()], ["ok", "timeout"])
        self.assertEqual(cp.ingest._drain(self.tool), 0)

    def test_a_line_too_deep_to_parse_does_not_wedge_the_cursor(self):
        for deep, parser in ((_DEEP_LINE, json.loads),
                             ('{"tool": "deep.example"}\n',
                              _loads_recursing_on(b"deep.example"))):
            with self.subTest(deep=deep[:20]):
                self._forget()
                with mock.patch.object(cp.ingest.json, "loads", parser):
                    with open(self.tool_path, "w") as f:
                        f.write(deep)
                    self.write({"status": "timeout"})
                    cp.ingest._drain(self.tool)
                self.assertEqual([r["status"] for r in self.rows()], ["timeout"])
                self.assertEqual(self.cursor_offset(), os.path.getsize(self.tool_path))

    def test_a_timestamp_no_float_holds_does_not_wedge_the_cursor(self):
        self.write({"status": "tool-error", "ts": 10 ** 400}, {"status": "timeout"})
        self.assertEqual(cp.ingest._drain(self.tool), os.path.getsize(self.tool_path))
        self.assertEqual([r["status"] for r in self.rows()], ["timeout"])
        self.assertEqual(self.cursor_offset(), os.path.getsize(self.tool_path))

    def cursor_offset(self):
        with cp.store._connect() as conn:
            return conn.execute("SELECT offset FROM audit_cursor WHERE path=?",
                                (self.tool_path,)).fetchone()["offset"]

    def test_the_mirror_reads_like_the_gateways_own_line(self):
        # `make logs-cp` and `make logs-tg` should show the same call in the same
        # shape, because that is how a broken ingest is spotted: present in one, absent
        # in the other.
        self._ask("op-id-mirror", "b" * 32)
        self.write({"status": "tool-error", "resume_token": "b" * 32, "reason": "403"})
        cp.ingest._drain(self.tool)
        printed = self.out.getvalue()
        self.assertIn("outcome (ingested) tool-error mcp-github__get_me", printed)
        self.assertIn("approval_id=op-id-mirror", printed)
        self.assertIn(":: 403", printed)

    def test_a_lone_surrogate_is_stored_escaped_and_the_stream_moves_on(self):
        # A server's error text can echo an argument the agent sent.
        self.write({"status": "tool-error", "reason": "bad " + chr(0xD800)},
                   {"status": "ok"})
        self.assertEqual(cp.ingest._drain(self.tool), os.path.getsize(self.tool_path))
        self.assertEqual([(r["status"], r["reason"]) for r in self.rows()],
                         [("tool-error", "bad " + chr(92) + "ud800"), ("ok", None)])


class StalledStreamTests(IngestTestCase):
    """``_check_growth`` reports an egress file that stopped growing while
    ``/authorize`` kept answering, and stays quiet for a proxy that is merely quiet.

    Driven with explicit clock values rather than sleeps; each call is one drain pass."""

    def setUp(self):
        super().setUp()
        for state in (cp.ingest._owed, cp.ingest._growth, cp.ingest._stalled):
            self.addCleanup(state.pop, "egress", None)
            state.pop("egress", None)
        self.grace = cp.ingest.STALL_GRACE
        self.write(_line())

    def answer(self, n=1):
        for _ in range(n):
            cp.ingest._expect_line("egress")

    def check(self, now):
        cp.ingest._check_growth(self.stream, now)

    def reports(self, word):
        return [ln for ln in self.out.getvalue().splitlines() if word in ln]

    def test_answers_with_no_new_line_past_the_grace_are_reported_once(self):
        self.answer()
        self.check(0)                       # baseline
        self.answer(2)
        self.check(1)                       # owed lines first seen
        self.check(1 + self.grace)
        self.check(2 + self.grace)
        stalled = self.reports("STALLED")
        self.assertEqual(len(stalled), 1)
        self.assertIn(self.path, stalled[0])
        self.assertIn("2 answered", stalled[0])
        self.assertIn("may never reach /api/audit", stalled[0])

    def test_a_stall_from_the_very_first_answer_is_caught(self):
        # The baseline is taken before anything is owed, so one answer is enough.
        self.check(0)
        self.answer()
        self.check(1)
        self.check(1 + self.grace)
        self.assertEqual(len(self.reports("STALLED")), 1)
        self.assertIn("1 answered", self.reports("STALLED")[0])

    def test_within_the_grace_it_is_silent(self):
        self.answer()
        self.check(0)
        self.answer()
        self.check(1)
        self.check(self.grace)
        self.assertEqual(self.reports("STALLED"), [])

    def test_a_file_that_grows_after_answers_is_silent(self):
        self.answer()
        self.check(0)
        self.answer()
        self.check(1)
        self.write(_line())
        self.check(1 + self.grace)
        self.assertEqual(self.reports("STALLED"), [])

    def test_a_quiet_proxy_is_not_a_stalled_one(self):
        # No answers since the file last moved: nothing is owed, however long.
        self.answer()
        self.check(0)
        self.check(10 * self.grace)
        self.check(20 * self.grace)
        self.assertEqual(self.reports("STALLED"), [])

    def test_growth_after_a_stall_is_reported_once(self):
        self.answer()
        self.check(0)
        self.answer()
        self.check(1)
        self.check(1 + self.grace)
        self.write(_line())
        self.check(2 + self.grace)
        self.check(3 + self.grace)
        self.assertEqual(len(self.reports("growing again")), 1)

    def test_a_rotation_counts_as_growth(self):
        # A new inode under the path is the writer working, even at the same size.
        self.answer()
        self.check(0)
        self.answer()
        self.check(1)
        self.replace_file(_line())
        self.check(1 + self.grace)
        self.assertEqual(self.reports("STALLED"), [])

    def test_a_missing_file_is_left_to_the_drain_to_report(self):
        self.answer()
        os.remove(self.path)
        self.check(0)
        self.check(10 * self.grace)
        self.assertEqual(self.reports("STALLED"), [])

    def test_the_drain_loop_checks_every_stream(self):
        checked = []
        with mock.patch.object(cp.ingest, "_drain_stream", mock.AsyncMock()), \
                mock.patch.object(cp.ingest, "_check_growth",
                                  side_effect=lambda st, now: checked.append(st)), \
                mock.patch.object(cp.ingest.asyncio, "sleep",
                                  side_effect=asyncio.CancelledError), \
                self.assertRaises(asyncio.CancelledError):
            asyncio.run(cp.ingest._audit_drain_loop())
        self.assertEqual(checked, list(cp.ingest.STREAMS))

    def test_every_authorize_answer_is_owed_a_line_even_a_failed_one(self):
        # A 500 is still a line: the proxy records its fail-closed deny.
        before = cp.ingest._owed.get("egress", 0)
        with mock.patch.object(cp.api_authorize, "_answer",
                               side_effect=RuntimeError("store locked")), \
                self.assertRaises(RuntimeError):
            cp.api_authorize.authorize(object())
        with mock.patch.object(cp.api_authorize, "_answer", return_value="ok"):
            cp.api_authorize.authorize(object())
        self.assertEqual(cp.ingest._owed["egress"], before + 2)



class ToolStalledStreamTests(IngestTestCase):
    """The tool stream is watched as egress is, with its own grace: its owed line
    follows the call, which may run for the gateway's whole call timeout."""

    #: The gateway's default call timeout (`tool-gateway/execute.py`), which
    #: tests/test_topology.py holds ``TOOL_STALL_GRACE`` above.
    CALL_TIMEOUT = 45.0

    def setUp(self):
        super().setUp()
        _reset_ingest_state(self)
        self.tool = _stream("tool outcomes")
        self.addCleanup(setattr, self.tool, "path", self.tool.path)
        self.tool.path = self.path
        self.write(json.dumps({"ts": 1000.0, "stage": "tool-result", "status": "ok"})
                   + "\n")

    def owe(self, n=1):
        for _ in range(n):
            cp.ingest._expect_line(self.tool.name)

    def check(self, now):
        cp.ingest._check_growth(self.tool, now)

    def reports(self, word):
        return [ln for ln in self.out.getvalue().splitlines() if word in ln]

    def test_a_call_still_running_is_not_a_stall(self):
        self.check(0)
        self.owe()
        self.check(1)
        self.check(1 + cp.ingest.STALL_GRACE)
        self.check(1 + self.CALL_TIMEOUT)
        self.assertEqual(self.reports("STALLED"), [])

    def test_past_its_grace_it_is_reported_once_counting_tool_calls(self):
        self.check(0)
        self.owe(2)
        self.check(1)
        self.check(1 + cp.ingest.TOOL_STALL_GRACE)
        self.check(2 + cp.ingest.TOOL_STALL_GRACE)
        stalled = self.reports("STALLED")
        self.assertEqual(len(stalled), 1)
        self.assertIn("tool outcomes audit file STALLED", stalled[0])
        self.assertIn("2 allowed or claimed tool call(s)", stalled[0])


class GitPushResultTests(IngestTestCase):
    """How an allowed push ended, from the git service's file through the REAL drain:
    credited once, to the card its token names, and to nothing on the line's own word."""

    TOKEN = "e" * 32
    OLD, NEW = "a" * 40, "b" * 40
    WORDS = f"refs/heads/task-1-widgets {OLD}..{NEW} (force)"

    def setUp(self):
        super().setUp()
        self.push = cp.ingest.GIT_PUSH_STREAM
        self.addCleanup(setattr, self.push, "path", self.push.path)
        self.push.path = self.path
        self._card()

    def _card(self, approval_id="push-1", token=TOKEN, status="allowed"):
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO push_approvals(id, ts, repo, client, client_class, ref, "
                "old_sha, new_sha, force, default_branch, commits, subjects, files, "
                "insertions, deletions, paths, status, result_token) VALUES "
                "(?, 0, 'github.com/acme/widgets', '172.30.0.7', 'then-class', "
                "'refs/heads/task-1-widgets', ?, ?, 1, 'trunk', 1, '[]', 0, 0, 0, '[]', "
                "?, ?)", (approval_id, self.OLD, self.NEW, status, token))
            conn.commit()

    def _start_over(self):
        self._forget()
        if os.path.exists(self.path):
            os.remove(self.path)
        with cp.store._connect() as conn:
            conn.execute("UPDATE push_approvals SET result_status=NULL, "
                         "result_reason=NULL")
            conn.commit()

    @classmethod
    def line(cls, **over):
        return json.dumps({"ts": 1000.0, "stage": "git-push-result",
                           "result_token": cls.TOKEN, "status": "pushed",
                           "reason": "the ref moved", **over}) + "\n"

    def drain(self, *lines):
        self.write("".join(lines))
        while cp.ingest._drain(self.push):
            pass

    def outcomes(self):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT ts, kind, stage, host, repo, client, client_class, approval_id, "
                "status, reason, settled_by FROM audit ORDER BY id")]

    def recorded(self, approval_id="push-1"):
        with cp.store._connect() as conn:
            return tuple(conn.execute(
                "SELECT result_status, result_reason FROM push_approvals WHERE id=?",
                (approval_id,)).fetchone())

    def assert_uncredited(self, row, opening, reason="the ref moved"):
        self.assertEqual((row["host"], row["repo"], row["client"], row["client_class"],
                          row["approval_id"], row["reason"]),
                         ("github.com", None, None, None, None, f"{opening}: {reason}"))

    def test_a_result_credits_the_card_which_says_whose_it_is(self):
        for status in cp.ingest.PUSH_STATUSES:
            with self.subTest(status=status):
                self._start_over()
                # What the line says of itself is not read.
                self.drain(self.line(status=status, repo="github.com/x/y", client="1.2.3.4",
                                     approval_id="forged", kind="allow"))
                self.assertEqual(self.outcomes(), [
                    {"ts": 1000.0, "kind": "outcome", "stage": "git-push-result",
                     "host": "github.com", "repo": "github.com/acme/widgets",
                     "client": "172.30.0.7", "client_class": "then-class",
                     "approval_id": "push-1", "status": status, "settled_by": None,
                     "reason": f"{self.WORDS}: the ref moved"}])
                self.assertEqual(self.recorded(), (status, "the ref moved"))
                self.assertIn(f"outcome (ingested) {status} git push "
                              f"approval_id=push-1 :: {self.WORDS}", self.out.getvalue())
                self.assertNotIn(self.TOKEN, self.out.getvalue())

    def test_a_push_rules_allow_is_credited_as_a_cards_is(self):
        # The row the decision itself writes, so its shape and ingest's read agree.
        zero, repo = "0" * 40, "github.com/acme/widgets"
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO push_rules(repo, client_class, created_at) "
                         "VALUES (?, 'agent', 0)", (repo,))
            conn.commit()
        self.addCleanup(self._no_push_rules)
        with mock.patch.object(cp.policy, "_client_class", return_value="agent"):
            answer = cp.holds._authorize_push(
                "172.30.0.7", repo,
                [{"ref": "refs/heads/task-2-x", "old": zero, "new": self.NEW}], "trunk",
                False, 1, [], {"files": 0, "insertions": 0, "deletions": 0, "paths": []})
        line = self.line(result_token=answer.result_token)
        self.drain(line, line)
        allow, outcome = self.outcomes()
        self.assertEqual((allow["kind"], allow["approval_id"]), ("allow", answer.approval_id))
        self.assertEqual({k: outcome[k] for k in ("kind", "stage", "repo", "client",
                                                  "client_class", "approval_id", "status",
                                                  "reason")},
                         {"kind": "outcome", "stage": "git-push-result", "repo": repo,
                          "client": "172.30.0.7", "client_class": "agent",
                          "approval_id": answer.approval_id, "status": "pushed",
                          "reason": f"refs/heads/task-2-x {zero}..{self.NEW} (new branch): "
                                    f"the ref moved"})
        self.assertEqual(self.recorded(answer.approval_id), ("pushed", "the ref moved"))

    @staticmethod
    def _no_push_rules():
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM push_rules")
            conn.commit()

    def test_a_result_with_no_reason_is_the_update_alone(self):
        self.drain(self.line(reason=None), self.line(reason=None))
        self.assertEqual([r["reason"] for r in self.outcomes()], [self.WORDS])
        self.assertEqual(self.recorded(), ("pushed", None))

    def test_a_line_written_twice_adds_no_row(self):
        self.drain(self.line(), self.line(ts=1001.0))       # in one block
        self.drain(self.line())                              # and in a later pass
        self.assertEqual([r["approval_id"] for r in self.outcomes()], ["push-1"])
        # A dropped line is still a consumed one.
        self.assertEqual(self.cursor()["offset"], os.path.getsize(self.path))

    def test_a_second_different_result_is_kept_and_credited_to_nothing(self):
        for over in ({"status": "failed"}, {"reason": "another"}):
            with self.subTest(over):
                self._start_over()
                self.drain(self.line(), self.line(**over))
                first, second = self.outcomes()
                self.assertEqual(first["approval_id"], "push-1")
                self.assert_uncredited(
                    second, "a second, different result for push push-1",
                    over.get("reason", "the ref moved"))
                self.assertEqual(self.recorded(), ("pushed", "the ref moved"))

    def test_a_token_naming_no_allowed_push_is_kept_and_credited_to_nothing(self):
        self._card("push-pending", "1" * 32, "pending")
        self._card("push-denied", "2" * 32, "denied")
        self._card("push-expired", "3" * 32, "expired")
        self._card("push-tokenless", None)
        for token in ("f" * 32, "1" * 32, "2" * 32, "3" * 32, None, ["x"], "push-1"):
            with self.subTest(token=token):
                self.drain(self.line(result_token=token))
                self.assert_uncredited(self.outcomes()[-1],
                                       "a result whose token names no allowed push")
        self.assertEqual(len(self.outcomes()), 7)
        for card in ("push-1", "push-pending", "push-denied", "push-expired",
                     "push-tokenless"):
            self.assertEqual(self.recorded(card), (None, None))

    def test_a_line_it_does_not_recognise_is_dropped(self):
        for over in ({"stage": "tool-result"}, {"stage": None}, {"status": "ok"},
                     {"status": None}, {"status": ["pushed"]}, {"ts": None},
                     {"ts": True}, {"ts": float("nan")}):
            with self.subTest(over):
                self.assertIsNone(cp.ingest._git_push_row(self.line(**over).encode()))
        self.drain(self.line(status="Pushed"), "[]\n", "not json\n")
        self.assertEqual((self.outcomes(), self.recorded()), ([], (None, None)))

    def test_text_is_escaped_on_the_row_and_on_the_card(self):
        self.drain(self.line(reason="bad \ud800"), self.line(reason="bad \ud800"))
        [row] = self.outcomes()
        self.assertEqual(row["reason"], f"{self.WORDS}: bad \\ud800")
        self.assertEqual(self.recorded(), ("pushed", "bad \\ud800"))

    def test_a_reason_is_cut_to_the_stores_cap_with_the_update_before_it(self):
        self.drain(self.line(reason="x" * 9000), self.line(reason="x" * 9000))
        [row] = self.outcomes()
        self.assertEqual(len(row["reason"]), cp.store.DRAIN_MAX_FIELD)
        self.assertTrue(row["reason"].startswith(self.WORDS))

    def test_a_drain_that_rolls_back_records_no_result(self):
        self.write(self.line())
        real = cp.store._connect
        with mock.patch.object(cp.store, "_connect",
                               lambda: _FailsOn(real(), "INSERT INTO audit_cursor")), \
                self.assertRaises(OSError):
            cp.ingest._drain(self.push)
        self.assertEqual((self.outcomes(), self.recorded()), ([], (None, None)))
        cp.ingest._drain(self.push)
        self.assertEqual([r["approval_id"] for r in self.outcomes()], ["push-1"])

    def test_the_settled_row_fills_exactly_the_columns_it_is_inserted_under(self):
        row = cp.ingest._git_push_row(self.line().encode())
        with cp.store._connect() as conn:
            self.assertTrue(cp.ingest._settle_push_row(conn, row))
        self.assertEqual(set(row), set(cp.ingest._GIT_PUSH_COLUMNS))

    def test_the_stream_waits_for_a_whole_push_and_is_drained(self):
        self.assertEqual(self.push.grace, 600.0 + cp.ingest.STALL_GRACE)
        self.assertIn(self.push, cp.ingest.STREAMS)

    def test_every_stream_defined_has_its_stakes_and_a_stage(self):
        defined = [v for v in vars(cp.ingest).values()
                   if isinstance(v, cp.ingest._Stream)]
        self.assertIn(self.push, defined)
        for stream in defined:
            with self.subTest(stream=stream.name):
                self.assertTrue(cp.ingest._STREAM_STAKES[stream.name])
                self.assertRegex(cp.ingest._INGEST_STAGES[stream.name]["stage"],
                                 r"^ingest-")


def _reset_ingest_state(test):
    """Clear the module's transition state for every stream, now and after the test, so
    one test's failure cannot read as the next one's transition."""
    names = [s.name for s in cp.ingest.STREAMS]
    states = (cp.ingest._owed, cp.ingest._growth, cp.ingest._stalled,
              cp.ingest._drain_failing, cp.ingest._watch_failing)

    def clear():
        for state in states:
            for name in names:
                state.pop(name, None)

    clear()
    test.addCleanup(clear)


class _LoopTestCase(IngestTestCase):
    """The real loop, over the egress stream alone, pointed at the test's file."""

    def setUp(self):
        super().setUp()
        _reset_ingest_state(self)
        streams = mock.patch.object(cp.ingest, "STREAMS", (self.stream,))
        streams.start()
        self.addCleanup(streams.stop)
        self.write(_line())

    def passes(self, n, between=None):
        """Run ``n`` passes of the loop; ``between(i)`` runs after pass ``i``."""
        done = 0

        async def sleep(_seconds):
            nonlocal done
            done += 1
            if between is not None:
                between(done)
            if done >= n:
                raise asyncio.CancelledError

        with mock.patch.object(cp.ingest.asyncio, "sleep", side_effect=sleep), \
                self.assertRaises(asyncio.CancelledError):
            asyncio.run(cp.ingest._audit_drain_loop())

    def lines(self, word):
        return [ln for ln in self.out.getvalue().splitlines() if word in ln]


def _raising_first(n, real, error=RuntimeError):
    """A stand-in for ``real`` that raises ``error`` on its first ``n`` calls."""
    calls = 0

    def stand_in(*args):
        nonlocal calls
        calls += 1
        if calls <= n:
            raise error(f"call {calls}")
        return real(*args)

    return stand_in


class StallWatchTests(_LoopTestCase):
    """``_check_growth`` is its own guarded step, beside the drain rather than inside
    it, so neither failing stops the other."""

    def test_a_watch_that_raises_is_reported_once_in_its_own_words(self):
        self.write(_line(host="second.example"))
        with mock.patch.object(cp.ingest, "_check_growth",
                               side_effect=_raising_first(2, cp.ingest._check_growth)):
            self.passes(6)                    # three passes past the recovery
        self.assertEqual(len(self.lines("stall watch FAILING for egress")), 1)
        # Not the drain's words: rows arrived the whole time, so its stakes are false.
        self.assertEqual(self.lines("ingest FAILING"), [])
        self.assertEqual([r["host"] for r in self.rows() if r["kind"] != "ingest"],
                         ["evil.com", "second.example"])
        self.assertEqual(len(self.lines("stall watch for egress recovered")), 1)

    def test_a_stall_is_reported_while_the_drain_fails(self):
        self.addCleanup(setattr, self.stream, "grace", self.stream.grace)
        self.stream.grace = 0
        with mock.patch.object(cp.ingest, "_drain", side_effect=OSError("gone")):
            self.passes(3, between=lambda i: i == 1 and cp.ingest._expect_line("egress"))
        self.assertEqual(len(self.lines("ingest FAILING")), 1)
        self.assertEqual(len(self.lines("STALLED")), 1)


class TransitionRowTests(_LoopTestCase):
    """Every transition into or out of a failure is one `ingest` row, written off the
    event loop, and a store that cannot take it leaves the plain line on stdout."""

    def test_each_transition_is_one_row_and_a_recovery_names_when_it_began(self):
        with mock.patch.object(cp.ingest, "_drain",
                               side_effect=_raising_first(2, cp.ingest._drain, OSError)), \
                mock.patch.object(cp.ingest.time, "time", return_value=1e9):
            self.passes(4)
        self.assertEqual(
            self.ingest_rows(),
            [("ingest-egress", f"egress ingest FAILING ({self.path}): "
                               f"OSError('call 1') — "
                               f"{cp.ingest._STREAM_STAKES['egress']} until this clears"),
             ("ingest-egress", f"egress ingest recovered ({self.path}), failing since "
                               f"2001-09-09 01:46:40 UTC")])
        # The row's mirror is the stdout line now, not a second print beside it.
        self.assertEqual(len(self.lines("AUDIT ingest stage=ingest-egress")), 2)
        self.assertEqual(self.lines("control-plane: egress ingest"), [])

    def test_a_growing_again_row_names_when_the_stall_began(self):
        self.addCleanup(setattr, self.stream, "grace", self.stream.grace)
        self.stream.grace = 0

        def between(i):
            if i == 1:
                cp.ingest._expect_line("egress")
            if i == 3:
                self.write(_line(host="late.example"))

        with mock.patch.object(cp.ingest.time, "time", return_value=1e9):
            self.passes(4, between)
        self.assertEqual([stage for stage, _ in self.ingest_rows()],
                         ["ingest-egress", "ingest-egress"])
        self.assertIn("STALLED", self.ingest_rows()[0][1])
        self.assertIn("growing again", self.ingest_rows()[1][1])
        self.assertIn("stalled since 2001-09-09 01:46:40 UTC", self.ingest_rows()[1][1])

    def test_a_report_the_store_refuses_is_printed_plain_and_the_loop_goes_on(self):
        with mock.patch.object(cp.ingest, "_drain", side_effect=OSError("gone")), \
                mock.patch.object(cp.store, "_audit",
                                  side_effect=sqlite3.OperationalError("locked")):
            self.passes(3)
        failing = self.lines("control-plane: egress ingest FAILING")
        self.assertEqual(len(failing), 1)
        self.assertIn(cp.ingest._STREAM_STAKES["egress"], failing[0])

    def test_no_transition_is_written_on_the_event_loop_thread(self):
        on_loop = []
        real = cp.ingest._report

        def spy(about, reason):
            on_loop.append(threading.current_thread() is threading.main_thread())
            real(about, reason)

        with mock.patch.object(cp.ingest, "_report", side_effect=spy), \
                mock.patch.object(cp.ingest, "_drain",
                                  side_effect=_raising_first(1, cp.ingest._drain, OSError)), \
                mock.patch.object(cp.ingest, "_check_growth",
                                  side_effect=_raising_first(1, cp.ingest._check_growth)):
            self.passes(2)
        self.assertEqual(on_loop, [False] * 4)


class DrainSupervisorTests(IngestTestCase):
    """``_DrainSupervisor`` restarts a loop that died, reports the death once and the
    recovery once, and leaves nothing running once stopped."""

    def setUp(self):
        super().setUp()
        _reset_ingest_state(self)
        for name, value in (("STREAMS", (self.stream,)), ("DRAIN_INTERVAL", 0.01)):
            patch = mock.patch.object(cp.ingest, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.write(_line())

    def loop_rows(self):
        with cp.store._connect() as conn:
            return [r["reason"] for r in conn.execute(
                "SELECT reason FROM audit WHERE kind='ingest' AND stage='ingest-loop' "
                "ORDER BY id")]

    @staticmethod
    async def until(condition, limit=5.0):
        deadline = time.monotonic() + limit
        while not condition():
            if time.monotonic() > deadline:
                raise AssertionError("the condition never held")
            await asyncio.sleep(0.005)

    @staticmethod
    def others():
        return asyncio.all_tasks() - {asyncio.current_task()}

    def test_a_dead_loop_is_reported_once_restarted_and_its_recovery_counted(self):
        drain = mock.AsyncMock(side_effect=RuntimeError("bug"))
        on_loop = []
        real = cp.ingest._report

        def spy(about, reason):
            on_loop.append(threading.current_thread() is threading.main_thread())
            real(about, reason)

        async def scenario():
            supervisor = cp.ingest._DrainSupervisor()
            supervisor.start()
            first = supervisor.task
            await self.until(lambda: supervisor.deaths >= 2)
            self.assertIsNot(supervisor.task, first)
            self.assertEqual(len(self.loop_rows()), 1)
            drain.side_effect = None
            await self.until(lambda: len(self.loop_rows()) == 2)
            # Many more passes at a 0.01 s interval: the recovery is reported once.
            passes = drain.await_count
            await self.until(lambda: drain.await_count >= passes + 5)
            self.assertEqual(len(self.loop_rows()), 2)
            supervisor.stop()
            await asyncio.sleep(0)
            await self.until(lambda: not self.others())

        with mock.patch.object(cp.ingest, "_drain_stream", drain), \
                mock.patch.object(cp.ingest, "_report", side_effect=spy):
            asyncio.run(scenario())
        died, again = self.loop_rows()
        self.assertIn("ingest loop DIED: RuntimeError('bug')", died)
        found = re.search(r"running again after (\d+) death\(s\), down since ", again)
        self.assertIsNotNone(found, again)
        self.assertGreaterEqual(int(found.group(1)), 2)
        self.assertEqual(on_loop, [False, False])

    def test_a_cancelled_loop_is_not_restarted(self):
        async def scenario():
            supervisor = cp.ingest._DrainSupervisor()
            supervisor.start()
            await asyncio.sleep(0)
            supervisor.task.cancel()
            await asyncio.sleep(0.05)
            self.assertIsNone(supervisor.restart)
            self.assertEqual(self.others(), set())

        # A cancelled task has no exception to read: asking for one raises in the
        # callback, which asyncio logs.
        with self.assertNoLogs("asyncio", "ERROR"):
            asyncio.run(scenario())
        self.assertEqual(self.loop_rows(), [])

    def test_stop_during_the_restart_delay_leaves_nothing_running(self):
        async def scenario():
            supervisor = cp.ingest._DrainSupervisor()
            supervisor.start()
            first = supervisor.task
            await self.until(lambda: len(self.loop_rows()) == 1)
            # Inside the 30 s delay nothing restarts, so nothing dies again: without
            # the delay a deterministic bug would spin the loop.
            await asyncio.sleep(0.1)
            self.assertEqual(supervisor.deaths, 1)
            self.assertIs(supervisor.task, first)
            supervisor.stop()
            await self.until(lambda: not self.others())
            self.assertTrue(supervisor.restart.cancelled())
            self.assertTrue(supervisor.task.done())

        with mock.patch.object(cp.ingest, "DRAIN_INTERVAL", 30.0), \
                mock.patch.object(cp.ingest, "_drain_stream",
                                  mock.AsyncMock(side_effect=RuntimeError)):
            asyncio.run(scenario())

    def test_stop_before_a_dead_loops_callback_leaves_nothing_running_or_unretrieved(self):
        async def scenario():
            supervisor = cp.ingest._DrainSupervisor()
            supervisor.start()
            task = supervisor.task
            await asyncio.sleep(0)            # the loop's first step raises
            self.assertTrue(task.done())
            supervisor.stop()                 # before its done-callback has run
            await asyncio.sleep(0)            # the callback runs, stopped
            self.assertIsNone(supervisor.restart)
            self.assertEqual(self.others(), set())
            # Unreferenced and collected: an exception nobody retrieved is logged now.
            supervisor.task = task = None
            gc.collect()

        with mock.patch.object(cp.ingest, "_drain_stream",
                               mock.AsyncMock(side_effect=RuntimeError)), \
                self.assertNoLogs("asyncio", "ERROR"):
            asyncio.run(scenario())
        self.assertEqual(self.loop_rows(), [])


class OwnStoreTests(unittest.TestCase):
    """While this module's tests run, the store is this module's own, in the suite as
    when run alone (tests/test_control_plane_store_isolation.py runs it beside the others)."""

    def test_the_store_is_this_modules_own(self):
        self.assertEqual(cp.store.DB_PATH, _DB)
        self.assertEqual(cp.store.SEED_PATH, _SEED)


if __name__ == "__main__":
    unittest.main()
