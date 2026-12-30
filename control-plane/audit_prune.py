# SPDX-License-Identifier: Apache-2.0
"""Retention for the store's audit table, for ``make audit-prune``: delete audit rows
and unspent call tokens older than ``AUDIT_RETENTION_DAYS``, and give the space back.
Run by ``docker exec`` in the LIVE control-plane service, so it shares the app's view of
the store (``CONTROL_DB``, WAL mode), and works in short batches, so a decision waits
for one batch, never for the whole prune (control-plane/DESIGN.md, "The store, and the
URLs"). Not part of the process: nothing imports it, and the image ships it only to be
run.

    AUDIT_RETENTION_DAYS=30 python3 audit_prune.py

Only the audit table and ``tool_call_tokens`` are touched: rules, approvals and the
ingest cursor stay as they are. The window's default lives in the Makefile, which
always passes it; the one here only covers a run by hand. It is read through
``env_numbers``, before the store is opened, so a value it cannot use deletes nothing.
"""
from __future__ import annotations

import sqlite3
import time

# The app's own modules, imported rather than restated: DB_PATH is defined once and an
# operator's CONTROL_DB override is honoured for free. WORKDIR is their directory.
import env_numbers
import store

#: The most one transaction takes, so the write lock is never held long: a decision
#: writes its audit row before it answers, and is denied if it waits out
#: ``store._connect``'s timeout. Constants, not settings: nothing about a deployment
#: changes them. Measured in NOTES.md, "How long a prune keeps a SQLite writer
#: waiting".
BATCH_ROWS = 5000
BATCH_PAGES = 2000

#: When a reclaim step stops short of ``BATCH_PAGES``: freeing a page can mean moving
#: another, so equal steps take unequal time. Not a hard bound, as one slow page and
#: the commit come on top.
STEP_SECONDS = 0.05

#: Longer than the 100 ms SQLite's busy handler sleeps at most between two tries, so a
#: writer that is waiting gets its turn in every pause.
PAUSE_SECONDS = 0.15


def _pause() -> None:
    time.sleep(PAUSE_SECONDS)


def _delete(conn: sqlite3.Connection, sql: str, args: tuple) -> int:
    """Run one DELETE as a transaction of its own, then pause: how many rows went."""
    gone = conn.execute(sql, args).rowcount
    conn.commit()
    _pause()
    return gone


def _reclaim(conn: sqlite3.Connection) -> int:
    """Give the freed pages back to the disk, a step at a time: how many bytes went."""
    def pages() -> int:
        return conn.execute("PRAGMA page_count").fetchone()[0]

    returned, now = 0, pages()
    while True:
        before = now
        # The pragma frees one page per row stepped, in a transaction of its own, as no
        # DML has opened one. Closing the cursor early commits the pages freed so far;
        # left open, it would hold the write lock through the pause.
        rows = conn.execute(f"PRAGMA incremental_vacuum({BATCH_PAGES})")
        # From here, as a wait for another writer's lock is over once this returns.
        until = time.monotonic() + STEP_SECONDS
        for _ in rows:
            if time.monotonic() >= until:
                break
        rows.close()
        _pause()
        now = pages()
        # Nothing left to free, or live writes took more than the step gave back.
        if now >= before:
            break
        returned += before - now
    # The file shrinks at a checkpoint. PASSIVE, which blocks no writer.
    conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
    return returned * conn.execute("PRAGMA page_size").fetchone()[0]


def prune(days: int) -> tuple[int, int, int | None]:
    """Delete what is older than ``days`` and return the space to the disk: how many
    audit rows and how many unspent call tokens went, and how many bytes came back, or
    None on a store whose mode cannot give any back live."""
    cutoff = time.time() - days * 86400
    # The app and its drain loop write in short bursts; wait rather than fail.
    conn = sqlite3.connect(store.DB_PATH, timeout=10.0,
                           autocommit=sqlite3.LEGACY_TRANSACTION_CONTROL)
    try:
        # Oldest first, so a prune stopped midway leaves no gap in the kept record.
        deleted = 0
        while True:
            gone = _delete(conn, "DELETE FROM audit WHERE id IN (SELECT id FROM audit "
                                 "WHERE ts < ? ORDER BY ts LIMIT ?)",
                           (cutoff, BATCH_ROWS))
            deleted += gone
            if gone < BATCH_ROWS:
                break
        # A token row is left when an outcome line never arrived to spend it. Absent on
        # a store a control plane older than the table last started.
        tokens = 0
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                        "AND name='tool_call_tokens'").fetchone():
            tokens = _delete(conn, "DELETE FROM tool_call_tokens WHERE created_at < ?",
                             (cutoff,))
        returned = None
        if conn.execute("PRAGMA auto_vacuum").fetchone()[0] == store.INCREMENTAL:
            returned = _reclaim(conn)
    finally:
        conn.close()
    return deleted, tokens, returned


def main() -> None:
    days = env_numbers.count(
        "AUDIT_RETENTION_DAYS", "30",
        "How many days of audit rows to keep; 0 deletes every one up to now.", low=0)
    deleted, tokens, returned = prune(days)
    space = (f"returned {returned / 1e6:.1f} MB to the disk" if returned is not None
             else "returned no space: later rows will reuse it, because the store is not "
                  "in incremental auto-vacuum, which the control plane sets when it "
                  "starts and says why if it cannot")
    print(f"audit-prune: deleted {deleted} audit row(s) and {tokens} unspent call "
          f"token(s) older than {days}d, and {space}")


if __name__ == "__main__":
    main()
